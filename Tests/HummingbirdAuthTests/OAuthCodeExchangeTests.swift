import Crypto
import FluentKit
import FluentSQLiteDriver
import Foundation
import HummingbirdFluent
import Logging
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore
@testable import HummingbirdAuthOAuth

/// An authorization code buys one set of tokens, however many exchanges
/// present it and however close together they arrive.
@Suite("OAuth authorization code exchange")
struct OAuthCodeExchangeTests {
    static let redirectURI = "https://client.example/callback"
    static let verifier = "a-code-verifier-that-is-long-enough-to-be-plausible"

    /// A service over in-memory SQLite, with a client and a user to issue
    /// codes for.
    struct Fixture: Sendable {
        let service: OAuthService
        let db: any Database
        let client: OAuthClient
        let userID: UUID

        /// A fresh code for the fixture's client and user.
        func issueCode() async throws -> OAuthAuthorizationCode {
            let challenge = encodeBase64URL(Data(SHA256.hash(data: Data(OAuthCodeExchangeTests.verifier.utf8))))
            return try await service.createAuthorizationCode(
                clientUUID: try client.requireID(), userID: userID,
                redirectURI: OAuthCodeExchangeTests.redirectURI, scope: "read",
                codeChallenge: challenge, codeChallengeMethod: "S256")
        }

        func exchange(_ code: String, redirectURI: String = OAuthCodeExchangeTests.redirectURI) async throws -> OAuthToken {
            try await service.exchangeCodeForToken(
                code: code, clientID: client.clientID, redirectURI: redirectURI,
                codeVerifier: OAuthCodeExchangeTests.verifier)
        }

        func tokenCount() async throws -> Int { try await OAuthToken.query(on: db).count() }
    }

    private func withFixture(_ body: @Sendable (Fixture) async throws -> Void) async throws {
        var logger = Logger(label: "hb-auth-oauth-exchange-tests")
        logger.logLevel = .critical
        let fluent = Fluent(logger: logger)
        fluent.databases.use(.sqlite(.memory), as: .sqlite)
        await fluent.migrations.add(CreateTestUsers())
        await addAuthMigrations(to: fluent, userTable: TestUser.schema)
        await addOAuthMigrations(to: fluent, userTable: TestUser.schema)
        try await fluent.migrate()
        let db = fluent.db()
        do {
            let service = OAuthService(db: db, logger: logger)
            let user = TestUser(displayName: "Owner", email: "owner@example.com")
            try await user.save(on: db)
            let client = try await service.registerClient(
                name: "Test client", redirectURIs: [Self.redirectURI], grantTypes: nil, scope: "read")
            try await body(Fixture(service: service, db: db, client: client, userID: try user.requireID()))
        } catch {
            try? await fluent.shutdown()
            throw error
        }
        try await fluent.shutdown()
    }

    /// Expect `work` to be refused as an invalid grant.
    private func expectInvalidGrant(
        _ work: () async throws -> Void, sourceLocation: SourceLocation = #_sourceLocation
    ) async {
        do {
            try await work()
            Issue.record("The exchange was accepted", sourceLocation: sourceLocation)
        } catch OAuthError.invalidGrant {
        } catch {
            Issue.record("Refused with \(error), not invalid_grant", sourceLocation: sourceLocation)
        }
    }

    @Test("A code is exchanged for a token once")
    func exchangesOnce() async throws {
        try await withFixture { fixture in
            let code = try await fixture.issueCode()
            let token = try await fixture.exchange(code.code)
            #expect(token.userID == fixture.userID)
            #expect(try await fixture.tokenCount() == 1)

            let stored = try #require(try await OAuthAuthorizationCode.find(code.id, on: fixture.db))
            #expect(stored.consumedAt != nil)
            #expect(stored.exchangeID != nil)
        }
    }

    @Test("A code that has been exchanged is refused, and no second token is issued")
    func secondExchangeIsRefused() async throws {
        try await withFixture { fixture in
            let code = try await fixture.issueCode()
            _ = try await fixture.exchange(code.code)
            await expectInvalidGrant { _ = try await fixture.exchange(code.code) }
            #expect(try await fixture.tokenCount() == 1)
        }
    }

    @Test("Of two claims on one code, only the first gets it")
    func claimIsExclusive() async throws {
        try await withFixture { fixture in
            let code = try await fixture.issueCode()
            let first = try await fixture.service.claimAuthorizationCode(code.code)
            let second = try await fixture.service.claimAuthorizationCode(code.code)
            #expect(first?.id == code.id)
            #expect(second == nil)

            // The second claim did not take the mark from the first.
            let stored = try #require(try await OAuthAuthorizationCode.find(code.id, on: fixture.db))
            #expect(stored.exchangeID == first?.exchangeID)
            #expect(stored.consumedAt == first?.consumedAt)
        }
    }

    @Test("Many exchanges of one code at the same moment issue one token")
    func concurrentExchanges() async throws {
        try await withFixture { fixture in
            for _ in 0..<5 {
                let code = try await fixture.issueCode()
                let before = try await fixture.tokenCount()
                let successes = await withTaskGroup(of: Bool.self) { group in
                    for _ in 0..<16 {
                        group.addTask { (try? await fixture.exchange(code.code)) != nil }
                    }
                    var count = 0
                    for await succeeded in group where succeeded { count += 1 }
                    return count
                }
                #expect(successes == 1)
                #expect(try await fixture.tokenCount() == before + 1)
            }
        }
    }

    @Test("A code consumed before the exchange ID existed cannot be claimed")
    func codeConsumedByAnOlderRelease() async throws {
        try await withFixture { fixture in
            let code = try await fixture.issueCode()
            code.consumedAt = Date()
            try await code.save(on: fixture.db)
            let claimed = try await fixture.service.claimAuthorizationCode(code.code)
            #expect(claimed == nil)
            await expectInvalidGrant { _ = try await fixture.exchange(code.code) }
            #expect(try await fixture.tokenCount() == 0)
        }
    }

    @Test("An exchange that fails a later check still uses the code up")
    func failedExchangeConsumesTheCode() async throws {
        try await withFixture { fixture in
            let code = try await fixture.issueCode()
            await expectInvalidGrant {
                _ = try await fixture.exchange(code.code, redirectURI: "https://evil.example/callback")
            }
            await expectInvalidGrant { _ = try await fixture.exchange(code.code) }
            #expect(try await fixture.tokenCount() == 0)
        }
    }

    @Test("A code that was never issued is refused")
    func unknownCode() async throws {
        try await withFixture { fixture in
            let claimed = try await fixture.service.claimAuthorizationCode("no-such-code")
            #expect(claimed == nil)
            await expectInvalidGrant { _ = try await fixture.exchange("no-such-code") }
        }
    }

    @Test("addOAuthMigrations adds the exchange ID column")
    func migrationIsRegistered() async throws {
        try await withFixture { fixture in
            let names = try await MigrationLog.query(on: fixture.db).all().map(\.name)
            #expect(names.contains { $0.hasSuffix("AddOAuthAuthorizationCodeExchangeID") })
        }
    }
}

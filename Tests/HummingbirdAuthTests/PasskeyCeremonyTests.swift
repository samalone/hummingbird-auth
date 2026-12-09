import Crypto
import FluentKit
import FluentSQLiteDriver
import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdFluent
import HummingbirdTesting
import Logging
import NIOCore
import Testing
import WebAuthn

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

// MARK: - Test harness

/// A running app with the passkey routes installed, plus the database behind
/// it so tests can check what a request left behind.
struct PasskeyTestApp: Sendable {
    let client: any TestClientProtocol
    let db: any Database
    let logger: Logger

    static let passkeyConfiguration = PasskeyConfiguration(
        relyingPartyID: SoftwareAuthenticator.defaultRelyingPartyID,
        relyingPartyName: "Passkey tests",
        relyingPartyOrigin: SoftwareAuthenticator.defaultOrigin
    )

    // MARK: Requests

    func postJSON(_ path: String, _ fields: [String: String]) async throws -> TestResponse {
        try await client.execute(
            uri: "/auth/\(path)",
            method: .post,
            headers: [.contentType: "application/json"],
            body: ByteBuffer(bytes: try JSONEncoder().encode(fields))
        )
    }

    func createInvitation(email: String? = nil) async throws -> Invitation {
        try await InvitationService(db: db, logger: logger).createInvitation(email: email)
    }

    func beginRegistration(email: String, displayName: String = "Test User", token: String) async throws -> TestResponse {
        try await postJSON(
            "begin-registration", ["email": email, "displayName": displayName, "invitationToken": token])
    }

    func finishRegistration(challenge: [UInt8], credentialJSON: String) async throws -> TestResponse {
        try await postJSON(
            "finish-registration",
            ["challengeBase64": encodeBase64URL(Data(challenge)), "credentialCreationDataJSON": credentialJSON])
    }

    /// Begin a registration and return its challenge, failing the test if the
    /// server refuses.
    func registrationChallenge(email: String, displayName: String = "Test User", token: String) async throws -> [UInt8] {
        let response = try await beginRegistration(email: email, displayName: displayName, token: token)
        try #require(response.status == .ok)
        return try challenge(from: response)
    }

    /// Run a whole registration ceremony with a fresh invitation.
    @discardableResult
    func register(_ authenticator: SoftwareAuthenticator, email: String, displayName: String = "Test User") async throws -> TestResponse {
        let invitation = try await createInvitation()
        let challenge = try await registrationChallenge(email: email, displayName: displayName, token: invitation.token)
        return try await finishRegistration(
            challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
    }

    /// The COSE algorithm identifiers a begin-registration response offers
    /// the browser, in the order it offers them.
    func offeredAlgorithms(email: String = "offer@example.com") async throws -> [Int] {
        struct Body: Decodable {
            struct Options: Decodable {
                struct Parameter: Decodable { let alg: Int }
                let pubKeyCredParams: [Parameter]
            }
            let publicKey: Options
        }
        let invitation = try await createInvitation()
        let response = try await beginRegistration(email: email, token: invitation.token)
        try #require(response.status == .ok)
        return try JSONDecoder().decode(Body.self, from: Data(buffer: response.body)).publicKey.pubKeyCredParams.map(\.alg)
    }

    /// Store a registration challenge directly, as begin-registration would
    /// have, for an app that refuses to begin one.
    func storeRegistrationChallenge(email: String) async throws -> [UInt8] {
        let invitation = try await createInvitation()
        let challenge = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        try await PasskeyChallenge(
            challenge: encodeBase64URL(Data(challenge)),
            type: .registration,
            expiresAt: Date().addingTimeInterval(300),
            registrationEmail: email,
            registrationDisplayName: "Test User",
            registrationInvitationToken: invitation.token
        ).save(on: db)
        return challenge
    }

    /// Store a sign-in challenge directly, as begin-login would have, for an
    /// app that refuses to begin one.
    func storeLoginChallenge() async throws -> [UInt8] {
        let challenge = (0..<32).map { _ in UInt8.random(in: .min ... .max) }
        try await PasskeyChallenge(
            challenge: encodeBase64URL(Data(challenge)),
            type: .authentication,
            expiresAt: Date().addingTimeInterval(300)
        ).save(on: db)
        return challenge
    }

    func loginChallenge() async throws -> [UInt8] {
        let response = try await client.execute(uri: "/auth/begin-login", method: .post)
        try #require(response.status == .ok)
        return try challenge(from: response)
    }

    func finishLogin(challenge: [UInt8], credentialJSON: String, returnURL: String? = nil) async throws -> TestResponse {
        var fields = ["challengeBase64": encodeBase64URL(Data(challenge)), "credentialJSON": credentialJSON]
        if let returnURL { fields["returnURL"] = returnURL }
        return try await postJSON("finish-login", fields)
    }

    private func challenge(from response: TestResponse) throws -> [UInt8] {
        struct Body: Decodable { let challengeBase64: String }
        let body = try JSONDecoder().decode(Body.self, from: Data(buffer: response.body))
        return [UInt8](try decodeBase64URL(body.challengeBase64))
    }

    // MARK: Database state

    func user(email: String) async throws -> TestUser? {
        try await TestUser.query(on: db).filter(\.$email == email).first()
    }

    func userCount() async throws -> Int { try await TestUser.query(on: db).count() }
    func credentialCount() async throws -> Int { try await PasskeyCredential.query(on: db).count() }
    func sessionCount() async throws -> Int { try await AuthSession.query(on: db).count() }

    func storedCredential(for authenticator: SoftwareAuthenticator) async throws -> PasskeyCredential? {
        try await PasskeyCredential.query(on: db)
            .filter(\.$credentialID == authenticator.credentialIDBase64URL)
            .first()
    }

    /// Store a credential directly, as if it had been registered earlier.
    func storeCredential(id: [UInt8], cosePublicKey: [UInt8], signCount: Int64 = 0) async throws {
        let user = TestUser(displayName: "Stored", email: "\(UUID().uuidString)@example.com")
        try await user.save(on: db)
        try await PasskeyCredential(
            userID: user.requireID(),
            name: "Stored",
            credentialID: encodeBase64URL(Data(id)),
            publicKey: encodeBase64URL(Data(cosePublicKey)),
            signCount: signCount
        ).save(on: db)
    }
}

/// Whether a response signs the caller in: a 200 that sets the session cookie.
func establishesSession(_ response: TestResponse) -> Bool {
    response.status == .ok
        && response.headers[values: .setCookie].contains { $0.hasPrefix("\(SessionConfiguration.cookieName)=") }
}

/// Build an app with the passkey routes installed over in-memory SQLite.
///
/// - Parameters:
///   - invitations: Pass `false` to leave invitations unconfigured, which
///     is how an app turns registration off.
///   - challengeTTL: How long a challenge stays valid. A negative value
///     makes every challenge expire as soon as it is issued.
///   - algorithms: The passkey algorithms to configure, or `nil` for the
///     library's default list.
func withPasskeyApp(
    invitations: Bool = true,
    challengeTTL: TimeInterval = 300,
    algorithms: [PasskeyAlgorithm]? = nil,
    logs: LogCapture? = nil,
    onUserLoggedIn: (@Sendable (TestUser) async throws -> Void)? = nil,
    postLoginRedirect: @Sendable @escaping (TestUser) -> String = { _ in "/" },
    _ testBody: @Sendable (PasskeyTestApp) async throws -> Void
) async throws {
    var mutableLogger = Logger(label: "hb-auth-passkey-tests")
    mutableLogger.logLevel = .critical
    if let logs {
        mutableLogger = Logger(label: "hb-auth-passkey-tests") { _ in CapturingLogHandler(capture: logs) }
        mutableLogger.logLevel = .notice
    }
    let logger = mutableLogger

    let fluent = Fluent(logger: logger)
    fluent.databases.use(.sqlite(.memory), as: .sqlite)
    await fluent.migrations.add(CreateTestUsers())
    await addAuthMigrations(to: fluent, userTable: TestUser.schema)
    try await fluent.migrate()
    let db = fluent.db()

    var passkey = PasskeyTestApp.passkeyConfiguration
    passkey.challengeTTL = challengeTTL
    if let algorithms { passkey.algorithms = algorithms }
    let config = AuthConfiguration<TestUser>(
        passkey: passkey,
        invitations: invitations ? InvitationConfiguration() : nil,
        callbacks: AuthCallbacks(postLoginRedirect: postLoginRedirect, onUserLoggedIn: onUserLoggedIn)
    )

    let router = Router(context: TestContext.self)
    installAuthRoutes(on: router, db: db, config: config, logger: logger)

    var app = Application(
        router: router,
        configuration: .init(address: .hostname("127.0.0.1", port: 0)),
        logger: logger
    )
    app.addServices(fluent)

    do {
        try await app.test(.router) { client in
            try await testBody(PasskeyTestApp(client: client, db: db, logger: logger))
        }
    } catch {
        try? await fluent.shutdown()
        throw error
    }
    try await fluent.shutdown()
}

// MARK: - Registration

@Suite("Passkey registration")
struct PasskeyRegistrationTests {

    @Test("A valid ceremony creates the user, stores the passkey, consumes the invitation and signs in")
    func registers() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(
                email: "ada@example.com", displayName: "Ada", token: invitation.token)

            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))

            let user = try #require(try await app.user(email: "ada@example.com"))
            #expect(user.displayName == "Ada")

            let stored = try #require(try await app.storedCredential(for: authenticator))
            #expect(stored.userID == user.id)
            #expect([UInt8](try decodeBase64URL(stored.publicKey)) == authenticator.cosePublicKey)

            let consumed = try #require(try await Invitation.find(invitation.requireID(), on: app.db))
            #expect(consumed.consumedAt != nil)
            #expect(consumed.consumedByID == user.id)

            let session = try #require(try await AuthSession.query(on: app.db).first())
            #expect(session.userID == user.id)
        }
    }

    @Test("Only the first registered user becomes an admin")
    func firstUserIsAdmin() async throws {
        try await withPasskeyApp { app in
            try await app.register(SoftwareAuthenticator(), email: "first@example.com")
            try await app.register(SoftwareAuthenticator(), email: "second@example.com")

            #expect(try await app.user(email: "first@example.com")?.isAdmin == true)
            #expect(try await app.user(email: "second@example.com")?.isAdmin == false)
        }
    }

    @Test("A newly registered passkey can sign in")
    func registeredPasskeySignsIn() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))
            #expect(try await app.sessionCount() == 2)  // one from registering, one from signing in
        }
    }

    @Test("Registration routes are absent when invitations are not configured")
    func noRoutesWithoutInvitations() async throws {
        try await withPasskeyApp(invitations: false) { app in
            let begin = try await app.beginRegistration(email: "ada@example.com", token: "anything")
            #expect(begin.status == .notFound)
            let finish = try await app.finishRegistration(challenge: [1, 2, 3], credentialJSON: "{}")
            #expect(finish.status == .notFound)
        }
    }

    @Test("An unknown invitation token cannot begin a registration")
    func unknownInvitation() async throws {
        try await withPasskeyApp { app in
            let response = try await app.beginRegistration(email: "ada@example.com", token: "no-such-token")
            #expect(response.status != .ok)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 0)
        }
    }

    @Test("An invitation for one email address cannot register another")
    func invitationBoundToEmail() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation(email: "invited@example.com")

            let other = try await app.beginRegistration(email: "someone-else@example.com", token: invitation.token)
            #expect(other.status == .forbidden)

            // The comparison ignores case.
            let invited = try await app.beginRegistration(email: "Invited@Example.com", token: invitation.token)
            #expect(invited.status == .ok)
        }
    }

    @Test("A consumed invitation cannot be used again")
    func invitationIsSingleUse() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let first = SoftwareAuthenticator()
            let challenge = try await app.registrationChallenge(email: "first@example.com", token: invitation.token)
            // A second registration begun before the first one finishes.
            let lateChallenge = try await app.registrationChallenge(email: "late@example.com", token: invitation.token)

            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: first.registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))

            let again = try await app.beginRegistration(email: "second@example.com", token: invitation.token)
            #expect(again.status != .ok)

            let late = try await app.finishRegistration(
                challenge: lateChallenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(challenge: lateChallenge))
            #expect(!establishesSession(late))
            #expect(try await app.credentialCount() == 1)
        }
    }

    @Test("A challenge the server did not issue is refused")
    func unknownChallenge() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            let challenge = [UInt8](repeating: 7, count: 32)
            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.credentialCount() == 0)
            #expect(try await app.sessionCount() == 0)
        }
    }

    @Test("A registration challenge cannot be replayed")
    func challengeIsSingleUse() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            // The first attempt fails, and uses the challenge up.
            let failed = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(
                    challenge: challenge, origin: "https://evil.example"))
            #expect(!establishesSession(failed))

            let replayed = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(challenge: challenge))
            #expect(!establishesSession(replayed))
            #expect(try await app.credentialCount() == 0)
        }
    }

    @Test(
        "A response from the wrong origin or relying party is refused",
        arguments: [
            (origin: "https://evil.example", relyingPartyID: SoftwareAuthenticator.defaultRelyingPartyID),
            (origin: SoftwareAuthenticator.defaultOrigin, relyingPartyID: "evil.example"),
        ])
    func wrongOriginOrRelyingParty(origin: String, relyingPartyID: String) async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)

            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: authenticator.registrationCredentialJSON(
                    challenge: challenge, origin: origin, relyingPartyID: relyingPartyID))
            #expect(!establishesSession(response))
            #expect(try await app.credentialCount() == 0)
            #expect(try await app.sessionCount() == 0)
            #expect(try await app.userCount() == 0)
        }
    }

    @Test("A response for a different challenge is refused")
    func challengeMismatch() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(
                    challenge: [UInt8](repeating: 9, count: 32)))
            #expect(!establishesSession(response))
            #expect(try await app.credentialCount() == 0)
        }
    }

    @Test("A credential ID that is already registered is refused")
    func duplicateCredentialID() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "first@example.com")

            // A second authenticator claiming the same credential ID.
            let impostor = SoftwareAuthenticator(credentialID: authenticator.credentialID)
            let response = try await app.register(impostor, email: "second@example.com")
            #expect(!establishesSession(response))
            #expect(try await app.credentialCount() == 1)
            #expect(try await app.sessionCount() == 1)
        }
    }

    @Test("An email address that already has a passkey cannot register again")
    func existingAccount() async throws {
        try await withPasskeyApp { app in
            let original = SoftwareAuthenticator()
            try await app.register(original, email: "ada@example.com", displayName: "Ada")

            let response = try await app.register(SoftwareAuthenticator(), email: "ada@example.com", displayName: "Mallory")
            #expect(response.status == .conflict)
            #expect(try await app.credentialCount() == 1)
            #expect(try await app.user(email: "ada@example.com")?.displayName == "Ada")
        }
    }
}

// MARK: - Registration is all-or-nothing

/// A registration writes its user, its passkey and the invitation's
/// consumption together or not at all, and only after the passkey has been
/// verified.
@Suite("Passkey registration is all-or-nothing")
struct PasskeyRegistrationAtomicityTests {

    @Test("A registration that fails verification leaves nothing behind, and can be retried")
    func failedVerificationLeavesNothing() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let failed = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(
                    challenge: challenge, origin: "https://evil.example"))
            #expect(!establishesSession(failed))

            #expect(try await app.userCount() == 0)
            #expect(try await app.credentialCount() == 0)
            #expect(try await Invitation.find(invitation.requireID(), on: app.db)?.consumedAt == nil)

            // The same invitation still works, and the first user to really
            // register is the one who becomes admin.
            let authenticator = SoftwareAuthenticator()
            let retry = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: retry, credentialJSON: authenticator.registrationCredentialJSON(challenge: retry))
            #expect(establishesSession(response))
            #expect(try await app.user(email: "ada@example.com")?.isAdmin == true)
            #expect(try await app.userCount() == 1)
        }
    }

    @Test("A failed registration does not alter an existing account")
    func failedVerificationLeavesExistingAccountAlone() async throws {
        try await withPasskeyApp { app in
            try await TestUser(displayName: "Grace", email: "grace@example.com").save(on: app.db)
            let invitation = try await app.createInvitation(email: "grace@example.com")
            let challenge = try await app.registrationChallenge(
                email: "grace@example.com", displayName: "Mallory", token: invitation.token)

            let failed = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(
                    challenge: challenge, origin: "https://evil.example"))
            #expect(!establishesSession(failed))
            #expect(try await app.user(email: "grace@example.com")?.displayName == "Grace")
            #expect(try await Invitation.find(invitation.requireID(), on: app.db)?.consumedAt == nil)
        }
    }

    @Test("An open invitation cannot adopt an existing account that has no passkey")
    func openInvitationCannotAdoptAccount() async throws {
        try await withPasskeyApp { app in
            let existing = TestUser(email: "grace@example.com", displayName: "Grace", isAdmin: true)
            try await existing.save(on: app.db)

            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(
                email: "grace@example.com", displayName: "Mallory", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(challenge: challenge))

            #expect(response.status == .conflict)
            #expect(!establishesSession(response))
            #expect(try await app.credentialCount() == 0)
            #expect(try await app.user(email: "grace@example.com")?.displayName == "Grace")
            #expect(try await Invitation.find(invitation.requireID(), on: app.db)?.consumedAt == nil)
        }
    }

    @Test("An invitation addressed to its email can adopt an account that has no passkey")
    func addressedInvitationAdoptsAccount() async throws {
        try await withPasskeyApp { app in
            let existing = TestUser(email: "grace@example.com", displayName: "Grace", isAdmin: true)
            try await existing.save(on: app.db)

            let authenticator = SoftwareAuthenticator()
            let invitation = try await app.createInvitation(email: "Grace@Example.com")
            let challenge = try await app.registrationChallenge(
                email: "grace@example.com", displayName: "Grace Hopper", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))

            let user = try #require(try await app.user(email: "grace@example.com"))
            #expect(user.id == existing.id)
            #expect(user.displayName == "Grace Hopper")
            #expect(user.isAdmin)
            #expect(try await app.userCount() == 1)
            #expect(try await app.storedCredential(for: authenticator)?.userID == existing.id)
        }
    }

    @Test("An invitation addressed to an account that already has a passkey cannot add another")
    func addressedInvitationCannotAdoptAccountWithPasskey() async throws {
        try await withPasskeyApp { app in
            let original = SoftwareAuthenticator()
            try await app.register(original, email: "grace@example.com", displayName: "Grace")

            let intruder = SoftwareAuthenticator()
            let invitation = try await app.createInvitation(email: "grace@example.com")
            let challenge = try await app.registrationChallenge(
                email: "grace@example.com", displayName: "Mallory", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: intruder.registrationCredentialJSON(challenge: challenge))

            #expect(response.status == .conflict)
            #expect(try await app.storedCredential(for: intruder) == nil)
            #expect(try await app.user(email: "grace@example.com")?.displayName == "Grace")
            #expect(try await Invitation.find(invitation.requireID(), on: app.db)?.consumedAt == nil)
        }
    }

    /// The route validates the invitation before it verifies the passkey, so
    /// two requests can both get past that check. This calls the step that
    /// follows with an invitation that was consumed in the meantime.
    @Test("A registration that loses the race for its invitation is rolled back")
    func losingTheInvitationRaceRollsBack() async throws {
        try await withPasskeyApp { app in
            let stale = try await app.createInvitation()
            // Another registration wins the invitation.
            let winner = SoftwareAuthenticator()
            let challenge = try await app.registrationChallenge(email: "winner@example.com", token: stale.token)
            let won = try await app.finishRegistration(
                challenge: challenge, credentialJSON: winner.registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(won))
            #expect(stale.consumedAt == nil)  // our copy predates that

            let loser = SoftwareAuthenticator()
            await #expect(throws: InvitationError.alreadyConsumed) {
                let _: (user: TestUser, invitation: ConsumedInvitation) = try await completeRegistration(
                    email: "loser@example.com",
                    displayName: "Loser",
                    passkey: VerifiedPasskeyRegistration(
                        credentialID: loser.credentialIDBase64URL,
                        publicKey: encodeBase64URL(Data(loser.cosePublicKey)),
                        signCount: 0,
                        aaguid: nil, algorithm: .es256),
                    invitation: stale,
                    passkeyService: PasskeyService(
                        db: app.db, logger: app.logger, config: PasskeyTestApp.passkeyConfiguration),
                    invitationService: InvitationService(db: app.db, logger: app.logger),
                    db: app.db
                )
            }

            #expect(try await app.user(email: "loser@example.com") == nil)
            #expect(try await app.storedCredential(for: loser) == nil)
            #expect(try await app.userCount() == 1)
            let winnerID = try await app.user(email: "winner@example.com")?.id
            #expect(try await Invitation.find(stale.requireID(), on: app.db)?.consumedByID == winnerID)
        }
    }

    @Test("A registration whose passkey cannot be stored is rolled back")
    func failingToStoreThePasskeyRollsBack() async throws {
        try await withPasskeyApp { app in
            let taken = SoftwareAuthenticator()
            try await app.storeCredential(id: taken.credentialID, cosePublicKey: taken.cosePublicKey)
            let usersBefore = try await app.userCount()
            let invitation = try await app.createInvitation()

            // Storing a credential ID that already exists violates its unique
            // constraint, after the user was saved and the invitation consumed.
            await #expect(throws: (any Error).self) {
                let _: (user: TestUser, invitation: ConsumedInvitation) = try await completeRegistration(
                    email: "ada@example.com",
                    displayName: "Ada",
                    passkey: VerifiedPasskeyRegistration(
                        credentialID: taken.credentialIDBase64URL,
                        publicKey: encodeBase64URL(Data(taken.cosePublicKey)),
                        signCount: 0,
                        aaguid: nil, algorithm: .es256),
                    invitation: invitation,
                    passkeyService: PasskeyService(
                        db: app.db, logger: app.logger, config: PasskeyTestApp.passkeyConfiguration),
                    invitationService: InvitationService(db: app.db, logger: app.logger),
                    db: app.db
                )
            }

            #expect(try await app.user(email: "ada@example.com") == nil)
            #expect(try await app.userCount() == usersBefore)
            #expect(try await app.credentialCount() == 1)
            #expect(try await Invitation.find(invitation.requireID(), on: app.db)?.consumedAt == nil)
        }
    }

    @Test("An invitation can be consumed by only one account")
    func invitationConsumedOnce() async throws {
        try await withPasskeyApp { app in
            let first = TestUser(displayName: "First", email: "first@example.com")
            let second = TestUser(displayName: "Second", email: "second@example.com")
            try await first.save(on: app.db)
            try await second.save(on: app.db)
            let service = InvitationService(db: app.db, logger: app.logger)
            let invitation = try await app.createInvitation()
            // Two copies read before either consumes, as two concurrent requests would hold.
            let copy = try #require(try await Invitation.find(invitation.requireID(), on: app.db))

            let consumed = try await service.consumeInvitation(invitation, consumedByID: first.requireID())
            #expect(consumed.consumedByID == first.id)

            await #expect(throws: InvitationError.alreadyConsumed) {
                try await service.consumeInvitation(copy, consumedByID: second.requireID())
            }
            #expect(try await Invitation.find(invitation.requireID(), on: app.db)?.consumedByID == first.id)
        }
    }
}

// MARK: - Sign-in

@Suite("Passkey sign-in")
struct PasskeySignInTests {

    @Test("A valid assertion signs in and records the new signature count")
    func signsIn() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let user = try #require(try await app.user(email: "ada@example.com"))

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge, signCount: 5))
            #expect(establishesSession(response))

            let sessions = try await AuthSession.query(on: app.db).all()
            #expect(sessions.count == 2)
            #expect(sessions.allSatisfy { $0.userID == user.id })
            #expect(try await app.storedCredential(for: authenticator)?.signCount == 5)
        }
    }

    @Test("A sign-in challenge cannot be replayed")
    func challengeIsSingleUse() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let credentialJSON = try authenticator.assertionCredentialJSON(challenge: challenge)
            #expect(establishesSession(try await app.finishLogin(challenge: challenge, credentialJSON: credentialJSON)))

            let replayed = try await app.finishLogin(challenge: challenge, credentialJSON: credentialJSON)
            #expect(!establishesSession(replayed))
            #expect(try await app.sessionCount() == 2)
        }
    }

    @Test("A challenge the server did not issue is refused")
    func unknownChallenge() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = [UInt8](repeating: 7, count: 32)
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @Test("An expired challenge is refused")
    func expiredChallenge() async throws {
        try await withPasskeyApp(challengeTTL: -60) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 0)
        }
    }

    @Test("A registration challenge cannot be used to sign in")
    func registrationChallengeIsNotASignInChallenge() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "other@example.com", token: invitation.token)
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @Test("An unknown credential is refused with 401")
    func unknownCredential() async throws {
        try await withPasskeyApp { app in
            let stranger = SoftwareAuthenticator()
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try stranger.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .unauthorized)
            #expect(try await app.sessionCount() == 0)
        }
    }

    @Test(
        "An assertion from the wrong origin or relying party is refused",
        arguments: [
            (origin: "https://evil.example", relyingPartyID: SoftwareAuthenticator.defaultRelyingPartyID),
            (origin: SoftwareAuthenticator.defaultOrigin, relyingPartyID: "evil.example"),
        ])
    func wrongOriginOrRelyingParty(origin: String, relyingPartyID: String) async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(
                    challenge: challenge, origin: origin, relyingPartyID: relyingPartyID))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @Test("An assertion for a different challenge is refused")
    func challengeMismatch() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(challenge: [UInt8](repeating: 9, count: 32)))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @Test("An assertion signed by another key is refused")
    func forgedSignature() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(
                    challenge: challenge, signedBy: SoftwareAuthenticator()))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @Test("A signature count that does not increase is refused as a possible clone")
    func signCountMustIncrease() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.storeCredential(
                id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey, signCount: 5)

            for (signCount, shouldSignIn) in [(UInt32(5), false), (4, false), (6, true)] {
                let challenge = try await app.loginChallenge()
                let response = try await app.finishLogin(
                    challenge: challenge,
                    credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge, signCount: signCount))
                #expect(establishesSession(response) == shouldSignIn, "signature count \(signCount)")
            }
            #expect(try await app.storedCredential(for: authenticator)?.signCount == 6)
        }
    }
}

// MARK: - Stored keys the library must refuse

/// These call `PasskeyService` directly, because the routes do not yet say
/// why a ceremony failed. They pin the swift-webauthn behaviour this library
/// relies on to keep weak stored keys from signing in. The service is
/// configured to accept RS256, which the default list leaves out, so that the
/// RSA checks themselves are what refuse the keys.
@Suite("Passkey sign-in with a weak stored key")
struct PasskeyWeakStoredKeyTests {

    private func finishAuthentication(storedKey: [UInt8]) async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            let challenge = [UInt8](repeating: 3, count: 32)
            let credential = try JSONDecoder().decode(
                AuthenticationCredential.self,
                from: Data(try authenticator.assertionCredentialJSON(challenge: challenge).utf8))
            var config = PasskeyTestApp.passkeyConfiguration
            config.algorithms = [.es256, .rs256]
            let service = PasskeyService(db: app.db, logger: app.logger, config: config)
            _ = try await service.finishAuthentication(
                expectedChallenge: challenge,
                credential: credential,
                credentialPublicKey: storedKey,
                credentialCurrentSignCount: 0
            )
        }
    }

    @Test("An RS1 (SHA-1) key is not an allowed algorithm")
    func rs1IsNotAllowed() async throws {
        await #expect(throws: WebAuthnError.credentialAlgorithmNotAllowed) {
            try await finishAuthentication(storedKey: rsaCOSEPublicKey(bits: 2048, algorithm: -65535))
        }
    }

    @Test("An RSA key shorter than 2048 bits is refused")
    func shortRSAKey() async throws {
        await #expect(throws: WebAuthnError.rsaModulusTooSmall) {
            try await finishAuthentication(storedKey: rsaCOSEPublicKey(bits: 1024, algorithm: -257))
        }
    }

    @Test("A 2048-bit RS256 key gets as far as the signature check")
    func rsaKeyReachesSignatureCheck() async throws {
        await #expect(throws: WebAuthnError.invalidSignature) {
            try await finishAuthentication(storedKey: rsaCOSEPublicKey(bits: 2048, algorithm: -257))
        }
    }
}

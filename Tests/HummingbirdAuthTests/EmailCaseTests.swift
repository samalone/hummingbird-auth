import FluentKit
import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import NIOCore
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

/// An email address is one address whatever its case: the library stores
/// it lowercased and finds it whatever case it was stored in
/// (hummingbird-auth-c6k).
@Suite("Email address case")
struct EmailCaseTests {

    @Test("normalizeEmail trims and lowercases, and leaves dots and plus-tags alone")
    func normalizes() {
        #expect(normalizeEmail("  Grace.Hopper+Navy@Example.COM\n") == "grace.hopper+navy@example.com")
    }

    @Test("findByEmail finds an address stored in mixed case, whatever case it is given in")
    func findsMixedCase() async throws {
        try await withPasskeyApp { app in
            let stored = TestUser(displayName: "Grace", email: "Grace@Example.com")
            try await stored.save(on: app.db)
            try await TestUser(displayName: "Other", email: "other@example.com").save(on: app.db)

            for typed in ["grace@example.com", "GRACE@EXAMPLE.COM", " Grace@Example.com "] {
                let found = try await TestUser.findByEmail(typed, on: app.db)
                #expect(found?.id == stored.id, "\(typed)")
            }
            let missing = try await TestUser.findByEmail("grace@example.org", on: app.db)
            #expect(missing == nil)
        }
    }

    @Test("An email address containing LIKE wildcards matches only itself")
    func noWildcards() async throws {
        try await withPasskeyApp { app in
            try await TestUser(displayName: "Grace", email: "grace_h@example.com").save(on: app.db)
            let found = try await TestUser.findByEmail("graceXh@example.com", on: app.db)
            #expect(found == nil)
        }
    }

    @Test("Registration stores the address lowercased and trimmed")
    func registrationStoresNormalized() async throws {
        try await withPasskeyApp { app in
            let response = try await app.register(SoftwareAuthenticator(), email: "  Ada@Example.COM ")
            #expect(establishesSession(response))
            let user = try await TestUser.query(on: app.db).first()
            #expect(user?.email == "ada@example.com")
        }
    }

    @Test("An open invitation cannot register a second account for an address differing only in case")
    func noCaseOnlyDuplicate() async throws {
        try await withPasskeyApp { app in
            try await app.register(SoftwareAuthenticator(), email: "grace@example.com")
            // An account stored before the library normalized addresses.
            try await TestUser(displayName: "Alan", email: "Alan@Example.com").save(on: app.db)

            for typed in ["Grace@Example.com", "alan@example.com"] {
                let response = try await app.register(SoftwareAuthenticator(), email: typed)
                #expect(response.status == .conflict, "\(typed)")
                #expect(!establishesSession(response))
            }
            #expect(try await app.userCount() == 2)
            #expect(try await app.credentialCount() == 1)
        }
    }

    @Test("An invitation addressed to an account stored in mixed case adopts it, whatever case is typed")
    func adoptsMixedCaseAccount() async throws {
        try await withPasskeyApp { app in
            let existing = TestUser(email: "Grace@Example.com", displayName: "Grace", isAdmin: true)
            try await existing.save(on: app.db)

            let authenticator = SoftwareAuthenticator()
            let invitation = try await app.createInvitation(email: "GRACE@example.com")
            let challenge = try await app.registrationChallenge(
                email: "grace@EXAMPLE.com", displayName: "Grace Hopper", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))

            #expect(try await app.userCount() == 1)
            #expect(try await app.storedCredential(for: authenticator)?.userID == existing.id)
            #expect(try await TestUser.find(existing.id, on: app.db)?.displayName == "Grace Hopper")
        }
    }

    @Test("A registration challenge begun with a mixed-case address still finishes normalized")
    func inFlightChallengeIsNormalized() async throws {
        try await withPasskeyApp { app in
            // As begin-registration stored it before it normalized addresses.
            let challenge = try await app.storeRegistrationChallenge(email: "Ada@Example.com")
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))
            let user = try await TestUser.query(on: app.db).first()
            #expect(user?.email == "ada@example.com")
        }
    }

    @Test("Creating an invitation stores its address normalized, and a blank one as none")
    func invitationNormalized() async throws {
        try await withPasskeyApp { app in
            let addressed = try await app.createInvitation(email: " Bob@Example.com ")
            #expect(addressed.email == "bob@example.com")
            let blank = try await app.createInvitation(email: "  ")
            #expect(blank.email == nil)
        }
    }

    // MARK: Profile

    private func updateProfile(
        _ app: SessionTestApp, _ session: AuthSession, email: String
    ) async throws -> TestResponse {
        var headers = app.cookieHeader(session.token)
        headers[.contentType] = "application/x-www-form-urlencoded"
        headers[.csrfToken] = session.csrfToken
        let encoded = email.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? email
        return try await app.client.execute(
            uri: "/profile", method: .post, headers: headers,
            body: ByteBuffer(string: "display_name=Someone&email=\(encoded)"))
    }

    @Test("The profile form stores the address normalized")
    func profileStoresNormalized() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let response = try await updateProfile(app, session, email: " New.Address@Example.COM ")
            #expect(response.status == .ok)
            #expect(try await TestUser.find(session.userID, on: app.db)?.email == "new.address@example.com")
        }
    }

    @Test("The profile form refuses another account's address, in any case")
    func profileRefusesOthersAddress() async throws {
        try await withSessionApp { app in
            try await TestUser(displayName: "Grace", email: "Grace@Example.com").save(on: app.db)
            let session = try await app.storeSession(expiresIn: 3600)
            let before = try await TestUser.find(session.userID, on: app.db)?.email

            let response = try await updateProfile(app, session, email: "grace@example.com")
            #expect(response.status == .conflict)
            #expect(try await TestUser.find(session.userID, on: app.db)?.email == before)
        }
    }

    @Test("The profile form accepts the user's own address in another case")
    func profileAcceptsOwnAddress() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let user = try #require(try await TestUser.find(session.userID, on: app.db))
            user.email = "Mixed@Example.com"
            try await user.save(on: app.db)

            let response = try await updateProfile(app, session, email: "MIXED@example.com")
            #expect(response.status == .ok)
            #expect(try await TestUser.find(session.userID, on: app.db)?.email == "mixed@example.com")
        }
    }
}

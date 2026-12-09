import FluentKit
import Foundation
import HTTPTypes
import HummingbirdTesting
import NIOCore
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

/// Each passkey records its signature algorithm, and each session records
/// the algorithm that verified the sign-in it came from. The passkey's value
/// starts as what the registering browser declared; the session's is only
/// ever taken from a verified signature, which is why privileges go by it.
@Suite("Recorded passkey algorithms")
struct PasskeyAlgorithmRecordTests {

    // MARK: On the passkey

    @Test("A new passkey stores its algorithm")
    func registrationStoresAlgorithm() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let stored = try #require(try await app.storedCredential(for: authenticator))
            #expect(stored.coseAlgorithm == -7)
            #expect(stored.algorithm == .es256)
        }
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("An ML-DSA passkey stores ML-DSA, and its sign-in's session records it")
    func mlDSAIsRecorded() async throws {
        try await withPasskeyApp { app in
            let authenticator = try SoftwareAuthenticator.mlDSA65()
            try await app.register(authenticator, email: "ada@example.com")
            let stored = try #require(try await app.storedCredential(for: authenticator))
            #expect(stored.coseAlgorithm == -49)
            #expect(stored.algorithm == .mlDSA65)

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .ok)
            let sessions = try await AuthSession.query(on: app.db).sort(\.$createdAt).all()
            // The registration's session records none; the sign-in's records ML-DSA-65.
            let recorded = sessions.compactMap { $0.signInAlgorithm }
            #expect(recorded == [.mlDSA65])
            #expect(recorded.first?.isQuantumResistant == true)
        }
    }

    @Test("A passkey stored before the algorithm was recorded gets it at its next sign-in")
    func signInFillsInAlgorithm() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let before = try #require(try await app.storedCredential(for: authenticator))
            #expect(before.coseAlgorithm == nil)

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .ok)

            let after = try #require(try await app.storedCredential(for: authenticator))
            #expect(after.algorithm == .es256)
        }
    }

    @Test("A sign-in replaces a wrong stored algorithm with the verified one, on the passkey and the session")
    func signInCorrectsDeclaredAlgorithm() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            // The row claims ML-DSA-65; the key is ES256.
            let claimed = try #require(try await app.storedCredential(for: authenticator))
            claimed.coseAlgorithm = PasskeyAlgorithm.mlDSA65.rawValue
            try await claimed.save(on: app.db)

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .ok)

            let session = try #require(try await AuthSession.query(on: app.db).first())
            #expect(session.signInAlgorithm == .es256)
            let after = try #require(try await app.storedCredential(for: authenticator))
            #expect(after.algorithm == .es256)
        }
    }

    @Test("A stored number that is not a known algorithm reads as unknown")
    func unknownIdentifier() {
        let credential = PasskeyCredential(
            userID: UUID(), name: "Key", credentialID: "id", publicKey: "key", signCount: 0)
        credential.coseAlgorithm = -65535  // RS1, which is deliberately not a PasskeyAlgorithm
        #expect(credential.algorithm == nil)
        let session = AuthSession(userID: UUID(), token: "t", expiresAt: Date())
        session.coseAlgorithm = 12345
        #expect(session.signInAlgorithm == nil)
    }

    // MARK: On the session

    @Test("A sign-in's session records the algorithm; a registration's session records none")
    func sessionAlgorithm() async throws {
        let logs = LogCapture()
        try await withPasskeyApp(logs: logs) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let registered = try #require(try await AuthSession.query(on: app.db).first())
            #expect(registered.coseAlgorithm == nil)
            #expect(registered.signInAlgorithm == nil)

            let challenge = try await app.loginChallenge()
            _ = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            let sessions = try await AuthSession.query(on: app.db).all()
            let signedIn = try #require(sessions.first { $0.id != registered.id })
            #expect(signedIn.coseAlgorithm == -7)
            #expect(signedIn.signInAlgorithm == .es256)
        }
        let created = logs.entries("Session created")
        #expect(created.first { $0.metadata["cause"] == "sign-in" }?.metadata["algorithm"] == "ES256")
        #expect(created.first { $0.metadata["cause"] == "registration" }?.metadata["algorithm"] == nil)
    }

    // MARK: On the request context

    private func whoAmI(_ app: SessionTestApp, _ session: AuthSession, _ path: String = "/whoami") async throws -> TestResponse {
        try await app.client.execute(uri: path, method: .get, headers: app.cookieHeader(session.token))
    }

    private func contextAlgorithm(_ app: SessionTestApp, _ session: AuthSession) async throws -> String? {
        struct Body: Decodable { let signInAlgorithm: String }
        let response = try await whoAmI(app, session)
        return try JSONDecoder().decode(Body.self, from: Data(buffer: response.body)).signInAlgorithm
    }

    @Test("The request context carries the session's algorithm, and the derived contexts pass it on")
    func contextCarriesAlgorithm() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            session.coseAlgorithm = PasskeyAlgorithm.mlDSA65.rawValue
            try await session.save(on: app.db)
            let user = try #require(try await TestUser.find(session.userID, on: app.db))
            user.isAdmin = true
            try await user.save(on: app.db)

            let onContext = try await contextAlgorithm(app, session)
            #expect(onContext == "ML-DSA-65")
            let authenticated = try await whoAmI(app, session, "/whoami/authenticated")
            #expect(String(buffer: authenticated.body) == "ML-DSA-65")
            let admin = try await whoAmI(app, session, "/whoami/admin")
            #expect(String(buffer: admin.body) == "ML-DSA-65")
        }
    }

    @Test("A session with no recorded algorithm gives the context none")
    func contextWithoutAlgorithm() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let onContext = try await contextAlgorithm(app, session)
            #expect(onContext == "")
            let authenticated = try await whoAmI(app, session, "/whoami/authenticated")
            #expect(authenticated.status == .ok)
            #expect(String(buffer: authenticated.body) == "")
        }
    }

    @Test("A request with no session has no algorithm")
    func noSession() async throws {
        try await withSessionApp { app in
            struct Body: Decodable { let signInAlgorithm: String }
            let response = try await app.client.execute(uri: "/whoami", method: .get)
            let body = try JSONDecoder().decode(Body.self, from: Data(buffer: response.body))
            #expect(body.signInAlgorithm == "")
        }
    }

    // MARK: On the profile page

    @Test("The profile view model lists the user's passkeys with their algorithms, oldest first")
    func profileListsPasskeys() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            func store(_ name: String, algorithm: PasskeyAlgorithm?, userID: UUID) async throws {
                let credential = PasskeyCredential(
                    userID: userID, name: name, credentialID: UUID().uuidString, publicKey: "key", signCount: 0)
                credential.algorithm = algorithm
                try await credential.save(on: app.db)
            }
            try await store("Laptop", algorithm: .es256, userID: session.userID)
            try await store("Phone", algorithm: .mlDSA65, userID: session.userID)
            try await store("Old key", algorithm: nil, userID: session.userID)
            // Someone else's passkey is not listed.
            let other = try await app.storeSession(expiresIn: 3600)
            try await store("Not mine", algorithm: .es256, userID: other.userID)

            let response = try await whoAmI(app, session, "/profile")
            #expect(response.status == .ok)
            #expect(String(buffer: response.body) == "Laptop=ES256\nPhone=ML-DSA-65\nOld key=unknown")
        }
    }

    // MARK: Schema

    @Test("addAuthMigrations adds both algorithm columns")
    func migrationsAreRegistered() async throws {
        try await withPasskeyApp { app in
            let names = try await MigrationLog.query(on: app.db).all().map(\.name)
            #expect(names.contains { $0.hasSuffix("AddPasskeyCredentialAlgorithm") })
            #expect(names.contains { $0.hasSuffix("AddAuthSessionAlgorithm") })
        }
    }

    @Test("Every algorithm has a name")
    func names() {
        #expect(PasskeyAlgorithm.mlDSA65.name == "ML-DSA-65")
        #expect(PasskeyAlgorithm.mlDSA87.name == "ML-DSA-87")
        #expect(PasskeyAlgorithm.es256.name == "ES256")
        #expect(Set(PasskeyAlgorithm.allCases.map(\.name)).count == PasskeyAlgorithm.allCases.count)
    }
}

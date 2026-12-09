import FluentKit
import FluentSQL
import Foundation
import HTTPTypes
import HummingbirdTesting
import Logging
import NIOCore
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

@Suite("Auth logging")
struct AuthLoggingTests {

    // MARK: Session cookies

    @Test("A cookie with no session is logged with the method, route and request ID")
    func noMatchingSession() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            _ = try await app.post("/auth/begin-login", headers: app.cookieHeader("no-such-session"))
        }
        let entry = try #require(logs.entries("Session cookie ignored").first)
        #expect(logs.entries("Session cookie ignored").count == 1)
        #expect(entry.level == .notice)
        #expect(entry.metadata["reason"] == "no matching session")
        #expect(entry.metadata["method"] == "POST")
        #expect(entry.metadata["route"] == "/auth/begin-login")
        #expect(entry.metadata["hb.request.id"] != nil)
        #expect(!logs.everything.contains("no-such-session"))
    }

    @Test("An expired session's cookie is logged as expired, with whose it was")
    func expiredSession() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let session = try await app.storeSession(expiresIn: -60)
            _ = try await app.client.execute(uri: "/seen", method: .get, headers: app.cookieHeader(session.token))

            let entry = try #require(logs.entries("Session cookie ignored").first)
            #expect(entry.level == .notice)
            #expect(entry.metadata["reason"] == "session expired")
            #expect(entry.metadata["session"] == session.id?.uuidString)
            #expect(entry.metadata["user"] == session.userID.uuidString)
            #expect(!logs.everything.contains(session.token))
            #expect(!logs.everything.contains(session.csrfToken))
        }
    }

    @Test("A session whose user cannot be loaded is logged as a warning, and signs nobody in")
    func userCannotBeLoaded() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let session = try await app.storeSession(expiresIn: 3600)
            // The sessions table's foreign key would delete the session with
            // its user; reach the state a database without one could be in.
            let sql = try #require(app.db as? any SQLDatabase)
            try await sql.raw("PRAGMA foreign_keys = OFF").run()
            try await TestUser.find(session.userID, on: app.db)?.delete(on: app.db)
            let seen = try await app.client.execute(uri: "/seen", method: .get, headers: app.cookieHeader(session.token))
            #expect(try app.seen(seen) == .init(cookies: [], signedIn: false))

            let entry = try #require(logs.entries("Session cookie ignored").first)
            #expect(entry.level == .warning)
            #expect(entry.metadata["reason"] == "session's user cannot be loaded")
            #expect(entry.metadata["user"] == session.userID.uuidString)
            #expect(!logs.everything.contains(session.token))
        }
    }

    @Test("Extra session cookies beside a live one are logged, and a lone live cookie is not")
    func extraCookies() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let name = SessionConfiguration.cookieName
            let session = try await app.storeSession(expiresIn: 3600)

            _ = try await app.client.execute(uri: "/seen", method: .get, headers: app.cookieHeader(session.token))
            #expect(logs.entries.isEmpty)

            _ = try await app.client.execute(
                uri: "/seen", method: .get,
                headers: [.cookie: "\(name)=dead-one; \(name)=\(session.token); \(name)=dead-two"])
            let entry = try #require(logs.entries("Extra session cookies ignored").first)
            #expect(entry.level == .notice)
            #expect(entry.metadata["ignored"] == "2")
            #expect(entry.metadata["session"] == session.id?.uuidString)
            #expect(logs.entries("Session cookie ignored").isEmpty)
            #expect(!logs.everything.contains(session.token))
            #expect(!logs.everything.contains("dead-one"))
        }
    }

    @Test("The route is logged as its pattern, so a secret in the path stays out of the log")
    func routePatternNotPath() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            _ = try await app.client.execute(
                uri: "/secret/hunter2?also=hunter3", method: .get, headers: app.cookieHeader("no-such-session"))
        }
        let entry = try #require(logs.entries("Session cookie ignored").first)
        #expect(entry.metadata["route"] == "/secret/{value}")
        #expect(!logs.everything.contains("hunter"))
    }

    // MARK: CSRF

    @Test("A refused POST says whether the token was missing or wrong")
    func csrfRefusals() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let cookie = app.cookieHeader(session.token)

            _ = try await app.post("/auth/begin-login", headers: cookie)
            var wrong = cookie
            wrong[.csrfToken] = "not-the-token"
            _ = try await app.post("/seen", headers: wrong)

            let entries = logs.entries("CSRF check failed")
            try #require(entries.count == 2)
            #expect(entries.allSatisfy { $0.level == .warning })
            #expect(entries.allSatisfy { $0.metadata["user"] == session.userID.uuidString })
            #expect(entries[0].metadata["reason"] == "token missing")
            #expect(entries[0].metadata["route"] == "/auth/begin-login")
            #expect(entries[1].metadata["reason"] == "token does not match the session's")
            #expect(entries[1].metadata["route"] == "/seen")
            #expect(!logs.everything.contains(session.token))
            #expect(!logs.everything.contains(session.csrfToken))
            #expect(!logs.everything.contains("not-the-token"))

            // A POST that passes is not logged.
            var right = cookie
            right[.csrfToken] = session.csrfToken
            _ = try await app.post("/seen", headers: right)
            #expect(logs.entries("CSRF check failed").count == 2)
        }
    }

    @Test("A refusal with no session loaded says so, which points at the middleware order")
    func csrfWithoutSession() async throws {
        let logs = LogCapture()
        try await withSessionApp(sessionMiddleware: false, logs: logs) { app in
            let session = try await app.storeSession(expiresIn: 3600)
            _ = try await app.post("/seen", headers: app.cookieHeader(session.token))

            let entry = try #require(logs.entries("CSRF check failed").first)
            #expect(entry.metadata["reason"] == "the request has a session cookie but no session was loaded for it")
            #expect(!logs.everything.contains(session.token))
        }
    }

    // MARK: Session lifecycle

    @Test("A sign-in logs the session it creates and the one it replaces; logout logs the deletion")
    func sessionLifecycle() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let passkeys = PasskeyTestApp(client: app.client, db: app.db, logger: app.logger)
            let authenticator = SoftwareAuthenticator()
            try await passkeys.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let passkeyUser = try #require(try await passkeys.storedCredential(for: authenticator)).userID
            let old = try await app.storeSession(expiresIn: 3600)

            var headers = app.cookieHeader(old.token)
            headers[.csrfToken] = old.csrfToken
            let begin = try await app.post("/auth/begin-login", headers: headers)
            struct Body: Decodable { let challengeBase64: String }
            let challenge = [UInt8](
                try decodeBase64URL(try JSONDecoder().decode(Body.self, from: Data(buffer: begin.body)).challengeBase64))
            let finish = try await app.post(
                "/auth/finish-login", headers: headers,
                json: [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialJSON": try authenticator.assertionCredentialJSON(challenge: challenge),
                ])
            try #require(finish.status == .ok)
            let new = try #require(try await AuthSession.query(on: app.db).first())

            let created = try #require(logs.entries("Session created").first)
            #expect(created.level == .notice)
            #expect(created.metadata["cause"] == "sign-in")
            #expect(created.metadata["user"] == passkeyUser.uuidString)
            #expect(created.metadata["session"] == new.id?.uuidString)

            let replaced = try #require(logs.entries("Session deleted").first)
            #expect(replaced.metadata["cause"] == "replaced by a new sign-in")
            #expect(replaced.metadata["user"] == old.userID.uuidString)
            #expect(replaced.metadata["session"] == old.id?.uuidString)

            var signedIn = app.cookieHeader(new.token)
            signedIn[.csrfToken] = new.csrfToken
            let logout = try await app.post("/auth/logout", headers: signedIn)
            #expect(logout.status != .forbidden)
            let deleted = try #require(logs.entries("Session deleted").last)
            #expect(logs.entries("Session deleted").count == 2)
            #expect(deleted.metadata["cause"] == "logout")
            #expect(deleted.metadata["user"] == passkeyUser.uuidString)
            #expect(deleted.metadata["route"] == "/auth/logout")
            #expect(try await AuthSession.query(on: app.db).count() == 0)

            for secret in [old.token, old.csrfToken, new.token, new.csrfToken] {
                #expect(!logs.everything.contains(secret))
            }
        }
    }

    @Test("Expiry cleanup logs how many sessions it deleted, and nothing when there were none")
    func expiryCleanup() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            _ = try await app.storeSession(expiresIn: -60)
            _ = try await app.storeSession(expiresIn: -120)
            let live = try await app.storeSession(expiresIn: 3600)

            try await AuthSession.cleanupExpired(on: app.db, logger: app.logger)
            try await AuthSession.cleanupExpired(on: app.db, logger: app.logger)

            let entries = logs.entries("Expired sessions deleted")
            try #require(entries.count == 1)
            #expect(entries[0].metadata["sessions"] == "2")
            #expect(try await AuthSession.query(on: app.db).all().map(\.token) == [live.token])
        }
    }
}

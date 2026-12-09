import FluentKit
import Foundation
import HTTPTypes
import HummingbirdTesting
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

/// A masquerade lasts only while its target exists and the admin who started
/// it is still an admin. When either stops being true, `SessionMiddleware`
/// ends the masquerade and the request carries on as the session's owner,
/// who stays signed in.
@Suite("Masquerades that cannot continue")
struct MasqueradeEndTests {
    struct WhoAmI: Decodable, Equatable {
        let user: String
        let masqueradingAs: String
        let realUser: String
        let csrfToken: String
    }

    /// An admin's session masquerading as `target`.
    private func masquerade(
        _ app: SessionTestApp, as target: UUID?, realUser: Bool = true, admin isAdmin: Bool = true
    ) async throws -> (session: AuthSession, admin: UUID) {
        let session = try await app.storeSession(expiresIn: 3600)
        let admin = try #require(try await TestUser.find(session.userID, on: app.db))
        admin.isAdmin = isAdmin
        try await admin.save(on: app.db)
        session.masqueradeUserID = target
        session.realUserID = realUser ? session.userID : nil
        try await session.save(on: app.db)
        return (session, session.userID)
    }

    private func user(_ app: SessionTestApp, named name: String) async throws -> UUID {
        let user = TestUser(displayName: name, email: "\(UUID().uuidString)@example.com")
        try await user.save(on: app.db)
        return try user.requireID()
    }

    private func whoAmI(_ app: SessionTestApp, _ session: AuthSession) async throws -> WhoAmI {
        let response = try await app.client.execute(
            uri: "/whoami", method: .get, headers: app.cookieHeader(session.token))
        return try JSONDecoder().decode(WhoAmI.self, from: Data(buffer: response.body))
    }

    @Test("A masquerade whose target and admin are both in order carries on")
    func intactMasquerade() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let target = try await user(app, named: "Target")
            let (session, admin) = try await masquerade(app, as: target)

            let who = try await whoAmI(app, session)
            #expect(who.user == target.uuidString)
            #expect(who.masqueradingAs == "Target")
            #expect(who.realUser == admin.uuidString)

            let stored = try #require(try await AuthSession.find(session.id, on: app.db))
            #expect(stored.masqueradeUserID == target)
            #expect(stored.realUserID == admin)
        }
        #expect(logs.entries("Masquerade ended").isEmpty)
    }

    @Test("When the target no longer exists, the masquerade ends and the admin stays signed in")
    func targetGone() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let missing = UUID()
            let (session, admin) = try await masquerade(app, as: missing)

            let who = try await whoAmI(app, session)
            #expect(who.user == admin.uuidString)
            #expect(who.masqueradingAs == "")
            #expect(who.realUser == "")
            #expect(who.csrfToken == session.csrfToken)

            // The session is the admin's again, for this request and later ones.
            let stored = try #require(try await AuthSession.find(session.id, on: app.db))
            #expect(stored.masqueradeUserID == nil)
            #expect(stored.realUserID == nil)

            // The cookie still works, and a POST with the session's token is accepted.
            var headers = app.cookieHeader(session.token)
            headers[.csrfToken] = session.csrfToken
            let post = try await app.client.execute(uri: "/seen", method: .post, headers: headers)
            #expect(post.status == .ok)
            #expect(try app.seen(post).signedIn)

            let entries = logs.entries("Masquerade ended")
            #expect(entries.count == 1)
            let entry = try #require(entries.first)
            #expect(entry.level == .warning)
            #expect(entry.metadata["reason"] == "target user no longer exists")
            #expect(entry.metadata["user"] == admin.uuidString)
            #expect(entry.metadata["target"] == missing.uuidString)
            #expect(entry.metadata["session"] == session.id?.uuidString)
            #expect(logs.entries("Session cookie ignored").isEmpty)
            #expect(!logs.everything.contains(session.token))
            #expect(!logs.everything.contains(session.csrfToken))
        }
    }

    @Test("When the admin is no longer an admin, the masquerade ends and they are themselves again")
    func adminDemoted() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let target = try await user(app, named: "Target")
            let (session, admin) = try await masquerade(app, as: target, admin: false)

            let who = try await whoAmI(app, session)
            #expect(who.user == admin.uuidString)
            #expect(who.masqueradingAs == "")
            #expect(who.realUser == "")

            let stored = try #require(try await AuthSession.find(session.id, on: app.db))
            #expect(stored.masqueradeUserID == nil)
            #expect(stored.realUserID == nil)
            #expect(logs.entries("Masquerade ended").first?.metadata["reason"] == "real user is no longer an admin")
            #expect(logs.entries("Masquerade ended").first?.metadata["target"] == target.uuidString)
        }
    }

    @Test("When the real user no longer exists, the log says so")
    func realUserGone() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let target = try await user(app, named: "Target")
            let (session, _) = try await masquerade(app, as: target)
            // A real user other than the session's owner, since deleted.
            session.realUserID = UUID()
            try await session.save(on: app.db)

            _ = try await whoAmI(app, session)
            #expect(logs.entries("Masquerade ended").first?.metadata["reason"] == "real user no longer exists")
        }
    }

    @Test("A session with a masquerade target but no real user is not allowed to act as the target")
    func noRealUser() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let target = try await user(app, named: "Target")
            let (session, owner) = try await masquerade(app, as: target, realUser: false)

            let who = try await whoAmI(app, session)
            #expect(who.user == owner.uuidString)
            #expect(who.masqueradingAs == "")

            let stored = try #require(try await AuthSession.find(session.id, on: app.db))
            #expect(stored.masqueradeUserID == nil)
            #expect(logs.entries("Masquerade ended").first?.metadata["reason"] == "session has no real user")
        }
    }

    @Test("An ordinary session is untouched")
    func noMasquerade() async throws {
        let logs = LogCapture()
        try await withSessionApp(logs: logs) { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let who = try await whoAmI(app, session)
            #expect(who.user == session.userID.uuidString)
            #expect(who.masqueradingAs == "")
            #expect(who.csrfToken == session.csrfToken)
        }
        #expect(logs.entries("Masquerade ended").isEmpty)
    }
}

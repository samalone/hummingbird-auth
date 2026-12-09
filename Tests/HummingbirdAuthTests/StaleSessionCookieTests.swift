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

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

// MARK: - Test harness

/// An app set up the way the consuming apps set theirs up: `SessionMiddleware`
/// then `CSRFMiddleware` on the whole router, with the passkey routes under
/// them.
struct StaleCookieTestApp: Sendable {
    let client: any TestClientProtocol
    let db: any Database
    let logger: Logger

    /// What `POST /seen` and `GET /seen` report about the request that
    /// reached the handler.
    struct Seen: Decodable, Equatable {
        /// The names of the cookies the handler could read.
        let cookies: [String]
        let signedIn: Bool
    }

    func cookieHeader(_ token: String) -> HTTPFields {
        [.cookie: "\(SessionConfiguration.cookieName)=\(token)"]
    }

    func post(_ path: String, headers: HTTPFields = [:], json: [String: String] = [:]) async throws -> TestResponse {
        var headers = headers
        headers[.contentType] = "application/json"
        return try await client.execute(
            uri: path, method: .post, headers: headers, body: ByteBuffer(bytes: try JSONEncoder().encode(json)))
    }

    func seen(_ response: TestResponse) throws -> Seen {
        try JSONDecoder().decode(Seen.self, from: Data(buffer: response.body))
    }

    /// Store a session and return its cookie token.
    func storeSession(expiresIn: TimeInterval) async throws -> AuthSession {
        let user = TestUser(displayName: "Session", email: "\(UUID().uuidString)@example.com")
        try await user.save(on: db)
        let session = AuthSession(
            userID: try user.requireID(), token: UUID().uuidString, expiresAt: Date().addingTimeInterval(expiresIn))
        try await session.save(on: db)
        return session
    }
}

/// The `Set-Cookie` values in a response that are for the session cookie.
private func sessionSetCookies(_ response: TestResponse) -> [String] {
    response.headers[values: .setCookie].filter { $0.hasPrefix("\(SessionConfiguration.cookieName)=") }
}

/// Whether a response tells the browser to drop the session cookie.
private func expiresSessionCookie(_ response: TestResponse) -> Bool {
    let cookies = sessionSetCookies(response)
    return cookies.count == 1 && cookies[0].contains("Max-Age=0")
}

/// - Parameter sessionMiddleware: Pass `false` to leave `SessionMiddleware`
///   out, as an app that installed the two in the wrong order effectively
///   does.
private func withStaleCookieApp(
    sessionMiddleware: Bool = true,
    _ testBody: @Sendable (StaleCookieTestApp) async throws -> Void
) async throws {
    var mutableLogger = Logger(label: "hb-auth-stale-cookie-tests")
    mutableLogger.logLevel = .critical
    let logger = mutableLogger

    let fluent = Fluent(logger: logger)
    fluent.databases.use(.sqlite(.memory), as: .sqlite)
    await fluent.migrations.add(CreateTestUsers())
    await addAuthMigrations(to: fluent, userTable: TestUser.schema)
    try await fluent.migrate()
    let db = fluent.db()

    let config = AuthConfiguration<TestUser>(
        passkey: PasskeyTestApp.passkeyConfiguration,
        invitations: InvitationConfiguration()
    )

    let router = Router(context: TestContext.self)
    if sessionMiddleware {
        router.add(middleware: SessionMiddleware<TestContext>(db: db, config: config.session))
    }
    router.add(middleware: CSRFMiddleware<TestContext>())
    installAuthRoutes(on: router, db: db, config: config, logger: logger)

    let report: @Sendable (Request, TestContext) throws -> Response = { request, context in
        let names = request.headers[values: .cookie]
            .flatMap { $0.split(separator: ";") }
            .map { String($0.drop(while: \.isWhitespace).prefix { $0 != "=" }) }
        let body = try JSONSerialization.data(withJSONObject: ["cookies": names, "signedIn": context.user != nil])
        return Response(status: .ok, body: .init(byteBuffer: ByteBuffer(bytes: body)))
    }
    router.get("/seen") { request, context in try report(request, context) }
    router.post("/seen") { request, context in try report(request, context) }
    router.post("/refuse") { _, _ -> Response in throw HTTPError(.conflict, message: "No") }

    var app = Application(
        router: router,
        configuration: .init(address: .hostname("127.0.0.1", port: 0)),
        logger: logger
    )
    app.addServices(fluent)

    do {
        try await app.test(.router) { client in
            try await testBody(StaleCookieTestApp(client: client, db: db, logger: logger))
        }
    } catch {
        try? await fluent.shutdown()
        throw error
    }
    try await fluent.shutdown()
}

// MARK: - Tests

@Suite("A session cookie with no live session")
struct StaleSessionCookieTests {

    @Test("It does not block sign-in")
    func signInIsNotBlocked() async throws {
        try await withStaleCookieApp { app in
            let response = try await app.post("/auth/begin-login", headers: app.cookieHeader("no-such-session"))
            #expect(response.status == .ok)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 1)
        }
    }

    @Test("It does not block registration")
    func registrationIsNotBlocked() async throws {
        try await withStaleCookieApp { app in
            let invitation = try await InvitationService(db: app.db, logger: app.logger).createInvitation()
            let response = try await app.post(
                "/auth/begin-registration",
                headers: app.cookieHeader("no-such-session"),
                json: ["email": "ada@example.com", "displayName": "Ada", "invitationToken": invitation.token])
            #expect(response.status == .ok)
        }
    }

    @Test("An expired session's cookie does not block sign-in either")
    func expiredSessionIsNotBlocked() async throws {
        try await withStaleCookieApp { app in
            let session = try await app.storeSession(expiresIn: -60)
            let response = try await app.post("/auth/begin-login", headers: app.cookieHeader(session.token))
            #expect(response.status == .ok)
            #expect(expiresSessionCookie(response))
        }
    }

    @Test("A whole sign-in works, and its new session cookie is the only one set")
    func signInKeepsItsNewCookie() async throws {
        try await withStaleCookieApp { app in
            let passkeys = PasskeyTestApp(client: app.client, db: app.db, logger: app.logger)
            let authenticator = SoftwareAuthenticator()
            try await passkeys.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let stale = app.cookieHeader("no-such-session")

            let begin = try await app.post("/auth/begin-login", headers: stale)
            try #require(begin.status == .ok)
            struct Body: Decodable { let challengeBase64: String }
            let challenge = [UInt8](
                try decodeBase64URL(try JSONDecoder().decode(Body.self, from: Data(buffer: begin.body)).challengeBase64))

            let finish = try await app.post(
                "/auth/finish-login",
                headers: stale,
                json: [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialJSON": try authenticator.assertionCredentialJSON(challenge: challenge),
                ])
            #expect(finish.status == .ok)

            // The stale cookie must not be expired here: that would also
            // remove the cookie this response has just set.
            let cookies = sessionSetCookies(finish)
            try #require(cookies.count == 1)
            #expect(!cookies[0].contains("Max-Age=0"))
            let session = try #require(try await AuthSession.query(on: app.db).first())
            #expect(cookies[0].hasPrefix("\(SessionConfiguration.cookieName)=\(session.token);"))
        }
    }

    @Test("The response tells the browser to drop it", arguments: [HTTPRequest.Method.get, .post])
    func cookieIsExpired(method: HTTPRequest.Method) async throws {
        try await withStaleCookieApp { app in
            let response = try await app.client.execute(
                uri: "/seen", method: method, headers: app.cookieHeader("no-such-session"))
            #expect(response.status == .ok)
            #expect(expiresSessionCookie(response))
        }
    }

    @Test("An error response tells the browser to drop it too")
    func cookieIsExpiredOnError() async throws {
        try await withStaleCookieApp { app in
            let response = try await app.post("/refuse", headers: app.cookieHeader("no-such-session"))
            #expect(response.status == .conflict)
            #expect(expiresSessionCookie(response))
        }
    }

    @Test("Handlers do not see it, and still see the request's other cookies")
    func handlersDoNotSeeIt() async throws {
        try await withStaleCookieApp { app in
            let name = SessionConfiguration.cookieName
            let response = try await app.client.execute(
                uri: "/seen", method: .post,
                headers: [.cookie: "theme=dark; \(name)=no-such-session; lang=en"])
            #expect(try app.seen(response) == .init(cookies: ["theme", "lang"], signedIn: false))

            let alone = try await app.client.execute(
                uri: "/seen", method: .post, headers: app.cookieHeader("no-such-session"))
            #expect(try app.seen(alone) == .init(cookies: [], signedIn: false))
        }
    }

    @Test("A cookie whose name only starts with the session cookie's name is left alone")
    func similarNamesAreKept() async throws {
        try await withStaleCookieApp { app in
            let name = SessionConfiguration.cookieName
            let response = try await app.client.execute(
                uri: "/seen", method: .post,
                headers: [.cookie: "\(name)-extra=1; \(name)=no-such-session"])
            #expect(try app.seen(response) == .init(cookies: ["\(name)-extra"], signedIn: false))
        }
    }
}

@Suite("A session cookie with a live session")
struct LiveSessionCookieTests {

    @Test("It is passed on untouched and is not expired")
    func cookieIsKept() async throws {
        try await withStaleCookieApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let response = try await app.client.execute(
                uri: "/seen", method: .get, headers: app.cookieHeader(session.token))
            #expect(try app.seen(response) == .init(cookies: [SessionConfiguration.cookieName], signedIn: true))
            #expect(sessionSetCookies(response).isEmpty)
        }
    }

    @Test("A POST without its CSRF token is still refused")
    func csrfIsStillEnforced() async throws {
        try await withStaleCookieApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let refused = try await app.post("/seen", headers: app.cookieHeader(session.token))
            #expect(refused.status == .forbidden)
            #expect(sessionSetCookies(refused).isEmpty)

            var headers = app.cookieHeader(session.token)
            headers[.csrfToken] = session.csrfToken
            let allowed = try await app.post("/seen", headers: headers)
            #expect(allowed.status == .ok)
        }
    }
}

@Suite("CSRFMiddleware without SessionMiddleware before it")
struct CSRFWithoutSessionMiddlewareTests {

    /// The stale-cookie fix lives in `SessionMiddleware` so that this stays
    /// true: an app that installs the two in the wrong order gets refusals,
    /// not a CSRF check that has silently switched itself off.
    @Test("A POST carrying a session cookie is refused")
    func failsClosed() async throws {
        try await withStaleCookieApp(sessionMiddleware: false) { app in
            let session = try await app.storeSession(expiresIn: 3600)
            for token in [session.token, "no-such-session"] {
                let response = try await app.post("/seen", headers: app.cookieHeader(token))
                #expect(response.status == .forbidden, "cookie \(token)")
            }
        }
    }
}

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
struct SessionTestApp: Sendable {
    let client: any TestClientProtocol
    let db: any Database
    let logger: Logger

    /// What `POST /seen` and `GET /seen` report about the request that
    /// reached the handler.
    struct Seen: Decodable, Equatable {
        /// The names of the cookies the handler could read.
        let cookies: [String]
        /// The values of the session cookies among them.
        let sessionTokens: [String]
        let signedIn: Bool

        init(cookies: [String], sessionTokens: [String] = [], signedIn: Bool) {
            self.cookies = cookies
            self.sessionTokens = sessionTokens
            self.signedIn = signedIn
        }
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

    /// Store a session for a new user and return it.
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
func sessionSetCookies(_ response: TestResponse) -> [String] {
    response.headers[values: .setCookie].filter { $0.hasPrefix("\(SessionConfiguration.cookieName)=") }
}

/// - Parameters:
///   - sessionMiddleware: Pass `false` to leave `SessionMiddleware` out, as
///     an app that installed the two in the wrong order effectively does.
///   - logs: If given, everything the app logs at notice level or above is
///     recorded there.
///   - onUserLoggedIn: The app's sign-in callback.
func withSessionApp(
    sessionMiddleware: Bool = true,
    logs: LogCapture? = nil,
    onUserLoggedIn: (@Sendable (TestUser) async throws -> Void)? = nil,
    _ testBody: @Sendable (SessionTestApp) async throws -> Void
) async throws {
    var mutableLogger = Logger(label: "hb-auth-session-tests")
    mutableLogger.logLevel = .critical
    if let logs {
        mutableLogger = Logger(label: "hb-auth-session-tests") { _ in CapturingLogHandler(capture: logs) }
        mutableLogger.logLevel = .notice
    }
    let logger = mutableLogger

    let fluent = Fluent(logger: logger)
    fluent.databases.use(.sqlite(.memory), as: .sqlite)
    await fluent.migrations.add(CreateTestUsers())
    await addAuthMigrations(to: fluent, userTable: TestUser.schema)
    try await fluent.migrate()
    let db = fluent.db()

    let config = AuthConfiguration<TestUser>(
        passkey: PasskeyTestApp.passkeyConfiguration,
        invitations: InvitationConfiguration(),
        callbacks: AuthCallbacks(onUserLoggedIn: onUserLoggedIn)
    )

    let router = Router(context: TestContext.self)
    if sessionMiddleware {
        router.add(middleware: SessionMiddleware<TestContext>(db: db, config: config.session))
    }
    router.add(middleware: CSRFMiddleware<TestContext>())
    installAuthRoutes(on: router, db: db, config: config, logger: logger)

    let report: @Sendable (Request, TestContext) throws -> Response = { request, context in
        let pairs = request.headers[values: .cookie]
            .flatMap { $0.split(separator: ";") }
            .map { $0.drop(while: \.isWhitespace).split(separator: "=", maxSplits: 1).map(String.init) }
        let body = try JSONSerialization.data(withJSONObject: [
            "cookies": pairs.map { $0[0] },
            "sessionTokens": pairs.filter { $0[0] == SessionConfiguration.cookieName }.map { $0.count > 1 ? $0[1] : "" },
            "signedIn": context.user != nil,
        ])
        return Response(status: .ok, body: .init(byteBuffer: ByteBuffer(bytes: body)))
    }
    router.get("/seen") { request, context in try report(request, context) }
    router.post("/seen") { request, context in try report(request, context) }
    router.post("/refuse") { _, _ -> Response in throw HTTPError(.conflict, message: "No") }
    router.get("/secret/:value") { request, context in try report(request, context) }
    router.get("/whoami") { _, context -> Response in
        let body = try JSONSerialization.data(withJSONObject: [
            "user": context.user?.id?.uuidString ?? "",
            "masqueradingAs": context.masqueradingAs ?? "",
            "realUser": context.realUserID?.uuidString ?? "",
            "csrfToken": context.csrfToken ?? "",
            "signInAlgorithm": context.signInAlgorithm?.name ?? "",
        ])
        return Response(status: .ok, body: .init(byteBuffer: ByteBuffer(bytes: body)))
    }
    // The same question asked of the contexts the library derives.
    router.group(context: AuthenticatedContext<TestContext>.self).get("/whoami/authenticated") { _, context -> Response in
        Response(status: .ok, body: .init(byteBuffer: ByteBuffer(string: context.signInAlgorithm?.name ?? "")))
    }
    router.group(context: AdminContext<TestContext>.self).get("/whoami/admin") { _, context -> Response in
        Response(status: .ok, body: .init(byteBuffer: ByteBuffer(string: context.signInAlgorithm?.name ?? "")))
    }
    installProfileRoutes(on: router.group(context: AuthenticatedContext<TestContext>.self), db: db) { model, _ in
        // One line per passkey: name, then algorithm.
        model.passkeys.map { "\($0.name)=\($0.algorithm?.name ?? "unknown")" }.joined(separator: "\n")
    }

    var app = Application(
        router: router,
        configuration: .init(address: .hostname("127.0.0.1", port: 0)),
        logger: logger
    )
    app.addServices(fluent)

    do {
        try await app.test(.router) { client in
            try await testBody(SessionTestApp(client: client, db: db, logger: logger))
        }
    } catch {
        try? await fluent.shutdown()
        throw error
    }
    try await fluent.shutdown()
}

// MARK: - Log capture

/// Records what an app logs, so tests can check both what is said and what
/// is kept out.
final class LogCapture: @unchecked Sendable {
    struct Entry: Sendable {
        let level: Logger.Level
        let message: String
        let metadata: [String: String]
    }

    private let lock = NSLock()
    private var stored: [Entry] = []

    func append(_ entry: Entry) {
        lock.withLock { stored.append(entry) }
    }

    var entries: [Entry] { lock.withLock { stored } }

    func entries(_ message: String) -> [Entry] { entries.filter { $0.message == message } }

    /// Everything logged, as one string, for checking that a secret is not
    /// in it anywhere.
    var everything: String {
        entries.map { "\($0.message) \($0.metadata.sorted { $0.key < $1.key })" }.joined(separator: "\n")
    }
}

struct CapturingLogHandler: LogHandler {
    let capture: LogCapture
    var metadata: Logger.Metadata = [:]
    var logLevel: Logger.Level = .trace

    subscript(metadataKey key: String) -> Logger.Metadata.Value? {
        get { metadata[key] }
        set { metadata[key] = newValue }
    }

    func log(event: LogEvent) {
        let merged = self.metadata.merging(event.metadata ?? [:]) { _, new in new }
        capture.append(.init(level: event.level, message: "\(event.message)", metadata: merged.mapValues { "\($0)" }))
    }
}

// MARK: - Tests

@Suite("A session cookie with no live session")
struct StaleSessionCookieTests {

    @Test("It does not block sign-in")
    func signInIsNotBlocked() async throws {
        try await withSessionApp { app in
            let response = try await app.post("/auth/begin-login", headers: app.cookieHeader("no-such-session"))
            #expect(response.status == .ok)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 1)
        }
    }

    @Test("It does not block registration")
    func registrationIsNotBlocked() async throws {
        try await withSessionApp { app in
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
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: -60)
            let response = try await app.post("/auth/begin-login", headers: app.cookieHeader(session.token))
            #expect(response.status == .ok)
        }
    }

    @Test("A whole sign-in works, and its new session cookie is the only one set")
    func signInKeepsItsNewCookie() async throws {
        try await withSessionApp { app in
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

            let cookies = sessionSetCookies(finish)
            try #require(cookies.count == 1)
            #expect(!cookies[0].contains("Max-Age=0"))
            let session = try #require(try await AuthSession.query(on: app.db).first())
            #expect(cookies[0].hasPrefix("\(SessionConfiguration.cookieName)=\(session.token);"))
        }
    }

    /// Expiring it would be tidier, but a cookie is expired by name and
    /// path, so a slow response could remove the cookie a sign-in has set in
    /// the meantime.
    @Test("The response leaves the browser's cookie alone", arguments: [HTTPRequest.Method.get, .post])
    func cookieIsNotExpired(method: HTTPRequest.Method) async throws {
        try await withSessionApp { app in
            let response = try await app.client.execute(
                uri: "/seen", method: method, headers: app.cookieHeader("no-such-session"))
            #expect(response.status == .ok)
            #expect(sessionSetCookies(response).isEmpty)

            let refused = try await app.post("/refuse", headers: app.cookieHeader("no-such-session"))
            #expect(refused.status == .conflict)
            #expect(sessionSetCookies(refused).isEmpty)
        }
    }

    @Test("Handlers do not see it, and still see the request's other cookies")
    func handlersDoNotSeeIt() async throws {
        try await withSessionApp { app in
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

    @Test("It is removed when it arrives in a Cookie header of its own")
    func separateCookieHeaders() async throws {
        try await withSessionApp { app in
            var headers: HTTPFields = [.cookie: "theme=dark"]
            headers.append(HTTPField(name: .cookie, value: "\(SessionConfiguration.cookieName)=no-such-session"))
            let response = try await app.client.execute(uri: "/seen", method: .post, headers: headers)
            #expect(try app.seen(response) == .init(cookies: ["theme"], signedIn: false))
        }
    }

    @Test("A cookie whose name only starts with the session cookie's name is left alone")
    func similarNamesAreKept() async throws {
        try await withSessionApp { app in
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
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let response = try await app.client.execute(
                uri: "/seen", method: .get, headers: app.cookieHeader(session.token))
            #expect(
                try app.seen(response)
                    == .init(cookies: [SessionConfiguration.cookieName], sessionTokens: [session.token], signedIn: true))
            #expect(sessionSetCookies(response).isEmpty)
        }
    }

    /// A browser sends two session cookies after the cookie path changes:
    /// the old path's and the new path's.
    @Test(
        "It is the one used when a dead cookie arrives with it, in either order",
        arguments: [true, false])
    func deadCookieDoesNotHideIt(deadFirst: Bool) async throws {
        try await withSessionApp { app in
            let name = SessionConfiguration.cookieName
            let session = try await app.storeSession(expiresIn: 3600)
            let pairs = ["\(name)=no-such-session", "\(name)=\(session.token)"]
            let cookie = (deadFirst ? pairs : pairs.reversed()).joined(separator: "; ")

            let response = try await app.client.execute(
                uri: "/seen", method: .get, headers: [.cookie: "theme=dark; \(cookie)"])
            #expect(
                try app.seen(response) == .init(cookies: ["theme", name], sessionTokens: [session.token], signedIn: true))

            // CSRF is enforced against the live session, not skipped.
            let refused = try await app.post("/seen", headers: [.cookie: cookie])
            #expect(refused.status == .forbidden)
            let allowed = try await app.post("/seen", headers: [.cookie: cookie, .csrfToken: session.csrfToken])
            #expect(allowed.status == .ok)
        }
    }

    @Test("The first of two live sessions is the one used")
    func firstLiveSessionWins() async throws {
        try await withSessionApp { app in
            let name = SessionConfiguration.cookieName
            let first = try await app.storeSession(expiresIn: 3600)
            let second = try await app.storeSession(expiresIn: 3600)
            let cookie = "\(name)=\(first.token); \(name)=\(second.token)"

            let response = try await app.client.execute(uri: "/seen", method: .get, headers: [.cookie: cookie])
            #expect(try app.seen(response) == .init(cookies: [name], sessionTokens: [first.token], signedIn: true))

            let wrongToken = try await app.post("/seen", headers: [.cookie: cookie, .csrfToken: second.csrfToken])
            #expect(wrongToken.status == .forbidden)
            let rightToken = try await app.post("/seen", headers: [.cookie: cookie, .csrfToken: first.csrfToken])
            #expect(rightToken.status == .ok)
        }
    }

    @Test("A POST without its CSRF token is still refused")
    func csrfIsStillEnforced() async throws {
        try await withSessionApp { app in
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
        try await withSessionApp(sessionMiddleware: false) { app in
            let session = try await app.storeSession(expiresIn: 3600)
            for token in [session.token, "no-such-session"] {
                let response = try await app.post("/seen", headers: app.cookieHeader(token))
                #expect(response.status == .forbidden, "cookie \(token)")
            }
        }
    }
}

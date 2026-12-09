import Foundation
import Hummingbird
import HummingbirdTesting
import NIOCore
import Plot
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore
@testable import HummingbirdAuthViews

/// Where a sign-in sends the browser: the page's return URL when it names a
/// safe one, otherwise the app's `postLoginRedirect` (hummingbird-auth-572).
@Suite("Sign-in redirect")
struct LoginRedirectTests {

    /// Sign in with the given return URL and expect the response to send
    /// the browser to `expected`. The app's postLoginRedirect answers
    /// "/admin/blocklist".
    private func expectRedirect(returnURL: String?, to expected: String) async throws {
        struct Body: Decodable { let redirectTo: String }
        try await withPasskeyApp(postLoginRedirect: { _ in "/admin/blocklist" }) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge),
                returnURL: returnURL)
            try #require(response.status == .ok)
            let body = try JSONDecoder().decode(Body.self, from: Data(buffer: response.body))
            #expect(body.redirectTo == expected)
        }
    }

    @Test("Without a return URL, sign-in goes where postLoginRedirect says")
    func noReturnURL() async throws {
        try await expectRedirect(returnURL: nil, to: "/admin/blocklist")
        try await expectRedirect(returnURL: "", to: "/admin/blocklist")
    }

    @Test("A safe return URL wins over postLoginRedirect")
    func safeReturnURL() async throws {
        try await expectRedirect(returnURL: "/projects/42?tab=notes", to: "/projects/42?tab=notes")
    }

    @Test("A return URL a browser would read as another site falls back to postLoginRedirect")
    func unsafeReturnURL() async throws {
        try await expectRedirect(returnURL: "/\t/evil.example", to: "/admin/blocklist")
    }

    @Test(
        "validateReturnURL refuses anything a browser could read as another site",
        arguments: [
            "https://evil.example/", "//evil.example", "/\\evil.example", "evil.example",
            "/\t/evil.example", "/\n/evil.example", "/\r/evil.example", "/\r\n/evil.example",
            "/ /evil.example", "/\u{0B}/evil.example", "/\u{00A0}/evil.example", "/\u{7F}/x", "",
        ])
    func refuses(_ url: String) {
        #expect(validateReturnURL(url) == nil)
    }

    @Test("validateReturnURL keeps an ordinary local path, query and fragment")
    func keeps() {
        #expect(validateReturnURL("/") == "/")
        #expect(validateReturnURL("/a/b?c=d%20e#f") == "/a/b?c=d%20e#f")
    }

    @Test("LoginView leaves the return field empty when it is given no return URL")
    func loginViewDefault() {
        let html = LoginView().render()
        // Plot leaves an empty value out, and the script then reads "".
        let input = html.range(of: #"<input[^>]*id="auth-return-url"[^>]*>"#, options: .regularExpression).map { String(html[$0]) }
        #expect(input == #"<input type="hidden" id="auth-return-url"/>"#)
        let given = LoginView(returnURL: "/projects").render()
        #expect(given.contains(#"id="auth-return-url" value="/projects""#))
    }

    // MARK: Signed-out redirect to the login page (hummingbird-auth-0vc)

    static let authorizeURI =
        "/oauth/authorize?response_type=code&client_id=abc%20d&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&state=x+y&scope=read"

    /// Ask for `uri` signed out, behind AuthRedirectMiddleware, and pass
    /// `body` the login redirect's Location and the return value the login
    /// page will read from it.
    private func withLoginRedirect(
        for uri: String, _ body: @Sendable (_ location: String, _ returnValue: String?) async throws -> Void
    ) async throws {
        let router = Router()
        router.add(middleware: AuthRedirectMiddleware<BasicRequestContext>())
        router.get("/oauth/authorize") { _, _ -> Response in throw HTTPError(.unauthorized) }
        let app = Application(router: router)
        try await app.test(.router) { client in
            let response = try await client.execute(uri: uri, method: .get)
            let location = try #require(response.headers[.location])
            let items = URLComponents(string: location)?.queryItems ?? []
            #expect(items.count == 1, "the return URL must not leak into the login page's own parameters")
            try await body(location, items.first { $0.name == "return" }?.value)
        }
    }

    @Test("A signed-out authorize request keeps all its parameters through the login redirect")
    func authorizeRoundTrip() async throws {
        try await withLoginRedirect(for: Self.authorizeURI) { location, returnValue in
            #expect(location.hasPrefix("/login?return=/oauth/authorize%3F"))
            #expect(returnValue == Self.authorizeURI)

            // The login page puts it in its hidden field (HTML-escaped), the
            // script sends it back, and finish-login accepts it as it is.
            let html = LoginView(returnURL: returnValue).render()
            #expect(html.contains("value=\"\(Self.authorizeURI.replacingOccurrences(of: "&", with: "&amp;"))\""))
            try await expectRedirect(returnURL: returnValue, to: Self.authorizeURI)
        }
    }

    @Test("LoginView drops a return URL that sign-in would refuse")
    func loginViewDropsUnsafe() {
        for unsafe in ["/\t/evil.example", "//evil.example", "https://evil.example/"] {
            let html = LoginView(returnURL: unsafe).render()
            #expect(!html.contains("evil.example"), "\(unsafe)")
        }
    }
}

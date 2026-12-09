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
}

import FluentKit
import Foundation
import HTTPTypes
import HummingbirdTesting
import NIOCore
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore
@testable import HummingbirdAuthViews

/// What `GET /auth/csrf-token` answers.
private struct TokenBody: Decodable {
    let csrfToken: String?
}

extension SessionTestApp {
    /// Ask for the CSRF token the way the passkey script does, and return the
    /// headers it would then put on its POSTs.
    fileprivate func ceremonyHeaders(cookie: HTTPFields) async throws -> HTTPFields {
        let response = try await client.execute(uri: "/auth/csrf-token", method: .get, headers: cookie)
        try #require(response.status == .ok)
        var headers = cookie
        if let token = try JSONDecoder().decode(TokenBody.self, from: Data(buffer: response.body)).csrfToken {
            headers[.csrfToken] = token
        }
        return headers
    }

    fileprivate func challenge(from response: TestResponse) throws -> [UInt8] {
        struct Body: Decodable { let challengeBase64: String }
        return [UInt8](
            try decodeBase64URL(try JSONDecoder().decode(Body.self, from: Data(buffer: response.body)).challengeBase64))
    }
}

@Suite("The CSRF token route")
struct CSRFTokenRouteTests {

    @Test("It gives a signed-in browser its session's token, and says not to cache it")
    func signedIn() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let response = try await app.client.execute(
                uri: "/auth/csrf-token", method: .get, headers: app.cookieHeader(session.token))
            #expect(response.status == .ok)
            #expect(response.headers[.cacheControl] == "no-store")
            let body = try JSONDecoder().decode(TokenBody.self, from: Data(buffer: response.body))
            #expect(body.csrfToken == session.csrfToken)
        }
    }

    @Test("It gives no token to a browser with no session", arguments: [nil, "no-such-session"] as [String?])
    func signedOut(cookie: String?) async throws {
        try await withSessionApp { app in
            _ = try await app.storeSession(expiresIn: 3600)  // somebody else's
            let response = try await app.client.execute(
                uri: "/auth/csrf-token", method: .get, headers: cookie.map(app.cookieHeader) ?? [:])
            #expect(response.status == .ok)
            let body = try JSONDecoder().decode(TokenBody.self, from: Data(buffer: response.body))
            #expect(body.csrfToken == nil)
        }
    }
}

@Suite("Passkey ceremonies from a browser that is already signed in")
struct SignedInCeremonyTests {

    /// The control: this is the failure the token route exists to prevent.
    @Test("Without the session's CSRF token they are refused")
    func refusedWithoutToken() async throws {
        try await withSessionApp { app in
            let session = try await app.storeSession(expiresIn: 3600)
            let response = try await app.post("/auth/begin-login", headers: app.cookieHeader(session.token))
            #expect(response.status == .forbidden)
        }
    }

    @Test("Signing in again works, and replaces the old session")
    func signInAgain() async throws {
        try await withSessionApp { app in
            let passkeys = PasskeyTestApp(client: app.client, db: app.db, logger: app.logger)
            let authenticator = SoftwareAuthenticator()
            try await passkeys.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let old = try await app.storeSession(expiresIn: 3600)
            let bystander = try await app.storeSession(expiresIn: 3600)

            let headers = try await app.ceremonyHeaders(cookie: app.cookieHeader(old.token))
            let begin = try await app.post("/auth/begin-login", headers: headers)
            try #require(begin.status == .ok)
            let challenge = try app.challenge(from: begin)

            let finish = try await app.post(
                "/auth/finish-login", headers: headers,
                json: [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialJSON": try authenticator.assertionCredentialJSON(challenge: challenge),
                ])
            #expect(finish.status == .ok)

            // The browser gets a new session, the one it came with is gone,
            // and nobody else's session is touched.
            let cookies = sessionSetCookies(finish)
            try #require(cookies.count == 1)
            let tokens = Set(try await AuthSession.query(on: app.db).all().map(\.token))
            #expect(!tokens.contains(old.token))
            #expect(tokens.contains(bystander.token))
            #expect(tokens.count == 2)
            let newToken = try #require(tokens.subtracting([bystander.token]).first)
            #expect(cookies[0].hasPrefix("\(SessionConfiguration.cookieName)=\(newToken);"))
        }
    }

    @Test("A failed sign-in leaves the old session alone")
    func failedSignInKeepsSession() async throws {
        try await withSessionApp { app in
            let passkeys = PasskeyTestApp(client: app.client, db: app.db, logger: app.logger)
            let authenticator = SoftwareAuthenticator()
            try await passkeys.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let old = try await app.storeSession(expiresIn: 3600)

            let headers = try await app.ceremonyHeaders(cookie: app.cookieHeader(old.token))
            let begin = try await app.post("/auth/begin-login", headers: headers)
            let challenge = try app.challenge(from: begin)
            let finish = try await app.post(
                "/auth/finish-login", headers: headers,
                json: [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialJSON": try authenticator.assertionCredentialJSON(
                        challenge: challenge, signedBy: SoftwareAuthenticator()),
                ])
            #expect(finish.status != .ok)
            #expect(try await AuthSession.query(on: app.db).all().map(\.token) == [old.token])
        }
    }

    @Test("A sign-in the app's callback refuses leaves the old session alone")
    func refusedByCallbackKeepsSession() async throws {
        struct Suspended: Error {}
        try await withSessionApp(onUserLoggedIn: { _ in throw Suspended() }) { app in
            let passkeys = PasskeyTestApp(client: app.client, db: app.db, logger: app.logger)
            let authenticator = SoftwareAuthenticator()
            try await passkeys.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let old = try await app.storeSession(expiresIn: 3600)

            let headers = try await app.ceremonyHeaders(cookie: app.cookieHeader(old.token))
            let begin = try await app.post("/auth/begin-login", headers: headers)
            let challenge = try app.challenge(from: begin)
            let finish = try await app.post(
                "/auth/finish-login", headers: headers,
                json: [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialJSON": try authenticator.assertionCredentialJSON(challenge: challenge),
                ])
            #expect(finish.status != .ok)
            #expect(sessionSetCookies(finish).isEmpty)

            // The browser is still signed in as it was.
            let seen = try await app.client.execute(uri: "/seen", method: .get, headers: app.cookieHeader(old.token))
            #expect(try app.seen(seen).signedIn)
        }
    }

    @Test("Registering through an invitation works, and replaces the old session")
    func registerWhileSignedIn() async throws {
        try await withSessionApp { app in
            let old = try await app.storeSession(expiresIn: 3600)
            let authenticator = SoftwareAuthenticator()
            let invitation = try await InvitationService(db: app.db, logger: app.logger).createInvitation()

            let headers = try await app.ceremonyHeaders(cookie: app.cookieHeader(old.token))
            let begin = try await app.post(
                "/auth/begin-registration", headers: headers,
                json: ["email": "new@example.com", "displayName": "New", "invitationToken": invitation.token])
            try #require(begin.status == .ok)
            let challenge = try app.challenge(from: begin)

            let finish = try await app.post(
                "/auth/finish-registration", headers: headers,
                json: [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialCreationDataJSON": authenticator.registrationCredentialJSON(challenge: challenge),
                ])
            #expect(finish.status == .ok)

            let newUser = try #require(try await TestUser.query(on: app.db).filter(\.$email == "new@example.com").first())
            let sessions = try await AuthSession.query(on: app.db).all()
            #expect(sessions.map(\.userID) == [try newUser.requireID()])
            #expect(sessionSetCookies(finish).count == 1)
        }
    }
}

@Suite("The passkey script")
struct WebAuthnScriptTests {

    /// The script cannot be run here, so this only pins the two names it
    /// shares with the server.
    @Test("It asks the CSRF token route and sends the header CSRFMiddleware reads")
    func usesServerNames() {
        #expect(WebAuthnScript.source.contains("authPrefix + '/csrf-token'"))
        #expect(WebAuthnScript.source.contains("headers['\(CSRFMiddleware<TestContext>.headerName)'] = data.csrfToken"))
        // Every ceremony POST uses the headers that carry the token.
        #expect(WebAuthnScript.source.components(separatedBy: "method: 'POST',\n").count == 5)
        #expect(WebAuthnScript.source.components(separatedBy: "headers: headers").count == 5)
        // The token is fetched again before each finish POST, because the
        // passkey prompt can stay open while another tab signs in or out.
        #expect(WebAuthnScript.source.components(separatedBy: "headers = await ceremonyHeaders(authPrefix);").count == 5)
    }
}

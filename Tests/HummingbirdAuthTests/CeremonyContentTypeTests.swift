import Foundation
import HTTPTypes
import HummingbirdTesting
import NIOCore
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore
@testable import HummingbirdAuthViews

/// The passkey routes that read a body accept it only as `application/json`.
/// A page on another site can make a browser post a body with an HTML form,
/// but not with that content type, so the check is what stops a cross-site
/// form delivering an attacker's own sign-in (login CSRF).
@Suite("Ceremony content type")
struct CeremonyContentTypeTests {
    /// The content types an HTML form can send, and near misses.
    static let refused: [String?] = [
        nil,
        "text/plain",
        "text/plain;charset=UTF-8",
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "text/plain; application/json",
        "application/json, text/plain",
        "application/jsonx",
        "text/json",
        "",
    ]

    static let accepted = ["application/json", "application/json; charset=utf-8", "Application/JSON", " application/json "]

    private func post(
        _ app: PasskeyTestApp, _ path: String, contentType: String?, _ fields: [String: String]
    ) async throws -> TestResponse {
        var headers = HTTPFields()
        if let contentType { headers[.contentType] = contentType }
        return try await app.client.execute(
            uri: "/auth/\(path)", method: .post, headers: headers,
            body: ByteBuffer(bytes: try JSONEncoder().encode(fields)))
    }

    @Test("A finished sign-in posted as a form is refused, and the same body as JSON is accepted")
    func crossSiteFormCannotFinishSignIn() async throws {
        try await withPasskeyApp { app in
            // The attacker's own passkey and their own valid assertion.
            let attacker = SoftwareAuthenticator()
            try await app.register(attacker, email: "attacker@example.com")
            let challenge = try await app.loginChallenge()
            let fields = [
                "challengeBase64": encodeBase64URL(Data(challenge)),
                "credentialJSON": try attacker.assertionCredentialJSON(challenge: challenge),
            ]
            let sessionsBefore = try await app.sessionCount()

            // What a form with enctype="text/plain" on another site can send.
            let forged = try await post(app, "finish-login", contentType: "text/plain", fields)
            #expect(forged.status == .unsupportedMediaType)
            #expect(forged.headers[values: .setCookie].isEmpty)
            #expect(try await app.sessionCount() == sessionsBefore)

            // The body was a good one: only the declared type was wrong.
            let honest = try await post(app, "finish-login", contentType: "application/json", fields)
            #expect(honest.status == .ok)
        }
    }

    @Test("A sign-in body with any other content type is refused", arguments: refused)
    func refusesOtherContentTypes(contentType: String?) async throws {
        try await withPasskeyApp { app in
            let response = try await post(app, "finish-login", contentType: contentType, [:])
            #expect(response.status == .unsupportedMediaType)
        }
    }

    @Test("application/json is accepted with parameters and in any case", arguments: accepted)
    func acceptsJSON(contentType: String) async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let challenge = try await app.loginChallenge()
            let response = try await post(
                app, "finish-login", contentType: contentType,
                [
                    "challengeBase64": encodeBase64URL(Data(challenge)),
                    "credentialJSON": try authenticator.assertionCredentialJSON(challenge: challenge),
                ])
            #expect(response.status == .ok)
        }
    }

    @Test(
        "Every ceremony route that reads a body refuses a form post",
        arguments: ["finish-login", "begin-registration", "finish-registration"])
    func everyBodyRouteRefuses(path: String) async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let fields = [
                "email": "ada@example.com", "displayName": "Ada", "invitationToken": invitation.token,
                "challengeBase64": "AAAA", "credentialJSON": "{}", "credentialCreationDataJSON": "{}",
            ]
            let response = try await post(app, path, contentType: "text/plain", fields)
            #expect(response.status == .unsupportedMediaType)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 0)
            #expect(try await app.userCount() == 0)
        }
    }

    @Test("The passkey script declares every ceremony body as JSON")
    func scriptDeclaresJSON() {
        #expect(WebAuthnScript.source.contains("var headers = { 'Content-Type': 'application/json' };"))
        // Every POST the script makes sends those headers.
        #expect(WebAuthnScript.source.components(separatedBy: "method: 'POST',\n").count == 5)
        #expect(WebAuthnScript.source.components(separatedBy: "headers: headers").count == 5)
    }
}

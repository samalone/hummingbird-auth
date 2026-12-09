import Foundation
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthViews

/// Sign-in names no credential, so it only works with a passkey the
/// authenticator has stored (a discoverable credential). Registration has to
/// ask for one: left to its default, a hardware security key creates a
/// credential that registers and can never sign in.
@Suite("Discoverable credentials")
struct DiscoverableCredentialTests {
    struct RegistrationBody: Decodable {
        struct Options: Decodable {
            struct Selection: Decodable {
                let residentKey: String?
                let requireResidentKey: Bool?
                let userVerification: String?
            }
            let authenticatorSelection: Selection?
        }
        let publicKey: Options
    }

    @Test("Registration requires a credential the authenticator stores")
    func registrationRequiresResidentKey() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let response = try await app.beginRegistration(email: "ada@example.com", token: invitation.token)
            try #require(response.status == .ok)
            let selection = try JSONDecoder().decode(RegistrationBody.self, from: Data(buffer: response.body))
                .publicKey.authenticatorSelection
            #expect(selection?.residentKey == "required")
            // The WebAuthn Level 1 spelling, for browsers that predate `residentKey`.
            #expect(selection?.requireResidentKey == true)
            #expect(selection?.userVerification == "preferred")
        }
    }

    @Test("The passkey script passes the server's requirement on to the browser")
    func scriptPassesSelectionThrough() {
        #expect(WebAuthnScript.source.contains("authenticatorSelection: publicKeyOptions.authenticatorSelection"))
    }

    @Test("Sign-in names no credential, which is why registration must")
    func signInSendsNoAllowCredentials() async throws {
        try await withPasskeyApp { app in
            let response = try await app.postJSON("begin-login", [:])
            try #require(response.status == .ok)
            let body = try #require(
                try JSONSerialization.jsonObject(with: Data(buffer: response.body)) as? [String: Any])
            let options = try #require(body["publicKey"] as? [String: Any])
            let allowed = options["allowCredentials"] as? [Any]
            #expect(allowed == nil || allowed?.isEmpty == true)
        }
    }
}

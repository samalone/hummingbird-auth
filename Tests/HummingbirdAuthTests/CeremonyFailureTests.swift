import FluentKit
import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import NIOCore
import Testing
import WebAuthn

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

/// A failed passkey ceremony is the caller's failure, not the server's: the
/// routes answer it with a 4xx that does not say which check failed, log the
/// check that did, and keep 500 for real server errors.
@Suite("Failed ceremonies")
struct CeremonyFailureTests {
    static let signInFailed = "Passkey sign-in failed. Please try again."
    static let registrationFailed = "Passkey registration failed. Please try again."

    /// The message in a Hummingbird error response.
    private func message(_ response: TestResponse) throws -> String? {
        struct Body: Decodable {
            struct Failure: Decodable { let message: String }
            let error: Failure
        }
        return try? JSONDecoder().decode(Body.self, from: Data(buffer: response.body)).error.message
    }

    private func postRaw(_ app: PasskeyTestApp, _ path: String, _ body: String) async throws -> TestResponse {
        try await app.client.execute(
            uri: "/auth/\(path)", method: .post, headers: [.contentType: "application/json"],
            body: ByteBuffer(string: body))
    }

    // MARK: Sign-in

    /// Ways a sign-in can fail verification. Each gets the same answer.
    enum SignInFailure: String, CaseIterable, Sendable {
        case wrongKey, wrongOrigin, unknownChallenge, replayedChallenge, expiredChallenge
        case unknownCredential, weakStoredKey, cloned

        var loggedReason: String {
            switch self {
            case .wrongKey: "WebAuthnError.invalidSignature"
            case .wrongOrigin: "CollectedClientDataVerifyError.originDoesNotMatch"
            case .unknownChallenge, .replayedChallenge: "PasskeyError.challengeNotFound"
            case .expiredChallenge: "PasskeyError.challengeExpired"
            case .unknownCredential: "no stored passkey has this credential ID"
            case .weakStoredKey: "WebAuthnError.rsaModulusTooSmall"
            case .cloned: "WebAuthnError.potentialReplayAttack"
            }
        }
    }

    /// Attempt a sign-in that fails in the given way.
    private func attempt(_ failure: SignInFailure, _ app: PasskeyTestApp) async throws -> TestResponse {
        let authenticator = SoftwareAuthenticator()
        try await app.register(authenticator, email: "ada@example.com")
        let challenge = try await app.loginChallenge()
        switch failure {
        case .wrongKey:
            return try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(
                    challenge: challenge, signedBy: SoftwareAuthenticator()))
        case .wrongOrigin:
            return try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(
                    challenge: challenge, origin: "https://evil.example"))
        case .unknownChallenge:
            let made = [UInt8](repeating: 7, count: 32)
            return try await app.finishLogin(
                challenge: made, credentialJSON: try authenticator.assertionCredentialJSON(challenge: made))
        case .replayedChallenge:
            let credentialJSON = try authenticator.assertionCredentialJSON(challenge: challenge)
            _ = try await app.finishLogin(challenge: challenge, credentialJSON: credentialJSON)
            return try await app.finishLogin(challenge: challenge, credentialJSON: credentialJSON)
        case .expiredChallenge:
            try await PasskeyChallenge.query(on: app.db)
                .set(\.$expiresAt, to: Date().addingTimeInterval(-60)).update()
            return try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
        case .unknownCredential:
            let stranger = SoftwareAuthenticator()
            return try await app.finishLogin(
                challenge: challenge, credentialJSON: try stranger.assertionCredentialJSON(challenge: challenge))
        case .weakStoredKey:
            let weak = SoftwareAuthenticator()
            try await app.storeCredential(
                id: weak.credentialID, cosePublicKey: rsaCOSEPublicKey(bits: 1024, algorithm: -257))
            return try await app.finishLogin(
                challenge: challenge, credentialJSON: try weak.assertionCredentialJSON(challenge: challenge))
        case .cloned:
            let first = try authenticator.assertionCredentialJSON(challenge: challenge, signCount: 5)
            _ = try await app.finishLogin(challenge: challenge, credentialJSON: first)
            let next = try await app.loginChallenge()
            return try await app.finishLogin(
                challenge: next,
                credentialJSON: try authenticator.assertionCredentialJSON(challenge: next, signCount: 5))
        }
    }

    @Test("A sign-in that fails verification gets 401 and one message, whichever check failed", arguments: SignInFailure.allCases)
    func signInFailure(_ failure: SignInFailure) async throws {
        let logs = LogCapture()
        try await withPasskeyApp(algorithms: [.es256, .rs256], logs: logs) { app in
            let response = try await attempt(failure, app)
            #expect(response.status == .unauthorized)
            #expect(try message(response) == Self.signInFailed)
            #expect(response.headers[values: .setCookie].isEmpty)
        }
        // The log says which check it was; the response did not.
        let entry = try #require(logs.entries("Passkey sign-in refused").last)
        #expect(entry.level == .warning)
        #expect(entry.metadata["reason"] == failure.loggedReason)
        #expect(entry.metadata["status"] == "401")
        #expect(entry.metadata["route"] == "/auth/finish-login")
        #expect(entry.metadata["hb.request.id"] != nil)
    }

    @Test(
        "A sign-in request that cannot be read gets 400",
        arguments: [
            "not json",
            "{}",
            #"{"challengeBase64": 7, "credentialJSON": "{}"}"#,
            #"{"challengeBase64": "!!! not base64 !!!", "credentialJSON": "{}"}"#,
        ])
    func unreadableSignIn(body: String) async throws {
        try await withPasskeyApp { app in
            let response = try await postRaw(app, "finish-login", body)
            #expect(response.status == .badRequest)
            #expect(try message(response) == "The request could not be read")
        }
    }

    @Test("A sign-in whose credential is not valid JSON gets 400")
    func unreadableCredential() async throws {
        try await withPasskeyApp { app in
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(challenge: challenge, credentialJSON: "{\"id\": 12}")
            #expect(response.status == .badRequest)
        }
    }

    @Test("A server error during sign-in is still a 500")
    func serverErrorStays500() async throws {
        struct Broken: Error {}
        try await withPasskeyApp(onUserLoggedIn: { _ in throw Broken() }) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .internalServerError)
        }
    }

    @Test("An error from the app's callback is not taken for a failed ceremony")
    func callbackErrorIsNotACeremonyFailure() async throws {
        try await withPasskeyApp(onUserLoggedIn: { _ in
            throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "the app's own data"))
        }) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .internalServerError)
        }
    }

    @Test("A registration with a blank email address is refused before a challenge is issued")
    func blankEmail() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let response = try await app.beginRegistration(email: "   ", token: invitation.token)
            #expect(response.status == .badRequest)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 0)
        }
    }

    @Test("A response the app's callback chose is passed on as it is")
    func callbackResponsePassesThrough() async throws {
        try await withPasskeyApp(onUserLoggedIn: { _ in throw HTTPError(.forbidden, message: "Account suspended") }) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(response.status == .forbidden)
            #expect(try message(response) == "Account suspended")
        }
    }

    // MARK: Registration

    @Test("A registration that fails verification gets 400 and one message")
    func registrationFailure() async throws {
        let logs = LogCapture()
        try await withPasskeyApp(logs: logs) { app in
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let wrongOrigin = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(
                    challenge: challenge, origin: "https://evil.example"))
            #expect(wrongOrigin.status == .badRequest)
            #expect(try message(wrongOrigin) == Self.registrationFailed)

            // The challenge was used up by the failed attempt.
            let replayed = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(challenge: challenge))
            #expect(replayed.status == .badRequest)
            #expect(try message(replayed) == Self.registrationFailed)
            #expect(try await app.userCount() == 0)
        }
        let reasons = logs.entries("Passkey registration refused").map { $0.metadata["reason"] }
        #expect(reasons == ["CollectedClientDataVerifyError.originDoesNotMatch", "PasskeyError.challengeNotFound"])
    }

    @Test("A database error while a registration is verified is a 500, not a failed registration")
    func lookupFailureIsAServerError() async throws {
        try await withPasskeyApp { app in
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            // swift-webauthn calls back to ask whether the credential ID is
            // taken. Make that lookup fail.
            try await app.db.schema(PasskeyCredential.schema).delete()
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: SoftwareAuthenticator().registrationCredentialJSON(challenge: challenge))
            #expect(response.status == .internalServerError)
        }
    }

    @Test("A registration request that cannot be read gets 400", arguments: ["not json", "{}"])
    func unreadableRegistration(body: String) async throws {
        try await withPasskeyApp { app in
            for path in ["begin-registration", "finish-registration"] {
                let response = try await postRaw(app, path, body)
                #expect(response.status == .badRequest)
                #expect(try message(response) == "The request could not be read")
            }
        }
    }

    @Test("An invitation that does not exist is refused with 403, and one already used with 409")
    func invitationFailures() async throws {
        try await withPasskeyApp { app in
            let unknown = try await app.beginRegistration(email: "ada@example.com", token: "no-such-token")
            #expect(unknown.status == .forbidden)
            #expect(try message(unknown) == "This invitation is not valid")

            let invitation = try await app.createInvitation()
            invitation.expiresAt = Date().addingTimeInterval(-60)
            try await invitation.save(on: app.db)
            let expired = try await app.beginRegistration(email: "ada@example.com", token: invitation.token)
            #expect(expired.status == .forbidden)
            #expect(try message(expired) == "This invitation is not valid")

            let used = try await app.createInvitation()
            used.consumedAt = Date()
            try await used.save(on: app.db)
            let consumed = try await app.beginRegistration(email: "ada@example.com", token: used.token)
            #expect(consumed.status == .conflict)
            #expect(try message(consumed) == "This invitation has already been used")
        }
    }

    @Test("A credential ID that is already registered is refused with 409")
    func duplicateCredentialID() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "first@example.com")
            let impostor = SoftwareAuthenticator(credentialID: authenticator.credentialID)
            let response = try await app.register(impostor, email: "second@example.com")
            #expect(response.status == .conflict)
            #expect(try message(response) == "This passkey is already registered")
        }
    }

    // MARK: The mapping itself

    struct FakeDatabaseError: DatabaseError, Error {
        var isSyntaxError: Bool { false }
        var isConstraintFailure: Bool
        var isConnectionClosed: Bool { false }
    }

    @Test("A unique-constraint failure during registration is a conflict, and nowhere else")
    func constraintFailure() throws {
        let violation = FakeDatabaseError(isConstraintFailure: true)
        let failure = try #require(CeremonyFailure(violation, in: .registration))
        #expect(failure.status == .conflict)
        #expect(CeremonyFailure(violation, in: .signIn) == nil)
        #expect(CeremonyFailure(FakeDatabaseError(isConstraintFailure: false), in: .registration) == nil)
    }

    @Test("An error that is not a ceremony failure is left alone")
    func otherErrorsAreNotMapped() {
        struct Broken: Error {}
        #expect(CeremonyFailure(Broken(), in: .signIn) == nil)
        #expect(CeremonyFailure(Broken(), in: .registration) == nil)
        #expect(CeremonyFailure(Base64URLError.invalidEncoding, in: .signIn) == nil)
    }

    @Test("An unavailable algorithm list is a 503 for both ceremonies")
    func noAlgorithms() throws {
        #expect(CeremonyFailure(PasskeyError.noAlgorithmsAvailable, in: .signIn)?.status == .serviceUnavailable)
        #expect(CeremonyFailure(PasskeyError.noAlgorithmsAvailable, in: .registration)?.status == .serviceUnavailable)
    }

    // MARK: What is logged

    @Test("A request that cannot be decoded is logged by field name, never by value")
    func decodingFailureLogsNoValues() async throws {
        let logs = LogCapture()
        try await withPasskeyApp(logs: logs) { app in
            _ = try await postRaw(
                app, "finish-login", #"{"challengeBase64": ["secret-value-1"], "credentialJSON": "secret-value-2"}"#)
            _ = try await postRaw(app, "finish-login", #"{"credentialJSON": "secret-value-3"}"#)
        }
        let reasons = logs.entries("Passkey sign-in refused").compactMap { $0.metadata["reason"] }
        #expect(
            reasons == [
                "the request could not be decoded: challengeBase64 has the wrong type",
                "the request could not be decoded: the body has no challengeBase64",
            ])
        #expect(!logs.everything.contains("secret-value"))
    }

    @Test("A form post refused for its content type is logged")
    func contentTypeRefusalIsLogged() async throws {
        let logs = LogCapture()
        try await withPasskeyApp(logs: logs) { app in
            _ = try await app.client.execute(
                uri: "/auth/finish-login", method: .post, headers: [.contentType: "text/plain"],
                body: ByteBuffer(string: "{}"))
        }
        let entry = try #require(logs.entries("Passkey sign-in refused").first)
        #expect(entry.metadata["status"] == "415")
        #expect(entry.metadata["reason"] == "This endpoint accepts application/json only")
    }

    @Test("A sign-in refusal does not log the challenge or the credential")
    func refusalLogsNoRequestValues() async throws {
        let logs = LogCapture()
        try await withPasskeyApp(logs: logs) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.register(authenticator, email: "ada@example.com")
            let challenge = try await app.loginChallenge()
            _ = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(
                    challenge: challenge, signedBy: SoftwareAuthenticator()))
            #expect(!logs.entries("Passkey sign-in refused").isEmpty)
            #expect(!logs.everything.contains(encodeBase64URL(Data(challenge))))
            #expect(!logs.everything.contains(authenticator.credentialIDBase64URL))
        }
    }
}

import FluentKit
import Foundation
import HummingbirdTesting
import Logging
import Testing
import WebAuthn

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

// MARK: - The configured list

@Suite("Passkey algorithm list")
struct PasskeyAlgorithmListTests {

    @Test("The default list is ML-DSA-65, ML-DSA-87, then ES256")
    func defaultList() {
        #expect(PasskeyTestApp.passkeyConfiguration.algorithms == [.mlDSA65, .mlDSA87, .es256])
        #expect([PasskeyAlgorithm].postQuantumPreferred == [.mlDSA65, .mlDSA87, .es256])
    }

    @Test("Every algorithm is one swift-webauthn knows, and RS1 is not among them")
    func algorithmsMapToCOSE() {
        for algorithm in PasskeyAlgorithm.allCases {
            let cose = COSEAlgorithmIdentifier(rawValue: algorithm.rawValue)
            #expect(cose != nil, "\(algorithm)")
            #expect(cose?.isQuantumResistant == algorithm.isQuantumResistant, "\(algorithm)")
            #expect(cose?.isDeprecated == false, "\(algorithm)")
        }
        #expect(PasskeyAlgorithm(rawValue: COSEAlgorithmIdentifier.algRS1.rawValue) == nil)
    }

    @Test("The service keeps the configured order and drops duplicates")
    func orderAndDuplicates() {
        #expect(PasskeyService.verifiableAlgorithms([.es256, .es384, .es256, .rs256, .es384]) == [.es256, .es384, .rs256])
        #expect(PasskeyService.verifiableAlgorithms([]) == [])
    }

    @Test("Where ML-DSA cannot be verified, the service leaves it out")
    func dropsMLDSAWhereUnavailable() {
        // `.supported` is what swift-webauthn can verify on an Apple OS older
        // than the 26 releases: the classical algorithms, without ML-DSA.
        #expect(PasskeyService.verifiableAlgorithms(.postQuantumPreferred, verifiable: .supported) == [.es256])
        #expect(PasskeyService.verifiableAlgorithms([.mlDSA65, .mlDSA87], verifiable: .supported) == [])
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("Where ML-DSA can be verified, the service keeps it")
    func keepsMLDSAWhereAvailable() {
        #expect(PasskeyService.verifiableAlgorithms(.postQuantumPreferred) == [.mlDSA65, .mlDSA87, .es256])
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("Registration offers the browser the default list, in order")
    func offersDefaultList() async throws {
        try await withPasskeyApp { app in
            let offered = try await app.offeredAlgorithms()
            #expect(offered == [-49, -50, -7])
        }
    }

    @Test("Registration offers the browser a configured list, in its order")
    func offersConfiguredList() async throws {
        try await withPasskeyApp(algorithms: [.es256, .es384]) { app in
            let offered = try await app.offeredAlgorithms()
            #expect(offered == [-7, -35])
        }
        try await withPasskeyApp(algorithms: [.es384, .es256]) { app in
            let offered = try await app.offeredAlgorithms()
            #expect(offered == [-35, -7])
        }
    }
}

// MARK: - ML-DSA ceremonies

/// Each test is marked with the OS versions that can verify ML-DSA, so on an
/// older Apple OS they are skipped rather than failed.
@Suite("ML-DSA passkeys")
struct MLDSAPasskeyTests {

    enum Variant: Sendable, CaseIterable {
        case mlDSA65, mlDSA87

        @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
        func authenticator() throws -> SoftwareAuthenticator {
            switch self {
            case .mlDSA65: return try .mlDSA65()
            case .mlDSA87: return try .mlDSA87()
            }
        }

        var publicKeyLength: Int {
            switch self {
            case .mlDSA65: return 1952
            case .mlDSA87: return 2592
            }
        }
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("An ML-DSA passkey registers, is stored whole, and signs in", arguments: Variant.allCases)
    func registersAndSignsIn(variant: Variant) async throws {
        try await withPasskeyApp { app in
            let authenticator = try variant.authenticator()
            let registration = try await app.register(authenticator, email: "ada@example.com")
            #expect(establishesSession(registration))

            let stored = try #require(try await app.storedCredential(for: authenticator))
            let storedKey = [UInt8](try decodeBase64URL(stored.publicKey))
            #expect(storedKey == authenticator.cosePublicKey)
            #expect(storedKey.count > variant.publicKeyLength)

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))
            #expect(try await app.sessionCount() == 2)
        }
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("An ML-DSA assertion signed by another key is refused", arguments: Variant.allCases)
    func forgedSignature(variant: Variant) async throws {
        try await withPasskeyApp { app in
            let authenticator = try variant.authenticator()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(
                    challenge: challenge, signedBy: try variant.authenticator()))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("An ML-DSA assertion for a different challenge is refused")
    func challengeMismatch() async throws {
        try await withPasskeyApp { app in
            let authenticator = try SoftwareAuthenticator.mlDSA65()
            try await app.register(authenticator, email: "ada@example.com")

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge,
                credentialJSON: try authenticator.assertionCredentialJSON(challenge: [UInt8](repeating: 9, count: 32)))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 1)
        }
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("An ES256 key that claims to be ML-DSA cannot register")
    func classicalKeyLabelledMLDSA() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            // The real ES256 key, with its algorithm rewritten to ML-DSA-65.
            // The key begins A5 01 02 03 26: a five-entry map, kty EC2, alg -7.
            var mislabelled = authenticator.cosePublicKey
            try #require(Array(mislabelled[0..<5]) == [0xA5, 0x01, 0x02, 0x03, 0x26])
            mislabelled.replaceSubrange(4..<5, with: [0x38, 0x30])  // -49

            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge, cosePublicKey: mislabelled))
            #expect(!establishesSession(response))
            #expect(try await app.userCount() == 0)
            #expect(try await app.credentialCount() == 0)
        }
    }

    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    @Test("An app configured for ES256 alone refuses ML-DSA at registration and at sign-in")
    func refusedWhenNotConfigured() async throws {
        try await withPasskeyApp(algorithms: [.es256]) { app in
            let offered = try await app.offeredAlgorithms()
            #expect(offered == [-7])

            let authenticator = try SoftwareAuthenticator.mlDSA65()
            let registration = try await app.register(authenticator, email: "ada@example.com")
            #expect(!establishesSession(registration))
            #expect(try await app.userCount() == 0)
            #expect(try await app.credentialCount() == 0)

            // A passkey registered while ML-DSA was allowed stops working
            // once it is taken out of the list.
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 0)
        }
    }
}

// MARK: - The list is enforced

@Suite("Passkey algorithms outside the configured list")
struct PasskeyUnlistedAlgorithmTests {

    @Test("An ES384 passkey cannot register by default, though the browser was not offered it")
    func es384CannotRegisterByDefault() async throws {
        try await withPasskeyApp { app in
            let registration = try await app.register(.es384(), email: "ada@example.com")
            #expect(!establishesSession(registration))
            #expect(try await app.userCount() == 0)
            #expect(try await app.credentialCount() == 0)
            #expect(try await app.sessionCount() == 0)
        }
    }

    @Test("An RS256 passkey cannot register by default")
    func rs256CannotRegisterByDefault() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: authenticator.registrationCredentialJSON(
                    challenge: challenge, cosePublicKey: rsaCOSEPublicKey(bits: 2048, algorithm: -257)))
            #expect(!establishesSession(response))
            #expect(try await app.userCount() == 0)
            #expect(try await app.credentialCount() == 0)
        }
    }

    @Test("A stored ES384 passkey cannot sign in by default")
    func storedES384CannotSignInByDefault() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator.es384()
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 0)
        }
    }

    /// The control for the two ES384 tests above: the same authenticator
    /// works once the algorithm is listed, so the list is what refused it.
    @Test("An ES384 passkey registers and signs in once ES384 is configured")
    func es384WorksWhenConfigured() async throws {
        try await withPasskeyApp(algorithms: [.es256, .es384]) { app in
            let authenticator = SoftwareAuthenticator.es384()
            let registration = try await app.register(authenticator, email: "ada@example.com")
            #expect(establishesSession(registration))

            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))
        }
    }

    @Test("An ES256 passkey is refused by an app that lists only ES384")
    func es256RefusedWhenNotListed() async throws {
        try await withPasskeyApp(algorithms: [.es384]) { app in
            let authenticator = SoftwareAuthenticator()
            let registration = try await app.register(authenticator, email: "ada@example.com")
            #expect(!establishesSession(registration))
            #expect(try await app.userCount() == 0)

            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)
            let challenge = try await app.loginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 0)
        }
    }
}

@Suite("An empty passkey algorithm list")
struct PasskeyEmptyAlgorithmListTests {

    @Test("No registration can begin, and no challenge is issued")
    func cannotBeginRegistration() async throws {
        try await withPasskeyApp(algorithms: []) { app in
            let invitation = try await app.createInvitation()
            let response = try await app.beginRegistration(email: "ada@example.com", token: invitation.token)
            #expect(response.status == .serviceUnavailable)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 0)
        }
    }

    @Test("A registration response is refused even with a valid challenge")
    func cannotFinishRegistration() async throws {
        try await withPasskeyApp(algorithms: []) { app in
            let authenticator = SoftwareAuthenticator()
            let challenge = try await app.storeRegistrationChallenge(email: "ada@example.com")
            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.userCount() == 0)
            #expect(try await app.credentialCount() == 0)
        }
    }

    /// The control for the test above: the stored challenge is a good one.
    @Test("The same stored challenge registers when ES256 is listed")
    func storedChallengeIsValid() async throws {
        try await withPasskeyApp(algorithms: [.es256]) { app in
            let authenticator = SoftwareAuthenticator()
            let challenge = try await app.storeRegistrationChallenge(email: "ada@example.com")
            let response = try await app.finishRegistration(
                challenge: challenge, credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))
        }
    }

    @Test("No sign-in can begin, and no challenge is issued")
    func cannotBeginSignIn() async throws {
        try await withPasskeyApp(algorithms: []) { app in
            let response = try await app.client.execute(uri: "/auth/begin-login", method: .post)
            #expect(response.status == .serviceUnavailable)
            #expect(try await PasskeyChallenge.query(on: app.db).count() == 0)
        }
    }

    @Test("A stored ES256 passkey cannot sign in even with a valid challenge")
    func cannotSignIn() async throws {
        try await withPasskeyApp(algorithms: []) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)

            let challenge = try await app.storeLoginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(!establishesSession(response))
            #expect(try await app.sessionCount() == 0)
        }
    }

    /// The control for the test above: the stored challenge is a good one.
    @Test("The same stored sign-in challenge signs in when ES256 is listed")
    func storedLoginChallengeIsValid() async throws {
        try await withPasskeyApp(algorithms: [.es256]) { app in
            let authenticator = SoftwareAuthenticator()
            try await app.storeCredential(id: authenticator.credentialID, cosePublicKey: authenticator.cosePublicKey)

            let challenge = try await app.storeLoginChallenge()
            let response = try await app.finishLogin(
                challenge: challenge, credentialJSON: try authenticator.assertionCredentialJSON(challenge: challenge))
            #expect(establishesSession(response))
        }
    }
}

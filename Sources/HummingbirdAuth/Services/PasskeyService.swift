import FluentKit
import Foundation
import HummingbirdAuthCore
import Logging
import WebAuthn

public enum PasskeyError: Error, Sendable {
    case credentialNotFound
    case challengeNotFound
    case challengeExpired
    case invalidChallenge
    /// No passkey can be created or used, because the configured algorithm
    /// list is empty or names only algorithms this platform cannot verify.
    case noAlgorithmsAvailable
    /// swift-webauthn refused a registration or sign-in response with an
    /// error that is not a `WebAuthnError`. A wrong origin and a challenge
    /// that does not match are reported this way, through a type the library
    /// keeps internal. The value names the error, for logging.
    case verificationFailed(String)
}

/// A passkey whose registration response has been verified but which has not
/// been stored yet. The fields are in the form `PasskeyCredential` stores them.
///
/// It has no public initialiser, so the only way to get one is
/// ``PasskeyService/verifyRegistration(challenge:credentialCreationData:)``.
/// That is also why it lives here and not in HummingbirdAuthCore with the
/// other data types.
public struct VerifiedPasskeyRegistration: Sendable {
    /// The credential ID, base64url encoded.
    public let credentialID: String
    /// The COSE public key, base64url encoded.
    public let publicKey: String
    public let signCount: Int64
    public let aaguid: String?
    /// The passkey's signature algorithm, as the registering browser
    /// declared it. It is one of the service's ``PasskeyService/algorithms``,
    /// or the registration would have been refused.
    public let algorithm: PasskeyAlgorithm?
}

/// A sign-in whose signature has been verified.
///
/// It has no public initialiser, so the only way to get one is
/// ``PasskeyService/verifyAuthentication(expectedChallenge:credential:credentialPublicKey:credentialCurrentSignCount:)``.
public struct VerifiedPasskeySignIn: Sendable {
    /// The stored passkey that signed in, with its new signature count.
    public let credential: PasskeyCredential
    /// The algorithm the signature was verified with. This is the value to
    /// record on the session and to base privileges on.
    public let algorithm: PasskeyAlgorithm?
}

/// Manages WebAuthn passkey registration and authentication ceremonies.
public struct PasskeyService: Sendable {
    private let webAuthn: WebAuthnManager
    private let db: Database
    private let logger: Logger
    private let challengeTTL: TimeInterval

    /// The algorithms this service offers and accepts, most preferred first:
    /// ``PasskeyConfiguration/algorithms`` without duplicates and without the
    /// algorithms this platform cannot verify.
    ///
    /// The same list is offered at registration and enforced when a new
    /// passkey is verified and at every sign-in.
    public let algorithms: [PasskeyAlgorithm]

    private var coseAlgorithms: [COSEAlgorithmIdentifier] {
        algorithms.compactMap { COSEAlgorithmIdentifier(rawValue: $0.rawValue) }
    }

    /// Reduce a configured list to the algorithms this platform can verify,
    /// keeping the configured order.
    ///
    /// - Parameter verifiable: What the platform can verify. The default is
    ///   swift-webauthn's own preferred set, which holds ML-DSA only where
    ///   the platform can verify it, so it doubles as the availability check.
    ///   Tests pass another set to stand in for an older operating system.
    static func verifiableAlgorithms(
        _ configured: [PasskeyAlgorithm],
        verifiable: Set<COSEAlgorithmIdentifier> = .postQuantumPreferred
    ) -> [PasskeyAlgorithm] {
        var seen = Set<PasskeyAlgorithm>()
        return configured.filter { algorithm in
            guard let cose = COSEAlgorithmIdentifier(rawValue: algorithm.rawValue) else { return false }
            return verifiable.contains(cose) && seen.insert(algorithm).inserted
        }
    }

    public init(
        db: Database,
        logger: Logger,
        config: PasskeyConfiguration
    ) {
        self.algorithms = Self.verifiableAlgorithms(config.algorithms)
        let dropped = Set(config.algorithms).subtracting(algorithms)
        if !dropped.isEmpty {
            // A notice, not a warning: the default list names ML-DSA, and an
            // older Apple OS leaving it out is expected.
            logger.notice(
                "Passkey algorithms this platform cannot verify were left out",
                metadata: ["algorithms": "\(dropped.map(\.rawValue).sorted())"])
        }
        if algorithms.isEmpty {
            logger.error("No passkey algorithm is available: every registration and sign-in will be refused")
        }
        self.webAuthn = WebAuthnManager(
            configuration: WebAuthnManager.Configuration(
                relyingPartyID: config.relyingPartyID,
                relyingPartyName: config.relyingPartyName,
                relyingPartyOrigin: config.relyingPartyOrigin
            )
        )
        self.db = db
        self.logger = logger
        self.challengeTTL = config.challengeTTL
    }

    // MARK: - Registration

    public func beginRegistration(
        userID: UUID,
        username: String,
        displayName: String,
        invitationToken: String? = nil
    ) async throws -> PublicKeyCredentialCreationOptions {
        // A browser given an empty list falls back to its own defaults, so
        // an empty list has to stop here rather than be sent.
        guard !algorithms.isEmpty else { throw PasskeyError.noAlgorithmsAvailable }

        let options = webAuthn.beginRegistration(
            user: PublicKeyCredentialUserEntity(
                id: Array(userID.uuidString.utf8),
                name: username,
                displayName: displayName
            ),
            publicKeyCredentialParameters: coseAlgorithms.map { .init(type: .publicKey, alg: $0) },
            // Sign-in names no credential (`beginAuthentication` sends no
            // `allowCredentials`), so the browser can only offer passkeys the
            // authenticator has stored and can list. Ask for one of those. The
            // default, "discouraged", lets a hardware security key create a
            // credential it does not store, which registers and can then
            // never sign in. A key that cannot store one is refused here
            // instead. swift-webauthn also sends `requireResidentKey: true`,
            // the older spelling of the same requirement.
            authenticatorSelection: AuthenticatorSelection(residentKey: .required, userVerification: .preferred)
        )

        // Store the challenge with registration context bound to it.
        let challengeBase64 = encodeBase64URL(Data(options.challenge))
        let challenge = PasskeyChallenge(
            challenge: challengeBase64,
            type: .registration,
            expiresAt: Date().addingTimeInterval(challengeTTL),
            registrationEmail: username,
            registrationDisplayName: displayName,
            registrationInvitationToken: invitationToken
        )
        try await challenge.save(on: db)

        return options
    }

    /// Verify a registration response without storing anything.
    ///
    /// A passkey whose algorithm is not in ``algorithms`` is refused, whatever
    /// the browser was offered.
    ///
    /// Callers that create a user for the new passkey should verify first and
    /// write afterwards, so that a response that fails verification leaves
    /// nothing behind. Pass the result to ``storeCredential(_:userID:name:on:)``.
    public func verifyRegistration(
        challenge: [UInt8],
        credentialCreationData: RegistrationCredential
    ) async throws -> VerifiedPasskeyRegistration {
        let credential: Credential
        do {
            credential = try await webAuthn.finishRegistration(
                challenge: challenge,
                credentialCreationData: credentialCreationData,
                supportedPublicKeyAlgorithms: coseAlgorithms.map { .init(type: .publicKey, alg: $0) },
                confirmCredentialIDNotRegisteredYet: { credentialID in
                    do {
                        let count = try await PasskeyCredential.query(on: db)
                            .filter(\.$credentialID == credentialID)
                            .count()
                        return count == 0
                    } catch {
                        // A database error, not a verdict on the response.
                        throw LookupFailure(underlying: error)
                    }
                }
            )
        } catch let failure as LookupFailure {
            throw failure.underlying
        } catch {
            throw Self.verificationError(error)
        }

        return VerifiedPasskeyRegistration(
            credentialID: normalizeToBase64URL(credential.id),
            publicKey: encodeBase64URL(Data(credential.publicKey)),
            signCount: Int64(credential.signCount),
            aaguid: credential.aaguid.map { PasskeyCredential.aaguidString($0.id) },
            algorithm: PasskeyAlgorithm(rawValue: credential.algorithm.rawValue)
        )
    }

    /// Store a verified passkey for a user.
    ///
    /// - Parameter database: The database to write to. Pass a transaction to
    ///   store the passkey together with other changes; defaults to the
    ///   service's own database.
    @discardableResult
    public func storeCredential(
        _ verified: VerifiedPasskeyRegistration,
        userID: UUID,
        name: String,
        on database: (any Database)? = nil
    ) async throws -> PasskeyCredential {
        let stored = PasskeyCredential(
            userID: userID,
            name: name,
            credentialID: verified.credentialID,
            publicKey: verified.publicKey,
            signCount: verified.signCount,
            transports: nil,
            aaguid: verified.aaguid
        )
        stored.algorithm = verified.algorithm
        try await stored.save(on: database ?? db)
        return stored
    }

    /// Verify a registration response and store the passkey for an existing user.
    public func finishRegistration(
        userID: UUID,
        name: String,
        challenge: [UInt8],
        credentialCreationData: RegistrationCredential
    ) async throws -> PasskeyCredential {
        let verified = try await verifyRegistration(
            challenge: challenge, credentialCreationData: credentialCreationData)
        return try await storeCredential(verified, userID: userID, name: name)
    }

    // MARK: - Authentication

    public func beginAuthentication() async throws -> PublicKeyCredentialRequestOptions {
        // No stored passkey could pass, so don't issue a challenge for one.
        guard !algorithms.isEmpty else { throw PasskeyError.noAlgorithmsAvailable }

        try? await PasskeyChallenge.cleanupExpired(on: db)

        let options = webAuthn.beginAuthentication()

        let challengeBase64 = encodeBase64URL(Data(options.challenge))
        let challenge = PasskeyChallenge(
            challenge: challengeBase64,
            type: .authentication,
            expiresAt: Date().addingTimeInterval(challengeTTL)
        )
        try await challenge.save(on: db)

        return options
    }

    /// Verify a sign-in response against a stored passkey.
    ///
    /// A stored passkey whose algorithm is not in ``algorithms`` is refused
    /// before its signature is checked.
    ///
    /// - Returns: The stored passkey. To learn which algorithm verified the
    ///   signature, call
    ///   ``verifyAuthentication(expectedChallenge:credential:credentialPublicKey:credentialCurrentSignCount:)``
    ///   instead.
    public func finishAuthentication(
        expectedChallenge: [UInt8],
        credential: AuthenticationCredential,
        credentialPublicKey: [UInt8],
        credentialCurrentSignCount: UInt32
    ) async throws -> PasskeyCredential {
        try await verifyAuthentication(
            expectedChallenge: expectedChallenge,
            credential: credential,
            credentialPublicKey: credentialPublicKey,
            credentialCurrentSignCount: credentialCurrentSignCount
        ).credential
    }

    /// Verify a sign-in response against a stored passkey, and report the
    /// algorithm its signature was verified with.
    ///
    /// A stored passkey whose algorithm is not in ``algorithms`` is refused
    /// before its signature is checked. The stored passkey's signature count
    /// and algorithm are updated.
    public func verifyAuthentication(
        expectedChallenge: [UInt8],
        credential: AuthenticationCredential,
        credentialPublicKey: [UInt8],
        credentialCurrentSignCount: UInt32
    ) async throws -> VerifiedPasskeySignIn {
        let verified: VerifiedAuthentication
        do {
            verified = try webAuthn.finishAuthentication(
                credential: credential,
                expectedChallenge: expectedChallenge,
                credentialPublicKey: credentialPublicKey,
                credentialCurrentSignCount: credentialCurrentSignCount,
                allowedAlgorithms: Set(coseAlgorithms)
            )
        } catch {
            throw Self.verificationError(error)
        }

        // Update sign count.
        guard let stored = try await PasskeyCredential.query(on: db)
            .filter(\.$credentialID == verified.credentialID.asString())
            .first()
        else {
            throw PasskeyError.credentialNotFound
        }

        // The algorithm comes from the key the signature was just verified
        // with, so it also fills in a passkey stored before it was recorded.
        let algorithm = PasskeyAlgorithm(rawValue: verified.algorithm.rawValue)
        stored.signCount = Int64(verified.newSignCount)
        stored.algorithm = algorithm
        try await stored.save(on: db)
        return VerifiedPasskeySignIn(credential: stored, algorithm: algorithm)
    }

    /// The error to throw when swift-webauthn refuses a response.
    ///
    /// A `WebAuthnError` is passed on as it is. Anything else becomes
    /// ``PasskeyError/verificationFailed(_:)``, so that callers can tell a
    /// refused response from a server error without naming types the library
    /// does not export. Everything swift-webauthn throws while verifying is a
    /// verdict on the response: it reads no database and calls no service.
    static func verificationError(_ error: any Error) -> any Error {
        if error is WebAuthnError { return error }
        // The type and, for the plain enums the library throws, the case.
        // Cut short, so that an error which describes itself at length
        // cannot put a request's contents into a log line.
        let name = error is DecodingError ? "DecodingError" : "\(type(of: error)).\(error)"
        return PasskeyError.verificationFailed(String(name.prefix(100)))
    }

    /// A database error from the credential ID lookup that swift-webauthn
    /// calls back for, carried out through its `catch` unchanged.
    private struct LookupFailure: Error {
        let underlying: any Error
    }

    // MARK: - Challenge Verification

    /// Verify a challenge is valid and not expired, then delete it.
    /// Returns the challenge record so callers can read bound registration context.
    public func verifyChallenge(_ challengeBytes: [UInt8], type: ChallengeType) async throws -> PasskeyChallenge {
        let challengeBase64 = encodeBase64URL(Data(challengeBytes))

        guard let stored = try await PasskeyChallenge.query(on: db)
            .filter(\.$challenge == challengeBase64)
            .filter(\.$type == type)
            .first()
        else {
            throw PasskeyError.challengeNotFound
        }

        guard !stored.isExpired else {
            try await stored.delete(on: db)
            throw PasskeyError.challengeExpired
        }

        try await stored.delete(on: db)
        return stored
    }

    // MARK: - Credential Management

    public func getPasskeys(userID: UUID) async throws -> [PasskeyCredential] {
        try await PasskeyCredential.query(on: db)
            .filter(\.$userID == userID)
            .sort(\.$createdAt, .ascending)
            .all()
    }
}
// Base64URL utilities and generateSecureToken are in HummingbirdAuthCore/Utilities.swift

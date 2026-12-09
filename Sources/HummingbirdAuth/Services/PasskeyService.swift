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
}

/// Manages WebAuthn passkey registration and authentication ceremonies.
public struct PasskeyService: Sendable {
    private let webAuthn: WebAuthnManager
    private let db: Database
    private let logger: Logger
    private let challengeTTL: TimeInterval

    public init(
        db: Database,
        logger: Logger,
        config: PasskeyConfiguration
    ) {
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

        let options = webAuthn.beginRegistration(
            user: PublicKeyCredentialUserEntity(
                id: Array(userID.uuidString.utf8),
                name: username,
                displayName: displayName
            ),
            publicKeyCredentialParameters: [
                .init(type: .publicKey, alg: .algES256),
            ]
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
    /// Callers that create a user for the new passkey should verify first and
    /// write afterwards, so that a response that fails verification leaves
    /// nothing behind. Pass the result to ``storeCredential(_:userID:name:on:)``.
    public func verifyRegistration(
        challenge: [UInt8],
        credentialCreationData: RegistrationCredential
    ) async throws -> VerifiedPasskeyRegistration {
        let credential = try await webAuthn.finishRegistration(
            challenge: challenge,
            credentialCreationData: credentialCreationData,
            confirmCredentialIDNotRegisteredYet: { credentialID in
                let count = try await PasskeyCredential.query(on: db)
                    .filter(\.$credentialID == credentialID)
                    .count()
                return count == 0
            }
        )

        return VerifiedPasskeyRegistration(
            credentialID: normalizeToBase64URL(credential.id),
            publicKey: encodeBase64URL(Data(credential.publicKey)),
            signCount: Int64(credential.signCount),
            aaguid: credential.aaguid.map { PasskeyCredential.aaguidString($0.id) }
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

    public func finishAuthentication(
        expectedChallenge: [UInt8],
        credential: AuthenticationCredential,
        credentialPublicKey: [UInt8],
        credentialCurrentSignCount: UInt32
    ) async throws -> PasskeyCredential {
        let verified = try webAuthn.finishAuthentication(
            credential: credential,
            expectedChallenge: expectedChallenge,
            credentialPublicKey: credentialPublicKey,
            credentialCurrentSignCount: credentialCurrentSignCount
        )

        // Update sign count.
        guard let stored = try await PasskeyCredential.query(on: db)
            .filter(\.$credentialID == verified.credentialID.asString())
            .first()
        else {
            throw PasskeyError.credentialNotFound
        }

        stored.signCount = Int64(verified.newSignCount)
        try await stored.save(on: db)
        return stored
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

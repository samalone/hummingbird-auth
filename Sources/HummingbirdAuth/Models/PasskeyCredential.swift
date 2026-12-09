import FluentKit
import Foundation

public final class PasskeyCredential: Model, @unchecked Sendable {
    public static let schema = "passkey_credentials"

    @ID(key: .id)
    public var id: UUID?

    @Field(key: "user_id")
    public var userID: UUID

    @Field(key: "name")
    public var name: String

    @Field(key: "credential_id")
    public var credentialID: String

    @Field(key: "public_key")
    public var publicKey: String

    @Field(key: "sign_count")
    public var signCount: Int64

    @OptionalField(key: "transports")
    public var transports: String?

    /// The authenticator model's AAGUID as a lowercase UUID string, for
    /// example `fbfc3007-154e-4ecc-8c0b-6e020557d7bd`. An authenticator that
    /// does not identify its model sends all zeros.
    @OptionalField(key: "aaguid")
    public var aaguid: String?

    /// The COSE identifier of the passkey's signature algorithm, or nil for
    /// a passkey stored before the library recorded it. See ``algorithm``.
    @OptionalField(key: "algorithm")
    public var coseAlgorithm: Int?

    @Timestamp(key: "created_at", on: .create)
    public var createdAt: Date?

    @Timestamp(key: "updated_at", on: .update)
    public var updatedAt: Date?

    public init() {}

    public init(
        id: UUID? = nil,
        userID: UUID,
        name: String,
        credentialID: String,
        publicKey: String,
        signCount: Int64,
        transports: String? = nil,
        aaguid: String? = nil
    ) {
        self.id = id
        self.userID = userID
        self.name = name
        self.credentialID = credentialID
        self.publicKey = publicKey
        self.signCount = signCount
        self.transports = transports
        self.aaguid = aaguid
    }
}

extension PasskeyCredential {
    /// The passkey's signature algorithm, if it is known.
    ///
    /// At registration this is what the registering browser declared. Each
    /// sign-in then overwrites it with the algorithm the signature was
    /// verified with, which is also how a passkey registered before the
    /// column existed gets a value. It is for showing people which kind of
    /// key a passkey is. Do not base a privilege on it: use the session's
    /// algorithm (`AuthSession.signInAlgorithm`, `context.signInAlgorithm`),
    /// which is recorded from a verified signature.
    public var algorithm: PasskeyAlgorithm? {
        get { coseAlgorithm.flatMap(PasskeyAlgorithm.init(rawValue:)) }
        set { coseAlgorithm = newValue?.rawValue }
    }

    /// The spelling the `aaguid` column holds: lowercase, as the FIDO
    /// metadata service and the published AAGUID lists write it.
    static func aaguidString(_ uuid: UUID) -> String {
        uuid.uuidString.lowercased()
    }

    /// The `aaguid` column's spelling of a stored value, or nil when the value
    /// holds no UUID.
    ///
    /// Releases before 2026-12-09 stored Swift's description of the
    /// swift-webauthn type, `AuthenticatorAttestationGloballyUniqueID(id: …)`,
    /// so this accepts that form as well as a bare UUID in either case.
    static func normalizedAAGUID(_ stored: String) -> String? {
        var text = Substring(stored)
        let prefix = "AuthenticatorAttestationGloballyUniqueID(id: "
        if text.hasPrefix(prefix), text.hasSuffix(")") {
            text = text.dropFirst(prefix.count).dropLast()
        }
        return UUID(uuidString: String(text)).map(aaguidString)
    }
}

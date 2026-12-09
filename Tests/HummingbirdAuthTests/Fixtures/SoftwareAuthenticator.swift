import Crypto
import Foundation

@testable import HummingbirdAuthCore

/// A test-only WebAuthn authenticator that produces the JSON a browser would
/// send to the passkey routes, so the tests can drive real registration and
/// sign-in ceremonies without a browser or a hardware key.
///
/// It holds one credential, ES256 (P-256) unless made with one of the other
/// factories, and uses the `none` attestation format, which is what platform
/// passkeys send. Every value a relying party is supposed to check can be
/// overridden per call, so a test can send a response that is wrong in
/// exactly one way.
struct SoftwareAuthenticator: Sendable {
    static let defaultRelyingPartyID = "example.com"
    static let defaultOrigin = "https://example.com"

    let credentialID: [UInt8]

    /// This credential's public key as a COSE_Key.
    let cosePublicKey: [UInt8]

    /// Signs with this credential's private key, in the signature encoding
    /// WebAuthn uses for the algorithm.
    private let sign: @Sendable (Data) throws -> [UInt8]

    private init(credentialID: [UInt8]?, cosePublicKey: [UInt8], sign: @escaping @Sendable (Data) throws -> [UInt8]) {
        self.credentialID = credentialID ?? (0..<16).map { _ in UInt8.random(in: .min ... .max) }
        self.cosePublicKey = cosePublicKey
        self.sign = sign
    }

    /// An ES256 credential: an EC2 key on P-256.
    init(credentialID: [UInt8]? = nil) {
        let key = P256.Signing.PrivateKey()
        let raw = [UInt8](key.publicKey.rawRepresentation)
        self.init(
            credentialID: credentialID,
            cosePublicKey: CBOR.map([
                (CBOR.int(1), CBOR.int(2)),  // kty: EC2
                (CBOR.int(3), CBOR.int(-7)),  // alg: ES256
                (CBOR.int(-1), CBOR.int(1)),  // crv: P-256
                (CBOR.int(-2), CBOR.bytes(Array(raw[0..<32]))),  // x
                (CBOR.int(-3), CBOR.bytes(Array(raw[32..<64]))),  // y
            ]),
            sign: { [UInt8](try key.signature(for: $0).derRepresentation) }
        )
    }

    /// An ES384 credential: an EC2 key on P-384.
    static func es384() -> SoftwareAuthenticator {
        let key = P384.Signing.PrivateKey()
        let raw = [UInt8](key.publicKey.rawRepresentation)
        return SoftwareAuthenticator(
            credentialID: nil,
            cosePublicKey: CBOR.map([
                (CBOR.int(1), CBOR.int(2)),  // kty: EC2
                (CBOR.int(3), CBOR.int(-35)),  // alg: ES384
                (CBOR.int(-1), CBOR.int(2)),  // crv: P-384
                (CBOR.int(-2), CBOR.bytes(Array(raw[0..<48]))),  // x
                (CBOR.int(-3), CBOR.bytes(Array(raw[48..<96]))),  // y
            ]),
            sign: { [UInt8](try key.signature(for: $0).derRepresentation) }
        )
    }

    /// An ML-DSA-65 credential: an AKP key (RFC 9964).
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    static func mlDSA65() throws -> SoftwareAuthenticator {
        let key = try MLDSA65.PrivateKey()
        return SoftwareAuthenticator(
            credentialID: nil,
            cosePublicKey: akpCOSEPublicKey(algorithm: -49, publicKey: [UInt8](key.publicKey.rawRepresentation)),
            sign: { [UInt8](try key.signature(for: $0)) }
        )
    }

    /// An ML-DSA-87 credential: an AKP key (RFC 9964).
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    static func mlDSA87() throws -> SoftwareAuthenticator {
        let key = try MLDSA87.PrivateKey()
        return SoftwareAuthenticator(
            credentialID: nil,
            cosePublicKey: akpCOSEPublicKey(algorithm: -50, publicKey: [UInt8](key.publicKey.rawRepresentation)),
            sign: { [UInt8](try key.signature(for: $0)) }
        )
    }

    /// The credential ID as the routes and the database spell it.
    var credentialIDBase64URL: String { encodeBase64URL(Data(credentialID)) }

    // MARK: - Registration

    /// The `PublicKeyCredential` JSON that `navigator.credentials.create()`
    /// would return for `challenge`.
    ///
    /// - Parameters:
    ///   - cosePublicKey: Overrides the public key in the attested
    ///     credential data, to register a key of another algorithm.
    ///   - aaguid: The 16 bytes that identify the authenticator's model.
    func registrationCredentialJSON(
        challenge: [UInt8],
        origin: String = defaultOrigin,
        relyingPartyID: String = defaultRelyingPartyID,
        cosePublicKey: [UInt8]? = nil,
        aaguid: [UInt8] = [UInt8](repeating: 0, count: 16)
    ) -> String {
        let clientData = Self.clientDataJSON(type: "webauthn.create", challenge: challenge, origin: origin)

        // Flags: user present, user verified, attested credential data included.
        var authData = Self.authenticatorDataPrefix(relyingPartyID: relyingPartyID, flags: 0x45, signCount: 0)
        authData += aaguid
        authData += [UInt8(credentialID.count >> 8), UInt8(credentialID.count & 0xFF)]
        authData += credentialID
        authData += cosePublicKey ?? self.cosePublicKey

        let attestationObject = CBOR.map([
            (CBOR.text("fmt"), CBOR.text("none")),
            (CBOR.text("attStmt"), CBOR.map([])),
            (CBOR.text("authData"), CBOR.bytes(authData)),
        ])

        return """
            {"id":"\(credentialIDBase64URL)","rawId":"\(credentialIDBase64URL)","type":"public-key",\
            "response":{"clientDataJSON":"\(Self.base64URL(clientData))",\
            "attestationObject":"\(Self.base64URL(attestationObject))"}}
            """
    }

    // MARK: - Authentication

    /// The `PublicKeyCredential` JSON that `navigator.credentials.get()` would
    /// return for `challenge`.
    ///
    /// - Parameters:
    ///   - signCount: The authenticator's signature counter. Passkeys that
    ///     sync between devices always send 0.
    ///   - forger: Signs with another authenticator's key, as a forged
    ///     assertion would.
    func assertionCredentialJSON(
        challenge: [UInt8],
        signCount: UInt32 = 0,
        origin: String = defaultOrigin,
        relyingPartyID: String = defaultRelyingPartyID,
        signedBy forger: SoftwareAuthenticator? = nil
    ) throws -> String {
        let clientData = Self.clientDataJSON(type: "webauthn.get", challenge: challenge, origin: origin)
        // Flags: user present, user verified.
        let authData = Self.authenticatorDataPrefix(relyingPartyID: relyingPartyID, flags: 0x05, signCount: signCount)

        // The signature covers the authenticator data followed by the SHA-256
        // of the client data, whatever the credential's algorithm.
        let signedData = Data(authData) + Data(SHA256.hash(data: Data(clientData)))
        let signature = try (forger ?? self).sign(signedData)

        return """
            {"id":"\(credentialIDBase64URL)","rawId":"\(credentialIDBase64URL)","type":"public-key",\
            "response":{"clientDataJSON":"\(Self.base64URL(clientData))",\
            "authenticatorData":"\(Self.base64URL(authData))",\
            "signature":"\(Self.base64URL(signature))"}}
            """
    }

    // MARK: - Pieces

    private static func clientDataJSON(type: String, challenge: [UInt8], origin: String) -> [UInt8] {
        Array(#"{"type":"\#(type)","challenge":"\#(base64URL(challenge))","origin":"\#(origin)"}"#.utf8)
    }

    /// The fixed 37-byte start of authenticator data: the SHA-256 of the
    /// relying party ID, a flags byte, and a big-endian signature counter.
    private static func authenticatorDataPrefix(relyingPartyID: String, flags: UInt8, signCount: UInt32) -> [UInt8] {
        [UInt8](SHA256.hash(data: Data(relyingPartyID.utf8))) + [flags]
            + [UInt8(signCount >> 24), UInt8((signCount >> 16) & 0xFF), UInt8((signCount >> 8) & 0xFF), UInt8(signCount & 0xFF)]
    }

    private static func base64URL(_ bytes: [UInt8]) -> String { encodeBase64URL(Data(bytes)) }
}

/// A COSE_Key for an RSA public key with a made-up modulus of `bits` bits.
///
/// No private key exists for it, so it is only good for tests that must be
/// refused before, or instead of, a signature check.
///
/// - Parameter algorithm: The COSE algorithm identifier, for example -257
///   for RS256 or -65535 for RS1.
func rsaCOSEPublicKey(bits: Int, algorithm: Int) -> [UInt8] {
    var modulus = [UInt8](repeating: 0xAB, count: bits / 8)
    modulus[0] = 0xC1  // top bit set, so the modulus really is `bits` long
    modulus[modulus.count - 1] = 0x01  // odd
    return CBOR.map([
        (CBOR.int(1), CBOR.int(3)),  // kty: RSA
        (CBOR.int(3), CBOR.int(algorithm)),
        (CBOR.int(-1), CBOR.bytes(modulus)),  // n
        (CBOR.int(-2), CBOR.bytes([0x01, 0x00, 0x01])),  // e = 65537
    ])
}

/// A COSE_Key of the Algorithm Key Pair type, which ML-DSA uses (RFC 9964).
func akpCOSEPublicKey(algorithm: Int, publicKey: [UInt8]) -> [UInt8] {
    CBOR.map([
        (CBOR.int(1), CBOR.int(7)),  // kty: AKP
        (CBOR.int(3), CBOR.int(algorithm)),
        (CBOR.int(-1), CBOR.bytes(publicKey)),  // pub
    ])
}

/// Just enough CBOR encoding to build COSE keys and attestation objects.
private enum CBOR {
    static func int(_ value: Int) -> [UInt8] {
        value >= 0 ? head(major: 0, UInt64(value)) : head(major: 1, UInt64(-1 - value))
    }

    static func bytes(_ value: [UInt8]) -> [UInt8] { head(major: 2, UInt64(value.count)) + value }

    static func text(_ value: String) -> [UInt8] { head(major: 3, UInt64(value.utf8.count)) + Array(value.utf8) }

    /// A map from already-encoded keys to already-encoded values.
    static func map(_ pairs: [(key: [UInt8], value: [UInt8])]) -> [UInt8] {
        head(major: 5, UInt64(pairs.count)) + pairs.flatMap { $0.key + $0.value }
    }

    /// The initial bytes of a data item: the major type and its argument.
    private static func head(major: UInt8, _ argument: UInt64) -> [UInt8] {
        let type = major << 5
        switch argument {
        case 0..<24: return [type | UInt8(argument)]
        case 24..<0x100: return [type | 24, UInt8(argument)]
        case 0x100..<0x1_0000: return [type | 25, UInt8(argument >> 8), UInt8(argument & 0xFF)]
        default:
            return [type | 26] + (0..<4).reversed().map { UInt8((argument >> (UInt64($0) * 8)) & 0xFF) }
        }
    }
}

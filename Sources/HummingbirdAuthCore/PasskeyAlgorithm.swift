/// A signature algorithm a passkey may use.
///
/// The raw value is the algorithm's COSE identifier, which is the number a
/// browser sees in `pubKeyCredParams` and the number stored inside a passkey's
/// public key.
///
/// RS1 (RSA with SHA-1) is deliberately not a case, so no configuration can
/// accept it.
public enum PasskeyAlgorithm: Int, Sendable, Hashable, CaseIterable {
    /// ML-DSA-65 (FIPS 204). Post-quantum.
    case mlDSA65 = -49
    /// ML-DSA-87 (FIPS 204). Post-quantum.
    case mlDSA87 = -50
    /// ECDSA on P-256 with SHA-256. What nearly every passkey uses today.
    case es256 = -7
    /// ECDSA on P-384 with SHA-384.
    case es384 = -35
    /// ECDSA on P-521 with SHA-512.
    case es512 = -36
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    case rs256 = -257
    /// RSASSA-PKCS1-v1_5 with SHA-384.
    case rs384 = -258
    /// RSASSA-PKCS1-v1_5 with SHA-512.
    case rs512 = -259
    /// RSASSA-PSS with SHA-256.
    case ps256 = -37
    /// RSASSA-PSS with SHA-384.
    case ps384 = -38
    /// RSASSA-PSS with SHA-512.
    case ps512 = -39

    /// The algorithm's usual name, for showing to people: `ML-DSA-65`, `ES256`.
    public var name: String {
        switch self {
        case .mlDSA65: "ML-DSA-65"
        case .mlDSA87: "ML-DSA-87"
        case .es256: "ES256"
        case .es384: "ES384"
        case .es512: "ES512"
        case .rs256: "RS256"
        case .rs384: "RS384"
        case .rs512: "RS512"
        case .ps256: "PS256"
        case .ps384: "PS384"
        case .ps512: "PS512"
        }
    }

    /// Whether the algorithm is believed to resist attack by a quantum computer.
    public var isQuantumResistant: Bool {
        switch self {
        case .mlDSA65, .mlDSA87:
            return true
        case .es256, .es384, .es512, .rs256, .rs384, .rs512, .ps256, .ps384, .ps512:
            return false
        }
    }
}

extension Array where Element == PasskeyAlgorithm {
    /// ML-DSA-65, then ML-DSA-87, then ES256.
    ///
    /// An authenticator that can make an ML-DSA passkey makes one, and every
    /// other authenticator makes the ES256 passkey it makes today. This is the
    /// default for ``PasskeyConfiguration/algorithms``.
    public static var postQuantumPreferred: [PasskeyAlgorithm] {
        [.mlDSA65, .mlDSA87, .es256]
    }
}

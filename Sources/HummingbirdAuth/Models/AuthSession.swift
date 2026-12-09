import FluentKit
import Foundation
import HummingbirdAuthCore
import Logging

public final class AuthSession: Model, @unchecked Sendable {
    public static let schema = "auth_sessions"

    @ID(key: .id)
    public var id: UUID?

    @Field(key: "user_id")
    public var userID: UUID

    @Field(key: "token")
    public var token: String

    @Field(key: "expires_at")
    public var expiresAt: Date

    @OptionalField(key: "flash_messages_json")
    public var flashMessagesJSON: String?

    @OptionalField(key: "masquerade_user_id")
    public var masqueradeUserID: UUID?

    @OptionalField(key: "real_user_id")
    public var realUserID: UUID?

    @Field(key: "csrf_token")
    public var csrfToken: String

    /// The COSE identifier of the algorithm that verified the sign-in this
    /// session came from. See ``signInAlgorithm``.
    @OptionalField(key: "algorithm")
    public var coseAlgorithm: Int?

    @Timestamp(key: "created_at", on: .create)
    public var createdAt: Date?

    public init() {}

    /// - Parameter signInAlgorithm: The algorithm the sign-in's signature
    ///   was verified with. Pass it only from a verified signature.
    public init(userID: UUID, token: String, expiresAt: Date, signInAlgorithm: PasskeyAlgorithm? = nil) {
        self.userID = userID
        self.token = token
        self.expiresAt = expiresAt
        self.csrfToken = generateSecureToken()
        self.coseAlgorithm = signInAlgorithm?.rawValue
    }

    /// The algorithm of the passkey signature that established this session.
    ///
    /// Nil for a session created by registering (registration verifies no
    /// signature) and for sessions created before the library recorded it.
    /// `SessionMiddleware` copies it to `context.signInAlgorithm`.
    public var signInAlgorithm: PasskeyAlgorithm? {
        coseAlgorithm.flatMap(PasskeyAlgorithm.init(rawValue:))
    }

    public var isExpired: Bool {
        expiresAt < Date()
    }

    // MARK: - Flash Messages

    public func addFlash(_ level: FlashMessage.Level, _ text: String) {
        var messages = consumeFlashMessagesInternal()
        messages.append(FlashMessage(level, text))
        flashMessagesJSON = try? String(data: JSONEncoder().encode(messages), encoding: .utf8)
    }

    public func consumeFlashMessages() -> [FlashMessage] {
        let messages = consumeFlashMessagesInternal()
        flashMessagesJSON = nil
        return messages
    }

    private func consumeFlashMessagesInternal() -> [FlashMessage] {
        guard let json = flashMessagesJSON, let data = json.data(using: .utf8) else {
            return []
        }
        return (try? JSONDecoder().decode([FlashMessage].self, from: data)) ?? []
    }

    // MARK: - Cleanup

    /// Delete every session that has expired.
    ///
    /// - Parameter logger: If given, the number of sessions deleted is
    ///   logged to it. Nothing is logged when there were none.
    public static func cleanupExpired(on database: Database, logger: Logger? = nil) async throws {
        let now = Date()
        // The count is only for the log, so a caller with no logger does not
        // pay for the query. It is taken before the delete, so it can be one
        // too many if a session is deleted in between.
        let expired = logger == nil ? 0 : try await AuthSession.query(on: database)
            .filter(\.$expiresAt < now)
            .count()
        try await AuthSession.query(on: database)
            .filter(\.$expiresAt < now)
            .delete()
        if expired > 0 {
            logger?.notice("Expired sessions deleted", metadata: ["cause": "expiry cleanup", "sessions": "\(expired)"])
        }
    }
}

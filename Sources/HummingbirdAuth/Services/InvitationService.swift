import FluentKit
import Foundation
import HummingbirdAuthCore
import Logging

public enum InvitationError: Error, Sendable {
    case notFound
    case expired
    case alreadyConsumed
}

/// Manages single-use invitation tokens for registration.
public struct InvitationService: Sendable {
    private let db: Database
    private let logger: Logger
    private let defaultTTL: TimeInterval

    public init(db: Database, logger: Logger, config: InvitationConfiguration = .init()) {
        self.db = db
        self.logger = logger
        self.defaultTTL = config.tokenTTL
    }

    /// Create a new invitation token.
    public func createInvitation(
        email: String? = nil,
        invitedByID: UUID? = nil,
        expiresIn: TimeInterval? = nil
    ) async throws -> Invitation {
        let token = generateSecureToken()
        let email = email.map(normalizeEmail).flatMap { $0.isEmpty ? nil : $0 }
        let invitation = Invitation(
            token: token,
            email: email,
            invitedByID: invitedByID,
            expiresAt: Date().addingTimeInterval(expiresIn ?? defaultTTL)
        )
        try await invitation.save(on: db)
        logger.info("Invitation created: \(token.prefix(8))... for \(email ?? "anyone")")
        return invitation
    }

    /// Validate an invitation token. Throws if invalid, expired, or consumed.
    public func validateToken(_ token: String) async throws -> Invitation {
        guard let invitation = try await Invitation.query(on: db)
            .filter(\.$token == token)
            .first()
        else {
            throw InvitationError.notFound
        }

        guard invitation.consumedAt == nil else {
            throw InvitationError.alreadyConsumed
        }

        guard invitation.expiresAt > Date() else {
            throw InvitationError.expired
        }

        return invitation
    }

    /// Consume an invitation for one account, atomically.
    ///
    /// The invitation is marked with a single conditional `UPDATE`, so of any
    /// number of concurrent callers the database lets exactly one find it
    /// unconsumed. The others throw ``InvitationError/alreadyConsumed``.
    ///
    /// Call this inside the transaction that creates whatever the invitation
    /// grants, so that losing the race rolls the rest back.
    ///
    /// Returns a `ConsumedInvitation` DTO describing the now-consumed
    /// invitation so callers can pass it to registration callbacks without
    /// re-fetching or projecting the Fluent model themselves.
    ///
    /// - Parameter database: The database to write to. Pass a transaction to
    ///   consume the invitation together with other changes; defaults to the
    ///   service's own database.
    /// - Note: Fluent does not report how many rows an `UPDATE` changed, so
    ///   the winner is identified by reading back who consumed the
    ///   invitation. Two concurrent calls for the *same* account therefore
    ///   both succeed, which still leaves the invitation with one account.
    ///   A caller that grants something per call rather than per account
    ///   must check for that itself after this returns.
    @discardableResult
    public func consumeInvitation(
        _ invitation: Invitation,
        consumedByID: UUID,
        on database: (any Database)? = nil
    ) async throws -> ConsumedInvitation {
        let db = database ?? self.db
        let id = try invitation.requireID()

        try await Invitation.query(on: db)
            .filter(\.$id == id)
            .filter(\.$consumedAt == nil)
            .set(\.$consumedAt, to: Date())
            .set(\.$consumedByID, to: consumedByID)
            .update()

        guard let fresh = try await Invitation.find(id, on: db),
            fresh.consumedByID == consumedByID,
            let consumedAt = fresh.consumedAt
        else {
            throw InvitationError.alreadyConsumed
        }
        logger.info("Invitation consumed: \(fresh.token.prefix(8))... by \(consumedByID)")
        return ConsumedInvitation(
            id: id,
            token: fresh.token,
            email: fresh.email,
            invitedByID: fresh.invitedByID,
            expiresAt: fresh.expiresAt,
            consumedAt: consumedAt,
            consumedByID: consumedByID
        )
    }

}

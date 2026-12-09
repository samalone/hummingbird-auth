import FluentKit
import FluentSQL
import Foundation
import HummingbirdAuthCore

/// Bridges `AuthUser` with Fluent's `Model`, adding query capabilities
/// needed by the auth services.
///
/// Apps should conform their User model to this protocol:
/// ```swift
/// extension AppUser: FluentAuthUser {
///     static let emailFieldKey: FieldKey = "email"
/// }
/// ```
public protocol FluentAuthUser: AuthUser, Model where IDValue == UUID {
    /// The Fluent field key for the email column.
    static var emailFieldKey: FieldKey { get }

    /// The Fluent field key for the is-admin column. Defaults to `"is_admin"`.
    static var isAdminFieldKey: FieldKey { get }

    /// Required empty init for Fluent.
    init()
}

extension FluentAuthUser {
    /// Most apps follow the example convention.
    public static var isAdminFieldKey: FieldKey { "is_admin" }

    /// Find a user by email address, ignoring case and surrounding
    /// whitespace.
    ///
    /// The library stores addresses through ``normalizeEmail(_:)``, but an
    /// app's existing rows may hold mixed case, so on an SQL database the
    /// stored value is lowercased in the query too. SQLite's `lower()` folds
    /// ASCII letters only; Postgres folds all of them. On a database without
    /// SQL the match is exact against the normalized address.
    public static func findByEmail(_ email: String, on db: Database) async throws -> Self? {
        let normalized = normalizeEmail(email)
        let field: DatabaseQuery.Field
        if db is any SQLDatabase {
            field = .sql(SQLFunction("lower", args: SQLColumn(emailFieldKey.description, table: Self.schemaOrAlias)))
        } else {
            field = .path([emailFieldKey], schema: Self.schemaOrAlias)
        }
        return try await Self.query(on: db)
            .filter(field, .equal, .bind(normalized))
            .first()
    }

    /// Count the number of users flagged as admins.
    public static func countAdmins(on db: Database) async throws -> Int {
        try await Self.query(on: db)
            .filter(.path([isAdminFieldKey], schema: Self.schema), .equal, .bind(true))
            .count()
    }
}

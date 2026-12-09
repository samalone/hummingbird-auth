import FluentKit
import HummingbirdFluent

/// Add all hummingbird-auth migrations to the Fluent instance.
///
/// Call this after adding your app's User table migration.
/// - Parameters:
///   - fluent: The Fluent instance.
///   - userTable: Schema name of your User model (default: "users").
public func addAuthMigrations(to fluent: Fluent, userTable: String = "users") async {
    await fluent.migrations.add(CreatePasskeyChallenges())
    await fluent.migrations.add(CreatePasskeyCredentials(userTable: userTable))
    await fluent.migrations.add(CreateAuthSessions(userTable: userTable))
    await fluent.migrations.add(CreateInvitations(userTable: userTable))
    await fluent.migrations.add(NormalizePasskeyAAGUIDs())
    await fluent.migrations.add(AddPasskeyCredentialAlgorithm())
    await fluent.migrations.add(AddAuthSessionAlgorithm())
}

public struct CreatePasskeyChallenges: AsyncMigration {
    public init() {}

    public func prepare(on database: Database) async throws {
        try await database.schema(PasskeyChallenge.schema)
            .id()
            .field("challenge", .string, .required)
            .field("type", .string, .required)
            .field("expires_at", .datetime, .required)
            .field("registration_email", .string)
            .field("registration_display_name", .string)
            .field("registration_invitation_token", .string)
            .field("created_at", .datetime)
            .unique(on: "challenge")
            .create()
    }

    public func revert(on database: Database) async throws {
        try await database.schema(PasskeyChallenge.schema).delete()
    }
}

public struct CreatePasskeyCredentials: AsyncMigration {
    let userTable: String

    public init(userTable: String = "users") {
        self.userTable = userTable
    }

    public func prepare(on database: Database) async throws {
        try await database.schema(PasskeyCredential.schema)
            .id()
            .field("user_id", .uuid, .required,
                   .references(userTable, "id", onDelete: .cascade))
            .field("name", .string, .required)
            .field("credential_id", .string, .required)
            .field("public_key", .string, .required)
            .field("sign_count", .int64, .required)
            .field("transports", .string)
            .field("aaguid", .string)
            .field("created_at", .datetime)
            .field("updated_at", .datetime)
            .unique(on: "credential_id")
            .create()
    }

    public func revert(on database: Database) async throws {
        try await database.schema(PasskeyCredential.schema).delete()
    }
}

public struct CreateAuthSessions: AsyncMigration {
    let userTable: String

    public init(userTable: String = "users") {
        self.userTable = userTable
    }

    public func prepare(on database: Database) async throws {
        try await database.schema(AuthSession.schema)
            .id()
            .field("user_id", .uuid, .required,
                   .references(userTable, "id", onDelete: .cascade))
            .field("token", .string, .required)
            .field("expires_at", .datetime, .required)
            .field("flash_messages_json", .string)
            .field("masquerade_user_id", .uuid)
            .field("real_user_id", .uuid)
            .field("csrf_token", .string, .required)
            .field("created_at", .datetime)
            .unique(on: "token")
            .create()
    }

    public func revert(on database: Database) async throws {
        try await database.schema(AuthSession.schema).delete()
    }
}

public struct CreateInvitations: AsyncMigration {
    let userTable: String

    public init(userTable: String = "users") {
        self.userTable = userTable
    }

    public func prepare(on database: Database) async throws {
        try await database.schema(Invitation.schema)
            .id()
            .field("token", .string, .required)
            .field("email", .string)
            .field("invited_by_id", .uuid,
                   .references(userTable, "id", onDelete: .cascade))
            .field("expires_at", .datetime, .required)
            .field("consumed_at", .datetime)
            .field("consumed_by_id", .uuid,
                   .references(userTable, "id", onDelete: .setNull))
            .field("created_at", .datetime)
            .unique(on: "token")
            .create()
    }

    public func revert(on database: Database) async throws {
        try await database.schema(Invitation.schema).delete()
    }
}

/// Rewrites each stored AAGUID as a lowercase UUID string.
///
/// Releases before 2026-12-09 stored Swift's description of the swift-webauthn
/// type instead, `AuthenticatorAttestationGloballyUniqueID(id: …)`. A value
/// that holds no UUID is left as it is. Reverting does nothing: the old form
/// carried no more information.
public struct NormalizePasskeyAAGUIDs: AsyncMigration {
    public init() {}

    public func prepare(on database: Database) async throws {
        // Only these columns are read, so the migration keeps working when
        // later migrations add columns to the model.
        let credentials = try await PasskeyCredential.query(on: database)
            .field(\.$id)
            .field(\.$aaguid)
            .field(\.$updatedAt)
            .filter(\.$aaguid != nil)
            .all()
        for credential in credentials {
            guard let id = credential.id, let stored = credential.aaguid,
                let normalized = PasskeyCredential.normalizedAAGUID(stored), normalized != stored
            else { continue }
            try await PasskeyCredential.query(on: database)
                .filter(\.$id == id)
                .set(\.$aaguid, to: normalized)
                // Fluent stamps `updated_at` on every update unless it is set.
                // It records when the passkey last signed in, so keep it.
                .set(\.$updatedAt, to: credential.updatedAt)
                .update()
        }
    }

    public func revert(on database: Database) async throws {}
}

/// Adds `algorithm` to the passkeys: the COSE identifier of each passkey's
/// signature algorithm. Existing rows start empty and are filled in when the
/// passkey next signs in.
public struct AddPasskeyCredentialAlgorithm: AsyncMigration {
    public init() {}

    public func prepare(on database: Database) async throws {
        try await database.schema(PasskeyCredential.schema)
            .field("algorithm", .int)
            .update()
    }

    public func revert(on database: Database) async throws {
        try await database.schema(PasskeyCredential.schema)
            .deleteField("algorithm")
            .update()
    }
}

/// Adds `algorithm` to the sessions: the COSE identifier of the algorithm
/// that verified the sign-in each session came from. Existing sessions keep
/// it empty.
public struct AddAuthSessionAlgorithm: AsyncMigration {
    public init() {}

    public func prepare(on database: Database) async throws {
        try await database.schema(AuthSession.schema)
            .field("algorithm", .int)
            .update()
    }

    public func revert(on database: Database) async throws {
        try await database.schema(AuthSession.schema)
            .deleteField("algorithm")
            .update()
    }
}

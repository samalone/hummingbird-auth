import FluentKit
import Foundation
import Testing

@testable import HummingbirdAuth
@testable import HummingbirdAuthCore

/// The `aaguid` column holds the authenticator model's AAGUID as a lowercase
/// UUID string, both for new passkeys and for rows stored in the older form.
@Suite("Passkey AAGUID")
struct PasskeyAAGUIDTests {
    /// iCloud Keychain's AAGUID, as bytes and as the column should hold it.
    static let aaguidBytes: [UInt8] = [
        0xFB, 0xFC, 0x30, 0x07, 0x15, 0x4E, 0x4E, 0xCC, 0x8C, 0x0B, 0x6E, 0x02, 0x05, 0x57, 0xD7, 0xBD,
    ]
    static let aaguidString = "fbfc3007-154e-4ecc-8c0b-6e020557d7bd"
    static let oldForm = "AuthenticatorAttestationGloballyUniqueID(id: FBFC3007-154E-4ECC-8C0B-6E020557D7BD)"

    @Test("A new passkey stores its AAGUID as a lowercase UUID")
    func registrationStoresBareUUID() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            let invitation = try await app.createInvitation()
            let challenge = try await app.registrationChallenge(email: "ada@example.com", token: invitation.token)
            let response = try await app.finishRegistration(
                challenge: challenge,
                credentialJSON: authenticator.registrationCredentialJSON(challenge: challenge, aaguid: Self.aaguidBytes))
            #expect(response.status == .ok)

            let stored = try await app.storedCredential(for: authenticator)
            #expect(stored?.aaguid == Self.aaguidString)
        }
    }

    @Test("An authenticator that does not identify its model stores the all-zero AAGUID")
    func anonymousAuthenticator() async throws {
        try await withPasskeyApp { app in
            let authenticator = SoftwareAuthenticator()
            _ = try await app.register(authenticator, email: "ada@example.com")
            let stored = try await app.storedCredential(for: authenticator)
            #expect(stored?.aaguid == "00000000-0000-0000-0000-000000000000")
        }
    }

    @Test(
        "A stored value is normalized to a lowercase UUID",
        arguments: [
            (oldForm, aaguidString),
            ("FBFC3007-154E-4ECC-8C0B-6E020557D7BD", aaguidString),
            (aaguidString, aaguidString),
        ])
    func normalizes(stored: String, expected: String) {
        #expect(PasskeyCredential.normalizedAAGUID(stored) == expected)
    }

    @Test(
        "A stored value that holds no UUID is not normalized",
        arguments: [
            "", "not a uuid", "AuthenticatorAttestationGloballyUniqueID(id: )",
            "AuthenticatorAttestationGloballyUniqueID(id: FBFC3007-154E-4ECC-8C0B-6E020557D7BD",
            "Other(id: FBFC3007-154E-4ECC-8C0B-6E020557D7BD)",
        ])
    func leavesOtherValues(stored: String) {
        #expect(PasskeyCredential.normalizedAAGUID(stored) == nil)
    }

    @Test("addAuthMigrations runs the migration")
    func migrationIsRegistered() async throws {
        try await withPasskeyApp { app in
            let names = try await MigrationLog.query(on: app.db).all().map(\.name)
            #expect(names.contains { $0.hasSuffix("NormalizePasskeyAAGUIDs") })
        }
    }

    @Test("The migration rewrites old-form rows and leaves the rest of each row alone")
    func migrationRewritesOldRows() async throws {
        try await withPasskeyApp { app in
            func store(aaguid: String?) async throws -> PasskeyCredential {
                let user = TestUser(displayName: "Stored", email: "\(UUID().uuidString)@example.com")
                try await user.save(on: app.db)
                let credential = PasskeyCredential(
                    userID: try user.requireID(), name: "Stored", credentialID: UUID().uuidString,
                    publicKey: "key", signCount: 7, aaguid: aaguid)
                try await credential.save(on: app.db)
                return credential
            }
            let old = try await store(aaguid: Self.oldForm)
            let current = try await store(aaguid: Self.aaguidString)
            let none = try await store(aaguid: nil)
            let odd = try await store(aaguid: "not a uuid")

            // Age the rows, so a migration that touched `updated_at` shows.
            let earlier = Date(timeIntervalSince1970: 1_700_000_000)
            try await PasskeyCredential.query(on: app.db).set(\.$updatedAt, to: earlier).update()
            let before = try await PasskeyCredential.find(old.requireID(), on: app.db)
            try #require(before?.updatedAt == earlier)

            try await NormalizePasskeyAAGUIDs().prepare(on: app.db)

            func reloaded(_ credential: PasskeyCredential) async throws -> PasskeyCredential {
                try #require(try await PasskeyCredential.find(credential.requireID(), on: app.db))
            }
            let migrated = try await reloaded(old)
            #expect(migrated.aaguid == Self.aaguidString)
            #expect(migrated.updatedAt == earlier)
            #expect(migrated.signCount == 7)
            #expect(migrated.credentialID == old.credentialID)
            #expect(migrated.userID == old.userID)
            #expect(try await reloaded(current).aaguid == Self.aaguidString)
            #expect(try await reloaded(none).aaguid == nil)
            #expect(try await reloaded(odd).aaguid == "not a uuid")

            // Running it again changes nothing.
            try await NormalizePasskeyAAGUIDs().prepare(on: app.db)
            #expect(try await reloaded(old).aaguid == Self.aaguidString)
        }
    }
}

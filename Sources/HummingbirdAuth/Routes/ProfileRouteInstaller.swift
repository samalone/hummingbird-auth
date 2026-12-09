import FluentKit
import Foundation
import Hummingbird
import HummingbirdAuthCore
import Logging

struct ProfileInput: Decodable {
    var display_name: String
    var email: String
}

/// Install profile routes.
///
/// - `GET /profile` — show the profile form
/// - `POST /profile` — update display name and email
///
/// Routes land under whatever `RouterGroup` is passed in, so apps mounted on
/// a sub-path can pass e.g. `router.group(RouterPath("/myapp")).group(context:
/// AuthenticatedContext<AppContext>.self)` and the profile routes will live at
/// `/myapp/profile`.
///
/// The `render` closure receives a `ProfileViewModel` and the request context,
/// and should return a `ResponseGenerator` (typically an `HTML` page wrapping
/// a `ProfileView` from HummingbirdAuthViews in your app's layout).
public func installProfileRoutes<Context: CSRFProtectedContext, Page: ResponseGenerator>(
    on router: RouterGroup<AuthenticatedContext<Context>>,
    db: Database,
    render: @escaping @Sendable (ProfileViewModel, AuthenticatedContext<Context>) -> Page
) where Context.User: FluentAuthUser {

    // The user's passkeys, oldest first, for the profile page.
    @Sendable func passkeys(of userID: UUID) async throws -> [ProfilePasskeyViewModel] {
        try await PasskeyCredential.query(on: db)
            .filter(\.$userID == userID)
            .sort(\.$createdAt, .ascending)
            .all()
            .map {
                ProfilePasskeyViewModel(
                    id: try $0.requireID(), name: $0.name, createdAt: $0.createdAt, algorithm: $0.algorithm)
            }
    }

    router.get("/profile") { request, context -> Response in
        let vm = ProfileViewModel(
            displayName: context.user.displayName,
            email: context.user.email,
            csrfToken: context.csrfToken,
            passkeys: try await passkeys(of: context.user.id!)
        )
        return try render(vm, context).response(from: request, context: context)
    }

    router.post("/profile") { request, context -> Response in
        let input = try await URLEncodedFormDecoder().decode(
            ProfileInput.self, from: request, context: context
        )

        guard var user = try await Context.User.find(context.user.id!, on: db) else {
            throw HTTPError(.notFound)
        }
        let email = normalizeEmail(input.email)
        // Addresses differing only in case are one address, which the
        // users table's own unique index does not know. Checked only when
        // the address changes: `findByEmail` returns one match, so with
        // older rows that differ only in case it could name another account
        // even when the user is keeping their own address.
        if normalizeEmail(user.email) != email,
            let owner = try await Context.User.findByEmail(email, on: db), owner.id != user.id
        {
            throw HTTPError(.conflict, message: "That email address belongs to another account")
        }
        user.displayName = input.display_name.trimmingCharacters(in: .whitespacesAndNewlines)
        user.email = email
        try await user.save(on: db)

        let vm = ProfileViewModel(
            displayName: user.displayName,
            email: user.email,
            savedMessage: "Profile updated.",
            csrfToken: context.csrfToken,
            passkeys: try await passkeys(of: context.user.id!)
        )
        return try render(vm, context).response(from: request, context: context)
    }
}

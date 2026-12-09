import FluentKit
import Foundation
import Hummingbird
import HummingbirdAuthCore

/// Reads the session cookie, loads the session and user, and populates
/// the request context including masquerade state.
///
/// During masquerade, `context.user` is set to the *target* user,
/// `context.masqueradingAs` is the target's display name, and
/// `context.realUserID` is the admin's ID.
///
/// ### Dead session cookies
///
/// A session cookie is dead when it matches no live session (the session
/// expired or was deleted, or the database was reset) or when its session's
/// user can no longer be loaded. A dead cookie is treated as if the browser
/// had not sent it: it is removed from the request the rest of the app sees.
/// Without that, `CSRFMiddleware` would take the cookie for a session, find
/// no token to compare against, and refuse every POST, including the ones
/// that sign the user in again.
///
/// When the browser sends several session cookies, which happens after the
/// cookie path changes, the first one with a live session is used and the
/// others are removed.
///
/// The response does not tell the browser to drop a dead cookie. A cookie is
/// expired by name and path, not by value, so a slow response to a request
/// that carried the dead cookie could remove the new cookie that a sign-in
/// has set in the meantime. The dead cookie is replaced at the next sign-in,
/// and otherwise lapses with its own `Max-Age`.
public struct SessionMiddleware<Context: AuthRequestContextProtocol>: RouterMiddleware
where Context.User: FluentAuthUser {
    private let db: Database
    private let config: SessionConfiguration

    public init(db: Database, config: SessionConfiguration = .init()) {
        self.db = db
        self.config = config
    }

    public func handle(
        _ request: Request,
        context: Context,
        next: (Request, Context) async throws -> Response
    ) async throws -> Response {
        let cookieName = SessionConfiguration.cookieName
        let tokens = request.cookieValues(named: cookieName)
        guard !tokens.isEmpty else {
            return try await next(request, context)
        }

        // Carry on as if the browser had sent no session cookie.
        func continueSignedOut() async throws -> Response {
            try await next(request.keepingCookies(named: cookieName, where: { _ in false }), context)
        }

        // The first cookie, in the order the browser sent them, that has a
        // live session.
        let liveSessions = try await AuthSession.query(on: db)
            .filter(\.$token ~~ tokens)
            .filter(\.$expiresAt > Date())
            .all()
        guard let token = tokens.first(where: { token in liveSessions.contains { $0.token == token } }),
            let session = liveSessions.first(where: { $0.token == token })
        else {
            return try await continueSignedOut()
        }

        // A session whose user can no longer be loaded signs nobody in and
        // offers no CSRF token, so its cookie is as dead as one with no
        // session at all.
        let effectiveUserID = session.masqueradeUserID ?? session.userID
        guard let user = try await Context.User.find(effectiveUserID, on: db) else {
            return try await continueSignedOut()
        }

        var context = context

        // Populate masquerade state, but only if the real user is still an
        // admin. If they were demoted mid-masquerade, end it silently.
        if session.masqueradeUserID != nil, let realID = session.realUserID {
            if let realUser = try await Context.User.find(realID, on: db),
                realUser.isAdmin
            {
                context.user = user
                context.masqueradingAs = user.displayName
                context.realUserID = realID
            } else {
                // Real user is no longer admin — end masquerade.
                session.masqueradeUserID = nil
                session.realUserID = nil
                try await session.save(on: db)
                // Load the original (real) user as the session owner.
                guard let originalUser = try await Context.User.find(session.userID, on: db) else {
                    return try await continueSignedOut()
                }
                context.user = originalUser
            }
        } else {
            context.user = user
        }
        context.csrfToken = session.csrfToken

        // Consume flash messages (one-time display).
        let flashes = session.consumeFlashMessages()
        if !flashes.isEmpty {
            context.flashMessages = flashes
            try await session.save(on: db)
        }

        // Handlers read the session cookie themselves (logout, masquerade),
        // and they read the first one, so make the live one the only one.
        let request = tokens.count == 1 ? request : request.keepingCookies(named: cookieName, where: { $0 == token })
        return try await next(request, context)
    }
}

extension Request {
    /// The values of every cookie of the given name, in the order the browser
    /// sent them.
    func cookieValues(named name: String) -> [String] {
        headers[values: .cookie].flatMap { header in
            header.split(separator: ";").compactMap { pair -> String? in
                let pair = pair.drop(while: \.isWhitespace)
                guard let equals = pair.firstIndex(of: "="), pair[..<equals] == name else { return nil }
                return String(pair[pair.index(after: equals)...])
            }
        }
    }

    /// A copy of the request that keeps a cookie of the given name only where
    /// `keep` accepts its value. Its other cookies and headers are unchanged.
    func keepingCookies(named name: String, where keep: (String) -> Bool) -> Request {
        var head = self.head
        head.headerFields[values: .cookie] = head.headerFields[values: .cookie].compactMap { header in
            let kept = header.split(separator: ";")
                .map { $0.drop(while: \.isWhitespace) }
                .filter { pair in
                    guard let equals = pair.firstIndex(of: "="), pair[..<equals] == name else { return true }
                    return keep(String(pair[pair.index(after: equals)...]))
                }
            return kept.isEmpty ? nil : kept.joined(separator: "; ")
        }
        return Request(head: head, body: self.body)
    }
}

// MARK: - Cookie Helpers

extension Cookie {
    /// Create a session cookie with SameSite=Lax.
    public static func authSession(
        token: String,
        config: SessionConfiguration
    ) -> Cookie {
        Cookie(
            name: SessionConfiguration.cookieName,
            value: token,
            maxAge: Int(config.sessionTTL),
            path: config.cookiePath,
            secure: config.secureCookie,
            httpOnly: true,
            sameSite: .lax
        )
    }

    /// Create an expired session cookie (for logout).
    /// Must use the same attributes as `authSession` so the browser
    /// matches and removes the correct cookie.
    public static func expiredAuthSession(config: SessionConfiguration) -> Cookie {
        Cookie(
            name: SessionConfiguration.cookieName,
            value: "deleted",
            maxAge: 0,
            path: config.cookiePath,
            secure: config.secureCookie,
            httpOnly: true,
            sameSite: .lax
        )
    }
}

import FluentKit
import Foundation
import Hummingbird
import HummingbirdAuthCore
import Logging

/// Reads the session cookie, loads the session and user, and populates
/// the request context including masquerade state.
///
/// During masquerade, `context.user` is set to the *target* user,
/// `context.masqueradingAs` is the target's display name, and
/// `context.realUserID` is the admin's ID. A masquerade ends by itself when
/// its target no longer exists or the admin who started it is no longer an
/// admin: the session's masquerade fields are cleared and the request carries
/// on as the session's owner.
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

        // Carry on as if the browser had sent no session cookie, and say why.
        func continueSignedOut(
            _ reason: Logger.MetadataValue, level: Logger.Level = .notice, _ more: Logger.Metadata = [:]
        ) async throws -> Response {
            var metadata = context.authLogMetadata(request, more)
            metadata["reason"] = reason
            context.logger.log(level: level, "Session cookie ignored", metadata: metadata)
            return try await next(request.keepingCookies(named: cookieName, where: { _ in false }), context)
        }

        // The first cookie, in the order the browser sent them, that has a
        // live session.
        let now = Date()
        let sessions = try await AuthSession.query(on: db)
            .filter(\.$token ~~ tokens)
            .all()
        let liveSessions = sessions.filter { $0.expiresAt > now }
        guard let token = tokens.first(where: { token in liveSessions.contains { $0.token == token } }),
            let session = liveSessions.first(where: { $0.token == token })
        else {
            // Any session found here has expired.
            if let expired = sessions.first {
                return try await continueSignedOut(
                    "session expired", ["session": expired.id.logValue, "user": expired.userID.logValue])
            }
            return try await continueSignedOut("no matching session")
        }

        var context = context
        // Who this request is signed in as. Decided here alone, not from
        // whatever an earlier middleware may have put on the context.
        var signedInUser: Context.User?

        // A masquerade holds only while its target still exists and the
        // admin who started it is still an admin. Otherwise it ends here and
        // the session goes back to being its owner's.
        if let targetID = session.masqueradeUserID {
            let realID = session.realUserID
            let target = try await Context.User.find(targetID, on: db)
            var realUser: Context.User?
            if let realID { realUser = try await Context.User.find(realID, on: db) }

            if let target, let realID, realUser?.isAdmin == true {
                signedInUser = target
                context.masqueradingAs = target.displayName
                context.realUserID = realID
            } else {
                let reason: Logger.MetadataValue =
                    if target == nil {
                        "target user no longer exists"
                    } else if realID == nil {
                        "session has no real user"
                    } else if realUser == nil {
                        "real user no longer exists"
                    } else {
                        "real user is no longer an admin"
                    }
                session.masqueradeUserID = nil
                session.realUserID = nil
                try await session.save(on: db)
                context.logger.warning(
                    "Masquerade ended",
                    metadata: context.authLogMetadata(
                        request,
                        [
                            "reason": reason, "session": session.id.logValue,
                            "user": (realID ?? session.userID).logValue, "target": targetID.logValue,
                        ]))
            }
        }

        // A session whose user can no longer be loaded signs nobody in and
        // offers no CSRF token, so its cookie is as dead as one with no
        // session at all.
        if signedInUser == nil {
            guard let owner = try await Context.User.find(session.userID, on: db) else {
                return try await continueSignedOut(
                    "session's user cannot be loaded", level: .warning,
                    ["session": session.id.logValue, "user": session.userID.logValue])
            }
            signedInUser = owner
        }
        context.user = signedInUser
        context.csrfToken = session.csrfToken
        context.signInAlgorithm = session.signInAlgorithm

        // Consume flash messages (one-time display).
        let flashes = session.consumeFlashMessages()
        if !flashes.isEmpty {
            context.flashMessages = flashes
            try await session.save(on: db)
        }

        // Handlers read the session cookie themselves (logout, masquerade),
        // and they read the first one, so make the live one the only one.
        guard tokens.count > 1 else {
            return try await next(request, context)
        }
        context.logger.notice(
            "Extra session cookies ignored",
            metadata: context.authLogMetadata(
                request, ["ignored": "\(tokens.count - 1)", "session": session.id.logValue]))
        return try await next(request.keepingCookies(named: cookieName, where: { $0 == token }), context)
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

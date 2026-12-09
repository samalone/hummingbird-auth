import FluentKit
import Foundation
import Hummingbird
import HummingbirdAuthCore
import Logging
import NIOCore
import WebAuthn

/// Install authentication routes on a router or router group.
///
/// Registers passkey ceremony endpoints under `config.pathPrefix`:
/// - `GET {pathPrefix}/csrf-token` (the session's CSRF token, for the
///   passkey script)
/// - `POST {pathPrefix}/begin-login`
/// - `POST {pathPrefix}/finish-login`
/// - `POST {pathPrefix}/begin-registration` (if invitations enabled)
/// - `POST {pathPrefix}/finish-registration` (if invitations enabled)
/// - `POST {pathPrefix}/logout`
///
/// `config.pathPrefix` defaults to `/auth`. The routes land under whatever
/// router or group is passed in, so apps mounted on a sub-path can use
/// `router.group(RouterPath("/myapp"))` as the first argument and the
/// library routes will land under `/myapp/auth/…` automatically.
///
/// Usage:
/// ```swift
/// installAuthRoutes(on: router, db: db, config: authConfig, logger: logger)
/// ```
public func installAuthRoutes<Context: CSRFProtectedContext>(
    on router: some RouterMethods<Context>,
    db: Database,
    config: AuthConfiguration<Context.User>,
    logger: Logger
) where Context.User: FluentAuthUser {
    let passkeyService = PasskeyService(db: db, logger: logger, config: config.passkey)

    let auth = router.group(RouterPath(config.pathPrefix))

    // MARK: - CSRF token for the ceremony script

    // A browser that is already signed in is session-authenticated, so
    // CSRFMiddleware wants the session's token on the ceremony POSTs below.
    // The passkey script asks for it here when a ceremony starts. Only a
    // same-origin page can read the answer, which is what makes this as safe
    // as putting the token in the page.
    auth.get("csrf-token") { _, context -> Response in
        var response = try jsonResponse(CSRFTokenResponse(csrfToken: context.csrfToken))
        response.headers[.cacheControl] = "no-store"
        return response
    }

    // MARK: - Login

    auth.post("begin-login") { request, context -> Response in
        try await refusingCeremonyFailures(.signIn, request: request, context: context) {
            let options = try await passkeyService.beginAuthentication()
            let challengeBase64 = encodeBase64URL(Data(options.challenge))
            let body = BeginLoginResponse(publicKey: options, challengeBase64: challengeBase64)
            return try jsonResponse(body)
        }
    }

    auth.post("finish-login") { request, context -> Response in
        try await refusingCeremonyFailures(.signIn, request: request, context: context) {
            let body = try await decodeCeremonyBody(FinishLoginRequest.self, from: request)

            let challengeBytes = try decodeChallenge(body.challengeBase64)
            let _ = try await passkeyService.verifyChallenge(challengeBytes, type: .authentication)

            guard let credentialData = body.credentialJSON.data(using: .utf8) else {
                throw HTTPError(.badRequest, message: "Invalid credential data")
            }
            let credential = try JSONDecoder().decode(
                AuthenticationCredential.self, from: credentialData
            )

            let credentialIDString = credential.id.asString()
            guard let storedPasskey = try await PasskeyCredential.query(on: db)
                .filter(\.$credentialID == credentialIDString)
                .first()
            else {
                throw CeremonyRefusal(reason: "no stored passkey has this credential ID")
            }

            let publicKeyBytes = try decodeBase64URL(storedPasskey.publicKey)
            let signIn = try await passkeyService.verifyAuthentication(
                expectedChallenge: challengeBytes,
                credential: credential,
                credentialPublicKey: publicKeyBytes,
                credentialCurrentSignCount: UInt32(storedPasskey.signCount)
            )
            let verifiedPasskey = signIn.credential

            // Load the user.
            guard let user = try await Context.User.find(verifiedPasskey.userID, on: db) else {
                throw CeremonyRefusal(reason: "the passkey's user cannot be loaded")
            }

            // The ceremony has succeeded. What fails from here is not a
            // refused sign-in, so it is kept out of the ceremony mapping.
            let sessionToken = generateSecureToken()
            try await outsideCeremonyMapping {
                // Create session.
                let session = AuthSession(
                    userID: verifiedPasskey.userID,
                    token: sessionToken,
                    expiresAt: Date().addingTimeInterval(config.session.sessionTTL),
                    // From the signature just verified, not from the stored row.
                    signInAlgorithm: signIn.algorithm
                )
                try await session.save(on: db)
                context.logger.notice(
                    "Session created",
                    metadata: context.authLogMetadata(
                        request,
                        [
                            "cause": "sign-in", "session": session.id.logValue,
                            "user": verifiedPasskey.userID.logValue,
                            "algorithm": "\(signIn.algorithm?.name ?? "-")",
                        ]))

                // Callback.
                try await config.callbacks.onUserLoggedIn?(user)
            }

            // Only once nothing more can refuse the sign-in: a sign-in that
            // fails must leave the browser's old session alone.
            await deleteReplacedSession(request, context: context, on: db)

            let redirectTo = validateReturnURL(body.returnURL)
                ?? config.callbacks.postLoginRedirect(user)
            let responseBody = FinishLoginResponse(success: true, redirectTo: redirectTo)
            let jsonData = try JSONEncoder().encode(responseBody)

            var response = Response(
                status: .ok,
                headers: [.contentType: "application/json"],
                body: .init(byteBuffer: ByteBuffer(bytes: jsonData))
            )
            response.setCookie(.authSession(token: sessionToken, config: config.session))

            logger.info("User \(verifiedPasskey.userID) authenticated via passkey")
            return response
        }
    }

    // MARK: - Registration (requires invitations)

    if let invitationConfig = config.invitations {
        let invitationService = InvitationService(
            db: db, logger: logger, config: invitationConfig
        )

        auth.post("begin-registration") { request, context -> Response in
            try await refusingCeremonyFailures(.registration, request: request, context: context) {
                let body = try await decodeCeremonyBody(BeginRegistrationRequest.self, from: request)

                let invitation = try await invitationService.validateToken(body.invitationToken)
                let email = normalizeEmail(body.email)
                guard !email.isEmpty else {
                    throw HTTPError(.badRequest, message: "An email address is required")
                }

                // Enforce invitation email constraint: if the invitation was
                // created for a specific email, only that email may register.
                if let invEmail = invitation.email {
                    guard normalizeEmail(invEmail) == email else {
                        throw HTTPError(.forbidden, message: "This invitation is for a different email address")
                    }
                }

                let tempUserID = UUID()
                let options = try await passkeyService.beginRegistration(
                    userID: tempUserID,
                    username: email,
                    displayName: body.displayName,
                    invitationToken: body.invitationToken
                )

                let challengeBase64 = encodeBase64URL(Data(options.challenge))
                let responseBody = BeginRegistrationResponse(
                    publicKey: options, challengeBase64: challengeBase64
                )
                return try jsonResponse(responseBody)
            }
        }

        auth.post("finish-registration") { request, context -> Response in
            try await refusingCeremonyFailures(.registration, request: request, context: context) {
                let body = try await decodeCeremonyBody(FinishRegistrationRequest.self, from: request)

                let challengeBytes = try decodeChallenge(body.challengeBase64)
                let challenge = try await passkeyService.verifyChallenge(challengeBytes, type: .registration)

                // Use the email, displayName, and invitation token that were
                // bound to the challenge at begin-registration, not the values
                // from the client. This prevents an attacker from swapping the
                // email between begin and finish to take over another account.
                guard let registrationEmail = challenge.registrationEmail,
                      let registrationDisplayName = challenge.registrationDisplayName,
                      let registrationInvitationToken = challenge.registrationInvitationToken else {
                    throw HTTPError(.badRequest, message: "Challenge is not bound to a registration")
                }

                let invitation = try await invitationService.validateToken(registrationInvitationToken)

                guard let credentialData = body.credentialCreationDataJSON.data(using: .utf8) else {
                    throw HTTPError(.badRequest, message: "Invalid credential data")
                }
                let registrationCredential = try JSONDecoder().decode(
                    RegistrationCredential.self, from: credentialData
                )

                // Verify the passkey before anything is written. A response that
                // fails here leaves no user behind and the invitation unconsumed.
                let verifiedPasskey = try await passkeyService.verifyRegistration(
                    challenge: challengeBytes,
                    credentialCreationData: registrationCredential
                )

                let (user, consumedInvitation): (Context.User, ConsumedInvitation) = try await completeRegistration(
                    email: registrationEmail,
                    displayName: registrationDisplayName,
                    passkey: verifiedPasskey,
                    invitation: invitation,
                    passkeyService: passkeyService,
                    invitationService: invitationService,
                    db: db
                )
                let userID = try user.requireID()

                // The account exists now. What fails from here is not a
                // refused registration (the user can sign in with the passkey
                // just stored), so it is kept out of the ceremony mapping: a
                // constraint failure in the app's callback, for one, must not
                // be answered as "already registered".
                let sessionToken = generateSecureToken()
                try await outsideCeremonyMapping {
                    try await config.callbacks.onUserRegistered?(user, consumedInvitation)

                    // Create session. It records no sign-in algorithm:
                    // registering verifies no signature, so there is nothing
                    // verified to record. The next sign-in's session has one.
                    let session = AuthSession(
                        userID: userID,
                        token: sessionToken,
                        expiresAt: Date().addingTimeInterval(config.session.sessionTTL)
                    )
                    try await session.save(on: db)
                    context.logger.notice(
                        "Session created",
                        metadata: context.authLogMetadata(
                            request,
                            ["cause": "registration", "session": session.id.logValue, "user": userID.logValue]))
                }
                await deleteReplacedSession(request, context: context, on: db)

                // Freshly-registered user is now logged in — send them
                // wherever post-login traffic normally lands.
                let redirectTo = config.callbacks.postLoginRedirect(user)
                let responseBody = FinishRegistrationResponse(success: true, redirectTo: redirectTo)
                let jsonData = try JSONEncoder().encode(responseBody)

                var response = Response(
                    status: .ok,
                    headers: [.contentType: "application/json"],
                    body: .init(byteBuffer: ByteBuffer(bytes: jsonData))
                )
                response.setCookie(.authSession(token: sessionToken, config: config.session))

                logger.info("New user registered: \(registrationEmail) (\(userID))")
                return response
            }
        }
    }

    // MARK: - Logout

    let authed = router.group(context: AuthenticatedContext<Context>.self)
    authed.post(RouterPath("\(config.pathPrefix)/logout")) { request, context -> Response in
        let userID = context.user.id!

        // Delete only the current session (not all sessions for this user).
        if let token = request.cookies[SessionConfiguration.cookieName]?.value {
            try await deleteSession(
                token: token, cause: "logout", request: request, context: context, on: db)
        }

        var response = Response.redirect(to: config.callbacks.postLogoutRedirect, type: .normal)
        response.setCookie(.expiredAuthSession(config: config.session))

        logger.info("User \(userID) logged out")
        return response
    }
}

// MARK: - Registration

/// Create the account for a verified passkey registration.
///
/// The user, the invitation's consumption and the passkey are written in one
/// transaction, so the account is either created completely or not at all.
/// In particular, a request that loses a race for the invitation is rolled
/// back, and cannot keep an account it was not invited to create.
///
/// The caller's `onUserRegistered` callback and the new session come after
/// the transaction commits. If either fails the account still exists, and the
/// user can sign in with the passkey they just registered.
///
/// - Parameter invitation: The invitation being used. It may be stale: it is
///   consumed with a conditional update, which fails if another registration
///   got there first.
/// - Throws: `HTTPError(.conflict)` if the email address belongs to an
///   existing account that this invitation may not adopt, or
///   ``InvitationError/alreadyConsumed``.
func completeRegistration<User: FluentAuthUser>(
    email: String,
    displayName: String,
    passkey: VerifiedPasskeyRegistration,
    invitation: Invitation,
    passkeyService: PasskeyService,
    invitationService: InvitationService,
    db: any Database
) async throws -> (user: User, invitation: ConsumedInvitation) {
    // Normalized again here because a challenge begun before the library
    // normalized addresses may still be in flight.
    let email = normalizeEmail(email)
    return try await db.transaction { transaction in
        let user: User
        var adoptedExistingAccount = false
        if var existing = try await User.findByEmail(email, on: transaction) {
            adoptedExistingAccount = true
            let credentialCount = try await PasskeyCredential.query(on: transaction)
                .filter(\.$userID == existing.requireID())
                .count()
            // An account without a passkey can be adopted, but only through
            // an invitation that was addressed to its email. Otherwise
            // anyone holding an open invitation could take over such an
            // account, with its data and admin flag, by typing its email.
            let invitedByEmail = invitation.email.map { normalizeEmail($0) == email } ?? false
            guard credentialCount == 0, invitedByEmail else {
                throw HTTPError(.conflict, message: "A user with this email already exists")
            }
            existing.displayName = displayName
            try await existing.save(on: transaction)
            user = existing
        } else {
            var newUser = User(displayName: displayName, email: email)
            // Auto-promote the first registered user to admin.
            if try await User.query(on: transaction).count() == 0 {
                newUser.isAdmin = true
            }
            try await newUser.save(on: transaction)
            user = newUser
        }

        let userID = try user.requireID()
        // The invitation's consumed_by_id refers to the user, so the user
        // has to exist first.
        let consumedInvitation = try await invitationService.consumeInvitation(
            invitation, consumedByID: userID, on: transaction
        )
        // Two registrations adopting the same account through the same
        // invitation both pass `consumeInvitation`, which only tells accounts
        // apart. The second has by now waited for the first to commit, so
        // count again: the invitation grants the account one passkey.
        if adoptedExistingAccount {
            let credentialCount = try await PasskeyCredential.query(on: transaction)
                .filter(\.$userID == userID)
                .count()
            guard credentialCount == 0 else {
                throw HTTPError(.conflict, message: "A user with this email already exists")
            }
        }
        try await passkeyService.storeCredential(passkey, userID: userID, name: "Passkey", on: transaction)
        return (user, consumedInvitation)
    }
}

/// Delete the session a browser was using when it signed in again or
/// registered, so the old session does not stay valid with no browser
/// holding it. `SessionMiddleware` has already removed a cookie that has no
/// live session, and `CSRFMiddleware` has checked the request, so a cookie
/// seen here belongs to the caller.
///
/// This does not throw. By now the new session exists, and for a
/// registration so does the account, so a failure to tidy up must not turn
/// the response into an error. The old session is left to expire instead.
func deleteReplacedSession(
    _ request: Request, context: some RequestContext, on db: any Database
) async {
    guard let oldToken = request.cookies[SessionConfiguration.cookieName]?.value else { return }
    do {
        try await deleteSession(
            token: oldToken, cause: "replaced by a new sign-in", request: request, context: context, on: db)
    } catch {
        // Only the kind of error: a database error's full description can
        // quote the query, and this query was looked up by session token.
        context.logger.warning(
            "Replaced session not deleted",
            metadata: context.authLogMetadata(request, ["error": "\(type(of: error))"]))
    }
}

/// Delete the session with the given token, if there is one, and log whose
/// it was and why it went.
func deleteSession(
    token: String, cause: Logger.MetadataValue, request: Request, context: some RequestContext, on db: any Database
) async throws {
    guard let session = try await AuthSession.query(on: db).filter(\.$token == token).first() else { return }
    try await session.delete(on: db)
    context.logger.notice(
        "Session deleted",
        metadata: context.authLogMetadata(
            request, ["cause": cause, "session": session.id.logValue, "user": session.userID.logValue]))
}

// MARK: - Request/Response Types

struct BeginLoginResponse: Codable, ResponseEncodable {
    let publicKey: PublicKeyCredentialRequestOptions
    let challengeBase64: String
}

struct FinishLoginRequest: Codable {
    let challengeBase64: String
    let credentialJSON: String
    let returnURL: String?
}

struct FinishLoginResponse: Codable {
    let success: Bool
    let redirectTo: String
}

struct BeginRegistrationRequest: Codable {
    let displayName: String
    let email: String
    let invitationToken: String
}

struct CSRFTokenResponse: Codable, ResponseEncodable {
    /// The session's CSRF token, or absent when the caller has no session.
    let csrfToken: String?
}

struct BeginRegistrationResponse: Codable, ResponseEncodable {
    let publicKey: PublicKeyCredentialCreationOptions
    let challengeBase64: String
}

struct FinishRegistrationRequest: Codable {
    let challengeBase64: String
    let credentialCreationDataJSON: String
}

struct FinishRegistrationResponse: Codable {
    let success: Bool
    let redirectTo: String
}

// MARK: - Helpers

/// Decode the JSON body of a passkey ceremony request, refusing a request
/// that does not declare it as `application/json`.
///
/// The declaration is what keeps other sites out. A page on another site can
/// make a browser post a body here with a plain HTML form, but a form can
/// only send `application/x-www-form-urlencoded`, `multipart/form-data` or
/// `text/plain`; anything else needs a CORS preflight, which these routes do
/// not answer. Without the check, `enctype="text/plain"` could deliver an
/// attacker's own finished sign-in and leave the victim's browser signed in
/// to the attacker's account (login CSRF). `CSRFMiddleware` does not cover
/// that case, because a signed-out browser has no session token to check.
///
/// Every ceremony route that reads a body must read it through here.
func decodeCeremonyBody<Body: Decodable>(_ type: Body.Type, from request: Request) async throws -> Body {
    guard request.declaresJSONBody else {
        throw HTTPError(.unsupportedMediaType, message: "This endpoint accepts application/json only")
    }
    let buffer = try await request.body.collect(upTo: 1024 * 1024)
    return try JSONDecoder().decode(type, from: Data(buffer.readableBytesView))
}

/// Decode the challenge a ceremony request sends back. One that is not
/// base64url is the caller's mistake, not a server error.
func decodeChallenge(_ challengeBase64: String) throws -> [UInt8] {
    guard let bytes = try? decodeBase64URL(challengeBase64) else {
        throw HTTPError(.badRequest, message: "The request could not be read")
    }
    return bytes
}

extension Request {
    /// Whether the `Content-Type` header's media type is exactly
    /// `application/json`, whatever parameters follow it.
    ///
    /// Deliberately strict: a value this does not recognise is refused, so a
    /// header written to look like JSON to the server and like a form to the
    /// browser (`text/plain; application/json`) gets nowhere.
    var declaresJSONBody: Bool {
        guard let contentType = headers[.contentType] else { return false }
        let mediaType = contentType.prefix { $0 != ";" }.trimmingCharacters(in: .whitespaces)
        return mediaType.lowercased() == "application/json"
    }
}

func jsonResponse<T: Encodable & ResponseEncodable>(_ value: T) throws -> Response {
    let data = try JSONEncoder().encode(value)
    return Response(
        status: .ok,
        headers: [.contentType: "application/json"],
        body: .init(byteBuffer: ByteBuffer(bytes: data))
    )
}

/// Validate a return URL to prevent open redirect vulnerabilities.
func validateReturnURL(_ returnURL: String?) -> String? {
    // Browsers drop tab, CR and LF anywhere in a URL before parsing it, so
    // "/\t/evil.example" passes the "//" check here and then sends the
    // browser to evil.example. Refuse every control character and every
    // kind of whitespace rather than only those three.
    guard let url = returnURL, !url.isEmpty, url.hasPrefix("/"), !url.hasPrefix("//"),
          !url.contains("\\"),
          !url.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespacesAndNewlines.contains($0) })
    else {
        return nil
    }
    return url
}

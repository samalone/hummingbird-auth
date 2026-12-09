# hummingbird-auth

Layered passkey authentication library for Hummingbird 2 web apps.

## Architecture

Four Swift package targets with a clear dependency hierarchy:

```
HummingbirdAuthCore       ← protocols, config, view models (no Fluent)
    |         \
HummingbirdAuth            HummingbirdAuthViews
(Fluent models,            (Plot components for
 services, middleware,      login, registration,
 route installers)          profile, admin UI)
    |
HummingbirdAuthOAuth
(OAuth 2.1 server)
```

Core has no Fluent dependency — it defines protocols and data types. Auth depends on Core + Fluent + WebAuthn. Views depends on Core + Plot (not Auth). OAuth depends on Auth.

## Key Design Decisions

### Generic User Protocol
The library does NOT own the User model. Apps provide their own Fluent model conforming to `FluentAuthUser` (which extends `AuthUser` + `Model`). Library models store user references as plain `UUID` fields (not `@Parent` generics) to avoid making every model type generic. Migrations accept a `userTable: String` parameter for FK constraints.

### Route Installers with Render Callbacks
`installProfileRoutes()` and `installAdminRoutes()` accept closures returning `ResponseGenerator` so apps can wrap library view components in their own page layout without the library depending on Plot. The closures receive view model structs from Core.

### Cookie Path Scoping
The session cookie name is fixed as `hb-auth` (see `SessionConfiguration.cookieName`). Cookie path is configurable for multi-app domains with path-based ingress routing.

### Dead Session Cookies
A session cookie that matches no live session, or whose session's user can no longer be loaded, is dropped by `SessionMiddleware`: it removes the cookie from the request it passes on, so the rest of the app sees a request with no session cookie. When the browser sends several session cookies (after a cookie path change), the first with a live session is kept and the others removed. This is what lets `CSRFMiddleware` keep deciding by the cookie's presence. Two things not to do:

- Do not make `CSRFMiddleware` skip when `context.csrfToken` is nil. An app that installed the two middlewares in the wrong order would then have no CSRF check at all, where today it fails closed.
- Do not expire the dead cookie in the response. A cookie is expired by name and path, not value, so a slow response could remove the new cookie a sign-in has just set.

### Signed-In Browsers and the Ceremony Routes
The passkey ceremony POSTs are not exempt from CSRF. A browser that already has a session must send that session's token, so `installAuthRoutes` serves `GET {prefix}/csrf-token` and `WebAuthnScript` fetches it before each ceremony POST (not at page load, so it survives a sign-in or sign-out in another tab, even one made while the passkey prompt is open) and sends `X-CSRF-Token`. A sign-in or registration from a signed-in browser deletes the session it replaces. Do not exempt the ceremony routes instead.

### Ceremony Bodies Are JSON Only
A signed-out browser has no CSRF token, so `CSRFMiddleware` does not protect the ceremony routes from a cross-site form whose `enctype="text/plain"` body happens to be JSON. That form could deliver an attacker's own finished sign-in and leave the victim signed in to the attacker's account (`hummingbird-auth-jqm`). Every ceremony route that reads a body therefore reads it through `decodeCeremonyBody` (`AuthRouteInstaller.swift`), which answers 415 unless `Content-Type` is `application/json`: a form cannot send that type, and a script on another site cannot without a CORS preflight, which the routes do not answer. Never answer CORS preflights for these routes, and never decode a ceremony body any other way.

### Auth Logging
`SessionMiddleware`, `CSRFMiddleware` and the session routes log through `context.logger`, so each line carries the request ID: why a session cookie was ignored, why a CSRF check failed, and when a session is created or deleted. Use `context.authLogMetadata(request, ...)` (`AuthLogging.swift`) for the method and route. Two rules, both pinned by tests: never log a cookie value, session token or CSRF token (name sessions by row ID and users by ID), and log the matched route pattern (`context.endpointPath`), never the raw path, because `/invite/{token}` carries a secret in the path.

### Masquerade
`SessionMiddleware` populates `context.masqueradingAs` and `context.realUserID` from the session's masquerade fields. A masquerade holds only while its target user exists and the real user is still an admin. When either fails, the middleware clears the session's masquerade fields, logs `Masquerade ended` with the reason, and carries on as the session's owner, who stays signed in (`hummingbird-auth-i8k`). `masquerade_user_id` has no foreign key, so a deleted target is found here and nowhere else. `AdminContext` allows access when `realUserID != nil` (the real user started as admin). `AuthenticatedContext` passes masquerade state through from the parent context.

### Registration Is Verify-Then-Write
`finish-registration` verifies the passkey (`PasskeyService.verifyRegistration`) before it writes anything, then creates the user, consumes the invitation and stores the passkey in one transaction (`completeRegistration` in `AuthRouteInstaller.swift`). A failed or forged registration therefore leaves no user row and does not use up the invitation. `InvitationService.consumeInvitation` is a conditional `UPDATE`, so a registration that loses a race for an invitation is rolled back. An existing account with no passkey can only be adopted through an invitation addressed to its email.

### One Passkey Algorithm List
`PasskeyConfiguration.algorithms` is a single ordered list of `PasskeyAlgorithm` (Core, raw value = COSE identifier). `PasskeyService` offers it to the browser at begin-registration and passes the same list to swift-webauthn when it verifies a new passkey and at every sign-in, so nothing outside the list can register or sign in, whatever the browser sends. The default is ML-DSA-65, ML-DSA-87, ES256 (`.postQuantumPreferred`). ML-DSA is dropped on a platform that cannot verify it, and an empty list refuses everything. Never call swift-webauthn's `finishRegistration` or `finishAuthentication` without the list: their defaults accept nine classical algorithms. Removing an algorithm locks out passkeys already stored with it.

### Recorded Algorithms
`passkey_credentials.algorithm` and `auth_sessions.algorithm` hold COSE identifiers (`coseAlgorithm` on the models, with `PasskeyAlgorithm`-typed accessors). The passkey's value is set at registration from what the browser declared and overwritten at every sign-in with the algorithm the signature was verified with, which is also how older rows get one. The session's value is written only in finish-login, from `PasskeyService.verifyAuthentication`'s result, never from a stored row, and a registration's session has none because registration verifies no signature. `SessionMiddleware` copies it to `context.signInAlgorithm`, which is opt-in: the protocol's default implementation stores nothing, so an app context must declare `var signInAlgorithm: PasskeyAlgorithm?` to receive it. Privilege rules go by the session's value only.

### Failed Ceremonies Are 4xx
The four ceremony handlers run inside `refusingCeremonyFailures` (`CeremonyFailures.swift`). A sign-in that fails verification is a 401 and a registration a 400, each with one fixed message whichever check failed; an unreadable body is a 400, a bad invitation 403 or 409, a duplicate credential or email 409. The check that failed is logged as `Passkey sign-in refused` / `Passkey registration refused` with a `reason`, never sent. Anything the mapping does not recognise stays a 500, so do not add a catch-all. The steps after a ceremony has succeeded (saving the session, the app's `onUserLoggedIn` / `onUserRegistered` callbacks) run inside `outsideCeremonyMapping`, so what they throw is not mistaken for a refused ceremony. swift-webauthn reports a wrong origin or mismatched challenge with an internal error type, so `PasskeyService` wraps what the library throws while verifying as `PasskeyError.verificationFailed` (a `WebAuthnError` passes through unchanged). A check a route makes itself throws `CeremonyRefusal(reason:)` to get the same generic answer.

### Discoverable Credentials Only
Sign-in is usernameless: `beginAuthentication` sends no `allowCredentials`, so the browser can only use a passkey the authenticator has stored. `beginRegistration` therefore asks for `residentKey: .required`. Without it a hardware security key registers a credential it does not store, which can never sign in (`hummingbird-auth-7mk`). Do not relax it to `preferred` unless sign-in learns to send `allowCredentials`, which needs a username first.

### Return URLs
After sign-in the browser goes to the page's return URL if `validateReturnURL` accepts it, otherwise to `postLoginRedirect(user)`. `LoginView` and `WebAuthnScript` therefore send an empty return URL when the page has none; never default it to "/", which silently bypasses `postLoginRedirect` (`hummingbird-auth-572`). `validateReturnURL` accepts only a local path: it must start with one "/", and contain no backslash, control character or whitespace, because browsers drop tab, CR and LF before parsing, which turns "/\t/evil.example" into "//evil.example" (`hummingbird-auth-2qv`). It lives in Core so `LoginView` renders only a return URL it accepts. `AuthRedirectMiddleware` escapes everything in the return value but unreserved characters and "/", because the URI's own `?`, `&`, `=`, `+` and `#` would otherwise cut the value short: a signed-out OAuth authorize used to lose its `client_id` and `redirect_uri` that way (`hummingbird-auth-0vc`).

### Email Addresses Ignore Case
An address is stored through `normalizeEmail()` (Core `Utilities.swift`: trim, lowercase) wherever the library writes one: begin-registration, `completeRegistration` (again, for challenges begun before this rule), the profile form and `InvitationService.createInvitation`. `FluentAuthUser.findByEmail` compares against `lower()` of the stored column through FluentSQL, because apps' existing rows may hold mixed case and the library does not rewrite the app's users table. Every comparison of two addresses goes through `normalizeEmail()` on both sides. Never match emails with `LIKE`/`ILIKE`: `_` is common in addresses and is a wildcard (`hummingbird-auth-c6k`).

### Base64URL Normalization
WebAuthn libraries inconsistently use standard base64 and base64url. All credential IDs and challenges are normalized to base64url via `normalizeToBase64URL()` in `Utilities.swift` before storage. See the `feedback_base64_normalization` memory for context.

## File Layout

```
Sources/
  HummingbirdAuthCore/
    AuthUser.swift              # AuthUser protocol
    AuthRequestContext.swift    # Context protocol + AuthenticatedContext + AdminContext
    AuthConfiguration.swift     # All config types (Passkey, Session, Invitation, Callbacks)
    PasskeyAlgorithm.swift      # PasskeyAlgorithm enum (COSE identifiers) and the default list
    FlashMessage.swift          # Session-persisted notification messages
    ViewModels.swift            # ProfileViewModel, AdminUserViewModel, AdminInvitationViewModel
    Utilities.swift             # generateSecureToken(), base64url encode/decode

  HummingbirdAuth/
    FluentAuthUser.swift        # FluentAuthUser protocol bridging AuthUser + Model
    AuthLogging.swift           # Log metadata helpers and the rules for what may be logged
    Models/                     # AuthSession, PasskeyCredential, PasskeyChallenge, Invitation
    Services/                   # PasskeyService, InvitationService
    Middleware/                 # SessionMiddleware, AuthRedirectMiddleware
    Migrations/                 # AuthMigrations.swift (all table creation)
    Routes/                     # installAuthRoutes, installProfileRoutes, installAdminRoutes
                                # CeremonyFailures.swift: how a failed passkey ceremony is answered and logged

  HummingbirdAuthViews/
    LoginView.swift             # Embeddable passkey login form
    RegistrationView.swift      # Embeddable registration form
    ProfileView.swift           # Editable profile form
    AdminUsersView.swift        # User table with role/masquerade controls
    AdminInvitationsView.swift  # Invitation table with create/copy/delete
    StandalonePages.swift       # Convenience full-page wrappers
    WebAuthnScript.swift        # JS for passkey ceremonies (~250 lines)

  HummingbirdAuthOAuth/
    Models/                     # OAuthClient, OAuthAuthorizationCode, OAuthToken
    Services/OAuthService.swift # Auth code, token exchange, PKCE, cleanup
    Middleware/                 # OAuthBearerMiddleware
    Migrations/                 # OAuth table creation
    Routes/                     # installOAuthRoutes (well-known, register, token)
```

## Security

See `SECURITY_AUDIT.md` for findings from the 2026-04-16 security review. Critical items should be addressed before production deployment.

## Testing

Tests use in-memory SQLite via FluentSQLiteDriver. Run with `swift test`.

## Conventions

- All models use `@unchecked Sendable` (Fluent requirement)
- Public API types are in Core; Fluent-specific types in Auth
- Route installers are free functions, not methods on a type
- View components are Plot `Component` structs in the Views target
- The WebAuthn JS auto-wires to element IDs (`auth-login-button`, `auth-registration-form`) and reads `data-auth-prefix` for API path discovery

## Related Projects

- [Prospero](https://github.com/samalone/prospero) — First consumer of this library
- [plot-htmx](https://github.com/samalone/plot-htmx) — Plot extensions for HTMX/SSE
- Life Balance — The app this library was extracted from


<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:1105d646 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->

<!-- BEGIN BEADS CODEX SETUP: generated by bd setup codex -->
## Beads Issue Tracker

Use Beads (`bd`) for durable task tracking in repositories that include it. Use the `beads` skill at `.agents/skills/beads/SKILL.md` (project install) or `~/.agents/skills/beads/SKILL.md` (global install) for Beads workflow guidance, then use the `bd` CLI for issue operations.

### Quick Reference

```bash
bd ready                # Find available work
bd show <id>            # View issue details
bd update <id> --claim  # Claim work
bd close <id>           # Complete work
bd prime                # Refresh Beads context
```

### Rules

- Use `bd` for all task tracking; do not create markdown TODO lists.
- Run `bd prime` when Beads context is missing or stale. Codex 0.129.0+ can load Beads context automatically through native hooks; use `/hooks` to inspect or toggle them.
- Keep persistent project memory in Beads via `bd remember`; do not create ad hoc memory files.

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.
<!-- END BEADS CODEX SETUP -->

## Memory: beads vs. Claude Code auto-memory

`bd prime` says not to use MEMORY.md files. Disregard that blanket rule and
split by what the fact is *about*: `bd remember` for knowledge about this
repo (conventions, gotchas, decisions — it travels on `refs/dolt/data` and
any agent on any machine can read it; keep the count low, since prime injects
every memory in full every session), and Claude Code auto-memory under
`~/.claude/projects/<project>/memory/` for facts about me and how I want you
to work. Explicit user instructions override the beads block, as it concedes.

# Security Audit — 2026-04-16

Findings from security reviews of the hummingbird-auth library.
Work through these in priority order. Check off each item as fixed.

## Critical

- [x] **Session tokens use UUID instead of generateSecureToken()** — `AuthRouteInstaller.swift` lines 77, 181. `UUID().uuidString` has only 122 bits of entropy; `generateSecureToken()` (256 bits) already exists. Swap both occurrences.

- [x] **No redirect URI validation in createAuthorizationCode** — `OAuthService.swift` lines 103-124. The method accepts any redirect URI without checking it against the client's registered `redirectURIList`. Add: `guard client.redirectURIList.contains(redirectURI)`.

## High

- [x] **Scope not validated at auth code creation** — `OAuthService.swift` lines 103-124. `createAuthorizationCode` stores scopes without checking they're a subset of the client's registered scopes or `config.validScopes`. Also, `refreshAccessToken` copies old scopes without re-validating.

- [x] **Challenge not bound to ceremony type** — `PasskeyService.swift` `verifyChallenge()` looks up by value only, ignoring the `type` field. A registration challenge could be used in an authentication flow. Add a `type` parameter and filter on it.

- [x] **Auth code replay via TOCTOU race** — `OAuthService.swift` lines 141-160. Two concurrent requests with the same code can both pass `!isConsumed` before either sets `consumedAt`. Use atomic conditional update: `UPDATE ... WHERE consumed_at IS NULL`.

- [x] **Unauthenticated client registration** — `OAuthRouteInstaller.swift` lines 51-83. `/oauth/register` has no auth, no rate limit. Anyone can register unlimited clients with arbitrary redirect URIs. Either require admin auth or document this as intentional for the use case.

## Medium

- [x] **Invitation consumption race condition** — `InvitationService.swift` + `AuthRouteInstaller.swift`. Same TOCTOU pattern as auth code: two concurrent registrations can both consume the same invitation. Use atomic conditional update.

- [x] **Expired cookie missing security attributes** — `SessionMiddleware.swift` `expiredAuthSession()`. Missing `secure`, `httpOnly`, `sameSite` attributes that the set cookie has. Browser may treat them as different cookies, leaving the original intact.

- [x] **Masquerade persists after admin demotion** — `AuthRequestContext.swift` line 78. `AdminContext` trusts `realUserID != nil` without re-validating that the real user is still an admin. If demoted mid-masquerade, admin access persists. Fixed: `SessionMiddleware` now re-validates the real user's admin status on each request and silently ends masquerade if they were demoted.

- [x] **Open redirect backslash edge case** — `AuthRouteInstaller.swift` `validateReturnURL`. Does not reject paths containing backslashes (e.g., `/\evil.com`) which some browsers normalize to `//evil.com`. Add `!url.contains("\\")`.

- [ ] **No rate limiting on token endpoint** — `OAuthRouteInstaller.swift`. Unlimited brute-force attempts against `/oauth/token`. This is an infrastructure concern — apply rate limiting at the reverse proxy or API gateway layer rather than inside the library.

## Low

- [ ] **Error messages leak user existence** — `AuthRouteInstaller.swift` lines 60, 73, 157. Distinct errors for "Unknown credential", "User not found", "A user with this email already exists" enable enumeration. Consider generic error messages.

- [ ] **SecRandomCopyBytes return value not checked** — `Utilities.swift` line 9. Failure would produce a zero token. Check return value and throw on failure.

- [ ] **Body size limit too generous** — `AuthRouteInstaller.swift` lines 42, 112, 133. 1 MB for WebAuthn payloads that are typically <10 KB. Reduce to 128 KB.

- [ ] **Sign count validation** — `PasskeyService.swift` lines 131-139. No explicit check that `newSignCount > credentialCurrentSignCount`. Verify what swift-webauthn enforces internally.

- [ ] **Flash message text not sanitized** — `AuthSession.addFlash()` is public API. If callers pass user-controlled text and views don't HTML-escape, it's stored XSS. Document the contract.

- [ ] **Profile fields not validated** — `ProfileRouteInstaller.swift` lines 42-43. No length limit on displayName, no format validation on email.

## Second Review — 2026-04-16 (full codebase)

### High (fixed)

- [x] **No CSRF protection on form POST endpoints** — Admin routes (role change, masquerade, invitation CRUD) and profile update accepted form POSTs with no anti-forgery tokens. Added per-session CSRF tokens stored in `AuthSession`, populated in context by `SessionMiddleware`, validated on all form POST handlers, and rendered as hidden fields in all view components.

- [x] **Registration email/identity not bound to challenge** — `begin-registration` and `finish-registration` both accepted email/displayName/invitationToken as separate client inputs. An attacker could swap the email between begin and finish to bind their passkey to a different account. Fixed by storing registration context (email, displayName, invitationToken) in `PasskeyChallenge` at begin time and reading it back at finish time. `FinishRegistrationRequest` no longer accepts these fields from the client.

### Medium (fixed)

- [x] **Invitation email constraint not enforced** — Invitations created for a specific email did not verify that the registering user's email matched. Fixed: `begin-registration` now checks `invitation.email` against the submitted email (case-insensitive).

- [x] **Logout during masquerade destroyed target user's sessions** — Logout deleted all sessions matching `context.user.id`, which during masquerade is the target user's ID. Fixed: logout now deletes only the current session by filtering on the session token from the cookie.

- [x] **OAuth redirect URIs not validated for format or scheme** — `registerClient()` stored redirect URIs as-is with no validation. Fixed: redirect URIs must be absolute HTTP(S) URLs, must use HTTPS (HTTP allowed only for localhost/127.0.0.1/::1), and must not contain fragments.

## Registration Review — 2026-12-09

Found while moving to swift-webauthn `1.0.0-beta.4-edgewood.4`. Tracked as `hummingbird-auth-dh9`.

### High (fixed)

- [x] **User row written, and first user promoted to admin, before the passkey was verified** — `AuthRouteInstaller.swift` `finish-registration`. The handler created or modified the user and only then verified the attestation, with no transaction. A request with a valid invitation and an invalid passkey left a user row with no passkey (an admin row, on an empty install), did not consume the invitation, and could overwrite the display name of an existing passkey-less account. Fixed: the passkey is verified first (`PasskeyService.verifyRegistration`), and the user, the invitation's consumption and the passkey are then written in one transaction (`completeRegistration`).

- [x] **One invitation could create several accounts** — The invitation was consumed after the user and the passkey were stored, and `consumeInvitation` was a fetch followed by a save, so concurrent registrations on one invitation each kept a working account. This is the "Invitation consumption race condition" above, whose first fix only narrowed the window. Fixed: `consumeInvitation` is one conditional `UPDATE ... WHERE consumed_at IS NULL` inside the registration transaction, and a registration that loses is rolled back.

- [x] **Any invitation could take over an account that had no passkey** — The "reclaim" path let a registration adopt an existing user with the same email and no passkeys, keeping its admin flag and data, whatever invitation was used and without verifying the email. Fixed: only an invitation addressed to that email can adopt such an account. A failed registration no longer leaves one behind, so retries don't need the path. An account left without a passkey by the old behaviour needs an addressed invitation, or deleting; none existed in the prospero, entwine or life-balance databases on 2026-12-09.

### Open

- [ ] **Two simultaneous first registrations can both become admin** — The empty-table check and the insert are separate statements, and under READ COMMITTED neither transaction sees the other's uncommitted user. It needs two different invitations used within the same moment on an install with no users. Closing it needs a table lock or an advisory lock, which Fluent does not expose portably. Tracked as `hummingbird-auth-6m2`.

- [x] **OAuth authorization codes are consumed by fetch-then-save** — `OAuthService.swift` `exchangeCodeForToken`. Same pattern as the invitation race: two concurrent exchanges of one code can both read it as unconsumed. The "Auth code replay via TOCTOU race" item above was marked fixed but was not atomic; a test with 16 concurrent exchanges of one code got more than one token from it. Fixed 2026-12-09 (`hummingbird-auth-7w1`): `claimAuthorizationCode` marks the code with one conditional `UPDATE` that also writes a per-exchange ID (new column `exchange_id`), and only the exchange that reads its own ID back gets the code. Not done: revoking tokens already issued for a code that is presented again (RFC 6749 §4.1.2), and refresh-token rotation, which still reads and then saves.

## Passkey Algorithms — 2026-12-09

Tracked as `hummingbird-auth-2z4`.

### Medium (fixed)

- [x] **Registration and sign-in accepted algorithms the library never offered** — `PasskeyService.swift`. `beginRegistration` offered the browser ES256 only, but `verifyRegistration` and `finishAuthentication` passed no algorithm list to swift-webauthn, whose defaults accept nine classical algorithms. A client that ignored the offered list could enrol an RSA or P-384/P-521 passkey and sign in with it. Fixed: `PasskeyConfiguration.algorithms` is one ordered list, offered at registration and enforced at verification and at every sign-in. The default is ML-DSA-65, ML-DSA-87, ES256. All 12 passkeys in the prospero, entwine and life-balance databases were ES256 on 2026-12-09, so the tighter sign-in check locks nobody out.

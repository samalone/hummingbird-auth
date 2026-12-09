import FluentKit
import Foundation
import Hummingbird
import Logging
import WebAuthn

// How a passkey route answers when a ceremony fails.
//
// None of the errors a ceremony throws is an `HTTPResponseError`, so left
// alone each one becomes a 500 with an empty body: a wrong or replayed
// sign-in looks like a server fault to the browser and in monitoring, and a
// real server fault cannot be told from a bad credential. The routes run
// their work through `refusingCeremonyFailures`, which answers a failed
// ceremony with a 4xx and logs why.

/// Which passkey ceremony a route belongs to.
enum PasskeyCeremony: String, Sendable {
    case signIn = "sign-in"
    case registration
}

/// A check a route makes itself that fails the ceremony like any other
/// verification failure: the browser gets the ceremony's one generic answer,
/// and `reason` goes to the log.
struct CeremonyRefusal: Error {
    let reason: String
}

/// The answer to a failed ceremony, and what to log about it.
struct CeremonyFailure {
    let status: HTTPResponse.Status
    /// Sent to the browser, which shows it to the user.
    let message: String
    /// Logged, never sent: it says which check failed.
    let reason: String

    /// How a route answers `error`, or nil when the error is not a ceremony
    /// failure and should stay what it is: a response the route chose
    /// itself, or a genuine server error.
    init?(_ error: any Error, in ceremony: PasskeyCeremony) {
        // The verification errors all get one answer per ceremony, so the
        // response does not tell a caller which check they failed.
        let refused: (HTTPResponse.Status, String) =
            switch ceremony {
            case .signIn: (.unauthorized, "Passkey sign-in failed. Please try again.")
            case .registration: (.badRequest, "Passkey registration failed. Please try again.")
            }

        switch error {
        case PasskeyError.noAlgorithmsAvailable:
            // A configuration fault, not something the caller did.
            self.status = .serviceUnavailable
            self.message =
                switch ceremony {
                case .signIn: "Passkey sign-in is not available"
                case .registration: "Passkey registration is not available"
                }
            self.reason = "PasskeyError.noAlgorithmsAvailable"

        case WebAuthnError.credentialIDAlreadyExists:
            self.status = .conflict
            self.message = "This passkey is already registered"
            self.reason = "WebAuthnError.credentialIDAlreadyExists"

        // WebAuthnError is non-exhaustive and none of its cases carries a
        // value, so the type is mapped as a whole and its name is safe to log.
        case let error as WebAuthnError:
            (self.status, self.message) = refused
            self.reason = "WebAuthnError.\(error)"

        case PasskeyError.verificationFailed(let name):
            (self.status, self.message) = refused
            self.reason = name

        case let error as PasskeyError:
            (self.status, self.message) = refused
            self.reason = "PasskeyError.\(error)"

        case let error as CeremonyRefusal:
            (self.status, self.message) = refused
            self.reason = error.reason

        case InvitationError.alreadyConsumed:
            self.status = .conflict
            self.message = "This invitation has already been used"
            self.reason = "InvitationError.alreadyConsumed"

        case let error as InvitationError:
            self.status = .forbidden
            self.message = "This invitation is not valid"
            self.reason = "InvitationError.\(error)"

        case let error as DecodingError:
            self.status = .badRequest
            self.message = "The request could not be read"
            self.reason = "the request could not be decoded: \(Self.describe(error))"

        case let error as any DatabaseError where ceremony == .registration && error.isConstraintFailure:
            // Two registrations that raced past the checks for the same
            // credential ID or email address: the database let one through.
            // The description is not logged, because it can quote the row.
            self.status = .conflict
            self.message = "This passkey or email address is already registered"
            self.reason = "a unique constraint refused the write"

        default:
            return nil
        }
    }

    /// Which part of a body could not be decoded: field names only, never
    /// the values that were sent.
    static func describe(_ error: DecodingError) -> String {
        func path(_ context: DecodingError.Context) -> String {
            let path = context.codingPath.map(\.stringValue).joined(separator: ".")
            return path.isEmpty ? "the body" : path
        }
        switch error {
        case .keyNotFound(let key, let context):
            return "\(path(context)) has no \(key.stringValue)"
        case .valueNotFound(_, let context):
            return "\(path(context)) has no value"
        case .typeMismatch(_, let context):
            return "\(path(context)) has the wrong type"
        case .dataCorrupted(let context):
            return "\(path(context)) is malformed"
        @unknown default:
            return "unknown decoding error"
        }
    }
}

/// An error from a step after the ceremony succeeded, carried through
/// `refusingCeremonyFailures` without being mapped.
struct OutsideCeremony: Error {
    let underlying: any Error
}

/// Run a step that comes after the ceremony has succeeded (saving the
/// session, the app's callbacks), inside `refusingCeremonyFailures`.
///
/// What such a step throws is not a refused ceremony, so it keeps the answer
/// it would have had outside the mapping: an `HTTPError` the app chose is
/// passed on, and anything else stays a 500, rather than being answered as,
/// say, a duplicate registration or an unreadable request.
func outsideCeremonyMapping<Result>(_ work: () async throws -> Result) async throws -> Result {
    do {
        return try await work()
    } catch let error as HTTPError {
        throw error
    } catch {
        throw OutsideCeremony(underlying: error)
    }
}

/// Run a passkey route's work, answering a failed ceremony with a 4xx and
/// logging why it failed.
///
/// A response the route chose itself (an `HTTPError`) is logged and passed
/// on unchanged. Anything else that is not a ceremony failure is rethrown as
/// it is, and becomes a 500.
func refusingCeremonyFailures<Result>(
    _ ceremony: PasskeyCeremony,
    request: Request,
    context: some RequestContext,
    _ work: () async throws -> Result
) async throws -> Result {
    func log(_ status: HTTPResponse.Status, _ reason: String) {
        context.logger.warning(
            "Passkey \(ceremony.rawValue) refused",
            metadata: context.authLogMetadata(request, ["reason": "\(reason)", "status": "\(status.code)"]))
    }
    do {
        return try await work()
    } catch let error as OutsideCeremony {
        throw error.underlying
    } catch let error as HTTPError {
        // The message is the one the browser is sent, so it holds nothing
        // the caller is not being told anyway.
        log(error.status, error.body ?? "HTTPError")
        throw error
    } catch {
        guard let failure = CeremonyFailure(error, in: ceremony) else { throw error }
        log(failure.status, failure.reason)
        throw HTTPError(failure.status, message: failure.message)
    }
}

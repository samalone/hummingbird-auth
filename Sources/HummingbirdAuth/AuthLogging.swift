import Foundation
import Hummingbird
import Logging

// What the auth middleware and routes log, and what they must not.
//
// Every line goes through the request's logger, so it carries the request
// ID. Sessions are named by their row ID and users by their ID. A cookie
// value, a session token or a CSRF token is never logged: any of them would
// let a reader of the log act as the user.

extension RequestContext {
    /// The method and matched route of a request, for a log line.
    ///
    /// The route is the pattern the router matched, such as
    /// `/invite/{token}`, not the path the client sent. Paths can carry
    /// secrets: an invitation link has its token in the path.
    func authLogMetadata(_ request: Request, _ more: Logger.Metadata = [:]) -> Logger.Metadata {
        var metadata: Logger.Metadata = [
            "method": "\(request.method.rawValue)",
            "route": "\(self.endpointPath ?? "-")",
        ]
        metadata.merge(more) { _, new in new }
        return metadata
    }
}

extension Optional where Wrapped == UUID {
    /// An ID as log metadata, or `-` when there is none.
    var logValue: Logger.MetadataValue { "\(self?.uuidString ?? "-")" }
}

extension UUID {
    var logValue: Logger.MetadataValue { "\(self.uuidString)" }
}

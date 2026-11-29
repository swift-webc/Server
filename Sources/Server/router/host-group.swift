import Foundation
import HTTP
import Parsers

/// Routes that answer only for some hosts (the `Host` header):
///
///     host(try .family(base: "example.com", prefixes: ["www"])) {
///         route(.get, "/") { ... }
///     }
///
/// Several hosts can each declare the same paths. An inner `host` group
/// keeps its own hosts; routes outside any group answer every host.
public func host(
    _ patterns: Prebuilt.HostPattern...,
    @GroupBuilder builder: () throws -> [Route]
) rethrows -> GroupWithMiddleware {
    try host(patterns, builder: builder)
}

public func host(
    _ patterns: [Prebuilt.HostPattern],
    @GroupBuilder builder: () throws -> [Route]
) rethrows -> GroupWithMiddleware {
    GroupWithMiddleware(
        routes: try builder().map { route in
            guard route.hosts.isEmpty else { return route }
            var scoped = route
            scoped.hosts = patterns
            return scoped
        }
    )
}

public extension Array where Element == Route {
    /// These routes, answering only for `patterns` (routes already scoped
    /// to hosts keep theirs).
    func hosts(
        _ patterns: [Prebuilt.HostPattern]
    ) -> [Route] {
        map { route in
            guard route.hosts.isEmpty else { return route }
            var scoped = route
            scoped.hosts = patterns
            return scoped
        }
    }
}

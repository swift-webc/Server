import Foundation
import HTTP
import Parsers

public struct Route: Sendable {
    public let method: HTTPMethod
    public let path: HTTPPath
    public let handler: @Sendable (HTTPRequest, Router) async -> HTTPResponse
    public var middleware: [Middleware] = []
    public var jsonPolicy: ServerJSONPolicy?

    /// Query media ranges supported by this resource when this is a QUERY route.
    ///
    /// Router uses this as the canonical source for both QUERY request
    /// validation and Accept-Query response discovery.
    public var acceptedQuery: HTTPAcceptQuery?

    /// Extra methods that are allowed to "ride" this route
    /// (e.g. OPTIONS riding POST, HEAD riding GET).
    public var syntheticMethods: Set<HTTPMethod> = []

    /// The hosts this route answers for (the `Host` header); empty answers
    /// every host. Set by `host(_:builder:)`.
    public var hosts: [Prebuilt.HostPattern] = []
    
    public init(
        method: HTTPMethod,
        path: String,
        handler: @Sendable @escaping (HTTPRequest, Router) async -> HTTPResponse
    ) {
        self.method = method
        self.path = HTTPPath(
            raw: path
        )
        self.handler = handler
    }
    
    public func use(_ m: Middleware) -> Route {
        var copy = self
        copy.middleware.append(m)
        return copy
    }
    
    public func use(_ middleware: [Middleware]) -> Route {
        var copy = self
        copy.middleware.append(contentsOf: middleware)
        return copy
    }

    public func use(_ middleware: Middleware...) -> Route {
        return self.use(middleware)
    }

    public func use(_ m: Middleware?) throws -> Route {
        guard let m else { throw RouteError.invalidMiddleware } 
        return self.use(m)
    }
    
    public func use(_ middleware: [Middleware]?) throws -> Route {
        guard let middleware else { throw RouteError.invalidMiddleware } 
        return self.use(middleware)
    }

    public func acceptQuery(
        _ acceptedQuery: HTTPAcceptQuery
    ) -> Route {
        var copy = self
        copy.acceptedQuery = acceptedQuery
        return copy
    }

    public func allow(_ methods: [HTTPMethod]) -> Route {
        var copy = self
        copy.syntheticMethods.formUnion(methods)
        return copy
    }

    public func allow(_ methods: HTTPMethod...) -> Route {
        allow(methods)
    }

    /// Whether this route answers for `request`'s host.
    public func accepts(
        _ request: HTTPRequest
    ) -> Bool {
        guard !hosts.isEmpty else { return true }
        guard let host = request.header("Host") else { return false }
        return hosts.contains { $0.matches(host) }
    }
}

extension Array where Element == Route {
    // WARNNING: activation creates ambiguity between
    // [Route] .use extension and group().use extension.
    // The compiler will not be able to distinguish these then.
    // Fix #1: add variadic overload to allow conv.?
    // Fix #2: use 1 return type from group() to build routes from, not two
    //
    public func use(_ m: Middleware) -> [Route] {
        map { $0.use(m) }
    }

    public func use(_ middleware: [Middleware]) -> [Route] {
        map { $0.use(middleware) }
    }

    public func use(_ middleware: Middleware...) -> [Route] {
        return use(middleware)
    }

    public func use(_ m: Middleware?) throws -> [Route] {
        guard let m else { throw RouteError.invalidMiddleware }
        return use(m)
    }

    public func use(_ middleware: [Middleware]?) throws -> [Route] {
        guard let middleware else { throw RouteError.invalidMiddleware }
        return use(middleware)
    }

    public func acceptQuery(
        _ acceptedQuery: HTTPAcceptQuery
    ) -> [Route] {
        map {
            $0.acceptQuery(
                acceptedQuery
            )
        }
    }

    public func allow(_ methods: [HTTPMethod]) -> [Route] {
        map { $0.allow(methods) }
    }

    public func allow(_ methods: HTTPMethod...) -> [Route] {
        allow(methods)
    }
}

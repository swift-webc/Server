import Foundation
import HTTP

// Global rate limiter (shared across all requests)
public actor GlobalRateLimiter: Sendable {
    private var requests: [Date] = []
    private let maxRequests: Int
    private let windowSeconds: Int
    
    public init(maxRequests: Int, windowSeconds: Int) {
        self.maxRequests = maxRequests
        self.windowSeconds = windowSeconds
    }
    
    public func recordRequest() -> Bool {
        let now = Date()
        let windowStart = now.addingTimeInterval(-Double(windowSeconds))
        
        requests.removeAll { $0 < windowStart }
        
        if requests.count < maxRequests {
            requests.append(now)
            return true
        }
        
        return false
    }
}

/// Sliding-window limiter per principal (client IP by default).
///
/// Only the requested key is pruned per request; all keys are swept at most once per
/// window, so the cost per request does not grow with the number of principals.
///
/// At most `maximumPrincipals` are tracked: a new principal past that evicts the one
/// tracked longest, so rotating principals (IPv6 addresses, header values) cannot grow
/// memory without bound. Keys longer than 128 bytes are stored shortened.
public actor PerUserRateLimiter: Sendable {
    private var userRequests: [String: [Date]] = [:]
    private var lastSweep = Date.distantPast

    /// Tracked keys in the order they were first seen; `order[head...]` are live
    /// candidates (a key may have left already through a sweep).
    private var order: [String] = []
    private var head = 0

    private let maxRequests: Int
    private let windowSeconds: Int
    private let maximumPrincipals: Int

    public static let defaultMaximumPrincipals = 100_000

    public init(
        maxRequests: Int,
        windowSeconds: Int,
        maximumPrincipals: Int = PerUserRateLimiter.defaultMaximumPrincipals
    ) {
        self.maxRequests = maxRequests
        self.windowSeconds = windowSeconds
        self.maximumPrincipals = max(
            1,
            maximumPrincipals
        )
    }

    public func recordRequest(
        for principal: String
    ) -> Bool {
        let key = Self.storageKey(
            principal
        )

        let now = Date()

        let cutoff = now.addingTimeInterval(
            -Double(
                windowSeconds
            )
        )

        sweepIfDue(
            now: now,
            cutoff: cutoff
        )

        if userRequests[key] == nil {
            makeRoom()
            order.append(
                key
            )
        }

        var requests =
            userRequests[key] ?? []

        requests.removeAll {
            $0 <= cutoff
        }

        guard requests.count < maxRequests else {
            userRequests[key] = requests
            return false
        }

        requests.append(
            now
        )

        userRequests[key] = requests

        return true
    }

    @_spi(Testing) public var retainedPrincipalCount: Int {
        userRequests.count
    }

    /// Evicts the longest-tracked principals until one more fits.
    private func makeRoom() {
        while userRequests.count >= maximumPrincipals,
              head < order.count {
            let oldest = order[head]
            head += 1

            userRequests.removeValue(
                forKey: oldest
            )
        }

        // Drop the consumed prefix once it is most of the array.
        if head > 1_024,
           head * 2 > order.count {
            order.removeFirst(
                head
            )
            head = 0
        }
    }

    private static func storageKey(
        _ principal: String
    ) -> String {
        guard principal.utf8.count > 128 else {
            return principal
        }

        var hasher = Hasher()
        hasher.combine(principal)

        return "\(principal.prefix(64))#\(hasher.finalize())"
    }

    private func sweepIfDue(
        now: Date,
        cutoff: Date
    ) {
        guard now.timeIntervalSince(lastSweep) >= Double(windowSeconds) else {
            return
        }

        lastSweep = now

        userRequests = userRequests.compactMapValues { requests in
            let live = requests.filter {
                $0 > cutoff
            }

            return live.isEmpty ? nil : live
        }

        order = order[head...].filter {
            userRequests[$0] != nil
        }
        head = 0
    }
}

public struct GlobalRateLimitMiddleware: Middleware {
    public let name = "global-rate-limit"
    private let limiter: GlobalRateLimiter
    
    public init(maxRequests: Int, windowSeconds: Int) {
        self.limiter = GlobalRateLimiter(maxRequests: maxRequests, windowSeconds: windowSeconds)
    }
    
    public func handle(
        _ request: HTTPRequest,
        _ router: Router,
        next: @Sendable (HTTPRequest, Router) async -> HTTPResponse
    ) async -> HTTPResponse {
        let allowed = await limiter.recordRequest()
        
        guard allowed else {
            return HTTPResponse(
                status: .tooManyRequests,
                body: "Rate limit exceeded"
            )
        }
        
        return await next(request, router)
    }
}

public struct PerUserRateLimitMiddleware: Middleware {
    public typealias Principal = @Sendable (HTTPRequest) -> String?

    public let name = "per-user-rate-limit"

    private let limiter: PerUserRateLimiter
    private let principal: Principal

    public init(
        maxRequests: Int,
        windowSeconds: Int,
        maximumPrincipals: Int = PerUserRateLimiter.defaultMaximumPrincipals,
        principal: @escaping Principal = { request in
            // An IPv6 client is its /64, so one host cannot rotate past the limit.
            request.clientIP.map(ServerClientKey.of)
        }
    ) {
        self.limiter = PerUserRateLimiter(
            maxRequests: maxRequests,
            windowSeconds: windowSeconds,
            maximumPrincipals: maximumPrincipals
        )

        self.principal = principal
    }

    public init(
        maxRequests: Int,
        windowSeconds: Int,
        trustedHeader: String
    ) {
        self.init(
            maxRequests: maxRequests,
            windowSeconds: windowSeconds,
            principal: { request in
                request.header(
                    trustedHeader
                )
            }
        )
    }

    public func handle(
        _ request: HTTPRequest,
        _ router: Router,
        next: @Sendable (HTTPRequest, Router) async -> HTTPResponse
    ) async -> HTTPResponse {
        let key = principal(
            request
        ) ?? "anonymous"

        let allowed = await limiter.recordRequest(
            for: key
        )

        guard allowed else {
            return HTTPResponse(
                status: .tooManyRequests,
                body: "Rate limit exceeded"
            )
        }

        return await next(
            request,
            router
        )
    }
}

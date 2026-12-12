import HTTP

public struct ServerLimits: Sendable, Hashable, Equatable {
    /// Largest request content one request may carry.
    public let content: HTTPContentPolicy
    public let headers: HTTPHeaderPolicy

    /// Request content all connections together may hold in memory at once.
    /// A request that would exceed it is answered `503` with `Retry-After` and closed,
    /// so many concurrent large bodies cannot exhaust the process. Bytes are counted
    /// as they arrive, not as a head declares them.
    public let maximumBufferedBytes: Int

    /// Request content one client (`ServerClientKey`: an IPv4 address or an IPv6 /64,
    /// resolved through trusted proxies) may hold at once. Defaults to a quarter of
    /// `maximumBufferedBytes`, and never less than one request's `content` maximum.
    public let maximumBufferedBytesPerClient: Int

    /// Connections one socket peer may hold open. Trusted proxies
    /// (`ServerConfig.trustedProxies`) are exempt: behind one, every client shares
    /// its address. nil: no per-peer limit.
    public let maximumConnectionsPerClient: Int?

    /// Routes still running after their execution deadline (`ServerTimeouts.execution`)
    /// answered `503`. They keep their request content reserved until they return;
    /// while this many are running, new requests are answered `503` before routing.
    public let maximumAbandonedRoutes: Int

    public static let defaultMaximumBufferedBytes = 256.mib
    public static let defaultMaximumConnectionsPerClient = 64
    public static let defaultMaximumAbandonedRoutes = 64

    public init(
        content: HTTPContentPolicy = .standardJSONAPI,
        headers: HTTPHeaderPolicy = HTTPHeaderPolicy.request.default,
        maximumBufferedBytes: Int = Self.defaultMaximumBufferedBytes,
        maximumBufferedBytesPerClient: Int? = nil,
        maximumConnectionsPerClient: Int? = Self.defaultMaximumConnectionsPerClient,
        maximumAbandonedRoutes: Int = Self.defaultMaximumAbandonedRoutes
    ) {
        let total = max(
            0,
            maximumBufferedBytes
        )

        self.content = content
        self.headers = headers
        self.maximumBufferedBytes = total
        self.maximumBufferedBytesPerClient = min(
            total,
            max(
                0,
                maximumBufferedBytesPerClient ?? max(
                    content.maximumBytes,
                    total / 4
                )
            )
        )
        self.maximumConnectionsPerClient = maximumConnectionsPerClient.map {
            max(1, $0)
        }
        self.maximumAbandonedRoutes = max(
            0,
            maximumAbandonedRoutes
        )
    }

    public static let `default` = Self()

    public static let formAPI = Self(
        content: .formAPI
    )

    public static let tinyJSONAPI = Self(
        content: .tinyJSONAPI
    )

    public static let smallJSONAPI = Self(
        content: .smallJSONAPI
    )

    public static let standardJSONAPI = Self(
        content: .standardJSONAPI
    )

    public static let largeJSONAPI = Self(
        content: .largeJSONAPI
    )

    public static let uploadAPI = Self(
        content: .uploadAPI,
        maximumBufferedBytes: 2.gib
    )

    public static let internalBulkAPI = Self(
        content: .internalBulkAPI,
        maximumBufferedBytes: 4.gib
    )
}

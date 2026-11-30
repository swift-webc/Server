import HTTP

public struct ServerLimits: Sendable, Hashable, Equatable {
    /// Largest request content one request may carry.
    public let content: HTTPContentPolicy
    public let headers: HTTPHeaderPolicy

    /// Request content all connections together may hold in memory at once.
    /// A request that would exceed it is answered `503` with `Retry-After` and closed,
    /// so many concurrent large bodies cannot exhaust the process.
    public let maximumBufferedBytes: Int

    public static let defaultMaximumBufferedBytes = 256.mib

    public init(
        content: HTTPContentPolicy = .standardJSONAPI,
        headers: HTTPHeaderPolicy = HTTPHeaderPolicy.request.default,
        maximumBufferedBytes: Int = Self.defaultMaximumBufferedBytes
    ) {
        self.content = content
        self.headers = headers
        self.maximumBufferedBytes = max(
            0,
            maximumBufferedBytes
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

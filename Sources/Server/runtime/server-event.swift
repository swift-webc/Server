import Foundation
import HTTP

/// Everything a server answers, refuses or drops, as one stream.
///
/// A routed request is a `.request`. A request the connection handler answers itself
/// (malformed, too large, over budget, timed out) is a `.refusal`. Connection-level
/// outcomes without an HTTP answer (refused at capacity, send deadline, I/O failure)
/// are `.connection`. No code path answers or drops a client without one of these.
public enum ServerEvent: Sendable {
    case request(HTTPActivityEvent)
    case refusal(ServerRefusal)
    case connection(ServerConnectionEvent)

    /// Periodic reading of buffer, connections and memory (`ServerMonitoring`).
    case capacity(ServerCapacitySample)

    /// The system's memory pressure changed; forwarded when it happens.
    case memoryPressure(ServerMemoryPressure)

    public var serviceName: String {
        switch self {
        case .request(let event):
            return event.serviceName

        case .refusal(let refusal):
            return refusal.serviceName

        case .connection(let event):
            return event.serviceName

        case .capacity(let sample):
            return sample.serviceName

        case .memoryPressure(let pressure):
            return pressure.serviceName
        }
    }

    public var timestamp: Date {
        switch self {
        case .request(let event):
            return event.timestamp

        case .refusal(let refusal):
            return refusal.timestamp

        case .connection(let event):
            return event.timestamp

        case .capacity(let sample):
            return sample.timestamp

        case .memoryPressure(let pressure):
            return pressure.timestamp
        }
    }

    /// The HTTP status the client received, when it received one.
    public var status: HTTPStatus? {
        switch self {
        case .request(let event):
            return event.status

        case .refusal(let refusal):
            return refusal.status

        case .connection,
             .capacity,
             .memoryPressure:
            return nil
        }
    }
}

public typealias ServerEventCallback = @Sendable (_ event: ServerEvent) -> Void

/// A request the connection handler answered without routing it, then closed.
public struct ServerRefusal: Sendable, Equatable {
    public enum Reason: String, Sendable, Codable, CaseIterable {
        /// Request line or header syntax.
        case grammar

        /// Content framing: Transfer-Encoding/Content-Length conflicts, chunk syntax,
        /// bytes beyond the framed content.
        case framing

        /// A field that is invalid, duplicated or missing (Host, Content-Type for QUERY).
        case header

        case headerTooLarge
        case target
        case method
        case version
        case expectation
        case contentTooLarge
        case unsupportedCoding

        /// The server's shared request buffer was full (`ServerLimits.maximumBufferedBytes`).
        case bufferBudget

        case headerTimeout
        case contentTimeout

        /// Not attributable to a known reason.
        case other
    }

    public let serviceName: String
    public let timestamp: Date
    public let status: HTTPStatus
    public let reason: Reason

    /// From the request line, when it could be read.
    public let method: String?
    public let target: String?

    /// The resolved client address when the head was readable, else the socket peer.
    public let client: String

    /// What was wrong, without field values (they may carry credentials).
    public let detail: String

    public init(
        serviceName: String,
        timestamp: Date,
        status: HTTPStatus,
        reason: Reason,
        method: String?,
        target: String?,
        client: String,
        detail: String
    ) {
        self.serviceName = serviceName
        self.timestamp = timestamp
        self.status = status
        self.reason = reason
        self.method = method
        self.target = target
        self.client = client
        self.detail = detail
    }
}

/// A connection ended or was refused without an HTTP answer to report.
public struct ServerConnectionEvent: Sendable, Equatable {
    public enum Kind: Sendable, Equatable {
        /// Refused because `maxConnections` connections were open.
        case refusedAtCapacity(maximum: Int)

        /// The client did not take the response within `timeouts.send`.
        case sendDeadline

        case sendFailed(String)
        case receiveFailed(String)
    }

    public let serviceName: String
    public let timestamp: Date
    public let kind: Kind
    public let client: String

    public init(
        serviceName: String,
        timestamp: Date,
        kind: Kind,
        client: String
    ) {
        self.serviceName = serviceName
        self.timestamp = timestamp
        self.kind = kind
        self.client = client
    }
}

public enum ServerEvents {
    /// One callback that forwards to every non-nil callback, in order.
    public static func combine(
        _ callbacks: ServerEventCallback?...
    ) -> ServerEventCallback? {
        combine(
            callbacks
        )
    }

    public static func combine(
        _ callbacks: [ServerEventCallback?]
    ) -> ServerEventCallback? {
        let active = callbacks.compactMap {
            $0
        }

        guard !active.isEmpty else {
            return nil
        }

        return { event in
            for callback in active {
                callback(
                    event
                )
            }
        }
    }
}

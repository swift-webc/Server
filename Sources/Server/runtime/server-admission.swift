import Foundation
import os

/// How a server sheds load before it runs out of memory or connections.
///
/// Every `interval` the engine reads its utilization: request content buffered
/// against `ServerLimits.maximumBufferedBytes`, connections against `maxConnections`,
/// routes still running past their deadline against
/// `ServerLimits.maximumAbandonedRoutes`, the process footprint against
/// `memoryLimitBytes`, and the system's memory pressure. The highest decides the
/// level:
///
/// - `normal`: everything is admitted within the per-client limits.
/// - `pressure`: per-client limits (connections, buffered content) shrink to
///   `pressureShare`, so the clients holding the most are refused first (503 with
///   `Retry-After`), and idle keep-alive connections are closed.
/// - `critical`: new connections are refused and new requests are answered 503 with
///   `Retry-After`; requests already admitted finish.
///
/// A level is entered when a signal reaches its `enter` threshold and left only after
/// every signal stayed below the `exit` threshold for `hold`, so the server does not
/// flap. Every change is a `ServerEvent.load`.
public struct ServerAdmission: Sendable, Hashable {
    public struct Threshold: Sendable, Hashable {
        /// Utilization (0...1) at which the level is entered.
        public let enter: Double

        /// Utilization below which the level may be left; at most `enter`.
        public let exit: Double

        public init(
            enter: Double,
            exit: Double
        ) {
            self.enter = enter
            self.exit = min(
                enter,
                exit
            )
        }
    }

    /// How often utilization is read; nil turns admission control off (the per-client
    /// limits in `ServerLimits` still apply).
    public let interval: Duration?

    public let pressure: Threshold
    public let critical: Threshold

    /// The process footprint this service should stay under, e.g. below a process
    /// manager's restart limit; nil leaves the footprint out of the signals.
    public let memoryLimitBytes: Int?

    /// Time every signal must stay below a level's exit threshold before the level
    /// is left.
    public let hold: Duration

    /// Share (0...1) of the per-client limits a client keeps under `pressure`.
    public let pressureShare: Double

    public init(
        interval: Duration? = .seconds(1),
        pressure: Threshold = .init(enter: 0.75, exit: 0.6),
        critical: Threshold = .init(enter: 0.95, exit: 0.85),
        memoryLimitBytes: Int? = nil,
        hold: Duration = .seconds(10),
        pressureShare: Double = 0.25
    ) {
        self.interval = interval
        self.pressure = pressure
        self.critical = critical
        self.memoryLimitBytes = memoryLimitBytes.map {
            max(1, $0)
        }
        self.hold = hold
        self.pressureShare = min(
            1,
            max(
                0,
                pressureShare
            )
        )
    }

    public static let `default` = Self()

    public static let disabled = Self(
        interval: nil
    )
}

public enum ServerLoadLevel: String, Sendable, Codable, Hashable, Comparable, CaseIterable {
    case normal
    case pressure
    case critical

    private var rank: Int {
        switch self {
        case .normal:
            return 0

        case .pressure:
            return 1

        case .critical:
            return 2
        }
    }

    public static func < (
        lhs: Self,
        rhs: Self
    ) -> Bool {
        lhs.rank < rhs.rank
    }
}

/// The server's load level changed.
public struct ServerLoadChange: Sendable, Hashable {
    public let serviceName: String
    public let timestamp: Date
    public let from: ServerLoadLevel
    public let to: ServerLoadLevel

    /// The signals at or above the pressure exit threshold when the level changed,
    /// e.g. `buffer 96%`, `memory pressure critical`.
    public let reasons: [String]

    public init(
        serviceName: String,
        timestamp: Date,
        from: ServerLoadLevel,
        to: ServerLoadLevel,
        reasons: [String]
    ) {
        self.serviceName = serviceName
        self.timestamp = timestamp
        self.from = from
        self.to = to
        self.reasons = reasons
    }
}

/// One reading of the signals admission control decides from.
struct ServerLoadSignals: Sendable {
    var buffer: Double
    var connections: Double
    var abandonedRoutes: Double
    var memory: Double?
    var systemPressure: ServerMemoryPressureLevel

    /// The level these signals call for, given which threshold of each level applies.
    func level(
        _ admission: ServerAdmission,
        threshold: (ServerAdmission.Threshold) -> Double
    ) -> ServerLoadLevel {
        let utilization = [
            buffer,
            connections,
            abandonedRoutes,
            memory ?? 0,
        ]
        .max() ?? 0

        var level: ServerLoadLevel = .normal

        if utilization >= threshold(admission.critical) {
            level = .critical
        } else if utilization >= threshold(admission.pressure) {
            level = .pressure
        }

        switch systemPressure {
        case .normal:
            break

        case .warning:
            level = max(level, .pressure)

        case .critical:
            level = .critical
        }

        return level
    }

    func reasons(
        _ admission: ServerAdmission
    ) -> [String] {
        let floor = admission.pressure.exit

        var reasons: [String] = []

        func add(
            _ name: String,
            _ value: Double?
        ) {
            guard let value,
                  value >= floor
            else {
                return
            }

            reasons.append(
                "\(name) \(Int((value * 100).rounded()))%"
            )
        }

        add("buffer", buffer)
        add("connections", connections)
        add("abandoned routes", abandonedRoutes)
        add("memory", memory)

        if systemPressure != .normal {
            reasons.append(
                "memory pressure \(systemPressure.rawValue)"
            )
        }

        return reasons
    }
}

/// The level with hysteresis: up at once, down one evaluation after every signal has
/// stayed below the current level's exit threshold for `hold`.
struct ServerLoadHysteresis: Sendable {
    private(set) var level: ServerLoadLevel = .normal
    private var belowSince: ContinuousClock.Instant?

    /// The new level when it changed.
    mutating func evaluate(
        _ signals: ServerLoadSignals,
        admission: ServerAdmission,
        now: ContinuousClock.Instant
    ) -> ServerLoadLevel? {
        let entering = signals.level(
            admission,
            threshold: \.enter
        )

        if entering > level {
            level = entering
            belowSince = nil
            return level
        }

        let staying = signals.level(
            admission,
            threshold: \.exit
        )

        guard staying < level else {
            belowSince = nil
            return nil
        }

        let since = belowSince ?? now
        belowSince = since

        guard since.duration(to: now) >= admission.hold else {
            return nil
        }

        level = staying
        belowSince = nil

        return level
    }
}

/// What connection handlers read on their hot path: the current level and the count
/// of abandoned routes. Written by the engine's evaluator and by route completion.
final class ServerAdmissionControl: Sendable {
    private struct State: Sendable {
        var level: ServerLoadLevel = .normal
        var abandonedRoutes = 0
        var systemPressure: ServerMemoryPressureLevel = .normal
    }

    let admission: ServerAdmission
    let maximumAbandonedRoutes: Int

    private let state = OSAllocatedUnfairLock(
        initialState: State()
    )

    init(
        admission: ServerAdmission,
        maximumAbandonedRoutes: Int
    ) {
        self.admission = admission
        self.maximumAbandonedRoutes = maximumAbandonedRoutes
    }

    var level: ServerLoadLevel {
        state.withLock {
            $0.level
        }
    }

    func set(
        level: ServerLoadLevel
    ) {
        state.withLock {
            $0.level = level
        }
    }

    var systemPressure: ServerMemoryPressureLevel {
        get {
            state.withLock {
                $0.systemPressure
            }
        }
    }

    func set(
        systemPressure: ServerMemoryPressureLevel
    ) {
        state.withLock {
            $0.systemPressure = systemPressure
        }
    }

    var abandonedRoutes: Int {
        state.withLock {
            $0.abandonedRoutes
        }
    }

    func routeAbandoned() {
        state.withLock {
            $0.abandonedRoutes += 1
        }
    }

    func abandonedRouteFinished() {
        state.withLock {
            $0.abandonedRoutes = max(
                0,
                $0.abandonedRoutes - 1
            )
        }
    }

    /// Share of the per-client limits a client keeps at the current level.
    var share: Double {
        level == .pressure
            ? admission.pressureShare
            : 1
    }

    /// Why a new request must be refused now, or nil to admit it.
    func refusal() -> ServerOverloaded? {
        let (level, abandoned) = state.withLock {
            ($0.level, $0.abandonedRoutes)
        }

        if level == .critical {
            return ServerOverloaded(
                detail: "Server is shedding load (critical)"
            )
        }

        if abandoned > 0,
           abandoned >= maximumAbandonedRoutes {
            return ServerOverloaded(
                detail: "\(abandoned) routes still running past their deadline"
            )
        }

        return nil
    }
}

/// A request refused because the server is shedding load.
struct ServerOverloaded: Error {
    let detail: String
}

import Foundation
import HTTP
import Loggers
import os

/// Writes `ServerEvent`s to log files, each rotated daily (and past 64 MiB) into
/// `logs/archive/` with the newest 14 kept (`StandardLogger.Rotation.standard`):
/// - routed requests to `<baseName>-<family>` (one file per status family), as before;
/// - refusals to `<refusalName>` at `warn` (`error` for buffer budget);
/// - connection events to `<connectionName>`: capacity refusals and send deadlines at
///   `warn`, I/O failures at `info`.
///
/// Refusals and connection events are throttled per (kind, client) and 10 s window: the
/// first is written in full, the rest are counted and written as one summary line, so
/// a flood cannot fill the disk or hide other lines.
public enum ServerEventLog {
    /// How client addresses appear in log lines.
    public enum ClientIdentity: Sendable {
        /// The address as resolved. Only where logs may hold client IPs.
        case raw

        /// A caller-supplied pseudonym, e.g. a Sensitivity vault handle that is
        /// stable across restarts and expires with the vault.
        case pseudonym(@Sendable (String) async -> String)

        case omitted

        func display(
            _ client: String
        ) async -> String {
            switch self {
            case .raw:
                return client

            case .pseudonym(let pseudonym):
                return await pseudonym(
                    client
                )

            case .omitted:
                return "client"
            }
        }
    }

    /// Clients are omitted by default: log files never hold client addresses unless
    /// a service passes a pseudonym (`ClientPseudonyms` in Observability) or `.raw`.
    /// Files in `runtime`'s `logs/`: `activity-<family>`, `refusals`, `connections`,
    /// `capacity`, `outbound`.
    public static func files(
        runtime: ServerRuntime,
        capacityLogInterval: TimeInterval = 60,
        minimumLevel: LogLevel = .info,
        clients: ClientIdentity = .omitted,
        throttleWindow: TimeInterval = 10
    ) throws -> ServerEventCallback {
        let clients = clients

        var requestLoggers: [HTTPStatusFamily: StandardLogger] = [:]

        for family in HTTPStatusFamily.allCases {
            requestLoggers[family] = try StandardLogger(
                logFileURL: try runtime.log("activity-\(family.suffix)"),
                minimumLevel: minimumLevel,
                rotation: .standard
            )
        }

        let requests = requestLoggers

        let refusals = ServerLogThrottle(
            logger: try StandardLogger(
                logFileURL: try runtime.log("refusals"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            window: throttleWindow
        )

        let connections = ServerLogThrottle(
            logger: try StandardLogger(
                logFileURL: try runtime.log("connections"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            window: throttleWindow
        )

        let outbound = ServerLogThrottle(
            logger: try StandardLogger(
                logFileURL: try runtime.log("outbound"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            window: throttleWindow
        )

        let capacity = ServerCapacityLog(
            logger: try StandardLogger(
                logFileURL: try runtime.log("capacity"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            interval: capacityLogInterval
        )

        return { event in
            switch event {
            case .capacity(let sample):
                capacity.record(
                    sample
                )

            case .memoryPressure(let pressure):
                capacity.record(
                    pressure
                )

            case .outbound(let call):
                // Failed calls only; the digest counts the rest.
                guard call.failed else {
                    return
                }

                let outcome = call.failure ?? "status \(call.status ?? 0)"
                let milliseconds = Int(
                    call.duration.components.seconds * 1_000
                        + call.duration.components.attoseconds / 1_000_000_000_000_000
                )

                outbound.record(
                    key: call.host,
                    level: .warn,
                    line: "[\(call.serviceName)] \(call.method) \(call.url) failed after \(milliseconds) ms: \(outcome)",
                    summary: { count, window in
                        "[\(call.serviceName)] \(count) more failed calls to \(call.host) in \(Int(window)) s"
                    },
                    now: call.timestamp
                )

            case .request(let request):
                guard let logger = requests[request.status.family] else {
                    return
                }

                // Format read by probe's log review; keep it stable.
                let base = "\(request.method.rawValue) \(request.path) -> \(request.status.code)"

                let level: LogLevel

                switch request.status.family {
                case .serverError:
                    level = .error

                case .clientError,
                     .other:
                    level = .warn

                default:
                    level = .info
                }

                Task {
                    let line: String

                    if let client = request.clientDescription {
                        line = "[\(request.serviceName)] [\(await clients.display(client))] \(base)"
                    } else {
                        line = "[\(request.serviceName)] \(base)"
                    }

                    await logger.log(
                        line,
                        level: level
                    )
                }

            case .refusal(let refusal):
                let request = [
                    refusal.method,
                    refusal.target,
                ]
                .compactMap {
                    $0
                }
                .joined(
                    separator: " "
                )

                let now = Date()

                Task {
                    let client = await clients.display(
                        refusal.client
                    )

                    refusals.record(
                        key: "\(refusal.reason.rawValue)|\(refusal.client)",
                        level: refusal.reason == .bufferBudget ? .error : .warn,
                        line: "[\(refusal.serviceName)] [\(client)] "
                            + "refused \(refusal.status.code) \(refusal.reason.rawValue)"
                            + (request.isEmpty ? "" : " \(request)")
                            + ": \(refusal.detail)",
                        summary: { count, window in
                            "[\(refusal.serviceName)] [\(client)] "
                                + "\(count) more \(refusal.reason.rawValue) refusals in \(Int(window)) s"
                        },
                        now: now
                    )
                }

            case .connection(let connection):
                let (name, level, detail): (String, LogLevel, String) = {
                    switch connection.kind {
                    case .refusedAtCapacity(let maximum):
                        return (
                            "refused-at-capacity",
                            .warn,
                            "connection refused: \(maximum) connections open"
                        )

                    case .sendDeadline:
                        return (
                            "send-deadline",
                            .warn,
                            "client did not take the response before the send deadline"
                        )

                    case .sendFailed(let message):
                        return (
                            "send-failed",
                            .info,
                            "send failed: \(message)"
                        )

                    case .receiveFailed(let message):
                        return (
                            "receive-failed",
                            .info,
                            "receive failed: \(message)"
                        )
                    }
                }()

                let now = Date()

                Task {
                    let client = await clients.display(
                        connection.client
                    )

                    connections.record(
                        key: "\(name)|\(connection.client)",
                        level: level,
                        line: "[\(connection.serviceName)] [\(client)] \(detail)",
                        summary: { count, window in
                            "[\(connection.serviceName)] [\(client)] "
                                + "\(count) more \(name) in \(Int(window)) s"
                        },
                        now: now
                    )
                }
            }
        }
    }
}

/// Writes the first line per key and window, counts the rest, and writes the count
/// when the window closes.
final class ServerLogThrottle: Sendable {
    private struct Window: Sendable {
        let startedAt: Date
        let level: LogLevel
        var suppressed: Int
        let summary: @Sendable (Int, TimeInterval) -> String
    }

    private let logger: StandardLogger
    private let window: TimeInterval
    private let windows = OSAllocatedUnfairLock(
        initialState: [String: Window]()
    )
    private let flusher = OSAllocatedUnfairLock<Task<Void, Never>?>(
        initialState: nil
    )

    init(
        logger: StandardLogger,
        window: TimeInterval
    ) {
        self.logger = logger
        self.window = max(
            1,
            window
        )
    }

    deinit {
        flusher.withLock {
            $0?.cancel()
        }
    }

    func record(
        key: String,
        level: LogLevel,
        line: String,
        summary: @escaping @Sendable (Int, TimeInterval) -> String,
        now: Date = Date()
    ) {
        let (shouldWrite, closed) = windows.withLock { windows -> (Bool, Window?) in
            if let open = windows[key],
               now.timeIntervalSince(open.startedAt) < window {
                windows[key]?.suppressed += 1
                return (false, nil)
            }

            let closed = windows[key]

            windows[key] = Window(
                startedAt: now,
                level: level,
                suppressed: 0,
                summary: summary
            )

            return (true, closed)
        }

        if let closed,
           closed.suppressed > 0 {
            write(
                closed.summary(closed.suppressed, window),
                level: closed.level
            )
        }

        if shouldWrite {
            write(
                line,
                level: level
            )

            startFlusherIfNeeded()
        }
    }

    /// Writes summaries for windows that closed without a later event.
    func flush(
        now: Date = Date()
    ) {
        let closed = windows.withLock { windows -> [Window] in
            let expired = windows.filter {
                now.timeIntervalSince($0.value.startedAt) >= window
            }

            for key in expired.keys {
                windows.removeValue(
                    forKey: key
                )
            }

            return Array(
                expired.values
            )
        }

        for window in closed where window.suppressed > 0 {
            write(
                window.summary(window.suppressed, self.window),
                level: window.level
            )
        }
    }

    private func startFlusherIfNeeded() {
        flusher.withLock { task in
            guard task == nil else {
                return
            }

            let interval = window

            task = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(
                        for: .seconds(interval)
                    )

                    guard let self else {
                        return
                    }

                    self.flush()
                }
            }
        }
    }

    private func write(
        _ line: String,
        level: LogLevel
    ) {
        let logger = logger

        Task {
            await logger.log(
                line,
                level: level
            )
        }
    }
}

/// Writes one capacity line per interval with the interval's peaks, at `warn` when a
/// gauge reached 90 % of its limit, connections were refused, or memory was under
/// pressure. Pressure changes are written when they arrive.
final class ServerCapacityLog: Sendable {
    private struct Window: Sendable {
        var startedAt: Date
        var samples = 0
        var bufferPeak = 0
        var bufferMaximum: Int?
        var connectionPeak = 0
        var connectionMaximum: Int?
        var refusedConnections = 0
        var pendingPeak = 0
        var footprintPeak = 0
        var footprintLifetimePeak = 0
        var availableLow = Int.max
        var totalBytes = 0
        var pressure = ServerMemoryPressureLevel.normal
    }

    private let logger: StandardLogger
    private let interval: TimeInterval
    private let window = OSAllocatedUnfairLock<Window?>(
        initialState: nil
    )

    init(
        logger: StandardLogger,
        interval: TimeInterval
    ) {
        self.logger = logger
        self.interval = max(
            1,
            interval
        )
    }

    func record(
        _ sample: ServerCapacitySample
    ) {
        let completed = window.withLock { current -> (Window, String)? in
            // The first sample after start is written at once, as the baseline.
            let isFirst = current == nil

            var open = current ?? Window(
                startedAt: sample.timestamp
            )

            open.samples += 1
            open.bufferPeak = max(open.bufferPeak, sample.buffer.peak)
            open.bufferMaximum = sample.buffer.maximum
            open.connectionPeak = max(open.connectionPeak, sample.connections.peak)
            open.connectionMaximum = sample.connections.maximum
            open.refusedConnections += sample.refusedConnections
            open.pendingPeak = max(open.pendingPeak, sample.pendingOperations)
            open.footprintPeak = max(open.footprintPeak, sample.process.footprintBytes)
            open.footprintLifetimePeak = max(open.footprintLifetimePeak, sample.process.lifetimePeakBytes)
            open.availableLow = min(open.availableLow, sample.system.availableBytes)
            open.totalBytes = sample.system.totalBytes
            open.pressure = max(open.pressure, sample.system.pressure)

            guard isFirst
                    || sample.timestamp.timeIntervalSince(open.startedAt) >= interval
            else {
                current = open
                return nil
            }

            current = Window(
                startedAt: sample.timestamp
            )

            return (
                open,
                sample.serviceName
            )
        }

        guard let (closed, serviceName) = completed else {
            return
        }

        write(
            Self.line(
                closed,
                serviceName: serviceName
            ),
            level: Self.isStrained(closed) ? .warn : .info
        )
    }

    func record(
        _ pressure: ServerMemoryPressure
    ) {
        let level: LogLevel

        switch pressure.level {
        case .normal:
            level = .info

        case .warning:
            level = .warn

        case .critical:
            level = .error
        }

        write(
            "[\(pressure.serviceName)] memory pressure \(pressure.level.rawValue); "
                + "footprint \(ServerByteCount.describe(pressure.footprintBytes))",
            level: level
        )
    }

    private static func isStrained(
        _ window: Window
    ) -> Bool {
        func high(
            _ peak: Int,
            _ maximum: Int?
        ) -> Bool {
            guard let maximum,
                  maximum > 0
            else {
                return false
            }

            return Double(peak) >= Double(maximum) * 0.9
        }

        return high(window.bufferPeak, window.bufferMaximum)
            || high(window.connectionPeak, window.connectionMaximum)
            || window.refusedConnections > 0
            || window.pressure != .normal
    }

    private static func line(
        _ window: Window,
        serviceName: String
    ) -> String {
        let buffer = "buffer peak \(ServerByteCount.describe(window.bufferPeak))"
            + (window.bufferMaximum.map { " of \(ServerByteCount.describe($0))" } ?? "")

        let connections = "connections peak \(window.connectionPeak)"
            + (window.connectionMaximum.map { " of \($0)" } ?? "")
            + (window.refusedConnections > 0 ? ", \(window.refusedConnections) refused" : "")

        let available = window.availableLow == Int.max ? 0 : window.availableLow

        return "[\(serviceName)] \(buffer); \(connections); "
            + "pending peak \(window.pendingPeak); "
            + "footprint peak \(ServerByteCount.describe(window.footprintPeak)) "
            + "(lifetime \(ServerByteCount.describe(window.footprintLifetimePeak))); "
            + "host available low \(ServerByteCount.describe(available)) "
            + "of \(ServerByteCount.describe(window.totalBytes)), "
            + "pressure \(window.pressure.rawValue) "
            + "(\(window.samples) samples)"
    }

    private func write(
        _ line: String,
        level: LogLevel
    ) {
        let logger = logger

        Task {
            await logger.log(
                line,
                level: level
            )
        }
    }
}


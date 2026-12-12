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
/// a flood cannot fill the disk or hide other lines. At most `throttleKeys` (kind,
/// client) pairs are tracked per window; events past that are counted in one line.
///
/// The callback runs inline on connection handlers, so it only puts lines on one
/// bounded queue (`queueCapacity`); a single task resolves client pseudonyms (cached
/// for a minute) and writes. When the queue is full, because a pseudonym or the disk
/// is slower than the requests coming in, new lines are dropped and the number
/// dropped is written once there is room. Memory stays bounded whatever the request
/// rate; nothing waits on the log.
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
        throttleWindow: TimeInterval = 10,
        throttleKeys: Int = 10_000,
        queueCapacity: Int = 4_096
    ) throws -> ServerEventCallback {
        let pipeline = ServerLogPipeline(
            capacity: queueCapacity,
            clients: clients
        )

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
            pipeline: pipeline,
            window: throttleWindow,
            maximumKeys: throttleKeys
        )

        let connections = ServerLogThrottle(
            logger: try StandardLogger(
                logFileURL: try runtime.log("connections"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            pipeline: pipeline,
            window: throttleWindow,
            maximumKeys: throttleKeys
        )

        let outbound = ServerLogThrottle(
            logger: try StandardLogger(
                logFileURL: try runtime.log("outbound"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            pipeline: pipeline,
            window: throttleWindow,
            maximumKeys: throttleKeys
        )

        let capacity = ServerCapacityLog(
            logger: try StandardLogger(
                logFileURL: try runtime.log("capacity"),
                minimumLevel: minimumLevel,
                rotation: .standard
            ),
            pipeline: pipeline,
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

            case .load(let change):
                capacity.record(
                    change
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

                let line = "[\(call.serviceName)] \(call.method) \(call.url) failed after \(milliseconds) ms: \(outcome)"
                let serviceName = call.serviceName
                let host = call.host

                outbound.record(
                    key: host,
                    level: .warn,
                    client: nil,
                    line: { _ in
                        line
                    },
                    summary: { count, window, _ in
                        "[\(serviceName)] \(count) more failed calls to \(host) in \(Int(window)) s"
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

                // Only the fields the line needs travel with it, not the event.
                let serviceName = request.serviceName

                pipeline.enqueue(
                    ServerLogPipeline.Entry(
                        logger: logger,
                        level: level,
                        client: request.clientDescription,
                        line: { client in
                            client.map { "[\(serviceName)] [\($0)] \(base)" }
                                ?? "[\(serviceName)] \(base)"
                        }
                    )
                )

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

                let serviceName = refusal.serviceName
                let reason = refusal.reason.rawValue
                let text = "refused \(refusal.status.code) \(reason)"
                    + (request.isEmpty ? "" : " \(request)")
                    + ": \(refusal.detail)"

                refusals.record(
                    key: "\(reason)|\(refusal.client)",
                    level: refusal.reason == .bufferBudget ? .error : .warn,
                    client: refusal.client,
                    line: { client in
                        "[\(serviceName)] [\(client ?? "client")] \(text)"
                    },
                    summary: { count, window, client in
                        "[\(serviceName)] [\(client ?? "client")] "
                            + "\(count) more \(reason) refusals in \(Int(window)) s"
                    },
                    now: Date()
                )

            case .connection(let connection):
                let (name, level, detail): (String, LogLevel, String) = {
                    switch connection.kind {
                    case .refusedAtCapacity(let maximum):
                        return (
                            "refused-at-capacity",
                            .warn,
                            "connection refused: \(maximum) connections open"
                        )

                    case .refusedPerClient(let maximum):
                        return (
                            "refused-per-client",
                            .warn,
                            "connection refused: this client holds \(maximum) connections"
                        )

                    case .refusedUnderLoad(let level):
                        return (
                            "refused-under-load",
                            .warn,
                            "connection refused: shedding load (\(level.rawValue))"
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

                let serviceName = connection.serviceName

                connections.record(
                    key: "\(name)|\(connection.client)",
                    level: level,
                    client: connection.client,
                    line: { client in
                        "[\(serviceName)] [\(client ?? "client")] \(detail)"
                    },
                    summary: { count, window, client in
                        "[\(serviceName)] [\(client ?? "client")] "
                            + "\(count) more \(name) in \(Int(window)) s"
                    },
                    now: Date()
                )
            }
        }
    }
}

/// Log lines on their way to the files: one bounded queue, drained in order by one
/// task that resolves the client (through `ClientIdentity`, cached) and writes.
///
/// `enqueue` never waits and never grows the queue past `capacity`: a line that does
/// not fit is dropped and counted per log, and the count is written to that log after
/// the next line the task writes.
final class ServerLogPipeline: Sendable {
    struct Entry: Sendable {
        let logger: StandardLogger
        let level: LogLevel

        /// The client address to show, resolved by the task; nil for lines without one.
        let client: String?

        /// The line, given the client as displayed (nil when `client` is nil).
        let line: @Sendable (String?) -> String
    }

    /// Lines dropped since the last report, per log.
    final class Drops: Sendable {
        private let counts = OSAllocatedUnfairLock(
            initialState: [ObjectIdentifier: (logger: StandardLogger, count: Int)]()
        )

        func add(
            _ logger: StandardLogger
        ) {
            counts.withLock {
                $0[ObjectIdentifier(logger), default: (logger, 0)].count += 1
            }
        }

        func take() -> [(logger: StandardLogger, count: Int)] {
            counts.withLock {
                guard !$0.isEmpty else {
                    return []
                }

                let taken = Array($0.values)
                $0.removeAll()
                return taken
            }
        }

        var total: Int {
            counts.withLock {
                $0.values.reduce(0) { $0 + $1.count }
            }
        }
    }

    private let continuation: AsyncStream<Entry>.Continuation
    let drops = Drops()

    init(
        capacity: Int,
        clients: ServerEventLog.ClientIdentity,
        pseudonymLifetime: Duration = .seconds(60),
        pseudonymCacheLimit: Int = 4_096
    ) {
        let (stream, continuation) = AsyncStream<Entry>.makeStream(
            bufferingPolicy: .bufferingOldest(
                max(1, capacity)
            )
        )

        self.continuation = continuation

        let drops = drops

        // Holds the stream, not the pipeline: when the pipeline goes, `deinit`
        // finishes the stream and the task ends after writing what is queued.
        Task.detached(priority: .utility) {
            var cache: [String: (display: String, at: ContinuousClock.Instant)] = [:]
            let clock = ContinuousClock()

            for await entry in stream {
                var display: String?

                if let client = entry.client {
                    let now = clock.now

                    if let cached = cache[client],
                       cached.at.duration(to: now) < pseudonymLifetime {
                        display = cached.display
                    } else {
                        let resolved = await clients.display(
                            client
                        )

                        if cache.count >= pseudonymCacheLimit {
                            cache.removeAll(
                                keepingCapacity: true
                            )
                        }

                        cache[client] = (resolved, now)
                        display = resolved
                    }
                }

                await entry.logger.log(
                    entry.line(display),
                    level: entry.level
                )

                for dropped in drops.take() {
                    await dropped.logger.log(
                        "\(dropped.count) log lines dropped: the log queue was full",
                        level: .warn
                    )
                }
            }
        }
    }

    deinit {
        continuation.finish()
    }

    func enqueue(
        _ entry: Entry
    ) {
        if case .dropped = continuation.yield(entry) {
            drops.add(
                entry.logger
            )
        }
    }
}

/// Writes the first line per key and window, counts the rest, and writes the count
/// when the window closes. Tracks at most `maximumKeys` keys per window; events for
/// further keys are counted together and reported in one line.
final class ServerLogThrottle: Sendable {
    private struct Window: Sendable {
        let startedAt: Date
        let level: LogLevel
        let client: String?
        var suppressed: Int
        let summary: @Sendable (Int, TimeInterval, String?) -> String
    }

    /// Not a valid key from any caller (keys never contain NUL).
    private static let overflowKey = "\u{0}overflow"

    private let logger: StandardLogger
    private let pipeline: ServerLogPipeline
    private let window: TimeInterval
    private let maximumKeys: Int
    private let windows = OSAllocatedUnfairLock(
        initialState: [String: Window]()
    )
    private let flusher = OSAllocatedUnfairLock<Task<Void, Never>?>(
        initialState: nil
    )

    init(
        logger: StandardLogger,
        pipeline: ServerLogPipeline,
        window: TimeInterval,
        maximumKeys: Int = 10_000
    ) {
        self.logger = logger
        self.pipeline = pipeline
        self.window = max(
            1,
            window
        )
        self.maximumKeys = max(
            1,
            maximumKeys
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
        client: String?,
        line: @escaping @Sendable (String?) -> String,
        summary: @escaping @Sendable (Int, TimeInterval, String?) -> String,
        now: Date = Date()
    ) {
        let window = window
        let maximumKeys = maximumKeys

        let (shouldWrite, closed) = windows.withLock { windows -> (Bool, Window?) in
            if let open = windows[key],
               now.timeIntervalSince(open.startedAt) < window {
                windows[key]?.suppressed += 1
                return (false, nil)
            }

            // A new key while the table is full: count it with the others.
            if windows[key] == nil,
               windows.count >= maximumKeys {
                let overflow = Self.overflowKey

                if let open = windows[overflow],
                   now.timeIntervalSince(open.startedAt) < window {
                    windows[overflow]?.suppressed += 1
                    return (false, nil)
                }

                let closed = windows[overflow]

                windows[overflow] = Window(
                    startedAt: now,
                    level: .warn,
                    client: nil,
                    suppressed: 1,
                    summary: { count, window, _ in
                        "\(count) more events from other clients in \(Int(window)) s (throttle table full)"
                    }
                )

                return (false, closed)
            }

            let closed = windows[key]

            windows[key] = Window(
                startedAt: now,
                level: level,
                client: client,
                suppressed: 0,
                summary: summary
            )

            return (true, closed)
        }

        if let closed,
           closed.suppressed > 0 {
            write(
                summaryOf: closed
            )
        }

        if shouldWrite {
            pipeline.enqueue(
                ServerLogPipeline.Entry(
                    logger: logger,
                    level: level,
                    client: client,
                    line: line
                )
            )
        }

        startFlusherIfNeeded()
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
                summaryOf: window
            )
        }
    }

    /// The number of keys tracked in the current windows.
    var trackedKeys: Int {
        windows.withLock {
            $0.count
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
        summaryOf closed: Window
    ) {
        let summary = closed.summary
        let count = closed.suppressed
        let window = window

        pipeline.enqueue(
            ServerLogPipeline.Entry(
                logger: logger,
                level: closed.level,
                client: closed.client,
                line: { client in
                    summary(count, window, client)
                }
            )
        )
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
    private let pipeline: ServerLogPipeline
    private let interval: TimeInterval
    private let window = OSAllocatedUnfairLock<Window?>(
        initialState: nil
    )

    init(
        logger: StandardLogger,
        pipeline: ServerLogPipeline,
        interval: TimeInterval
    ) {
        self.logger = logger
        self.pipeline = pipeline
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

    func record(
        _ change: ServerLoadChange
    ) {
        let level: LogLevel

        switch change.to {
        case .normal:
            level = .info

        case .pressure:
            level = .warn

        case .critical:
            level = .error
        }

        let reasons = change.reasons.isEmpty
            ? ""
            : ": " + change.reasons.joined(separator: ", ")

        write(
            "[\(change.serviceName)] load \(change.from.rawValue) -> \(change.to.rawValue)\(reasons)",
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
        pipeline.enqueue(
            ServerLogPipeline.Entry(
                logger: logger,
                level: level,
                client: nil,
                line: { _ in
                    line
                }
            )
        )
    }
}


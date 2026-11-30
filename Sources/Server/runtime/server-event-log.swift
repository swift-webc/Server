import Foundation
import HTTP
import Loggers
import os

/// Writes `ServerEvent`s to log files:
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

        /// A per-process alias (`IP-0001`), as connector and captcher log today.
        case alias(LogAliasBank)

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

            case .alias(let bank):
                return await bank.alias(
                    for: client,
                    namespace: "ip",
                    prefix: "IP"
                )

            case .pseudonym(let pseudonym):
                return await pseudonym(
                    client
                )

            case .omitted:
                return "client"
            }
        }
    }

    /// Clients are aliased by default: log files never hold client addresses unless
    /// a service opts into `.raw`.
    public static func files(
        baseName: String = "server/activity",
        refusalName: String = "server/refusals",
        connectionName: String = "server/connections",
        minimumLevel: LogLevel = .info,
        clients: ClientIdentity = .alias(LogAliasBank()),
        throttleWindow: TimeInterval = 10
    ) throws -> ServerEventCallback {
        let clients = clients

        var requestLoggers: [HTTPStatusFamily: StandardLogger] = [:]

        for family in HTTPStatusFamily.allCases {
            requestLoggers[family] = try StandardLogger(
                name: "\(baseName)-\(family.suffix)",
                minimumLevel: minimumLevel
            )
        }

        let requests = requestLoggers

        let refusals = ServerLogThrottle(
            logger: try StandardLogger(
                name: refusalName,
                minimumLevel: minimumLevel
            ),
            window: throttleWindow
        )

        let connections = ServerLogThrottle(
            logger: try StandardLogger(
                name: connectionName,
                minimumLevel: minimumLevel
            ),
            window: throttleWindow
        )

        return { event in
            switch event {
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

import Foundation
import HTTP
import os
import Server
import TestFlows

// Security scan 2026-12-12, F10 (one Task per request behind a slow pseudonym) and the
// log-injection group: plans/code/depaix/libraries/issues/security/
// 2026-12-12-event-log-unbounded-tasks.md, 2026-12-12-log-injection.md

private final class SlowPseudonyms: Sendable {
    private let calls = OSAllocatedUnfairLock(
        initialState: 0
    )

    let delay: Duration

    init(
        delay: Duration
    ) {
        self.delay = delay
    }

    var count: Int {
        calls.withLock {
            $0
        }
    }

    var identity: ServerEventLog.ClientIdentity {
        .pseudonym { [self] address in
            calls.withLock {
                $0 += 1
            }

            try? await Task.sleep(
                for: delay
            )

            return "p-\(address)"
        }
    }
}

private func eventLogRoot() -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent(
        "server-event-log-\(UUID().uuidString)",
        isDirectory: true
    )
}

private func lines(
    _ url: URL
) -> [String] {
    guard let text = try? String(
        contentsOf: url,
        encoding: .utf8
    ) else {
        return []
    }

    return text.split(
        separator: "\n"
    )
    .map(String.init)
}

/// Waits until the file's line count stops changing for `quiet`, or `timeout` passes.
private func settledLines(
    _ url: URL,
    quiet: Duration = .milliseconds(300),
    timeout: Duration = .seconds(5)
) async -> [String] {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    var last = -1
    var stableSince = clock.now

    while clock.now < deadline {
        let count = lines(url).count

        if count != last {
            last = count
            stableSince = clock.now
        } else if count > 0,
                  stableSince.duration(to: clock.now) >= quiet {
            break
        }

        try? await Task.sleep(
            for: .milliseconds(25)
        )
    }

    return lines(url)
}

private func request(
    path: String,
    client: String
) -> ServerEvent {
    .request(
        HTTPActivityEvent(
            serviceName: "logtest",
            timestamp: Date(),
            method: .get,
            path: path,
            status: .ok,
            clientDescription: client,
            requestId: nil,
            userAgent: nil,
            duration: nil
        )
    )
}

extension ServerSecurityFlows {
    static let serverEventLogBoundsFlow = TestFlow(
        "server.event-log.bounds",
        title: "The event log keeps bounded memory under a flood and writes one line per entry",
        tags: [
            "regression",
            "server",
            "observability",
            "security",
        ]
    ) {
        Step("a slow pseudonym drops lines instead of piling up work") {
            let root = eventLogRoot()
            defer { try? FileManager.default.removeItem(at: root) }

            let runtime = ServerRuntime(
                root: root,
                service: "logtest"
            )

            let pseudonyms = SlowPseudonyms(
                delay: .milliseconds(20)
            )

            let capacity = 32

            let events = try ServerEventLog.files(
                runtime: runtime,
                clients: pseudonyms.identity,
                queueCapacity: capacity
            )

            // A flood from rotating addresses: every event needs a new pseudonym.
            let clock = ContinuousClock()
            let started = clock.now

            for index in 0..<2_000 {
                events(
                    request(
                        path: "/item/\(index)\u{1B}[2K",
                        client: "10.0.\(index / 256).\(index % 256)"
                    )
                )
            }

            let enqueueTime = started.duration(to: clock.now)

            try Expect.true(
                enqueueTime < .milliseconds(500),
                "event-log.callback-never-waits: \(enqueueTime)"
            )

            let written = await settledLines(
                try runtime.log("activity-2xx")
            )

            let requests = written.filter {
                $0.contains("GET /item/")
            }

            // The queue holds `capacity`; one more may be in the consumer's hands.
            try Expect.true(
                requests.count <= capacity + 1,
                "event-log.bounded-lines: \(requests.count)"
            )

            try Expect.true(
                pseudonyms.count <= capacity + 1,
                "event-log.bounded-pseudonym-calls: \(pseudonyms.count)"
            )

            try Expect.true(
                written.contains { $0.contains("log lines dropped: the log queue was full") },
                "event-log.drops-reported"
            )

            try Expect.true(
                requests.allSatisfy { $0.contains("\\u{1B}[2K") && !$0.contains("\u{1B}") },
                "event-log.path-escapes-neutralized"
            )
        }

        Step("a pseudonym is resolved once per client within its lifetime") {
            let root = eventLogRoot()
            defer { try? FileManager.default.removeItem(at: root) }

            let runtime = ServerRuntime(
                root: root,
                service: "logtest"
            )

            let pseudonyms = SlowPseudonyms(
                delay: .milliseconds(1)
            )

            let events = try ServerEventLog.files(
                runtime: runtime,
                clients: pseudonyms.identity
            )

            for index in 0..<200 {
                events(
                    request(
                        path: "/same/\(index)",
                        client: "192.0.2.7"
                    )
                )
            }

            let written = await settledLines(
                try runtime.log("activity-2xx")
            )

            try Expect.equal(
                written.filter { $0.contains("[p-192.0.2.7] GET /same/") }.count,
                200,
                "event-log.every-line-written"
            )

            try Expect.equal(
                pseudonyms.count,
                1,
                "event-log.pseudonym-cached"
            )

            // In order: one consumer writes the queue as it was filled.
            let order = written.compactMap { line -> Int? in
                guard let range = line.range(of: "GET /same/") else {
                    return nil
                }

                return Int(line[range.upperBound...].prefix { $0.isNumber })
            }

            try Expect.equal(
                order,
                Array(0..<200),
                "event-log.in-order"
            )
        }

        Step("the refusal throttle tracks a bounded number of clients") {
            let root = eventLogRoot()
            defer { try? FileManager.default.removeItem(at: root) }

            let runtime = ServerRuntime(
                root: root,
                service: "logtest"
            )

            let keys = 10

            let events = try ServerEventLog.files(
                runtime: runtime,
                clients: .raw,
                throttleWindow: 1,
                throttleKeys: keys
            )

            for index in 0..<500 {
                events(
                    .refusal(
                        ServerRefusal(
                            serviceName: "logtest",
                            timestamp: Date(),
                            status: .badRequest,
                            reason: .grammar,
                            method: "GET",
                            target: "/",
                            client: "198.51.100.\(index % 256)-\(index)",
                            detail: "Invalid request line: GET / HTTP/1.1\n[forged] line"
                        )
                    )
                )
            }

            // The overflow count is written when its window closes (1 s) and the
            // flusher runs.
            try? await Task.sleep(
                for: .milliseconds(2_500)
            )

            let written = await settledLines(
                try runtime.log("refusals")
            )

            let refusals = written.filter {
                $0.contains("refused 400 grammar")
            }

            try Expect.equal(
                refusals.count,
                keys,
                "throttle.first-keys-written: \(refusals.count)"
            )

            try Expect.true(
                written.contains { $0.contains("490 more events from other clients") },
                "throttle.overflow-counted: \(written.suffix(3))"
            )

            try Expect.true(
                written.allSatisfy { $0.hasPrefix("[") },
                "throttle.no-forged-lines"
            )

            try Expect.true(
                refusals.allSatisfy { $0.contains("HTTP/1.1\\n[forged] line") },
                "throttle.lf-neutralized"
            )
        }
    }
}

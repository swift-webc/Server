import Foundation
import HTTP
import Server
import TestFlows

extension ServerSecurityFlows {
    static let serverIdempotencyFlow = TestFlow(
        "server.idempotency",
        title: "Idempotency-Key: one run per submission, retries answered from the first",
        tags: [
            "server",
            "middleware",
            "idempotency",
            "regression",
        ]
    ) {
        Step("without the header every request runs") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware()

            _ = await probe.send(middleware, key: nil)
            _ = await probe.send(middleware, key: nil)

            try Expect.equal(await probe.runs, 2, "idempotency.no-header.runs")
        }

        Step("a repeat after success gets the stored answer, marked replayed") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware()

            let first = await probe.send(middleware, key: "6f1c0b8e-4d2a-4c0e-9a51-2f3b7d9e1a10")
            let second = await probe.send(middleware, key: "6f1c0b8e-4d2a-4c0e-9a51-2f3b7d9e1a10")

            try Expect.equal(await probe.runs, 1, "idempotency.repeat.runs-once")
            try Expect.equal(second.status.code, 200, "idempotency.repeat.status")
            try Expect.equal(second.body, first.body, "idempotency.repeat.same-body")
            try Expect.equal(second.headers.get(IdempotencyMiddleware.replayedHeader), "true", "idempotency.repeat.marked")
            try Expect.isNil(first.headers.get(IdempotencyMiddleware.replayedHeader), "idempotency.first.unmarked")
        }

        Step("a failure is not stored: the same key runs again") {
            let probe = IdempotencyProbe(statuses: [.badRequest, .ok])
            let middleware = IdempotencyMiddleware()

            let failed = await probe.send(middleware, key: "retry-after-captcha")
            let retried = await probe.send(middleware, key: "retry-after-captcha")
            let repeated = await probe.send(middleware, key: "retry-after-captcha")

            try Expect.equal(failed.status.code, 400, "idempotency.failure.status")
            try Expect.equal(retried.status.code, 200, "idempotency.failure.retry-runs")
            try Expect.equal(await probe.runs, 2, "idempotency.failure.runs")
            try Expect.equal(repeated.headers.get(IdempotencyMiddleware.replayedHeader), "true", "idempotency.failure.then-stored")
        }

        Step("a repeat while the first runs waits for it and gets its answer") {
            let probe = IdempotencyProbe(delay: .milliseconds(80))
            let middleware = IdempotencyMiddleware()

            async let first = probe.send(middleware, key: "concurrent")
            try await Task.sleep(for: .milliseconds(10))
            async let second = probe.send(middleware, key: "concurrent")
            let answers = await [first, second]

            try Expect.equal(await probe.runs, 1, "idempotency.concurrent.runs-once")
            try Expect.equal(answers.map(\.status.code), [200, 200], "idempotency.concurrent.both-ok")
            try Expect.equal(
                answers.filter { $0.headers.get(IdempotencyMiddleware.replayedHeader) == "true" }.count,
                1,
                "idempotency.concurrent.one-replayed"
            )
        }

        Step("a waiting repeat runs itself when the first fails") {
            let probe = IdempotencyProbe(statuses: [.internalServerError, .ok], delay: .milliseconds(60))
            let middleware = IdempotencyMiddleware()

            async let first = probe.send(middleware, key: "first-fails")
            try await Task.sleep(for: .milliseconds(10))
            async let second = probe.send(middleware, key: "first-fails")
            let answers = await [first, second]

            try Expect.equal(answers.map(\.status.code), [500, 200], "idempotency.waiter.runs-after-failure")
            try Expect.equal(await probe.runs, 2, "idempotency.waiter.runs")
        }

        Step("keys are scoped to the path") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware()

            _ = await probe.send(middleware, key: "shared", path: "/form/lead/main")
            _ = await probe.send(middleware, key: "shared", path: "/form/support")

            try Expect.equal(await probe.runs, 2, "idempotency.scope.path")
        }

        Step("a malformed key is refused without running") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware()

            let spaced = await probe.send(middleware, key: "has spaces")
            let long = await probe.send(middleware, key: String(repeating: "a", count: 129))
            let empty = await probe.send(middleware, key: "")

            try Expect.equal([spaced, long, empty].map(\.status.code), [400, 400, 400], "idempotency.malformed.refused")
            try Expect.contains(spaced.body, "invalid_idempotency_key", "idempotency.malformed.body")
            try Expect.equal(await probe.runs, 0, "idempotency.malformed.not-run")
        }

        Step("a quoted key is the same key") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware()

            _ = await probe.send(middleware, key: "abc-123")
            let quoted = await probe.send(middleware, key: "\"abc-123\"")

            try Expect.equal(await probe.runs, 1, "idempotency.quoted.runs-once")
            try Expect.equal(quoted.headers.get(IdempotencyMiddleware.replayedHeader), "true", "idempotency.quoted.replayed")
        }

        Step("safe methods pass through") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware()

            _ = await probe.send(middleware, key: "read", method: .get)
            _ = await probe.send(middleware, key: "read", method: .get)

            try Expect.equal(await probe.runs, 2, "idempotency.safe.runs")
        }

        Step("a stored answer expires after the retention") {
            let clock = IdempotencyTestClock()
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware(
                retention: .seconds(60),
                now: { clock.now }
            )

            _ = await probe.send(middleware, key: "expiring")
            clock.advance(.seconds(59))
            _ = await probe.send(middleware, key: "expiring")
            try Expect.equal(await probe.runs, 1, "idempotency.retention.kept")

            clock.advance(.seconds(2))
            _ = await probe.send(middleware, key: "expiring")
            try Expect.equal(await probe.runs, 2, "idempotency.retention.expired")
        }

        Step("beyond capacity the oldest answer is dropped") {
            let probe = IdempotencyProbe()
            let middleware = IdempotencyMiddleware(capacity: 2)

            _ = await probe.send(middleware, key: "one")
            _ = await probe.send(middleware, key: "two")
            _ = await probe.send(middleware, key: "three")
            _ = await probe.send(middleware, key: "three")
            _ = await probe.send(middleware, key: "two")
            try Expect.equal(await probe.runs, 3, "idempotency.capacity.recent-kept")

            _ = await probe.send(middleware, key: "one")
            try Expect.equal(await probe.runs, 4, "idempotency.capacity.oldest-dropped")
        }
    }
}

/// Counts how often the wrapped handler runs and answers with the next
/// status from its list (the last one repeats).
private actor IdempotencyProbe {
    private(set) var runs = 0
    private let statuses: [HTTPStatus]
    private let delay: Duration?

    init(
        statuses: [HTTPStatus] = [.ok],
        delay: Duration? = nil
    ) {
        self.statuses = statuses
        self.delay = delay
    }

    private func run() -> (Int, HTTPStatus, Duration?) {
        runs += 1
        let status = statuses[min(runs - 1, statuses.count - 1)]
        return (runs, status, delay)
    }

    nonisolated func send(
        _ middleware: IdempotencyMiddleware,
        key: String?,
        path: String = "/form/lead/main",
        method: HTTPMethod = .post
    ) async -> HTTPResponse {
        var headers = [
            "Content-Type": "application/json"
        ]
        if let key {
            headers[IdempotencyMiddleware.header] = key
        }

        return await middleware.handle(
            HTTPRequest(
                method: method,
                path: path,
                headers: headers
            ),
            Router(routes: []),
            next: { _, _ in
                let (run, status, delay) = await self.run()
                if let delay {
                    try? await Task.sleep(for: delay)
                }
                return HTTPResponse(
                    status: status,
                    body: "run \(run)"
                )
            }
        )
    }
}

private final class IdempotencyTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = ContinuousClock.now

    var now: ContinuousClock.Instant {
        lock.withLock { current }
    }

    func advance(_ duration: Duration) {
        lock.withLock { current = current.advanced(by: duration) }
    }
}

import Foundation
import HTTP
import os
@_spi(Testing) import Server
import TestFlows

// Every answer or refusal produces a ServerEvent (no-silent-failures proposal, V1):
// plans/code/depaix/server/proposals/2026-11-30-no-silent-failures.md

private final class EventRecorder: Sendable {
    private let events = OSAllocatedUnfairLock(
        initialState: [ServerEvent]()
    )

    var callback: ServerEventCallback {
        { [self] event in
            events.withLock {
                $0.append(
                    event
                )
            }
        }
    }

    var refusals: [ServerRefusal] {
        events.withLock {
            $0.compactMap {
                guard case .refusal(let refusal) = $0 else {
                    return nil
                }

                return refusal
            }
        }
    }

    var requests: [HTTPActivityEvent] {
        events.withLock {
            $0.compactMap {
                guard case .request(let request) = $0 else {
                    return nil
                }

                return request
            }
        }
    }

    var samples: [ServerCapacitySample] {
        events.withLock {
            $0.compactMap {
                guard case .capacity(let sample) = $0 else {
                    return nil
                }

                return sample
            }
        }
    }

    var connections: [ServerConnectionEvent] {
        events.withLock {
            $0.compactMap {
                guard case .connection(let connection) = $0 else {
                    return nil
                }

                return connection
            }
        }
    }

    /// Waits until `predicate` holds or `timeout` passes.
    func wait(
        timeout: TimeInterval = 1,
        until predicate: () -> Bool
    ) async {
        let deadline = Date().addingTimeInterval(
            timeout
        )

        while !predicate(),
              Date() < deadline {
            await securityTestDelay(
                0.01
            )
        }
    }
}

private func send(
    _ server: SecurityTestServer,
    _ raw: String,
    timeout: TimeInterval = 0.4
) async throws -> String {
    let connection = SecurityTestConnection(
        port: server.port
    )

    guard await connection.start() else {
        throw SecurityNetworkHarnessError.connectionDidNotBecomeReady
    }

    _ = await connection.send(
        raw
    )

    let text = await connection.receive(
        until: {
            $0.contains(
                "\r\n\r\n"
            )
        },
        timeout: timeout
    ) ?? ""

    connection.cancel()

    return text
}

extension ServerSecurityFlows {
    static let serverEventsRegressionFlow = TestFlow(
        "server.events.regression",
        title: "Every refusal, timeout and capacity refusal produces a ServerEvent",
        tags: [
            "regression",
            "server",
            "observability",
            "wire",
        ]
    ) {
        Step("each refusal reason reaches the event stream with its status") {
            let recorder = EventRecorder()

            let server = try await SecurityTestServer.start(
                limits: ServerLimits(
                    content: .custom(
                        64
                    )
                ),
                events: recorder.callback,
                routes: [
                    Route(
                        method: .post,
                        path: "/len"
                    ) { request, _ in
                        .ok(
                            body: "bytes=\(request.bodyData.count)"
                        )
                    },
                ]
            )

            let cases: [(String, ServerRefusal.Reason, Int)] = [
                (
                    "GET  / HTTP/1.1\r\nHost: x\r\n\r\n",
                    .grammar,
                    400
                ),
                (
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n",
                    .framing,
                    400
                ),
                (
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                    .unsupportedCoding,
                    501
                ),
                (
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nExpect: 200-ok\r\n\r\nx",
                    .expectation,
                    417
                ),
                (
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 65\r\n\r\n",
                    .contentTooLarge,
                    413
                ),
                (
                    "GET /len HTTP/1.1\r\n\r\n",
                    .header,
                    400
                ),
                (
                    "BREW /len HTTP/1.1\r\nHost: x\r\n\r\n",
                    .method,
                    501
                ),
            ]

            for (raw, _, _) in cases {
                _ = try await send(
                    server,
                    raw
                )
            }

            await recorder.wait {
                recorder.refusals.count >= cases.count
            }

            await server.stop()

            let refusals = recorder.refusals

            for (index, (_, reason, code)) in cases.enumerated() {
                try Expect.true(
                    refusals.contains {
                        $0.reason == reason && $0.status.code == code
                    },
                    "events.refusal.\(index).\(reason.rawValue)"
                )
            }

            try Expect.true(
                refusals.allSatisfy {
                    $0.serviceName == "servtest-security"
                        && $0.client == "127.0.0.1"
                },
                "events.refusal.service-and-client"
            )

            try Expect.true(
                refusals.contains {
                    $0.reason == .unsupportedCoding
                        && $0.method == "POST"
                        && $0.target == "/len"
                },
                "events.refusal.request-line"
            )
        }

        Step("rejected header values never reach the refusal detail") {
            let recorder = EventRecorder()

            let server = try await SecurityTestServer.start(
                events: recorder.callback,
                routes: []
            )

            let secret = "Bearer SECRET-TOKEN-\u{01}"

            _ = try await send(
                server,
                "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: \(secret)\r\n\r\n"
            )

            await recorder.wait {
                !recorder.refusals.isEmpty
            }

            await server.stop()

            let refusal = recorder.refusals.first

            try Expect.equal(
                refusal?.reason,
                .header,
                "events.redaction.reason"
            )

            try Expect.false(
                refusal?.detail.contains(
                    "SECRET-TOKEN"
                ) ?? true,
                "events.redaction.no-value"
            )
        }

        Step("header timeouts are refusals, idle connections are not") {
            let recorder = EventRecorder()

            let server = try await SecurityTestServer.start(
                timeouts: ServerTimeouts(
                    idle: .milliseconds(200),
                    headers: .milliseconds(200),
                    content: .seconds(2)
                ),
                events: recorder.callback,
                routes: []
            )

            let idle = SecurityTestConnection(
                port: server.port
            )

            _ = await idle.start()

            let slow = SecurityTestConnection(
                port: server.port
            )

            _ = await slow.start()
            _ = await slow.send(
                "GET / HTTP/1.1\r\nHost:"
            )

            await recorder.wait {
                recorder.refusals.contains {
                    $0.reason == .headerTimeout
                }
            }

            await securityTestDelay(
                0.3
            )

            idle.cancel()
            slow.cancel()

            await server.stop()

            try Expect.equal(
                recorder.refusals.map(\.reason),
                [
                    .headerTimeout
                ],
                "events.timeout.only-the-slow-head"
            )

            try Expect.equal(
                recorder.refusals.first?.status.code,
                408,
                "events.timeout.status"
            )
        }

        Step("connections refused at maxConnections are recorded") {
            let recorder = EventRecorder()

            let server = try await SecurityTestServer.start(
                maxConnections: 1,
                events: recorder.callback,
                routes: []
            )

            let first = SecurityTestConnection(
                port: server.port
            )

            _ = await first.start()

            // Busy (mid-head), so it is not evicted as idle to make room.
            _ = await first.send(
                "GET / HTTP/1.1\r\n"
            )

            await securityTestDelay(
                0.1
            )

            let second = SecurityTestConnection(
                port: server.port
            )

            _ = await second.start()

            await recorder.wait {
                !recorder.connections.isEmpty
            }

            first.cancel()
            second.cancel()

            await server.stop()

            try Expect.true(
                recorder.connections.contains {
                    $0.kind == .refusedAtCapacity(
                        maximum: 1
                    )
                },
                "events.connection.refused-at-capacity"
            )
        }

        Step("capacity samples report held buffer, open connections and memory") {
            let recorder = EventRecorder()

            let server = try await SecurityTestServer.start(
                maxConnections: 8,
                limits: ServerLimits(
                    content: .custom(
                        1.kib
                    ),
                    maximumBufferedBytes: 1.kib
                ),
                events: recorder.callback,
                monitoring: ServerMonitoring(
                    capacityInterval: .milliseconds(100),
                    memoryPressure: true
                ),
                routes: [
                    Route(
                        method: .post,
                        path: "/len"
                    ) { request, _ in
                        .ok(
                            body: "bytes=\(request.bodyData.count)"
                        )
                    },
                ]
            )

            let holder = SecurityTestConnection(
                port: server.port
            )

            _ = await holder.start()
            _ = await holder.send(
                // 290 of 300 bytes: the budget holds what arrived, not what was
                // declared (security scan 2026-12-12, F2).
                "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 300\r\n\r\n"
                    + String(repeating: "a", count: 290)
            )

            await recorder.wait {
                recorder.samples.contains {
                    $0.buffer.peak >= 290
                }
            }

            holder.cancel()

            await recorder.wait {
                recorder.samples.last?.buffer.current == 0
            }

            await server.stop()

            let samples = recorder.samples
            let held = samples.first {
                $0.buffer.peak >= 290
            }

            try Expect.equal(
                held?.buffer.maximum,
                1.kib,
                "capacity.buffer.maximum"
            )

            try Expect.true(
                (held?.connections.current ?? 0) >= 1
                    && held?.connections.maximum == 8,
                "capacity.connections"
            )

            try Expect.true(
                (held?.process.footprintBytes ?? 0) > 0
                    && (held?.process.lifetimePeakBytes ?? 0) >= (held?.process.footprintBytes ?? 0),
                "capacity.process-memory"
            )

            try Expect.true(
                (held?.system.totalBytes ?? 0) > 0
                    && (held?.system.availableBytes ?? 0) > 0
                    && (held?.system.availableBytes ?? 0) <= (held?.system.totalBytes ?? 0),
                "capacity.system-memory"
            )

            try Expect.equal(
                samples.last?.buffer.current,
                0,
                "capacity.buffer.released"
            )
        }

        Step("outbound calls through HTTPClient reach the observer, without their query") {
            let calls = OSAllocatedUnfairLock(
                initialState: [HTTPClient.Call]()
            )

            HTTPClient.observe { call in
                calls.withLock {
                    $0.append(
                        call
                    )
                }
            }

            defer {
                HTTPClient.observe(
                    nil
                )
            }

            let peer = try await SecurityTestPeer.start(
                payload: Data(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".utf8
                )
            )

            _ = try? await HTTPClient(
                config: HTTPClientConfig(
                    host: "127.0.0.1",
                    port: peer.port,
                    timeout: 1
                )
            )
            .get(
                "/upstream?token=SECRET"
            )

            peer.stop()

            let closedPort = try await SecurityTestServer.reservePort()

            _ = try? await HTTPClient(
                config: HTTPClientConfig(
                    host: "127.0.0.1",
                    port: closedPort,
                    timeout: 1
                )
            )
            .get(
                "/down"
            )

            let recorded = calls.withLock {
                $0
            }

            try Expect.equal(
                recorded.first?.status,
                503,
                "outbound.status"
            )

            try Expect.equal(
                recorded.first?.url,
                "127.0.0.1:\(peer.port)/upstream",
                "outbound.no-query"
            )

            try Expect.true(
                recorded.count == 2
                    && recorded[1].status == nil
                    && recorded[1].failure != nil,
                "outbound.transport-failure"
            )
        }

        Step("streamed outbound calls are reported when the stream ends") {
            let calls = OSAllocatedUnfairLock(
                initialState: [HTTPClient.Call]()
            )

            HTTPClient.observe { call in
                calls.withLock {
                    $0.append(
                        call
                    )
                }
            }

            defer {
                HTTPClient.observe(
                    nil
                )
            }

            let peer = try await SecurityTestPeer.start(
                payload: Data(
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".utf8
                )
            )

            let stream = try HTTPClient(
                config: HTTPClientConfig(
                    host: "127.0.0.1",
                    port: peer.port,
                    timeout: 1
                )
            )
            .stream(
                method: .get,
                path: "/stream?token=SECRET"
            )

            var received = 0

            for try await event in stream {
                if case .body(let data) = event {
                    received += data.count
                }
            }

            peer.stop()

            let recorded = calls.withLock {
                $0
            }

            try Expect.equal(
                received,
                5,
                "outbound.stream.body"
            )

            try Expect.true(
                recorded.count == 1
                    && recorded[0].status == 200
                    && recorded[0].url.hasSuffix("/stream"),
                "outbound.stream.reported"
            )
        }

        Step("routed requests carry the resolved client, not the socket endpoint") {
            let recorder = EventRecorder()

            let server = try await SecurityTestServer.start(
                events: recorder.callback,
                routes: [
                    Route(
                        method: .get,
                        path: "/ok"
                    ) { _, _ in
                        .ok(
                            body: "ok"
                        )
                    },
                ]
            )

            _ = try await send(
                server,
                "GET /ok HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n"
            )

            await recorder.wait {
                !recorder.requests.isEmpty
            }

            await server.stop()

            try Expect.equal(
                recorder.requests.first?.clientDescription,
                "203.0.113.7",
                "events.request.resolved-client"
            )
        }
    }
}

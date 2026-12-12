import Foundation
import HTTP
import os
@_spi(Testing) import Server
import TestFlows

// Security scan 2026-12-12: F2 (declared Content-Length reserved up front), F8
// (abandoned routes free their budget), F13 (rate-limiter principals), F16 (one peer
// takes every slot), and load shedding (ServerAdmission). Every step runs against the
// bare Server, no proxy in front.
// plans/code/depaix/libraries/issues/security/2026-12-12-*.md

private final class LoadEvents: Sendable {
    private let events = OSAllocatedUnfairLock(
        initialState: [ServerEvent]()
    )

    var callback: ServerEventCallback {
        { [self] event in
            events.withLock {
                $0.append(event)
            }
        }
    }

    var changes: [ServerLoadChange] {
        events.withLock {
            $0.compactMap {
                guard case .load(let change) = $0 else {
                    return nil
                }

                return change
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

    var connectionKinds: [ServerConnectionEvent.Kind] {
        events.withLock {
            $0.compactMap {
                guard case .connection(let connection) = $0 else {
                    return nil
                }

                return connection.kind
            }
        }
    }
}

private func loadRoutes() -> [Route] {
    [
        Route(
            method: .get,
            path: "/ok"
        ) { _, _ in
            .ok(
                body: "ok"
            )
        },
        Route(
            method: .post,
            path: "/len"
        ) { request, _ in
            .ok(
                body: "bytes=\(request.bodyData.count)"
            )
        },
        Route(
            method: .post,
            path: "/spin"
        ) { request, _ in
            // Ignores cancellation, as CPU-bound work or a blocking call does.
            let end = Date().addingTimeInterval(0.8)

            while Date() < end {}

            return .ok(
                body: "spun \(request.bodyData.count)"
            )
        },
    ]
}

private func connect(
    _ server: SecurityTestServer
) async throws -> SecurityTestConnection {
    let connection = SecurityTestConnection(
        port: server.port
    )

    guard await connection.start() else {
        throw SecurityNetworkHarnessError.connectionDidNotBecomeReady
    }

    return connection
}

/// True once `text` holds a whole response: the head, and as many body bytes as its
/// Content-Length says.
private func isCompleteResponse(
    _ text: String
) -> Bool {
    guard let end = text.range(of: "\r\n\r\n") else {
        return false
    }

    let head = text[..<end.lowerBound].lowercased()

    guard let line = head.split(separator: "\r\n").first(where: { $0.hasPrefix("content-length:") }),
          let length = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces))
    else {
        return true
    }

    return text[end.upperBound...].utf8.count >= length
}

/// One request on a new connection; empty when the server refused the connection.
private func request(
    _ server: SecurityTestServer,
    _ raw: String,
    timeout: TimeInterval = 1
) async throws -> String {
    let connection = SecurityTestConnection(
        port: server.port
    )

    guard await connection.start() else {
        return ""
    }

    _ = await connection.send(
        raw
    )

    let text = await connection.receive(
        until: isCompleteResponse,
        timeout: timeout
    ) ?? ""

    connection.cancel()

    return text
}

private let get = "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n"

private func withLoadServer(
    maxConnections: Int? = nil,
    trustedProxies: HTTPTrustedProxies = .loopback,
    limits: ServerLimits,
    timeouts: ServerTimeouts = ServerTimeouts(
        idle: .seconds(10),
        headers: .seconds(5),
        content: .seconds(5)
    ),
    admission: ServerAdmission = .disabled,
    events: LoadEvents = LoadEvents(),
    _ operation: (SecurityTestServer) async throws -> Void
) async throws {
    let server = try await SecurityTestServer.start(
        maxConnections: maxConnections,
        trustedProxies: trustedProxies,
        limits: limits,
        timeouts: timeouts,
        events: events.callback,
        admission: admission,
        routes: loadRoutes()
    )

    do {
        try await operation(server)
        await server.stop()
    } catch {
        await server.stop()
        throw error
    }
}

extension ServerSecurityFlows {
    static let serverLoadSheddingFlow = TestFlow(
        "server.load-shedding",
        title: "Budget counts received bytes per client, abandoned routes stay counted, peers cannot take every slot, load is shed and recovered",
        tags: [
            "regression",
            "server",
            "security",
            "stress",
            "wire",
        ]
    ) {
        Step("heads that declare a large Content-Length and send nothing hold no budget") {
            try await withLoadServer(
                limits: ServerLimits(
                    content: .custom(512.kib),
                    maximumBufferedBytes: 1.mib
                )
            ) { server in
                // Ten heads declaring 512 KiB each: 5 MiB declared against a 1 MiB budget.
                var holders: [SecurityTestConnection] = []

                for _ in 0..<10 {
                    let holder = try await connect(server)
                    _ = await holder.send(
                        "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: \(512.kib)\r\n\r\n"
                    )
                    holders.append(holder)
                }

                await securityTestDelay(0.2)

                let reserved = await server.engine.reservedBufferBytes

                let answer = try await request(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n"
                        + String(repeating: "a", count: 1_000)
                )

                for holder in holders {
                    holder.cancel()
                }

                try Expect.equal(reserved, 0, "budget.declared-not-reserved")

                try Expect.true(
                    answer.hasPrefix("HTTP/1.1 200") && answer.contains("bytes=1000"),
                    "budget.others-still-served: \(answer.prefix(40))"
                )
            }
        }

        Step("one client cannot hold more than its share of the budget") {
            try await withLoadServer(
                limits: ServerLimits(
                    content: .custom(4.kib),
                    maximumBufferedBytes: 4_000,
                    maximumBufferedBytesPerClient: 1_000
                )
            ) { server in
                // Behind the trusted loopback proxy, X-Forwarded-For names the client.
                let greedy = try await connect(server)
                _ = await greedy.send(
                    "POST /len HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.1\r\nContent-Length: 3000\r\n\r\n"
                        + String(repeating: "a", count: 900)
                )

                await securityTestDelay(0.1)

                let held = await server.engine.reservedBufferBytes(client: "203.0.113.1")

                _ = await greedy.send(
                    String(repeating: "a", count: 200)
                )

                let refused = await greedy.receive(
                    until: { $0.contains("\r\n\r\n") },
                    timeout: 1
                ) ?? ""

                greedy.cancel()

                let other = try await request(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.2\r\nContent-Length: 900\r\n\r\n"
                        + String(repeating: "b", count: 900)
                )

                try Expect.equal(held, 900, "share.received-bytes-held")

                try Expect.true(
                    refused.hasPrefix("HTTP/1.1 503") && refused.contains("Retry-After: 1"),
                    "share.greedy-refused: \(refused.prefix(40))"
                )

                try Expect.true(
                    other.contains("bytes=900"),
                    "share.other-client-served: \(other.prefix(40))"
                )
            }
        }

        Step("one peer cannot hold every connection; trusted proxies are exempt") {
            let events = LoadEvents()

            try await withLoadServer(
                trustedProxies: .none,
                limits: ServerLimits(
                    maximumConnectionsPerClient: 4
                ),
                events: events
            ) { server in
                var answered = 0
                var connections: [SecurityTestConnection] = []

                for _ in 0..<6 {
                    let connection = SecurityTestConnection(port: server.port)

                    guard await connection.start() else {
                        continue
                    }

                    connections.append(connection)

                    _ = await connection.send(get)

                    if let text = await connection.receive(
                        until: { $0.contains("\r\n\r\nok") },
                        timeout: 0.5
                    ), text.hasPrefix("HTTP/1.1 200") {
                        answered += 1
                    }
                }

                for connection in connections {
                    connection.cancel()
                }

                try Expect.equal(answered, 4, "per-peer.capped")

                try Expect.true(
                    events.connectionKinds.contains(.refusedPerClient(maximum: 4)),
                    "per-peer.event"
                )
            }

            // The same six behind the loopback proxy: all served.
            try await withLoadServer(
                limits: ServerLimits(
                    maximumConnectionsPerClient: 4
                )
            ) { server in
                var connections: [SecurityTestConnection] = []
                var answered = 0

                for _ in 0..<6 {
                    let connection = try await connect(server)
                    connections.append(connection)
                    _ = await connection.send(get)

                    if let text = await connection.receive(
                        until: { $0.contains("\r\n\r\nok") },
                        timeout: 0.5
                    ), text.hasPrefix("HTTP/1.1 200") {
                        answered += 1
                    }
                }

                for connection in connections {
                    connection.cancel()
                }

                try Expect.equal(answered, 6, "per-peer.trusted-proxy-exempt")
            }
        }

        Step("at capacity, an idle keep-alive connection makes room for a new one") {
            try await withLoadServer(
                maxConnections: 3,
                limits: ServerLimits()
            ) { server in
                var idle: [SecurityTestConnection] = []

                for _ in 0..<3 {
                    let connection = try await connect(server)
                    _ = await connection.send(get)
                    _ = await connection.receive(
                        until: { $0.contains("\r\n\r\nok") },
                        timeout: 0.5
                    )
                    idle.append(connection)
                }

                await securityTestDelay(0.1)

                let fourth = try await request(server, get)

                for connection in idle {
                    connection.cancel()
                }

                try Expect.true(
                    fourth.hasPrefix("HTTP/1.1 200"),
                    "capacity.idle-evicted: \(fourth.prefix(40))"
                )
            }
        }

        Step("a route past its deadline keeps its budget and counts until it returns") {
            let events = LoadEvents()

            try await withLoadServer(
                limits: ServerLimits(
                    content: .custom(4.kib),
                    maximumAbandonedRoutes: 2
                ),
                timeouts: ServerTimeouts(
                    idle: .seconds(10),
                    headers: .seconds(5),
                    content: .seconds(5),
                    execution: .milliseconds(100)
                ),
                events: events
            ) { server in
                let spin = "POST /spin HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n"
                    + String(repeating: "s", count: 100)

                let first = try await request(server, spin)
                let second = try await request(server, spin)

                let abandoned = await server.engine.abandonedRouteCount
                let reserved = await server.engine.reservedBufferBytes

                // Two abandoned routes: new requests are refused before routing.
                let refused = try await request(server, get)

                await securityTestDelay(1.2)

                let abandonedAfter = await server.engine.abandonedRouteCount
                let reservedAfter = await server.engine.reservedBufferBytes
                let recovered = try await request(server, get)

                try Expect.true(
                    first.hasPrefix("HTTP/1.1 503") && second.hasPrefix("HTTP/1.1 503"),
                    "abandoned.deadline-503"
                )

                try Expect.equal(abandoned, 2, "abandoned.counted")
                try Expect.equal(reserved, 200, "abandoned.budget-kept")

                try Expect.true(
                    refused.hasPrefix("HTTP/1.1 503") && refused.contains("Retry-After: 1"),
                    "abandoned.new-requests-refused: \(refused.prefix(40))"
                )

                try Expect.true(
                    events.refusals.contains { $0.reason == .overloaded },
                    "abandoned.overloaded-event"
                )

                try Expect.equal(abandonedAfter, 0, "abandoned.finished")
                try Expect.equal(reservedAfter, 0, "abandoned.budget-released")

                try Expect.true(
                    recovered.hasPrefix("HTTP/1.1 200"),
                    "abandoned.recovered"
                )
            }
        }

        Step("load levels: critical refuses, pressure shrinks per-client limits, normal after hold") {
            let events = LoadEvents()

            try await withLoadServer(
                trustedProxies: .none,
                limits: ServerLimits(
                    maximumConnectionsPerClient: 8
                ),
                admission: ServerAdmission(
                    interval: nil,
                    memoryLimitBytes: 1,
                    hold: .milliseconds(300),
                    pressureShare: 0.25
                ),
                events: events
            ) { server in
                // An idle keep-alive connection, and one in the middle of a head.
                let idle = try await connect(server)
                _ = await idle.send(get)
                _ = await idle.receive(until: { $0.contains("\r\n\r\nok") }, timeout: 0.5)

                let busy = try await connect(server)
                _ = await busy.send("GET /ok HTTP/1.1\r\n")

                await securityTestDelay(0.1)

                await server.engine.evaluateLoad(memoryUtilization: 0.99)
                let critical = await server.engine.loadLevel

                // Entering critical closed the idle connection.
                _ = await idle.send(get)
                let idleAnswer = await idle.receive(
                    until: isCompleteResponse,
                    timeout: 0.4
                ) ?? ""
                idle.cancel()

                // The head that completes now is refused with 503.
                _ = await busy.send("Host: x\r\n\r\n")
                let refusedRequest = await busy.receive(
                    until: isCompleteResponse,
                    timeout: 0.5
                ) ?? ""
                busy.cancel()

                // A new connection is refused outright.
                let newConnection = try await request(server, get, timeout: 0.4)

                // Down to pressure: only after `hold` below the critical exit threshold.
                await server.engine.evaluateLoad(memoryUtilization: 0.8)
                let held = await server.engine.loadLevel
                await securityTestDelay(0.35)
                await server.engine.evaluateLoad(memoryUtilization: 0.8)
                let pressure = await server.engine.loadLevel

                // Let the refused and closed connections leave the books.
                await securityTestDelay(0.2)

                // Under pressure a peer keeps a quarter of 8 connections.
                var answered = 0
                var connections: [SecurityTestConnection] = []

                for _ in 0..<4 {
                    let connection = SecurityTestConnection(port: server.port)

                    guard await connection.start() else {
                        continue
                    }

                    connections.append(connection)
                    _ = await connection.send(get)

                    if let text = await connection.receive(
                        until: { $0.contains("\r\n\r\nok") },
                        timeout: 0.4
                    ), text.hasPrefix("HTTP/1.1 200") {
                        answered += 1
                    }
                }

                for connection in connections {
                    connection.cancel()
                }

                await securityTestDelay(0.1)

                // Back to normal after hold, and served again.
                await server.engine.evaluateLoad(memoryUtilization: 0.1)
                await securityTestDelay(0.35)
                await server.engine.evaluateLoad(memoryUtilization: 0.1)
                let normal = await server.engine.loadLevel
                let recovered = try await request(server, get)

                try Expect.equal(critical, .critical, "load.critical")

                try Expect.false(
                    idleAnswer.hasPrefix("HTTP/1.1 200"),
                    "load.critical.idle-closed: \(idleAnswer.prefix(40))"
                )

                try Expect.true(
                    refusedRequest.hasPrefix("HTTP/1.1 503") && refusedRequest.contains("Retry-After: 1"),
                    "load.critical.request-refused: \(refusedRequest.prefix(40))"
                )

                try Expect.false(
                    newConnection.hasPrefix("HTTP/1.1 200"),
                    "load.critical.connection-refused"
                )

                try Expect.equal(held, .critical, "load.hysteresis-holds")
                try Expect.equal(pressure, .pressure, "load.pressure")
                try Expect.equal(answered, 2, "load.pressure.per-client-share")
                try Expect.equal(normal, .normal, "load.normal")

                try Expect.true(
                    recovered.hasPrefix("HTTP/1.1 200"),
                    "load.recovered"
                )

                try Expect.equal(
                    events.changes.map { "\($0.from.rawValue)->\($0.to.rawValue)" },
                    ["normal->critical", "critical->pressure", "pressure->normal"],
                    "load.events"
                )

                try Expect.true(
                    events.changes.first?.reasons.contains("memory 99%") == true,
                    "load.reasons: \(events.changes.first?.reasons ?? [])"
                )

                try Expect.true(
                    events.connectionKinds.contains(.refusedUnderLoad(.critical)),
                    "load.refused-under-load-event"
                )
            }
        }

        Step("rate-limiter principals are capped and IPv6 counts per /64") {
            let limiter = PerUserRateLimiter(
                maxRequests: 1,
                windowSeconds: 3_600,
                maximumPrincipals: 100
            )

            for index in 0..<10_000 {
                _ = await limiter.recordRequest(
                    for: "2001:db8:\(index / 65_536):\(index % 65_536)::1"
                )
            }

            let retained = await limiter.retainedPrincipalCount

            try Expect.true(retained <= 100, "rate-limiter.capped: \(retained)")

            let long = String(repeating: "x", count: 8_000)
            _ = await limiter.recordRequest(for: long)
            let second = await limiter.recordRequest(for: long)
            try Expect.false(second, "rate-limiter.long-key-still-limited")

            try Expect.equal(
                ServerClientKey.of("2001:db8:1:2:aaaa::1"),
                ServerClientKey.of("2001:db8:1:2:bbbb::9"),
                "client-key.ipv6-slash-64"
            )

            try Expect.notEqual(
                ServerClientKey.of("2001:db8:1:2::1"),
                ServerClientKey.of("2001:db8:1:3::1"),
                "client-key.other-64"
            )

            try Expect.equal(
                ServerClientKey.of("::ffff:10.0.0.7"),
                "10.0.0.7",
                "client-key.mapped-ipv4"
            )

            try Expect.equal(
                ServerClientKey.of("192.0.2.4"),
                "192.0.2.4",
                "client-key.ipv4"
            )
        }
    }
}

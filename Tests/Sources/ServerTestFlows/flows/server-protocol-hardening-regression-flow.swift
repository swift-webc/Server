import Foundation
import HTTP
@_spi(Testing) import Server
import TestFlows

// Regressions for the 2026-11-30 protocol hardening, exercised on the wire.
// Proposal: plans/code/depaix/libraries/proposals/2026-11-30-http-protocol-hardening.md

private func hardeningRoutes() -> [Route] {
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
                body: "bytes=\(request.bodyData.count) body=\(request.body)"
            )
        },
    ]
}

private func withHardeningServer(
    limits: ServerLimits = .default,
    _ operation: (SecurityTestServer) async throws -> Void
) async throws {
    let server = try await SecurityTestServer.start(
        limits: limits,
        timeouts: ServerTimeouts(
            idle: .seconds(5),
            headers: .seconds(2),
            content: .seconds(2)
        ),
        routes: hardeningRoutes()
    )

    do {
        try await operation(
            server
        )
        await server.stop()
    } catch {
        await server.stop()
        throw error
    }
}

private func openConnection(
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

private func exchange(
    _ server: SecurityTestServer,
    _ raw: String,
    timeout: TimeInterval = 0.6,
    until predicate: @escaping @Sendable (String) -> Bool = { _ in false }
) async throws -> String {
    let connection = try await openConnection(
        server
    )

    guard await connection.send(
        raw
    ) else {
        connection.cancel()
        throw SecurityNetworkHarnessError.sendFailed
    }

    let text = await connection.receive(
        until: predicate,
        timeout: timeout
    ) ?? ""

    connection.cancel()

    return text
}

private func occurrences(
    of needle: String,
    in text: String
) -> Int {
    text.components(
        separatedBy: needle
    ).count - 1
}

extension ServerSecurityFlows {
    static let serverProtocolHardeningRegressionFlow = TestFlow(
        "server.protocol-hardening.regression",
        title: "Chunked requests, buffer budget, Date, Expect and target forms on the wire",
        tags: [
            "regression",
            "server",
            "wire",
            "framing",
            "security",
        ]
    ) {
        Step("a chunked request is decoded and routed, and responses carry Date") {
            try await withHardeningServer { server in
                let text = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n",
                    until: {
                        $0.contains(
                            "body=Wikipedia"
                        )
                    }
                )

                try Expect.true(
                    text.hasPrefix(
                        "HTTP/1.1 200"
                    ) && text.contains(
                        "bytes=9 body=Wikipedia"
                    ),
                    "hardening.wire.chunked-routed"
                )

                try Expect.true(
                    text.contains(
                        "\r\nDate: "
                    ) && text.contains(
                        " GMT\r\n"
                    ),
                    "hardening.wire.date"
                )
            }
        }

        Step("bytes after the last chunk are the next pipelined request") {
            try await withHardeningServer { server in
                let text = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "3\r\nabc\r\n0\r\n\r\n"
                        + "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n",
                    until: {
                        occurrences(
                            of: "HTTP/1.1 200",
                            in: $0
                        ) >= 2
                    }
                )

                try Expect.equal(
                    occurrences(
                        of: "HTTP/1.1 200",
                        in: text
                    ),
                    2,
                    "hardening.wire.pipelined-after-chunked"
                )

                try Expect.true(
                    text.contains(
                        "bytes=3 body=abc"
                    ),
                    "hardening.wire.pipelined-first-body"
                )
            }
        }

        Step("ambiguous framing is 400 and unknown codings 501, never routed") {
            try await withHardeningServer { server in
                let ambiguous = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    ambiguous.hasPrefix(
                        "HTTP/1.1 400"
                    ) && !ambiguous.contains(
                        "bytes="
                    ),
                    "hardening.wire.te-cl-400"
                )

                let gzip = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    gzip.hasPrefix(
                        "HTTP/1.1 501"
                    ),
                    "hardening.wire.gzip-501"
                )

                let lenient = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n 3\r\nabc\r\n0\r\n\r\n",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    lenient.hasPrefix(
                        "HTTP/1.1 400"
                    ),
                    "hardening.wire.chunk-size-space-400"
                )
            }
        }

        Step("a chunked body over the content limit is 413 mid-stream") {
            try await withHardeningServer(
                limits: ServerLimits(
                    content: .custom(
                        16
                    )
                )
            ) { server in
                let text = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + "10\r\n0123456789abcdef\r\n1\r\nX\r\n",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    text.hasPrefix(
                        "HTTP/1.1 413"
                    ),
                    "hardening.wire.chunked-413"
                )
            }
        }

        Step("requests beyond the shared buffer budget get 503 until it frees") {
            try await withHardeningServer(
                limits: ServerLimits(
                    content: .custom(
                        1.kib
                    ),
                    maximumBufferedBytes: 100
                )
            ) { server in
                let holder = try await openConnection(
                    server
                )

                _ = await holder.send(
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 80\r\n\r\n"
                        + String(repeating: "a", count: 40)
                )

                await securityTestDelay(
                    0.1
                )

                let reservedWhileHeld =
                    await server.engine.reservedBufferBytes

                let refused = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 80\r\n\r\n"
                        + String(repeating: "b", count: 80),
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                _ = await holder.send(
                    String(repeating: "a", count: 40)
                )

                let held = await holder.receive(
                    until: {
                        $0.contains(
                            "bytes=80"
                        )
                    },
                    timeout: 0.6
                ) ?? ""

                holder.cancel()

                await securityTestDelay(
                    0.1
                )

                let reservedAfter =
                    await server.engine.reservedBufferBytes

                // Only the 40 bytes that arrived are held, not the 80 declared
                // (security scan 2026-12-12, F2).
                try Expect.equal(
                    reservedWhileHeld,
                    40,
                    "hardening.wire.budget.reserved-as-received"
                )

                try Expect.true(
                    refused.hasPrefix(
                        "HTTP/1.1 503"
                    ) && refused.contains(
                        "Retry-After: 1"
                    ),
                    "hardening.wire.budget.503"
                )

                try Expect.true(
                    held.contains(
                        "bytes=80"
                    ),
                    "hardening.wire.budget.holder-completes"
                )

                try Expect.equal(
                    reservedAfter,
                    0,
                    "hardening.wire.budget.released"
                )
            }
        }

        Step("Expect: 417 for unknown expectations, no 100 Continue for HTTP/1.0") {
            try await withHardeningServer { server in
                let unknown = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nExpect: 200-ok\r\n\r\nhi",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    unknown.hasPrefix(
                        "HTTP/1.1 417"
                    ),
                    "hardening.wire.expect-417"
                )

                let continuing = try await exchange(
                    server,
                    "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n",
                    timeout: 0.4,
                    until: {
                        $0.contains(
                            "100 Continue"
                        )
                    }
                )

                try Expect.true(
                    continuing.hasPrefix(
                        "HTTP/1.1 100 Continue"
                    ),
                    "hardening.wire.expect-100-http11"
                )

                let legacy = try await exchange(
                    server,
                    "POST /len HTTP/1.0\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n",
                    timeout: 0.4
                )

                try Expect.false(
                    legacy.contains(
                        "100 Continue"
                    ),
                    "hardening.wire.expect-no-100-http10"
                )
            }
        }

        Step("OPTIONS * answers 204 with Allow; absolute-form and a leading CRLF route") {
            try await withHardeningServer { server in
                let options = try await exchange(
                    server,
                    "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    options.hasPrefix(
                        "HTTP/1.1 204"
                    ) && options.contains(
                        "Allow: "
                    ),
                    "hardening.wire.options-asterisk"
                )

                let absolute = try await exchange(
                    server,
                    "GET http://x/ok HTTP/1.1\r\nHost: x\r\n\r\n",
                    until: {
                        $0.hasSuffix(
                            "ok"
                        )
                    }
                )

                try Expect.true(
                    absolute.hasPrefix(
                        "HTTP/1.1 200"
                    ),
                    "hardening.wire.absolute-form"
                )

                let leading = try await exchange(
                    server,
                    "\r\nGET /ok HTTP/1.1\r\nHost: x\r\n\r\n",
                    until: {
                        $0.hasSuffix(
                            "ok"
                        )
                    }
                )

                try Expect.true(
                    leading.hasPrefix(
                        "HTTP/1.1 200"
                    ),
                    "hardening.wire.leading-crlf"
                )

                let connect = try await exchange(
                    server,
                    "CONNECT x:443 HTTP/1.1\r\nHost: x:443\r\n\r\n",
                    until: {
                        $0.contains(
                            "\r\n\r\n"
                        )
                    }
                )

                try Expect.true(
                    connect.hasPrefix(
                        "HTTP/1.1 501"
                    ),
                    "hardening.wire.connect-501"
                )
            }
        }

        Step("the client skips interim responses and refuses an unrequested 101") {
            let peer = try await SecurityTestPeer.start(
                payload: Data(
                    (
                        "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
                            + "HTTP/1.1 100 Continue\r\n\r\n"
                            + "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal"
                    ).utf8
                )
            )

            let client = HTTPClient(
                config: HTTPClientConfig(
                    host: "127.0.0.1",
                    port: peer.port,
                    timeout: 1
                )
            )

            let response: HTTPResponse

            do {
                response = try await client.get(
                    "/"
                )
            } catch {
                peer.stop()
                throw error
            }

            peer.stop()

            try Expect.equal(
                response.status.code,
                200,
                "hardening.client.interim-skipped"
            )

            try Expect.equal(
                response.body,
                "final",
                "hardening.client.final-body"
            )

            let upgrading = try await SecurityTestPeer.start(
                payload: Data(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".utf8
                )
            )

            let upgradeClient = HTTPClient(
                config: HTTPClientConfig(
                    host: "127.0.0.1",
                    port: upgrading.port,
                    timeout: 1
                )
            )

            try await Expect.throwsError(
                "hardening.client.101-refused"
            ) {
                _ = try await upgradeClient.get(
                    "/"
                )
            }

            upgrading.stop()
        }
    }
}

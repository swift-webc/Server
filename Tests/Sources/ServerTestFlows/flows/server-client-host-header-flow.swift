import Foundation
import HTTP
import Server
import TestFlows

// HTTPClientConfig.hostHeader: connect to an address, send another Host
// (a virtual host behind a proxy reached by its address, as the site
// service's cache warm-up does through moxy).

extension ServerSecurityFlows {
    static let serverClientHostHeaderFlow = TestFlow(
        "server.client.host-header",
        title: "The client sends hostHeader as Host while connecting to host, and keeps binary bodies",
        tags: [
            "server",
            "client",
            "wire",
        ]
    ) {
        Step("without hostHeader the request's Host is the address") {
            let config = HTTPClientConfig(host: "10.100.0.1", port: 8090)
            try Expect.equal(config.authority, "10.100.0.1", "client.host-header.default")
        }

        Step("with hostHeader the request carries exactly that Host") {
            let config = HTTPClientConfig(host: "10.100.0.1", hostHeader: "hondenmeesters.nl", port: 8090)
            try Expect.equal(config.authority, "hondenmeesters.nl", "client.host-header.authority")

            let wire = try buildValidatedWireRequest(
                host: config.authority,
                method: .get,
                path: "/",
                headers: [:],
                body: nil
            )
            let hostLines = wire
                .components(separatedBy: "\r\n")
                .filter { $0.lowercased().hasPrefix("host:") }
            try Expect.equal(hostLines, ["Host: hondenmeesters.nl"], "client.host-header.one-line")
        }

        Step("a binary body arrives intact in bodyData") {
            let bytes = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0xFE, 0x00, 0x80])
            let peer = try await SecurityTestPeer.start(
                payload: Data("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: \(bytes.count)\r\n\r\n".utf8) + bytes
            )

            let client = HTTPClient(
                config: HTTPClientConfig(host: "127.0.0.1", port: peer.port, timeout: 2)
            )

            let response: HTTPResponse
            do {
                response = try await client.get("/logo.png")
            } catch {
                peer.stop()
                throw error
            }
            peer.stop()

            try Expect.equal(response.status.code, 200, "client.binary-body.status")
            try Expect.equal(response.bodyData, bytes, "client.binary-body.bytes")
        }
    }
}

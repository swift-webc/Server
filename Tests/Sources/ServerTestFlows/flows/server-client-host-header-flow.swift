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
        title: "The client sends hostHeader as Host while connecting to host",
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
    }
}

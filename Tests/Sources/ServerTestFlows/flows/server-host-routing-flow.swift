import HTTP
import Server
import TestFlows

extension ServerSecurityFlows {
    static let serverHostRoutingFlow = TestFlow(
        "server.host-routing",
        title: "host groups scope routes by Host, so two hosts each have their own paths",
        tags: [
            "router",
            "server",
            "host",
        ]
    ) {
        Step("each host answers its own root; others fall through") {
            let router = Router(
                routes: try [Route]() + host(.family(base: "example.com", prefixes: ["www"])) {
                    HostRoutingFixture.text("example")
                }.routes + host(.exact("docs.example.org")) {
                    HostRoutingFixture.text("docs")
                    Route(method: .get, path: "/guide/") { _, _ in .text("guide") }
                }.routes + [
                    Route(method: .get, path: "/up") { _, _ in .text("up") },
                ]
            )

            try Expect.equal(await HostRoutingFixture.get(router, "example.com").body, "example", "host.apex")
            try Expect.equal(await HostRoutingFixture.get(router, "WWW.example.com:8080").body, "example", "host.prefix-port")
            try Expect.equal(await HostRoutingFixture.get(router, "docs.example.org").body, "docs", "host.other-root")
            try Expect.equal(await HostRoutingFixture.get(router, "docs.example.org", "/guide/").body, "guide", "host.path")
            try Expect.equal(await HostRoutingFixture.get(router, "example.com", "/guide/").status, .notFound, "host.path-is-per-host")
            try Expect.equal(await HostRoutingFixture.get(router, "unknown.test").status, .notFound, "host.unknown")
            try Expect.equal(await HostRoutingFixture.get(router, nil).status, .notFound, "host.missing")
            try Expect.equal(await HostRoutingFixture.get(router, "unknown.test", "/up").body, "up", "host.unscoped-route-answers-any-host")
        }

        Step("an inner host group keeps its hosts; groups keep hosts through prefixes") {
            let routes = try host(.exact("a.test")) {
                try host(.exact("b.test")) {
                    HostRoutingFixture.text("inner")
                }
                group("api") {
                    Route(method: .get, path: "/ping") { _, _ in .text("pong") }
                }
            }.routes
            let router = Router(routes: routes)

            try Expect.equal(await HostRoutingFixture.get(router, "b.test").body, "inner", "host.inner")
            try Expect.equal(await HostRoutingFixture.get(router, "a.test").status, .notFound, "host.inner-not-outer")
            try Expect.equal(await HostRoutingFixture.get(router, "a.test", "/api/ping").body, "pong", "host.group-prefix")
        }
    }
}

private enum HostRoutingFixture {
    static func text(
        _ value: String
    ) -> Route {
        Route(method: .get, path: "/") { _, _ in .text(value) }
    }

    static func get(
        _ router: Router,
        _ host: String?,
        _ path: String = "/"
    ) async -> HTTPResponse {
        await router.route(
            HTTPRequest(
                method: .get,
                path: path,
                headers: host.map { ["Host": $0] } ?? [:]
            )
        )
    }
}

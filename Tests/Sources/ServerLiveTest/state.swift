import HTTP
import Server
import Loggers

let config = ServerConfig(
    name: "servlive",
    port: 49161,
    host: "127.0.0.1",
    logLevel: .info,
    limits: .init(
        content: .standardJSONAPI,
        headers: HTTPHeaderPolicy.request.default
    ),
    security: .default
)

let logger = try? StandardLogger(
    name: config.name,
    minimumLevel: config.logLevel,
    writeMode: .reset()
)

let events: ServerEventCallback? = ServerLiveTrace.events

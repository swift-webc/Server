import Errors
import Foundation
import Loggers
import Milieu
import Path
import Writers

/// Where a service keeps what it writes while it runs, one directory per service:
///
///     <root>/<service>/logs/<name>.log
///     <root>/<service>/alerts/spool.json
///     <root>/<service>/clients/vault.json
///     <root>/<service>/startup.json
///     <root>/digests/<day>/<service>.json
///
/// `root` is `RUNTIME_DIRECTORY`, else `~/serverdata`. Paths are rendered from
/// `ServerRuntime.Layout`; rendering fails for a service name that is not a
/// single path segment.
public struct ServerRuntime: Sendable, Hashable {
    public let root: URL
    public let service: String

    public init(
        root: URL = ServerRuntime.defaultRoot,
        service: String
    ) {
        self.root = root
        self.service = service
    }

    /// `RUNTIME_DIRECTORY`, else `~/serverdata`.
    public static var defaultRoot: URL {
        if let configured = try? EnvironmentExtractor.value(.symbol("RUNTIME_DIRECTORY")),
           !configured.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return URL(
                fileURLWithPath: (configured as NSString).expandingTildeInPath,
                isDirectory: true
            )
        }

        return URL.homeDirectory.appendingPathComponent(
            "serverdata",
            isDirectory: true
        )
    }

    /// `<root>/<service>/`
    public func directory() throws -> URL {
        try url(
            Layout.directory,
            isDirectory: true
        )
    }

    /// `<root>/<service>/logs/<name>.log`
    public func log(
        _ name: String
    ) throws -> URL {
        var values = values()
        values.set(name, for: Layout.name)

        return try url(
            Layout.log,
            values: values
        )
    }

    /// The service log, `logs/service.log`, started empty on every start. The
    /// previous run's log is kept in `logs/previous/` (the last five runs), so a
    /// crashed run's log survives the restart; a long run is rotated daily into
    /// `logs/archive/` like the event logs.
    public func logger(
        minimumLevel: LogLevel = .info
    ) throws -> StandardLogger {
        var options = WriteOptions.overwrite
        options.backupDirectoryName = "previous"
        options.maxBackupSets = 5

        return try StandardLogger(
            logFileURL: try log("service"),
            minimumLevel: minimumLevel,
            writeMode: .reset(
                options: options
            ),
            rotation: .standard
        )
    }

    /// `<root>/<service>/alerts/spool.json`: undelivered and recent alerts.
    public func spool() throws -> URL {
        try url(
            Layout.spool
        )
    }

    /// `<root>/<service>/clients/`: the client vaults (0700).
    public func clients() throws -> URL {
        try url(
            Layout.clients,
            isDirectory: true
        )
    }

    /// `<root>/<service>/startup.json`: present only while the service fails to start.
    public func startup() throws -> URL {
        try url(
            Layout.startup
        )
    }

    /// `<root>/digests/`: every service's daily digests (host-wide).
    public var digests: URL {
        root.appendingPathComponent(
            "digests",
            isDirectory: true
        )
    }

    public enum Layout {
        public static let service = PathField<String>("service")
        public static let name = PathField<String>("name")

        public static let directory = PathLayout(
            .capture(service)
        )

        public static let log = PathLayout(
            .include(directory),
            .literal("logs"),
            .file(stem: name, extension: "log")
        )

        public static let spool = PathLayout(
            .include(directory),
            .literal("alerts"),
            .literal("spool.json")
        )

        public static let clients = PathLayout(
            .include(directory),
            .literal("clients")
        )

        public static let startup = PathLayout(
            .include(directory),
            .literal("startup.json")
        )
    }

    private func values() -> PathLayoutValues {
        var values = PathLayoutValues()
        values.set(service, for: Layout.service)
        return values
    }

    private func url(
        _ layout: PathLayout,
        values: PathLayoutValues? = nil,
        isDirectory: Bool = false
    ) throws -> URL {
        let path: StandardPath

        do {
            path = try layout.render(
                values ?? self.values()
            )
        } catch {
            throw ServerRuntimeError.invalidSegment(
                service
            )
        }

        let segments = path.segments.map(\.value)

        guard !segments.isEmpty,
              segments.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("/") })
        else {
            throw ServerRuntimeError.invalidSegment(
                service
            )
        }

        var url = root

        for (index, segment) in segments.enumerated() {
            url.appendPathComponent(
                segment,
                isDirectory: isDirectory || index < segments.count - 1
            )
        }

        return url
    }
}

public enum ServerRuntimeError: Error, Sendable, Equatable, SemanticError, ErrorNamespaced, ErrorDispositionProviding {
    /// The service name is not usable as one directory name.
    case invalidSegment(String)

    public static let errorNamespace = "server.runtime"

    public var errorCode: String {
        switch self {
        case .invalidSegment:
            return "invalid_segment"
        }
    }

    public var errorPresentation: ErrorPresentation {
        switch self {
        case .invalidSegment(let service):
            return .init(
                message: "Service name '\(service)' is not a single directory name.",
                recoverySuggestion: "Set APP_NAME (ServerConfig.name) to a name without '/', such as 'connector'."
            )
        }
    }

    public var errorDisposition: ErrorDisposition? {
        .requires_configuration
    }
}

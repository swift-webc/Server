import Errors
import Foundation
import IO
import Loggers
import Milieu
import Readers
import Writers

public extension ServerProcess {
    /// What a service has loaded before it serves.
    protocol State: Sendable {
        var config: ServerConfig { get }
        var logger: StandardLogger { get }
        var events: ServerEventCallback? { get }
        var actions: ServerActions { get }

        /// Everything the service needs, or a typed error naming what is missing.
        static func load() async throws -> Self
    }

    /// A service's entry point: its state and its routes. `main()` loads the state,
    /// builds the router and runs.
    ///
    ///     @main
    ///     enum Connector: ServerProcess.Main {
    ///         static func routes(_ state: State) throws -> [Route] { … }
    ///     }
    protocol Main {
        associatedtype State: ServerProcess.State

        static func routes(_ state: State) throws -> [Route]
    }
}

public extension ServerProcess.State {
    var events: ServerEventCallback? {
        nil
    }

    var actions: ServerActions {
        .empty
    }
}

public extension ServerProcess.Main {
    /// Loads the state and runs. A failed load (or route construction) is recorded
    /// in `<runtime>/startup.json` and the service log, then the process exits 1;
    /// nothing relies on stderr. A successful start removes the record.
    static func main() async {
        let state: State

        do {
            state = try await State.load()
        } catch {
            await ServerProcess.Startup.fail(
                error,
                runtime: ServerRuntime(
                    service: ServerProcess.Startup.serviceName()
                )
            )
        }

        let runtime = state.config.runtime

        let routes: [Route]

        do {
            routes = try Self.routes(
                state
            )
        } catch {
            await ServerProcess.Startup.fail(
                error,
                runtime: runtime
            )
        }

        ServerProcess.Startup.clear(
            runtime: runtime
        )

        await ServerProcess(
            config: state.config,
            routes: routes,
            logger: state.logger,
            events: state.events,
            actions: state.actions
        )
        .run()
    }
}

public extension ServerProcess {
    /// A failed start, kept in `<runtime>/startup.json` until the service starts.
    /// pm2 restarts a failing service; each attempt updates the same record, which
    /// a running sibling (stat) turns into an alert and probe reports.
    struct Startup: Sendable, Codable, Equatable {
        public let service: String
        public var firstFailure: Date
        public var lastFailure: Date
        public var attempts: Int

        /// `namespace.code` when the error has an identity.
        public var code: String?

        /// The error as one line (`error.explanation`).
        public var explanation: String

        /// Records `error` for `runtime`'s service and returns the record.
        @discardableResult
        public static func record(
            _ error: Error,
            runtime: ServerRuntime,
            now: Date = Date()
        ) -> Startup {
            let previous = (try? runtime.startup()).flatMap(read)

            let code = (error as? any ErrorIdentityProviding).map {
                "\($0.errorIdentity.namespace).\($0.errorIdentity.code)"
            }

            let record = Startup(
                service: runtime.service,
                firstFailure: previous?.firstFailure ?? now,
                lastFailure: now,
                attempts: (previous?.attempts ?? 0) + 1,
                code: code,
                explanation: error.explanation
            )

            if let url = try? runtime.startup() {
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                encoder.outputFormatting = [
                    .prettyPrinted,
                    .sortedKeys,
                ]

                if let data = try? encoder.encode(record) {
                    try? FileWriter(
                        url
                    )
                    .write(
                        String(decoding: data, as: UTF8.self),
                        options: .overwriteWithoutBackup
                    )
                }
            }

            return record
        }

        public static func read(
            _ url: URL
        ) -> Startup? {
            guard let text = try? TextFileReader(url)
                .read(options: .init(missingFilePolicy: .returnEmpty))
                .text,
                !text.isEmpty
            else {
                return nil
            }

            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601

            return try? decoder.decode(
                Startup.self,
                from: Data(text.utf8)
            )
        }

        /// Removes the record after a successful start.
        public static func clear(
            runtime: ServerRuntime
        ) {
            guard let url = try? runtime.startup(),
                  FileSystem.default.exists(url)
            else {
                return
            }

            try? FileSystem.default.remove(
                url
            )
        }

        /// Records, writes the failure to the service log, and exits 1.
        static func fail(
            _ error: Error,
            runtime: ServerRuntime
        ) async -> Never {
            let record = record(
                error,
                runtime: runtime
            )

            if let url = try? runtime.log("service"),
               let logger = try? StandardLogger(logFileURL: url) {
                await logger.log(
                    "start failed (attempt \(record.attempts)): \(record.explanation)",
                    level: .critical
                )
            }

            exit(1)
        }

        /// `APP_NAME`, else the executable's name: usable even when loading the
        /// configuration is what failed.
        static func serviceName() -> String {
            if let name = try? EnvironmentExtractor.value(.symbol("APP_NAME")),
               !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return name.trimmingCharacters(in: .whitespacesAndNewlines)
            }

            return ProcessInfo.processInfo.processName
        }
    }
}

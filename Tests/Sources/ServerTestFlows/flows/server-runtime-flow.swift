import Errors
import Foundation
import HTTP
import IO
import Readers
@_spi(Testing) import Server
import TestFlows

private struct LoadFailure: Error, SemanticError, ErrorNamespaced, ErrorDispositionProviding {
    static let errorNamespace = "test.load"

    var errorCode: String {
        "missing_key"
    }

    var errorPresentation: ErrorPresentation {
        .init(
            message: "DATAMAN_API_KEY is not set."
        )
    }

    var errorDisposition: ErrorDisposition? {
        .requires_configuration
    }
}

private func temporaryRoot() -> URL {
    URL(
        fileURLWithPath: NSTemporaryDirectory(),
        isDirectory: true
    )
    .appendingPathComponent(
        "runtime-tests-\(UUID().uuidString)",
        isDirectory: true
    )
}

extension ServerSecurityFlows {
    static let serverRuntimeFlow = TestFlow(
        "server.runtime",
        title: "One runtime directory per service; failed starts are recorded, not printed",
        tags: [
            "server",
            "runtime",
            "regression",
        ]
    ) {
        Step("the layout renders one directory per service") {
            let root = temporaryRoot()
            let runtime = ServerRuntime(
                root: root,
                service: "connector"
            )

            try Expect.equal(
                try runtime.log("refusals").path,
                root.appendingPathComponent("connector/logs/refusals.log").path,
                "runtime.log"
            )

            try Expect.equal(
                try runtime.spool().path,
                root.appendingPathComponent("connector/alerts/spool.json").path,
                "runtime.spool"
            )

            try Expect.equal(
                try runtime.startup().path,
                root.appendingPathComponent("connector/startup.json").path,
                "runtime.startup"
            )

            try Expect.equal(
                runtime.digests.path,
                root.appendingPathComponent("digests").path,
                "runtime.digests"
            )

            let error = try Expect.throwsError(
                ServerRuntimeError.self
            ) {
                _ = try ServerRuntime(
                    root: root,
                    service: "../escape"
                )
                .directory()
            }

            try Expect.equal(
                error.errorIdentity.raw,
                "server.runtime.invalid_segment",
                "runtime.error.code"
            )

            try Expect.equal(
                error.errorDisposition,
                .requires_configuration,
                "runtime.error.disposition"
            )
        }

        Step("each start begins a fresh service log and keeps earlier runs in logs/previous") {
            let runtime = ServerRuntime(
                root: temporaryRoot(),
                service: "stat"
            )

            for run in 1...3 {
                let logger = try runtime.logger()

                await logger.log(
                    "run \(run)",
                    level: .info
                )
            }

            let current = try TextFileReader(
                try runtime.log("service")
            )
            .read(
                options: .init(missingFilePolicy: .returnEmpty)
            )
            .text

            try Expect.true(
                current.contains("run 3") && !current.contains("run 2"),
                "logger.fresh-each-start"
            )

            let previous = try runtime.log("service")
                .deletingLastPathComponent()
                .appendingPathComponent("previous", isDirectory: true)

            try Expect.true(
                FileSystem.default.exists(previous),
                "logger.previous-kept"
            )
        }

        Step("a failed start is recorded with attempts, and cleared on success") {
            let runtime = ServerRuntime(
                root: temporaryRoot(),
                service: "connector"
            )

            let start = Date(
                timeIntervalSince1970: 1_800_000_000
            )

            ServerProcess.Startup.record(
                LoadFailure(),
                runtime: runtime,
                now: start
            )

            let second = ServerProcess.Startup.record(
                LoadFailure(),
                runtime: runtime,
                now: start.addingTimeInterval(30)
            )

            try Expect.equal(
                second.attempts,
                2,
                "startup.attempts"
            )

            try Expect.equal(
                second.code,
                "test.load.missing_key",
                "startup.code"
            )

            try Expect.true(
                second.explanation.contains("DATAMAN_API_KEY is not set"),
                "startup.explanation"
            )

            let stored = ServerProcess.Startup.read(
                try runtime.startup()
            )

            try Expect.equal(
                stored?.firstFailure,
                start,
                "startup.first-failure"
            )

            ServerProcess.Startup.clear(
                runtime: runtime
            )

            try Expect.isNil(
                ServerProcess.Startup.read(
                    try runtime.startup()
                ),
                "startup.cleared"
            )
        }
    }
}

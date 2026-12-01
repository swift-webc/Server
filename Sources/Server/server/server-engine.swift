import Foundation
import HTTP
import Network
import Loggers

public actor ServerEngine: Sendable {
    public enum Termination: Sendable, Equatable {
        case stopped
        case failed(String)
    }

    private enum Startup: Sendable, Equatable {
        case ready
        case failed(String)
    }

    private let config: ServerConfig
    private let router: Router
    private let statusRegistry: HTTPStatusRegistry
    private let bufferBudget: ServerBufferBudget

    private var listener: NWListener?
    private var listenerReady = false
    private var listenerFailure: String?

    private var startup: Startup?
    private var startupWaiters: [
        CheckedContinuation<Startup, Never>
    ] = []

    private var termination: Termination?
    private var terminationWaiters: [
        CheckedContinuation<Termination, Never>
    ] = []

    private var clients: [UUID: ServerConnectionHandler] = [:]
    private var stopping = false

    // Capacity monitoring (`ServerMonitoring`).
    private var startedAt = ContinuousClock.now
    private var connectionPeak = 0
    private var refusedSinceSample = 0
    private var sampler: Task<Void, Never>?
    private var pressureSource: (any DispatchSourceMemoryPressure)?

    private let logger: StandardLogger?
    private let events: ServerEventCallback?
    
    public init(
        config: ServerConfig,
        router: Router,
        statusRegistry: HTTPStatusRegistry = GlobalHTTPStatusRegistry,
        logger: StandardLogger? = nil,
        events: ServerEventCallback? = nil
    ) {
        self.config = config
        self.router = router
        self.statusRegistry = statusRegistry
        self.bufferBudget = ServerBufferBudget(
            maximumBytes: config.limits.maximumBufferedBytes
        )
        self.logger = logger ?? (try? config.runtime.log("service")).flatMap {
            try? StandardLogger(logFileURL: $0)
        }
        self.events = events
    }
    
    public func start() async throws {
        guard listener == nil else {
            throw ServerError.invalidConfiguration(
                "Server listener has already been started"
            )
        }

        guard let nwPort = NWEndpoint.Port(
            rawValue: config.port
        ) else {
            throw ServerError.invalidConfiguration(
                "Invalid port: \(config.port)"
            )
        }

        listenerReady = false
        listenerFailure = nil
        stopping = false

        startup = nil
        termination = nil

        await logger?.log(
            "Starting server on \(config.host):\(config.port)",
            level: config.logLevel
        )

        let params = NWParameters.tcp

        params.requiredLocalEndpoint = .hostPort(
            host: NWEndpoint.Host(
                config.host
            ),
            port: nwPort
        )

        let listener = try NWListener(
            using: params,
            // on: nwPort
        )

        self.listener = listener

        listener.newConnectionHandler = { [weak self] newConnection in
            Task {
                await self?.handleNewConnection(
                    newConnection
                )
            }
        }

        listener.stateUpdateHandler = { [weak self] state in
            Task {
                await self?.handleStateChange(
                    state
                )
            }
        }

        startMonitoring()

        listener.start(
            queue: DispatchQueue(
                label: "server.listener"
            )
        )

        let result = await withTaskCancellationHandler {
            await waitForStartupSignal()
        } onCancel: {
            Task {
                await self.stop()
            }
        }

        try Task.checkCancellation()

        switch result {
        case .ready:
            return

        case .failed(
            let message
        ):
            throw ServerError.failedToStartListener(
                message
            )
        }
    }
    
    /// Stops accepting connections, lets in-flight responses finish (sent with
    /// `Connection: close`) for up to `gracePeriod`, then cancels what remains.
    public func stop(
        gracePeriod: Duration = .seconds(10)
    ) async {
        guard !stopping else {
            return
        }

        stopping = true

        await logger?.log(
            "Stopping server",
            level: .info
        )

        listener?.cancel()
        listener = nil

        stopMonitoring()

        signalStartup(
            .failed(
                "Server stopped before listener became ready"
            )
        )

        for handler in clients.values {
            handler.closeWhenIdle()
        }

        let deadline = ContinuousClock.now.advanced(
            by: gracePeriod
        )

        while !clients.isEmpty,
              ContinuousClock.now < deadline {
            try? await Task.sleep(
                for: .milliseconds(25)
            )
        }

        let remaining = Array(
            clients.values
        )

        clients.removeAll()

        for handler in remaining {
            handler.cancel()
        }

        signalTermination(
            .stopped
        )
    }

    public func waitForTermination() async throws -> Termination {
        let result = await withTaskCancellationHandler {
            await waitForTerminationSignal()
        } onCancel: {
            Task {
                await self.stop()
            }
        }

        try Task.checkCancellation()

        return result
    }

    @_spi(Testing) public var retainedConnectionHandlerCount: Int {
        clients.count
    }

    @_spi(Testing) public var reservedBufferBytes: Int {
        bufferBudget.reservedBytes
    }

    @_spi(Testing) public func maximumPendingOperationCount() async -> Int {
        let active = Array(
            clients.values
        )

        var maximum = 0

        for handler in active {
            maximum = max(
                maximum,
                await handler.pendingOperationCount()
            )
        }

        return maximum
    }

    @_spi(Testing) public var listenerIsReady: Bool {
        listenerReady
    }

    /// Port the listener actually bound; resolves `port: 0` to the kernel-assigned port.
    public var listenerBoundPort: UInt16? {
        listener?.port?.rawValue
    }

    @_spi(Testing) public var listenerFailureDescription: String? {
        listenerFailure
    }
    
    private func handleNewConnection(
        _ connection: NWConnection
    ) async {
        await logger?.log(
            "New connection from \(connection.endpoint)",
            level: .debug
        )

        if stopping {
            connection.cancel()
            return
        }

        if let maximum = config.maxConnections,
           clients.count >= maximum {
            events?(
                .connection(
                    ServerConnectionEvent(
                        serviceName: config.serviceName,
                        timestamp: Date(),
                        kind: .refusedAtCapacity(
                            maximum: maximum
                        ),
                        client: Self.peerDescription(
                            connection.endpoint
                        )
                    )
                )
            )

            refusedSinceSample += 1

            connection.cancel()
            return
        }

        let id = UUID()

        let handler = ServerConnectionHandler(
            id: id,
            connection: connection,
            router: router,
            config: config,
            statusRegistry: statusRegistry,
            bufferBudget: bufferBudget,
            onTermination: { [weak self] id in
                Task {
                    await self?.removeConnection(
                        id
                    )
                }
            },
            events: events,
            logger: logger
        )

        clients[id] = handler

        connectionPeak = max(
            connectionPeak,
            clients.count
        )
    }

    private func removeConnection(
        _ id: UUID
    ) {
        clients.removeValue(
            forKey: id
        )
    }

    private func waitForStartupSignal() async -> Startup {
        if let startup {
            return startup
        }

        return await withCheckedContinuation { continuation in
            startupWaiters.append(
                continuation
            )
        }
    }

    private func signalStartup(
        _ value: Startup
    ) {
        guard startup == nil else {
            return
        }

        startup = value

        let waiters =
            startupWaiters

        startupWaiters.removeAll()

        for waiter in waiters {
            waiter.resume(
                returning: value
            )
        }
    }


    private func waitForTerminationSignal() async -> Termination {
        if let termination {
            return termination
        }

        return await withCheckedContinuation { continuation in
            terminationWaiters.append(
                continuation
            )
        }
    }

    private func signalTermination(
        _ value: Termination
    ) {
        guard termination == nil else {
            return
        }

        termination = value

        let waiters =
            terminationWaiters

        terminationWaiters.removeAll()

        for waiter in waiters {
            waiter.resume(
                returning: value
            )
        }
    }

    private func handleStateChange(_ state: NWListener.State) async {
        switch state {
        case .ready:
            listenerReady = true
            listenerFailure = nil

            signalStartup(
                .ready
            )

            await logger?.log(
                "Server ready on \(config.host):\(config.port)",
                level: .info
            )

        case .failed(let error):
            let message =
                error.localizedDescription

            listenerReady = false
            listenerFailure = message

            signalStartup(
                .failed(
                    message
                )
            )

            signalTermination(
                .failed(
                    message
                )
            )

            await logger?.log(
                "Server failed: \(error)",
                level: .error
            )

        case .cancelled:
            listenerReady = false

            signalStartup(
                .failed(
                    "Listener cancelled before becoming ready"
                )
            )

            // stop() signals termination itself once connections have drained.
            if !stopping {
                signalTermination(
                    .stopped
                )
            }

            await logger?.log(
                "Server cancelled",
                level: .info
            )

        case .waiting:
            listenerReady = false

        case .setup:
            listenerReady = false

            await logger?.log(
                "Server setting up...",
                level: .debug
            )

        @unknown default:
            listenerReady = false

            await logger?.log(
                "Server unknown state",
                level: .debug
            )
        }
    }

    /// The socket peer's address. Forwarding headers are unknown before a request is
    /// read, so behind a proxy this names the proxy.
    private static func peerDescription(
        _ endpoint: NWEndpoint
    ) -> String {
        guard case .hostPort(let host, _) = endpoint else {
            return "\(endpoint)"
        }

        return "\(host)"
    }

    private func startMonitoring() {
        startedAt = ContinuousClock.now

        guard let events else {
            return
        }

        if let interval = config.monitoring.capacityInterval {
            sampler = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(
                        for: interval
                    )

                    guard !Task.isCancelled,
                          let self
                    else {
                        return
                    }

                    events(
                        .capacity(
                            await self.takeCapacitySample(
                                interval: interval
                            )
                        )
                    )
                }
            }
        }

        if config.monitoring.memoryPressure {
            let source = DispatchSource.makeMemoryPressureSource(
                eventMask: [
                    .normal,
                    .warning,
                    .critical,
                ],
                queue: DispatchQueue(
                    label: "server.memory-pressure"
                )
            )

            let serviceName = config.serviceName

            source.setEventHandler { [unowned source] in
                let mask = source.data

                let level: ServerMemoryPressureLevel = mask.contains(.critical)
                    ? .critical
                    : mask.contains(.warning)
                        ? .warning
                        : .normal

                events(
                    .memoryPressure(
                        ServerMemoryPressure(
                            serviceName: serviceName,
                            timestamp: Date(),
                            level: level,
                            footprintBytes: ServerProcessMemory.current().footprintBytes
                        )
                    )
                )
            }

            source.resume()

            pressureSource = source
        }
    }

    private func stopMonitoring() {
        sampler?.cancel()
        sampler = nil

        pressureSource?.cancel()
        pressureSource = nil
    }

    /// Reads the gauges and starts the next interval's peaks at their current values.
    private func takeCapacitySample(
        interval: Duration
    ) async -> ServerCapacitySample {
        let connections = ServerGauge(
            current: clients.count,
            peak: connectionPeak,
            maximum: config.maxConnections
        )

        connectionPeak = clients.count

        let refused = refusedSinceSample
        refusedSinceSample = 0

        let buffer = bufferBudget.takeGauge()

        let pending = await maximumPendingOperationCount()

        return ServerCapacitySample(
            serviceName: config.serviceName,
            timestamp: Date(),
            interval: interval,
            buffer: buffer,
            connections: connections,
            refusedConnections: refused,
            pendingOperations: pending,
            process: ServerProcessMemory.current(),
            system: ServerSystemMemory.current(),
            uptime: ContinuousClock.now - startedAt
        )
    }
}

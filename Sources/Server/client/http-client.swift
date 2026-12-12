import Foundation
import HTTP
import Network
import os

private extension HTTPClientConfig.Transport {
    var parameters: NWParameters {
        switch self {
        case .tcp(let security):
            switch security {
            case .plaintext:
                return .tcp

            case .tls:
                return .tls
            }
        }
    }
}

private actor ResponseActor: Sendable {
    var result: Result<HTTPResponse, ServerError>?
    
    func setSuccess(_ response: HTTPResponse) {
        result = .success(response)
    }
    
    func setFailure(_ error: ServerError) {
        result = .failure(error)
    }
    
    func getResult() -> Result<HTTPResponse, ServerError>? {
        result
    }
}

public struct HTTPClient: Sendable {
    private let config: HTTPClientConfig
    
    public init(config: HTTPClientConfig = .init()) {
        self.config = config
    }
    
    // MARK: - Main Send Method
    
    /// Sends one request; every call is reported to the observer installed with
    /// `HTTPClient.observe(_:)`.
    public func send(
        method: HTTPMethod,
        path: String,
        headers: [String: String] = [:],
        body: String? = nil,
        auth: RequestAuth = .none,
    ) async throws -> HTTPResponse {
        let started = ContinuousClock.now

        do {
            let response = try await perform(
                method: method,
                path: path,
                headers: headers,
                body: body,
                auth: auth
            )

            Self.report(
                method: method,
                path: path,
                status: response.status.code,
                failure: nil,
                started: started,
                config: config
            )

            return response
        } catch {
            Self.report(
                method: method,
                path: path,
                status: nil,
                failure: error.localizedDescription,
                started: started,
                config: config
            )

            throw error
        }
    }

    private func perform(
        method: HTTPMethod,
        path: String,
        headers: [String: String],
        body: String?,
        auth: RequestAuth
    ) async throws -> HTTPResponse {
        @Sendable
        func timestamp() -> String { 
            let fmt = ISO8601DateFormatter() 
            return fmt.string(from: Date()) 
        }
        
        @Sendable
        func log(_ msg: String) {
            if config.debug {
                print("[\(timestamp())] HTTPClient: \(msg)")
            }
        }
        
        let responseActor = ResponseActor()
        
        let conn = NWConnection(
            host: NWEndpoint.Host(config.host),
            port: NWEndpoint.Port(rawValue: config.port)!,
            using: config.transport.parameters
        )
        
        log("Creating connection to \(config.host):\(config.port)")
        
        // Build headers with auth
        var allHeaders = headers
        switch auth {
        case .none:
            break
        case .bearer(let token):
            allHeaders["Authorization"] = "Bearer \(token)"
        case .custom(let key, let value):
            allHeaders[key] = value
        }
        
        let wire = try buildWireRequest(
            host: config.authority,
            method: method,
            path: path,
            headers: allHeaders,
            body: body
        )

        log(
            "Prepared \(method.rawValue) request (\(wire.utf8.count) bytes)"
        )

        let handler = RequestConnectionHandler(
            connection: conn,
            requestMethod: method,
            policies: config.policies,
            onSuccess: { response in
                log(
                    "Handler received success response: \(response.status.code)"
                )

                Task {
                    await responseActor.setSuccess(
                        response
                    )
                }
            },
            onError: { error in
                log(
                    "Handler received error: \(error)"
                )

                Task {
                    await responseActor.setFailure(
                        error
                    )
                }
            },
            debug: config.debug
        )

        // let handler = RequestConnectionHandler(
        //     connection: conn,
        //     onSuccess: { response in
        //         log("Handler received success response: \(response.status.code)")
        //         Task {
        //             await responseActor.setSuccess(response)
        //         }
        //     },
        //     onError: { error in
        //         log("Handler received error: \(error)")
        //         Task {
        //             await responseActor.setFailure(error)
        //         }
        //     },
        //     debug: config.debug
        // )

        conn.stateUpdateHandler = { state in
            log("Connection state: \(state)")
            switch state {
            case .ready:
                log("Connection ready, handler sending request")
                handler.send(
                    wire
                )
            case .failed(let error):
                log("Connection failed: \(error.localizedDescription)")
                Task {
                    await responseActor.setFailure(.connectionFailed(error.localizedDescription))
                }
            case .cancelled:
                log("Connection cancelled")
            default:
                log("Connection state update: \(state)")
            }
        }

        log("Starting connection on queue")
        conn.start(queue: DispatchQueue(label: "http-client-\(UUID().uuidString)"))

        // Every way out cancels the connection: a failed state, an error thrown by the
        // handler, the caller's task being cancelled (Task.sleep throws), or success
        // (already cancelled; a second cancel does nothing). Without it a failed or
        // abandoned connection kept itself, its handler and its buffer alive.
        defer {
            conn.cancel()
        }

        // Async timeout with polling
        log("Waiting for response (timeout: \(config.timeout)s)")
        let deadline = Date().addingTimeInterval(config.timeout)
        var pollCount = 0
        while await responseActor.getResult() == nil {
            pollCount += 1
            if Date() > deadline {
                log("Timeout after \(pollCount) polls")
                conn.cancel()
                throw ServerError.connectionFailed("Request timed out")
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        
        log("Got result after \(pollCount) polls")
        return try (await responseActor.getResult())!.get()
    }

    /// Send one HTTP request and expose the decoded response incrementally.
    ///
    /// HTTP framing is removed before body events are emitted. The configured
    /// timeout remains a total request deadline, matching `send`.
    /// Streams one response; the call is reported to the observer installed with
    /// `HTTPClient.observe(_:)` when the stream ends (status from the response
    /// head, or the failure).
    public func stream(
        method: HTTPMethod,
        path: String,
        headers: [String: String] = [:],
        body: String? = nil,
        auth: RequestAuth = .none
    ) throws -> AsyncThrowingStream<HTTPClientStreamEvent, Error> {
        let started = ContinuousClock.now
        let config = config

        let upstream = try performStream(
            method: method,
            path: path,
            headers: headers,
            body: body,
            auth: auth
        )

        return AsyncThrowingStream { continuation in
            let task = Task {
                var status: Int?

                do {
                    for try await event in upstream {
                        if case .responseHead(let head) = event {
                            status = head.status.code
                        }

                        continuation.yield(
                            event
                        )
                    }

                    Self.report(
                        method: method,
                        path: path,
                        status: status,
                        failure: status == nil ? "stream ended without a response" : nil,
                        started: started,
                        config: config
                    )

                    continuation.finish()
                } catch {
                    Self.report(
                        method: method,
                        path: path,
                        status: status,
                        failure: error.localizedDescription,
                        started: started,
                        config: config
                    )

                    continuation.finish(
                        throwing: error
                    )
                }
            }

            continuation.onTermination = { _ in
                task.cancel()
            }
        }
    }

    private func performStream(
        method: HTTPMethod,
        path: String,
        headers: [String: String],
        body: String?,
        auth: RequestAuth
    ) throws -> AsyncThrowingStream<HTTPClientStreamEvent, Error> {
        @Sendable
        func timestamp() -> String {
            let fmt = ISO8601DateFormatter()
            return fmt.string(
                from: Date()
            )
        }

        @Sendable
        func log(
            _ message: String
        ) {
            if config.debug {
                print(
                    "[\(timestamp())] HTTPClient: \(message)"
                )
            }
        }

        var allHeaders = headers

        switch auth {
        case .none:
            break

        case .bearer(let token):
            allHeaders["Authorization"] =
                "Bearer \(token)"

        case .custom(let key, let value):
            allHeaders[key] =
                value
        }

        let wire = try buildWireRequest(
            host: config.authority,
            method: method,
            path: path,
            headers: allHeaders,
            body: body
        )

        let timeoutNanoseconds = UInt64(
            max(
                0,
                config.timeout
            ) * 1_000_000_000
        )

        return AsyncThrowingStream { continuation in
            let conn = NWConnection(
                host: NWEndpoint.Host(
                    config.host
                ),
                port: NWEndpoint.Port(
                    rawValue: config.port
                )!,
                using: config.transport.parameters
            )

            let handler = RequestConnectionHandler(
                connection: conn,
                requestMethod: method,
                policies: config.policies,
                onSuccess: { response in
                    log(
                        "Streaming response completed: "
                            + "\(response.status.code)"
                    )

                    continuation.finish()
                },
                onError: { error in
                    log(
                        "Streaming response failed: \(error)"
                    )

                    continuation.finish(
                        throwing: error
                    )
                },
                onStreamEvent: { event in
                    continuation.yield(
                        event
                    )
                },
                debug: config.debug
            )

            continuation.onTermination = { @Sendable _ in
                handler.cancel()
            }

            conn.stateUpdateHandler = { state in
                log(
                    "Streaming connection state: \(state)"
                )

                switch state {
                case .ready:
                    handler.send(
                        wire
                    )

                case .failed(let error):
                    continuation.finish(
                        throwing: ServerError.connectionFailed(
                            error.localizedDescription
                        )
                    )

                    handler.cancel()

                default:
                    break
                }
            }

            conn.start(
                queue: DispatchQueue(
                    label: "http-client-stream-\(UUID().uuidString)"
                )
            )

            Task {
                try? await Task.sleep(
                    nanoseconds: timeoutNanoseconds
                )

                continuation.finish(
                    throwing: ServerError.connectionFailed(
                        "Request timed out"
                    )
                )

                handler.cancel()
            }
        }
    }

    public func stream<Input, Output>(
        _ endpoint: Endpoint<Input, Output>,
        headers: [String: String] = [:],
        body: String? = nil,
        auth: RequestAuth = .none
    ) throws -> AsyncThrowingStream<HTTPClientStreamEvent, Error> {
        try stream(
            method: endpoint.method,
            path: endpoint.path,
            headers: headers,
            body: body,
            auth: auth
        )
    }

    public func send<Input, Output>(
        _ endpoint: Endpoint<Input, Output>,
        headers: [String: String] = [:],
        body: String? = nil,
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        try await send(
            method: endpoint.method,
            path: endpoint.path,
            headers: headers,
            body: body,
            auth: auth
        )
    }
    
    // MARK: - Convenience Methods
    
    public func get(
        _ path: String,
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        try await send(method: .get, path: path, auth: auth)
    }
    
    public func post(
        _ path: String,
        body: String? = nil,
        headers: [String: String] = [:],
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        try await send(method: .post, path: path, headers: headers, body: body, auth: auth)
    }
    
    public func put(
        _ path: String,
        body: String? = nil,
        headers: [String: String] = [:],
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        try await send(method: .put, path: path, headers: headers, body: body, auth: auth)
    }
    
    public func delete(
        _ path: String,
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        try await send(method: .delete, path: path, auth: auth)
    }
    
    public func patch(
        _ path: String,
        body: String? = nil,
        headers: [String: String] = [:],
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        try await send(method: .patch, path: path, headers: headers, body: body, auth: auth)
    }

    public func query(
        _ path: String,
        body: String,
        contentType: String,
        headers: [String: String] = [:],
        auth: RequestAuth = .none
    ) async throws -> HTTPResponse {
        var headers = headers

        let existingContentTypeKeys = headers.keys.filter {
            $0.caseInsensitiveCompare(
                "Content-Type"
            ) == .orderedSame
        }

        for key in existingContentTypeKeys {
            headers.removeValue(
                forKey: key
            )
        }

        headers["Content-Type"] = contentType

        return try await send(
            method: .query,
            path: path,
            headers: headers,
            body: body,
            auth: auth
        )
    }
}

extension HTTPClient {
    /// One outbound call made through `send`. The path drops its query (it may
    /// carry tokens).
    public struct Call: Sendable, Hashable {
        public let method: String
        public let url: String
        public let host: String
        public let status: Int?
        public let failure: String?
        public let duration: Duration
    }

    /// Installs a process-wide observer for outbound calls (nil removes it).
    public static func observe(
        _ observer: (@Sendable (Call) -> Void)?
    ) {
        observerStorage.withLock {
            $0 = observer.map(Observer.init(call:))
        }
    }

    /// The observer inside a struct: a bare function value in the lock's
    /// generic state is reabstracted on every `withLock` (inout writeback),
    /// gaining two thunks per call until the stack runs out (2026-12-05,
    /// watcher SIGBUS every ~2,000 calls).
    private struct Observer: Sendable {
        let call: @Sendable (Call) -> Void
    }

    private static let observerStorage = OSAllocatedUnfairLock<Observer?>(
        initialState: nil
    )

    fileprivate static func report(
        method: HTTPMethod,
        path: String,
        status: Int?,
        failure: String?,
        started: ContinuousClock.Instant,
        config: HTTPClientConfig
    ) {
        guard let observer = observerStorage.withLock({ $0 })?.call else {
            return
        }

        let bare = path.split(
            separator: "?",
            maxSplits: 1,
            omittingEmptySubsequences: false
        )
        .first
        .map(String.init) ?? path

        observer(
            Call(
                method: method.rawValue,
                url: "\(config.host):\(config.port)\(bare)",
                host: config.host,
                status: status,
                failure: failure,
                duration: ContinuousClock.now - started
            )
        )
    }
}


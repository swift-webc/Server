import Foundation
import Network
import HTTP
import Loggers

final class ServerConnectionHandler: @unchecked Sendable {
    private enum ReadPhase: Sendable, Equatable {
        case idle
        case headers
        case content
    }

    private let connection: NWConnection
    private let peer: String
    private let router: Router
    private let config: ServerConfig
    private let statusRegistry: HTTPStatusRegistry
    private let bufferBudget: ServerBufferBudget
    private let queue: DispatchQueue

    /// Received bytes not yet consumed: a head being read, content being read, or
    /// pipelined requests after the current one.
    private var buffer = Data()
    private var requestTail: Task<Void, Never>?

    /// The head of the request whose content is being read.
    private var head: HTTPRequest.Head?
    private var chunkedDecoder: HTTPChunkedBody.Decoder?

    /// Budget bytes held for the request being read; handed to its operation once complete.
    private var reservedBytes = 0

    private let activityCallback: HTTPActivityCallback?
    private let id: UUID
    private let onTermination: @Sendable (UUID) -> Void

    private var pendingOperations = 0
    private var readPhase: ReadPhase = .idle
    private var timeoutGeneration = 0
    private var timeoutTask: Task<Void, Never>?
    private var closing = false
    private var draining = false
    private var didTerminate = false
    private var continueSent = false
    
    init(
        id: UUID,
        connection: NWConnection,
        router: Router,
        config: ServerConfig,
        statusRegistry: HTTPStatusRegistry,
        bufferBudget: ServerBufferBudget,
        onTermination: @escaping @Sendable (UUID) -> Void,
        activityCallback: HTTPActivityCallback? = nil
    ) {
        let queue = DispatchQueue(
            label: "server.connection.\(UUID().uuidString)"
        )

        self.id = id
        self.connection = connection
        self.peer = Self.peerAddress(
            connection.endpoint
        )
        self.router = router
        self.config = config
        self.statusRegistry = statusRegistry
        self.bufferBudget = bufferBudget
        self.onTermination = onTermination
        self.activityCallback = activityCallback
        self.queue = queue

        connection.stateUpdateHandler = { [weak self] state in
            guard let self else {
                return
            }

            switch state {
            case .ready:
                self.armIdleTimeoutIfPossible()

            case .failed(_),
                 .cancelled:
                self.finish()

            default:
                break
            }
        }

        connection.start(
            queue: queue
        )

        startReceiveLoop()
    }

    func pendingOperationCount() async -> Int {
        await withCheckedContinuation { continuation in
            queue.async { [weak self] in
                continuation.resume(
                    returning: self?.pendingOperations ?? 0
                )
            }
        }
    }

    private func startReceiveLoop() {
        guard !closing,
              pendingOperations == 0
        else {
            return
        }
        connection.receive(
            minimumIncompleteLength: 1,
            maximumLength: 65536
        ) { [weak self] data, _, isComplete, error in
            guard let self,
                  !self.closing
            else {
                return
            }

            if let error {
                self.log(
                    "Receive error: \(error)",
                    level: .error
                )

                self.connection.cancel()
                return
            }

            if let data,
               !data.isEmpty {
                if self.buffer.isEmpty,
                   self.readPhase == .idle {
                    self.beginHeadersIfNeeded()
                }

                self.buffer.append(
                    data
                )

                guard self.processBuffer() else {
                    return
                }
            }

            if isComplete {
                self.closing = true

                self.cancelTimeout()

                self.enqueueRequest { [weak self] in
                    self?.connection.cancel()
                }

                return
            }

            self.startReceiveLoop()
        }
    }

    /// Reads as much of the current request as the buffer holds. Returns true to keep
    /// receiving, false once a request has been dispatched or the connection is closing.
    private func processBuffer() -> Bool {
        log(
            "processBuffer called, buffer size: \(buffer.count)",
            level: .debug
        )

        do {
            if head == nil {
                guard try readHead() else {
                    return !closing
                }
            }

            guard let head,
                  let bodyData = try readContent(
                    for: head
                  )
            else {
                return !closing
            }

            self.head = nil
            chunkedDecoder = nil
            continueSent = false

            let reservation = reservedBytes
            reservedBytes = 0

            dispatch(
                HTTPRequest(
                    head: head,
                    bodyData: bodyData
                )
                .resolvingClient(
                    peer: peer,
                    trustedProxies: config.trustedProxies
                ),
                reservation: reservation
            )
        } catch {
            log(
                "Invalid request rejected: \(error.localizedDescription)",
                level: .debug
            )

            rejectRequest(
                requestErrorResponse(
                    for: error
                )
            )

            return false
        }

        guard !closing else {
            return false
        }

        finishReadPhase()

        return false
    }

    /// Parses and validates the head once its blank line has arrived, then reserves
    /// budget for declared content. Returns false while the head is incomplete or when
    /// the request was rejected.
    private func readHead() throws -> Bool {
        let maximumHeaderBytes =
            config.requestPolicies.headers.maximumHeaderBytes

        guard let range = HTTPRequest.Parser.headRange(
            in: buffer
        ) else {
            // One leading CRLF may precede the head; beyond that, an unterminated
            // head over the limit is refused without waiting for more.
            guard buffer.count <= maximumHeaderBytes + 2 else {
                throw HTTPParsingError.headerSectionTooLarge(
                    maximumBytes: maximumHeaderBytes
                )
            }

            if !buffer.isEmpty {
                beginHeadersIfNeeded()
            }

            return false
        }

        let policies = config.requestPolicies

        let parsed = try HTTPRequest.Parser(
            maximumHeaderBytes: policies.headers.maximumHeaderBytes,
            maximumHeaderLineBytes: policies.headers.maximumHeaderLineBytes,
            maximumHeaderCount: policies.headers.maximumHeaderCount
        )
        .parseHead(
            buffer[range]
        )

        let head = try HTTPRequest.Validator(
            policies: policies
        )
        .validateHead(
            parsed
        )

        buffer.removeSubrange(
            buffer.startIndex..<range.upperBound
        )

        switch head.framing {
        case .none:
            break

        case .contentLength(let length):
            try reserve(
                upTo: length
            )

        case .chunked:
            chunkedDecoder = HTTPChunkedBody.Decoder(
                maximumDecodedBytes: policies.content.maximumBytes,
                trailerPolicy: policies.headers
            )
        }

        self.head = head

        log(
            "Request head \(head.method.rawValue) \(head.requestTarget.raw), framing \(head.framing)",
            level: .debug
        )

        return true
    }

    /// The request's content once complete, or nil while it is still arriving.
    private func readContent(
        for head: HTTPRequest.Head
    ) throws -> Data? {
        switch head.framing {
        case .none:
            return Data()

        case .contentLength(let length):
            guard buffer.count >= length else {
                awaitContent(
                    head
                )

                return nil
            }

            let end = buffer.startIndex + length

            let content = buffer.subdata(
                in: buffer.startIndex..<end
            )

            buffer.removeSubrange(
                buffer.startIndex..<end
            )

            return content

        case .chunked:
            guard var decoder = chunkedDecoder else {
                throw HTTPParsingError.incompleteChunkedBody
            }

            let progress = try decoder.receive(
                buffer
            )

            buffer = Data()

            try reserve(
                upTo: decoder.retainedByteCount
            )

            switch progress {
            case .incomplete:
                chunkedDecoder = decoder

                awaitContent(
                    head
                )

                return nil

            case .complete(let output):
                // Bytes after the last chunk belong to the next request.
                buffer = output.remainder

                return output.body
            }
        }
    }

    private func awaitContent(
        _ head: HTTPRequest.Head
    ) {
        if head.expectsContinue {
            sendContinue()
        }

        beginContentIfNeeded()
    }

    /// Grows this request's reservation to `bytes`.
    private func reserve(
        upTo bytes: Int
    ) throws {
        guard bytes > reservedBytes else {
            return
        }

        guard bufferBudget.reserve(
            bytes - reservedBytes
        ) else {
            throw ServerBufferBudgetExceeded()
        }

        reservedBytes = bytes
    }

    private func releaseReservation() {
        bufferBudget.release(
            reservedBytes
        )

        reservedBytes = 0
    }

    /// Answers a request that cannot be read further and closes after the answer.
    private func rejectRequest(
        _ response: HTTPResponse
    ) {
        head = nil
        chunkedDecoder = nil

        releaseReservation()

        buffer.removeAll(
            keepingCapacity: false
        )

        enqueueResponse(
            response,
            closeAfterSend: true
        )
    }

    private func enqueueRequest(
        _ operation: @escaping @Sendable () async -> Void
    ) {
        pendingOperations += 1

        if readPhase == .idle {
            cancelTimeout()
        }

        let previous =
            requestTail

        let next = Task { [previous, weak self] in
            if let previous {
                await previous.value
            }

            await operation()

            guard let self else {
                return
            }

            self.queue.async { [weak self] in
                self?.completeOperation()
            }
        }

        requestTail = next
    }

    private func enqueueResponse(
        _ response: HTTPResponse,
        closeAfterSend: Bool = false
    ) {
        if closeAfterSend {
            closing = true

            cancelTimeout()
        }

        enqueueRequest { [weak self] in
            guard let self else {
                return
            }

            await self.sendHTTPResponse(
                response,
                closeAfterSend: closeAfterSend
            )
        }
    }

    private func prepareToClose() async {
        await withCheckedContinuation {
            (
                continuation: CheckedContinuation<Void, Never>
            ) in

            queue.async { [weak self] in
                if let self {
                    self.closing = true
                    self.cancelTimeout()
                }

                continuation.resume()
            }
        }
    }

    /// Sends `100 Continue` once per request when the client waits for it before the
    /// content. Only called while no response is in flight (content is read only with
    /// no operation pending), so the interim response cannot interleave.
    private func sendContinue() {
        guard !continueSent,
              !closing
        else {
            return
        }

        continueSent = true

        connection.send(
            content: Data(
                "HTTP/1.1 100 Continue\r\n\r\n".utf8
            ),
            completion: .idempotent
        )
    }

    /// Routes a complete request and sends its response in order. `reservation` budget
    /// bytes are released once the response has been handed to the connection.
    private func dispatch(
        _ request: HTTPRequest,
        reservation: Int
    ) {
        let callback = activityCallback
        let budget = bufferBudget

        enqueueRequest { [request, callback, budget, weak self] in
            defer {
                budget.release(
                    reservation
                )
            }

            guard let self else {
                return
            }

            let startedAt =
                Date()

            let execution =
                await ServerRouteExecution.observe(
                    router: self.router,
                    request: request,
                    timeout: self.config.timeouts.execution
                )

            let result: RouteResult
            let closeAfterSend: Bool

            switch execution {
            case .completed(
                let completed
            ):
                result = completed
                closeAfterSend = !request.keepAlive

                if closeAfterSend {
                    await self.prepareToClose()
                }

            case .timedOut:
                self.log(
                    "Route execution deadline reached",
                    level: .debug
                )

                result = RouteResult(
                    response: HTTPResponse(
                        status: .serviceUnavailable,
                        body: "Service Unavailable"
                    ),
                    pattern: nil,
                    method: request.method,
                    synthetic: false
                )

                closeAfterSend = true

                await self.prepareToClose()
            }

            let response =
                result.response

            let finishedAt =
                Date()

            if let callback {
                let event = HTTPActivityEvent(
                    serviceName: self.config.name,
                    timestamp: finishedAt,
                    method: request.method,
                    path: request.path.raw,
                    status: response.status,
                    clientDescription: String(
                        describing: self.connection.endpoint
                    ),
                    requestId: request.header(
                        "X-Request-Id"
                    ),
                    userAgent: request.header(
                        "User-Agent"
                    ),
                    duration: finishedAt.timeIntervalSince(
                        startedAt
                    ),
                    routePattern: result.pattern,
                    responseBytes: response.bodyData.count,
                    failure: response.failure
                )

                callback(
                    event
                )
            }

            let draining =
                await self.isDraining()

            await self.sendHTTPResponse(
                response,
                closeAfterSend: closeAfterSend || draining,
                method: request.method,
                version: request.version,
                keepAlive: request.keepAlive
            )
        }
    }

    private func requestErrorResponse(
        for error: Error
    ) -> HTTPResponse {
        if error is ServerBufferBudgetExceeded {
            return HTTPResponse(
                status: .serviceUnavailable,
                headers: [
                    "Retry-After": "1",
                ],
                body: "Service Unavailable"
            )
        }

        if let validationError = error as? HTTPValidationError {
            switch validationError {
            case .unsupportedExpectation:
                return HTTPResponse(
                    status: .expectationFailed,
                    body: "Expectation Failed"
                )

            case .unsupportedMethod:
                return HTTPResponse(
                    status: .notImplemented,
                    body: "Not Implemented"
                )

            case .unsupportedHTTPVersion:
                return HTTPResponse(
                    status: .httpVersionNotSupported,
                    body: "HTTP Version Not Supported"
                )

            case .requestTargetTooLong:
                return HTTPResponse(
                    status: .uriTooLong,
                    body: "URI Too Long"
                )

            case .contentLengthTooLarge,
                 .contentTooLarge:
                return HTTPResponse(
                    status: .contentTooLarge,
                    body: "Content Too Large"
                )

            default:
                return .badRequest(
                    body: "Bad Request"
                )
            }
        }

        if let parsingError = error as? HTTPParsingError {
            switch parsingError {
            case .headerSectionTooLarge,
                 .headerLineTooLarge,
                 .tooManyHeaders,
                 .chunkTrailerSectionTooLarge,
                 .tooManyChunkTrailers:
                return HTTPResponse(
                    status: .requestHeaderFieldsTooLarge,
                    body: "Request Header Fields Too Large"
                )

            case .contentLengthTooLarge,
                 .contentTooLarge:
                return HTTPResponse(
                    status: .contentTooLarge,
                    body: "Content Too Large"
                )

            case .unsupportedTransferCoding:
                return HTTPResponse(
                    status: .notImplemented,
                    body: "Not Implemented"
                )

            default:
                return .badRequest(
                    body: "Bad Request"
                )
            }
        }

        return .badRequest(
            body: "Bad Request"
        )
    }

    private func beginHeadersIfNeeded() {
        guard !closing,
              readPhase == .idle
        else {
            return
        }

        readPhase = .headers

        armTimeout(
            .headers,
            after: config.timeouts.headers
        )
    }

    private func beginContentIfNeeded() {
        guard !closing,
              readPhase != .content
        else {
            return
        }

        readPhase = .content

        armTimeout(
            .content,
            after: config.timeouts.content
        )
    }

    private func finishReadPhase() {
        readPhase = .idle

        cancelTimeout()
        armIdleTimeoutIfPossible()
    }

    private func completeOperation() {
        guard pendingOperations > 0 else {
            return
        }

        pendingOperations -= 1

        guard pendingOperations == 0 else {
            return
        }

        requestTail = nil

        guard !closing else {
            connection.cancel()
            return
        }

        if !buffer.isEmpty {
            guard processBuffer() else {
                return
            }
        }

        armIdleTimeoutIfPossible()

        startReceiveLoop()
    }

    private func armIdleTimeoutIfPossible() {
        guard !closing,
              readPhase == .idle,
              buffer.isEmpty,
              pendingOperations == 0
        else {
            return
        }

        armTimeout(
            .idle,
            after: config.timeouts.idle
        )
    }

    private func armTimeout(
        _ phase: ReadPhase,
        after duration: Duration
    ) {
        cancelTimeout()

        timeoutGeneration &+= 1

        let generation =
            timeoutGeneration

        timeoutTask = Task { [weak self] in
            do {
                try await Task.sleep(
                    for: duration
                )
            } catch {
                return
            }

            guard !Task.isCancelled,
                  let self
            else {
                return
            }

            self.queue.async { [weak self] in
                guard let self,
                      !self.closing,
                      self.timeoutGeneration == generation,
                      self.readPhase == phase
                else {
                    return
                }

                self.handleTimeout(
                    phase
                )
            }
        }
    }

    private func cancelTimeout() {
        timeoutGeneration &+= 1

        timeoutTask?.cancel()
        timeoutTask = nil
    }

    private func handleTimeout(
        _ phase: ReadPhase
    ) {
        guard !closing else {
            return
        }

        cancelTimeout()

        switch phase {
        case .idle:
            closing = true

            log(
                "Idle connection timeout reached",
                level: .debug
            )

            connection.cancel()

        case .headers:
            closing = true
            readPhase = .idle

            buffer.removeAll(
                keepingCapacity: false
            )

            log(
                "Request header timeout reached",
                level: .debug
            )

            enqueueResponse(
                HTTPResponse(
                    status: .requestTimeout,
                    body: "Request Timeout"
                ),
                closeAfterSend: true
            )

        case .content:
            closing = true
            readPhase = .idle

            buffer.removeAll(
                keepingCapacity: false
            )

            head = nil
            chunkedDecoder = nil

            releaseReservation()

            log(
                "Request content timeout reached",
                level: .debug
            )

            enqueueResponse(
                HTTPResponse(
                    status: .requestTimeout,
                    body: "Request Timeout"
                ),
                closeAfterSend: true
            )
        }
    }

    private func sendHTTPResponse(
        _ response: HTTPResponse,
        closeAfterSend: Bool = false,
        method: HTTPMethod? = nil,
        version: String = HTTPConstants.httpVersion,
        keepAlive: Bool = true
    ) async {
        var response = response

        // RFC 9110 §6.6.1: an origin server with a clock sends Date.
        if response.headers.get(
            "Date"
        ) == nil {
            response.headers.set(
                "Date",
                HTTPDate.imfFixdate(
                    Date()
                )
            )
        }

        if closeAfterSend {
            response.headers.set(
                HTTPConstants.connectionHeader,
                "close"
            )
        } else if version == HTTPConstants.httpVersion10,
                  keepAlive {
            response.headers.set(
                HTTPConstants.connectionHeader,
                "keep-alive"
            )
        }

        let payload = HTTPResponseBuilder.buildData(
            response,
            for: method
        )

        log(
            "Sending HTTP response (\(payload.count) bytes)",
            level: .debug
        )

        let sendTimeout = config.timeouts.send

        await withCheckedContinuation {
            (
                continuation: CheckedContinuation<Void, Never>
            ) in

            let state = SendState()

            connection.send(
                content: payload,
                completion: .contentProcessed { [weak self] error in
                    guard !state.finished else {
                        return
                    }

                    state.finished = true

                    if let self {
                        if let error {
                            self.log(
                                "Send error: \(error)",
                                level: .error
                            )
                        } else {
                            self.log(
                                "Response sent successfully",
                                level: .debug
                            )
                        }

                        if closeAfterSend {
                            self.connection.cancel()
                        }
                    }

                    continuation.resume()
                }
            )

            queue.asyncAfter(
                deadline: .now() + Self.seconds(
                    sendTimeout
                )
            ) { [weak self] in
                guard !state.finished else {
                    return
                }

                state.finished = true

                if let self {
                    self.log(
                        "Send deadline reached; closing connection",
                        level: .debug
                    )

                    self.closing = true
                    self.cancelTimeout()
                    self.connection.cancel()
                }

                continuation.resume()
            }
        }
    }

    /// Mutated only on the connection queue (send completions and the deadline both run there).
    private final class SendState: @unchecked Sendable {
        var finished = false
    }

    private static func seconds(
        _ duration: Duration
    ) -> Double {
        let components = duration.components

        return Double(
            components.seconds
        ) + Double(
            components.attoseconds
        ) / 1e18
    }

    private static func peerAddress(
        _ endpoint: NWEndpoint
    ) -> String {
        guard case .hostPort(let host, _) = endpoint else {
            return "\(endpoint)"
        }

        switch host {
        case .ipv4(let address):
            return "\(address)"

        case .ipv6(let address):
            return "\(address)"

        case .name(let name, _):
            return name

        @unknown default:
            return "\(host)"
        }
    }

    /// Graceful stop: an idle connection closes now; a busy one finishes its current
    /// response, sent with `Connection: close`, and then closes.
    func closeWhenIdle() {
        queue.async { [weak self] in
            guard let self else {
                return
            }

            self.draining = true
            self.closing = true
            self.cancelTimeout()

            if self.pendingOperations == 0 {
                self.connection.cancel()
            }
        }
    }

    private func isDraining() async -> Bool {
        await withCheckedContinuation { continuation in
            queue.async { [weak self] in
                continuation.resume(
                    returning: self?.draining ?? true
                )
            }
        }
    }

    func cancel() {
        connection.cancel()
    }

    private func finish() {
        guard !didTerminate else {
            return
        }

        didTerminate = true
        closing = true

        cancelTimeout()

        head = nil
        chunkedDecoder = nil

        releaseReservation()

        onTermination(
            id
        )
    }
    
    private func log(
        _ message: @autoclosure () -> String,
        level: LogLevel
    ) {
        guard level.rawValue >= config.logLevel.rawValue else {
            return
        }

        print(
            "[\(connection.endpoint)] \(message())"
        )
    }
}

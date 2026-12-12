import Foundation
import Network
import HTTP
import Loggers
import os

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
    private let admission: ServerAdmissionControl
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

    /// The client the request being read is accounted to (`ServerClientKey` of the
    /// address resolved from validated headers through trusted proxies).
    private var budgetClient: String

    /// When the connection became idle (no request being read or answered), for
    /// eviction under load; nil while busy. Read by the engine from its own context.
    private let idleState = OSAllocatedUnfairLock<ContinuousClock.Instant?>(
        initialState: nil
    )

    private let events: ServerEventCallback?
    private let logger: StandardLogger?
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

    /// What the current head's request line said, once parsed, so a refusal after
    /// parsing can name the method and target.
    private var parsedRequestLine: HTTPGrammar.RequestLine.Output?

    /// The current head's fields once they passed validation: only these may name the
    /// client through forwarding headers. A refusal before that names the socket peer,
    /// so a header value that was refused for its bytes never reaches an event.
    private var parsedHeaders: HTTPHeaders?

    init(
        id: UUID,
        connection: NWConnection,
        router: Router,
        config: ServerConfig,
        statusRegistry: HTTPStatusRegistry,
        bufferBudget: ServerBufferBudget,
        admission: ServerAdmissionControl,
        onTermination: @escaping @Sendable (UUID) -> Void,
        events: ServerEventCallback? = nil,
        logger: StandardLogger? = nil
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
        self.admission = admission
        self.budgetClient = ServerClientKey.of(
            Self.peerAddress(
                connection.endpoint
            )
        )
        self.onTermination = onTermination
        self.events = events
        self.logger = logger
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

    /// When the connection became idle, or nil while it reads or answers a request.
    var idleSince: ContinuousClock.Instant? {
        idleState.withLock {
            $0
        }
    }

    private func markBusy() {
        idleState.withLock {
            $0 = nil
        }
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
                self.emitConnection(
                    .receiveFailed(
                        "\(error)"
                    )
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
            parsedRequestLine = nil
            parsedHeaders = nil

            let reservation = Reservation(
                bytes: reservedBytes,
                client: budgetClient
            )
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
            refuse(
                error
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

        parsedRequestLine = parsed.requestLine

        let head = try HTTPRequest.Validator(
            policies: policies
        )
        .validateHead(
            parsed
        )

        let headers = HTTPHeaders(
            parsed.headerFields.map {
                (
                    $0.name,
                    $0.value.trimmingCharacters(
                        in: .whitespaces
                    )
                )
            }
        )

        parsedHeaders = headers

        budgetClient = ServerClientKey.of(
            config.trustedProxies.resolveClient(
                peer: peer,
                headers: headers
            )
        )

        if let overloaded = admission.refusal() {
            throw overloaded
        }

        buffer.removeSubrange(
            buffer.startIndex..<range.upperBound
        )

        switch head.framing {
        case .none,
             .contentLength:
            // Content-length bytes are reserved as they arrive (`readContent`),
            // never for what the head only declares.
            break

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
            try reserve(
                upTo: min(
                    buffer.count,
                    length
                )
            )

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

            // Own the decoder while it mutates: with the stored copy still holding its
            // storage, every append copied the whole body received so far.
            chunkedDecoder = nil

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

    /// Grows this request's reservation to `bytes`, within the total budget and the
    /// client's share of it at the current load level.
    private func reserve(
        upTo bytes: Int
    ) throws {
        guard bytes > reservedBytes else {
            return
        }

        guard bufferBudget.reserve(
            bytes - reservedBytes,
            client: budgetClient,
            share: admission.share
        ) else {
            throw ServerBufferBudgetExceeded()
        }

        reservedBytes = bytes
    }

    private func releaseReservation() {
        bufferBudget.release(
            reservedBytes,
            client: budgetClient
        )

        reservedBytes = 0
    }

    /// Answers a request that cannot be read further and closes after the answer.
    private func rejectRequest(
        _ response: HTTPResponse
    ) {
        head = nil
        chunkedDecoder = nil
        parsedRequestLine = nil
        parsedHeaders = nil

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

        markBusy()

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

    /// Budget bytes a dispatched request holds, and the client they count against.
    private struct Reservation: Sendable {
        let bytes: Int
        let client: String
    }

    /// Routes a complete request and sends its response in order. The reservation is
    /// released once the response has been handed to the connection, or, when the
    /// route outlived its deadline, once the route itself returns: an abandoned route
    /// still holds its request.
    private func dispatch(
        _ request: HTTPRequest,
        reservation: Reservation
    ) {
        let callback = events
        let budget = bufferBudget
        let admission = admission

        enqueueRequest { [request, callback, budget, admission, weak self] in
            let release: @Sendable () -> Void = {
                budget.release(
                    reservation.bytes,
                    client: reservation.client
                )
            }

            var abandoned = false

            defer {
                if !abandoned {
                    release()
                }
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
                    timeout: self.config.timeouts.execution,
                    onAbandoned: {
                        admission.routeAbandoned()
                    },
                    onAbandonedFinish: {
                        admission.abandonedRouteFinished()
                        release()
                    }
                )

            if case .timedOut(abandoned: true) = execution {
                abandoned = true
            }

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
                    clientDescription: request.clientIP
                        ?? self.peer,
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
                    .request(
                        event
                    )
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

    /// Answers a request the handler cannot route, records the refusal, and closes.
    private func refuse(
        _ error: Error
    ) {
        let (status, reason) = Self.refusal(
            for: error
        )

        var headers: [String: String] = [:]

        if reason == .bufferBudget || reason == .overloaded {
            headers["Retry-After"] = "1"
        }

        emitRefusal(
            status: status,
            reason: reason,
            detail: Self.refusalDetail(
                for: error
            )
        )

        rejectRequest(
            HTTPResponse(
                status: status,
                headers: headers,
                body: status.reason
            )
        )
    }

    private func emitRefusal(
        status: HTTPStatus,
        reason: ServerRefusal.Reason,
        detail: String
    ) {
        log(
            "Refused \(status.code) \(reason.rawValue): \(detail)",
            level: .debug
        )

        guard let events else {
            return
        }

        let client = config.trustedProxies.resolveClient(
            peer: peer,
            headers: parsedHeaders ?? HTTPHeaders()
        )

        events(
            .refusal(
                ServerRefusal(
                    serviceName: config.serviceName,
                    timestamp: Date(),
                    status: status,
                    reason: reason,
                    method: parsedRequestLine?.method,
                    target: parsedRequestLine.map {
                        String(
                            $0.requestTarget.raw.prefix(
                                256
                            )
                        )
                    },
                    client: client,
                    detail: detail
                )
            )
        )
    }

    private func emitConnection(
        _ kind: ServerConnectionEvent.Kind
    ) {
        log(
            "Connection event: \(kind)",
            level: .debug
        )

        events?(
            .connection(
                ServerConnectionEvent(
                    serviceName: config.serviceName,
                    timestamp: Date(),
                    kind: kind,
                    client: config.trustedProxies.resolveClient(
                        peer: peer,
                        headers: parsedHeaders ?? HTTPHeaders()
                    )
                )
            )
        )
    }

    private static func refusal(
        for error: Error
    ) -> (HTTPStatus, ServerRefusal.Reason) {
        if error is ServerBufferBudgetExceeded {
            return (
                .serviceUnavailable,
                .bufferBudget
            )
        }

        if error is ServerOverloaded {
            return (
                .serviceUnavailable,
                .overloaded
            )
        }

        if let validationError = error as? HTTPValidationError {
            switch validationError {
            case .unsupportedExpectation:
                return (.expectationFailed, .expectation)

            case .unsupportedMethod:
                return (.notImplemented, .method)

            case .unsupportedHTTPVersion:
                return (.httpVersionNotSupported, .version)

            case .requestTargetTooLong:
                return (.uriTooLong, .target)

            case .invalidRequestTarget,
                 .ambiguousRequestTarget:
                return (.badRequest, .target)

            case .contentLengthTooLarge,
                 .contentTooLarge:
                return (.contentTooLarge, .contentTooLarge)

            case .invalidContentLength:
                return (.badRequest, .framing)

            case .invalidHeaderName,
                 .invalidHeaderValue,
                 .duplicateHeader,
                 .forbiddenHeader,
                 .missingContentType,
                 .missingHost:
                return (.badRequest, .header)

            case .invalidStatusCode:
                return (.badRequest, .other)
            }
        }

        if let parsingError = error as? HTTPParsingError {
            switch parsingError {
            case .headerSectionTooLarge,
                 .headerLineTooLarge,
                 .tooManyHeaders,
                 .chunkTrailerSectionTooLarge,
                 .tooManyChunkTrailers:
                return (.requestHeaderFieldsTooLarge, .headerTooLarge)

            case .contentLengthTooLarge,
                 .contentTooLarge:
                return (.contentTooLarge, .contentTooLarge)

            case .unsupportedTransferCoding:
                return (.notImplemented, .unsupportedCoding)

            case .invalidContentLength,
                 .conflictingContentLength,
                 .ambiguousMessageFraming,
                 .invalidTransferEncoding,
                 .unexpectedContent,
                 .invalidChunkSize,
                 .invalidChunkTerminator,
                 .incompleteChunkedBody:
                return (.badRequest, .framing)

            case .invalidRequestLine,
                 .invalidStatusLine,
                 .malformedHeaders,
                 .incompleteRequest,
                 .incompleteResponse:
                return (.badRequest, .grammar)
            }
        }

        return (
            .badRequest,
            .other
        )
    }

    /// What was wrong, without header values: a rejected `Authorization` or cookie
    /// value must not reach a log file.
    private static func refusalDetail(
        for error: Error
    ) -> String {
        let detail: String

        switch error {
        case HTTPValidationError.invalidHeaderValue(let name, _):
            detail = "Invalid value for header \(name)"

        case is ServerBufferBudgetExceeded:
            detail = "Request content does not fit the shared buffer budget or this client's share"

        case let overloaded as ServerOverloaded:
            detail = overloaded.detail

        default:
            detail = error.localizedDescription
        }

        return String(
            detail.prefix(
                300
            )
        )
    }

    private func beginHeadersIfNeeded() {
        guard !closing,
              readPhase == .idle
        else {
            return
        }

        readPhase = .headers

        markBusy()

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

        idleState.withLock {
            $0 = $0 ?? .now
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

            emitRefusal(
                status: .requestTimeout,
                reason: .headerTimeout,
                detail: "Request head not complete within \(config.timeouts.headers)"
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

            emitRefusal(
                status: .requestTimeout,
                reason: .contentTimeout,
                detail: "Request content not complete within \(config.timeouts.content)"
            )

            parsedRequestLine = nil
            parsedHeaders = nil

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
                            self.emitConnection(
                                .sendFailed(
                                    "\(error)"
                                )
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
                    self.emitConnection(
                        .sendDeadline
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

        markBusy()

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
        guard level.rawValue >= config.logLevel.rawValue,
              let logger
        else {
            return
        }

        let line = "[\(peer)] \(message())"

        Task {
            await logger.log(
                line,
                level: level
            )
        }
    }
}

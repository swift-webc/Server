import Foundation
import HTTP

/// Repeat protection for submissions (`Idempotency-Key`, the IETF
/// httpapi draft's header). A client sends one key per submission and the
/// same key on every retry of it:
///
/// - the first request with a key runs;
/// - a repeat while it runs waits for it, then gets its answer;
/// - a repeat after it succeeded gets the stored answer, marked
///   `Idempotent-Replayed: true`, instead of running again.
///
/// Only successful (2xx) answers are kept. A failure means nothing happened
/// or the client must change something first (a refreshed captcha, a fixed
/// field), so a retry with the same key runs again. The body is not
/// compared: a client may build it again per attempt (a fresh timestamp or
/// token) for the same submission.
///
/// Requests without the header, and safe methods (GET, HEAD, OPTIONS,
/// QUERY, TRACE), pass through
/// untouched; a malformed key is refused (400). Keys are scoped to method
/// and path and live in memory for `retention` (24 h by default), at most
/// `capacity` of them, so a restart forgets them. Browsers can only send the
/// header when CORS allows it (`allowedHeaders`); list this middleware
/// after CORS so preflights never reach it and replays get CORS headers.
public struct IdempotencyMiddleware: Middleware {
    public static let header = "Idempotency-Key"
    public static let replayedHeader = "Idempotent-Replayed"

    public let name = "idempotency"
    private let store: IdempotencyStore

    public init(
        retention: Duration = .seconds(86_400),
        capacity: Int = 10_000,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }
    ) {
        self.store = IdempotencyStore(
            retention: retention,
            capacity: max(1, capacity),
            now: now
        )
    }

    public func handle(
        _ request: HTTPRequest,
        _ router: Router,
        next: @Sendable (HTTPRequest, Router) async -> HTTPResponse
    ) async -> HTTPResponse {
        switch request.method {
        case .get, .head, .options, .query, .trace:
            return await next(request, router)
        default:
            break
        }

        guard let raw = request.header(Self.header) else {
            return await next(request, router)
        }

        guard let key = Self.key(raw) else {
            return HTTPResponse(
                status: .badRequest,
                headers: [
                    "Content-Type": "application/json"
                ],
                body: #"{"success":false,"status":"invalid_idempotency_key","message":"Invalid Idempotency-Key header."}"#
            )
        }

        let scoped = "\(request.method.rawValue) \(request.path.description) \(key)"

        while true {
            switch await store.begin(scoped) {
            case .run:
                let response = await next(request, router)
                await store.finish(
                    scoped,
                    keeping: response.status.family == .success ? response : nil
                )
                return response

            case .replay(var response):
                response.headers.set(Self.replayedHeader, "true")
                return response

            case .retry:
                continue
            }
        }
    }

    /// 1–128 characters of letters, digits, `-` and `_` (a UUID fits),
    /// optionally quoted as the draft's structured-field string.
    static func key(_ raw: String) -> String? {
        var value = raw.trimmingCharacters(in: .whitespaces)
        if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") {
            value = String(value.dropFirst().dropLast())
        }
        guard (1...128).contains(value.utf8.count) else {
            return nil
        }
        let allowed = value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39)      // 0-9
                || (byte >= 0x41 && byte <= 0x5A)   // A-Z
                || (byte >= 0x61 && byte <= 0x7A)   // a-z
                || byte == 0x2D || byte == 0x5F     // - _
        }
        return allowed ? value : nil
    }
}

/// The keys `IdempotencyMiddleware` has seen: running ones with the
/// requests waiting on them, finished ones with their stored answer.
actor IdempotencyStore {
    enum Begin: Sendable {
        case run
        case replay(HTTPResponse)
        /// The running request failed; try to run again.
        case retry
    }

    private enum Entry {
        case running([CheckedContinuation<Begin, Never>])
        case done(HTTPResponse, expires: ContinuousClock.Instant)
    }

    private let retention: Duration
    private let capacity: Int
    private let now: @Sendable () -> ContinuousClock.Instant

    private var entries: [String: Entry] = [:]
    /// Finished keys oldest first; with one retention for all, also in
    /// order of expiry. Stale pairs (a key finished again) are skipped.
    private var finished: [(key: String, expires: ContinuousClock.Instant)] = []
    private var finishedCount = 0

    init(
        retention: Duration,
        capacity: Int,
        now: @escaping @Sendable () -> ContinuousClock.Instant
    ) {
        self.retention = retention
        self.capacity = capacity
        self.now = now
    }

    func begin(_ key: String) async -> Begin {
        prune()

        switch entries[key] {
        case nil:
            entries[key] = .running([])
            return .run

        case .done(let response, _):
            return .replay(response)

        case .running:
            return await withCheckedContinuation { continuation in
                if case .running(let waiters) = entries[key] {
                    entries[key] = .running(waiters + [continuation])
                } else {
                    continuation.resume(returning: .retry)
                }
            }
        }
    }

    func finish(_ key: String, keeping response: HTTPResponse?) {
        guard case .running(let waiters) = entries[key] else {
            return
        }

        if let response {
            let expires = now().advanced(by: retention)
            entries[key] = .done(response, expires: expires)
            finished.append((key, expires))
            finishedCount += 1
            waiters.forEach { $0.resume(returning: .replay(response)) }
        } else {
            entries[key] = nil
            waiters.forEach { $0.resume(returning: .retry) }
        }

        prune()
    }

    /// Drops expired answers, then the oldest beyond `capacity`.
    private func prune() {
        let current = now()
        var dropped = 0

        for (key, expires) in finished {
            guard finishedCount > 0 else { break }
            let isCurrent: Bool
            if case .done(_, let stored) = entries[key], stored == expires {
                isCurrent = true
            } else {
                isCurrent = false
            }
            if isCurrent {
                guard expires <= current || finishedCount > capacity else { break }
                entries[key] = nil
                finishedCount -= 1
            }
            dropped += 1
        }

        if dropped > 0 {
            finished.removeFirst(dropped)
        }
    }
}

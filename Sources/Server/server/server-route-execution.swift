import HTTP
import os

enum ServerRouteExecution {
    enum Outcome: Sendable {
        case completed(
            RouteResult
        )

        /// The deadline passed first. `abandoned`: the route is still running (its
        /// cancellation is cooperative) and `onAbandonedFinish` runs when it returns.
        case timedOut(
            abandoned: Bool
        )
    }

    private enum RouteState: Sendable {
        case running
        case completed
        case abandoned
    }

    /// Runs the route, answering `.timedOut` when `timeout` passes first.
    ///
    /// A route that outlives its deadline keeps running until it returns. It is not
    /// forgotten: `onAbandoned` runs when it is left behind, `onAbandonedFinish` when
    /// it finally returns, so the caller can keep its request content reserved and
    /// count it against `ServerLimits.maximumAbandonedRoutes` until then.
    static func observe(
        router: Router,
        request: HTTPRequest,
        timeout: Duration?,
        onAbandoned: @escaping @Sendable () -> Void = {},
        onAbandonedFinish: @escaping @Sendable () -> Void = {}
    ) async -> Outcome {
        guard let timeout else {
            return .completed(
                await router.observed(
                    request
                )
            )
        }

        let pair =
            AsyncStream<Outcome>.makeStream(
                bufferingPolicy: .bufferingOldest(
                    1
                )
            )

        let stream =
            pair.stream

        let continuation =
            pair.continuation

        let state = OSAllocatedUnfairLock(
            initialState: RouteState.running
        )

        let routeTask = Task {
            let result =
                await router.observed(
                    request
                )

            let wasAbandoned = state.withLock { state -> Bool in
                if state == .abandoned {
                    return true
                }

                state = .completed
                return false
            }

            if wasAbandoned {
                onAbandonedFinish()
            } else {
                continuation.yield(
                    .completed(
                        result
                    )
                )
            }
        }

        let timeoutTask = Task {
            do {
                try await Task.sleep(
                    for: timeout
                )
            } catch {
                return
            }

            continuation.yield(
                .timedOut(
                    abandoned: false
                )
            )
        }

        var iterator =
            stream.makeAsyncIterator()

        var outcome =
            await iterator.next()
            ?? .timedOut(
                abandoned: false
            )

        continuation.finish()

        if case .timedOut = outcome {
            // Still running: abandoned, counted under the lock, so the route's own
            // completion (which reads the state under the same lock) sees it.
            let abandoned = state.withLock { state -> Bool in
                guard state == .running else {
                    return false
                }

                state = .abandoned
                onAbandoned()
                return true
            }

            outcome = .timedOut(
                abandoned: abandoned
            )
        }

        routeTask.cancel()
        timeoutTask.cancel()

        return outcome
    }
}

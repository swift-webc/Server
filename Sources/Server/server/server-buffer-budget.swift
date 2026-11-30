import Foundation
import os

/// Request content held in memory across all connections of one server.
///
/// A connection reserves bytes before buffering them (the declared `Content-Length`
/// up front, chunked content as it is decoded) and releases them once the request's
/// response has been sent or the connection ends.
final class ServerBufferBudget: Sendable {
    private struct State: Sendable {
        var reserved = 0
        var peak = 0
    }

    let maximumBytes: Int

    private let state = OSAllocatedUnfairLock(
        initialState: State()
    )

    init(
        maximumBytes: Int
    ) {
        self.maximumBytes = max(
            0,
            maximumBytes
        )
    }

    /// Reserves `bytes` if they fit; false leaves the budget unchanged.
    func reserve(
        _ bytes: Int
    ) -> Bool {
        guard bytes > 0 else {
            return true
        }

        return state.withLock { state in
            guard bytes <= maximumBytes - state.reserved else {
                return false
            }

            state.reserved += bytes
            state.peak = max(
                state.peak,
                state.reserved
            )

            return true
        }
    }

    func release(
        _ bytes: Int
    ) {
        guard bytes > 0 else {
            return
        }

        state.withLock { state in
            state.reserved = max(
                0,
                state.reserved - bytes
            )
        }
    }

    var reservedBytes: Int {
        state.withLock {
            $0.reserved
        }
    }

    /// The current reservation and the highest since the previous call; starts the
    /// next interval's peak at the current reservation.
    func takeGauge() -> ServerGauge {
        state.withLock { state in
            let gauge = ServerGauge(
                current: state.reserved,
                peak: state.peak,
                maximum: maximumBytes
            )

            state.peak = state.reserved

            return gauge
        }
    }
}

/// A request's content does not fit the server's remaining buffer budget.
struct ServerBufferBudgetExceeded: Error {}

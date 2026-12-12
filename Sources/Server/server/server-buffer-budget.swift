import Foundation
import os

/// Request content held in memory across all connections of one server, in total and
/// per client (`ServerClientKey`).
///
/// A connection reserves bytes as they arrive (content-length bytes as received,
/// chunked content as it is decoded), never for what a head only declares, and
/// releases them once the request's route has finished, or the connection ends.
/// A client may hold at most `maximumBytesPerClient`, scaled down under load
/// (`ServerAdmission`), so one client cannot take the whole budget.
final class ServerBufferBudget: Sendable {
    private struct State: Sendable {
        var reserved = 0
        var peak = 0
        var perClient: [String: Int] = [:]
    }

    let maximumBytes: Int
    let maximumBytesPerClient: Int

    private let state = OSAllocatedUnfairLock(
        initialState: State()
    )

    init(
        maximumBytes: Int,
        maximumBytesPerClient: Int? = nil
    ) {
        self.maximumBytes = max(
            0,
            maximumBytes
        )
        self.maximumBytesPerClient = max(
            0,
            maximumBytesPerClient ?? maximumBytes
        )
    }

    /// Reserves `bytes` for `client` if they fit both the total and the client's share
    /// (`maximumBytesPerClient × share`); false leaves the budget unchanged.
    func reserve(
        _ bytes: Int,
        client: String,
        share: Double = 1
    ) -> Bool {
        guard bytes > 0 else {
            return true
        }

        let clientLimit = Int(
            Double(maximumBytesPerClient) * min(1, max(0, share))
        )

        return state.withLock { state in
            let held = state.perClient[client] ?? 0

            guard bytes <= maximumBytes - state.reserved,
                  bytes <= clientLimit - held
            else {
                return false
            }

            state.reserved += bytes
            state.perClient[client] = held + bytes
            state.peak = max(
                state.peak,
                state.reserved
            )

            return true
        }
    }

    func release(
        _ bytes: Int,
        client: String
    ) {
        guard bytes > 0 else {
            return
        }

        state.withLock { state in
            state.reserved = max(
                0,
                state.reserved - bytes
            )

            let remaining = (state.perClient[client] ?? 0) - bytes

            if remaining > 0 {
                state.perClient[client] = remaining
            } else {
                state.perClient.removeValue(
                    forKey: client
                )
            }
        }
    }

    var reservedBytes: Int {
        state.withLock {
            $0.reserved
        }
    }

    func reservedBytes(
        client: String
    ) -> Int {
        state.withLock {
            $0.perClient[client] ?? 0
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

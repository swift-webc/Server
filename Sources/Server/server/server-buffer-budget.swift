import Foundation
import os

/// Request content held in memory across all connections of one server.
///
/// A connection reserves bytes before buffering them (the declared `Content-Length`
/// up front, chunked content as it is decoded) and releases them once the request's
/// response has been sent or the connection ends.
final class ServerBufferBudget: Sendable {
    let maximumBytes: Int

    private let reserved = OSAllocatedUnfairLock(
        initialState: 0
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

        return reserved.withLock { current in
            guard bytes <= maximumBytes - current else {
                return false
            }

            current += bytes

            return true
        }
    }

    func release(
        _ bytes: Int
    ) {
        guard bytes > 0 else {
            return
        }

        reserved.withLock { current in
            current = max(
                0,
                current - bytes
            )
        }
    }

    var reservedBytes: Int {
        reserved.withLock {
            $0
        }
    }
}

/// A request's content does not fit the server's remaining buffer budget.
struct ServerBufferBudgetExceeded: Error {}

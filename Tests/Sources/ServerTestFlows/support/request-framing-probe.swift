import Foundation
import HTTP

/// The `Content-Length` a server would frame `headerData` (a request head) by, or nil
/// when the head is rejected or declares no fixed-length content.
func requestFramingContentLength(
    _ headerData: Data
) -> Int? {
    guard let parsed = try? HTTPRequest.Parser().parse(
        headerData
    ),
    let head = try? HTTPRequest.Validator().validateHead(
        parsed
    ),
    case .contentLength(let length) = head.framing
    else {
        return nil
    }

    return length
}

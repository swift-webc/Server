import Foundation

/// The unit a per-client limit counts: an IPv4 address, or the /64 an IPv6 address
/// belongs to. One host usually holds a whole /64, so counting single IPv6 addresses
/// would let it rotate through as many "clients" as it likes. IPv4-mapped IPv6
/// (`::ffff:a.b.c.d`) counts as the IPv4 address. Anything that is not an address
/// (a host name, an empty string) is its own key.
public enum ServerClientKey {
    public static func of(
        _ address: String
    ) -> String {
        var trimmed = address

        // `[addr]` and a zone (`fe80::1%en0`) are not part of the address.
        if trimmed.hasPrefix("["),
           trimmed.hasSuffix("]") {
            trimmed = String(trimmed.dropFirst().dropLast())
        }

        if let zone = trimmed.firstIndex(of: "%") {
            trimmed = String(trimmed[..<zone])
        }

        guard trimmed.contains(":") else {
            return trimmed
        }

        var address6 = in6_addr()

        let parsed = trimmed.withCString {
            inet_pton(
                AF_INET6,
                $0,
                &address6
            )
        }

        guard parsed == 1 else {
            return trimmed
        }

        let bytes = withUnsafeBytes(of: &address6) {
            Array($0)
        }

        // ::ffff:a.b.c.d
        if bytes[0..<10].allSatisfy({ $0 == 0 }),
           bytes[10] == 0xFF,
           bytes[11] == 0xFF {
            return "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
        }

        let groups = stride(from: 0, to: 8, by: 2).map {
            String(
                (UInt16(bytes[$0]) << 8) | UInt16(bytes[$0 + 1]),
                radix: 16
            )
        }

        return groups.joined(separator: ":") + "::/64"
    }
}

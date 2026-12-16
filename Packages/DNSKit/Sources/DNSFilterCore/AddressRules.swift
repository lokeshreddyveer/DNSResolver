import Foundation

/// An IP network written in a rule: an address and a prefix length (`1.2.3.4`, `10.0.0.0/8`, `2001:db8::/32`).
public struct IPNetwork: Sendable, Equatable, Hashable, Comparable {
    public var bytes: [UInt8]          // 4 or 16, host bits cleared
    public var prefix: UInt8

    public init?(bytes: [UInt8], prefix: Int) {
        guard bytes.count == 4 || bytes.count == 16, prefix >= 0, prefix <= bytes.count * 8 else { return nil }
        self.bytes = IPNetwork.masked(bytes, prefix); self.prefix = UInt8(prefix)
    }

    /// A cheap pre-check for the parser's per-line path: only hex digits, ".", ":", "/", "[" and "]" can form an address, so a
    /// host name with any other letter is never handed to `init?(_:)` (which allocates).
    @inline(__always) public static func mayBeAddress(_ s: Substring) -> Bool {
        guard !s.isEmpty else { return false }
        for c in s.utf8 {
            switch c {
            case 0x30...0x39, 0x41...0x46, 0x61...0x66, UInt8(ascii: "."), UInt8(ascii: ":"), UInt8(ascii: "/"), UInt8(ascii: "["), UInt8(ascii: "]"): continue
            default: return false
            }
        }
        return true
    }

    /// `a.b.c.d`, `a.b.c.d/n`, an IPv6 address with optional `/n`, or `[v6]`. nil for anything else.
    public init?(_ text: String) {
        var t = Substring(text)
        var prefix: Int? = nil
        if let slash = t.lastIndex(of: "/") {
            guard let p = Int(t[t.index(after: slash)...]), !t[t.index(after: slash)...].contains("+") else { return nil }
            prefix = p; t = t[..<slash]
        }
        if t.hasPrefix("["), t.hasSuffix("]") { t = t.dropFirst().dropLast() }
        guard let b = IPNetwork.parseAddress(String(t)) else { return nil }
        self.init(bytes: b, prefix: prefix ?? b.count * 8)
    }

    public static func parseAddress(_ s: String) -> [UInt8]? {
        var v4 = in_addr(), v6 = in6_addr()
        if s.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2E }), s.split(separator: ".", omittingEmptySubsequences: false).count == 4,
           inet_pton(AF_INET, s, &v4) == 1 { return withUnsafeBytes(of: &v4) { Array($0) } }
        if s.contains(":"), inet_pton(AF_INET6, s, &v6) == 1 { return withUnsafeBytes(of: &v6) { Array($0) } }
        return nil
    }

    static func masked(_ b: [UInt8], _ prefix: Int) -> [UInt8] {
        var out = b
        for i in 0..<out.count {
            let keep = max(0, min(8, prefix - i * 8))
            out[i] &= keep == 8 ? 0xFF : UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
        }
        return out
    }

    public var text: String {
        if bytes.count == 4 {
            let a = bytes.map(String.init).joined(separator: ".")
            return prefix == 32 ? a : "\(a)/\(prefix)"
        }
        var v6 = in6_addr()
        withUnsafeMutableBytes(of: &v6) { for i in 0..<16 { $0[i] = bytes[i] } }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let a = inet_ntop(AF_INET6, &v6, &buf, socklen_t(buf.count)).map { _ in String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) } ?? "?"
        return prefix == 128 ? a : "\(a)/\(prefix)"
    }

    public static func < (a: IPNetwork, b: IPNetwork) -> Bool {
        if a.bytes.count != b.bytes.count { return a.bytes.count < b.bytes.count }
        if a.prefix != b.prefix { return a.prefix < b.prefix }
        return a.bytes.lexicographicallyPrecedes(b.bytes)
    }
}

/// A set of networks answering "does this address fall in any of them" with one hash lookup per distinct prefix length.
public struct AddressSet: Sendable, Equatable {
    private var v4: [UInt8: Set<UInt32>] = [:]
    private var v6: [UInt8: Set<V6>] = [:]
    private var v4Lengths: [UInt8] = [], v6Lengths: [UInt8] = []
    public private(set) var networks: [IPNetwork] = []     // sorted, unique: the canonical content (encoding, equality)
    struct V6: Hashable, Sendable { var hi: UInt64, lo: UInt64 }

    public init() {}
    public init(_ list: [IPNetwork]) {
        networks = Array(Set(list)).sorted()
        for n in networks {
            if n.bytes.count == 4 { v4[n.prefix, default: []].insert(Self.u32(n.bytes)) }
            else { v6[n.prefix, default: []].insert(Self.v6(n.bytes)) }
        }
        v4Lengths = v4.keys.sorted(by: >); v6Lengths = v6.keys.sorted(by: >)
    }
    public static func == (a: AddressSet, b: AddressSet) -> Bool { a.networks == b.networks }
    public var count: Int { networks.count }
    public var isEmpty: Bool { networks.isEmpty }

    static func u32(_ b: [UInt8]) -> UInt32 { UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3]) }
    static func v6(_ b: [UInt8]) -> V6 {
        var hi: UInt64 = 0, lo: UInt64 = 0
        for i in 0..<8 { hi = hi << 8 | UInt64(b[i]) }
        for i in 8..<16 { lo = lo << 8 | UInt64(b[i]) }
        return V6(hi: hi, lo: lo)
    }

    /// The most specific network containing `address` (4 or 16 bytes), or nil.
    public func match(_ address: [UInt8]) -> IPNetwork? {
        if address.count == 4 {
            let a = Self.u32(address)
            for l in v4Lengths {
                let m: UInt32 = l == 0 ? 0 : UInt32.max << (32 - UInt32(l))
                if v4[l]!.contains(a & m) { return IPNetwork(bytes: address, prefix: Int(l)) }
            }
        } else if address.count == 16 {
            let a = Self.v6(address)
            for l in v6Lengths {
                let hm: UInt64 = l == 0 ? 0 : (l >= 64 ? UInt64.max : UInt64.max << (64 - UInt64(l)))
                let lm: UInt64 = l <= 64 ? 0 : (l == 128 ? UInt64.max : UInt64.max << (128 - UInt64(l)))
                if v6[l]!.contains(V6(hi: a.hi & hm, lo: a.lo & lm)) { return IPNetwork(bytes: address, prefix: Int(l)) }
            }
        }
        return nil
    }
}

/// Addresses a public name has no business resolving to (DNS rebinding, R3/R11): loopback, RFC 1918 private, link-local,
/// unspecified, IPv6 unique local (RFC 4193) and link-local, and the same IPv4 ranges inside IPv4-mapped (`::ffff:0:0/96`) and
/// NAT64 well-known-prefix (`64:ff9b::/96`) IPv6 addresses.
///
/// Carrier-grade NAT space (`100.64.0.0/10`) is deliberately not included: mesh VPNs such as Tailscale publish those addresses
/// in public DNS on purpose, and treating them as rebinding would break them.
public enum RebindingRanges {
    public static func isNonPublic(_ a: [UInt8]) -> Bool {
        if a.count == 4 { return v4NonPublic(a) }
        guard a.count == 16 else { return false }
        if a.allSatisfy({ $0 == 0 }) { return true }                                     // ::
        if a[0..<15].allSatisfy({ $0 == 0 }), a[15] == 1 { return true }                 // ::1
        if a[0] & 0xFE == 0xFC { return true }                                           // fc00::/7
        if a[0] == 0xFE, a[1] & 0xC0 == 0x80 { return true }                             // fe80::/10
        if a[0..<10].allSatisfy({ $0 == 0 }), a[10] == 0xFF, a[11] == 0xFF { return v4NonPublic(Array(a[12..<16])) }     // ::ffff:a.b.c.d
        if a[0] == 0x00, a[1] == 0x64, a[2] == 0xFF, a[3] == 0x9B, a[4..<12].allSatisfy({ $0 == 0 }) { return v4NonPublic(Array(a[12..<16])) }  // 64:ff9b::/96
        return false
    }

    static func v4NonPublic(_ a: [UInt8]) -> Bool {
        switch a[0] {
        case 0, 10, 127: return true                                                     // 0/8, 10/8, 127/8
        case 169: return a[1] == 254                                                      // 169.254/16
        case 172: return a[1] & 0xF0 == 16                                                // 172.16/12
        case 192: return a[1] == 168                                                      // 192.168/16
        default: return false
        }
    }

    public static let description = "loopback, private (RFC 1918), link-local, unspecified, IPv6 unique-local and link-local, and those IPv4 ranges inside IPv4-mapped or NAT64 addresses"
}

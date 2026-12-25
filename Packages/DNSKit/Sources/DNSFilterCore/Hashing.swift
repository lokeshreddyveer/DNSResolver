import Foundation

/// Random per-process secret for the in-memory lookup index. It is never persisted and never part of a rule file:
/// the index is rebuilt from the canonical domain names whenever a filter is loaded. The hash only narrows the search;
/// every candidate is compared byte for byte, so correctness never depends on the hash or on the key staying secret.
public struct HashKey: Sendable, Equatable {
    public var k0: UInt64, k1: UInt64
    public init(k0: UInt64, k1: UInt64) { self.k0 = k0; self.k1 = k1 }
    static let reference = HashKey(k0: 0x0706050403020100, k1: 0x0f0e0d0c0b0a0908)   // published SipHash test key
    public static func random() -> HashKey {
        var g = SystemRandomNumberGenerator()
        return HashKey(k0: g.next(), k1: g.next())
    }
}

/// SipHash-2-4 (Aumasson & Bernstein) over the *reversed* bytes of a lowercase ASCII domain. Reversing makes every
/// label-aligned suffix of a name a prefix of one buffer, so a single streaming pass yields the hash of each suffix.
public enum DomainHash {
    @inline(__always) static func rotl(_ x: UInt64, _ b: UInt64) -> UInt64 { (x << b) | (x >> (64 - b)) }

    struct State {
        var v0: UInt64, v1: UInt64, v2: UInt64, v3: UInt64
        init(_ k: HashKey) {
            v0 = k.k0 ^ 0x736f6d6570736575; v1 = k.k1 ^ 0x646f72616e646f6d
            v2 = k.k0 ^ 0x6c7967656e657261; v3 = k.k1 ^ 0x7465646279746573
        }
        @inline(__always) mutating func round() {
            v0 = v0 &+ v1; v1 = DomainHash.rotl(v1, 13); v1 ^= v0; v0 = DomainHash.rotl(v0, 32)
            v2 = v2 &+ v3; v3 = DomainHash.rotl(v3, 16); v3 ^= v2
            v0 = v0 &+ v3; v3 = DomainHash.rotl(v3, 21); v3 ^= v0
            v2 = v2 &+ v1; v1 = DomainHash.rotl(v1, 17); v1 ^= v2; v2 = DomainHash.rotl(v2, 32)
        }
        @inline(__always) mutating func absorb(_ m: UInt64) { v3 ^= m; round(); round(); v0 ^= m }
        /// Finalizes a copy; the running state is untouched.
        @inline(__always) func finish(tail: UInt64, length: Int) -> UInt64 {
            var s = self
            let b = (UInt64(truncatingIfNeeded: length) << 56) | tail
            s.v3 ^= b; s.round(); s.round(); s.v0 ^= b
            s.v2 ^= 0xff; s.round(); s.round(); s.round(); s.round()
            return s.v0 ^ s.v1 ^ s.v2 ^ s.v3
        }
    }

    @inline(__always) static func word(_ p: UnsafeBufferPointer<UInt8>, _ at: Int) -> UInt64 {
        var w: UInt64 = 0
        for k in 0..<8 { w |= UInt64(p[at + k]) << UInt64(8 * k) }
        return w
    }
    @inline(__always) static func tail(_ p: UnsafeBufferPointer<UInt8>, from: Int, to: Int) -> UInt64 {
        var w: UInt64 = 0
        var k = from
        while k < to { w |= UInt64(p[k]) << UInt64(8 * (k - from)); k += 1 }
        return w
    }

    /// Plain SipHash-2-4 (exposed for the reference-vector test).
    static func siphash24(_ bytes: [UInt8], _ key: HashKey) -> UInt64 {
        bytes.withUnsafeBufferPointer { p in
            var st = State(key)
            let full = p.count / 8
            for b in 0..<full { st.absorb(word(p, b * 8)) }
            return st.finish(tail: tail(p, from: full * 8, to: p.count), length: p.count)
        }
    }

    /// Hash of the whole name.
    public static func hash(_ name: [UInt8], key: HashKey) -> UInt64 {
        siphash24(Array(name.reversed()), key)
    }
    public static func hash(_ name: String, key: HashKey) -> UInt64 { hash(Array(name.utf8), key: key) }

    /// In the decoded name a dot or backslash that belongs to a label is written `\.` or `\\`. The reversed buffer `r` has the dot at `m`
    /// and the bytes before it in the original after it, so the dot is part of a label when an odd number of backslashes precede it.
    @inline(__always)
    private static func isEscaped(_ r: UnsafeBufferPointer<UInt8>, dotAt m: Int) -> Bool {
        var k = m + 1, slashes = 0
        while k < r.count, r[k] == 0x5C { slashes += 1; k += 1 }
        return slashes % 2 == 1
    }

    /// Calls `body(hash, start)` for every label-aligned suffix `name[start...]`, shortest first ("org", "example.org", ...).
    /// `start == 0` is the whole name. The hash is only an index; callers must verify the bytes (collision safety).
    /// `limit`: longer names are not walked at all. The filter keeps 253 (a name in canonical form); Phase 4 routing passes a larger
    /// one, because an escaped name can be longer in text form and must still be routed by its suffixes.
    @inline(__always)
    public static func forEachSuffix(_ name: [UInt8], key: HashKey, degenerate: Bool = false, limit: Int = 253, _ body: (UInt64, Int) -> Bool) {
        let n = name.count
        guard n > 0, n <= limit else { return }
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: max(256, n)) { buf in
            for k in 0..<n { buf[k] = name[n - 1 - k] }
            let r = UnsafeBufferPointer(start: buf.baseAddress, count: n)
            var st = State(key)
            var absorbed = 0
            var m = 1
            while m <= n {
                // A suffix of the name ends a label when the byte after this prefix (in reversed order) is a dot, or the name ends.
                if m == n || (r[m] == 0x2E && !isEscaped(r, dotAt: m)) {
                    var h: UInt64 = 0
                    if !degenerate {
                        while absorbed + 8 <= m { st.absorb(word(r, absorbed)); absorbed += 8 }
                        h = st.finish(tail: tail(r, from: absorbed, to: m), length: m)
                    }
                    if !body(h, n - m) { return }
                }
                m += 1
            }
        }
    }

    /// Cheap, unkeyed hash for non-security uses (cache keys, rule identity).
    public static func fnv(_ name: [UInt8]) -> UInt64 {
        var h: UInt64 = 0xcbf29ce484222325
        for b in name.reversed() { h = (h ^ UInt64(b)) &* 0x100000001b3 }
        return h
    }
    public static func fnv(_ s: String) -> UInt64 { fnv(Array(s.utf8)) }

    /// Lowercased ASCII form without a trailing dot, or nil when the name is not a plain LDH/underscore name.
    public static func normalize(_ s: String) -> [UInt8]? {
        if s.utf8.contains(where: { $0 >= 0x80 }) {
            // Internationalized name: convert to its ASCII (punycode / IDNA) form, which is what appears on the wire.
            guard let ascii = URLComponents(string: "https://\(s)")?.encodedHost, !ascii.utf8.contains(where: { $0 >= 0x80 || $0 == 0x25 }) else { return nil }
            return normalize(ascii)
        }
        var bytes = Array(s.utf8)
        if bytes.last == 0x2E { bytes.removeLast() }
        guard !bytes.isEmpty, bytes.count <= 253 else { return nil }
        var labelLen = 0
        for k in bytes.indices {
            var c = bytes[k]
            if c >= 0x41 && c <= 0x5A { c += 0x20; bytes[k] = c }
            if c == 0x2E {
                if labelLen == 0 { return nil }
                labelLen = 0
                continue
            }
            let ok = (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39) || c == 0x2D || c == 0x5F
            if !ok { return nil }
            labelLen += 1
            if labelLen > 63 { return nil }
        }
        return labelLen == 0 ? nil : bytes
    }
}

extension DomainHash {
    /// True if `d` is already in canonical form: lowercase LDH/underscore labels of 1...63 bytes, no leading, trailing or doubled dots, at most 253 bytes.
    static func isCanonical(_ d: ArraySlice<UInt8>) -> Bool {
        guard !d.isEmpty, d.count <= 253 else { return false }
        var label = 0
        for c in d {
            if c == 0x2E { if label == 0 { return false }; label = 0; continue }
            let ok = (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39) || c == 0x2D || c == 0x5F
            if !ok { return false }
            label += 1
            if label > 63 { return false }
        }
        return label > 0
    }
}

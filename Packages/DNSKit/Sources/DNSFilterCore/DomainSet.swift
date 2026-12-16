import Foundation

/// An immutable set of domain names with exact lookup. The 64-bit hash is only an *index*: every candidate is verified
/// byte for byte, so a hash collision (accidental or forged) can never cause a wrong match. The persisted form holds the
/// canonical names; the index and its random per-process key are rebuilt on load and never leave the process.
public struct DomainSet: Sendable, Equatable {
    public static func == (a: DomainSet, b: DomainSet) -> Bool { a.pool == b.pool && a.offsets == b.offsets }
    var pool: [UInt8] = []
    var offsets: [UInt32] = [0]
    var hashes: [UInt64] = []      // sorted
    var order: [UInt32] = []       // domain index for each entry of `hashes`
    public var count: Int { offsets.count - 1 }
    public init() {}

    /// Any order, duplicates allowed.
    public init(domains: [[UInt8]], key: HashKey, degenerate: Bool = false) {
        var d = domains
        d.sort { $0.lexicographicallyPrecedes($1) }
        var pool: [UInt8] = []; var offsets: [UInt32] = [0]
        pool.reserveCapacity(d.reduce(0) { $0 + $1.count })
        var last: [UInt8]? = nil
        for x in d where x != last { pool.append(contentsOf: x); offsets.append(UInt32(pool.count)); last = x }
        self.pool = pool; self.offsets = offsets
        buildIndex(key: key, degenerate: degenerate)
    }

    /// From the persisted canonical form. Throws if the names are not strictly ascending, empty or too long.
    init(lengths: [UInt8], pool: [UInt8], key: HashKey, degenerate: Bool = false) throws {
        var offsets: [UInt32] = [0]; offsets.reserveCapacity(lengths.count + 1)
        var total = 0
        for l in lengths { guard l > 0, l <= 253 else { throw FilterBlobError.corrupt }; total += Int(l); offsets.append(UInt32(truncatingIfNeeded: total)) }
        guard total == pool.count, total < Int(UInt32.max) else { throw FilterBlobError.corrupt }
        self.pool = pool; self.offsets = offsets
        for i in 1..<max(1, count) {
            let a = pool[Int(offsets[i - 1])..<Int(offsets[i])], b = pool[Int(offsets[i])..<Int(offsets[i + 1])]
            guard a.lexicographicallyPrecedes(b) else { throw FilterBlobError.corrupt }
        }
        for i in 0..<count { guard DomainHash.isCanonical(pool[Int(offsets[i])..<Int(offsets[i + 1])]) else { throw FilterBlobError.corrupt } }
        buildIndex(key: key, degenerate: degenerate)
    }

    var lengths: [UInt8] { (0..<count).map { UInt8(offsets[$0 + 1] - offsets[$0]) } }

    private mutating func buildIndex(key: HashKey, degenerate: Bool) {
        let n = count
        var pairs = [(UInt64, UInt32)](); pairs.reserveCapacity(n)
        var rev = [UInt8](repeating: 0, count: 256)
        for i in 0..<n {
            let a = Int(offsets[i]), b = Int(offsets[i + 1])
            var h: UInt64 = 0
            if !degenerate {
                for k in 0..<(b - a) { rev[k] = pool[b - 1 - k] }
                h = rev.withUnsafeBufferPointer { p in
                    var st = DomainHash.State(key)
                    let len = b - a
                    let full = len / 8
                    for blk in 0..<full { st.absorb(DomainHash.word(p, blk * 8)) }
                    return st.finish(tail: DomainHash.tail(p, from: full * 8, to: len), length: len)
                }
            }
            pairs.append((h, UInt32(i)))
        }
        pairs.sort { $0.0 != $1.0 ? $0.0 < $1.0 : $0.1 < $1.1 }
        hashes = pairs.map { $0.0 }
        order = pairs.map { $0.1 }
    }

    /// True if `name[start...]` is in the set. `h` is the index hash of that suffix.
    @inline(__always)
    func contains(_ h: UInt64, _ name: [UInt8], from start: Int) -> Bool {
        var lo = 0, hi = hashes.count
        while lo < hi { let mid = (lo + hi) >> 1; if hashes[mid] < h { lo = mid + 1 } else { hi = mid } }
        let len = name.count - start
        while lo < hashes.count, hashes[lo] == h {
            let i = Int(order[lo]); lo += 1
            let a = Int(offsets[i])
            guard Int(offsets[i + 1]) - a == len else { continue }
            var same = true, k = 0
            while k < len { if pool[a + k] != name[start + k] { same = false; break }; k += 1 }
            if same { return true }
        }
        return false
    }

    /// Keeps the names whose `keep` flag is set (one flag per name, in stored order) and returns how many were removed. Compacts
    /// in place: the pool stays sorted, and the index keeps its order without computing or sorting a hash again.
    @discardableResult
    mutating func retain(_ keep: [Bool]) -> Int {
        let n = count
        precondition(keep.count == n)
        var newIndex = [UInt32](repeating: 0, count: n)
        var kept = 0, w = 0
        pool.withUnsafeMutableBufferPointer { p in
            offsets.withUnsafeMutableBufferPointer { o in
                var prevEnd = 0                                       // the old offsets[i]: o[i] may already hold a new value
                for i in 0..<n {
                    let a = prevEnd, b = Int(o[i + 1]); prevEnd = b
                    guard keep[i] else { continue }
                    if w != a, let base = p.baseAddress { memmove(base + w, base + a, b - a) }
                    w += b - a; newIndex[i] = UInt32(kept); kept += 1; o[kept] = UInt32(w)
                }
            }
        }
        guard kept < n else { return 0 }
        pool.removeLast(pool.count - w); offsets.removeLast(offsets.count - (kept + 1))
        var m = 0
        for j in 0..<hashes.count {
            let i = Int(order[j])
            if keep[i] { hashes[m] = hashes[j]; order[m] = newIndex[i]; m += 1 }      // the new numbering keeps the old order
        }
        hashes.removeLast(hashes.count - m); order.removeLast(order.count - m)
        return n - kept
    }

    /// Calls `body` with each stored name, by index, in a buffer reused between calls.
    func forEachName(_ body: (Int, [UInt8]) -> Void) {
        var buf: [UInt8] = []; buf.reserveCapacity(253)
        for i in 0..<count {
            buf.removeAll(keepingCapacity: true)
            buf.append(contentsOf: pool[Int(offsets[i])..<Int(offsets[i + 1])])
            body(i, buf)
        }
    }

    public func contains(domain: [UInt8], key: HashKey) -> Bool {
        var found = false
        DomainHash.forEachSuffix(domain, key: key) { h, start in
            if start == 0 { found = contains(h, domain, from: 0); return false }
            return true
        }
        return found
    }
}

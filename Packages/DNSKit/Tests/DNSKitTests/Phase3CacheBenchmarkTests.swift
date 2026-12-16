import Foundation
import Testing
import DNSCore
@testable import DNSProxyCore

/// Phase 3 Batch E: hit rate and eviction cost of the answer cache under synthetic, seeded workloads (no real browsing data).
/// Measurement only; DNS_BENCH_CACHE=1 enables it. For timings run optimized, in its own build folder (the test seams are debug-only):
/// `swift test -Xswiftc -O --scratch-path .build-opt`.
///
/// Workload model (assumptions, stated in the report): name popularity is Zipf-distributed (Jung et al. 2002 measured α ≈ 0.9);
/// a visit asks A, AAAA and HTTPS together, as current browsers do; a share of names is never asked again (tracker and telemetry
/// hashes); TTLs are drawn per name from 30 s (20 %), 60 s (20 %), 300 s (25 %), 3,600 s (20 %) and 86,400 s (15 %).
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_CACHE"] != nil)) struct Phase3CacheBenchmarkTests {
    struct SplitMix: RandomNumberGenerator {
        var s: UInt64
        mutating func next() -> UInt64 { s &+= 0x9E37_79B9_7F4A_7C15; var z = s; z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9; z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB; return z ^ (z >> 31) }
    }
    struct Persona { let name: String; let names: Int; let alpha: Double; let visitsPerHour: Int; let oneOff: Double; let types: [UInt16] }
    static let personas = [
        Persona(name: "light", names: 1_500, alpha: 1.0, visitsPerHour: 1_500, oneOff: 0.05, types: [1, 28]),
        Persona(name: "typical", names: 4_000, alpha: 0.9, visitsPerHour: 4_000, oneOff: 0.10, types: [1, 28, 65]),
        Persona(name: "heavy", names: 12_000, alpha: 0.85, visitsPerHour: 10_000, oneOff: 0.15, types: [1, 28, 65]),
        Persona(name: "tracker-heavy", names: 25_000, alpha: 0.8, visitsPerHour: 15_000, oneOff: 0.25, types: [1, 28, 65]),
    ]
    static let ttls: [(Double, UInt32)] = [(0.20, 30), (0.20, 60), (0.25, 300), (0.20, 3_600), (0.15, 86_400)]

    static func ttl(rank: Int) -> UInt32 {
        var g = SplitMix(s: UInt64(rank) &* 0x2545_F491_4F6C_DD1D); let u = Double(g.next() % 1_000_000) / 1_000_000
        var acc = 0.0; for (p, t) in ttls { acc += p; if u < acc { return t } }; return 3_600
    }
    static func cdf(_ n: Int, _ a: Double) -> [Double] {
        var w = (1...n).map { 1 / pow(Double($0), a) }; let total = w.reduce(0, +)
        var acc = 0.0; for i in w.indices { acc += w[i] / total; w[i] = acc }; return w
    }
    static func sample(_ cdf: [Double], _ g: inout SplitMix) -> Int {
        let u = Double(g.next() % 1_000_000_000) / 1_000_000_000
        var lo = 0, hi = cdf.count - 1
        while lo < hi { let m = (lo + hi) / 2; if cdf[m] < u { lo = m + 1 } else { hi = m } }
        return lo
    }

    struct Result { var lookups = 0, hits = 0, stores = 0, maxCount = 0; var storeTime = Duration.zero, maxStore = Duration.zero, lookupTime = Duration.zero; var bytes = 0 }

    /// Three simulated hours; the first is warm-up and not counted.
    static func simulate(_ p: Persona, capacity: Int, seed: UInt64 = 42) -> Result {
        let cache = DNSCache(capacity: capacity)
        let c = cdf(p.names, p.alpha)
        var g = SplitMix(s: seed), r = Result(), oneOffs = 0
        let base = ContinuousClock.now, step = 3_600.0 / Double(p.visitsPerHour), visits = p.visitsPerHour * 3
        let clock = ContinuousClock()
        for v in 0..<visits {
            let now = base + .seconds(Double(v) * step)
            let counted = v >= p.visitsPerHour
            let oneOff = Double(g.next() % 1_000_000) / 1_000_000 < p.oneOff
            let rank = oneOff ? -1 : sample(c, &g)
            let name: String
            if oneOff { oneOffs += 1; name = "t\(oneOffs)x\(g.next() % 100_000).tracker.example" } else { name = "n\(rank).site\(rank % 977).example" }
            let ttl = oneOff ? 60 : ttl(rank: rank)
            for t in p.types {
                let q = makeQuery(name, type: t, id: UInt16(truncatingIfNeeded: v))
                guard let pq = DNSWire.parse([UInt8](q)) else { continue }
                var hit = false
                let lt = clock.measure { hit = cache.lookup(pq, id: pq.id, now: now) != nil }
                if counted { r.lookups += 1; r.lookupTime += lt; if hit { r.hits += 1 } }
                if !hit {
                    let resp = [UInt8](makeResponse(for: q, cnames: rank % 3 == 0 ? ["edge.cdn.example"] : [], ttl: ttl))
                    let st = clock.measure { cache.store(pq, response: resp, ttl: ttl, now: now) }
                    if counted { r.stores += 1; r.storeTime += st; r.maxStore = max(r.maxStore, st); r.bytes += resp.count }
                }
            }
            r.maxCount = max(r.maxCount, cache.count)
        }
        return r
    }

    static func ms(_ d: Duration) -> String { String(format: "%.3f", Double(d.components.seconds) * 1e3 + Double(d.components.attoseconds) / 1e15) }
    static func us(_ d: Duration, _ n: Int) -> String {
        String(format: "%.2f", (Double(d.components.seconds) * 1e6 + Double(d.components.attoseconds) / 1e12) / Double(max(n, 1)))
    }

    @Test func hitRateAndEvictionCostByCapacity() {
        for p in Self.personas {
            for cap in [1_024, 2_048, 4_096, 8_192, 16_384, 1 << 22] {
                let r = Self.simulate(p, capacity: cap)
                let rate = Double(r.hits) / Double(max(r.lookups, 1)) * 100
                print("P3E \(p.name) cap \(cap == 1 << 22 ? "unbounded" : String(cap)): hit \(String(format: "%.1f", rate)) % of \(r.lookups) | peak entries \(r.maxCount) | lookup \(Self.us(r.lookupTime, r.lookups)) us avg | store \(Self.us(r.storeTime, r.stores)) us avg, max \(Self.ms(r.maxStore)) ms | avg answer \(r.bytes / max(r.stores, 1)) B")
            }
        }
    }

    /// Eight threads asking a full cache at once (the tracker-heavy mix, real clock): how long a lookup can wait behind an eviction.
    @Test func lookupLatencyUnderConcurrencyAtCapacity() {
        let p = Self.personas[3]
        let cache = DNSCache(capacity: 4_096)
        let c = Self.cdf(p.names, p.alpha)
        final class Box: @unchecked Sendable { let lock = NSLock(); var lat: [Duration] = []; var slow = 0 }
        let box = Box()
        let clock = ContinuousClock()
        let t0 = ContinuousClock.now
        DispatchQueue.concurrentPerform(iterations: 8) { th in
            var g = SplitMix(s: UInt64(th + 1) * 7919), mine: [Duration] = [], slow = 0
            for i in 0..<40_000 {
                let rank = Double(g.next() % 1_000) < 250 ? -(th * 1_000_000 + i) : Self.sample(c, &g)
                let q = makeQuery("n\(rank).site.example", type: [1, 28, 65][i % 3], id: UInt16(truncatingIfNeeded: i))
                guard let pq = DNSWire.parse([UInt8](q)) else { continue }
                var hit = false
                let lt = clock.measure { hit = cache.lookup(pq, id: pq.id) != nil }
                mine.append(lt)
                if !hit {
                    let resp = [UInt8](makeResponse(for: q, ttl: 300))
                    let st = clock.measure { cache.store(pq, response: resp, ttl: 300) }
                    if st > .microseconds(200) { slow += 1 }
                }
            }
            box.lock.withLock { box.lat.append(contentsOf: mine); box.slow += slow }
        }
        var lat = box.lat; let evictionLike = box.slow
        let wall = ContinuousClock.now - t0
        lat.sort()
        func at(_ q: Double) -> Duration { lat[min(lat.count - 1, Int(Double(lat.count - 1) * q))] }
        print("P3E concurrent 8 threads x 40,000 at cap 4096: lookups \(lat.count) in \(Self.ms(wall)) ms | lookup p50 \(Self.us(at(0.5), 1)) us p99 \(Self.us(at(0.99), 1)) us p99.9 \(Self.us(at(0.999), 1)) us max \(Self.ms(lat.last ?? .zero)) ms | stores over 200 us: \(evictionLike)")
    }
}

/// Batch E changed how eviction finds its victims (recency counters instead of sorting entries). Which entries go must not change.
@Suite struct Phase3CacheEvictionTests {
    static func put(_ c: DNSCache, _ name: String, ttl: UInt32 = 300, now: ContinuousClock.Instant) {
        let q = makeQuery(name); let p = DNSWire.parse([UInt8](q))!
        c.store(p, response: [UInt8](makeResponse(for: q, ttl: ttl)), ttl: ttl, now: now)
    }
    static func has(_ c: DNSCache, _ name: String, now: ContinuousClock.Instant) -> Bool {
        let p = DNSWire.parse([UInt8](makeQuery(name)))!
        return c.lookup(p, id: 1, now: now) != nil
    }

    @Test func aFullCacheDropsTheLeastRecentlyUsedTenth() {
        let c = DNSCache(capacity: 100), t0 = ContinuousClock.now
        for i in 0..<100 { Self.put(c, "n\(i).example", now: t0) }
        #expect(Self.has(c, "n0.example", now: t0), "n0 is now the most recently used")
        Self.put(c, "new.example", now: t0)                              // full: the ten used longest ago go (n1 to n10)
        #expect(c.count == 91)
        #expect(Self.has(c, "n0.example", now: t0) && Self.has(c, "new.example", now: t0))
        for i in 1...10 { #expect(!Self.has(c, "n\(i).example", now: t0), "n\(i)") }
        for i in 11..<100 { #expect(Self.has(c, "n\(i).example", now: t0), "n\(i)") }
    }

    @Test func expiredEntriesGoFirstAndAreEnough() {
        let c = DNSCache(capacity: 100), t0 = ContinuousClock.now
        for i in 0..<20 { Self.put(c, "short\(i).example", ttl: 30, now: t0) }
        for i in 0..<80 { Self.put(c, "long\(i).example", ttl: 3_600, now: t0) }
        let later = t0 + .seconds(60)
        Self.put(c, "new.example", now: later)                           // the 20 expired make room: no live entry goes
        #expect(c.count == 81)
        for i in 0..<80 { #expect(Self.has(c, "long\(i).example", now: later), "long\(i)") }
    }
}

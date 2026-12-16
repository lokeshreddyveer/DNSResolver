import Darwin
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// R5 evidence: upstream exchanges, latency percentiles, throughput, CPU, memory and failures for concurrent query bursts, run
/// unchanged before and after query coalescing. Opt-in (`DNS_BENCH_COALESCE=1`); uses an in-process fake resolver with a fixed
/// delay, never the network. Results are printed as "BENCH>>>" lines for the stabilization report.
@Suite(.serialized) struct CoalescingBenchmarkTests {
    final class FakeResolver: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        let delay: Duration; let failEvery: Int
        init(delay: Duration, failEvery: Int = 0) { self.delay = delay; self.failEvery = failEvery }
        var calls: Int { lock.withLock { n } }
        func query(_ m: Data) async throws -> Data {
            let k = lock.withLock { n += 1; return n }
            try await Task.sleep(for: delay)
            if failEvery > 0, k % failEvery == 0 { throw DNSProxyError.timeout }
            return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)
        }
        func close() async {}
    }

    struct Result { var calls = 0; var p50 = 0.0, p95 = 0.0, p99 = 0.0; var qps = 0.0; var cpuMs = 0.0; var rssMB = 0.0; var failures = 0; var n = 0 }

    static func cpuMs() -> Double {
        var u = rusage(); getrusage(RUSAGE_SELF, &u)
        return Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000 + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1000
    }

    /// `bursts` rounds; in each, `concurrency` queries start together over `names` distinct names (round-robin), cache as given.
    static func run(names: Int, bursts: Int, concurrency: Int, cache: Bool, delay: Duration = .milliseconds(30), failEvery: Int = 0) async -> Result {
        let up = FakeResolver(delay: delay, failEvery: failEvery)
        let p = DNSFilterPipeline(upstream: up, cache: DNSCache(), maxInFlight: 64, maxQueued: 2048)
        p.setRuntime(.init(enabled: false, blockMode: .nullAddress, cacheEnabled: cache))
        var lat: [Double] = []; var failures = 0
        let cpu0 = cpuMs(); let t0 = ContinuousClock.now
        for b in 0..<bursts {
            let out = await withTaskGroup(of: (Double, Bool).self) { g in
                for i in 0..<concurrency {
                    let name = "n\((b * concurrency + i) % names).r\(b % 4).bench.example"    // a new name set every 4th burst: cold misses
                    g.addTask {
                        let s = ContinuousClock.now
                        let r = await p.resolve(stabQuery(name, id: UInt16(truncatingIfNeeded: i)))
                        let ok = r.flatMap { DNSWire.parse([UInt8]($0)) }.map { $0.rcode == 0 } ?? false
                        return (Double((ContinuousClock.now - s) / .microseconds(1)) / 1000, ok)
                    }
                }
                return await g.reduce(into: [(Double, Bool)]()) { $0.append($1) }
            }
            for (l, ok) in out { lat.append(l); if !ok { failures += 1 } }
        }
        let wall = Double((ContinuousClock.now - t0) / .microseconds(1)) / 1_000_000
        lat.sort()
        func pct(_ q: Double) -> Double { lat[min(lat.count - 1, Int(Double(lat.count) * q))] }
        return Result(calls: up.calls, p50: pct(0.5), p95: pct(0.95), p99: pct(0.99), qps: Double(lat.count) / wall,
                      cpuMs: cpuMs() - cpu0, rssMB: PerformanceBenchmarkTests.residentMB(), failures: failures, n: lat.count)
    }

    static func report(_ label: String, _ r: Result) {
        print(String(format: "BENCH>>> coalesce %@: queries %d upstream %d (%.1f%%) p50 %.1f ms p95 %.1f ms p99 %.1f ms throughput %.0f q/s CPU %.0f ms RSS %.0f MB failures %d",
                     label, r.n, r.calls, Double(r.calls) * 100 / Double(max(1, r.n)), r.p50, r.p95, r.p99, r.qps, r.cpuMs, r.rssMB, r.failures))
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_COALESCE"] != nil))
    func burstsOfQueries() async {
        // Identical-heavy: 200 concurrent queries over 10 names (a page load, or every app re-resolving after a network change).
        Self.report("hot-10names-nocache", await Self.run(names: 10, bursts: 20, concurrency: 200, cache: false))
        Self.report("hot-10names-cache", await Self.run(names: 10, bursts: 20, concurrency: 200, cache: true))
        // Mixed: 200 concurrent over 100 names.
        Self.report("mixed-100names-cache", await Self.run(names: 100, bursts: 20, concurrency: 200, cache: true))
        // No duplicates at all: the cost of the coalescing bookkeeping itself.
        Self.report("unique-names-nocache", await Self.run(names: 1_000_000, bursts: 20, concurrency: 200, cache: false))
        // A resolver that fails every 5th exchange.
        Self.report("hot-10names-failing", await Self.run(names: 10, bursts: 20, concurrency: 200, cache: false, failEvery: 5))
    }
}

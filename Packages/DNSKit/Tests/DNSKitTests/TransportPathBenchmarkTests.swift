import Darwin
import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// B47-03 evidence: the cost of the whole forwarding path (pipeline admission and routing, the transport's connection gate, pacing,
/// HTTP/1.1 framing and the write, reply parsing and validation) with every query a cache miss. The resolver is a scripted
/// connection that answers at once, so the figures are CPU cost per query rather than network time. Opt-in
/// (`DNS_BENCH_TRANSPORT=1`); never touches the network. Uses only test seams present in every build compared, so the same file
/// runs unchanged against each.
@Suite(.serialized) struct TransportPathBenchmarkTests {
    final class LastRequest: @unchecked Sendable {
        private let lock = NSLock(); private var body = Data()
        func set(_ d: Data) { lock.withLock { body = d } }
        var value: Data { lock.withLock { body } }
    }

    static func client() -> DoHClient {
        var c = DNSProxyConfiguration(displayName: "Bench", serverName: "dns.bench.test", addresses: ["127.0.0.1"], transport: .https)
        c.path = "/dns-query"; c.port = 1
        var policy = PacerPolicy(); policy.initialRate = 1e9; policy.burst = 1e9; policy.ceiling = 1e9      // pacing never waits
        return DoHClient(config: c, pacer: AdaptivePacer(policy: policy)) { @Sendable in
            let conn = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.bench.test", path: "/dns-query")
            let last = LastRequest()
            conn.testSent = { sent in
                if let r = sent.range(of: Data("\r\n\r\n".utf8)) { last.set(Data(sent[r.upperBound...])) }
            }
            conn.testSource = {
                let body = makeResponse(for: last.value, a: [10, 0, 0, 1], ttl: 60)
                return Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: \(body.count)\r\n\r\n".utf8) + body
            }
            return conn
        }
    }

    static func run(bursts: Int, concurrency: Int) async -> CoalescingBenchmarkTests.Result {
        let up = client()
        let p = DNSFilterPipeline(upstream: up, cache: DNSCache(), maxInFlight: 64, maxQueued: 2048)
        p.setRuntime(.init(enabled: false, blockMode: .nullAddress, cacheEnabled: false))
        var lat: [Double] = []; var failures = 0
        let cpu0 = CoalescingBenchmarkTests.cpuMs(); let t0 = ContinuousClock.now
        for b in 0..<bursts {
            let out = await withTaskGroup(of: (Double, Bool).self) { g in
                for i in 0..<concurrency {
                    let name = "t\(b * concurrency + i).path.bench.example"           // every query is a new name: always forwarded
                    g.addTask {
                        let s = ContinuousClock.now
                        let r = await p.resolve(stabQuery(name, id: UInt16(truncatingIfNeeded: i + 1)))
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
        await up.close()
        return .init(calls: lat.count, p50: pct(0.5), p95: pct(0.95), p99: pct(0.99), qps: Double(lat.count) / wall,
                     cpuMs: CoalescingBenchmarkTests.cpuMs() - cpu0, rssMB: PerformanceBenchmarkTests.residentMB(), failures: failures, n: lat.count)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_TRANSPORT"] != nil))
    func forwardingPathCost() async {
        _ = await Self.run(bursts: 20, concurrency: 64)                                // warm-up, not reported
        for round in 1...3 {
            let r = await Self.run(bursts: 200, concurrency: 64)
            print(String(format: "BENCH>>> transport doh-h1-unique round %d: queries %d p50 %.3f ms p95 %.3f ms p99 %.3f ms throughput %.0f q/s CPU %.0f ms (%.1f us/query) RSS %.0f MB failures %d",
                         round, r.n, r.p50, r.p95, r.p99, r.qps, r.cpuMs, r.cpuMs * 1000 / Double(max(1, r.n)), r.rssMB, r.failures))
        }
    }
}

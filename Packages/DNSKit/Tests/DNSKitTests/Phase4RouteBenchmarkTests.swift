import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Phase 4 Batch A: what routing costs an ordinary query, measured the same way on Build 66 and on Phase 4 (this file compiles
/// against both: it uses only the forwarder seam and the discovered-domain call Build 66 already had). Measurement only;
/// DNS_BENCH_ROUTES=1 enables it. Run optimized in its own build folder: `swift test -Xswiftc -O --scratch-path .build-opt`.
/// Synthetic names only (no browsing data). Each figure is the median of 7 rounds of 50,000 cache-hit lookups, one at a time.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_ROUTES"] != nil)) struct Phase4RouteBenchmarkTests {
    static let names = (0..<1_000).map { "n\($0).site\($0 % 97).example.org" }
    static let routed = (0..<1_000).map { "h\($0).d\($0 % 8).corp.example" }

    static func ns(_ d: Duration, _ n: Int) -> Double { (Double(d.components.seconds) * 1e9 + Double(d.components.attoseconds) / 1e9) / Double(n) }

    func run(_ label: String, forwarders: Int, vpn: Int, names: [String]) async {
        let p = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
        p.setRuntime(FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: true))
        p.setForwarders((0..<forwarders).map { (domain: "d\($0).corp.example", upstream: HeldUpstream(2, hold: false) as any DNSUpstream, name: "F\($0)") })
        p.setDiscoveredPrivateDomains((0..<vpn).map { "v\($0).vpn.example" })
        let queries = names.map { makeQuery($0) }
        for q in queries { _ = await p.resolve(q) }                          // warm: every later lookup is a cache hit
        var rounds: [Double] = []
        let clock = ContinuousClock(), n = 50_000
        for _ in 0..<7 {
            let t = await clock.measure { for i in 0..<n { _ = await p.resolve(queries[i % queries.count]) } }
            rounds.append(Self.ns(t, n))
        }
        rounds.sort()
        print(String(format: "P4BENCH %@ median_ns=%.0f min_ns=%.0f max_ns=%.0f", label, rounds[3], rounds[0], rounds[6]))
    }

    @Test func routingCostOnOrdinaryAndRoutedQueries() async {
        await run("public/no-routes", forwarders: 0, vpn: 0, names: Self.names)
        await run("public/8-routes+8-vpn", forwarders: 8, vpn: 8, names: Self.names)
        await run("public/64-routes+8-vpn", forwarders: 64, vpn: 8, names: Self.names)
        await run("routed/8-routes+8-vpn", forwarders: 8, vpn: 8, names: Self.routed)
        await run("routed/64-routes+8-vpn", forwarders: 64, vpn: 8, names: Self.routed)
    }
}

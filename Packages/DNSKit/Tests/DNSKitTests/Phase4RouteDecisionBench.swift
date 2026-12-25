import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// P4-R (forwarded-query cost): the routing decision alone, for the paired bench's forwarded names (8 private forwarders, as Build 66
/// expresses them) and for public names. Release, its own process (`DNS_BENCH_P4R_DECIDE=1`); Build 66's tree has the same suite
/// calling its own decision (a linear match over the forwarder domains, by string).
@Suite struct Phase4RouteDecisionBench {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4R_DECIDE"] != nil)) func decide() {
        let list = (0..<8).map { (domain: "d\($0).corp.example", upstream: HeldUpstream(1, hold: false) as any DNSUpstream, name: "F\($0)") }
        let routes = RouteCompiler.compile(forwarders: list, previous: .empty).routes
        let policy = PrivateDomainPolicy()
        let forwarded = (0..<5_000).map { Array("h\($0).d\($0 % 8).corp.example".utf8) }
        let pub = (0..<5_000).map { Array("w\($0).site\($0 % 97).example.org".utf8) }
        for (label, names) in [("forwarded", forwarded), ("public", pub)] {
            var hits = 0, samples: [Double] = []
            for _ in 0..<9 {
                let t0 = BenchProbe.now()
                for _ in 0..<20 { for n in names { if case .forward = DNSFilterPipeline.route(n, qtype: 1, routes, policy, clock: nil) { hits &+= 1 } } }
                samples.append(Double(BenchProbe.now() - t0) / Double(20 * names.count))
            }
            P4CAllocs.start()
            for n in names { if case .forward = DNSFilterPipeline.route(n, qtype: 1, routes, policy, clock: nil) { hits &+= 1 } }
            let allocs = P4CAllocs.stop()
            samples.sort()
            print(String(format: "P4RDECIDE workload=%@ nsMedian=%.1f nsMin=%.1f allocsPerDecision=%.2f forwardedShare=%.2f", label, samples[4], samples[0],
                         Double(allocs) / Double(names.count), Double(hits) / Double(181 * names.count)))
        }
    }
}

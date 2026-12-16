import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Phase 1 only (Build 56 has no patterns, address rules or response stage, so there is no baseline for these):
///   DNS_BENCH=1 DNS_BENCH_SIZE=500000 swift test -c release --filter Phase1PatternBenchmarks
/// The common list plus 2,000 wildcards, 500 regular expressions and 5,000 address rules; and a worst case that fills the
/// always-checked pattern list and one trigram bucket to their limits.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH"] == "1")) struct Phase1PatternBenchmarks {
    static let size = Int(ProcessInfo.processInfo.environment["DNS_BENCH_SIZE"] ?? "") ?? 500_000

    static func extra() -> String {
        var t = ""
        for i in 0..<1_000 { t += "||ad*.cdn\(i).example^\n" }
        for i in 0..<1_000 { t += "*track\(i)er*\n" }
        for i in 0..<500 { t += "/^(ads|stats)[0-9]+\\.site\(i)\\./\n" }
        for i in 0..<5_000 { t += "198.\(18 + i / 256 % 2).\(i % 256).0/24\n" }
        return t
    }
    static func compiled(_ text: String) -> (CompiledFilter, CompileReport, UInt64) {
        var rules: [FilterRule] = []; var rep = ParseReport()
        let t0 = BenchProbe.now()
        RuleParser.parse(text, into: &rules, report: &rep)
        let (f, r) = FilterCompiler.compile(rules)
        return (f, r, BenchProbe.now() - t0)
    }

    @Test func patternsAndResponses() throws {
        let n = Self.size
        let (f0, r0, dt) = Self.compiled(BenchProbe.list(n) + Self.extra())
        let t0 = BenchProbe.now()
        let f = try FilterBlob.decode(FilterBlob.encode(f0))
        let t1 = BenchProbe.now()
        print("P1BENCH patterns size=\(n) rules=\(f.ruleCount) parse+compile=\(String(format: "%.1f", Double(dt) / 1e6))ms encode+decode=\(BenchProbe.ms(t0, t1))ms "
              + "patternsRejected=\(r0.patternsRejected) footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB")
        var names = BenchProbe.names(n)
        for k in 0..<2_000 { names[k * 10 + 9] = Array((k % 3 == 0 ? "ads\(k).site\(k % 500).example" : k % 3 == 1 ? "adx.cdn\(k % 1000).example" : "x.mytrack\(k % 1000)er.net").utf8) }
        BenchProbe.lookups("verdict+patterns size=\(n)", names) { if case .none = f.verdict(name: $0, qtype: 1) { return false } else { return true } }
        BenchProbe.lookups("explain size=\(n)", Array(names.prefix(5_000)), rounds: 2) { f.explain(name: $0, qtype: 1).verdict != .none }
        let targets: [[UInt8]] = names.map { Array("edge.".utf8) + $0 }
        let addrs: [[UInt8]] = (0..<names.count).map { k in [198, UInt8(18 + k % 3), UInt8(k % 256), UInt8(k % 200)] }
        var k = 0
        BenchProbe.lookups("responseDecision size=\(n)", names) { _ in
            k = (k + 1) % targets.count
            if case .pass = f.responseDecision(qtype: 1, aliasTargets: [targets[k]], addresses: [addrs[k], [192, 0, 2, 1]]) { return false }
            return true
        }
    }

    @Test func worstCasePatternScan() throws {
        // 512 patterns whose literal is too short for a trigram (checked for every name), and 1,024 sharing the trigram "abc".
        var t = ""
        for i in 0..<512 { t += "/^a\(i % 10)|q[0-9]*z\(i)$/\n" }
        for i in 0..<1_024 { t += "||abc*x\(i)y^\n" }
        let (f, r, dt) = Self.compiled(t)
        print("P1BENCH worst-case patterns=\(r.rules) rejected=\(r.patternsRejected) compile=\(String(format: "%.1f", Double(dt) / 1e6))ms")
        let names: [[UInt8]] = (0..<2_000).map { Array("abc\($0).abcd.abcabc.service-\($0).long-label-for-scanning.example.com".utf8) }
        BenchProbe.lookups("worst-case verdict", names, rounds: 3) { if case .none = f.verdict(name: $0, qtype: 1) { return false } else { return true } }
    }

    @Test func pipelineResponseStage() async throws {
        let (f, _, _) = Self.compiled(BenchProbe.list(Self.size) + Self.extra())
        let up = MockUpstream { makeResponse(for: $0, cnames: ["edge.cdn.example"], a: [93, 184, 216, 34], ttl: 300) }
        let p = DNSFilterPipeline(upstream: up, upstreamName: "bench")
        p.setPolicy(filter: f, runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true, rebindingProtection: true))
        for (label, name) in [("cache-hit+response+rebinding", "www.example.com"), ("pattern-blocked", "ads7.site7.example")] {
            let q = makeQuery(name)
            _ = await p.resolve(q)
            let total = 200_000, t0 = BenchProbe.now()
            await withTaskGroup(of: Void.self) { g in
                for _ in 0..<8 { g.addTask { for _ in 0..<(total / 8) { _ = await p.resolve(q) } } }
            }
            let s = Double(BenchProbe.now() - t0) / 1e9
            print("P1BENCH pipeline \(label) size=\(Self.size) qps=\(Int(Double(total) / s)) us/query=\(String(format: "%.2f", s / Double(total) * 1e6))")
        }
        let req = RuleInspectionRequest(name: "ads7.site7.example", qtype: 1, answers: ["198.18.0.1"])
        var samples: [UInt64] = []
        for _ in 0..<2_000 { let a = BenchProbe.now(); _ = p.inspect(req); samples.append(BenchProbe.now() - a) }
        samples.sort()
        print("P1BENCH inspect p50=\(BenchProbe.pct(samples, 0.5))ns p95=\(BenchProbe.pct(samples, 0.95))ns")
    }
}

import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Run with: DNS_BENCH=1 swift test -c release --filter FilterBenchmarks
@Suite(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH"] == "1")) struct FilterBenchmarks {
    static func rss() -> Double {
        var info = mach_task_basic_info(); var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        _ = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count) } }
        return Double(info.resident_size) / 1_048_576
    }

    @Test func matcherAndPipeline() async throws {
        for size in [100_000, 500_000, 1_000_000] {
            var text = ""; text.reserveCapacity(size * 28)
            for i in 0..<size { text += i % 3 == 0 ? "||d\(i).tracker\(i % 997).example^\n" : "0.0.0.0 h\(i).ads\(i % 4001).test\n" }
            let t0 = Date()
            var rules: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parse(text, into: &rules, report: &rep)
            let t1 = Date()
            let (f, _) = FilterCompiler.compile(rules)
            let t2 = Date()
            let blob = FilterBlob.encode(f)
            let t3 = Date()
            let g = try FilterBlob.decode(blob)
            let t4 = Date()
            // Lookup latency: mixed hits and misses.
            let names: [[UInt8]] = (0..<10_000).map { Array((($0 % 2 == 0) ? "www.d\($0 * 3).tracker\(($0 * 3) % 997).example" : "cdn.site\($0).example.org").utf8) }
            var blocked = 0
            let l0 = DispatchTime.now().uptimeNanoseconds
            for _ in 0..<20 { for n in names where g.verdict(name: n, qtype: 1) == .blocked { blocked += 1 } }
            let l1 = DispatchTime.now().uptimeNanoseconds
            let per = Double(l1 - l0) / Double(20 * names.count)
            print("BENCH size=\(size) parse=\(String(format: "%.2f", t1.timeIntervalSince(t0)))s compile=\(String(format: "%.2f", t2.timeIntervalSince(t1)))s encode=\(String(format: "%.2f", t3.timeIntervalSince(t2)))s decode=\(String(format: "%.2f", t4.timeIntervalSince(t3)))s blob=\(blob.count / 1_048_576)MB rules=\(g.ruleCount) lookup=\(String(format: "%.0f", per))ns blockedHits=\(blocked / 20) rss=\(String(format: "%.0f", Self.rss()))MB")
        }
    }

    @Test func pipelineThroughput() async {
        let q = makeQuery("www.example.com")
        let up = MockUpstream { makeResponse(for: $0, ttl: 300) }
        var rules: [FilterRule] = []; var rep = ParseReport()
        var text = ""; for i in 0..<500_000 { text += "0.0.0.0 h\(i).ads.test\n" }
        RuleParser.parse(text, into: &rules, report: &rep)
        let p = DNSFilterPipeline(upstream: up, upstreamName: "bench")
        p.setFilter(FilterCompiler.compile(rules).0); p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        for (label, name) in [("cache-hit", "www.example.com"), ("blocked", "h42.ads.test")] {
            let qq = makeQuery(name)
            _ = await p.resolve(qq)
            let n = 100_000
            let t0 = Date()
            await withTaskGroup(of: Void.self) { g in
                for w in 0..<8 { g.addTask { for _ in 0..<(n / 8) { _ = await p.resolve(qq); _ = w } } }
            }
            let dt = Date().timeIntervalSince(t0)
            print("BENCH pipeline \(label): \(Int(Double(n) / dt)) qps, \(String(format: "%.1f", dt / Double(n) * 1e6)) us/query (8 concurrent workers, mock upstream), rss=\(String(format: "%.0f", Self.rss()))MB")
        }
        _ = q
    }
}

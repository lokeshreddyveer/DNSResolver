import Darwin
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Phase 1 baseline comparison. Uses only API that Build 56 also has, so the same file runs in the Build 56 package snapshot and in
/// the current package. Opt-in, one list size per process (so peak memory belongs to that size alone):
///   DNS_BENCH=1 DNS_BENCH_SIZE=500000 swift test -c release --filter Phase1Benchmarks
/// Synthetic deterministic fixtures only; no network, no user data.
enum BenchProbe {
    static func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }
    static func footprintMB() -> Double {
        var info = task_vm_info_data_t(); var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) } }
        return kr == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : -1
    }
    static func peakRSSMB() -> Double { var u = rusage(); getrusage(RUSAGE_SELF, &u); return Double(u.ru_maxrss) / 1_048_576 }
    static func cpuMs() -> Double {
        var u = rusage(); getrusage(RUSAGE_SELF, &u)
        return Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000 + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1000
    }
    static func heapInUse() -> (bytes: Int, blocks: Int) {
        var s = malloc_statistics_t(); malloc_zone_statistics(nil, &s)
        return (Int(s.size_in_use), Int(s.blocks_in_use))
    }
    static func ms(_ a: UInt64, _ b: UInt64) -> String { String(format: "%.1f", Double(b - a) / 1e6) }
    static func pct(_ sorted: [UInt64], _ p: Double) -> UInt64 { sorted[min(sorted.count - 1, Int(Double(sorted.count) * p))] }

    /// The common list: 40% `||suffix^`, 30% hosts lines, 10% `|exact^`, 10% `*.subdomains`, 10% exceptions, `$important`,
    /// `$dnstype` and `$dnsrewrite` rules. Every line is valid in both Build 56 and Phase 1.
    static func list(_ n: Int) -> String {
        var t = ""; t.reserveCapacity(n * 34)
        for i in 0..<n {
            switch i % 10 {
            case 0...3: t += "||d\(i).trk\(i % 997).example^\n"
            case 4...6: t += "0.0.0.0 h\(i).ads\(i % 4001).test\n"
            case 7: t += "|e\(i).exact\(i % 503).example^\n"
            case 8: t += "*.w\(i).sub\(i % 211).example\n"
            default:
                switch (i / 10) % 4 {
                case 0: t += "@@||d\(i - 9).trk\((i - 9) % 997).example^\n"
                case 1: t += "||imp\(i).example^$important\n"
                case 2: t += "||t\(i).example^$dnstype=AAAA\n"
                default: t += "||r\(i).example^$dnsrewrite=192.0.2.1\n"
                }
            }
        }
        return t
    }
    /// 20,000 query names: suffix hits two labels deep, hosts hits, exact hits, subdomain hits, exception hits and misses of varied length.
    static func names(_ n: Int) -> [[UInt8]] {
        (0..<20_000).map { k -> [UInt8] in
            let i = (k * 7919) % n
            let s: String
            switch k % 10 {
            case 0, 1: let j = i - i % 10; s = "a.b.d\(j).trk\(j % 997).example"
            case 2: let j = i - i % 10 + 4; s = "h\(j).ads\(j % 4001).test"
            case 3: let j = i - i % 10 + 7; s = "e\(j).exact\(j % 503).example"
            case 4: let j = i - i % 10 + 8; s = "x.w\(j).sub\(j % 211).example"
            case 5: let j = i - i % 10 + 9; s = "imp\(j).example"
            case 6: s = "cdn\(k).site\(k % 389).example.org"
            case 7: s = "www.shop\(k).example.net"
            case 8: s = "very.long.label.chain.number\(k).for.a.deep.service.example.com"
            default: s = "api\(k).example"
            }
            return Array(s.utf8)
        }
    }

    /// Per-lookup latency (each call timed alone) and tight-loop throughput.
    static func lookups(_ label: String, _ names: [[UInt8]], rounds: Int = 5, _ body: ([UInt8]) -> Bool) {
        var hits = 0
        for n in names where body(n) { hits += 1 }      // warm-up
        var samples: [UInt64] = []; samples.reserveCapacity(names.count * rounds)
        for _ in 0..<rounds { for n in names { let a = now(); _ = body(n); samples.append(now() - a) } }
        samples.sort()
        let heap0 = heapInUse(), cpu0 = cpuMs(), t0 = now()
        var sink = 0
        let loops = 20
        for _ in 0..<loops { for n in names where body(n) { sink += 1 } }
        let t1 = now(), cpu1 = cpuMs(), heap1 = heapInUse()
        let total = Double(loops * names.count), ns = Double(t1 - t0) / total
        print("P1BENCH \(label) p50=\(pct(samples, 0.5))ns p95=\(pct(samples, 0.95))ns p99=\(pct(samples, 0.99))ns max=\(samples.last!)ns "
              + "loop=\(String(format: "%.0f", ns))ns/lookup throughput=\(String(format: "%.2f", 1e3 / ns))M/s cpu=\(String(format: "%.0f", cpu1 - cpu0))ms "
              + "heapDelta=\(heap1.bytes - heap0.bytes)B blocksDelta=\(heap1.blocks - heap0.blocks) hits=\(hits)/\(names.count) sink=\(sink / loops)")
    }
}

/// Serialized: the tests measure process-wide CPU and memory, so they must not overlap.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH"] == "1")) struct Phase1Benchmarks {
    static let size = Int(ProcessInfo.processInfo.environment["DNS_BENCH_SIZE"] ?? "") ?? 500_000

    @Test func engine() throws {
        let n = Self.size
        let base = BenchProbe.footprintMB()
        let text = BenchProbe.list(n)
        let t0 = BenchProbe.now(), c0 = BenchProbe.cpuMs()
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &rules, report: &rep)
        let t1 = BenchProbe.now()
        let (f, _) = FilterCompiler.compile(rules)
        let t2 = BenchProbe.now()
        let blob = FilterBlob.encode(f)
        let t3 = BenchProbe.now(), c1 = BenchProbe.cpuMs()
        let afterCompile = BenchProbe.footprintMB()
        rules = []
        let t4 = BenchProbe.now()
        let g = try FilterBlob.decode(blob)
        let t5 = BenchProbe.now()
        print("P1BENCH size=\(n) rules=\(g.ruleCount) parse=\(BenchProbe.ms(t0, t1))ms compile=\(BenchProbe.ms(t1, t2))ms encode=\(BenchProbe.ms(t2, t3))ms "
              + "update(parse+compile+encode)=\(BenchProbe.ms(t0, t3))ms updateCPU=\(String(format: "%.0f", c1 - c0))ms decode=\(BenchProbe.ms(t4, t5))ms "
              + "blob=\(String(format: "%.1f", Double(blob.count) / 1_048_576))MB footprintBase=\(String(format: "%.0f", base))MB "
              + "footprintAfterCompile=\(String(format: "%.0f", afterCompile))MB footprintDecoded=\(String(format: "%.0f", BenchProbe.footprintMB()))MB "
              + "peakRSS=\(String(format: "%.0f", BenchProbe.peakRSSMB()))MB")
        let names = BenchProbe.names(n)
        BenchProbe.lookups("verdict size=\(n)", names) { if case .none = g.verdict(name: $0, qtype: 1) { return false } else { return true } }
        BenchProbe.lookups("verdict-aaaa size=\(n)", names) { if case .none = g.verdict(name: $0, qtype: 28) { return false } else { return true } }
        _ = text.count
    }

    /// What the extension holds: the decoded filter alone, measured after the compile's memory is freed and returned.
    @Test func decoded() throws {
        let n = Self.size
        let blob: Data = {
            var rules: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parse(BenchProbe.list(n), into: &rules, report: &rep)
            return FilterBlob.encode(FilterCompiler.compile(rules).0)
        }()
        malloc_zone_pressure_relief(nil, 0)
        let before = BenchProbe.footprintMB(), h0 = BenchProbe.heapInUse()
        let g = try FilterBlob.decode(blob)
        malloc_zone_pressure_relief(nil, 0)
        let after = BenchProbe.footprintMB(), h1 = BenchProbe.heapInUse()
        print("P1BENCH decoded size=\(n) rules=\(g.ruleCount) footprintDelta=\(String(format: "%.0f", after - before))MB "
              + "heapDelta=\(String(format: "%.1f", Double(h1.bytes - h0.bytes) / 1_048_576))MB blocks=\(h1.blocks - h0.blocks)")
        withExtendedLifetime(g) {}
    }

    @Test func pipeline() async throws {
        let n = Self.size
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(BenchProbe.list(n), into: &rules, report: &rep)
        let (f, _) = FilterCompiler.compile(rules)
        rules = []
        let up = MockUpstream { makeResponse(for: $0, ttl: 300) }
        let p = DNSFilterPipeline(upstream: up, upstreamName: "bench")
        p.setFilter(f); p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        // Line 39 of the list is `||r39.example^$dnsrewrite=192.0.2.1` (i % 10 == 9, (i / 10) % 4 == 3).
        for (label, name) in [("cache-hit", "www.example.com"), ("blocked", "a.b.d0.trk0.example"), ("rewritten", "r39.example")] {
            let q = makeQuery(name)
            _ = await p.resolve(q)
            let total = 200_000, c0 = BenchProbe.cpuMs(), t0 = BenchProbe.now()
            await withTaskGroup(of: Void.self) { g in
                for _ in 0..<8 { g.addTask { for _ in 0..<(total / 8) { _ = await p.resolve(q) } } }
            }
            let dt = Double(BenchProbe.now() - t0) / 1e9
            print("P1BENCH pipeline \(label) size=\(n) qps=\(Int(Double(total) / dt)) us/query=\(String(format: "%.2f", dt / Double(total) * 1e6)) "
                  + "cpu=\(String(format: "%.0f", BenchProbe.cpuMs() - c0))ms footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB")
        }
        // A resolver switch swaps the upstream and clears the cache; the compiled filter is kept, never rebuilt.
        var switches: [UInt64] = []
        for k in 0..<50 { let t = BenchProbe.now(); p.setUpstream(MockUpstream { makeResponse(for: $0) }, name: "bench\(k)"); switches.append(BenchProbe.now() - t) }
        switches.sort()
        print("P1BENCH resolver-switch size=\(n) p50=\(BenchProbe.pct(switches, 0.5))ns p95=\(BenchProbe.pct(switches, 0.95))ns rulesAfter=\(p.stats().filterRules)")
    }
}

/// Profiling aid (Phase 1 performance audit). `DNS_BENCH_PROFILE=verdict|pipeline|compile|memory`: sets up, prints
/// "P1PROFILE-START", then runs one workload in a loop for `DNS_BENCH_SECONDS` (default 12) so `sample <pid>` can attach to the same
/// workload in Build 56 and in Phase 1. `memory` prints heap in use after each compile stage instead. Same API in both packages.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_PROFILE"] != nil)) struct Phase1Profile {
    static let mode = ProcessInfo.processInfo.environment["DNS_BENCH_PROFILE"] ?? ""
    static let seconds = Double(ProcessInfo.processInfo.environment["DNS_BENCH_SECONDS"] ?? "") ?? 12

    static func heapMB() -> Double { Double(BenchProbe.heapInUse().bytes) / 1_048_576 }
    static func start() { print("P1PROFILE-START"); fflush(stdout) }

    @Test func profile() async throws {
        let n = Phase1Benchmarks.size
        let deadline = BenchProbe.now() + UInt64(Self.seconds * 1e9)
        switch Self.mode {
        case "verdict":
            var rules: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parse(BenchProbe.list(n), into: &rules, report: &rep)
            let f = FilterCompiler.compile(rules).0; rules = []
            let names = BenchProbe.names(n)
            var sink = 0, loops = 0
            Self.start()
            while BenchProbe.now() < deadline { for x in names { if case .none = f.verdict(name: x, qtype: 1) {} else { sink += 1 } }; loops += 1 }
            print("P1PROFILE verdict loops=\(loops) per-lookup=\(String(format: "%.0f", Self.seconds * 1e9 / Double(loops * names.count)))ns sink=\(sink)")
        case "pipeline":
            var rules: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parse(BenchProbe.list(n), into: &rules, report: &rep)
            let f = FilterCompiler.compile(rules).0; rules = []
            let p = DNSFilterPipeline(upstream: MockUpstream { makeResponse(for: $0, ttl: 300) }, upstreamName: "bench")
            p.setFilter(f); p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
            let q = makeQuery("www.example.com"); _ = await p.resolve(q)
            Self.start()
            let count = await withTaskGroup(of: Int.self) { g -> Int in
                for _ in 0..<8 { g.addTask { var k = 0; while BenchProbe.now() < deadline { _ = await p.resolve(q); k += 1 }; return k } }
                return await g.reduce(0, +)
            }
            print("P1PROFILE pipeline queries=\(count) qps=\(Int(Double(count) / Self.seconds))")
        case "compile":
            let text = BenchProbe.list(n)
            var loops = 0
            Self.start()
            while BenchProbe.now() < deadline {
                var rules: [FilterRule] = []; var rep = ParseReport()
                RuleParser.parse(text, into: &rules, report: &rep)
                _ = FilterBlob.encode(FilterCompiler.compile(rules).0)
                loops += 1
            }
            print("P1PROFILE compile loops=\(loops) per-round=\(String(format: "%.0f", Self.seconds * 1000 / Double(loops)))ms")
        case "memory":
            print("P1PROFILE layout FilterRule size=\(MemoryLayout<FilterRule>.size) stride=\(MemoryLayout<FilterRule>.stride) Rewrite=\(MemoryLayout<Rewrite>.stride) Rewrite?=\(MemoryLayout<Rewrite?>.stride) CompiledFilter=\(MemoryLayout<CompiledFilter>.stride)")
            let h0 = Self.heapMB()
            let text = BenchProbe.list(n)
            let h1 = Self.heapMB()
            var rules: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parse(text, into: &rules, report: &rep)
            let h2 = Self.heapMB(), capacity = rules.capacity
            let f = FilterCompiler.compile(rules).0
            let h3 = Self.heapMB(), peakAfterCompile = BenchProbe.peakRSSMB()
            let blob = FilterBlob.encode(f)
            let h4 = Self.heapMB()
            rules = []
            let h5 = Self.heapMB()
            print("P1PROFILE memory size=\(n) text=\(String(format: "%.1f", h1 - h0)) rules=\(String(format: "%.1f", h2 - h1)) (capacity \(capacity)) "
                  + "filter=\(String(format: "%.1f", h3 - h2)) blob=\(String(format: "%.1f", h4 - h3)) afterRulesFreed=\(String(format: "%.1f", h5 - h0)) MB; "
                  + "peakRSS after compile \(String(format: "%.0f", peakAfterCompile)) MB, end \(String(format: "%.0f", BenchProbe.peakRSSMB())) MB")
            withExtendedLifetime((f, blob, text)) {}
        default: Issue.record("unknown DNS_BENCH_PROFILE \(Self.mode)")
        }
    }
}

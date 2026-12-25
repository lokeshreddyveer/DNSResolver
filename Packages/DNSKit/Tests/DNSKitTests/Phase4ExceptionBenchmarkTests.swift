import DNSCore
@testable import DNSFilterCore
import Darwin
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence

/// Phase 4 Batch B measurements (no assertions on speed): what exceptions cost a cached lookup, the first lookups after 64 of them
/// end at once, and what loading the bundled Public Suffix List costs. Opt-in: DNS_BENCH_EXCEPTIONS=1. Run optimized in its own build
/// folder: `swift test -Xswiftc -O --scratch-path .build-opt`. Synthetic names only.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_EXCEPTIONS"] != nil)) struct Phase4ExceptionBenchmarkTests {
    static func ns(_ d: Duration, _ n: Int) -> Double { (Double(d.components.seconds) * 1e9 + Double(d.components.attoseconds) / 1e9) / Double(n) }
    static func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) } }
        return kr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    final class Clock: @unchecked Sendable {
        let lock = NSLock(); var c: ExceptionClock
        init() { c = ExceptionClock.now() }
        var now: ExceptionClock { lock.withLock { c } }
        func advance(_ s: TimeInterval) { lock.withLock { c.wall += s; c.continuous += UInt64(s * 1e9) } }
    }

    func pipeline(exceptions: Int, clock: Clock) -> DNSFilterPipeline {
        let p = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
        p.exceptionClock = { clock.now }
        var list: [DomainException] = []
        for i in 0..<exceptions {
            let e = ExceptionExpiry.starting(at: clock.now, for: 120)
            list.append(i % 2 == 0 ? DomainException(domain: "x\(i).ads.example", kind: .local, expiry: e)
                                   : DomainException(domain: "x\(i).media.example", kind: .combined, target: "R", expiry: e))
        }
        let policy = RoutingPolicy(targets: ["R": DNSProxyConfiguration(displayName: "R", serverName: "r.resolver.example", addresses: ["192.0.2.40"], port: 853, transport: .tls)],
                                   exceptions: list)
        let routes = RouteCompiler.compile(policy, previous: .empty, make: { _ in HeldUpstream(7, hold: false) }).routes
        p.setPolicy(filter: compiled("||ads.example^$important\n||tracker.example^\n"),
                    runtime: FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true), routes: routes)
        return p
    }

    func cachedLookups(_ label: String, _ p: DNSFilterPipeline, names: [String]) async {
        let queries = names.map { makeQuery($0) }
        for q in queries { _ = await p.resolve(q) }
        var rounds: [Double] = []
        let clock = ContinuousClock(), n = 50_000
        for _ in 0..<7 {
            let t = await clock.measure { for i in 0..<n { _ = await p.resolve(queries[i % queries.count]) } }
            rounds.append(Self.ns(t, n))
        }
        rounds.sort()
        print(String(format: "P4XBENCH %@ median_ns=%.0f min_ns=%.0f max_ns=%.0f", label, rounds[3], rounds[0], rounds[6]))
    }

    @Test func cachedLookupsWithAndWithoutExceptions() async {
        let names = (0..<1_000).map { "n\($0).site\($0 % 97).example.org" }
        await cachedLookups("no-exceptions ordinary-names", pipeline(exceptions: 0, clock: Clock()), names: names)
        await cachedLookups("64-exceptions ordinary-names", pipeline(exceptions: 64, clock: Clock()), names: names)
        let excepted = (0..<1_000).map { i in i % 2 == 0 ? "h\(i).x\((i / 2 % 32) * 2).ads.example" : "h\(i).x\((i / 2 % 32) * 2 + 1).media.example" }
        await cachedLookups("64-exceptions excepted-names", pipeline(exceptions: 64, clock: Clock()), names: excepted)
    }

    @Test func sixtyFourExceptionsEndingAtOnce() async {
        let clock = Clock()
        let p = pipeline(exceptions: 64, clock: clock)
        let names = (0..<64).map { i in i % 2 == 0 ? "h.x\(i).ads.example" : "h.x\(i).media.example" }
        let queries = names.map { makeQuery($0) }
        for q in queries { _ = await p.resolve(q) }
        clock.advance(120)                                   // every one ends at the same instant
        let c = ContinuousClock()
        var outcomes: [Int] = []
        let t = await c.measure { for q in queries { outcomes.append(ReplyView(await p.resolve(q))?.rcode ?? -1) } }
        let blocked = outcomes.enumerated().filter { $0.offset % 2 == 0 }.allSatisfy { $0.element == 3 }
        print(String(format: "P4XBENCH 64-ended first-lookups_total_us=%.1f per_lookup_ns=%.0f local_parts_blocked=%@",
                     Self.ns(t, 1) / 1000, Self.ns(t, queries.count), blocked ? "yes" : "no"))
        #expect(blocked)
    }

    @Test func publicSuffixListLoad() {
        let before = Self.footprint()
        let c = ContinuousClock()
        var text: String?
        let tRead = c.measure { text = PublicSuffixList.bundledText() }
        var list: PublicSuffixList?
        let tParse = c.measure { list = PublicSuffixList(text: text ?? "") }
        text = nil
        let after = Self.footprint()
        let tCheck = c.measure { for _ in 0..<10_000 { _ = BroadDomainCheck.issue(domain: "news.bbc.co.uk", match: .domainAndSubdomains, list: list) } }
        print(String(format: "P4XBENCH psl read_ms=%.2f parse_ms=%.2f footprint_delta_kb=%lld rules=%d check_ns=%.0f",
                     Self.ns(tRead, 1) / 1e6, Self.ns(tParse, 1) / 1e6, (Int64(after) - Int64(before)) >> 10, list?.ruleCount ?? 0, Self.ns(tCheck, 10_000)))
    }
}

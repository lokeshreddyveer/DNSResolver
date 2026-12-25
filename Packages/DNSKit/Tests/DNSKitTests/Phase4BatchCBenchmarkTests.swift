import Darwin
import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 4, Batch C: what routes, exceptions and alternate resolvers cost, on the current tree only (Build 66 has none of them; the
// paired comparison with Build 66 is a separate file compiled into both). Opt-in: DNS_BENCH_P4C_ROUTING=1. Run optimized:
//   DNS_BENCH_P4C_ROUTING=1 swift test -c release -Xswiftc -enable-testing --filter Phase4BatchCBenchmarkTests
// Synthetic names and mock resolvers only: no network, no user data. Measurement only; no assertion depends on timing.

/// A resolver that counts the clients made and closed (cleanup after routes are removed).
final class CountingUpstream: DNSUpstream, @unchecked Sendable {
    static let lock = NSLock()
    nonisolated(unsafe) static var made = 0, closed = 0
    static func reset() { lock.withLock { made = 0; closed = 0 } }
    let last: UInt8
    init(_ last: UInt8) { self.last = last; Self.lock.withLock { Self.made += 1 } }
    func query(_ m: Data) async throws -> Data { Phase4BatchCBenchmarkTests.reply(m, last: last) }
    func close() async { Self.lock.withLock { Self.closed += 1 } }
}

/// The alternative matching the owner asked to compare: local exceptions found by the route table's suffix index (one hashed walk
/// of the name's suffixes) instead of a scan of every exception. Test-only; adopted only if it is meaningfully faster.
struct IndexedLocalExceptions {
    let index: SuffixIndex<Int>
    let list: [DomainException]
    init(_ xs: [DomainException]) {
        list = xs.filter(\.allowsLocally)
        var i = SuffixIndex<Int>()
        for (k, x) in list.enumerated() { if let n = DomainHash.normalize(x.domain) { i.insert(n, k) } }
        index = i
    }
    func match(_ name: [UInt8], at c: ExceptionClock?) -> Int? {
        var best: Int?, bestLeft = -1.0
        DomainHash.forEachSuffix(name, key: RouteHash.key, limit: RouteHash.limit) { h, start in
            index.forEach(h, name, start) { k in
                let x = list[k]
                switch x.match { case .exact: guard start == 0 else { return }; case .subdomainsOnly: guard start > 0 else { return }; case .domainAndSubdomains: break }
                let left: Double
                if let e = x.expiry { guard let c, let l = e.remaining(at: c) else { return }; left = l } else { left = .infinity }
                if left > bestLeft { best = k; bestLeft = left }
            }
            return true
        }
        return best
    }
}

@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C_ROUTING"] == "1")) struct Phase4BatchCBenchmarkTests {
    static func reply(_ q: Data, last: UInt8) -> Data { Phase4PairedBenchShim.reply(q, last: last) }
    static func config(_ i: Int) -> DNSProxyConfiguration {
        DNSProxyConfiguration(displayName: "T\(i)", serverName: "t\(i).resolver.example", addresses: ["192.0.2.\(10 + i)"], port: 853, transport: .tls)
    }
    static func policy(routes: Int, targets: Int, exceptions: Int, clock: ExceptionClock) -> RoutingPolicy {
        var t: [String: DNSProxyConfiguration] = [:]
        for i in 0..<max(targets, 1) { t["T\(i)"] = config(i) }
        let r = (0..<routes).map { DomainRoute(domain: "r\($0).routed.example", network: .publicInternet, target: "T\($0 % max(targets, 1))") }
        let x = (0..<exceptions).map { i in
            DomainException(id: "x\(i)", domain: "e\(i).exc.example", kind: i % 2 == 0 ? .local : .combined, target: i % 2 == 0 ? nil : "T\(i % max(targets, 1))",
                            expiry: .starting(at: clock, for: 3600))
        }
        return RoutingPolicy(routes: r, targets: t, exceptions: x)
    }
    static func measure(_ label: String, _ p: DNSFilterPipeline, _ qs: [Data]) async {
        for q in qs { _ = await p.resolve(q) }
        var samples: [UInt64] = []; samples.reserveCapacity(qs.count * 3)
        for _ in 0..<3 { for q in qs { let a = BenchProbe.now(); _ = await p.resolve(q); samples.append(BenchProbe.now() - a) } }
        samples.sort()
        P4CRoutingAllocs.start(); for q in qs { _ = await p.resolve(q) }; let allocs = P4CRoutingAllocs.stop()
        let total = 160_000, per = total / 8
        let c0 = BenchProbe.cpuMs(), t0 = BenchProbe.now()
        await withTaskGroup(of: Void.self) { g in for w in 0..<8 { g.addTask { for i in 0..<per { _ = await p.resolve(qs[(i &* 8 &+ w) % qs.count]) } } } }
        let dt = Double(BenchProbe.now() - t0) / 1e9, cpu = BenchProbe.cpuMs() - c0
        print("P4CR \(label) p50=\(BenchProbe.pct(samples, 0.5))ns p95=\(BenchProbe.pct(samples, 0.95))ns p99=\(BenchProbe.pct(samples, 0.99))ns p999=\(BenchProbe.pct(samples, 0.999))ns "
              + "qps=\(Int(Double(total) / dt)) cpu/query=\(String(format: "%.2f", cpu * 1000 / Double(total)))us allocs/query=\(String(format: "%.2f", Double(allocs) / Double(qs.count)))")
    }

    /// Routes 1/64/128/256 over 1/4/8 distinct resolvers, and 0/1/16/32/64 exceptions, against a 100,000-rule filter: cache hits for
    /// ordinary (unrouted) names and for routed or excepted names.
    @Test func routesTargetsAndExceptions() async {
        let f = compiled(BenchProbe.list(100_000))
        let clock = ExceptionClock.now()
        let ordinary = BenchProbe.names(100_000).prefix(5_000).map { Data(makeQuery(String(decoding: $0, as: UTF8.self))) }
        for (routes, targets, exceptions) in [(0, 0, 0), (1, 1, 0), (64, 4, 0), (128, 8, 0), (256, 8, 0), (0, 1, 1), (0, 1, 16), (0, 4, 32), (0, 8, 64), (256, 8, 64)] {
            let fp0 = BenchProbe.footprintMB()
            let built = RouteCompiler.compile(Self.policy(routes: routes, targets: targets, exceptions: exceptions, clock: clock), previous: .empty,
                                              make: { c in CountingUpstream(UInt8(2 + (Int(c.displayName.dropFirst()) ?? 0))) })
            let p = DNSFilterPipeline(upstream: CountingUpstream(1), upstreamName: "bench")
            p.setPolicy(filter: f, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true), routes: built.routes)
            let tag = "routes=\(routes) targets=\(targets) exceptions=\(exceptions)"
            await Self.measure("ordinary \(tag)", p, ordinary)
            if routes > 0 { await Self.measure("routed \(tag)", p, (0..<5_000).map { makeQuery("h\($0).r\($0 % routes).routed.example") }) }
            if exceptions > 0 { await Self.measure("excepted \(tag)", p, (0..<5_000).map { makeQuery("w\($0).e\($0 % exceptions).exc.example") }) }
            print("P4CR table \(tag) footprintDelta=\(String(format: "%.2f", BenchProbe.footprintMB() - fp0))MB clientsMade=\(built.created.count)")
        }
        withExtendedLifetime(f) {}
    }

    /// The scan the pipeline uses against the suffix-index alternative, same exceptions and names, results compared.
    @Test func linearAgainstIndexedExceptionMatching() {
        let clock = ExceptionClock.now()
        let names = BenchProbe.names(100_000).prefix(10_000).map { $0 } + (0..<10_000).map { Array("w\($0).e\($0 % 64).exc.example".utf8) }
        for count in [1, 16, 32, 64] {
            let xs = Self.policy(routes: 0, targets: 1, exceptions: count, clock: clock).exceptions!
            let linear = LocalExceptions(exceptions: xs), indexed = IndexedLocalExceptions(xs)
            var same = 0, hits = 0
            for n in names {
                let a = linear.match(n, at: clock)?.id, b = indexed.match(n, at: clock).map { indexed.list[$0].id }
                if a == b { same += 1 }; if a != nil { hits += 1 }
            }
            func time(_ body: ([UInt8]) -> Bool) -> Double {
                var rounds: [Double] = []
                for _ in 0..<7 {
                    var k = 0
                    let t0 = BenchProbe.now()
                    for _ in 0..<10 { for n in names where body(n) { k &+= 1 } }
                    rounds.append(Double(BenchProbe.now() - t0) / Double(names.count * 10)); if k < 0 { print(k) }
                }
                return rounds.sorted()[3]
            }
            let l = time { linear.match($0, at: clock) != nil }, i = time { indexed.match($0, at: clock) != nil }
            print("P4CR match exceptions=\(count) linear_ns=\(String(format: "%.1f", l)) indexed_ns=\(String(format: "%.1f", i)) agree=\(same)/\(names.count) hits=\(hits)")
        }
    }

    /// Publication: how long a commit takes with the largest allowed routing (the first one reads the public suffix list), and the
    /// clients closed after the routes are removed.
    @Test func publicationAndCleanup() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p4c-bench-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        CountingUpstream.reset(); BroadDomainCheck.forget()
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { c in CountingUpstream(UInt8(2 + (Int(c.displayName.dropFirst()) ?? 0))) })
        rt.pipeline.drainGrace = .milliseconds(20)
        func commit(_ r: FilterSettings.Runtime, _ v: UInt64) async throws -> (String?, Double) {
            let json = try JSONEncoder().encode(r)
            let t0 = BenchProbe.now()
            let out = await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: v) { c.resume(returning: $0) } }
            return (out, Double(BenchProbe.now() - t0) / 1e6)
        }
        var full = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
        full.routing = Self.policy(routes: 256, targets: 8, exceptions: 64, clock: .now())
        var v: UInt64 = 0
        var times: [String: [Double]] = [:]
        for round in 0..<6 {
            v += 1; let a = try await commit(full, v); #expect(a.0 == nil, "\(a.0 ?? "")")
            times[round == 0 ? "full-first" : "full", default: []].append(a.1)
            var settingsOnly = full; settingsOnly.blockMode = round % 2 == 0 ? .refused : .nxdomain; settingsOnly.routing = nil
            v += 1; let b = try await commit(settingsOnly, v); times["settings-only", default: []].append(b.1)
        }
        var plain = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true); plain.routing = .empty
        for (k, t) in times.sorted(by: { $0.key < $1.key }) { print("P4CR publish \(k) median_ms=\(String(format: "%.2f", t.sorted()[t.count / 2])) max_ms=\(String(format: "%.2f", t.max()!))") }
        // Every resolver used once, then every route and exception removed.
        for i in 0..<8 { _ = await rt.pipeline.resolve(makeQuery("h.r\(i).routed.example")) }
        let made = CountingUpstream.lock.withLock { CountingUpstream.made }
        v += 1; let c = try await commit(plain, v); #expect(c.0 == nil)
        try await Task.sleep(for: .milliseconds(300))
        let closed = CountingUpstream.lock.withLock { CountingUpstream.closed }
        print("P4CR cleanup clientsMade=\(made) clientsClosed=\(closed) routesLeft=\(rt.pipeline.routesInForce().entries.count) "
              + "exceptionsLeft=\(rt.pipeline.routesInForce().localExceptions.map { $0.isEmpty ? 0 : 1 } ?? 0) clientsLeft=\(rt.pipeline.routesInForce().upstreams.count)")
    }

    /// Idle cost: threads and wake-ups over 5 s with nothing loaded, then with 256 routes and 64 temporary exceptions in force.
    @Test func idleWakeupsAndThreads() async throws {
        func threads() -> Int {
            var list: thread_act_array_t?; var n: mach_msg_type_number_t = 0
            guard task_threads(mach_task_self_, &list, &n) == KERN_SUCCESS, let list else { return -1 }
            for i in 0..<Int(n) { mach_port_deallocate(mach_task_self_, list[i]) }
            vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: list)), vm_size_t(Int(n) * MemoryLayout<thread_act_t>.stride))
            return Int(n)
        }
        func wakeups() -> UInt64 {
            var info = rusage_info_v4()
            let ok = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0) } }
            return ok == 0 ? info.ri_interrupt_wkups + info.ri_pkg_idle_wkups : 0
        }
        func idle(_ label: String) async throws {
            let t0 = threads(), w0 = wakeups(), c0 = BenchProbe.cpuMs()
            try await Task.sleep(for: .seconds(5))
            print("P4CR idle \(label) threads=\(t0)->\(threads()) wakeups=\(wakeups() - w0) cpu_ms=\(String(format: "%.1f", BenchProbe.cpuMs() - c0)) footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB")
        }
        try await idle("nothing")
        let p = DNSFilterPipeline(upstream: CountingUpstream(1), upstreamName: "bench")
        let built = RouteCompiler.compile(Self.policy(routes: 256, targets: 8, exceptions: 64, clock: .now()), previous: .empty, make: { _ in CountingUpstream(2) })
        p.setPolicy(filter: .empty, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true), routes: built.routes)
        for i in 0..<8 { _ = await p.resolve(makeQuery("h.r\(i).routed.example")) }
        try await idle("256-routes-64-exceptions")
        withExtendedLifetime(p) {}
    }
}

/// The same counter as the paired benchmarks (`P4CAllocs`, atomic since P4-ABC-10).
enum P4CRoutingAllocs {
    static func start() { P4CAllocs.start() }
    static func stop() -> Int { P4CAllocs.stop() }
}

enum Phase4PairedBenchShim {
    static func reply(_ q: Data, last: UInt8) -> Data {
        let qb = [UInt8](q)
        let p = DNSWire.parse(qb)!
        var r = Array(qb[0..<p.questionEnd])
        r[2] = 0x80 | (qb[2] & 0x01); r[3] = 0x80 | (qb[3] & 0x10)
        r[6] = 0; r[7] = 1; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0
        r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, last]
        return Data(r)
    }
}

/// P4-ABC audit: the idle cost of the largest routing (256 routes, 8 resolvers, 64 temporary exceptions, a 100,000-rule filter, every
/// resolver used once), in its own process over `DNS_BENCH_IDLE_SECONDS` (30 by default) after a 2 s settle; compare with
/// `Phase4PairedIdle` in the same tree and in Build 66.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C_IDLE_ROUTED"] == "1")) struct Phase4RoutedIdle {
    @Test func idleLargestRouting() async throws {
        let seconds = Int(ProcessInfo.processInfo.environment["DNS_BENCH_IDLE_SECONDS"] ?? "") ?? 30
        let p = DNSFilterPipeline(upstream: CountingUpstream(1), upstreamName: "bench")
        let built = RouteCompiler.compile(Phase4BatchCBenchmarkTests.policy(routes: 256, targets: 8, exceptions: 64, clock: .now()), previous: .empty,
                                          make: { _ in CountingUpstream(2) })
        p.setPolicy(filter: compiled(BenchProbe.list(100_000)), runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true), routes: built.routes)
        for i in 0..<1000 { _ = await p.resolve(makeQuery("w\(i).example.org")) }
        for i in 0..<8 { _ = await p.resolve(makeQuery("h.r\(i).routed.example")) }
        try await Task.sleep(for: .seconds(2))
        let t0 = Phase4PairedIdle.threads(), w0 = Phase4PairedIdle.wakeups(), c0 = BenchProbe.cpuMs()
        try await Task.sleep(for: .seconds(seconds))
        print("P4CIDLE mode=routed-256-64 seconds=\(seconds) threads=\(t0)->\(Phase4PairedIdle.threads()) wakeups=\(Phase4PairedIdle.wakeups() - w0) "
              + "cpu_ms=\(String(format: "%.1f", BenchProbe.cpuMs() - c0)) footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB")
        withExtendedLifetime(p) {}
    }
}

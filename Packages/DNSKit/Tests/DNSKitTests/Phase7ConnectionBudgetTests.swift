import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 7 Batch 7H: idle connections shared out between pools (`IdleConnections`). Scripted connections with explicit times for the
// rules, then real DoT connections to loopback resolvers. Each test has its own list, so other tests' pools never count here.

final class ScriptedPooled: PooledConnection, @unchecked Sendable {
    let name: String
    var lastUsed = Date()
    var reusable = true
    let openedAt = ContinuousClock.now
    private let lock = NSLock()
    private var cancelled = false
    var isCancelled: Bool { lock.withLock { cancelled } }
    func cancel() { lock.withLock { cancelled = true } }
    init(_ name: String) { self.name = name }
}

@Suite struct Phase7IdleConnectionRuleTests {
    typealias Pool = ConnectionPool<ScriptedPooled>
    let t0 = Date(timeIntervalSinceReferenceDate: 800_000_000)
    func at(_ s: TimeInterval) -> Date { t0.addingTimeInterval(s) }

    @Test func aStaleIdleConnectionIsClosedOnlyWhenSomePoolNeedsAConnection() {
        let list = IdleConnections()
        var a = Pool(capacity: 8, maxAge: 6, registry: list), b = Pool(capacity: 8, maxAge: 6, registry: list)
        var c = Pool(capacity: 8, maxAge: 6, registry: list)
        let old = ScriptedPooled("old"), recent = ScriptedPooled("recent"), own = ScriptedPooled("own")
        a.giveBack(old, now: at(0)); b.giveBack(recent, now: at(5)); c.giveBack(own, now: at(7.5))
        #expect(c.take(now: at(8)) === own, "a pool with one to give opens nothing")
        #expect(!old.isCancelled, "nothing runs on its own: stale, but nobody needed a socket yet")
        #expect(c.take(now: at(8.5)) == nil, "about to open one")
        #expect(old.isCancelled, "past its pool's 6 s and the second of margin: it could never be used again")
        #expect(!recent.isCancelled, "3.5 s idle: still usable by its own resolver")
        #expect(b.take(now: at(9)) === recent)
        #expect(list.countsForTesting().idle == 0)
    }

    @Test func atItsOwnPoolsLimitAConnectionIsLeftToThatPool() {
        let list = IdleConnections()
        var a = Pool(capacity: 8, maxAge: 6, registry: list), b = Pool(capacity: 8, maxAge: 6, registry: list)
        let x = ScriptedPooled("x"); a.giveBack(x, now: at(0))
        #expect(b.take(now: at(6.5)) == nil)
        #expect(!x.isCancelled, "within the margin the list does not decide for the pool")
        #expect(a.take(now: at(6.5)) == nil, "its own pool discards it as too old")
        #expect(x.isCancelled && list.countsForTesting().idle == 0)
    }

    @Test func overTheBudgetTheLeastRecentlyUsedSpareGoesAndEveryPoolKeepsItsNewest() {
        let list = IdleConnections(spareBudget: 2)
        var a = Pool(capacity: 8, maxAge: 6, registry: list), b = Pool(capacity: 8, maxAge: 6, registry: list)
        let b1 = ScriptedPooled("b1"); b.giveBack(b1, now: at(0))                 // the oldest of all, but b's newest
        let a1 = ScriptedPooled("a1"), a2 = ScriptedPooled("a2"), a3 = ScriptedPooled("a3"), a4 = ScriptedPooled("a4")
        a.giveBack(a1, now: at(1)); a.giveBack(a2, now: at(2)); a.giveBack(a3, now: at(3))
        #expect(![a1, a2, a3, b1].contains { $0.isCancelled }, "two spare: within the budget")
        a.giveBack(a4, now: at(4))
        #expect(a1.isCancelled, "three spare: the least recently used spare one goes")
        #expect(![a2, a3, a4, b1].contains { $0.isCancelled }, "b1 is older but is b's only one")
        #expect(list.countsForTesting() == (idle: 4, owners: 2))
        #expect(a.take(now: at(5)) === a4 && a.take(now: at(5)) === a3 && a.take(now: at(5)) === a2 && a.take(now: at(5)) == nil)
    }

    @Test func aConnectionAQueryHoldsIsNeverClosedFromTheList() {
        let list = IdleConnections(spareBudget: 0)
        var a = Pool(capacity: 8, maxAge: 6, registry: list), b = Pool(capacity: 8, maxAge: 6, registry: list)
        let held = ScriptedPooled("held"); a.giveBack(held, now: at(0))
        #expect(a.take(now: at(1)) === held)                                      // checked out by a query
        for i in 0..<10 { b.giveBack(ScriptedPooled("b\(i)"), now: at(2 + Double(i))) }
        _ = b.take(now: at(100)); list.reclaimStale(now: at(1000))
        #expect(!held.isCancelled, "over the budget and long past every age limit, yet in use")
        a.giveBack(held, now: at(1000)); #expect(a.take(now: at(1000)) === held, "handed back afterwards, it is pooled as usual")
    }

    @Test func aConnectionTheListAlreadyTookIsNeverGivenToAQuery() {
        let list = IdleConnections()
        var a = Pool(capacity: 8, maxAge: 6, registry: list)
        let x = ScriptedPooled("x"), y = ScriptedPooled("y")
        a.giveBack(x, now: at(0)); a.giveBack(y, now: at(1))
        #expect(list.checkOut(y), "the list takes y off (it is about to close it for another pool)")
        #expect(a.take(now: at(2)) === x, "y is skipped, x is given")
        #expect(a.take(now: at(2)) == nil)
    }

    @Test func pruningRetiringAndClosingLeaveNothingListed() {
        let list = IdleConnections()
        var a = Pool(capacity: 8, maxAge: 6, registry: list)
        for i in 0..<3 { a.giveBack(ScriptedPooled("p\(i)"), now: at(0)) }
        a.prune(now: at(10)); #expect(list.countsForTesting().idle == 0, "pruned")
        for i in 0..<3 { a.giveBack(ScriptedPooled("r\(i)"), now: at(11)) }
        let late = ScriptedPooled("late")                                         // in use across the change
        a.retireAll(); #expect(list.countsForTesting().idle == 0, "retired on a network change")
        a.giveBack(late, now: at(12))
        #expect(late.isCancelled && list.countsForTesting().idle == 0, "opened before the change: never pooled")
        for i in 0..<3 { a.giveBack(ScriptedPooled("c\(i)"), now: at(13)) }
        a.close(); #expect(list.countsForTesting() == (idle: 0, owners: 0), "closed")
    }

    @Test func aConnectionNobodyHoldsAnyMoreIsDroppedFromTheList() {
        let list = IdleConnections()
        do {
            var a = Pool(capacity: 8, maxAge: 6, registry: list)
            a.giveBack(ScriptedPooled("gone"), now: at(0))
            _ = a                                                                 // the pool and its connection are released here
        }
        list.reclaimStale(now: at(10))
        #expect(list.countsForTesting() == (idle: 0, owners: 0))
    }
}

/// Real DoT connections: what the resolvers see.
@Suite(.serialized) struct Phase7IdleConnectionTransportTests {
    typealias T = Phase4StabilizationTransportTests
    static func client(_ s: T.Server, _ list: IdleConnections) -> DoTClient {
        DoTClient(config: DNSProxyConfiguration(displayName: "L", serverName: "dot.test.local", addresses: ["127.0.0.1"], port: s.port, transport: .tls),
                  pacer: AdaptivePacer(), open: nil, pipelining: nil, anchorsForTesting: [s.certificate], idleConnections: list)
    }
    static func burst(_ c: DoTClient, _ tag: String) async -> Int {
        await withTaskGroup(of: Bool.self) { g in
            for k in 0..<16 { g.addTask { (try? await c.query(makeQuery("\(tag)\(k).bench.example"))).flatMap { ReplyView($0)?.rcode } == 0 } }
            return await g.reduce(0) { $0 + ($1 ? 1 : 0) }
        }
    }
    static func settle(_ servers: [T.Server], _ want: [Int]) async -> [Int] {
        for _ in 0..<300 { if servers.map(\.openConnections) == want { break }; try? await Task.sleep(for: .milliseconds(10)) }
        return servers.map(\.openConnections)
    }

    @Test func manyResolversShareTheSpareBudgetAndEachKeepsOneConnection() async throws {
        var servers: [T.Server] = []
        for _ in 0..<3 { let s = try T.Server(.answer); try await s.start(); servers.append(s) }
        defer { servers.forEach { $0.stop() } }
        let list = IdleConnections(spareBudget: 10)
        let clients = servers.map { Self.client($0, list) }
        for (i, c) in clients.enumerated() { #expect(await Self.burst(c, "b\(i)-") == 16, "every query answered") }
        // 24 idle, 21 of them spare: the 11 least recently used spare ones are closed, oldest resolver first.
        let held = await Self.settle(servers, [1, 4, 8])
        #expect(held == [1, 4, 8], "resolver 0 keeps its newest; the budget of 10 spare is shared: \(held)")
        #expect(list.countsForTesting() == (idle: 13, owners: 3))
        let before = servers[0].connections
        #expect((try? await clients[0].query(makeQuery("again.bench.example"))).flatMap { ReplyView($0)?.rcode } == 0)
        #expect(servers[0].connections == before, "its kept connection answers: no new handshake")
        for c in clients { await c.close() }
        #expect(await Self.settle(servers, [0, 0, 0]) == [0, 0, 0])
        #expect(list.countsForTesting() == (idle: 0, owners: 0))
    }

    @Test func withinTheAppsLimitsNothingIsClosedEarly() async throws {
        var servers: [T.Server] = []
        for _ in 0..<9 { let s = try T.Server(.answer); try await s.start(); servers.append(s) }      // the main resolver and 8 routed
        defer { servers.forEach { $0.stop() } }
        let list = IdleConnections()
        let clients = servers.map { Self.client($0, list) }
        for (i, c) in clients.enumerated() { #expect(await Self.burst(c, "w\(i)-") == 16) }
        let full = await Self.settle(servers, Array(repeating: 8, count: 9))
        #expect(full == Array(repeating: 8, count: 9), "9 × 7 = 63 spare, under the budget: every pool as in Build 83")
        for c in clients { await c.close() }
        _ = await Self.settle(servers, Array(repeating: 0, count: 9))
    }
}

/// The runtime with routed DoT resolvers on loopback, each with its own idle list: what stays open after an exception ends on its own
/// and after a route is replaced.
@Suite(.serialized) struct Phase7IdleConnectionRoutingTests {
    typealias T = Phase4StabilizationTransportTests
    static func runtime(_ servers: [String: T.Server], _ list: IdleConnections, clock: TestClock) -> ProxyRuntime {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p7h-routing-\(UUID().uuidString)")
        let ports = servers.mapValues { ($0.port, $0.certificate) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { cfg in
            let (port, cert) = ports[cfg.displayName]!
            var l = cfg; l.addresses = ["127.0.0.1"]; l.port = port; l.serverName = "dot.test.local"
            return DoTClient(config: l, pacer: AdaptivePacer(), open: nil, pipelining: nil, anchorsForTesting: [cert], idleConnections: list)
        }, exceptionClock: { clock.now })
        rt.pipeline.drainGrace = .milliseconds(20)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        return rt
    }
    static func publish(_ rt: ProxyRuntime, _ routing: RoutingPolicy, _ v: UInt64) async throws -> String? {
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false); r.routing = routing
        let json = try JSONEncoder().encode(r)
        return await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: v) { c.resume(returning: $0) } }
    }
    static func target(_ name: String) -> DNSProxyConfiguration {
        DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: ["192.0.2.60"], port: 853, transport: .tls)
    }
    static func burst(_ rt: ProxyRuntime, _ zone: String) async -> Int {
        let p = rt.pipeline
        return await withTaskGroup(of: Bool.self) { g in
            for k in 0..<16 { g.addTask { ReplyView(await p.resolve(makeQuery("q\(k).\(zone)")))?.rcode == 0 } }
            return await g.reduce(0) { $0 + ($1 ? 1 : 0) }
        }
    }
    static func open(_ s: T.Server, _ n: Int) async -> Int {
        for _ in 0..<300 { if s.openConnections == n { break }; try? await Task.sleep(for: .milliseconds(10)) }
        return s.openConnections
    }

    /// P4-R06 carried: an exception that ends on its own, with no commit after it, left its resolver's connections open until the
    /// next commit. Now the first connection any resolver opens after they can no longer be used closes them.
    @Test func anEndedExceptionsConnectionsCloseWhenAnotherResolverNeedsOne() async throws {
        let x = try T.Server(.answer), r = try T.Server(.answer)
        try await x.start(); try await r.start(); defer { x.stop(); r.stop() }
        let list = IdleConnections(), c = TestClock()
        let rt = Self.runtime(["X": x, "R": r], list, clock: c); defer { rt.stop() }
        let routing = RoutingPolicy(routes: [DomainRoute(domain: "r.bench.example", network: .publicInternet, target: "R")],
                                    targets: ["X": Self.target("X"), "R": Self.target("R")],
                                    exceptions: [DomainException(domain: "x.bench.example", kind: .upstream, target: "X", expiry: .starting(at: c.now, for: 60))])
        #expect(try await Self.publish(rt, routing, 1) == nil)
        #expect(await Self.burst(rt, "x.bench.example") == 16)
        #expect(await Self.open(x, 8) == 8, "the exception's resolver: a full pool")
        c.advance(61)                                                     // the exception ends on its own; nothing is published
        try await Task.sleep(for: .seconds(7.2))                          // past the pool's 6 s and the second of margin
        #expect(x.openConnections == 8, "nothing runs on its own")
        #expect(ReplyView(await rt.pipeline.resolve(makeQuery("a.r.bench.example")))?.rcode == 0, "another resolver opens a connection")
        #expect(await Self.open(x, 0) == 0, "the ended exception's connections are closed")
        #expect(r.openConnections == 1)
        #expect(ReplyView(await rt.pipeline.resolve(makeQuery("b.x.bench.example")))?.rcode == 0, "ended: the main resolver answers")
        #expect(x.queries == 16, "nothing more was sent to the ended exception's resolver")
    }

    @Test func aReplacedRoutesConnectionsCloseAndLeaveTheListEmpty() async throws {
        let a = try T.Server(.answer), b = try T.Server(.answer)
        try await a.start(); try await b.start(); defer { a.stop(); b.stop() }
        let list = IdleConnections(), c = TestClock()
        let rt = Self.runtime(["A": a, "B": b], list, clock: c); defer { rt.stop() }
        let route = { (t: String) in RoutingPolicy(routes: [DomainRoute(domain: "z.bench.example", network: .publicInternet, target: t)], targets: [t: Self.target(t)]) }
        #expect(try await Self.publish(rt, route("A"), 1) == nil)
        #expect(await Self.burst(rt, "z.bench.example") == 16)
        #expect(await Self.open(a, 8) == 8 && list.countsForTesting().idle == 8)
        #expect(try await Self.publish(rt, route("B"), 2) == nil)
        #expect(await Self.open(a, 0) == 0, "the replaced route's resolver is closed after the drain grace")
        #expect(list.countsForTesting() == (idle: 0, owners: 0), "and nothing of it stays listed")
        #expect(await Self.burst(rt, "z.bench.example") == 16)
        #expect(a.queries == 16 && b.queries == 16, "every later name goes to the new resolver only")
    }
}

@Suite struct Phase7DescriptorLimitLogTests {
    @Test func aStartRecordsTheOpenFileLimit() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p7h-limit-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        _ = rt.start(options: nil)
        defer { rt.stop() }
        var l = rlimit(); getrlimit(RLIMIT_NOFILE, &l)
        let line = rt.diagnostics.recent(400).map(\.message).first { $0.hasPrefix("Open-file limit:") }
        #expect(line?.hasPrefix("Open-file limit: \(l.rlim_cur) (hard limit ") == true, "\(line ?? "none")")
    }
}

/// Opt-in: what the list adds to one query's take and hand-back. `DNS_BENCH_P7H_POOL=1 Scripts/test-package.sh --filter Phase7IdleConnectionCost` (Debug: the test target needs its Debug seams)
@Suite struct Phase7IdleConnectionCost {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P7H_POOL"] != nil)) func takeAndHandBack() {
        let rounds = 1_000_000, now = Date()
        for idleElsewhere in [0, 63, 128] {
            let list = IdleConnections()
            var others: [ConnectionPool<ScriptedPooled>] = []
            for i in 0..<idleElsewhere { var p = ConnectionPool<ScriptedPooled>(capacity: 8, maxAge: 6, registry: list); p.giveBack(ScriptedPooled("o\(i)"), now: now); others.append(p) }
            var pool = ConnectionPool<ScriptedPooled>(capacity: 8, maxAge: 6, registry: list)
            pool.giveBack(ScriptedPooled("c"), now: now)
            let t = BenchProbe.now()
            for _ in 0..<rounds { let c = pool.take(now: now)!; pool.giveBack(c, now: now) }
            let ns = Double(BenchProbe.now() - t) / Double(rounds)
            print(String(format: "P7HPOOLCOST idleElsewhere=%d perQueryNs=%.0f", idleElsewhere, ns))
            _ = others.count
        }
    }
}

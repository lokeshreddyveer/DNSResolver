import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// P3-10 route check, as the owner's Batch B review asked: it must never reject a route the system provides (CLAT, or its own NAT64
/// handling), a timeout or a transient condition is not evidence, it stays inside the 7 s deadline, it is cancelled and cleaned up,
/// and its concurrency is bounded. QUIC runs against the loopback DoQ server with the network path fixed by the test, so the results
/// do not depend on this Mac's network. Serialized: the cleanup check counts every route check in the process.
@Suite(.serialized) struct Phase3RouteCheckTests {
    typealias Server = Phase3StreamRecoveryTests.LoopbackDoQServer
    typealias E = RouteProbe.Evidence.Event
    static let dual = NetworkPathState(generation: 1, supportsIPv4: true, supportsIPv6: true)
    static let v4Only = NetworkPathState(generation: 1, supportsIPv4: true, supportsIPv6: false)
    /// An IPv6-only network: an IPv4 literal is reachable only through the system (CLAT or NAT64 handling).
    static let v6Only = NetworkPathState(generation: 1, supportsIPv4: false, supportsIPv6: true)

    static func decide(_ events: [E]) -> RouteProbe.Result {
        var ev = RouteProbe.Evidence()
        for e in events { if let d = ev.observe(e) { return d } }
        return ev.atBound
    }

    final class Counter: @unchecked Sendable {
        private let lock = NSLock(); private var now = 0, peak = 0, total = 0, cancelled = 0
        func enter() { lock.withLock { now += 1; total += 1; peak = max(peak, now) } }
        func leave(cancelled c: Bool = false) { lock.withLock { now -= 1; if c { cancelled += 1 } } }
        var counts: (peak: Int, total: Int, cancelled: Int) { lock.withLock { (peak, total, cancelled) } }
    }

    static func client(_ s: Server, addresses: [String] = ["127.0.0.1"], path: NetworkPathState,
                       check: (@Sendable (String, UInt16) async -> RouteProbe.Result)? = nil) -> DoQClient {
        var c = DNSProxyConfiguration(displayName: "Loopback", serverName: "doq.test.local", addresses: addresses, transport: .doq)
        c.port = s.port
        return DoQClient(config: c, recovery: .sequential, anchorsForTesting: [s.certificate], pathForTesting: path, routeCheckForTesting: check)
    }

    static func waitUntil(_ limit: Duration = .seconds(3), _ condition: () -> Bool) async {
        let end = ContinuousClock.now + limit
        while !condition(), ContinuousClock.now < end { try? await Task.sleep(for: .milliseconds(5)) }
    }

    // MARK: The evidence rule

    @Test func onlyAnExplicitNoRouteStandingAtTheBoundRejects() {
        #expect(Self.decide([.waiting(.ENETDOWN, pathSatisfied: false)]) == .unroutable)
        #expect(Self.decide([.waiting(.ENETUNREACH, pathSatisfied: false)]) == .unroutable)
        #expect(Self.decide([.failed(.EHOSTUNREACH)]) == .unroutable)
    }

    @Test func aTimeoutOrAnyOtherConditionLetsTheHandshakeGoAhead() {
        #expect(Self.decide([]) == .unknown, "nothing reported before the bound: a timeout is not evidence")
        #expect(Self.decide([.other]) == .unknown, "still preparing at the bound")
        #expect(Self.decide([.waiting(.ENETDOWN, pathSatisfied: true)]) == .unknown, "the connection's own path is satisfied")
        #expect(Self.decide([.waiting(.ECONNREFUSED, pathSatisfied: false)]) == .unknown, "not a no-route error")
        #expect(Self.decide([.waiting(nil, pathSatisfied: false)]) == .unknown, "a non-POSIX reason")
        #expect(Self.decide([.failed(.ETIMEDOUT)]) == .unknown)
        #expect(Self.decide([.failed(nil)]) == .unknown)
    }

    @Test func aTransientOrDelayedRouteIsNeverRejected() {
        #expect(Self.decide([.waiting(.ENETDOWN, pathSatisfied: false), .other]) == .unknown, "waiting, then preparing again")
        #expect(Self.decide([.waiting(.ENETDOWN, pathSatisfied: false), .ready]) == .routable, "the route appeared within the bound")
        #expect(Self.decide([.other, .waiting(.ENETDOWN, pathSatisfied: false), .waiting(.ENETDOWN, pathSatisfied: true)]) == .unknown)
    }

    // MARK: The real check: speed, cancellation, cleanup

    /// An unsatisfiable path (an interface this Mac does not have) stands in for a missing family; loopback for a routable one.
    @Test func theRealCheckSeparatesRoutableFromUnroutableAndCleansUp() async {
        let cellular = NWParameters.udp; cellular.requiredInterfaceType = .cellular
        let t0 = ContinuousClock.now
        #expect(await RouteProbe.udp(to: "127.0.0.1", port: 853, within: .milliseconds(250)) == .routable)
        #expect(ContinuousClock.now - t0 < .milliseconds(200), "ready as soon as a route exists, not at the bound")
        let t1 = ContinuousClock.now
        #expect(await RouteProbe.udp(to: "192.0.2.1", port: 853, within: .milliseconds(250), parameters: cellular) == .unroutable)
        let took = ContinuousClock.now - t1
        #expect(took >= .milliseconds(240) && took < .seconds(1), "given up at the bound, not a connect limit: \(took)")
        // Many at once, mixed, some cancelled: every connection is released.
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<24 {
                g.addTask {
                    let t = Task { await RouteProbe.udp(to: i % 2 == 0 ? "127.0.0.1" : "192.0.2.\(i)", port: 853, within: .milliseconds(250),
                                                        parameters: i % 2 == 0 ? .udp : cellular) }
                    if i % 3 == 0 { t.cancel() }
                    _ = await t.value
                }
            }
        }
        await Self.waitUntil { RouteProbe.liveForTesting == 0 }
        #expect(RouteProbe.liveForTesting == 0, "every check's connection reached .cancelled")
    }

    @Test func aCancelledCheckEndsAtOnce() async {
        let cellular = NWParameters.udp; cellular.requiredInterfaceType = .cellular
        let t = Task { await RouteProbe.udp(to: "192.0.2.1", port: 853, within: .seconds(30), parameters: cellular) }
        try? await Task.sleep(for: .milliseconds(20))
        let t0 = ContinuousClock.now
        t.cancel()
        #expect(await t.value == .unknown)
        #expect(ContinuousClock.now - t0 < .milliseconds(500))
    }

    // MARK: QUIC against the loopback server, path fixed by the test

    @Test func dualStackAndIPv4OnlyPathsRunNoCheck() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        for path in [Self.dual, Self.v4Only] {
            let n = Counter()
            let c = Self.client(s, path: path, check: { _, _ in n.enter(); n.leave(); return .unroutable })
            _ = try await c.query(makeQuery("plain.example.org"))
            #expect(n.counts.total == 0, "the path routes IPv4: no check, no change")
            await c.close()
        }
    }

    /// The simulated NAT64/CLAT case: the path reports no IPv4, yet the system routes the IPv4 literal (here, loopback). The real
    /// check sees the route and the handshake goes ahead; so does a check that only times out.
    @Test func aRouteTheSystemProvidesIsUsedOnAnIPv6OnlyPath() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let real = Self.client(s, path: Self.v6Only)
        #expect(try await real.query(makeQuery("nat64-real.example.org")).count >= 12)
        await real.close()
        let timedOut = Self.client(s, path: Self.v6Only, check: { _, _ in .unknown })
        #expect(try await timedOut.query(makeQuery("nat64-unknown.example.org")).count >= 12)
        await timedOut.close()
        #expect(s.queries == 2)
    }

    @Test func anUnreachableFamilyFailsFastSendsNothingAndIsNotRetried() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let n = Counter()
        let c = Self.client(s, path: Self.v6Only, check: { _, _ in n.enter(); n.leave(); return .unroutable })
        let t0 = ContinuousClock.now
        await #expect(throws: DNSProxyError.familyUnroutable(ipv6: false)) { _ = try await c.query(makeQuery("v4.example.org")) }
        #expect(ContinuousClock.now - t0 < .milliseconds(200))
        #expect(n.counts.total == 1, "one check, no retry")
        #expect(s.connections == 0 && s.queries == 0, "no QUIC packet reached the resolver")
        #expect(await c.transportSnapshot()?.lastConnection?.first?.outcome == FailureCause.noIPv4Route)
        await c.close()
    }

    /// A burst of lookups on a path with no route shares one connection attempt: at most one check per address at a time.
    @Test func checksAreBoundedUnderABurst() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let n = Counter()
        let c = Self.client(s, path: Self.v6Only, check: { _, _ in
            n.enter(); try? await Task.sleep(for: .milliseconds(100)); n.leave(); return .unroutable
        })
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<32 { g.addTask { _ = try? await c.query(makeQuery("burst-\(i).example.org")) } }
        }
        #expect(n.counts.peak == 1, "one address, one check at a time: \(n.counts)")
        #expect(n.counts.total <= 2, "the burst shares the attempt, and repeated failures pause reconnects: \(n.counts)")
        await c.close()
    }

    @Test func cancellingTheLookupCancelsTheCheck() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let n = Counter()
        let c = Self.client(s, path: Self.v6Only, check: { _, _ in
            n.enter()
            do { try await Task.sleep(for: .seconds(30)); n.leave() } catch { n.leave(cancelled: true) }
            return .unknown
        })
        let q = Task { try await c.query(makeQuery("cancel.example.org")) }
        await Self.waitUntil { n.counts.total == 1 }
        let t0 = ContinuousClock.now
        q.cancel()
        _ = try? await q.value
        await Self.waitUntil { n.counts.cancelled == 1 }
        #expect(n.counts.cancelled == 1 && ContinuousClock.now - t0 < .milliseconds(500))
        #expect(s.connections == 0)
        await c.close()
    }

    /// Two lookups share one attempt; cancelling one leaves the attempt running for the other.
    @Test func cancellingOneOfTwoLookupsKeepsTheSharedAttempt() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let n = Counter()
        let c = Self.client(s, path: Self.v6Only, check: { _, _ in
            n.enter(); try? await Task.sleep(for: .milliseconds(300)); n.leave(); return .unknown
        })
        let a = Task { try await c.query(makeQuery("keep-a.example.org")) }
        await Self.waitUntil { n.counts.total == 1 }
        let b = Task { try await c.query(makeQuery("keep-b.example.org")) }
        try await Task.sleep(for: .milliseconds(50))
        a.cancel()
        await #expect(throws: CancellationError.self) { _ = try await a.value }
        #expect(try await b.value.count >= 12, "the other lookup is answered on the attempt both shared")
        #expect(n.counts.total == 1 && s.connections == 1)
        await c.close()
    }

    /// Even a check that ignored cancellation and never finished could not hold a lookup past its 7 s deadline.
    @Test func aStuckCheckCannotOutlastTheSevenSecondDeadline() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s, path: Self.v6Only, check: { _, _ in
            await withCheckedContinuation { (k: CheckedContinuation<Void, Never>) in DispatchQueue.global().asyncAfter(deadline: .now() + 20) { k.resume() } }
            return .unknown
        })
        let p = DNSFilterPipeline(upstream: c)
        let t0 = ContinuousClock.now
        let r = await p.resolve(makeQuery("stuck.example.org"))
        let took = ContinuousClock.now - t0
        #expect(r.map { Int($0[$0.startIndex + 3] & 0x0F) } == 2, "SERVFAIL")
        #expect(took >= .milliseconds(6_800) && took < .milliseconds(7_600), "\(took)")
        await c.close()
    }

    /// Dual-stack with a blackholed IPv6 address (nothing listens on ::1 at that port, so the QUIC handshake gets no answer): the IPv4
    /// address starts one stagger later and wins; the IPv6 attempt is stopped. The next connection on this path starts with IPv4.
    @Test func aBlackholedIPv6AddressCostsOneStagger() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s, addresses: ["127.0.0.1", "::1"], path: Self.dual)
        let t0 = ContinuousClock.now
        #expect(try await c.query(makeQuery("blackhole.example.org")).count >= 12)
        let took = ContinuousClock.now - t0
        let a = try #require(await c.transportSnapshot()?.lastConnection)
        #expect(a.first?.family == "IPv6", "IPv6 first on a dual-stack path")
        #expect(a.contains { $0.family == "IPv4" && $0.outcome == "connected" })
        #expect(took < .milliseconds(1_500), "about one stagger plus a loopback handshake: \(took)")
        await c.close()
        let order = c.plannerForTesting.order(for: Self.dual)
        #expect(order.first == 0, "IPv4 first for the rest of this path generation")
    }
}

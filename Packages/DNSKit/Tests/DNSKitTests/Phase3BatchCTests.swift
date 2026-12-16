import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// Phase 3 Batch C: recovery after a route change (P3-01), Degraded after recovery (P3-02), the adaptive connection limit inside
/// the 7 s deadline (P3-08), and DoQ's own load-shedding code (P3-09).
@Suite(.serialized) struct Phase3BatchCTests {
    typealias Server = Phase3StreamRecoveryTests.LoopbackDoQServer

    /// A resolver that answers NOERROR (or the given rcode), can be switched off, can be slowed, and records the query budget it saw.
    final class Fake: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock()
        private var _works = true, _rcode: UInt8 = 0, _delay: Duration = .zero, _calls = 0
        private var _budgets: [ContinuousClock.Instant?] = []
        var works: Bool { get { lock.withLock { _works } } set { lock.withLock { _works = newValue } } }
        var rcode: UInt8 { get { lock.withLock { _rcode } } set { lock.withLock { _rcode = newValue } } }
        var delay: Duration { get { lock.withLock { _delay } } set { lock.withLock { _delay = newValue } } }
        var calls: Int { lock.withLock { _calls } }
        var budgets: [ContinuousClock.Instant?] { lock.withLock { _budgets } }
        func query(_ m: Data) async throws -> Data {
            let (works, rcode, delay) = lock.withLock { _calls += 1; _budgets.append(QueryBudget.deadline); return (_works, _rcode, _delay) }
            if delay > .zero { try await Task.sleep(for: delay) }
            guard works else { throw DNSProxyError.timeout }
            return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60, rcode: rcode)
        }
        func close() async {}
    }

    final class Flag: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        func hit() { lock.withLock { n += 1 } }
        var count: Int { lock.withLock { n } }
    }

    static func rcode(_ d: Data?) -> Int { d.map { Int($0[$0.startIndex + 3] & 0x0F) } ?? -1 }

    // MARK: P3-01 recovery after a route change

    @Test func onlyASoundReplyFromTheChosenResolverOnTheCurrentRouteCountsAsRecovery() async throws {
        let up = Fake(), p = DNSFilterPipeline(upstream: up), fired = Flag()
        _ = await p.resolve(makeQuery("cached.example.org"))                 // cached before the change
        await p.networkPathChanged()
        p.watchRecovery { fired.hit() }
        _ = await p.resolve(makeQuery("cached.example.org"))
        #expect(fired.count == 0, "a cache hit proves nothing about the route")
        _ = await p.resolve(makeQuery("localhost"))
        #expect(fired.count == 0, "a locally answered name proves nothing")
        up.rcode = 2
        _ = await p.resolve(makeQuery("servfail.example.org"))
        #expect(fired.count == 0, "SERVFAIL is not the proof the verification asks for")
        up.rcode = 0
        _ = await p.resolve(makeQuery("fresh.example.org"))
        #expect(fired.count == 1, "the first NOERROR reply from the chosen resolver")
        _ = await p.resolve(makeQuery("again.example.org"))
        #expect(fired.count == 1, "once")
    }

    @Test func aFallbackAnswerIsNotRecovery() async throws {
        let primary = Fake(), secondary = Fake(), fired = Flag()
        primary.works = false
        let p = DNSFilterPipeline(upstream: FallbackUpstream(primary: primary, secondary: secondary))
        p.watchRecovery { fired.hit() }
        #expect(Self.rcode(await p.resolve(makeQuery("via-fallback.example.org"))) == 0)
        #expect(fired.count == 0, "the fallback answered, not the chosen resolver")
        primary.works = true
        _ = await p.resolve(makeQuery("still-cooling.example.org"))           // the primary's cool-down is still running
        #expect(fired.count == 0)
    }

    @Test func aReplyFromBeforeTheChangeIsNotRecovery() async throws {
        let up = Fake(), p = DNSFilterPipeline(upstream: up), fired = Flag()
        up.delay = .milliseconds(300)
        async let old = p.resolve(makeQuery("old-route.example.org"))
        try await Task.sleep(for: .milliseconds(50))
        await p.networkPathChanged()
        p.watchRecovery { fired.hit() }
        _ = await old
        #expect(fired.count == 0, "sent on the previous network generation")
        up.delay = .zero
        _ = await p.resolve(makeQuery("new-route.example.org"))
        #expect(fired.count == 1)
    }

    private func runtime(_ up: Fake) -> ProxyRuntime {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p3c-\(UUID().uuidString)")
        return ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in up }, verificationTimeout: .milliseconds(500), extensionBuild: "test")
    }
    private let cfg = DNSProxyConfiguration(displayName: "R", serverName: "r.test.example", addresses: ["192.0.2.1"], transport: .tls)

    /// The latch (P3-01): one failed check after a change used to keep "could not be verified on the new route" until the next change,
    /// however well lookups went. Now the first lookup the resolver answers on the new route clears it; history is not touched.
    @Test func aFailedRouteCheckClearsOnTheFirstAnsweredLookupNotOnACacheHit() async throws {
        let up = Fake(), rt = runtime(up)
        _ = await rt.switchResolver(try JSONEncoder().encode(cfg), generation: 30)
        _ = await rt.pipeline.resolve(makeQuery("cached.example.org"))
        up.works = false
        await rt.handlePathChange()
        #expect(rt.routeCheckForTesting()?.failure != nil && rt.routeCheckForTesting()?.verifiedAt == nil)
        _ = await rt.pipeline.resolve(makeQuery("fails.example.org"))       // still failing: a real failure, counted
        let failedBefore = rt.pipeline.stats().failed
        _ = await rt.pipeline.resolve(makeQuery("cached.example.org"))      // served from the cache
        #expect(rt.routeCheckForTesting()?.failure != nil, "a cache hit does not clear it")
        up.works = true
        #expect(Self.rcode(await rt.pipeline.resolve(makeQuery("works.example.org"))) == 0)
        let rc = try #require(rt.routeCheckForTesting())
        #expect(rc.verifiedAt != nil && rc.failure == nil && rc.verifiedByLookup == true)
        #expect(rt.pipeline.stats().failed == failedBefore, "the earlier failures stay counted")
        #expect(await rt.statusReport().routeCheck?.verifiedAt != nil)
    }

    @Test func aCheckThatFailsAfterALookupProvedTheRouteDoesNotOverwriteIt() async throws {
        let up = Fake(), rt = runtime(up)
        _ = await rt.switchResolver(try JSONEncoder().encode(cfg), generation: 31)
        up.delay = .milliseconds(700)                                       // the route check (500 ms limit) will time out
        async let change: Void = rt.handlePathChange()
        try await Task.sleep(for: .milliseconds(100))
        up.delay = .milliseconds(10)
        _ = await rt.pipeline.resolve(makeQuery("proves.example.org"))
        await change
        let rc = try #require(rt.routeCheckForTesting())
        #expect(rc.verifiedAt != nil && rc.failure == nil, "the lookup's proof stands")
    }

    // MARK: P3-02 Degraded after recovery

    static func report(failed: UInt64, total: UInt64, answers: Int?, failures: Int) -> ProxyStatusReport {
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: "t", processID: 7, generation: 1), applied: nil, lastUpstreamSuccess: nil,
                                  lastUpstreamFailure: nil, consecutiveFailures: failures, filteringEnabled: false, filterRules: 0, servingFromFallback: false)
        var s = DNSProxyStats(); s.recentTotal = total; s.recentFailed = failed
        var o = QueryOutcomes(s); o.generation = 1
        r.outcomes = o; r.consecutiveAnswers = answers
        return r
    }

    @Test func degradedEndsWhenTheResolverHasRecoveredWithoutErasingTheMinute() {
        var latch = HealthLatch()
        do { let v = latch.update(Self.report(failed: 20, total: 40, answers: 0, failures: 3)); #expect(v, "an outage: Degraded") }
        do { let v = latch.update(Self.report(failed: 20, total: 45, answers: 5, failures: 0)); #expect(v, "five answers: not yet") }
        let after = Self.report(failed: 20, total: 50, answers: 10, failures: 0)
        let recovered = latch.update(after)
        #expect(!recovered && latch.recoveredAfterOutage, "ten in a row: the outage is over")
        #expect(after.outcomes?.recentSummary == "20 of 50 lookups failed in the last minute", "the minute's failures are still reported")
        do { let v = latch.update(Self.report(failed: 21, total: 51, answers: 0, failures: 1)); #expect(v, "a new failure: Degraded again, at once") }
    }

    @Test func anOlderExtensionWithoutTheStreakBehavesAsBefore() {
        var latch = HealthLatch()
        do { let v = latch.update(Self.report(failed: 20, total: 40, answers: nil, failures: 0)); #expect(v) }
        do { let v = latch.update(Self.report(failed: 5, total: 40, answers: nil, failures: 0)); #expect(v, "12.5 %: above the 10 % exit, still Degraded") }
        let low = latch.update(Self.report(failed: 3, total: 40, answers: nil, failures: 0))
        #expect(!low)
    }

    @Test func theStreakCountsUpstreamAnswersOnly() async {
        let up = Fake(), p = DNSFilterPipeline(upstream: up)
        for i in 0..<3 { _ = await p.resolve(makeQuery("s\(i).example.org")) }
        #expect(p.upstreamHealth().consecutiveAnswers == 3)
        _ = await p.resolve(makeQuery("s0.example.org"))                    // cached
        #expect(p.upstreamHealth().consecutiveAnswers == 3)
        up.works = false
        _ = await p.resolve(makeQuery("down.example.org"))
        #expect(p.upstreamHealth().consecutiveAnswers == 0 && p.upstreamHealth().consecutiveFailures == 1)
    }

    /// The streak that ends Degraded (P3-02) counts only sound replies from the chosen resolver on the current network: a fallback
    /// answer means the chosen resolver just failed (or is cooling down), so it restarts the streak; a reply sent before a network
    /// change neither extends nor restarts it; and a network change restarts it.
    @Test func theStreakCountsOnlyTheChosenResolverOnTheCurrentNetwork() async throws {
        let primary = Fake(), secondary = Fake()
        let p = DNSFilterPipeline(upstream: FallbackUpstream(primary: primary, secondary: secondary))
        for i in 0..<3 { _ = await p.resolve(makeQuery("a\(i).example.org")) }
        #expect(p.upstreamHealth().consecutiveAnswers == 3)
        primary.works = false
        _ = await p.resolve(makeQuery("via-fallback.example.org"))
        _ = await p.resolve(makeQuery("via-fallback-2.example.org"))
        #expect(p.upstreamHealth().consecutiveAnswers == 0, "fallback answers are not the chosen resolver's")

        let up = Fake(), q = DNSFilterPipeline(upstream: up)
        for i in 0..<2 { _ = await q.resolve(makeQuery("b\(i).example.org")) }
        #expect(q.upstreamHealth().consecutiveAnswers == 2)
        up.delay = .milliseconds(300)
        async let old = q.resolve(makeQuery("old-network.example.org"))
        try await Task.sleep(for: .milliseconds(50))
        await q.networkPathChanged()
        #expect(q.upstreamHealth().consecutiveAnswers == 0, "a new network starts a new streak")
        _ = await old
        #expect(q.upstreamHealth().consecutiveAnswers == 0, "a reply sent on the previous network does not count")
        up.delay = .zero
        _ = await q.resolve(makeQuery("new-network.example.org"))
        #expect(q.upstreamHealth().consecutiveAnswers == 1)
    }

    // MARK: P3-08 adaptive connection limit

    @Test func theLimitKeepsTheOldValueOnAHealthyRoute() {
        let l = ConnectLimit()
        #expect(l.adaptive == .seconds(4), "no samples")
        for _ in 0..<10 { l.noteConnected(after: .milliseconds(40)) }
        #expect(l.adaptive == .seconds(4), "fast connections never shorten it: failure detection is unchanged")
    }

    @Test func slowAndTimedOutConnectionsRaiseItUpToTheCeiling() {
        let l = ConnectLimit()
        for ms in [1_500, 2_000, 2_400] { l.noteConnected(after: .milliseconds(ms)) }
        #expect(l.adaptive == .milliseconds(4_800), "twice the 90th percentile")
        l.noteTimedOut(after: .seconds(4))
        #expect(l.adaptive == .seconds(6), "a timed-out attempt counts as at least its limit; capped at 6 s")
        l.forget()
        #expect(l.adaptive == .seconds(4), "a new network starts again")
    }

    @Test func theLimitNeverReachesPastTheLookupsDeadline() {
        let l = ConnectLimit(), now = ContinuousClock.now
        for _ in 0..<5 { l.noteTimedOut(after: .seconds(4)) }
        #expect(l.limit(now: now, deadline: nil) == .seconds(6), "outside a lookup (verification): the adaptive value")
        #expect(l.limit(now: now, deadline: now + .seconds(7)) == .seconds(6))
        #expect(l.limit(now: now, deadline: now + .seconds(3)) == .milliseconds(2_500), "the remaining time minus the exchange reserve")
        #expect(l.limit(now: now, deadline: now + .milliseconds(300)) == ConnectLimit.minimum)
    }

    @Test func aCancelledAttemptTeachesNothing() async {
        let l = ConnectLimit()
        let t = Task { try await l.run(.seconds(5)) { try await Task.sleep(for: .seconds(30)) } }
        try? await Task.sleep(for: .milliseconds(30)); t.cancel(); _ = try? await t.value
        for _ in 0..<3 { l.noteConnected(after: .milliseconds(10)) }
        #expect(l.adaptive == .seconds(4))
        await #expect(throws: DNSProxyError.timeout) { try await l.run(.milliseconds(50)) { try await Task.sleep(for: .seconds(5)) } }
        l.noteTimedOut(after: .seconds(5)); l.noteTimedOut(after: .seconds(5))
        #expect(l.adaptive == .seconds(6), "the 50 ms timeout and the two 5 s ones were recorded")
    }

    @Test func theTransportSeesTheLookupsDeadline() async {
        let up = Fake(), p = DNSFilterPipeline(upstream: up)
        let t0 = ContinuousClock.now
        _ = await p.resolve(makeQuery("budget.example.org"))
        let d = try? #require(up.budgets.first ?? nil)
        #expect(d.map { $0 - t0 > .milliseconds(6_900) && $0 - t0 < .milliseconds(7_100) } == true, "arrival + 7 s")
    }

    /// The limit at its ceiling and a resolver whose handshake never completes (nothing listens): the lookup still ends at 7 s.
    @Test func aLongConnectLimitStillEndsAtTheSevenSecondDeadline() async throws {
        let s = try Server(.answer); try await s.start()
        let port = s.port; s.stop()                                         // nothing answers on this port now
        var c = DNSProxyConfiguration(displayName: "Gone", serverName: "doq.test.local", addresses: ["127.0.0.1"], transport: .doq)
        c.port = port
        let client = DoQClient(config: c, recovery: .sequential, anchorsForTesting: [s.certificate])
        for _ in 0..<5 { client.connectLimitForTesting.noteTimedOut(after: .seconds(4)) }
        #expect(client.connectLimitForTesting.adaptive == .seconds(6))
        let p = DNSFilterPipeline(upstream: client)
        let t0 = ContinuousClock.now
        #expect(Self.rcode(await p.resolve(makeQuery("slow-route.example.org"))) == 2)
        let took = ContinuousClock.now - t0
        #expect(took >= .milliseconds(6_800) && took < .milliseconds(7_600), "\(took)")
        await client.close()
    }

    // MARK: P3-09 DOQ_EXCESSIVE_LOAD

    @Test func onlyDoQsApplicationCodeFourIsLoadShedding() {
        let unset = UInt64.max
        #expect(DoQClient.excessiveLoad(streamCode: 4, connectionCode: unset) == .doqExcessiveLoad(connection: false))
        #expect(DoQClient.excessiveLoad(streamCode: unset, connectionCode: 4) == .doqExcessiveLoad(connection: true))
        #expect(DoQClient.excessiveLoad(streamCode: unset, connectionCode: unset) == nil, "a transport CONNECTION_CLOSE 0x4 sets neither")
        for other: UInt64 in [0, 1, 2, 3, 5] { #expect(DoQClient.excessiveLoad(streamCode: other, connectionCode: other) == nil) }
        #expect(LoadShedding.signal(DNSProxyError.doqExcessiveLoad(connection: true)) == .closedByPeer)
        #expect(LoadShedding.signal(DNSProxyError.doqExcessiveLoad(connection: false)) == .rateLimited(retryAfter: nil))
        // The number 4 anywhere else is not load: EINTR, an HTTP/2 code, an HTTP status.
        #expect(LoadShedding.signal(NWError.posix(.EINTR)) == .none)
        #expect(LoadShedding.signal(DNSProxyError.http2(code: 4)) == .none)
        #expect(LoadShedding.signal(DNSProxyError.httpStatus(4)) == .none)
        #expect(FailureCause.classify(DNSProxyError.doqExcessiveLoad(connection: true)) == "rate limited by resolver")
    }

    /// A resolver that resets every stream with DOQ_EXCESSIVE_LOAD: the retry budget is unchanged (three tries), the working
    /// connection is kept rather than replaced (a reconnect would add load), and under a burst (load, as the pacer's own evidence
    /// rule requires) the pacer slows down.
    @Test func aStreamResetForLoadSlowsThePacerAndKeepsTheConnection() async throws {
        let s = try Server(.resetStream(4)); try await s.start(); defer { s.stop() }
        let c = Phase3StreamRecoveryTests.client(s, .sequential)
        await #expect(throws: DNSProxyError.doqExcessiveLoad(connection: false)) { _ = try await c.query(makeQuery("load.example.org")) }
        #expect(s.queries == 3, "three tries, as before")
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<40 { g.addTask { _ = try? await c.query(makeQuery("burst-\(i).example.org")) } }
        }
        #expect(s.connections == 1, "the connection was kept throughout")
        let t = try #require(await c.transportSnapshot())
        #expect(t.overloadEvents >= 1, "the pacer was told: \(t)")
        await c.close()
    }

    @Test func aStreamResetWithAnotherCodeIsNotLoad() async throws {
        let s = try Server(.resetStream(2)); try await s.start(); defer { s.stop() }
        let c = Phase3StreamRecoveryTests.client(s, .sequential)
        _ = try? await c.query(makeQuery("protocol.example.org"))
        #expect(await c.transportSnapshot()?.overloadEvents == 0)
        await c.close()
    }
}

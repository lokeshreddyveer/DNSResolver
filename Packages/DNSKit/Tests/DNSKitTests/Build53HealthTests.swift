import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Build 53: transport health and resolution health are measured apart. A valid SERVFAIL or REFUSED from a reachable resolver is
/// an answer about the name, not a broken connection: it no longer enters the transport failure window, and it has its own
/// window and latch so that widespread resolution errors are still reported. REFUSED is never treated as intentional blocking.
@Suite struct TransportVersusResolutionWindowTests {
    func counter() -> StatsCounter { let c = StatsCounter(); c.startEra(name: "r"); return c }

    @Test func aControlDLikeShareOfRefusedAnswersDoesNotDegradeEitherHealth() {
        let c = counter()
        for _ in 0..<80 { c.bump { $0.total += 1; $0.allowed += 1 } }
        for _ in 0..<20 { c.bump { $0.total += 1; $0.upstreamRefused += 1 } }
        let o = QueryOutcomes(c.snapshot())
        #expect(o.recentTotal == 100 && o.recentFailed == 0 && o.recentResolverErrors == 20)
        #expect(!o.recentlyDegraded(previously: false), "a 20% REFUSED share is not a transport failure")
        #expect(!o.recentlyResolutionDegraded(previously: false), "and is below the resolution enter rate")
        #expect(o.recentResolutionSummary?.contains("20 of 100") == true)
        #expect(o.summary?.contains("20 refused by the resolver") == true, "the session summary still names them")
    }

    @Test func transportFailuresStillDegradeOnTheirOwn() {
        let c = counter()
        for _ in 0..<15 { c.bump { $0.total += 1; $0.allowed += 1 } }
        for _ in 0..<5 { c.bump { $0.total += 1; $0.failed += 1 } }
        let o = QueryOutcomes(c.snapshot())
        #expect(o.recentFailed == 5 && o.recentResolverErrors == 0)
        #expect(o.recentlyDegraded(previously: false), "25% timeouts are above the 20% enter rate")
        #expect(!o.recentlyResolutionDegraded(previously: false))
    }

    @Test func mixedFailuresAreSplitNotDoubleCounted() {
        let c = counter()
        for _ in 0..<10 { c.bump { $0.total += 1; $0.allowed += 1 } }
        for _ in 0..<4 { c.bump { $0.total += 1; $0.failed += 1 } }
        for _ in 0..<3 { c.bump { $0.total += 1; $0.upstreamServfail += 1 } }
        for _ in 0..<3 { c.bump { $0.total += 1; $0.upstreamRefused += 1 } }
        let s = c.snapshot()
        #expect(s.recentTotal == 20 && s.recentFailed == 4 && s.recentResolverErrors == 6)
    }

    @Test func localAnswersStayOutOfBothWindows() {
        let c = counter()
        for _ in 0..<100 { c.bump { $0.total += 1; $0.blocked += 1 } }
        for _ in 0..<100 { c.bump { $0.total += 1; $0.cached += 1; $0.allowed += 1 } }
        let s = c.snapshot()
        #expect(s.recentTotal == 0 && s.recentFailed == 0 && s.recentResolverErrors == 0)
    }

    @Test func belowTheMinimumSampleNothingIsReported() {
        let c = counter()
        for _ in 0..<19 { c.bump { $0.total += 1; $0.upstreamServfail += 1 } }
        let o = QueryOutcomes(c.snapshot())
        #expect(o.recentResolutionErrorRate == 0 && !o.recentlyResolutionDegraded(previously: false) && o.recentResolutionSummary == nil)
    }

    @Test func outcomesFromAnOlderExtensionDecodeWithoutResolutionCounts() throws {
        let old = #"{"total":3,"failed":1,"failedInWarmup":0,"upstreamServfail":0,"failedBy":{"resolver timeout":1},"recentTotal":30,"recentFailed":1}"#
        let o = try JSONDecoder().decode(QueryOutcomes.self, from: Data(old.utf8))
        #expect(o.recentResolverErrors == nil && o.recentResolutionErrorRate == 0 && o.recentResolutionSummary == nil)
        let stats = #"{"total":2,"allowed":2,"blocked":0,"rewritten":0,"cached":0,"failed":0,"since":0,"filterRules":0,"filteringEnabled":false,"upstream":"x"}"#
        #expect(try JSONDecoder().decode(DNSProxyStats.self, from: Data(stats.utf8)).recentResolverErrors == 0)
    }
}

/// The resolution latch has its own hysteresis (enter 50%, exit 25%) and resets with the process or generation, like the
/// transport latch. Neither latch is set by the other's errors.
@Suite struct ResolutionLatchTests {
    func report(pid: Int32 = 10, generation: Int = 1, failed: UInt64 = 0, resolverErrors: UInt64) -> ProxyStatusReport {
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: "t", processID: pid, generation: 1), applied: nil, lastUpstreamSuccess: nil,
                                  lastUpstreamFailure: nil, consecutiveFailures: 0, filteringEnabled: true, filterRules: 0, servingFromFallback: false)
        var o = QueryOutcomes(DNSProxyStats())
        o.generation = generation; o.recentTotal = 40; o.recentFailed = failed; o.recentResolverErrors = resolverErrors
        r.outcomes = o
        return r
    }

    @Test func entersAtHalfHoldsBetweenRatesAndExitsBelowAQuarter() {
        var l = HealthLatch()
        l.update(report(resolverErrors: 19)); #expect(!l.resolutionDegraded, "47.5% is below the enter rate")
        l.update(report(resolverErrors: 20)); #expect(l.resolutionDegraded, "50% enters")
        l.update(report(resolverErrors: 10)); #expect(l.resolutionDegraded, "25% holds: between exit and enter")
        l.update(report(resolverErrors: 9)); #expect(!l.resolutionDegraded, "22.5% exits")
        l.update(report(resolverErrors: 15)); #expect(!l.resolutionDegraded, "37.5% does not re-enter once cleared")
    }

    @Test func resolutionErrorsNeverSetTheTransportLatch() {
        var l = HealthLatch()
        let transport = l.update(report(resolverErrors: 40))
        #expect(!transport && !l.degraded && l.resolutionDegraded)
    }

    @Test func transportFailuresNeverSetTheResolutionLatch() {
        var l = HealthLatch()
        let transport = l.update(report(failed: 20, resolverErrors: 0))
        #expect(transport && !l.resolutionDegraded)
    }

    @Test func aNewProcessOrGenerationStartsClean() {
        var l = HealthLatch()
        l.update(report(resolverErrors: 30)); #expect(l.resolutionDegraded)
        l.update(report(pid: 11, resolverErrors: 12)); #expect(!l.resolutionDegraded, "30% in a new process does not inherit the latch")
        l.update(report(pid: 11, resolverErrors: 30)); #expect(l.resolutionDegraded)
        l.update(report(pid: 11, generation: 2, resolverErrors: 12)); #expect(!l.resolutionDegraded, "a new generation starts clean")
    }

    @Test func aReportWithoutOutcomesClearsIt() {
        var l = HealthLatch()
        l.update(report(resolverErrors: 30))
        var bare = report(resolverErrors: 0); bare.outcomes = nil
        l.update(bare)
        #expect(!l.resolutionDegraded)
    }
}

/// The consecutive resolver-error streak counts different questions: a client retrying one name that the resolver refuses
/// does not by itself make the resolver look broken. A real answer resets the streak; a transport failure does not.
@Suite struct ResolverErrorStreakTests {
    func pipe(_ rcode: @escaping @Sendable (String) -> UInt8?) -> DNSFilterPipeline {
        DNSFilterPipeline(upstream: MockUpstream { m in
            let name = DNSWire.parse([UInt8](m)).map { String(decoding: $0.qname, as: UTF8.self) } ?? ""
            guard let rc = rcode(name) else { return nil }                       // nil: a timeout (transport failure)
            var r = [UInt8](makeResponse(for: m)); r[3] = 0x80 | rc; return Data(r)
        })
    }

    @Test func repeatsOfOneQuestionDoNotExtendTheStreak() async {
        let p = pipe { _ in 5 }
        for _ in 0..<8 { _ = await p.resolve(makeQuery("refused.example.org")) }
        #expect(p.upstreamHealth().consecutiveResolverErrors == 1)
    }

    @Test func differentQuestionsDo() async {
        let p = pipe { _ in 2 }
        for i in 0..<5 { _ = await p.resolve(makeQuery("s\(i).example.org")) }
        #expect(p.upstreamHealth().consecutiveResolverErrors == 5)
    }

    @Test func aDifferentTypeIsADifferentQuestion() async {
        let p = pipe { _ in 5 }
        _ = await p.resolve(makeQuery("one.example.org", type: 1))
        _ = await p.resolve(makeQuery("one.example.org", type: 28))
        _ = await p.resolve(makeQuery("one.example.org", type: 28))
        #expect(p.upstreamHealth().consecutiveResolverErrors == 2)
    }

    @Test func interleavedRepeatsCountOnlyTheChanges() async {
        let p = pipe { _ in 5 }
        for n in ["a", "a", "b", "b", "a"] { _ = await p.resolve(makeQuery("\(n).example.org")) }
        #expect(p.upstreamHealth().consecutiveResolverErrors == 3, "a → b → a are three different consecutive questions")
    }

    @Test func aRealAnswerResetsTheStreakAndTheRememberedQuestion() async {
        let p = pipe { $0.hasPrefix("ok") ? 0 : 5 }
        _ = await p.resolve(makeQuery("bad.example.org"))
        _ = await p.resolve(makeQuery("bad2.example.org"))
        #expect(p.upstreamHealth().consecutiveResolverErrors == 2)
        _ = await p.resolve(makeQuery("ok.example.org"))
        #expect(p.upstreamHealth().consecutiveResolverErrors == 0 && p.upstreamHealth().lastSuccess != nil)
        _ = await p.resolve(makeQuery("bad2.example.org"))
        #expect(p.upstreamHealth().consecutiveResolverErrors == 1, "after an answer the same question starts a new streak")
    }

    @Test func nxdomainResetsLikeAnAnswer() async {
        let p = pipe { $0.hasPrefix("nx") ? 3 : 2 }
        _ = await p.resolve(makeQuery("s1.example.org"))
        _ = await p.resolve(makeQuery("nx.example.org"))
        #expect(p.upstreamHealth().consecutiveResolverErrors == 0)
    }

    @Test func aTimeoutIsATransportFailureAndLeavesTheResolverStreakAlone() async {
        let p = pipe { $0.hasPrefix("slow") ? nil : 2 }
        _ = await p.resolve(makeQuery("s1.example.org"))
        _ = await p.resolve(makeQuery("slow.example.org"))
        let h = p.upstreamHealth()
        #expect(h.consecutiveFailures >= 1 && h.consecutiveResolverErrors == 1)
    }
}

/// Fix 2: a running proxy is never stopped by an ordinary resolver change. Only the explicit Repair restarts it; any other
/// start request that finds it running leaves it alone, and the caller changes the resolver in place.
@Suite struct StartDecisionTests {
    @Test func onlyRepairRestartsARunningProxy() {
        #expect(ProxyRecovery.startDecision(enabledNow: false, forceRestart: false) == .start)
        #expect(ProxyRecovery.startDecision(enabledNow: false, forceRestart: true) == .start)
        #expect(ProxyRecovery.startDecision(enabledNow: true, forceRestart: true) == .restart)
        #expect(ProxyRecovery.startDecision(enabledNow: true, forceRestart: false) == .alreadyRunning)
    }
}

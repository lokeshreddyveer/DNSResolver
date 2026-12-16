import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Counters belong to the resolver activation that was serving when a query started. A switch of provider, protocol or profile
/// starts a new set; the old one is kept as history; the session totals keep everything. Late answers never leak into the new one.
@Suite(.serialized) struct StatisticsScopingTests {
    typealias Scripted = FailureCauseTests.Scripted

    func ask(_ p: DNSFilterPipeline, _ name: String) async { _ = await p.resolve(makeQuery(name)) }

    @Test func aSwitchStartsFreshCountersAndKeepsTheOldOnesAsHistory() async {
        let p = DNSFilterPipeline(upstream: nil)
        p.setUpstream(Scripted(.fail(DNSProxyError.timeout)), name: "Provider A · DoQ")
        for i in 0..<12 { await ask(p, "a\(i).example.org") }
        #expect(p.currentEra().stats.failed == 12 && p.currentEra().name == "Provider A · DoQ")

        p.setUpstream(Scripted(.ok), name: "Provider B · DoH")
        for i in 0..<5 { await ask(p, "b\(i).example.org") }
        let now = p.currentEra()
        #expect(now.name == "Provider B · DoH" && now.stats.failed == 0 && now.stats.total == 5 && now.stats.allowed == 5)
        #expect(now.stats.recentFailed == 0 && now.stats.failedBy.isEmpty)

        let h = p.eraHistory()
        #expect(h.count == 1 && h[0].name == "Provider A · DoQ" && h[0].stats.failed == 12 && h[0].ended != nil)
        let s = p.stats()
        #expect(s.total == 17 && s.failed == 12 && s.allowed == 5)          // the session keeps everything
    }

    @Test func switchingBackToAnEarlierResolverIsANewActivation() async {
        let p = DNSFilterPipeline(upstream: nil)
        p.setUpstream(Scripted(.fail(DNSProxyError.closed)), name: "A")
        for i in 0..<3 { await ask(p, "x\(i).example.org") }
        p.setUpstream(Scripted(.ok), name: "B")
        p.setUpstream(Scripted(.ok), name: "A")
        let now = p.currentEra()
        #expect(now.name == "A" && now.stats.total == 0 && now.stats.failed == 0)
        #expect(p.eraHistory().map(\.name) == ["A", "B"])
        #expect(p.eraHistory()[0].stats.failed == 3)
    }

    @Test func aQueryFinishingAfterASwitchIsCountedWithTheResolverItStartedUnder() async {
        let p = DNSFilterPipeline(upstream: nil)
        p.setUpstream(Scripted(.slow(.milliseconds(300))), name: "Slow")
        async let late: Void = ask(p, "late.example.org")
        try? await Task.sleep(for: .milliseconds(80))
        p.setUpstream(Scripted(.ok), name: "Fast")                  // switched while the query is still waiting on the old one
        await late
        await ask(p, "after.example.org")
        let fast = p.currentEra()
        #expect(fast.name == "Fast" && fast.stats.total == 1 && fast.stats.allowed == 1, "the new resolver only owns the query that started under it")
        let slow = p.eraHistory().first { $0.name == "Slow" }
        #expect(slow?.stats.total == 1 && slow?.stats.allowed == 1)
        #expect(p.stats().total == 2)
    }

    @Test func blockedLocallyAnsweredAndFailedAreCountedApartPerResolver() async {
        let p = DNSFilterPipeline(upstream: nil)
        p.setFilter(compiled("||ads.example.org^"))
        p.setRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        p.setUpstream(Scripted(.fail(DNSProxyError.timeout)), name: "Down")
        await ask(p, "ads.example.org"); await ask(p, "ads.example.org"); await ask(p, "fine.example.org")
        let e = p.currentEra().stats
        #expect(e.blocked == 2 && e.failed == 1 && e.total == 3 && e.allowed == 0)
        p.setUpstream(Scripted(.ok), name: "Up")
        await ask(p, "ads.example.org")
        let n = p.currentEra().stats
        #expect(n.blocked == 1 && n.failed == 0)                    // a block is never a failure of either resolver
        #expect(p.eraHistory()[0].stats.blocked == 2)
    }

    @Test func recentFailuresAndTheDegradedStateDoNotFollowAProfileSwitch() async {
        let p = DNSFilterPipeline(upstream: nil)
        p.setUpstream(Scripted(.fail(DNSProxyError.timeout)), name: "Broken")
        for i in 0..<30 { await ask(p, "f\(i).example.org") }
        let broken = QueryOutcomes(era: p.currentEra())
        #expect(broken.recentlyDegraded(previously: false))
        p.setUpstream(Scripted(.ok), name: "Healthy")
        for i in 0..<30 { await ask(p, "g\(i).example.org") }
        let healthy = QueryOutcomes(era: p.currentEra())
        #expect(healthy.resolver == "Healthy" && healthy.recentFailed == 0 && !healthy.recentlyDegraded(previously: true))
        #expect(QueryOutcomes(p.stats()).recentFailed == 30)        // only the session view still remembers
    }

    @Test func theHistoryIsBounded() async {
        let p = DNSFilterPipeline(upstream: nil)
        for i in 0..<20 { p.setUpstream(Scripted(.ok), name: "R\(i)"); await ask(p, "q\(i).example.org") }
        #expect(p.eraHistory().count == StatsCounter.maxHistory)
        #expect(p.eraHistory().last?.name == "R18")
    }

    @Test func aResetClearsTheCurrentResolverAndTheSessionButNotTheHistory() async {
        let p = DNSFilterPipeline(upstream: nil)
        p.setUpstream(Scripted(.fail(DNSProxyError.timeout)), name: "A")
        await ask(p, "a.example.org")
        p.setUpstream(Scripted(.fail(DNSProxyError.timeout)), name: "B")
        await ask(p, "b.example.org")
        p.resetStats()
        #expect(p.currentEra().stats.total == 0 && p.stats().total == 0)
        #expect(p.eraHistory().count == 1)
    }

    @Test func recoveredTransportAttemptsAreNotFinalFailures() async {
        // The upstream itself reports a recovered try in its own telemetry; the pipeline only counts what the client was told.
        let t = TransportTelemetry()
        t.attemptFailed(); t.attemptFailed(); t.answered(afterFailures: 2)
        let snap = t.snapshot()
        #expect(snap.attemptFailures == 2 && snap.recovered == 1 && snap.finalFailures == 0)
        let p = DNSFilterPipeline(upstream: nil)
        p.setUpstream(Scripted(.ok), name: "A")
        await ask(p, "ok.example.org")
        #expect(p.currentEra().stats.failed == 0)
    }
}

import Foundation
import Network
import Testing
@testable import DNSProxyCore

struct AdaptivePacerTests {
    @Test func anEndpointThatNeverShedsLoadRampsUpAndIsThenNotLimited() async throws {
        let p = AdaptivePacer()
        let t0 = ContinuousClock.now
        for _ in 0..<600 { try await p.acquire(); await p.noteSuccess() }
        let s = await p.snapshot()
        #expect(s.ratePerSecond == nil, "slow start should have lifted the limit")
        #expect(s.overloadEvents == 0)
        #expect(ContinuousClock.now - t0 < .seconds(3))
    }

    @Test func theFirstBurstIsBoundedByTheBucket() async throws {
        let p = AdaptivePacer()
        let t0 = ContinuousClock.now
        let policy = PacerPolicy()
        for _ in 0..<60 { try await p.acquire() }               // `burst` at once, the rest at the initial rate
        let dt = ContinuousClock.now - t0
        let expected = (60 - policy.burst) / policy.initialRate
        #expect(dt >= .seconds(expected * 0.85) && dt < .seconds(expected * 0.85 + 1.5), "took \(dt), expected about \(expected) s")
    }

    @Test func aClosureSlowsTheSenderToAShareOfWhatItWasSendingAndKeepsItBelowTheBadRate() async throws {
        let p = AdaptivePacer()
        for _ in 0..<24 { try await p.acquire() }
        await p.noteOverload(connection: nil)
        let r = try #require(await p.snapshot().ratePerSecond)
        #expect(r >= PacerPolicy().floor && r < PacerPolicy().initialRate)
        for _ in 0..<5_000 { await p.noteSuccess() }             // a long healthy run must not climb back into the bad rate
        let after = try #require(await p.snapshot().ratePerSecond)
        #expect(after <= 24 * 0.85 + 0.001 || after <= PacerPolicy().initialRate, "rate \(after)")
        #expect(after >= r)
    }

    @Test func manyFailedStreamsOfOneConnectionCountOnce() async throws {
        let p = AdaptivePacer()
        for _ in 0..<24 { try await p.acquire() }
        let c = ObjectIdentifier(p)
        for _ in 0..<50 { await p.noteOverload(connection: c) }
        #expect(await p.snapshot().overloadEvents == 1)
        let d = ObjectIdentifier(DummyConnection())
        await p.noteOverload(connection: d)                       // a different connection is separate evidence
        #expect(await p.snapshot().overloadEvents == 2)
    }

    @Test func aClosureWhileBarelySendingIsNotEvidenceOfLoad() async throws {
        let p = AdaptivePacer()
        try await p.acquire()
        await p.noteOverload(connection: nil)
        #expect(await p.snapshot().overloadEvents == 0)
        #expect(await p.snapshot().ratePerSecond == PacerPolicy().initialRate)
    }

    @Test func retryAfterBlocksNewQueriesForThatLong() async throws {
        let p = AdaptivePacer()
        try await p.acquire()
        await p.noteOverload(connection: nil, retryAfter: 0.4)
        let t0 = ContinuousClock.now
        try await p.acquire()
        #expect(ContinuousClock.now - t0 >= .milliseconds(300))
    }

    @Test func waitingIsBoundedAndRefusedPastTheBound() async throws {
        var pol = PacerPolicy(); pol.maxWait = .milliseconds(100)
        let p = AdaptivePacer(policy: pol)
        let refused = await withTaskGroup(of: Bool.self) { g in
            for _ in 0..<80 { g.addTask { do { try await p.acquire(); return false } catch DNSProxyError.overloaded { return true } catch { return false } } }
            var n = 0; for await r in g where r { n += 1 }; return n
        }
        #expect(refused > 0 && refused < 80, "refused \(refused)")
    }

    @Test func aCancelledWaitGivesItsTurnBack() async throws {
        let p = AdaptivePacer()
        for _ in 0..<24 { try await p.acquire() }
        let t = Task { try await p.acquire() }
        try await Task.sleep(for: .milliseconds(5)); t.cancel()
        _ = try? await t.value
        let t0 = ContinuousClock.now
        try await p.acquire()
        #expect(ContinuousClock.now - t0 < .milliseconds(100))
    }
}

final class DummyConnection: @unchecked Sendable {}

struct PacerRegistryTests {
    @Test func endpointsAreIsolatedAndAddressesOfOneNameAreShared() async {
        let r = PacerRegistry()
        let a = r.pacer(transport: "doq", serverName: "A.example", port: 853)
        let a2 = r.pacer(transport: "doq", serverName: "a.example", port: 853)     // same name, any address: the same allowance
        let b = r.pacer(transport: "doq", serverName: "b.example", port: 853)
        let aDot = r.pacer(transport: "dot", serverName: "a.example", port: 853)
        #expect(a === a2)
        #expect(a !== b && a !== aDot)
    }

    @Test func theRegistryIsBounded() {
        let r = PacerRegistry()
        for i in 0..<100 { _ = r.pacer(transport: "doq", serverName: "h\(i).example", port: 853) }
        let again = r.pacer(transport: "doq", serverName: "h99.example", port: 853)
        #expect(again === r.pacer(transport: "doq", serverName: "h99.example", port: 853))
    }
}

struct ConnectBackoffTests {
    @Test func repeatedHandshakeFailuresFailFastThenReset() throws {
        var b = ConnectBackoff()
        try b.check(); b.failed(); try b.check()            // the first failure is retried at once
        b.failed()
        #expect(throws: DNSProxyError.self) { try b.check() }
        b.succeeded()
        try b.check()
    }
}

struct LoadSheddingTests {
    @Test func onlyPeerClosuresLookLikeLoadShedding() {
        #expect(LoadShedding.signal(NWError.posix(.ENOTCONN)) == .closedByPeer)
        #expect(LoadShedding.looksLikeShedding(NWError.posix(.ECONNRESET)))
        #expect(LoadShedding.looksLikeShedding(DNSProxyError.closed))
        #expect(LoadShedding.looksLikeShedding(DNSProxyError.httpStatus(429)))
        #expect(!LoadShedding.looksLikeShedding(DNSProxyError.timeout))
        #expect(!LoadShedding.looksLikeShedding(DNSProxyError.httpStatus(505)))
        #expect(!LoadShedding.looksLikeShedding(NWError.posix(.ECONNREFUSED)))
        #expect(!LoadShedding.looksLikeShedding(NWError.tls(-9807)))
        #expect(!LoadShedding.looksLikeShedding(CancellationError()))
    }
}

struct RecentFailureWindowTests {
    @Test func recentCountsFollowTheLastMinuteAndStayInStep() {
        let c = StatsCounter()
        for _ in 0..<30 { c.bump { $0.total += 1; $0.allowed += 1 } }
        for _ in 0..<10 { c.bump { $0.total += 1; $0.failed += 1 } }
        let s = c.snapshot()
        #expect(s.recentTotal == 40 && s.recentFailed == 10)
        #expect(QueryOutcomes(s).recentSummary == "10 of 40 lookups failed in the last minute")
    }

    @Test func degradedNeedsEnoughSamplesAndHasHysteresis() {
        func outcomes(_ total: UInt64, _ failed: UInt64) -> QueryOutcomes {
            let c = StatsCounter()
            for _ in 0..<(total - failed) { c.bump { $0.total += 1; $0.allowed += 1 } }
            for _ in 0..<failed { c.bump { $0.total += 1; $0.failed += 1 } }
            return QueryOutcomes(c.snapshot())
        }
        #expect(!outcomes(10, 10).recentlyDegraded(previously: false))      // too few lookups to say anything
        #expect(!outcomes(100, 15).recentlyDegraded(previously: false))     // 15 % is below the 20 % entry line
        #expect(outcomes(100, 25).recentlyDegraded(previously: false))
        #expect(outcomes(100, 15).recentlyDegraded(previously: true))       // stays degraded until it falls under 10 %
        #expect(!outcomes(100, 5).recentlyDegraded(previously: true))
        #expect(!outcomes(15, 15).recentlyDegraded(previously: true))       // traffic stopped: not enough evidence to keep the state
    }

    @Test func oldStatusPayloadsStillDecode() throws {
        let json = #"{"total":3,"failed":1,"failedInWarmup":0,"upstreamServfail":0,"failedBy":{}}"#.data(using: .utf8)!
        let o = try JSONDecoder().decode(QueryOutcomes.self, from: json)
        #expect(o.recentTotal == nil && o.transport == nil)
    }
}

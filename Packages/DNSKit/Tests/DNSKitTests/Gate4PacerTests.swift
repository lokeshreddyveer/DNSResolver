import Foundation
import Testing
@testable import DNSProxyCore

/// Build-30 follow-up gate 4: Retry-After is honoured in full (or the query fails fast), recovery never climbs past a low remembered
/// limit, expiry is judged before eligibility, and a pacer in use is never dropped from the registry.
@Suite struct PacerGate4Tests {
    @Test func aLongRetryAfterIsKeptNotTruncatedToThirtySeconds() async {
        var policy = PacerPolicy(); policy.maxWait = .seconds(1)
        let p = AdaptivePacer(policy: policy)
        await p.noteOverload(retryAfter: 120)
        let remaining = await p.blockedRemainingForTesting()
        #expect(remaining > .seconds(100), "the resolver asked for two minutes; remembered \(remaining)")
        // And a query is refused at once rather than sent early or queued for minutes.
        await #expect(throws: DNSProxyError.overloaded) { try await p.acquire() }
    }

    @Test func recoveryNeverClimbsPastALowRememberedLimit() {
        let policy = PacerPolicy()
        // The endpoint was observed overloading at 3 queries/s. Stepping up must stay under 3 × margin, not jump to the 15/s floor.
        let r = AdaptivePacer.recovered(up: 40, knownBad: 3, policy: policy)
        #expect(r <= 3 * policy.badRateMargin + 0.0001, "\(r)")
        #expect(r >= policy.hardFloor)
        #expect(AdaptivePacer.recovered(up: 2.2, knownBad: 3, policy: policy) == 2.2, "a smaller step is kept")
        #expect(AdaptivePacer.recovered(up: 100, knownBad: 200, policy: policy) == 100 * 1 && 100 <= 200 * policy.badRateMargin)
    }

    @Test func expiryIsJudgedBeforeEligibility() {
        let max = Duration.seconds(3)
        // A token just became available, but this query already waited longer than it may: refused, not sent late.
        #expect(AdaptivePacer.verdict(waited: .seconds(4), remaining: .zero, maxWait: max) == .refuse)
        #expect(AdaptivePacer.verdict(waited: .seconds(1), remaining: .zero, maxWait: max) == .release)
        #expect(AdaptivePacer.verdict(waited: .seconds(1), remaining: .seconds(1), maxWait: max) == .sleep)
        #expect(AdaptivePacer.verdict(waited: .seconds(2), remaining: .seconds(2), maxWait: max) == .refuse, "its turn is further away than it may wait")
    }

    @Test func aPacerThatIsInUseIsNotForgottenForNotBeingLookedUp() async {
        let reg = PacerRegistry()
        let t0 = ContinuousClock.now
        let a = reg.pacer(transport: "doh", serverName: "activity.test.example", port: 443, now: t0)
        a.activity.touch(t0 + .seconds(1700))                       // answered a query just before the 30-minute mark
        let b = reg.pacer(transport: "doh", serverName: "activity.test.example", port: 443, now: t0 + .seconds(1900))
        #expect(a === b, "recent activity keeps the endpoint's learned state")
        let c = reg.pacer(transport: "doh", serverName: "activity.test.example", port: 443, now: t0 + .seconds(1900 + 1801))
        #expect(a !== c, "an endpoint idle for half an hour is forgotten")
    }
}

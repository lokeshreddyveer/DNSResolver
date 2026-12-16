import Foundation
import Testing
@testable import DNSProxyCore

/// Build 33 audit B33-08 and build 34 audit B34-06: sustained REFUSED slows the sender only when the experiment shows that it depends
/// on the measured sending rate. Heuristic by design; it never retries, reroutes or downgrades, and never undoes a real overload.
@Suite struct RefusedAdaptationTests {
    typealias I = ContinuousClock.Instant

    /// A resolver fixture: refuses while the measured sending rate over the last second is above `limit`, and the generator sends at
    /// the pacer's current rate (at most `offered`), so the experiment's rate cut really lowers what is sent.
    func run(_ p: AdaptivePacer, from t0: I, seconds: Double, offered: Double, limit: Double?, policyRefusal: (I) -> Bool = { _ in false }) async -> I {
        var t = t0, starts: [I] = []
        let end = t0 + .seconds(seconds)
        while t < end {
            await p.recordSend(t, waited: .zero)
            starts.append(t); starts.removeAll { t - $0 > .seconds(1) }
            let measured = Double(starts.count)
            let refused = policyRefusal(t) || (limit.map { measured > $0 } ?? false)
            await p.noteReply(refused ? .refused : .answer, now: t + .milliseconds(5))
            let rate = min(offered, await p.snapshot().ratePerSecond ?? offered)
            t += .seconds(1 / max(rate, 1))
        }
        return t
    }

    @Test func refusalThatStopsWhenTheMeasuredRateFallsIsRateDependent() async {
        let p = AdaptivePacer()
        _ = await run(p, from: .now, seconds: 25, offered: 120, limit: 45)
        let s = await p.snapshot()
        #expect(s.refusedRateLimited >= 1, "the refusals stopped once less was sent (it is confirmed again each time the rate climbs back to the limit)")
        #expect((s.ratePerSecond ?? .infinity) < 120, "the sender settled below what it was offering")
    }

    @Test func refusalThatContinuesAtTheLowerRateIsPolicyAndTheRateIsRestored() async {
        let p = AdaptivePacer()
        let before = await p.snapshot().ratePerSecond
        let t = await run(p, from: .now, seconds: 15, offered: 60, limit: nil, policyRefusal: { _ in true })
        let s = await p.snapshot()
        #expect(s.refusedRateLimited == 0)
        #expect(s.ratePerSecond == before, "the experiment is undone when it changed nothing")
        _ = await run(p, from: t, seconds: 6, offered: 60, limit: nil, policyRefusal: { _ in true })
        #expect(await p.snapshot().refusedRateLimited == 0, "and it is not tried again for a while")
    }

    @Test func occasionalRefusalIsNeverAnExperiment() async {
        let p = AdaptivePacer()
        var n = 0
        _ = await run(p, from: .now, seconds: 20, offered: 60, limit: nil, policyRefusal: { _ in n += 1; return n % 20 == 0 })
        let r = await p.snapshot().ratePerSecond
        #expect(r == nil || r! >= 100, "a few refused names slowed nothing")
    }

    @Test func refusalAtATrickleIsNotRationing() async {
        let p = AdaptivePacer()
        _ = await run(p, from: .now, seconds: 30, offered: 4, limit: nil, policyRefusal: { _ in true })
        #expect(await p.snapshot().ratePerSecond == 100, "nothing was sent fast enough for a rate to be blamed")
    }

    @Test func aRefusedReplyDoesNotSpeedTheRateUp() async {
        let p = AdaptivePacer(); let t = ContinuousClock.now
        for i in 0..<200 { await p.noteReply(.refused, now: t + .milliseconds(i)) }
        #expect(await p.snapshot().ratePerSecond == 100)
    }

    @Test func aRealOverloadDuringTheExperimentIsNotUndoneByItsRollback() async {
        let p = AdaptivePacer()
        let t0 = ContinuousClock.now
        var t = t0
        // A sustained refused run at 60/s starts the experiment…
        for _ in 0..<80 { await p.recordSend(t, waited: .zero); await p.noteReply(.refused, now: t + .milliseconds(5)); t += .milliseconds(16) }
        let cut = (await p.snapshot().ratePerSecond) ?? 0
        #expect(cut < 100, "the experiment cut the rate")
        // …and a peer's Retry-After arrives while it is being measured. The experiment then ends as policy refusals (nothing changed).
        await p.noteOverload(retryAfter: 2)
        let overloadsAfter = await p.snapshot().overloadEvents
        for _ in 0..<200 { await p.recordSend(t, waited: .zero); await p.noteReply(.refused, now: t + .milliseconds(5)); t += .milliseconds(30) }
        let s = await p.snapshot()
        #expect(s.overloadEvents == overloadsAfter && overloadsAfter >= 1)
        #expect((s.ratePerSecond ?? .infinity) <= cut + 0.001, "the real overload's lower rate was not given back by the rollback")
    }

    @Test func malformedMismatchedAndServerFailureRepliesAreNeitherSuccessNorRefusal() {
        var ok = Data(count: 12); ok[2] = 0x81; ok[3] = 0x80          // response, NOERROR
        #expect(AdaptivePacer.classify(reply: ok) == .answer)
        var nx = ok; nx[3] = 0x83; #expect(AdaptivePacer.classify(reply: nx) == .answer)
        var rf = ok; rf[3] = 0x85; #expect(AdaptivePacer.classify(reply: rf) == .refused)
        var sf = ok; sf[3] = 0x82; #expect(AdaptivePacer.classify(reply: sf) == .other)
        var query = ok; query[2] = 0x01; #expect(AdaptivePacer.classify(reply: query) == .invalid, "not a response")
        #expect(AdaptivePacer.classify(reply: Data([1, 2, 3])) == .invalid)
        #expect(AdaptivePacer.classify(reply: "text") == .invalid)
        ok[0] = 0x12; ok[1] = 0x34
        #expect(AdaptivePacer.classify(reply: ok, queryID: 0x1234) == .answer)
        #expect(AdaptivePacer.classify(reply: ok, queryID: 0x9999) == .invalid, "another query's reply")
    }

    @Test func aMalformedReplyDoesNotRaiseTheRate() async {
        let p = AdaptivePacer()
        for _ in 0..<500 { await p.noteReply(Data([0, 1, 2]), queryID: nil) }
        #expect(await p.snapshot().ratePerSecond == 100)
    }
}

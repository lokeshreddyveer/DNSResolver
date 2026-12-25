import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Build 70 independent source review (P4-R10, P4-R11). Each case was reproduced against the unchanged Build 70 source before it was
// fixed (build/p4j, private). Synthetic names, temporary stores and mock resolvers only.

/// A route resolver whose next reply the test can hold and then release as an answer or a failure: a reply that arrives after the
/// network changed.
final class LateUpstream: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var holdNext = false
    private var failing = false
    private var parked: [CheckedContinuation<Bool, Never>] = []
    private var waiter: CheckedContinuation<Void, Never>?
    func setFailing(_ f: Bool) { lock.withLock { failing = f } }
    func holdNextQuery() { lock.withLock { holdNext = true } }
    func query(_ m: Data) async throws -> Data {
        let (hold, failNow): (Bool, Bool) = lock.withLock { defer { holdNext = false }; return (holdNext, failing) }
        var fail = failNow
        if hold {
            fail = await withCheckedContinuation { (c: CheckedContinuation<Bool, Never>) in
                let w: CheckedContinuation<Void, Never>? = lock.withLock { parked.append(c); defer { waiter = nil }; return waiter }
                w?.resume()
            }
        }
        if fail { throw DNSProxyError.timeout }
        var r = [UInt8](makeResponse(for: m, a: [10, 0, 0, 5], ttl: 300))
        r[10] = 0; r[11] = 0
        return Data(r)
    }
    func waitParked() async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let now: Bool = lock.withLock { if !parked.isEmpty { return true }; waiter = c; return false }
            if now { c.resume() }
        }
    }
    func release(failing f: Bool) {
        let ps: [CheckedContinuation<Bool, Never>] = lock.withLock { defer { parked = [] }; return parked }
        ps.forEach { $0.resume(returning: f) }
    }
    func close() async {}
}

// MARK: P4-R10: an edit never makes another route disappear without a decision about that route

@Suite(.serialized) @MainActor struct Phase4B70RouteEditTests {
    let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let lab = DomainRoute(domain: "lab.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let media = DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x")

    /// Route A (lab.example) edited into an exact copy of route B (corp.example): A would disappear into B without being asked.
    @Test func editingARouteIntoACopyOfAnotherAsksFirst() async {
        let rig = AuditRig()
        await rig.editor.save(corp); await rig.editor.save(lab)
        let version = rig.version
        #expect(rig.editor.conflict(for: corp, replacing: lab) == corp, "the existing route is named for confirmation")
        await rig.editor.save(corp, replacing: lab)
        #expect(rig.editor.routes == [corp, lab] && rig.version == version, "nothing changes without a decision")
        #expect(rig.editor.message?.contains("Nothing was changed") == true, "\(rig.editor.message ?? "")")
    }

    /// The person confirmed replacing the private corp.example route; before the save, that route was changed. The confirmation was
    /// about the route seen, so it cannot replace the changed one.
    @Test func aConfirmationCoversOnlyTheRouteThatWasShown() async {
        let rig = AuditRig()
        await rig.editor.save(corp); await rig.editor.save(media)
        let over = DomainRoute(domain: "corp.example", network: .publicInternet, target: "catalog:x")
        let shown = rig.editor.conflict(for: over, replacing: media)
        #expect(shown == corp)
        let changed = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: false)
        await rig.editor.save(changed, replacing: corp)                               // meanwhile, from elsewhere
        #expect(rig.editor.routes == [changed, media])
        let version = rig.version
        await rig.editor.save(over, replacing: media, confirmedReplacement: shown)
        #expect(rig.editor.routes == [changed, media] && rig.version == version, "the changed route was never shown, so it stays")
    }
}

// MARK: P4-R11: what an earlier network showed never decides the current network's reachability

@Suite(.serialized) struct Phase4B70ReachabilityTests {
    func pipeline(_ late: LateUpstream) -> DNSFilterPipeline {
        let p = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false), upstreamName: "main")
        p.setRuntime(.init(enabled: false, blockMode: .nxdomain, cacheEnabled: false))
        p.setForwarders([(domain: "d.corp.example", upstream: late, name: "F")])
        return p
    }
    func reach(_ p: DNSFilterPipeline) -> RouteReachability { RouteReachability(p.routeResolverHealth()["F"], at: p.exceptionClock()) }
    /// Sends a query whose reply is held, changes the network, then lets the reply arrive.
    func lateReply(_ p: DNSFilterPipeline, _ late: LateUpstream, name: String, failing: Bool) async {
        late.holdNextQuery()
        let t = Task { await p.resolve(makeQuery(name)) }
        await late.waitParked()
        await p.networkPathChanged()
        late.release(failing: failing)
        _ = await t.value
    }

    @Test func aLateFailureFromTheEarlierNetworkIsNotAFailureNow() async {
        let late = LateUpstream(), p = pipeline(late)
        _ = await p.resolve(makeQuery("a.d.corp.example"))
        await lateReply(p, late, name: "b.d.corp.example", failing: true)
        #expect(reach(p) == .notTested || { if case .earlierNetwork(false, _) = reach(p) { return true }; return false }(),
                "a failure sent on the earlier network is said as such, never as failing now: \(reach(p))")
    }

    @Test func aLateAnswerFromTheEarlierNetworkIsNotReachabilityNow() async {
        let late = LateUpstream(), p = pipeline(late)
        late.setFailing(true)
        _ = await p.resolve(makeQuery("a.d.corp.example"))
        await lateReply(p, late, name: "b.d.corp.example", failing: false)
        guard case .earlierNetwork(true, _) = reach(p) else { Issue.record("an answer sent on the earlier network confirms now: \(reach(p))"); return }
    }

    @Test func aLateReplyNeverOverridesWhatTheCurrentNetworkShowed() async {
        let late = LateUpstream(), p = pipeline(late)
        late.holdNextQuery()
        let t = Task { await p.resolve(makeQuery("a.d.corp.example")) }
        await late.waitParked()
        await p.networkPathChanged()
        _ = await p.resolve(makeQuery("b.d.corp.example"))                           // answered on the current network
        late.release(failing: true)                                                  // then the earlier network's failure lands
        _ = await t.value
        guard case .reachable = reach(p) else { Issue.record("current evidence overridden: \(reach(p))"); return }
    }

    /// The wall clock set back between two exchanges, then moved far ahead: the order is the order observed and the age comes from the
    /// continuous clock, so neither change misplaces the latest exchange or makes fresh evidence look old.
    @Test func wallClockChangesNeitherReorderNorAgeObservations() async {
        let clock = TestClock(), late = LateUpstream(), p = pipeline(late)
        p.exceptionClock = { clock.now }
        _ = await p.resolve(makeQuery("a.d.corp.example"))                           // answered
        clock.setWall(clock.now.wall - 3600); clock.advance(1)
        late.setFailing(true)
        _ = await p.resolve(makeQuery("b.d.corp.example"))                           // then failed, an hour "earlier" by the wall clock
        guard case .failing(1, let age) = RouteReachability(p.routeResolverHealth()["F"], at: clock.now) else {
            Issue.record("the latest exchange failed: \(reach(p))"); return
        }
        #expect(age == 0)
        clock.setWall(clock.now.wall + 86400); clock.advance(5)
        let later = RouteReachability(p.routeResolverHealth()["F"], at: clock.now)
        #expect(later == .failing(count: 1, age: 5) && later.isFailing, "a day ahead on the wall clock is five seconds on the continuous one")
    }

    /// The order within one network follows arrival; after a change, the new network's first exchange starts a new streak.
    @Test func eachNetworkKeepsItsOwnStreak() async {
        let late = LateUpstream(), p = pipeline(late)
        late.setFailing(true)
        _ = await p.resolve(makeQuery("a.d.corp.example")); _ = await p.resolve(makeQuery("b.d.corp.example"))
        guard case .failing(2, _) = reach(p) else { Issue.record("\(reach(p))"); return }
        await p.networkPathChanged()
        guard case .earlierNetwork(false, _) = reach(p) else { Issue.record("after the change: \(reach(p))"); return }
        _ = await p.resolve(makeQuery("c.d.corp.example"))
        guard case .failing(1, _) = reach(p) else { Issue.record("a new streak on the new network: \(reach(p))"); return }
        late.setFailing(false)
        _ = await p.resolve(makeQuery("d.d.corp.example"))
        guard case .reachable = reach(p) else { Issue.record("\(reach(p))"); return }
        let h = p.routeResolverHealth()["F"]
        #expect(h?.answered == 1 && h?.failed == 3, "every exchange is counted")
    }
}

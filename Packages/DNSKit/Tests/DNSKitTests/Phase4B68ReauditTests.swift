import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Build 68 independent re-audit (P4-R07 to P4-R09). Each finding was reproduced against the unchanged Build 68 source before it was
// fixed (build/p4i, private). The editor is wired straight to a real `ProxyRuntime` (`AuditRig`), so every expectation is checked
// against what the DNS proxy actually holds and answers. Synthetic names, temporary stores and mock resolvers only.

private func octet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}

// MARK: P4-R07: editing one route never silently removes or replaces another

@Suite(.serialized) @MainActor struct Phase4B68RouteCollisionTests {
    let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let media = DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x")

    func rig() async -> AuditRig {
        let rig = AuditRig()
        await rig.editor.save(corp)
        await rig.editor.save(media)
        #expect(rig.editor.message == nil && rig.editor.routes == [corp, media])
        return rig
    }
    func held(_ rig: AuditRig) -> [DomainRoute] { rig.rt.pipeline.routesInForce().source?.routes ?? [] }

    @Test func editingARouteOntoAnotherRoutesNameIsRefused() async {
        let rig = await rig(), before = held(rig), version = rig.version
        // The internet route for media.example is edited to corp.example, which is a private network: the private route stays.
        await rig.editor.save(DomainRoute(domain: "corp.example", network: .publicInternet, target: "catalog:x"), replacing: media)
        #expect(rig.editor.routes == [corp, media], "neither route is removed")
        #expect(held(rig) == before && rig.version == version, "nothing is published")
        #expect(rig.editor.message?.contains("corp.example") == true && rig.editor.message?.contains("Nothing was changed") == true,
                "\(rig.editor.message ?? "")")
        #expect(octet(await rig.resolve("db.corp.example")) == 20, "still answered by the private network's resolver")
    }

    @Test func addingARouteForANameThatHasOneIsRefused() async {
        let rig = await rig(), version = rig.version
        // Public over private, and private over public, for the same domain and match.
        await rig.editor.save(DomainRoute(domain: "corp.example", network: .publicInternet, target: nil))
        #expect(rig.editor.routes == [corp, media] && rig.version == version)
        await rig.editor.save(DomainRoute(domain: "media.example", network: .privateNetwork, target: "P1"))
        #expect(rig.editor.routes == [corp, media] && rig.version == version)
        #expect(rig.editor.message?.contains("media.example") == true)
        // Another resolver for the same internet domain and match is a replacement too: refused without confirmation.
        await rig.editor.save(DomainRoute(domain: "MEDIA.example.", network: .publicInternet, target: "P1"))
        #expect(rig.editor.routes == [corp, media] && rig.version == version)
        #expect(octet(await rig.resolve("cdn.media.example")) == 7)
    }

    @Test func differentScopesForOneDomainCoexist() async {
        let rig = await rig()
        let exact = DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "P1")
        let below = DomainRoute(domain: "media.example", match: .subdomainsOnly, network: .publicInternet, target: nil)
        await rig.editor.save(exact)
        await rig.editor.save(below)
        #expect(rig.editor.message == nil && Set(rig.editor.routes) == [corp, media, exact, below])
        #expect(Set(held(rig)) == [corp, media, exact, below])
        let apex = await rig.resolve("media.example"), below2 = await rig.resolve("a.media.example")
        #expect(octet(apex) == 20 && octet(below2) == 1)
    }

    @Test func editingARouteInPlaceStillWorks() async {
        let rig = await rig()
        let moved = DomainRoute(domain: "media.example", network: .publicInternet, target: "P1")
        await rig.editor.save(moved, replacing: media)
        #expect(rig.editor.message == nil && rig.editor.routes == [corp, moved])
        let renamed = DomainRoute(domain: "video.example", network: .publicInternet, target: "P1")
        await rig.editor.save(renamed, replacing: moved)
        #expect(rig.editor.message == nil && rig.editor.routes == [corp, renamed] && held(rig) == [corp, renamed])
    }

    @Test func savingAnIdenticalRouteChangesNothing() async {
        let rig = await rig(), version = rig.version
        await rig.editor.save(corp)
        #expect(rig.editor.routes == [corp, media] && rig.version == version)
    }

    /// An edit started on a route that was changed meanwhile (the form still holds the old one) is an addition: it cannot remove the
    /// changed route without confirmation.
    @Test func aStaleEditCannotReplaceTheChangedRoute() async {
        let rig = await rig()
        let changed = DomainRoute(domain: "media.example", network: .publicInternet, target: "P1")
        await rig.editor.save(changed, replacing: media)
        let version = rig.version
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: nil), replacing: media)
        #expect(rig.editor.routes == [corp, changed] && rig.version == version)
    }
}

// MARK: P4-R08: an exception whose end the app cannot know is kept for the extension to enforce; an ended one never returns

@Suite(.serialized) @MainActor struct Phase4B68ExpiryTests {
    /// An exception made in boot A, an hour long; the Mac restarts ten minutes later and the extension anchors it (3,000 s left).
    /// The wall clock then moves two hours forward and the app starts: by the wall clock alone the exception has ended.
    func rebootedAndClockMoved() async -> AuditRig {
        let rig = AuditRig()
        await rig.addException("ads.example", for: 3600)
        #expect(rig.published == ["ads.example"])
        rig.clock.reboot(after: 600); rig.restartExtension()
        rig.clock.setWall(rig.clock.now.wall + 7200)
        rig.relaunch()
        #expect(rig.report == nil && rig.editor.exceptions.count == 1)
        #expect(octet(await rig.resolve("a.ads.example")) == 1, "the extension enforces it")
        return rig
    }

    @Test func anUnrelatedRouteEditBeforeTheFirstReportKeepsIt() async {
        let rig = await rebootedAndClockMoved()
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        #expect(rig.editor.exceptions.map(\.domain) == ["ads.example"] && rig.published == ["ads.example"])
        #expect(octet(await rig.resolve("b.ads.example")) == 1)
        rig.relaunch()
        #expect(rig.editor.exceptions.map(\.domain) == ["ads.example"], "saved as kept")
    }

    @Test func anUnrelatedExceptionEditBeforeTheFirstReportKeepsIt() async {
        let rig = await rebootedAndClockMoved()
        await rig.addException("other.example", for: nil)
        #expect(Set(rig.editor.exceptions.map(\.domain)) == ["ads.example", "other.example"])
        #expect(Set(rig.published) == ["ads.example", "other.example"])
        await rig.editor.removeException(id: rig.editor.exceptions.first { $0.domain == "other.example" }!.id)
        #expect(rig.editor.exceptions.map(\.domain) == ["ads.example"] && rig.published == ["ads.example"])
        #expect(octet(await rig.resolve("c.ads.example")) == 1)
    }

    /// The control channel is interrupted: the extension restarts and the app has no report from the new process.
    @Test func anInterruptedControlChannelKeepsIt() async {
        let rig = await rebootedAndClockMoved()
        await rig.refresh()
        rig.restartExtension()                                                       // report gone with the old process
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        #expect(rig.editor.exceptions.map(\.domain) == ["ads.example"] && rig.published == ["ads.example"])
        #expect(octet(await rig.resolve("d.ads.example")) == 1)
    }

    /// A report read in the boot before the restart cannot speak for this boot.
    @Test func aStaleReportFromAnEarlierBootKeepsIt() async {
        let rig = AuditRig()
        await rig.addException("ads.example", for: 3600)
        await rig.refresh()
        let stale = rig.report
        rig.clock.reboot(after: 600); rig.restartExtension()
        rig.clock.setWall(rig.clock.now.wall + 7200)
        rig.relaunch(); rig.report = stale
        #expect(rig.report?.exceptionTerms?.bootSession != rig.clock.now.bootSession)
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        #expect(rig.editor.exceptions.map(\.domain) == ["ads.example"] && rig.published == ["ads.example"])
        #expect(octet(await rig.resolve("e.ads.example")) == 1)
    }

    /// Kept is not revived: one the extension's anchor ended stays ended when republished, whatever the wall clock says, and the
    /// first report after it lets the next change drop it.
    @Test func keepingAnUncertainExceptionNeverRevivesAnEndedOne() async {
        let rig = AuditRig()
        await rig.addException("ads.example", for: 3600)
        rig.clock.reboot(after: 600); rig.restartExtension()
        rig.clock.advance(3001)
        #expect(octet(await rig.resolve("a.ads.example")) == nil, "ended in the extension")
        rig.clock.setWall(rig.clock.now.wall - 3600)
        rig.relaunch()
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        #expect(octet(await rig.resolve("b.ads.example")) == nil, "republished, it stays ended")
        rig.restartExtension()
        #expect(octet(await rig.resolve("c.ads.example")) == nil, "and after the extension restarts")
        await rig.refresh()
        await rig.editor.remove(rig.editor.routes[0])
        #expect(rig.editor.exceptions.isEmpty && rig.published.isEmpty, "dropped once the extension says it ended")
        rig.relaunch()
        #expect(rig.editor.exceptions.isEmpty)
    }

    /// In the boot it was made in, the continuous clock decides without a report: an ended exception is dropped at the next change.
    @Test func anExceptionEndedInThisBootIsStillDroppedWithoutAReport() async {
        let rig = AuditRig()
        await rig.addException("ads.example", for: 60)
        rig.clock.advance(61)
        rig.clock.setWall(rig.clock.now.wall - 3600)                                 // the wall clock cannot bring it back
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        #expect(rig.editor.exceptions.isEmpty && rig.published.isEmpty)
        #expect(octet(await rig.resolve("a.ads.example")) == nil)
    }
}

// MARK: P4-R07 after the fix: replacement only on confirmation, and the conflict the card asks about

@Suite(.serialized) @MainActor struct Phase4B68RouteReplacementTests {
    let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let media = DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x")

    @Test func theConflictIsTheOtherRouteForTheSameDomainAndMatch() async {
        let rig = AuditRig()
        await rig.editor.save(corp); await rig.editor.save(media)
        let e = rig.editor!
        #expect(e.conflict(for: DomainRoute(domain: "Corp.Example.", network: .publicInternet, target: nil)) == corp, "any network or resolver")
        #expect(e.conflict(for: DomainRoute(domain: "corp.example", network: .publicInternet, target: "P1"), replacing: media) == corp)
        #expect(e.conflict(for: corp) == nil, "the same route: nothing would change")
        #expect(e.conflict(for: DomainRoute(domain: "corp.example", match: .exact, network: .privateNetwork, target: "P1")) == nil, "another scope")
        let moved = DomainRoute(domain: "media.example", network: .publicInternet, target: "P1")
        #expect(e.conflict(for: moved, replacing: media) == nil, "the route being edited is not a conflict")
        await rig.editor.save(moved, replacing: media)
        #expect(e.conflict(for: media, replacing: media) == moved, "an edit of a route changed meanwhile conflicts with the change")
    }

    @Test func aConfirmedReplacementReplacesOnlyTheNamedRoute() async {
        let rig = AuditRig()
        let lab = DomainRoute(domain: "lab.example", network: .privateNetwork, target: "P1")
        await rig.editor.save(corp); await rig.editor.save(media); await rig.editor.save(lab)
        let over = DomainRoute(domain: "corp.example", network: .publicInternet, target: "catalog:x")
        await rig.editor.save(over, replacing: media, confirmedReplacement: corp)
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        #expect(rig.editor.routes == [over, lab], "the edited route and the confirmed one are replaced; the rest stays")
        #expect(rig.rt.pipeline.routesInForce().source?.routes == [over, lab])
        let replaced = await rig.resolve("db.corp.example"), kept = await rig.resolve("x.lab.example")
        #expect(octet(replaced) == 7 && octet(kept) == 20)
        let unrouted = await rig.resolve("media.example")
        #expect(octet(unrouted) == 1)
    }

    @Test func addRefusesAnExistingPrivateNetworkWithOtherSettings() async {
        let rig = AuditRig()
        await rig.editor.save(corp)
        await rig.editor.add(domain: "corp.example", target: "P1")                  // would turn private addresses off
        #expect(rig.editor.routes == [corp] && rig.editor.message?.contains("Nothing was changed") == true)
    }
}

// MARK: P4-R08 after the fix: the one rule for an end this side can know

@Suite struct Phase4B68KnownEndTests {
    let boot = "boot-A"
    func x(_ e: ExceptionExpiry?) -> DomainException { DomainException(domain: "a.example", kind: .local, expiry: e) }

    @Test func onlyAnEndThisSideCanReadIsKnown() {
        let made = ExceptionClock(wall: Date(timeIntervalSinceReferenceDate: 1_000_000), continuous: 5_000_000_000, bootSession: boot)
        let hour = ExceptionExpiry.starting(at: made, for: 3600)
        var later = made; later.continuous += 3601 * 1_000_000_000; later.wall = made.wall - 7200
        #expect(x(hour).hasKnownEnd(at: later), "same boot: the continuous clock decides, whatever the wall clock says")
        var during = made; during.continuous += 60 * 1_000_000_000; during.wall = made.wall + 86400
        #expect(!x(hour).hasKnownEnd(at: during), "same boot, still running, though the wall clock moved a day ahead")
        let otherBoot = ExceptionClock(wall: made.wall + 86400, continuous: 1, bootSession: "boot-B")
        #expect(!x(hour).hasKnownEnd(at: otherBoot), "another boot: only the extension's anchor knows")
        let unreadable = ExceptionClock(wall: made.wall + 86400, continuous: 1, bootSession: nil)
        #expect(!x(hour).hasKnownEnd(at: unreadable))
        #expect(!x(nil).hasKnownEnd(at: later), "permanent")
        let broken = ExceptionExpiry(createdAt: made.wall, until: made.wall + 60, bootSession: nil, continuousStart: nil)
        #expect(x(broken).hasKnownEnd(at: otherBoot), "missing clock data never applies anywhere")
        #expect(RouteStore.hasEnded(x(hour), at: otherBoot) == x(hour).hasKnownEnd(at: otherBoot), "the store keeps the same rule")
    }
}

// MARK: P4-R09: configuration applied is not reachability

@Suite(.serialized) @MainActor struct Phase4B68ReachabilityTests {
    let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let down = DomainRoute(domain: "down.example", network: .privateNetwork, target: "P2", allowsPrivateAddresses: true)

    func rig() async -> AuditRig {
        let rig = AuditRig()
        rig.profiles["P2"] = DNSProxyConfiguration(displayName: "Down", serverName: "down.resolver.example", addresses: ["192.0.2.30"],
                                                  port: 853, transport: .tls)
        await rig.editor.save(corp); await rig.editor.save(down)
        #expect(rig.editor.message == nil)
        await rig.refresh()
        return rig
    }
    func reach(_ rig: AuditRig, _ key: String) -> RouteReachability { RouteReachability(rig.report?.routeResolvers?[key], at: rig.clock.now) }

    @Test func appliedResolversStartNotYetTestedAndNothingIsSentToFindOut() async {
        let rig = await rig()
        #expect(rig.row("routes")?.state == .inForce, "the configuration is applied")
        #expect(reach(rig, "P1") == .notTested && reach(rig, "P2") == .notTested)
        let p1 = rig.report?.routeResolvers?["P1"]
        #expect(p1?.current == nil && p1?.lastObserved == nil && p1?.answered == 0 && p1?.failed == 0, "no exchange was made to produce it")
        // Reports alone never move it: no probe, no timer.
        rig.clock.advance(3600); await rig.refresh(); await rig.refresh()
        #expect(reach(rig, "P1") == .notTested && reach(rig, "P2") == .notTested)
    }

    @Test func queriesAlreadyMadeTellReachableFromFailing() async {
        let rig = await rig()
        #expect(octet(await rig.resolve("db.corp.example")) == 20)
        _ = await rig.resolve("a.down.example"); _ = await rig.resolve("b.down.example")
        await rig.refresh()
        guard case .reachable = reach(rig, "P1") else { Issue.record("P1: \(reach(rig, "P1"))"); return }
        guard case .failing(let n, _) = reach(rig, "P2") else { Issue.record("P2: \(reach(rig, "P2"))"); return }
        #expect(n == 2 && rig.report?.routeResolvers?["P2"]?.failed == 2 && rig.report?.routeResolvers?["P1"]?.answered == 1)
        // Two separate facts: the configuration stays applied while its resolver fails.
        #expect(rig.row("routes")?.state == .inForce)
        // A route's resolver says nothing about the main resolver, and the main resolver adds nothing to the routes' record.
        #expect(rig.report?.consecutiveFailures == 0)
        _ = await rig.resolve("www.public.example")
        await rig.refresh()
        #expect(rig.report?.routeResolvers?["P2"]?.failed == 2 && rig.report?.routeResolvers?["P1"]?.answered == 1)
        #expect(reach(rig, "P2").isFailing)
        #expect(reach(rig, "P2").summary?.contains("nothing is sent to another resolver") == true)
    }

    @Test func aChangedResolverStartsWithoutEvidence() async {
        let rig = await rig()
        _ = await rig.resolve("db.corp.example")
        await rig.refresh()
        guard case .reachable = reach(rig, "P1") else { Issue.record("\(reach(rig, "P1"))"); return }
        rig.profiles["P1"] = DNSProxyConfiguration(displayName: "Corp", serverName: "corp.resolver.example", addresses: ["192.0.2.21"],
                                                  port: 853, transport: .tls)
        await rig.editor.profileChanged("P1")
        await rig.refresh()
        #expect(reach(rig, "P1") == .notTested, "evidence about the old settings is not carried to the new ones")
    }

    /// A resolver missing from the configuration is a configuration fault, said by What applies now; reachability claims nothing.
    @Test func aMissingResolverIsAConfigurationFaultNotAReachabilityState() async {
        let rig = await rig()
        rig.profiles["P2"] = nil
        await rig.editor.profileDeleted("P2")
        await rig.refresh()
        #expect(reach(rig, "P2") == .unknown && reach(rig, "P2").summary == nil)
        guard case .limited(let why)? = rig.row("routes")?.state else { Issue.record("\(String(describing: rig.row("routes")))"); return }
        #expect(why.contains("unavailable") && why.contains("down.example"))
        #expect(ReplyView(await rig.resolve("c.down.example"))?.rcode == 5, "refused, never sent elsewhere")
    }

    @Test func statesAndWordsFollowTheEvidence() {
        let sec: UInt64 = 1_000_000_000
        let now = ExceptionClock(wall: Date(timeIntervalSinceReferenceDate: 10_000_000), continuous: 100_000 * sec, bootSession: "boot-A")
        func obs(_ ok: Bool, ago s: UInt64) -> RouteResolverHealth.Observation { .init(answered: ok, continuous: now.continuous - s * sec) }
        func h(current: RouteResolverHealth.Observation? = nil, streak: Int = 0, last: RouteResolverHealth.Observation? = nil) -> RouteResolverHealth {
            RouteResolverHealth(current: current, consecutiveFailures: streak, lastObserved: last ?? current, answered: 1, failed: 1, bootSession: "boot-A")
        }
        #expect(RouteReachability(nil, at: now) == .unknown)
        #expect(RouteReachability(RouteResolverHealth(bootSession: "boot-A"), at: now) == .notTested)
        #expect(RouteReachability(h(current: obs(true, ago: 30)), at: now) == .reachable(age: 30))
        #expect(RouteReachability(h(current: obs(false, ago: 30), streak: 3), at: now) == .failing(count: 3, age: 30))
        #expect(RouteReachability(h(last: obs(true, ago: 30)), at: now) == .earlierNetwork(answered: true, age: 30), "not confirmation now")
        var otherBoot = h(current: obs(true, ago: 30)); otherBoot.bootSession = "boot-B"
        #expect(RouteReachability(otherBoot, at: now) == .reachable(age: nil), "an age only within one boot")
        #expect(RouteReachability.notTested.summary?.hasPrefix("Not yet tested") == true)
        #expect(RouteReachability.reachable(age: 120).summary == "Resolver reachable on the current network: an encrypted exchange succeeded 2 min ago.")
        #expect(RouteReachability.failing(count: 1, age: 10).summary?.hasPrefix("Resolver failing on the current network: 1 encrypted exchange failed") == true)
        #expect(RouteReachability.earlierNetwork(answered: false, age: 10).summary
                == "Not yet tested on the current network. On an earlier network, the last encrypted exchange failed less than a minute ago.")
        // Old (or undated) evidence is said as the last seen, not as the state now.
        #expect(RouteReachability.reachable(age: 7200).summary == "No recent queries. On the current network, the last encrypted exchange succeeded 2 h ago.")
        #expect(RouteReachability.reachable(age: nil).summary == "No recent queries. On the current network, the last encrypted exchange succeeded.")
        #expect(!RouteReachability.failing(count: 2, age: 7200).isFailing && RouteReachability.failing(count: 2, age: 60).isFailing)
        #expect(RouteReachability.failing(count: 2, age: 7200).summary?.hasPrefix("No recent queries") == true)
    }

    @Test func theReportFieldIsOptionalForOlderExtensions() throws {
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: "68", processID: 1, generation: 0), applied: nil, lastUpstreamSuccess: nil,
                                  lastUpstreamFailure: nil, consecutiveFailures: 0, filteringEnabled: true, filterRules: 0, servingFromFallback: false)
        let old = try JSONDecoder().decode(ProxyStatusReport.self, from: JSONEncoder().encode(r))
        #expect(old.routeResolvers == nil)
        r.routeResolvers = ["P1": .init(current: .init(answered: true, continuous: 5), lastObserved: .init(answered: true, continuous: 5), answered: 1, bootSession: "b")]
        #expect(try JSONDecoder().decode(ProxyStatusReport.self, from: JSONEncoder().encode(r)) == r)
    }
}

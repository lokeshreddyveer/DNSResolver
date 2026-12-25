import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Build 67 independent audit (P4-A01 to P4-A06). Each finding was reproduced against the unchanged Build 67 source before it was
// fixed (build/p4h/repro-3.log, private). The app's editor is wired straight to a real `ProxyRuntime`, so every state is checked
// against what the DNS proxy actually does with the query. Synthetic names, temporary stores and mock resolvers only.

private func cfg(_ name: String, _ address: String = "192.0.2.40") -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
}
private func lastOctet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}
private func rcode(_ d: Data?) -> Int { ReplyView(d)?.rcode ?? -1 }
private func ttls(_ d: Data?) -> [UInt32] { ReplyView(d)?.p.records.filter { $0.type != 41 }.map(\.ttl) ?? [] }
private func tempDir(_ tag: String) -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("p4audit-\(tag)-\(UUID().uuidString)") }

/// Resolvers by name: Corp answers .20, X .7, Y .8, Z .9, anything else .99; the main resolver .1. "Down" never answers (every
/// exchange fails, as a resolver that cannot be reached; Build 68 re-audit, P4-R09).
private func answerer(_ c: DNSProxyConfiguration) -> any DNSUpstream {
    if c.displayName == "Down" { return HeldUpstream(0, hold: false, fails: true) }
    let last: UInt8 = switch c.displayName { case "Corp": 20; case "X": 7; case "Y": 8; case "Z": 9; default: 99 }
    return HeldUpstream(last, hold: false)
}

/// Waits in `servingFromFallback` (read by the status report after its locked snapshot) until the test opens it.
final class AuditReportGate: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var inside = false
    private var entered: CheckedContinuation<Void, Never>?
    private var gate: CheckedContinuation<Void, Never>?
    func query(_ m: Data) async throws -> Data { var r = [UInt8](makeResponse(for: m, a: [10, 0, 0, 1])); r[10] = 0; r[11] = 0; return Data(r) }
    func close() async {}
    func servingFromFallback() async -> Bool {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let e: CheckedContinuation<Void, Never>? = lock.withLock { inside = true; gate = c; defer { entered = nil }; return entered }
            e?.resume()
        }
        return false
    }
    func waitInside() async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let now: Bool = lock.withLock { if inside { return true }; entered = c; return false }
            if now { c.resume() }
        }
    }
    func open() { let g: CheckedContinuation<Void, Never>? = lock.withLock { inside = false; defer { gate = nil }; return gate }; g?.resume() }
}

/// The app's editor wired straight to a real `ProxyRuntime` (no XPC), publishing as FilterManager does (the routing inside the
/// versioned settings, with the settings' Build 66 copy of the exceptions) and handling status reports as AppModel does.
@MainActor final class AuditRig {
    let clock: TestClock
    let suite = TestPreferences.name("p4audit")
    let store = tempDir("rig")
    var rt: ProxyRuntime!
    var editor: RouteEditor!
    var report: ProxyStatusReport?
    var version: UInt64 = 10
    var rebinding = false
    var broad: Set<String> = []
    var legacy: [TemporaryException] = []
    var profiles = ["P1": cfg("Corp", "192.0.2.20"), "catalog:x": cfg("X", "192.0.2.47")]
    /// P4-L01: how publications end. `.normal` applies and acknowledges; `.rejected` applies nothing and says why (the extension refuses
    /// before committing anything); `.replyLost` applies, then the reply is lost (the control channel interrupted or timed out after the
    /// commit); `.lostUncommitted` applies nothing and no reply comes; `.superseded` applies nothing and reports nothing (a newer
    /// publication, which reads the routing when it starts, carries the settings).
    enum Link { case normal, rejected, replyLost, lostUncommitted, superseded, goesInactive }
    var link: Link = .normal
    /// False: the extension's routing cannot be read back (the control channel is down).
    var readable = true
    /// Whether the DNS proxy is in use. `.goesInactive` turns it off during a publication, as FilterManager.pushRuntime sees it when
    /// the proxy stops between the editor's check and the send (Build 72 then returned nil: nothing sent, reported as acknowledged).
    var active = true
    let main: any DNSUpstream
    init(clock: TestClock = TestClock(), main: any DNSUpstream = HeldUpstream(1, hold: false)) {
        self.clock = clock; self.main = main; restartExtension(); relaunch()
    }
    /// A new extension process: what it holds is what it restores from its store.
    func restartExtension() {
        let c = clock
        rt = ProxyRuntime(store: ProxyStore(directory: store), makeUpstream: answerer, exceptionClock: { c.now })
        rt.loadPersisted()
        rt.pipeline.setUpstream(main, name: "main")
        rt.pipeline.setFilter(compiled("||ads.example^$important\n"))
        report = nil
    }
    /// A new app process with the same saved state.
    func relaunch() {
        let c = clock
        editor = RouteEditor(store: RouteStore(defaults: UserDefaults(suiteName: suite)!), services: .init(
            verify: { _ in .success(RouteVerificationAck(verified: true, error: nil)) },
            publish: RouteEditor.Services.publication(of: self) { await $0.publishNow() },      // the app's own adapter (P4-L01)
            fetchRouting: { [unowned self] in readable && active ? rt.pipeline.routesInForce().source : nil },
            proxyActive: { [unowned self] in active },
            resolver: { [unowned self] in profiles[$0] },
            writeLegacyExceptions: { [unowned self] in legacy = $0 },
            clock: { c.now },
            broadIssues: { [unowned self] list in list.map { broad.contains($0.domain) ? "\($0.domain) covers a whole public suffix." : nil } },
            terms: { [unowned self] in report?.exceptionTerms }),
            isCustomProfile: { [unowned self] in profiles[$0] != nil && !$0.hasPrefix("catalog:") }, legacyExceptions: legacy)
    }
    /// One publication of the current settings with the editor's routing, as FilterManager sends it: what the editor publishes, and
    /// also what any unrelated settings change publishes. nil: acknowledged.
    func push() async -> String? {
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false); r.rebindingProtection = rebinding
        r.routing = editor.routingForPublication; r.temporaryExceptions = legacy
        version += 1
        let json = try! JSONEncoder().encode(r), rt = self.rt!, v = version
        return await withCheckedContinuation { k in rt.applyPolicy(filter: Data(), runtime: json, version: v) { k.resume(returning: $0) } }
    }
    /// The editor's publication, ending as `link` says.
    func publishNow() async -> String? {
        switch link {
        case .normal: return await push()
        case .rejected: return "Not applied: refused by the test."
        case .replyLost: _ = await push(); return "The DNS proxy did not reply in time."
        case .lostUncommitted: return "The DNS proxy did not reply in time."
        case .superseded: return nil
        case .goesInactive: active = false; return nil
        }
    }
    /// One status report, handled as AppModel.refreshProxyReport handles it.
    func refresh() async {
        let r = await rt.statusReport()
        report = r
        await editor.observe(.init(processID: r.hello.processID, policyVersion: r.policyVersion, settingsDigest: r.settingsDigest))
    }
    func resolve(_ name: String) async -> Data? { await rt.pipeline.resolve(makeQuery(name)) }
    var published: [String] { (rt.pipeline.routesInForce().source?.exceptions ?? []).map(\.domain) }
    /// What applies now, built as AppModel.capabilities builds it.
    func row(_ id: String) -> CapabilityMatrix.Row? {
        let preview = RoutePreview.entries(editor.policy(), declaredPrivate: report?.privateDomains?.discovered ?? [], clock: clock.now,
                                           terms: report?.exceptionTerms)
        let refused = editor.exceptions.filter { editor.refusedExceptions[$0.id] != nil }
        return CapabilityMatrix.rows(.init(native: false, proxyAvailable: true, proxyCarrying: true, filteringOn: true,
                                           filteringConfirmed: report?.filteringEnabled, routingConfirmed: editor.acknowledgedByProxy,
                                           routingProblem: report?.routingNote, privateConfirmed: report?.privateDomains != nil,
                                           declaredCount: 0, preview: preview, refused: refused)).first { $0.id == id }
    }
    func addException(_ d: String, _ kind: DomainException.Kind = .local, match: DomainRoute.Match = .domainAndSubdomains, target: String? = nil,
                      for duration: TimeInterval?) async {
        await editor.addException(domain: d, match: match, kind: kind, target: target, duration: duration)
    }
    deinit { UserDefaults().removePersistentDomain(forName: suite); try? FileManager.default.removeItem(at: store) }
}

// MARK: P4-A01: rebinding protection is an explicit choice for new private routes

@Suite(.serialized) @MainActor struct Phase4AuditRebindingTests {
    @Test func aNewPrivateRouteKeepsRebindingProtectionUntilThePersonTurnsItOff() async {
        let rig = AuditRig(); rig.rebinding = true
        await rig.editor.add(domain: "corp.example", target: "P1")
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        let route = rig.editor.routes.first
        #expect(route?.network == .privateNetwork && route?.allowsPrivateAddresses == false, "crosswalk §14.5: new private routes default to off")
        let held = await rig.resolve("wiki.corp.example")
        #expect(lastOctet(held) == nil && rcode(held) == 0, "the private address 10.0.0.20 is held by rebinding protection")
        // The explicit choice, made on the route being edited.
        await rig.editor.save(DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true), replacing: route)
        #expect(rig.editor.routes.count == 1 && rig.editor.routes.first?.allowsPrivateAddresses == true)
        #expect(lastOctet(await rig.resolve("wiki2.corp.example")) == 20, "answered as configured once the person chose it")
        // Without rebinding protection there is nothing to exempt: a route without the choice is answered as before.
        let off = AuditRig()
        await off.editor.add(domain: "corp.example", target: "P1")
        #expect(lastOctet(await off.resolve("wiki.corp.example")) == 20)
    }

    @Test func migratedBuild66ForwardersKeepTheirExemption() throws {
        // What `RouteStore` and the extension do with Build 66's forwarders (crosswalk §14.7): their behaviour is kept.
        let migrated = RoutingPolicy.fromLegacy([ConditionalForwarder(domain: "corp.example", resolver: cfg("Corp", "192.0.2.20"))])
        #expect(migrated.routes.allSatisfy { $0.network == .privateNetwork && $0.allowsPrivateAddresses })
    }

    @Test func aPublicRouteNeverAcceptsPrivateAddresses() async {
        let rig = AuditRig(); rig.rebinding = true
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x", allowsPrivateAddresses: true))
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        #expect(rig.editor.routes.first?.allowsPrivateAddresses == false)
        #expect(lastOctet(await rig.resolve("v.media.example")) == nil, "rebinding protection still checks its answers")
    }
}

// MARK: P4-A02: every kind of route can be configured, reviewed, edited and removed

@Suite(.serialized) @MainActor struct Phase4AuditRouteKindsTests {
    @Test func everyKindOfRouteIsAppliedAsConfigured() async {
        let rig = AuditRig()
        await rig.editor.save(DomainRoute(domain: "host.corp.example", match: .exact, network: .privateNetwork, target: "P1", allowsPrivateAddresses: true))
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        await rig.editor.save(DomainRoute(domain: "cdn.media.example", match: .subdomainsOnly, network: .publicInternet, target: nil))
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        #expect(rig.editor.routes.count == 3)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20, "exact private route")
        #expect(lastOctet(await rig.resolve("a.host.corp.example")) == 1, "an exact route covers that name only")
        #expect(lastOctet(await rig.resolve("v.media.example")) == 7, "public route to a catalogue resolver")
        #expect(lastOctet(await rig.resolve("x.cdn.media.example")) == 1, "carve-out: names below it stay on the main resolver")
        #expect(lastOctet(await rig.resolve("cdn.media.example")) == 7, "subdomains only: the name itself follows the broader route")
        await rig.refresh()
        #expect(rig.row("routes")?.state == .inForceNoted(CapabilityMatrix.describe(
            RoutePreview.entries(rig.editor.policy(), declaredPrivate: [], clock: rig.clock.now, terms: rig.report?.exceptionTerms)
                .filter { $0.part == .route }).precedence ?? ""), "the carve-out is intended precedence, not a fault")
    }

    @Test func aRouteIsEditedInPlaceAndRemovedExactly() async {
        let rig = AuditRig()
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))
        await rig.editor.save(DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "P1"))
        #expect(rig.editor.routes.count == 2, "same domain, different match: two routes")
        let broad = rig.editor.routes.first { $0.match == .domainAndSubdomains }!
        // Edit: the broad route becomes a subdomains-only route for the other resolver; nothing else changes.
        await rig.editor.save(DomainRoute(domain: "media.example", match: .subdomainsOnly, network: .publicInternet, target: "P1"), replacing: broad)
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        #expect(Set(rig.editor.routes.map(\.match)) == [.exact, .subdomainsOnly])
        #expect(lastOctet(await rig.resolve("v.media.example")) == 20)
        let exact = rig.editor.routes.first { $0.match == .exact }!
        await rig.editor.remove(exact)
        #expect(rig.editor.routes.map(\.match) == [.subdomainsOnly])
        #expect(lastOctet(await rig.resolve("media.example")) == 1, "removed: the name goes to the main resolver")
        #expect(rig.editor.routes == rig.rt.pipeline.routesInForce().source?.routes, "what the app shows is what the extension holds")
    }

    @Test func invalidRoutesAreRefusedWithAReasonAndChangeNothing() async {
        let rig = AuditRig()
        await rig.editor.save(DomainRoute(domain: "corp.example", network: .privateNetwork, target: nil))
        #expect(rig.editor.message?.contains("Choose the encrypted resolver") == true)
        await rig.editor.save(DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true))
        await rig.editor.save(DomainRoute(domain: "wiki.corp.example", network: .publicInternet, target: "catalog:x"))
        #expect(rig.editor.message?.contains("inside the private network") == true, "\(rig.editor.message ?? "")")
        #expect(rig.editor.routes.count == 1)
        await rig.editor.save(DomainRoute(domain: "10.0.0.1", network: .publicInternet, target: "catalog:x"))
        #expect(rig.editor.message?.contains("is not a domain name") == true)
        #expect(rig.editor.routes.count == 1 && rig.rt.pipeline.routesInForce().source?.routes.count == 1)
    }
}

// MARK: P4-A03: the app keeps and drops exceptions exactly as the extension enforces them

@Suite(.serialized) @MainActor struct Phase4AuditExpiryTests {
    /// An exception made in boot A, an hour long; the Mac restarts ten minutes later. The extension anchors it: 3,000 s left.
    func rebooted() async -> AuditRig {
        let rig = AuditRig()
        await rig.addException("ads.example", for: 3600)
        #expect(rig.published == ["ads.example"])
        rig.clock.reboot(after: 600); rig.restartExtension(); rig.relaunch()
        return rig
    }

    @Test func aClockMovedForwardAfterARebootDoesNotEndAnEnforcedExceptionEarly() async throws {
        let rig = await rebooted(), c = rig.clock
        c.setWall(c.now.wall + 7200)
        #expect(lastOctet(await rig.resolve("a.ads.example")) == 1, "the extension enforces it")
        rig.relaunch()                                                               // the app starts after the clock moved
        #expect(rig.editor.exceptions.map(\.domain) == ["ads.example"], "kept at launch: the app cannot tell its end")
        await rig.refresh()
        let x = try #require(rig.editor.exceptions.first)
        #expect(RoutePreview.isActive(x, at: c.now, terms: rig.report?.exceptionTerms), "shown as active, as enforced")
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))   // an unrelated edit
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        #expect(rig.published == ["ads.example"] && rig.editor.exceptions.count == 1, "an unrelated edit keeps it")
        #expect(lastOctet(await rig.resolve("b.ads.example")) == 1)
        // It ends when the extension says, and is then dropped at the next change and never comes back.
        c.advance(3001)
        #expect(lastOctet(await rig.resolve("c.ads.example")) == nil)
        await rig.refresh()
        #expect(rig.row("exceptions.local")?.state == .noEffect(CapabilityMatrix.allEnded))
        await rig.editor.remove(rig.editor.routes[0])
        #expect(rig.editor.exceptions.isEmpty && rig.published.isEmpty)
        rig.relaunch()
        #expect(rig.editor.exceptions.isEmpty, "an ended exception never returns")
    }

    @Test func aClockSetBackAfterARebootNeverRevivesAnEndedException() async throws {
        let rig = await rebooted(), c = rig.clock
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))   // reconciled
        c.advance(3001)
        #expect(lastOctet(await rig.resolve("a.ads.example")) == nil, "ended in the extension")
        c.setWall(c.now.wall - 3600)                                                 // the wall clock reads before the saved end
        #expect(rig.editor.exceptions.first?.isActive(at: c.now) == true, "the saved expiry alone would call it active")
        await rig.refresh()
        #expect(RoutePreview.isActive(rig.editor.exceptions[0], at: c.now, terms: rig.report?.exceptionTerms) == false)
        await rig.editor.remove(rig.editor.routes[0])                                // an unrelated edit
        #expect(rig.editor.exceptions.isEmpty && rig.published.isEmpty, "dropped, as the extension ended it")
        #expect(lastOctet(await rig.resolve("b.ads.example")) == nil)
        rig.relaunch(); rig.restartExtension()
        let again = await rig.resolve("c.ads.example")
        #expect(rig.editor.exceptions.isEmpty && lastOctet(again) == nil, "not after a relaunch or a restart either")
    }

    @Test func aRelaunchBeforeAnyEditKeepsAnEndedExceptionEnded() async throws {
        let rig = await rebooted(), c = rig.clock
        c.advance(3001); c.setWall(c.now.wall - 3600)
        rig.relaunch()                                                               // kept at launch (an earlier boot's exception)
        #expect(rig.editor.exceptions.count == 1)
        await rig.editor.save(DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x"))   // reconciliation publishes
        #expect(lastOctet(await rig.resolve("a.ads.example")) == nil, "republished with its saved expiry, it stays ended (its anchor)")
        await rig.refresh()
        await rig.editor.remove(rig.editor.routes[0])
        let after = await rig.resolve("b.ads.example")
        #expect(rig.editor.exceptions.isEmpty && lastOctet(after) == nil)
    }

    @Test func addingOrRemovingAnotherExceptionKeepsTheActiveOne() async throws {
        let rig = await rebooted(), c = rig.clock
        c.setWall(c.now.wall + 7200)
        await rig.refresh()
        await rig.addException("tracker.ads.example", match: .exact, for: 600)
        #expect(rig.editor.exceptionMessage == nil, "\(rig.editor.exceptionMessage ?? "")")
        #expect(Set(rig.published) == ["ads.example", "tracker.ads.example"])
        await rig.refresh()
        let added = try #require(rig.editor.exceptions.first { $0.domain == "tracker.ads.example" })
        await rig.editor.removeException(id: added.id)
        #expect(rig.published == ["ads.example"], "removing another one keeps it")
        #expect(lastOctet(await rig.resolve("a.ads.example")) == 1)
    }

    @Test func theSameBootRelaunchAndExtensionRestartAgreeWhateverTheWallClockSays() async throws {
        let rig = AuditRig(), c = rig.clock
        await rig.addException("ads.example", for: 600)
        for shift in [-7200.0, 14400] {
            c.setWall(c.now.wall + shift); rig.relaunch(); rig.restartExtension(); await rig.refresh()
            let answer = await rig.resolve("a\(Int(shift)).ads.example")
            #expect(rig.editor.exceptions.count == 1 && lastOctet(answer) == 1)
            let end = rig.report?.exceptionTerms?.end(of: rig.editor.exceptions[0].id, at: c.now)
            #expect(end == .some(.some(c.now.wall.addingTimeInterval(600))) , "one end: the continuous clock's")
        }
        c.advance(601)
        #expect(lastOctet(await rig.resolve("b.ads.example")) == nil)
        rig.relaunch()
        #expect(rig.editor.exceptions.isEmpty, "this boot's ended exceptions are dropped at launch, as the extension ended them")
    }
}

// MARK: P4-A04: a status report describes one policy version

@Suite(.serialized) @MainActor struct Phase4AuditReportTests {
    @Test func aReportTakenWhileAPublicationLandsDescribesOneVersion() async throws {
        let gate = AuditReportGate()
        let rig = AuditRig(main: gate), c = rig.clock
        func publish(_ x: DomainException, _ route: String) async -> String? {
            var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false)
            r.routing = RoutingPolicy(routes: [DomainRoute(domain: route, network: .privateNetwork, target: "C", allowsPrivateAddresses: true)],
                                      targets: ["C": cfg("Corp")], exceptions: [x])
            rig.version += 1
            let json = try! JSONEncoder().encode(r), rt = rig.rt!, v = rig.version
            return await withCheckedContinuation { k in rt.applyPolicy(filter: Data(), runtime: json, version: v) { k.resume(returning: $0) } }
        }
        let x1 = DomainException(domain: "one.example", kind: .local, expiry: .starting(at: c.now, for: 3600))
        let x2 = DomainException(domain: "two.example", kind: .local, expiry: .starting(at: c.now, for: 3600))
        #expect(await publish(x1, "corp1.example") == nil)
        let first = rig.version
        for round in 0..<3 {
            let rt = rig.rt!
            let report = Task { await rt.statusReport() }
            await gate.waitInside()                                                  // the locked snapshot has been taken
            #expect(await publish(round.isMultiple(of: 2) ? x2 : x1, round.isMultiple(of: 2) ? "corp2.example" : "corp1.example") == nil)
            gate.open()
            let r = await report.value
            let expected = round.isMultiple(of: 2) ? (x1, "corp1.example") : (x2, "corp2.example")
            #expect(r.policyVersion == (round == 0 ? first : rig.version - 1))
            #expect(r.exceptionTerms?.published == [expected.0.id], "exception terms of the report's own version")
            #expect(r.privateDomains?.forwarders.keys.sorted() == [expected.1], "private domains of the report's own version")
        }
    }

    @Test func whatAppliesNowIsInForceOnlyForWhatTheExtensionHolds() async throws {
        let gate = AuditReportGate()
        let rig = AuditRig(main: gate)
        await rig.addException("ads.example", for: 3600)
        // A report is taken; while it is being put together the app publishes another exception.
        let rt = rig.rt!
        let pending = Task { await rt.statusReport() }
        await gate.waitInside()
        let publishing = Task { await rig.addException("media.example", .upstream, target: "catalog:x", for: 3600) }
        await publishing.value
        gate.open()
        let stale = await pending.value
        #expect(stale.exceptionTerms?.published.count == 1 && stale.policyVersion == rig.version - 1, "the report is the earlier version, whole")
        rig.report = stale
        await rig.editor.observe(.init(processID: stale.hello.processID, policyVersion: stale.policyVersion, settingsDigest: stale.settingsDigest))
        // Confirmation reads what the extension holds now; it is In force only because that equals what the app holds.
        #expect(rig.editor.acknowledgedByProxy == (rig.rt.pipeline.routesInForce().source == rig.editor.policy()))
        if rig.editor.acknowledgedByProxy { #expect(rig.row("exceptions.upstream")?.state == .inForce) }
        // Each exception's state comes from the extension's terms where they cover it, otherwise from its own expiry: both agree here.
        for x in rig.editor.exceptions { #expect(RoutePreview.isActive(x, at: rig.clock.now, terms: stale.exceptionTerms)) }
    }
}

// MARK: P4-A05: What applies now distinguishes every state, against what the pipeline does

@Suite(.serialized) @MainActor struct Phase4AuditCapabilityTests {
    @Test func everyExceptionStateMatchesThePipeline() async throws {
        let rig = AuditRig(), c = rig.clock
        // Nothing configured.
        #expect(rig.row("exceptions.local")?.state == .notUsed)
        // Published, not yet confirmed by a report.
        await rig.addException("ads.example", for: 600)
        #expect(rig.row("exceptions.local")?.state == .waiting(CapabilityMatrix.notConfirmed))
        // Confirmed and active.
        await rig.refresh()
        #expect(rig.row("exceptions.local")?.state == .inForce)
        #expect(lastOctet(await rig.resolve("b.ads.example")) == 1)
        // Ended: said, and not a warning.
        c.advance(601)
        await rig.refresh()
        let ended = try #require(rig.row("exceptions.local"))
        #expect(ended.state == .noEffect(CapabilityMatrix.allEnded) && ended.configured == "1 ended")
        #expect(lastOctet(await rig.resolve("c.ads.example")) == nil)
    }

    @Test func refusedExceptionsAreAFaultNamedOnTheRow() async throws {
        let rig = AuditRig()
        await rig.addException("ads.example", for: nil)
        await rig.addException("media.example", for: nil)
        // The bundled public suffix list changes: one saved exception now covers a whole suffix. It is never applied.
        rig.broad = ["ads.example"]; rig.relaunch()
        await rig.editor.save(DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true))   // reconciles
        await rig.refresh()
        let row = try #require(rig.row("exceptions.local"))
        #expect(row.configured == "1 active · 1 refused")
        #expect(row.state == .limited(CapabilityMatrix.refusedNote(rig.editor.exceptions.filter { $0.domain == "ads.example" })!))
        #expect(lastOctet(await rig.resolve("a.ads.example")) == nil, "refused: never applied")
        // Every one refused: still the fault, never "Not used".
        await rig.editor.removeException(id: rig.editor.exceptions.first { $0.domain == "media.example" }!.id)
        await rig.refresh()
        #expect(rig.row("exceptions.local")?.state == .limited(CapabilityMatrix.refusedNote(rig.editor.exceptions)!))
    }

    @Test func anUnavailableResolverIsAFaultAndPrecedenceIsNot() async throws {
        let rig = AuditRig()
        await rig.editor.save(DomainRoute(domain: "example.org", network: .publicInternet, target: "catalog:x"))
        await rig.editor.save(DomainRoute(domain: "keep.example.org", match: .exact, network: .publicInternet, target: nil))
        await rig.refresh()
        guard case .inForceNoted(let why)? = rig.row("routes")?.state else { Issue.record("\(String(describing: rig.row("routes")))"); return }
        #expect(why.contains("Partly overridden"), "\(why)")
        #expect(lastOctet(await rig.resolve("www.example.org")) == 7)
        #expect(lastOctet(await rig.resolve("keep.example.org")) == 1)
        // The resolver goes away: its names are refused, never sent elsewhere, and the row says so as a fault.
        rig.profiles["catalog:x"] = nil
        await rig.editor.profileDeleted("catalog:x")
        await rig.refresh()
        guard case .limited(let fault)? = rig.row("routes")?.state else { Issue.record("\(String(describing: rig.row("routes")))"); return }
        #expect(fault.contains("unavailable"), "\(fault)")
        #expect(rcode(await rig.resolve("www2.example.org")) == 5)
    }
}

// MARK: P4-A06: overlapping exceptions (precedence clarified, behaviour unchanged)

/// A pipeline that blocks ads.example (an important rule: local exceptions override every block rule, tier 4), the main resolver
/// answering .1, and `x` committed.
private func overlapPipeline(_ x: [DomainException], routes: [DomainRoute] = [], clock: TestClock) -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
    p.exceptionClock = { clock.now }
    let policy = RoutingPolicy(routes: routes, targets: ["X": cfg("X", "192.0.2.47"), "Y": cfg("Y", "192.0.2.48"), "Z": cfg("Z", "192.0.2.49")], exceptions: x)
    p.setPolicy(filter: compiled("||ads.example^$important\n"), runtime: FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false),
                routes: RouteCompiler.compile(policy, previous: .empty, make: answerer).routes)
    return p
}
private func ex(_ d: String, _ kind: DomainException.Kind = .local, target: String? = nil, for s: TimeInterval?, _ c: TestClock) -> DomainException {
    DomainException(domain: d, kind: kind, target: target, expiry: s.map { .starting(at: c.now, for: $0) })
}

@Suite struct Phase4AuditOverlapTests {
    /// A name is let past the filter while any local exception covering it lasts; the answer is kept no longer than that. Choosing the
    /// most specific one instead would cap the answer at the shorter one, and refuse an answer that arrives after it ends although
    /// the name is still allowed.
    @Test func overlappingLocalExceptionsAllowWhileAnyLastsAndCapToThatTime() async {
        let c = TestClock()
        let p = overlapPipeline([ex("ads.example", for: 3600, c), ex("x.ads.example", for: 120, c)], clock: c)
        #expect(ttls(await p.resolve(makeQuery("a.x.ads.example"))).allSatisfy { $0 == 300 }, "capped to the longest-lasting cover (3600 s), not 120 s")
        #expect(LocalExceptions(exceptions: [ex("ads.example", for: 3600, c), ex("x.ads.example", for: 120, c)])
            .match(Array("a.x.ads.example".utf8), at: c.now)?.domain == "ads.example", "the Rule Tester names the one that lasts longest")
        c.advance(121)
        #expect(lastOctet(await p.resolve(makeQuery("b.x.ads.example"))) == 1, "still allowed by the broader one")
        c.advance(3600 - 121 - 100)
        #expect(ttls(await p.resolve(makeQuery("c.x.ads.example"))).allSatisfy { $0 == 100 }, "capped to what is left of it")
        c.advance(101)
        #expect(lastOctet(await p.resolve(makeQuery("d.x.ads.example"))) == nil, "blocked once none lasts")
    }

    @Test func aPermanentLocalExceptionWinsOverATemporaryOne() async {
        let c = TestClock()
        let p = overlapPipeline([ex("ads.example", for: 120, c), ex("x.ads.example", for: nil, c)], clock: c)
        #expect(ttls(await p.resolve(makeQuery("a.x.ads.example"))).allSatisfy { $0 == 300 }, "permanent: no cap")
        c.advance(121)
        #expect(lastOctet(await p.resolve(makeQuery("b.x.ads.example"))) == 1)
        #expect(lastOctet(await p.resolve(makeQuery("y.ads.example"))) == nil, "outside the permanent one: blocked once the broad one ends")
    }

    /// The resolver comes from the most specific exception (crosswalk §17.3, items 2 and 5), and its answer is kept no longer than it.
    @Test func overlappingUpstreamExceptionsUseTheMostSpecificWhileItLasts() async {
        let c = TestClock()
        let p = overlapPipeline([ex("media.example", .upstream, target: "X", for: 3600, c), ex("v.media.example", .upstream, target: "Y", for: 200, c)], clock: c)
        let narrow = await p.resolve(makeQuery("a.v.media.example"))
        #expect(lastOctet(narrow) == 8 && ttls(narrow).allSatisfy { $0 == 200 })
        c.advance(201)
        let broad = await p.resolve(makeQuery("b.v.media.example"))
        #expect(lastOctet(broad) == 7 && ttls(broad).allSatisfy { $0 == 300 }, "then the broader one, capped to its own time")
        c.advance(3400)
        #expect(lastOctet(await p.resolve(makeQuery("c.v.media.example"))) == 1, "then the main resolver")
    }

    @Test func combinedAndLocalExceptionsTogether() async {
        let c = TestClock()
        // A narrow combined exception inside a broader local one: the narrow resolver while it lasts, then the main resolver; allowed
        // throughout; capped to the shorter of the two times that decided it.
        let p = overlapPipeline([ex("x.ads.example", .combined, target: "Y", for: 200, c), ex("ads.example", for: 3600, c)], clock: c)
        let first = await p.resolve(makeQuery("a.x.ads.example"))
        #expect(lastOctet(first) == 8 && ttls(first).allSatisfy { $0 == 200 })
        c.advance(201)
        let after = await p.resolve(makeQuery("b.x.ads.example"))
        #expect(lastOctet(after) == 1 && ttls(after).allSatisfy { $0 == 300 }, "allowed by the broad one, on the main resolver")
        // A broad combined exception with a narrow permanent local one: the broad resolver while it lasts, allowed throughout.
        let q = overlapPipeline([ex("ads.example", .combined, target: "X", for: 250, c), ex("x.ads.example", for: nil, c)], clock: c)
        let both = await q.resolve(makeQuery("c.x.ads.example"))
        #expect(lastOctet(both) == 7 && ttls(both).allSatisfy { $0 == 250 })
        c.advance(251)
        let later = await q.resolve(makeQuery("d.x.ads.example"))
        #expect(lastOctet(later) == 1 && ttls(later).allSatisfy { $0 == 300 })
        #expect(lastOctet(await q.resolve(makeQuery("e.ads.example"))) == nil, "both parts of the broad one ended together")
    }

    @Test func aCombinedExceptionsUpstreamPartYieldsToAMoreSpecificConfiguredRoute() async {
        let c = TestClock()
        let p = overlapPipeline([ex("ads.example", .combined, target: "X", for: 3600, c)],
                                routes: [DomainRoute(domain: "x.ads.example", network: .publicInternet, target: "Z")], clock: c)
        #expect(lastOctet(await p.resolve(makeQuery("a.x.ads.example"))) == 9, "the more specific configured route answers")
        #expect(lastOctet(await p.resolve(makeQuery("b.ads.example"))) == 7, "the exception's resolver elsewhere; both allowed")
    }
}

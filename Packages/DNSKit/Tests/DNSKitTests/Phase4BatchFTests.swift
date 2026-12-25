import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS
import Persistence

// Phase 4 Batch F. Every test uses fixtures in memory: nothing touches the owner's data, and nothing is sent to a real resolver.

private func resolver(_ name: String, _ address: String = "192.0.2.10") -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
}
/// The answer's rcode and the last octet of its first address (each fixture resolver answers with its own).
private func answer(_ d: Data?) -> (rcode: Int, last: UInt8?) {
    guard let v = ReplyView(d) else { return (-1, nil) }
    let a = v.answers.first { $0.type == 1 }
    return (v.rcode, a.map { v.bytes[$0.rdataOffset + 3] })
}
private let fT0 = Date(timeIntervalSinceReferenceDate: 800_000_000)
private func at(_ seconds: Double) -> ExceptionClock {
    ExceptionClock(wall: fT0.addingTimeInterval(seconds), continuous: UInt64(seconds * 1e9), bootSession: "boot-F")
}

/// D-F2: what the card says about overlapping routes is worked out from the compiled table, and checked here against where the
/// pipeline actually sends each query for the same policy and declared domains.
@Suite struct Phase4BatchFOverlapTests {
    /// Resolver R answers .7, S .8, T .9, X .10; the main resolver .1.
    static let targets = ["R": resolver("R"), "S": resolver("S", "192.0.2.11"), "T": resolver("T", "192.0.2.12"), "X": resolver("X", "192.0.2.13")]
    static let answers: [String: UInt8] = ["R": 7, "S": 8, "T": 9, "X": 10]

    /// Runs `names` through a pipeline holding `policy` (and the declared private domains) and returns each answer.
    static func pipelineAnswers(_ policy: RoutingPolicy, declared: [String] = [], _ names: [String]) async -> [String: (rcode: Int, last: UInt8?)] {
        let clients = Phase4Clients(answers)
        let main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        p.setRuntime(FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: false))
        p.setRoutes(RouteCompiler.compile(policy, previous: .empty, make: clients.make).routes)
        if !declared.isEmpty { p.setDiscoveredPrivateDomains(declared) }
        var out: [String: (rcode: Int, last: UInt8?)] = [:]
        for n in names { out[n] = answer(await p.resolve(makeQuery(n))) }
        return out
    }

    /// A broad route keeps the names nothing more specific claims, including when an exact route sits on the name the Batch D preview
    /// used as its one sample below the domain.
    @Test func aBroadRouteIsPartlyOverriddenNotReplaced() async {
        let policy = RoutingPolicy(
            routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                     DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "S"),
                     DomainRoute(domain: "dnsresolver-probe.media.example", match: .exact, network: .publicInternet, target: "S"),
                     DomainRoute(domain: "shop.media.example", match: .subdomainsOnly, network: .publicInternet, target: "T")],
            targets: Self.targets,
            exceptions: [DomainException(id: "U", domain: "cdn.media.example", kind: .upstream, target: "X", expiry: nil)])
        let declared = ["vpn.media.example"]
        let entries = RoutePreview.entries(policy, declaredPrivate: declared, clock: at(10))
        let broad = entries[0]
        #expect(broad.decision == .operational, "it still decides most of its names")
        #expect(broad.partlyOverriddenBy == ["*.shop.media.example", "cdn.media.example", "dnsresolver-probe.media.example", "media.example"])
        #expect(broad.partlyHeldBy == ["vpn.media.example"])
        #expect(entries[1...3].allSatisfy { $0.decision == .operational && $0.partlyOverriddenBy.isEmpty && $0.partlyHeldBy.isEmpty })
        #expect(entries[4].part == .upstream && entries[4].decision == .operational)

        // The real pipeline, same policy: each name goes where the card says.
        let names = ["media.example", "dnsresolver-probe.media.example", "www.media.example", "a.b.media.example", "shop.media.example",
                     "x.shop.media.example", "cdn.media.example", "img.cdn.media.example", "vpn.media.example", "host.vpn.media.example"]
        let got = await Self.pipelineAnswers(policy, declared: declared, names)
        #expect(got["media.example"]?.last == 8, "the exact route decides the name itself")
        #expect(got["dnsresolver-probe.media.example"]?.last == 8, "an exact route on the old sample name decides only that name")
        #expect(got["www.media.example"]?.last == 7 && got["a.b.media.example"]?.last == 7, "the broad route decides the rest")
        #expect(got["shop.media.example"]?.last == 7, "a subdomains-only route leaves its own name to the broad route")
        #expect(got["x.shop.media.example"]?.last == 9)
        #expect(got["cdn.media.example"]?.last == 10 && got["img.cdn.media.example"]?.last == 10)
        for n in ["vpn.media.example", "host.vpn.media.example"] {
            #expect(got[n]?.rcode == 5 && got[n]?.last == nil, "\(n): a declared private domain is refused, never sent to R")
        }

        // The card states it as in force, naming what the more specific entries decide: intended precedence, never a fault.
        let rows = CapabilityMatrix.rows(.init(native: false, proxyAvailable: true, proxyCarrying: true, filteringOn: true, filteringConfirmed: true,
                                               routingConfirmed: true, routingProblem: nil, privateConfirmed: true, declaredCount: 1, preview: entries))
        guard case .inForceNoted(let why)? = rows.first(where: { $0.id == "routes" })?.state else { Issue.record("routes not in force with a note"); return }
        #expect(why.contains("Partly overridden by more specific routes or exceptions: names below shop.media.example (under media.example), cdn.media.example (under media.example), dnsresolver-probe.media.example (under media.example) and 1 more."), "\(why)")
        #expect(why.contains("Names in private networks within them are kept private: vpn.media.example (under media.example)."))
        #expect(!why.contains("answers instead"), "nothing replaces the broad route as a whole: \(why)")
    }

    /// The Batch D preview concluded "answered by another" when the apex and the one sample name were both taken; here they are,
    /// and every other name still goes to the broad route.
    @Test func takingTheApexAndTheOldSampleNameLeavesTheRestToTheBroadRoute() async {
        let policy = RoutingPolicy(
            routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                     DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "S"),
                     DomainRoute(domain: "dnsresolver-probe.media.example", network: .publicInternet, target: "S")],
            targets: Self.targets)
        let broad = RoutePreview.entries(policy, declaredPrivate: [], clock: at(10))[0]
        #expect(broad.decision == .operational)
        #expect(broad.partlyOverriddenBy == ["dnsresolver-probe.media.example", "media.example"])
        let got = await Self.pipelineAnswers(policy, ["media.example", "dnsresolver-probe.media.example", "x.dnsresolver-probe.media.example", "www.media.example"])
        #expect(got["www.media.example"]?.last == 7)
        #expect(got["media.example"]?.last == 8 && got["dnsresolver-probe.media.example"]?.last == 8 && got["x.dnsresolver-probe.media.example"]?.last == 8)
    }

    /// Whole replacement is still reported as such: an exception for the same name and match decides every name while it lasts.
    @Test func aWholeReplacementIsStillReportedAsOne() async {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                                            DomainRoute(domain: "x.media.example", network: .publicInternet, target: "T")],
                                   targets: Self.targets,
                                   exceptions: [DomainException(id: "W", domain: "media.example", kind: .upstream, target: "S", expiry: nil)])
        let entries = RoutePreview.entries(policy, declaredPrivate: [], clock: at(10))
        #expect(entries[0].decision == .answeredByOther(domain: "media.example"))
        #expect(entries[0].partlyOverriddenBy.isEmpty)
        #expect(entries[2].decision == .operational && entries[2].partlyOverriddenBy == ["x.media.example"], "the exception leaves x.media.example to its route")
        let got = await Self.pipelineAnswers(policy, ["media.example", "www.media.example", "a.x.media.example"])
        #expect(got["media.example"]?.last == 8 && got["www.media.example"]?.last == 8 && got["a.x.media.example"]?.last == 9)
    }

    /// A missing resolver is attributed to the route that names it, not to another route of the same name (Batch D matched by name).
    @Test func aMissingResolverIsAttributedToItsOwnRoute() async {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                                            DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "Gone")],
                                   targets: Self.targets)
        let entries = RoutePreview.entries(policy, declaredPrivate: [], clock: at(10))
        #expect(entries[0].decision == .operational && entries[0].partlyOverriddenBy == ["media.example"])
        #expect(entries[1].decision == .resolverUnavailable)
        let got = await Self.pipelineAnswers(policy, ["media.example", "www.media.example"])
        #expect(got["media.example"]?.rcode == 5 && got["media.example"]?.last == nil, "refused, never sent to R or the main resolver")
        #expect(got["www.media.example"]?.last == 7)
    }

    /// A private network on the name itself holds only that name when it is exact; a local exception there keeps the rest (P4-ABC-03).
    @Test func anExactPrivateNameHoldsOnlyThatName() async {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                                            DomainRoute(domain: "media.example", match: .exact, network: .privateNetwork, target: "S")],
                                   targets: Self.targets,
                                   exceptions: [DomainException(id: "L", domain: "media.example", kind: .local, expiry: nil)])
        let entries = RoutePreview.entries(policy, declaredPrivate: [], clock: at(10))
        #expect(entries[0].decision == .operational && entries[0].partlyHeldBy == ["media.example"])
        #expect(entries[2].part == .local && entries[2].decision == .operational && entries[2].partlyHeldBy == ["media.example"])
        let rows = CapabilityMatrix.rows(.init(native: false, proxyAvailable: true, proxyCarrying: true, filteringOn: true, filteringConfirmed: true,
                                               routingConfirmed: true, routingProblem: nil, privateConfirmed: true, declaredCount: 0, preview: entries))
        if case .inForceNoted(let why)? = rows.first(where: { $0.id == "routes" })?.state {
            #expect(why == "Names in private networks within them are kept private: media.example itself.")
        } else { Issue.record("routes not in force with a note") }
        let got = await Self.pipelineAnswers(policy, ["media.example", "www.media.example"])
        #expect(got["media.example"]?.last == 8 && got["www.media.example"]?.last == 7)
    }

    /// Locally served zones inside a route are named (Batch D listed only declared domains and private networks).
    @Test func locallyServedZonesInsideARouteAreNamed() async {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "in-addr.arpa", network: .publicInternet, target: "R")], targets: Self.targets)
        let route = RoutePreview.entries(policy, declaredPrivate: [], clock: at(10))[0]
        #expect(route.decision == .operational)
        #expect(route.partlyHeldBy.contains("10.in-addr.arpa") && route.partlyHeldBy.contains("168.192.in-addr.arpa"))
        let got = await Self.pipelineAnswers(policy, ["1.0.0.10.in-addr.arpa", "1.1.1.1.in-addr.arpa"])
        #expect(got["1.0.0.10.in-addr.arpa"]?.last != 7, "answered on this Mac")
        #expect(got["1.1.1.1.in-addr.arpa"]?.last == 7)
    }

    /// The preview asks about a bounded number of names: one per name marked inside an entry, plus two, so a large policy stays cheap.
    @Test func theNamesAskedAboutStayBounded() {
        // 64 nested routes, each inside the previous one: the deepest case the label limit allows here.
        var name = "example"
        var routes: [DomainRoute] = []
        for i in 0..<64 { name = "l\(i)." + name; routes.append(DomainRoute(domain: name, network: .publicInternet, target: "R")) }
        let policy = RoutingPolicy(routes: routes, targets: Self.targets)
        let start = ContinuousClock.now
        let entries = RoutePreview.entries(policy, declaredPrivate: [], clock: at(10))
        let took = ContinuousClock.now - start
        #expect(entries.count == 64 && entries.allSatisfy { $0.decision == .operational })
        #expect(entries[0].partlyOverriddenBy == [routes[1].domain], "only the nearest route is named, deeper ones are inside it")
        #expect(entries[63].partlyOverriddenBy.isEmpty)
        print("nested 64-route preview: \(took)")
    }
}

/// D-F1: "In force" counts only for the newest status report. Reports are recorded in the order the app publishes them (`report`,
/// synchronous), whatever order the reads that confirm them finish in; a report during an edit is checked when the edit ends.
@Suite(.serialized) @MainActor struct Phase4BatchFAcknowledgementTests {
    static let corp = DNSProxyConfiguration(displayName: "Corp", serverName: "corp.resolver.example", addresses: ["192.0.2.20"], port: 853, transport: .tls)
    typealias ID = RouteEditor.ProxyIdentity
    static let a = ID(processID: 100, policyVersion: 2, settingsDigest: "d2")
    static let restarted = ID(processID: 200, policyVersion: 2, settingsDigest: "d2")

    /// What the app does with a status report (AppModel.refreshProxyReport).
    static func deliver(_ h: EditorHarness, _ id: ID?) -> Task<Void, Never>? {
        guard h.editor.report(id) else { return nil }
        return Task { await h.editor.confirm() }
    }

    @Test func anExtensionRestartDuringAnEditIsCheckedWhenTheEditEnds() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        await h.editor.observe(Self.a)
        #expect(h.editor.acknowledgedByProxy)

        h.ext.holdPublication = true
        let edit = Task { await h.editor.add(domain: "lab.example", target: "P1") }
        await h.ext.publicationParked()
        #expect(h.editor.busy)
        let reads = h.ext.fetches
        // The extension restarted while the edit waits for its publication: the earlier confirmation stops counting at once.
        await Self.deliver(h, Self.restarted)?.value
        #expect(!h.editor.acknowledgedByProxy && h.editor.latest == Self.restarted)
        #expect(h.ext.fetches == reads, "nothing is read while the edit runs")
        h.ext.releasePublication()
        await edit.value
        #expect(h.ext.fetches == reads + 1, "the report that arrived during the edit is read when it ends")
        #expect(h.editor.confirmedFor == Self.restarted && h.editor.acknowledgedByProxy)
    }

    /// The Batch D defect: a report dropped during an edit that then failed left the earlier confirmation showing "In force".
    @Test func aRestartDuringAFailedEditNeverLeavesTheEarlierConfirmation() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        await h.editor.observe(Self.a)
        h.ext.holdPublication = true; h.ext.failAfterHold = "The extension restarted"
        let edit = Task { await h.editor.add(domain: "lab.example", target: "P1") }
        await h.ext.publicationParked()
        h.ext.held = .empty                                      // it came back with nothing
        await Self.deliver(h, Self.restarted)?.value
        h.ext.releasePublication()
        await edit.value
        #expect(h.editor.routes.map(\.domain) == ["corp.example"], "the failed edit changed nothing")
        #expect(h.editor.confirmedFor == Self.restarted && h.editor.acknowledged == .empty)
        #expect(!h.editor.acknowledgedByProxy, "the restarted extension holds nothing: not in force")
    }

    @Test func anOlderReadThatFinishesLastIsNotKept() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        let mine = h.ext.held
        h.ext.holdReads = true
        let first = Self.deliver(h, Self.a)
        await h.ext.readsParked(1)                               // read for A: sees the routing this editor holds
        var replaced = mine; replaced.routes = []
        h.ext.held = replaced                                    // then another publication replaced it
        let newer = ID(processID: 100, policyVersion: 3, settingsDigest: "d3")
        let second = Self.deliver(h, newer)
        await h.ext.readsParked(2)
        h.ext.releaseRead(1); await second?.value
        #expect(h.editor.confirmedFor == newer && h.editor.acknowledged == replaced && !h.editor.acknowledgedByProxy)
        h.ext.releaseRead(0); await first?.value
        #expect(h.editor.confirmedFor == newer && h.editor.acknowledged == replaced, "the older read, finishing last, is discarded")
        #expect(!h.editor.acknowledgedByProxy)
    }

    @Test func reportsDeliveredOutOfOrderAreReadOnceForTheNewest() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        let reads = h.ext.fetches
        let newer = ID(processID: 100, policyVersion: 3, settingsDigest: "d3")
        // Both reports are recorded before either confirmation runs (two tasks, either order).
        #expect(h.editor.report(Self.a) && h.editor.report(newer))
        await h.editor.confirm()
        await h.editor.confirm()
        #expect(h.ext.fetches == reads + 1 && h.editor.confirmedFor == newer && h.editor.acknowledgedByProxy)
        // A report of no extension after a report, even if its task runs first, ends the confirmation at once.
        h.ext.holdReads = true
        let pending = Self.deliver(h, ID(processID: 300, policyVersion: 3, settingsDigest: "d3"))
        await h.ext.readsParked(1)
        h.editor.report(nil)
        #expect(!h.editor.acknowledgedByProxy && h.editor.confirmedFor == nil)
        h.ext.releaseRead(0); await pending?.value
        #expect(h.editor.confirmedFor == nil && h.editor.acknowledged == nil, "the read for the gone extension is discarded")
    }

    @Test func aReadOvertakenByAPublicationIsReadAgain() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        h.ext.holdReads = true
        let reads = h.ext.fetches
        let check = Self.deliver(h, Self.a)
        await h.ext.readsParked(1)                               // asked before the publication below
        h.ext.holdReads = false
        await h.editor.add(domain: "lab.example", target: "P1")  // publishes while that read is outstanding
        h.ext.releaseRead(0); await check?.value
        #expect(h.ext.fetches == reads + 2, "read again after the publication")
        #expect(h.editor.confirmedFor == Self.a && h.editor.acknowledged == h.editor.policy() && h.editor.acknowledgedByProxy)
    }
}

/// Batch F (owner item 7): the control protocol is 6 since Phase 4 Batch A, on purpose (crosswalk §14.12: `verifyRoute` and
/// `fetchRouting`, routes in the settings). Build 66 speaks 5. Each build also has its own control service name (D37-01), so the
/// version check is the second line: a peer that speaks another version is refused in both directions, by name, and an upgrade
/// that leaves an older extension running is reported as incompatible (restart), never used.
@Suite(.serialized) struct Phase4ControlProtocolTests {
    /// An extension that answers the handshake as another version would (Build 66: protocol 5, build "66"); nothing else is reached.
    final class OtherVersion: NSObject, NSXPCListenerDelegate, DNSProxyControlProtocol, @unchecked Sendable {
        let listener = NSXPCListener.anonymous()
        let version: Int, build: String
        init(version: Int, build: String) { self.version = version; self.build = build; super.init(); listener.delegate = self; listener.resume() }
        func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
            c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self); c.exportedObject = self; c.resume(); return true
        }
        func client() -> ProxyControlClient { let ep = listener.endpoint; return ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }) }
        func hello(clientVersion: Int, reply: @escaping (Data?) -> Void) {
            reply(try? JSONEncoder.iso.encode(ProxyHello(protocolVersion: version, extensionBuild: build, processID: 4242, generation: 1)))
        }
        func fetchStats(reply: @escaping (Data?) -> Void) { reply(nil) }
        func applyRuntime(_ json: Data, reply: @escaping (String?) -> Void) { reply("unexpected") }
        func applyFilter(_ blob: Data, reply: @escaping (String?) -> Void) { reply("unexpected") }
        func resetStats(reply: @escaping () -> Void) { reply() }
        func applyPolicy(filter: Data, runtime: Data, version: UInt64, reply: @escaping (String?) -> Void) { reply("unexpected") }
        func applyUpstream(_ json: Data, reply: @escaping (String?) -> Void) { reply("unexpected") }
        func switchUpstream(_ json: Data, generation: UInt64, reply: @escaping (Data?) -> Void) { reply(nil) }
        func fetchStatus(reply: @escaping (Data?) -> Void) { reply(nil) }
        func setForwarders(_ json: Data, reply: @escaping (Data?) -> Void) { reply(nil) }
        func inspect(_ request: Data, reply: @escaping (Data?) -> Void) { reply(nil) }
        func verifyRoute(_ request: Data, reply: @escaping (Data?) -> Void) { reply(nil) }
        func fetchRouting(reply: @escaping (Data?) -> Void) { reply(nil) }
    }

    @Test func theVersionIsSixAndNamesWhatPhase4Added() {
        #expect(ProxyControl.protocolVersion == 7, "7 since Phase 6 (the lookup tool)")
        // What version 6 added is part of the protocol and answered by the extension's runtime.
        #expect(ProxyRuntime.instancesRespond(to: #selector(DNSProxyControlProtocol.verifyRoute(_:reply:))))
        #expect(ProxyRuntime.instancesRespond(to: #selector(DNSProxyControlProtocol.fetchRouting(reply:))))
    }

    @Test func aBuild66ExtensionIsRefusedByVersionNotUsed() async {
        let old = OtherVersion(version: 5, build: "66")
        let r = await old.client().handshake(attempts: 1)
        withExtendedLifetime(old) {}                              // the listener lives until the call is answered
        guard case .failure(.versionMismatch(let v)) = r else { Issue.record("expected a version mismatch, got \(r)"); return }
        #expect(v == 5)
        #expect(ProxyLinkIssue.versionMismatch(extensionVersion: 5).description.contains("protocol 5, this app needs 7"))
    }

    @Test func aNewerExtensionIsRefusedToo() async {
        let newer = OtherVersion(version: 8, build: "99")
        let r = await newer.client().handshake(attempts: 1)
        withExtendedLifetime(newer) {}
        guard case .failure(.versionMismatch(8)) = r else { Issue.record("expected a version mismatch, got \(r)"); return }
    }

    @Test func thisExtensionAnswersWithItsOwnVersionWhateverTheAppSpeaks() async {
        // Build 66's app requires its own version (5) in the reply (ProxyEngine.handshake at tag build-66), so it refuses this one.
        let s = XPCLifecycleTests.Service()
        guard case .success(let h) = await s.client().handshake(attempts: 1) else { Issue.record("handshake"); return }
        #expect(h.protocolVersion == 7)
        for asked in [5, 6, 7] {
            let d: Data? = await withCheckedContinuation { c in s.runtime.hello(clientVersion: asked) { c.resume(returning: $0) } }
            #expect((try? JSONDecoder.iso.decode(ProxyHello.self, from: d ?? Data()))?.protocolVersion == 7, "asked as \(asked)")
        }
    }

    /// An upgrade that leaves the Build 66 extension running: the app says so and asks for a restart; it submits nothing and uses nothing.
    @Test func anUpgradeThatLeavesAnOlderProtocolRunningIsReportedAsIncompatible() async {
        let old = OtherVersion(version: 5, build: "test")
        let hist = ExtensionReconcilerRuntimeTests.MemoryHistory()
        let r = ExtensionReconciler(controller: DNSProxyController(), control: old.client(), history: hist,
                                    fetch: { [InstalledExtension(version: "test", isEnabled: true)] })
        let report = await r.reconcile(embedded: "test", proxyInUse: true)
        withExtendedLifetime(old) {}
        guard case .incompatible(let why) = report.status else { Issue.record("expected incompatible, got \(report.status)"); return }
        #expect(why.contains("control protocol 5") && why.contains("Restart the Mac"))
        #expect(hist.load().isEmpty, "nothing submitted")
    }
}

/// Batch F (coverage matrix, the app–extension round trip): the real `RouteEditor` wired to a real `ProxyRuntime` over the in-process
/// XPC seam, the card computed as `AppModel.capabilities` computes it from the real status report. Covers runtime confirmation, a
/// restart (a new process identity, policy restored from its store), an interrupted control channel, a publication the extension
/// could not make durable, and a policy replaced by another publisher. Temporary directories and defaults only.
@Suite(.serialized) @MainActor struct Phase4BatchFRoundTripTests {
    /// The extension side: one runtime at a time behind one listener, over one store directory.
    final class Extension: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
        let listener = NSXPCListener.anonymous()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p4f-rt-\(UUID().uuidString)")
        private let lock = NSLock()
        private var _runtime: ProxyRuntime!
        private var _dropAll = false, _failWrites = false
        var dropAll: Bool { get { lock.withLock { _dropAll } } set { lock.withLock { _dropAll = newValue } } }
        var failWrites: Bool { get { lock.withLock { _failWrites } } set { lock.withLock { _failWrites = newValue } } }
        var runtime: ProxyRuntime { lock.withLock { _runtime } }
        /// Resolver "Corp" answers .20, anything else .99.
        static func upstream(_ c: DNSProxyConfiguration) -> any DNSUpstream { HeldUpstream(c.displayName == "Corp" ? 20 : 99, hold: false) }
        override init() {
            super.init()
            _runtime = make(pid: 1001)
            listener.delegate = self; listener.resume()
        }
        func make(pid: Int32) -> ProxyRuntime {
            let store = ProxyStore(directory: dir, writer: { [weak self] data, url in
                if self?.failWrites == true { throw CocoaError(.fileWriteOutOfSpace) }
                try data.write(to: url, options: .atomic)
            })
            return ProxyRuntime(store: store, makeUpstream: Self.upstream, verificationTimeout: .seconds(2), extensionBuild: "test", processID: pid)
        }
        /// A new extension process: what it holds is what it restores from its store.
        func restart(pid: Int32) { let r = make(pid: pid); r.loadPersisted(); lock.withLock { _runtime = r } }
        func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
            if dropAll { c.resume(); c.invalidate(); return true }      // the control channel is interrupted
            c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self); c.exportedObject = runtime; c.resume()
            return true
        }
        func client() -> ProxyControlClient { let ep = listener.endpoint; return ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }) }
        deinit { try? FileManager.default.removeItem(at: dir) }
    }

    /// The app side: the editor publishing as FilterManager does (routing inside the versioned settings) and reports handled as
    /// AppModel.refreshProxyReport handles them.
    @MainActor final class App {
        let ext: Extension, client: ProxyControlClient
        let suite = TestPreferences.name("p4f-rt")
        var editor: RouteEditor!
        var report: ProxyStatusReport?
        private var version: UInt64 = 1_000
        let profiles = ["P1": DNSProxyConfiguration(displayName: "Corp", serverName: "corp.resolver.example", addresses: ["192.0.2.20"], port: 853, transport: .tls)]
        init(_ ext: Extension) {
            self.ext = ext; client = ext.client()
            let client = self.client, profiles = self.profiles
            editor = RouteEditor(store: RouteStore(defaults: UserDefaults(suiteName: suite)!), services: .init(
                verify: { await client.verifyRoute($0) },
                publish: { [weak self] in
                    guard let self else { return "gone" }
                    var r = FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: true); r.routing = self.editor.routingForPublication
                    if let x = r.routing?.exceptions { r.temporaryExceptions = DomainException.legacyCopy(x, now: Date()) }
                    self.version += 1
                    return await client.apply(policy: nil, runtime: r, version: self.version)
                },
                fetchRouting: { try? await client.fetchRouting().get() },
                proxyActive: { true },
                resolver: { profiles[$0] }), isCustomProfile: { profiles[$0] != nil })
        }
        /// One status report, handled as the app handles it.
        func refresh() async {
            switch await client.statusReport() {
            case .success(let r):
                report = r
                if editor.report(.init(processID: r.hello.processID, policyVersion: r.policyVersion, settingsDigest: r.settingsDigest)) {
                    await editor.confirm()
                }
            case .failure: report = nil; editor.report(nil)
            }
        }
        /// The card's routes row, from the report the app holds now.
        var routes: CapabilityMatrix.State? {
            let preview = RoutePreview.entries(editor.policy(), declaredPrivate: report?.privateDomains?.discovered ?? [], clock: ExceptionClock.now(),
                                               terms: report?.exceptionTerms)
            return CapabilityMatrix.rows(.init(native: false, proxyAvailable: true, proxyCarrying: true, filteringOn: false, filteringConfirmed: report?.filteringEnabled,
                                               routingConfirmed: editor.acknowledgedByProxy, routingProblem: report?.routingNote,
                                               privateConfirmed: report?.privateDomains != nil, declaredCount: 0, preview: preview))
                .first { $0.id == "routes" }?.state
        }
        deinit { UserDefaults().removePersistentDomain(forName: suite) }
    }

    @Test func aPublishedRouteIsInForceOnlyOnTheRunningExtensionsReport() async {
        let ext = Extension(), app = App(ext)
        await app.editor.add(domain: "corp.example", target: "P1")
        #expect(app.editor.message == nil, "\(app.editor.message ?? "")")
        #expect(app.routes == .waiting(CapabilityMatrix.notConfirmed), "published, not yet confirmed by a report")
        await app.refresh()
        #expect(app.routes == .inForce)
        // And the extension really sends the domain to that resolver.
        let reply = ReplyView(await ext.runtime.pipeline.resolve(makeQuery("wiki.corp.example")))
        #expect(reply?.rcode == 0 && reply.flatMap { v in v.answers.first.map { v.bytes[$0.rdataOffset + 3] } } == 20)
    }

    @Test func aRestartIsConfirmedAgainAndARestoredPolicyStaysInForce() async {
        let ext = Extension(), app = App(ext)
        await app.editor.add(domain: "corp.example", target: "P1")
        await app.refresh()
        #expect(app.routes == .inForce)
        ext.restart(pid: 2002)
        #expect(app.editor.report(.init(processID: 2002, policyVersion: app.report?.policyVersion, settingsDigest: app.report?.settingsDigest)))
        #expect(app.routes == .waiting(CapabilityMatrix.notConfirmed), "a new process is not confirmed until read")
        await app.editor.confirm()
        #expect(app.editor.confirmedFor?.processID == 2002 && app.routes == .inForce, "the restarted extension restored the same routes")
    }

    @Test func aRestartThatLostThePolicyIsNotShownInForce() async {
        let ext = Extension(), app = App(ext)
        await app.editor.add(domain: "corp.example", target: "P1")
        await app.refresh()
        try? FileManager.default.removeItem(at: ext.dir)          // its saved policy is gone
        ext.restart(pid: 3003)
        await app.refresh()
        #expect(app.report?.hello.processID == 3003)
        #expect(app.routes == .waiting(CapabilityMatrix.notConfirmed))
    }

    @Test func anInterruptedControlChannelEndsTheConfirmationUntilItIsBack() async {
        let ext = Extension(), app = App(ext)
        await app.editor.add(domain: "corp.example", target: "P1")
        await app.refresh()
        ext.dropAll = true
        await app.refresh()
        #expect(app.report == nil && app.editor.confirmedFor == nil && app.routes == .waiting(CapabilityMatrix.notConfirmed))
        ext.dropAll = false
        await app.refresh()
        #expect(app.routes == .inForce)
    }

    @Test func aPublicationTheExtensionCouldNotSaveChangesNothingAndIsNotShownInForce() async {
        let ext = Extension(), app = App(ext)
        await app.editor.add(domain: "corp.example", target: "P1")
        await app.refresh()
        let held = try? await app.client.fetchRouting().get()
        ext.failWrites = true
        await app.editor.add(domain: "lab.example", target: "P1")
        #expect(app.editor.message?.contains("did not accept") == true, "\(app.editor.message ?? "")")
        #expect(app.editor.routes.map(\.domain) == ["corp.example"], "the editor keeps what is in force")
        let after = try? await app.client.fetchRouting().get()
        #expect(after == held, "the extension kept the previous generation")
        await app.refresh()
        #expect(app.routes == .inForce, "what is in force is still exactly what the app shows")
        ext.failWrites = false
    }

    @Test func aPolicyReplacedByAnotherPublisherIsNotShownInForce() async {
        let ext = Extension(), app = App(ext)
        await app.editor.add(domain: "corp.example", target: "P1")
        await app.refresh()
        // Another publisher (an earlier app version after a rollback, say) replaces the routing with none.
        var r = FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: true); r.routing = .empty
        #expect(await app.client.apply(policy: nil, runtime: r, version: 9_999) == nil)
        await app.refresh()
        #expect(app.editor.acknowledged == .empty && app.routes == .waiting(CapabilityMatrix.notConfirmed))
    }
}

/// Batch F (coverage matrix): routes with Private Relay's fallback and with a VPN going off and on again.
@Suite struct Phase4BatchFNetworkStateTests {
    static let targets = ["R": resolver("R")]

    /// The opt-in Private Relay fallback is a protocol guard: it answers its two names on this Mac before any route or exception, and
    /// leaves every other name under the routed domain to the route.
    @Test func privateRelaysFallbackComesBeforeARouteAndLeavesTheRest() async {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "icloud.com", network: .publicInternet, target: "R")], targets: Self.targets,
                                   exceptions: [DomainException(id: "U", domain: "mask-h2.icloud.com", match: .exact, kind: .upstream, target: "R", expiry: nil)])
        let clients = Phase4Clients(["R": 7]), main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let routes = RouteCompiler.compile(policy, previous: .empty, make: clients.make).routes
        p.setRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false, privateRelayFallback: true), routes: routes)
        for n in ["mask.icloud.com", "mask-h2.icloud.com"] {
            let a = answer(await p.resolve(makeQuery(n)))
            #expect(a.rcode == 3 && a.last == nil, "\(n): answered on this Mac, not by the route or the exception")
        }
        #expect(answer(await p.resolve(makeQuery("www.icloud.com"))).last == 7)
        #expect(clients["R"]?.asked.contains { $0.hasPrefix("mask") } != true && main.asked.isEmpty)
        // Off (the default): the route and the exception decide those names like any other.
        p.setRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false, privateRelayFallback: false), routes: routes)
        #expect(answer(await p.resolve(makeQuery("mask.icloud.com"))).last == 7)
        #expect(answer(await p.resolve(makeQuery("mask-h2.icloud.com"))).last == 7)
    }

    /// A public route under a domain a VPN declares: while the VPN is on, and for the hold-down after it goes, the domain is private
    /// (refused, never sent to the route); after the hold-down the route answers; when the VPN is back, private again. The card,
    /// computed from the domains the status report lists at each moment, says the same thing at every step.
    @Test func aVPNGoingOffAndOnKeepsItsDomainsPrivateThroughTheHoldDown() async {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "wiki.corp.example", network: .publicInternet, target: "R")], targets: Self.targets)
        let clients = Phase4Clients(["R": 7]), main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let routes = RouteCompiler.compile(policy, previous: .empty, make: clients.make).routes
        p.setRuntime(FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: false), routes: routes)
        func card(_ declared: [String]) -> RoutePreview.Decision? {
            RoutePreview.entries(policy, declaredPrivate: declared, clock: at(10)).first?.decision
        }

        p.setDiscoveredPrivateDomains(["corp.example"])                      // VPN on
        #expect(answer(await p.resolve(makeQuery("a.wiki.corp.example"))).rcode == 5)
        #expect(card(p.privateDomainsReport().discovered) == .heldPrivate(by: "corp.example"))

        p.setDiscoveredPrivateDomains([])                                    // VPN off: the hold-down starts
        #expect(p.privateDomainsReport().discovered == ["corp.example"], "the report still lists it")
        #expect(answer(await p.resolve(makeQuery("a.wiki.corp.example"))).rcode == 5, "still refused in the gap")
        #expect(card(p.privateDomainsReport().discovered) == .heldPrivate(by: "corp.example"))
        #expect(clients["R"]?.asked.isEmpty != false && main.asked.isEmpty, "nothing reached any resolver")

        // After the hold-down (the clock is the policy's own seam; the engine reads the same deadline).
        var held = PrivateDomainPolicy()
        let t0 = ContinuousClock.now
        held.setDiscovered(["corp.example"], now: t0)
        held.setDiscovered([], now: t0)
        let later = t0 + PrivateDomainPolicy.holdDown + .seconds(1)
        #expect(held.privateDomains(now: later).isEmpty)
        if case .forward(let f) = RouteResolver.route(Array("a.wiki.corp.example".utf8), routes: routes, discovered: held.index, now: later) {
            #expect(f.domain == "wiki.corp.example")
        } else { Issue.record("the route answers once the hold-down is over") }
        #expect(card(held.privateDomains(now: later)) == .operational)

        p.setDiscoveredPrivateDomains(["corp.example"])                      // VPN back on
        #expect(answer(await p.resolve(makeQuery("a.wiki.corp.example"))).rcode == 5)
        #expect(card(p.privateDomainsReport().discovered) == .heldPrivate(by: "corp.example"))
    }
}

/// Batch F (crosswalk §16, open item): what the launch-time public suffix check costs the app's main actor when exceptions are stored.
/// Gated: `DNS_BENCH_P4F_PSL=1`; run in an optimized build. Each round uses names never checked before, so the answer memo is cold,
/// as at launch.
@Suite(.serialized) @MainActor struct Phase4BatchFLaunchCheckBench {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4F_PSL"] == "1"))
    func theLaunchCheckCost() throws {
        func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1e3 + Double(d.components.attoseconds) / 1e15 }
        var lines: [String] = []
        var loads: [Double] = []
        for _ in 0..<21 { let t = ContinuousClock.now; _ = PublicSuffixList.load(); loads.append(ms(ContinuousClock.now - t)) }
        loads.sort()
        lines.append(String(format: "PublicSuffixList.load: median %.2f ms, max %.2f ms", loads[10], loads[20]))
        var round = 0
        for n in [1, 8, 64] {
            var one: [Double] = [], batch: [Double] = []
            for _ in 0..<11 {
                round += 1
                let a = (0..<n).map { (domain: "site\($0)-r\(round)a.example", match: DomainRoute.Match.domainAndSubdomains) }
                var t = ContinuousClock.now
                for i in a { _ = BroadDomainCheck.issue(domain: i.domain, match: i.match) }          // one at a time, as at launch now
                one.append(ms(ContinuousClock.now - t))
                let b = (0..<n).map { (domain: "site\($0)-r\(round)b.example", match: DomainRoute.Match.domainAndSubdomains) }
                t = ContinuousClock.now
                _ = BroadDomainCheck.issues(b)                                                      // all together
                batch.append(ms(ContinuousClock.now - t))
            }
            one.sort(); batch.sort()
            lines.append(String(format: "%d stored exceptions: one at a time median %.2f ms (max %.2f); together median %.2f ms (max %.2f)", n, one[5], one[10], batch[5], batch[10]))
        }
        // The launch path itself: the editor loading N stored exceptions (names never checked before).
        for n in [1, 8, 64] {
            var inits: [Double] = []
            for _ in 0..<11 {
                round += 1
                let suite = TestPreferences.name("p4f-psl"), defaults = UserDefaults(suiteName: suite)!
                defer { UserDefaults().removePersistentDomain(forName: suite) }
                let store = RouteStore(defaults: defaults)
                let xs = (0..<n).map { DomainException(id: "X\($0)", domain: "site\($0)-r\(round)c.example", kind: .local, expiry: nil) }
                try store.save([], verified: [:], exceptions: xs, isCustomProfile: { _ in false })
                let t = ContinuousClock.now
                let editor = RouteEditor(store: store, services: .init(verify: { _ in .failure(.notRegistered) }, publish: { nil }, fetchRouting: { nil },
                                                                       proxyActive: { false }, resolver: { _ in nil }), isCustomProfile: { _ in false })
                inits.append(ms(ContinuousClock.now - t))
                #expect(editor.exceptions.count == n)
            }
            inits.sort()
            lines.append(String(format: "RouteEditor launch with %d stored exceptions: median %.2f ms (max %.2f)", n, inits[5], inits[10]))
        }
        let out = lines.joined(separator: "\n") + "\n"
        print(out)
        if let dir = ProcessInfo.processInfo.environment["DNS_BENCH_OUT"] { try out.write(toFile: dir + "/launch-psl.txt", atomically: true, encoding: .utf8) }
    }
}

/// Batch F (Release UI measurement): the largest configuration the app accepts (256 routes, 64 exceptions, 8 resolvers), saved by the
/// app's own `RouteStore` into a temporary suite and written out as launch arguments, so the UI test hands it to the simulated app
/// through the argument domain (nothing is written to any real store). Gated: `DNS_GEN_P4F_SEED=<output file>`.
@Suite @MainActor struct Phase4BatchFSeedGenerator {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_GEN_P4F_SEED"] != nil))
    func writeTheLargestConfiguration() throws {
        let out = ProcessInfo.processInfo.environment["DNS_GEN_P4F_SEED"]!
        let suite = TestPreferences.name("p4f-seed"), d = UserDefaults(suiteName: suite)!
        defer { UserDefaults().removePersistentDomain(forName: suite) }
        var p = Phase4BatchDCostBench.policy(routes: 256, exceptions: 64, targets: 8)
        p.exceptions = p.exceptions?.map { var x = $0; x.expiry = nil; return x }       // permanent, so none has ended at launch
        try RouteStore(defaults: d).save(p.routes, verified: p.targets, exceptions: p.exceptions, isCustomProfile: { _ in false })
        func hex(_ key: String) throws -> String {
            let data = try #require(d.data(forKey: key), "\(key) was saved")
            return "<" + data.map { String(format: "%02x", $0) }.joined() + ">"
        }
        let lines = ["-\(RouteStore.key)", try hex(RouteStore.key), "-\(RouteStore.legacyKey)", try hex(RouteStore.legacyKey)]
        try lines.joined(separator: "\n").write(toFile: out, atomically: true, encoding: .utf8)
        #expect(RouteStore(defaults: d).load().routes.count == 256)
    }
}

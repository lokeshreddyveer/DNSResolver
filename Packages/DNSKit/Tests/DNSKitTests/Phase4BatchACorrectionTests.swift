import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Phase 4, Batch A corrections: collision handling, lazy clients, the app-side route editor (verification, publication, failure,
// profile edits and deletion, interrupted publication, migration, rollback and re-upgrade) and concurrent extension commits.
// Every test uses its own temporary store or defaults suite.

private func resolver(_ name: String, _ address: String = "192.0.2.10", transport: DNSTransport = .tls) -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: transport)
}
private func kind(_ r: PrivateRoute) -> String {
    switch r {
    case .forward(let f): return "forward:\(f.domain)"
    case .local(let z): return "local:\(z)"
    case .privateWithoutForwarder: return "refusedPrivate"
    case .unavailable(let d, _): return "unavailable:\(d)"
    case .publicResolver: return "main"
    }
}

// MARK: Hash collisions

@Suite struct Phase4CollisionTests {
    /// Every name hashes to 0 in these indexes: only the byte comparison can tell routes, zones and VPN domains apart.
    func colliding() -> (CompiledRoutes, SuffixIndex<ContinuousClock.Instant?>) {
        let p = RoutingPolicy(routes: [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A", allowsPrivateAddresses: true),
                                       DomainRoute(domain: "media.example", network: .publicInternet, target: "B"),
                                       DomainRoute(domain: "a.example", match: .exact, network: .publicInternet, target: "B"),
                                       DomainRoute(domain: "b.example", match: .subdomainsOnly, network: .publicInternet, target: "A")],
                              targets: ["A": resolver("A"), "B": resolver("B", "192.0.2.11")])
        let routes = RouteCompiler.compile(p, previous: .empty, degenerate: true, make: { _ in HeldUpstream(1, hold: false) }).routes
        var vpn = PrivateDomainPolicy(); vpn.degenerate = true; vpn.setDiscovered(["vpn.example"])
        return (routes, vpn.index)
    }

    @Test func fullCollisionsStillRouteEveryNameByItsExactBytes() {
        let (routes, vpn) = colliding()
        func route(_ n: String) -> String { kind(RouteResolver.route(Array(n.utf8), routes: routes, discovered: vpn, now: .now)) }
        #expect(route("wiki.corp.example") == "forward:corp.example")
        #expect(route("xcorp.example") == "main", "a colliding name that is not on a label boundary is not covered")
        #expect(route("corp.example.org") == "main")
        #expect(route("v.media.example") == "forward:media.example")
        #expect(route("a.example") == "forward:a.example" && route("x.a.example") == "main")
        #expect(route("b.example") == "main" && route("x.b.example") == "forward:b.example")
        #expect(route("nas.home.arpa") == "local:home.arpa", "local zones are found by bytes too")
        #expect(route("1.0.0.10.in-addr.arpa") == "local:10.in-addr.arpa")
        #expect(route("host.vpn.example") == "refusedPrivate")
        #expect(route("www.example.org") == "main" && route("example") == "main")
    }

    @Test func aCollidingPipelineAnswersFromTheRightRoute() async {
        let (routes, _) = colliding()
        let p = DNSFilterPipeline(upstream: HeldUpstream(7, hold: false))
        p.setRoutes(routes)
        let main = await p.resolve(makeQuery("www.example.org"))
        #expect(ReplyView(main).map { $0.rcode } == 0)
        #expect(p.inspect(RuleInspectionRequest(name: "wiki.corp.example", qtype: 1)).route?.matchedDomain == "corp.example")
        #expect(p.inspect(RuleInspectionRequest(name: "wiki.xcorp.example", qtype: 1)).route?.kind == .mainResolver)
    }
}

// MARK: Lazy clients

@Suite struct Phase4LazyClientTests {
    final class Counter: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        var made: Int { lock.withLock { n } }
        func make(_ c: DNSProxyConfiguration) -> any DNSUpstream { lock.withLock { n += 1 }; return HeldUpstream(5, hold: false) }
    }

    @Test func aRouteBuildsItsClientOnItsFirstQueryAndSharesIt() async {
        let counter = Counter()
        let p = RoutingPolicy(routes: [DomainRoute(domain: "a.example", network: .publicInternet, target: "A"),
                                       DomainRoute(domain: "b.example", network: .publicInternet, target: "A2"),
                                       DomainRoute(domain: "c.example", network: .publicInternet, target: "C")],
                              targets: ["A": resolver("A"), "A2": resolver("A"), "C": resolver("C", "192.0.2.12")])
        let built = RouteCompiler.compile(p, previous: .empty, make: counter.make)
        #expect(counter.made == 0, "committing builds no transport client")
        let pipe = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
        pipe.setRoutes(built.routes)
        await pipe.networkPathChanged()
        #expect(counter.made == 0, "a path change does not build unused clients")
        _ = await pipe.resolve(makeQuery("x.a.example"))
        _ = await pipe.resolve(makeQuery("x.b.example"))
        #expect(counter.made == 1, "two routes to an equal resolver share the one client built on first use")
        _ = await pipe.resolve(makeQuery("x.c.example"))
        #expect(counter.made == 2)
    }

    @Test func aClosedUnusedClientIsNeverBuiltAndRefuses() async {
        let counter = Counter()
        let lazy = LazyUpstream(config: resolver("A"), make: counter.make)
        await lazy.close()
        await #expect(throws: (any Error).self) { try await lazy.query(makeQuery("x.example")) }
        #expect(counter.made == 0 && !lazy.isBuilt)
        #expect(LazyUpstream(config: resolver("Q", transport: .doq), make: counter.make).zeroesMessageID, "DoQ's rule is known without building it")
    }
}

// MARK: The app-side editor

/// The extension as the editor sees it: verification answers, the routes in force, publication failures and a held publication.
@MainActor final class FakeExtension {
    var held: RoutingPolicy = .empty
    var failNext: String?
    var publishes = 0
    var verifications: [String] = []
    var unreachable: Set<String> = []                // "domain address" pairs whose verification fails
    var interrupt: CheckedContinuation<Void, Never>? // a publication the "app" never sees answered
    var holdNextAfterApplying = false
    var reachable = true
    var fetches = 0                                  // reads of the routing it holds (Batch D)

    // Batch F (D-F1): reads and publications that wait until the test lets them finish, so their order is chosen by the test.
    /// Reads answer with the routing held when they were asked, after the test releases them (`releaseRead`).
    var holdReads = false
    private(set) var parkedReads: [CheckedContinuation<Void, Never>?] = []
    private var readWaiters: [(Int, CheckedContinuation<Void, Never>)] = []
    /// The next publication applies only once the test releases it (`releasePublication`), then answers `failAfterHold` if set.
    var holdPublication = false
    var failAfterHold: String?
    private var parkedPublication: CheckedContinuation<Void, Never>?
    private var publicationWaiter: CheckedContinuation<Void, Never>?

    func parkRead() async {
        await withCheckedContinuation { c in
            parkedReads.append(c)
            let n = parkedReads.count
            let ready = readWaiters.filter { $0.0 <= n }
            readWaiters.removeAll { $0.0 <= n }
            ready.forEach { $0.1.resume() }
        }
    }
    /// Returns once `n` reads have been parked in all.
    func readsParked(_ n: Int) async {
        if parkedReads.count >= n { return }
        await withCheckedContinuation { readWaiters.append((n, $0)) }
    }
    func releaseRead(_ i: Int) { parkedReads[i]?.resume(); parkedReads[i] = nil }

    func parkPublication() async {
        await withCheckedContinuation { c in parkedPublication = c; publicationWaiter?.resume(); publicationWaiter = nil }
    }
    func publicationParked() async {
        if parkedPublication != nil { return }
        await withCheckedContinuation { publicationWaiter = $0 }
    }
    func releasePublication() { parkedPublication?.resume(); parkedPublication = nil }
}

@MainActor final class EditorHarness {
    let defaults: UserDefaults, suite: String
    let ext: FakeExtension
    var profiles: [String: DNSProxyConfiguration]
    var editor: RouteEditor!
    init(ext: FakeExtension = FakeExtension(), suite: String = TestPreferences.name("p4-editor"), profiles: [String: DNSProxyConfiguration]) {
        self.suite = suite; defaults = UserDefaults(suiteName: suite)!; self.ext = ext; self.profiles = profiles
        relaunch()
    }
    /// A new app process over the same saved data and the same extension.
    func relaunch() {
        let ext = self.ext
        editor = RouteEditor(store: RouteStore(defaults: defaults), services: .init(
            verify: { [ext] r in
                guard ext.reachable else { return .failure(.notRegistered) }
                ext.verifications.append("\(r.domain) \(r.resolver.addresses[0])")
                let ok = !ext.unreachable.contains("\(r.domain) \(r.resolver.addresses[0])")
                return .success(RouteVerificationAck(verified: ok, error: ok ? nil : "\(r.resolver.displayName) did not answer for \(r.domain)."))
            },
            publish: { [weak self, ext] in
                if let f = ext.failNext { ext.failNext = nil; return f }
                if ext.holdPublication {
                    ext.holdPublication = false
                    await ext.parkPublication()
                    if let f = ext.failAfterHold { ext.failAfterHold = nil; return f }
                }
                ext.publishes += 1
                if let p = self?.editor.routingForPublication { ext.held = p }
                if ext.holdNextAfterApplying {
                    ext.holdNextAfterApplying = false
                    await withCheckedContinuation { ext.interrupt = $0 }
                    return "The app quit."
                }
                return nil
            },
            fetchRouting: { [ext] in
                ext.fetches += 1
                let held = ext.held, reachable = ext.reachable
                if ext.holdReads { await ext.parkRead() }
                return reachable ? held : nil
            },
            proxyActive: { true },
            resolver: { [weak self] key in self?.profiles[key] }), isCustomProfile: { [weak self] key in self?.profiles[key] != nil })
    }
    deinit { UserDefaults().removePersistentDomain(forName: suite) }
}

@Suite(.serialized) @MainActor struct Phase4RouteEditorTests {
    let corp = resolver("Corp", "192.0.2.20")

    @Test func addingVerifiesTheDomainPublishesOnceAndSaves() async {
        let h = EditorHarness(profiles: ["P1": corp])
        await h.editor.add(domain: "Corp.Example.", target: "P1")
        #expect(h.editor.message == nil && h.ext.verifications == ["corp.example 192.0.2.20"])
        #expect(h.ext.held.routes.map(\.domain) == ["corp.example"] && h.ext.held.targets["P1"] == corp)
        // A second domain on the same, already verified resolver is still verified for its own domain.
        await h.editor.add(domain: "lab.example", target: "P1")
        #expect(h.ext.verifications.last == "lab.example 192.0.2.20")
        h.relaunch()
        #expect(h.editor.routes.map(\.domain) == ["corp.example", "lab.example"] && h.editor.verified["P1"] == corp)
    }

    @Test func aFailedVerificationOrPublicationChangesNothing() async {
        let h = EditorHarness(profiles: ["P1": corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        let before = (h.editor.routes, h.ext.held, h.ext.publishes)
        h.ext.unreachable = ["lab.example 192.0.2.20"]
        await h.editor.add(domain: "lab.example", target: "P1")
        #expect(h.editor.message?.contains("Nothing was changed") == true)
        #expect(h.editor.routes == before.0 && h.ext.held == before.1 && h.ext.publishes == before.2, "not published")
        h.ext.unreachable = []; h.ext.failNext = "Not applied: the disk is full"
        await h.editor.add(domain: "lab.example", target: "P1")
        #expect(h.editor.routes == before.0 && h.editor.message?.contains("disk is full") == true)
        h.relaunch()
        #expect(h.editor.routes == before.0, "nothing was saved")
        await h.editor.remove(domain: "corp.example")
        #expect(h.editor.routes.isEmpty && h.ext.held.routes.isEmpty)
    }

    @Test func aRenameFollowsButChangedSettingsAreVerifiedFirst() async {
        let h = EditorHarness(profiles: ["P1": corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        await h.editor.add(domain: "lab.example", target: "P1")
        let verifiedSoFar = h.ext.verifications.count
        var renamed = corp; renamed.displayName = "Office"
        h.profiles["P1"] = renamed
        await h.editor.profileChanged("P1")
        #expect(h.ext.verifications.count == verifiedSoFar, "a rename needs no verification")
        #expect(h.ext.held.targets["P1"]?.displayName == "Office" && h.ext.held.targets["P1"]?.addresses == ["192.0.2.20"])

        var moved = renamed; moved.addresses = ["192.0.2.30"]
        h.profiles["P1"] = moved
        h.ext.unreachable = ["lab.example 192.0.2.30"]
        await h.editor.profileChanged("P1")
        #expect(h.ext.held.targets["P1"]?.addresses == ["192.0.2.20"], "the verified settings stay in force")
        #expect(h.editor.pendingProfiles == ["P1"] && h.editor.message?.contains("settings verified earlier") == true)
        #expect(h.editor.policy().targets["P1"]?.addresses == ["192.0.2.20"], "a later publication of anything else keeps them too")

        h.ext.unreachable = []
        await h.editor.profileChanged("P1")
        #expect(h.ext.held.targets["P1"]?.addresses == ["192.0.2.30"] && h.editor.pendingProfiles.isEmpty && h.editor.message == nil)
        #expect(h.ext.verifications.suffix(2).sorted() == ["corp.example 192.0.2.30", "lab.example 192.0.2.30"], "every routed domain is verified")
    }

    @Test func otherMaterialChangesNeedVerificationToo() {
        var odoh = DNSProxyConfiguration(displayName: "O", serverName: "t.example", addresses: ["192.0.2.40"], port: 443, transport: .odoh)
        odoh.relay = "https://relay.example/proxy"
        for change in [{ (c: inout DNSProxyConfiguration) in c.relay = "https://other.example/proxy" },
                       { $0.relayAddresses = ["192.0.2.41"] }, { $0.serverName = "t2.example" }, { $0.port = 8443 },
                       { $0.path = "/other" }, { $0.transport = .https }, { $0.fallback = [resolver("F")] }] {
            var c = odoh; change(&c)
            #expect(RouteEditor.materiallyDiffers(odoh, c))
        }
        var named = odoh; named.displayName = "Renamed"
        #expect(!RouteEditor.materiallyDiffers(odoh, named))
    }

    @Test func deletingAProfileRefusesItsDomainsAndNeverRedirectsThem() async {
        let h = EditorHarness(profiles: ["P1": corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        h.profiles["P1"] = nil
        await h.editor.profileDeleted("P1")
        #expect(h.ext.held.routes.map(\.domain) == ["corp.example"] && h.ext.held.targets["P1"] == nil, "kept, without a resolver")
        let compiled = RouteCompiler.compile(h.ext.held, previous: .empty, make: { _ in HeldUpstream(1, hold: false) }).routes
        #expect(kind(RouteResolver.route(Array("wiki.corp.example".utf8), routes: compiled, discovered: PrivateDomainPolicy().index, now: .now))
                == "unavailable:corp.example", "refused, not sent to the default resolver")
        #expect(RouteValidator.issue(h.ext.held) == nil)
    }

    @Test func quittingDuringAPublicationIsReconciledOnTheNextLaunch() async {
        let h = EditorHarness(profiles: ["P1": corp, "P2": resolver("Lab", "192.0.2.21")])
        await h.editor.add(domain: "corp.example", target: "P1")
        // The extension commits the change, then the app quits before it hears back: nothing was saved on the app's side.
        h.ext.holdNextAfterApplying = true
        let pending = Task { await h.editor.add(domain: "lab.example", target: "P2") }
        while h.ext.interrupt == nil { await Task.yield() }
        #expect(h.ext.held.routes.map(\.domain) == ["corp.example", "lab.example"])
        let abandoned = h.editor
        h.relaunch()
        #expect(h.editor.routes.map(\.domain) == ["corp.example"] && h.editor.routingForPublication == nil, "no routes published before reconciling")
        await h.editor.reconcile()
        #expect(h.ext.held.routes.map(\.domain) == ["corp.example"], "the extension is brought back to what the app shows")
        h.ext.interrupt?.resume(); _ = await pending.value
        #expect(abandoned?.routes.map(\.domain) == ["corp.example"], "the abandoned process restored its own state too")
        // Quitting before the publication: the extension never changed.
        h.ext.reachable = false
        h.relaunch()
        await h.editor.reconcile()
        #expect(!h.editor.reconciled && h.editor.routingForPublication == nil, "unreachable: nothing is published, the extension keeps its routes")
    }

    @Test func anUpgradeFromBuild66AdoptsTheExtensionsVerifiedSettings() async throws {
        let ext = FakeExtension()
        // Build 66 state: the app's list, and the extension's own verified copy (migrated into its routes).
        let suite = TestPreferences.name("p4-editor")
        let d = UserDefaults(suiteName: suite)!
        d.set(try JSONEncoder().encode([RouteStore.LegacyForwarder(domain: "corp.example", profileID: "P1")]), forKey: RouteStore.legacyKey)
        var asVerified = corp; asVerified.profileID = "P1"
        ext.held = RoutingPolicy.fromLegacy([ConditionalForwarder(domain: "corp.example", resolver: asVerified)])
        var current = asVerified; current.displayName = "Corp (renamed)"
        let h = EditorHarness(ext: ext, suite: suite, profiles: ["P1": current])
        #expect(h.editor.routingForPublication == nil)
        await h.editor.reconcile()
        #expect(h.ext.verifications.isEmpty, "unchanged settings are not verified again")
        #expect(h.editor.verified["P1"] == current && h.ext.held.targets["P1"]?.displayName == "Corp (renamed)")

        // Build 66 let the profile change after the domain was added; the extension kept the settings it verified then.
        let ext2 = FakeExtension(); ext2.held = RoutingPolicy.fromLegacy([ConditionalForwarder(domain: "corp.example", resolver: asVerified)])
        ext2.unreachable = ["corp.example 192.0.2.99"]
        let suite2 = TestPreferences.name("p4-editor")
        UserDefaults(suiteName: suite2)!.set(try JSONEncoder().encode([RouteStore.LegacyForwarder(domain: "corp.example", profileID: "P1")]), forKey: RouteStore.legacyKey)
        var edited = asVerified; edited.addresses = ["192.0.2.99"]
        let h2 = EditorHarness(ext: ext2, suite: suite2, profiles: ["P1": edited])
        await h2.editor.reconcile()
        #expect(h2.ext.held.targets["P1"]?.addresses == ["192.0.2.20"], "the earlier verified settings stay; the unverified edit is not used")
        #expect(h2.editor.pendingProfiles == ["P1"] && h2.editor.message != nil)
    }

    @Test func rollbackAndReUpgradeKeepEveryRouteAndItsVerifiedSettings() async throws {
        // As the app builds them: a profile's resolver settings carry its key.
        var p1 = corp; p1.profileID = "P1"; var p3 = resolver("New", "192.0.2.23"); p3.profileID = "P3"
        let h = EditorHarness(profiles: ["P1": p1, "P3": p3])
        await h.editor.add(domain: "corp.example", target: "P1")
        // Rolled back: Build 66 adds new.example → P3 itself (its own verification), and its extension holds both.
        h.defaults.set(try JSONEncoder().encode([RouteStore.LegacyForwarder(domain: "corp.example", profileID: "P1"),
                                                 RouteStore.LegacyForwarder(domain: "new.example", profileID: "P3")]), forKey: RouteStore.legacyKey)
        h.ext.held = RoutingPolicy.fromLegacy([ConditionalForwarder(domain: "corp.example", resolver: p1), ConditionalForwarder(domain: "new.example", resolver: p3)])
        h.relaunch()
        #expect(h.editor.routes.map(\.domain).sorted() == ["corp.example", "new.example"])
        let verifiedBefore = h.ext.verifications.count
        await h.editor.reconcile()
        #expect(h.ext.verifications.count == verifiedBefore && h.editor.verified["P3"] == p3, "Build 66's verified settings are adopted")
        #expect(h.ext.held.routes.map(\.domain).sorted() == ["corp.example", "new.example"] && h.editor.message == nil)
    }
}

// MARK: Concurrent changes in the extension

@Suite struct Phase4ConcurrencyTests {
    @Test func concurrentSettingsFilterAndRoutingChangesLeaveMemoryAndDiskInAgreement() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4c-\(UUID().uuidString)")
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(3, hold: false) }, verificationTimeout: .seconds(2))
        func runtime(_ routing: RoutingPolicy?, on: Bool) throws -> Data {
            var r = FilterSettings.Runtime(enabled: on, blockMode: .nxdomain, cacheEnabled: true); r.routing = routing; return try JSONEncoder().encode(r)
        }
        func policy(_ i: Int) -> RoutingPolicy {
            RoutingPolicy(routes: [DomainRoute(domain: "r\(i).example", network: .publicInternet, target: "T")], targets: ["T": resolver("T\(i)", "192.0.2.\(50 + i)")])
        }
        await withTaskGroup(of: Void.self) { g in
            for i in 1...12 {
                g.addTask {
                    let json = try! runtime(policy(i), on: i % 2 == 0)
                    await withCheckedContinuation { c in rt.applyPolicy(filter: FilterBlob.encode(compiled("||f\(i).example^\n")), runtime: json, version: UInt64(i * 10)) { _ in c.resume() } }
                }
                g.addTask { await withCheckedContinuation { c in rt.applyRuntime(try! runtime(nil, on: true)) { _ in c.resume() } } }
                g.addTask { await withCheckedContinuation { c in rt.applyFilter(FilterBlob.encode(compiled("||g\(i).example^\n"))) { _ in c.resume() } } }
            }
            g.addTask { _ = await rt.applyForwarders(try! JSONEncoder().encode([ConditionalForwarder(domain: "corp.example", resolver: resolver("C", "192.0.2.70"))])) }
        }
        let live = (rt.pipeline.routesInForce().source, await rt.statusReport())
        let again = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(3, hold: false) }); again.loadPersisted()
        let restored = (again.pipeline.routesInForce().source, await again.statusReport())
        #expect(live.0 == restored.0, "the routes in force are the routes saved")
        #expect(live.1.policyVersion == restored.1.policyVersion && live.1.policyDigest == restored.1.policyDigest && live.1.settingsDigest == restored.1.settingsDigest)
        #expect(again.pipeline.stats().filterRules == rt.pipeline.stats().filterRules)
        #expect(RouteValidator.issue(live.0 ?? .empty) == nil)
    }
}

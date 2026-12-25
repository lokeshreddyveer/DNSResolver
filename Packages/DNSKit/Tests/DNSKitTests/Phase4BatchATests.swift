import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence

// Phase 4, Batch A: domain routes. Every test uses its own temporary store or defaults suite; nothing touches the owner's data.

private func config(_ name: String, _ address: String = "192.0.2.10") -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
}
private func reply(_ d: Data?) -> (rcode: Int, last: UInt8?) {
    guard let v = ReplyView(d) else { return (-1, nil) }
    let a = v.answers.first { $0.type == 1 }
    return (v.rcode, a.map { v.bytes[$0.rdataOffset + 3] })
}
private func routeOf(_ name: String, _ routes: CompiledRoutes, discovered: [String] = []) -> PrivateRoute {
    var d = PrivateDomainPolicy(); d.setDiscovered(discovered)
    return RouteResolver.route(Array(name.utf8), routes: routes, discovered: d.index, now: .now)
}
private func forwardDomain(_ r: PrivateRoute) -> String? { if case .forward(let f) = r { return f.domain }; return nil }
private func forwardID(_ r: PrivateRoute) -> UInt64? { if case .forward(let f) = r { return f.id }; return nil }

/// Clients keyed by the resolver's display name, made on demand (as the extension makes them lazily) and counted.
final class Phase4Clients: @unchecked Sendable {
    private let lock = NSLock()
    private var made: [String: HeldUpstream] = [:]
    private var made_ = 0
    var count: Int { lock.withLock { made_ } }
    let answers: [String: UInt8]; let failing: Set<String>
    init(_ answers: [String: UInt8], failing: Set<String> = []) { self.answers = answers; self.failing = failing }
    func make(_ c: DNSProxyConfiguration) -> any DNSUpstream {
        lock.withLock {
            made_ += 1
            let u = HeldUpstream(answers[c.displayName] ?? 99, hold: false, fails: failing.contains(c.displayName))
            made[c.displayName] = u
            return u
        }
    }
    subscript(_ name: String) -> HeldUpstream? { lock.withLock { made[name] } }
}
private func compile(_ p: RoutingPolicy, previous: CompiledRoutes = .empty, clients: Phase4Clients) -> RouteCompiler.Result {
    RouteCompiler.compile(p, previous: previous, make: clients.make)
}

// MARK: Names and validation

@Suite struct Phase4RouteNameTests {
    @Test func canonicalNamesAreLowercaseAsciiWithoutTheRootDot() {
        #expect(RoutingPolicy.canonical(" Corp.Example. ") == "corp.example")
        #expect(RoutingPolicy.canonical("bücher.example") == "xn--bcher-kva.example")
        #expect(RoutingPolicy.canonical("192.0.2.1") == nil, "an address is not a domain")
        #expect(RoutingPolicy.canonical("2001:db8::1") == nil)
        #expect(RoutingPolicy.canonical("") == nil && RoutingPolicy.canonical(".") == nil)
        #expect(RoutingPolicy.canonical("123.456") == nil, "all-numeric labels are refused")
        #expect(RoutingPolicy.canonical("a..example") == nil)
    }

    @Test func theValidatorRefusesWhatCouldNeverWorkOrWouldWeakenProtection() {
        let t = ["A": config("A")]
        func issue(_ r: [DomainRoute]) -> String? { RouteValidator.issue(RoutingPolicy(routes: r, targets: t)) }
        #expect(issue([DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A", allowsPrivateAddresses: true)]) == nil)
        #expect(issue([DomainRoute(domain: "Corp.example", network: .privateNetwork, target: "A")]) != nil, "not canonical")
        #expect(issue([DomainRoute(domain: "localhost", network: .privateNetwork, target: "A")]) != nil)
        #expect(issue([DomainRoute(domain: "corp.example", network: .privateNetwork, target: nil)]) != nil, "a private route needs a resolver")
        #expect(issue([DomainRoute(domain: "media.example", network: .publicInternet, target: "A", allowsPrivateAddresses: true)]) != nil,
                "only a private-network route may accept private addresses")
        #expect(issue([DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A"),
                       DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A")]) != nil, "duplicate")
        #expect(issue([DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A"),
                       DomainRoute(domain: "wiki.corp.example", network: .publicInternet, target: "A")]) != nil, "a public route inside a private network")
        #expect(issue([DomainRoute(domain: "printer.home.arpa", network: .publicInternet, target: "A")]) != nil, "a public route inside a local zone")
        #expect(RouteValidator.issue(RoutingPolicy(routes: [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P")],
                                                   targets: ["P": DNSProxyConfiguration(displayName: "P", serverName: "p.example", addresses: ["192.0.2.1"], port: 53, transport: .cleartext)])) != nil,
                "a plaintext resolver is never a target")
        // Two kinds of route for one name are distinct routes.
        #expect(issue([DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "A"),
                       DomainRoute(domain: "media.example", network: .publicInternet, target: "A")]) == nil)
    }

    @Test func theDecoderBoundsWhatItReads() throws {
        let many = (0..<(RoutingPolicy.hardMaxRoutes + 1)).map { DomainRoute(domain: "d\($0).example", network: .publicInternet, target: nil) }
        let json = try JSONEncoder().encode(RoutingPolicy(routes: many))
        #expect(throws: (any Error).self) { try JSONDecoder().decode(RoutingPolicy.self, from: json) }
        let legacy = Data(#"{"domain":"corp.example","match":"domainAndSubdomains","network":"privateNetwork","target":"A"}"#.utf8)
        let r = try JSONDecoder().decode(DomainRoute.self, from: legacy)
        #expect(!r.allowsPrivateAddresses, "an absent exemption is no exemption")
        let noMatch = Data(#"{"domain":"corp.example","network":"privateNetwork","target":"A"}"#.utf8)
        #expect(throws: (any Error).self) { try JSONDecoder().decode(DomainRoute.self, from: noMatch) }
    }
}

// MARK: Resolution order (Build 66's, kept)

@Suite struct Phase4RouteOrderTests {
    let clients = Phase4Clients([:])
    func table(_ routes: [DomainRoute], targets: [String: DNSProxyConfiguration] = ["A": config("A"), "B": config("B", "192.0.2.11")]) -> CompiledRoutes {
        compile(RoutingPolicy(routes: routes, targets: targets), clients: clients).routes
    }

    @Test func theLongestSuffixWinsOnLabelBoundaries() {
        let t = table([DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A"),
                       DomainRoute(domain: "eng.corp.example", network: .privateNetwork, target: "B")])
        #expect(forwardDomain(routeOf("host.eng.corp.example", t)) == "eng.corp.example")
        #expect(forwardDomain(routeOf("host.corp.example", t)) == "corp.example")
        #expect(forwardDomain(routeOf("corp.example", t)) == "corp.example")
        if case .publicResolver = routeOf("xcorp.example", t) {} else { Issue.record("a label boundary is required") }
        if case .publicResolver = routeOf("example", t) {} else { Issue.record("a parent is not covered") }
    }

    @Test func exactAndSubdomainsOnlyMatchWhatTheySay() {
        let t = table([DomainRoute(domain: "a.example", match: .exact, network: .publicInternet, target: "A"),
                       DomainRoute(domain: "b.example", match: .subdomainsOnly, network: .publicInternet, target: "B")])
        #expect(forwardDomain(routeOf("a.example", t)) == "a.example")
        if case .publicResolver = routeOf("x.a.example", t) {} else { Issue.record("exact does not cover subdomains") }
        if case .publicResolver = routeOf("b.example", t) {} else { Issue.record("subdomains-only does not cover the domain") }
        #expect(forwardDomain(routeOf("x.b.example", t)) == "b.example")
    }

    @Test func atOneLengthTheNarrowerKindWins() {
        let t = table([DomainRoute(domain: "a.example", network: .publicInternet, target: "A"),
                       DomainRoute(domain: "a.example", match: .exact, network: .publicInternet, target: "B")])
        guard case .forward(let exact) = routeOf("a.example", t) else { Issue.record("not routed"); return }
        #expect(exact.targetName == "B")
        guard case .forward(let wide) = routeOf("x.a.example", t) else { Issue.record("not routed"); return }
        #expect(wide.targetName == "A")
    }

    @Test func privateNamespacesDominatePublicRoutes() {
        let t = table([DomainRoute(domain: "example", network: .publicInternet, target: "A"),
                       DomainRoute(domain: "corp.example", network: .privateNetwork, target: "B")])
        #expect(forwardDomain(routeOf("x.corp.example", t)) == "corp.example", "a private route beats a shorter public one")
        // A VPN-declared domain beats a public route covering it: refused visibly, never sent to the public route.
        if case .privateWithoutForwarder = routeOf("host.vpn.example", t, discovered: ["vpn.example"]) {} else { Issue.record("VPN domain must dominate") }
        // A private route beats both a VPN declaration and a local zone (Build 66 order).
        let local = table([DomainRoute(domain: "home.arpa", network: .privateNetwork, target: "A")])
        #expect(forwardDomain(routeOf("nas.home.arpa", local)) == "home.arpa")
        if case .local = routeOf("nas.home.arpa", .empty) {} else { Issue.record("home.arpa stays local without a route") }
        if case .local = routeOf("1.0.168.192.in-addr.arpa", .empty) {} else { Issue.record("private reverse zones stay local") }
        if case .local = routeOf("printer.test", .empty) {} else { Issue.record("test stays local") }
        if case .publicResolver = routeOf("www.example", .empty) {} else { Issue.record("example resolves normally (RFC 6761 §6.5)") }
    }

    @Test func aCarveOutAndAMissingResolverAreDistinct() {
        let t = table([DomainRoute(domain: "media.example", network: .publicInternet, target: "A"),
                       DomainRoute(domain: "cdn.media.example", network: .publicInternet, target: nil),
                       DomainRoute(domain: "gone.example", network: .publicInternet, target: "missing")])
        if case .publicResolver = routeOf("x.cdn.media.example", t) {} else { Issue.record("a carve-out goes to the main resolver") }
        guard case .unavailable(let d, let priv) = routeOf("x.gone.example", t) else { Issue.record("a missing resolver is refused, not rerouted"); return }
        #expect(d == "gone.example" && !priv)
    }

    @Test func localhostAndOverlongNamesAreFixed() {
        let t = table([DomainRoute(domain: "example", network: .publicInternet, target: "A")])
        if case .local = routeOf("a.localhost", t) {} else { Issue.record("localhost is fixed") }
        let long = String(repeating: "a.", count: 520) + "example"
        if case .privateWithoutForwarder = routeOf(long, t) {} else { Issue.record("an overlong name is refused") }
    }
}

// MARK: Identity, clients and lifecycle

@Suite struct Phase4RouteIdentityTests {
    @Test func identitiesSurviveOnlyFullEquality() {
        let clients = Phase4Clients([:])
        let r = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A")
        let one = compile(RoutingPolicy(routes: [r], targets: ["A": config("A")]), clients: clients)
        let same = compile(RoutingPolicy(routes: [r], targets: ["A": config("A")]), previous: one.routes, clients: clients)
        #expect(forwardID(routeOf("x.corp.example", one.routes)) == forwardID(routeOf("x.corp.example", same.routes)))
        #expect(same.created.isEmpty && same.retired.isEmpty && clients.count == 0, "an unchanged resolver keeps its (not yet built) client")
        #expect(one.routes.signature == same.routes.signature)

        // Another address for the same resolver name: a new identity and a new client; the old client is retired.
        let moved = compile(RoutingPolicy(routes: [r], targets: ["A": config("A", "192.0.2.99")]), previous: same.routes, clients: clients)
        #expect(forwardID(routeOf("x.corp.example", moved.routes)) != forwardID(routeOf("x.corp.example", same.routes)))
        #expect(moved.created.count == 1 && moved.retired.count == 1)

        // Removed, then added again: never the old identity.
        let removed = compile(.empty, previous: moved.routes, clients: clients)
        let back = compile(RoutingPolicy(routes: [r], targets: ["A": config("A", "192.0.2.99")]), previous: removed.routes, clients: clients)
        #expect(forwardID(routeOf("x.corp.example", back.routes)) != forwardID(routeOf("x.corp.example", moved.routes)))

        // The rebinding exemption is part of the route: changing it is another route.
        let exempt = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A", allowsPrivateAddresses: true)
        let flipped = compile(RoutingPolicy(routes: [exempt], targets: ["A": config("A", "192.0.2.99")]), previous: back.routes, clients: clients)
        #expect(forwardID(routeOf("x.corp.example", flipped.routes)) != forwardID(routeOf("x.corp.example", back.routes)))
    }

    @Test func everyPartOfARouteOrItsResolverIsPartOfItsIdentity() {
        let clients = Phase4Clients([:])
        func id(_ r: DomainRoute, _ c: DNSProxyConfiguration, after prev: CompiledRoutes) -> (UInt64?, CompiledRoutes) {
            let t = compile(RoutingPolicy(routes: [r], targets: ["A": c]), previous: prev, clients: clients).routes
            return (forwardID(routeOf("x.lab.example", t)), t)
        }
        let pub = DomainRoute(domain: "lab.example", network: .publicInternet, target: "A")
        var odoh = DNSProxyConfiguration(displayName: "O", serverName: "target.resolver.example", addresses: ["192.0.2.40"], port: 443, transport: .odoh)
        odoh.relay = "https://relay-one.example/proxy"
        let (base, t0) = id(pub, odoh, after: .empty)
        var otherRelay = odoh; otherRelay.relay = "https://relay-two.example/proxy"
        let (relayID, t1) = id(pub, otherRelay, after: t0)
        #expect(base != nil && relayID != base, "an ODoH relay change is another route")
        var otherTarget = otherRelay; otherTarget.serverName = "target2.resolver.example"
        let (targetID, t2) = id(pub, otherTarget, after: t1)
        #expect(targetID != relayID, "an ODoH target change is another route")
        let priv = DomainRoute(domain: "lab.example", network: .privateNetwork, target: "A")
        let (privID, t3) = id(priv, otherTarget, after: t2)
        #expect(privID != targetID, "a public-to-private change is another route")
        let (same, _) = id(priv, otherTarget, after: t3)
        #expect(same == privID)
    }

    @Test func routesToOneResolverShareOneClientButNotOneIdentity() {
        let clients = Phase4Clients([:])
        let p = RoutingPolicy(routes: [DomainRoute(domain: "a.example", network: .publicInternet, target: "A"),
                                       DomainRoute(domain: "b.example", network: .publicInternet, target: "A2")],
                              targets: ["A": config("A"), "A2": config("A")])
        let c = compile(p, clients: clients)
        #expect(c.created.count == 1 && c.routes.upstreams.count == 1, "equal configurations share a client")
        #expect(forwardID(routeOf("a.example", c.routes)) != forwardID(routeOf("b.example", c.routes)))
    }

    @Test func compilingConnectsNothingAndUnusedTargetsCostNothing() {
        let clients = Phase4Clients([:])
        let targets = Dictionary(uniqueKeysWithValues: (0..<8).map { ("T\($0)", config("T\($0)", "192.0.2.\(20 + $0)")) })
        let c = compile(RoutingPolicy(routes: [], targets: targets), clients: clients)
        #expect(clients.count == 0 && c.routes.upstreams.isEmpty, "a resolver no route names gets no client")
    }
}

// MARK: Pipeline isolation

@Suite struct Phase4PipelineRouteTests {
    @Test func aPublicRouteAnswersAndTheMainResolverIsNotAsked() async {
        let clients = Phase4Clients(["A": 7]); let main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let built = compile(RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "A")], targets: ["A": config("A")]), clients: clients)
        p.setRoutes(built.routes)
        let r = reply(await p.resolve(makeQuery("v.media.example")))
        #expect(r.rcode == 0 && r.last == 7 && main.asked.isEmpty)
        #expect(reply(await p.resolve(makeQuery("www.example.org"))).last == 1)
    }

    @Test func aRouteChangeKeepsOtherCachedAnswersAndNeverServesAnotherRoutesAnswer() async {
        let clients = Phase4Clients(["A": 7]); let main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        p.setRuntime(FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: true))
        _ = await p.resolve(makeQuery("www.example.org"))
        _ = await p.resolve(makeQuery("v.media.example"))
        #expect(main.asked.count == 2)
        let built = compile(RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "A")], targets: ["A": config("A")]), clients: clients)
        p.setRoutes(built.routes)
        #expect(reply(await p.resolve(makeQuery("www.example.org"))).last == 1)
        #expect(main.asked.count == 2, "an unrelated route change does not empty the cache")
        #expect(reply(await p.resolve(makeQuery("v.media.example"))).last == 7, "the main resolver's cached answer is not served on the new route")
        p.setRoutes(compile(.empty, previous: built.routes, clients: clients).routes)
        #expect(reply(await p.resolve(makeQuery("v.media.example"))).last == 1, "nor the route's answer after it is removed")
    }

    @Test func aLateAnswerFromBeforeARouteChangeIsNotDelivered() async {
        let clients = Phase4Clients(["A": 7]); let main = HeldUpstream(1)
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery("v.media.example")) }
        await main.arrived(1)
        p.setRoutes(compile(RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "A")], targets: ["A": config("A")]), clients: clients).routes)
        main.release()
        #expect(reply(await first.value).rcode == 2, "answered by a route that no longer applies: not delivered")
        #expect(reply(await p.resolve(makeQuery("v.media.example"))).last == 7)
    }

    @Test func aRouteFailureIsRememberedOnlyForThatRoute() async {
        let clients = Phase4Clients(["A": 7], failing: ["A"]); let main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let built = compile(RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "A")], targets: ["A": config("A")]), clients: clients)
        p.setRoutes(built.routes)
        #expect(reply(await p.resolve(makeQuery("v.media.example"))).rcode == 2)
        #expect(reply(await p.resolve(makeQuery("www.example.org"))).last == 1, "the main resolver is unaffected")
        p.setRoutes(compile(.empty, previous: built.routes, clients: clients).routes)
        let after = reply(await p.resolve(makeQuery("v.media.example")))
        #expect(after.rcode == 0 && after.last == 1, "the removed route's failure is not served for the main resolver")
        #expect(p.upstreamHealth().consecutiveFailures == 0, "a route's outage is not the main resolver's")
    }

    @Test func onlyAnExplicitExemptionLetsARouteReturnPrivateAddresses() async {
        // HeldUpstream answers 10.0.0.x: a non-public address.
        let clients = Phase4Clients(["A": 7, "B": 8]); let main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        var rt = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true); rt.rebindingProtection = true
        let built = compile(RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "A"),
                                                  DomainRoute(domain: "corp.example", network: .privateNetwork, target: "B", allowsPrivateAddresses: true),
                                                  DomainRoute(domain: "lab.example", network: .privateNetwork, target: "B")],
                                           targets: ["A": config("A"), "B": config("B", "192.0.2.11")]), clients: clients)
        p.setRuntime(rt, routes: built.routes)
        #expect(reply(await p.resolve(makeQuery("v.media.example"))).last == nil, "a public route is protected like the main resolver")
        #expect(reply(await p.resolve(makeQuery("wiki.corp.example"))).last == 8, "exempted explicitly")
        #expect(reply(await p.resolve(makeQuery("host.lab.example"))).last == nil, "a private route without the exemption stays protected")
    }

    @Test func theRuleTesterNamesTheRoute() {
        let clients = Phase4Clients([:])
        let p = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
        p.setRoutes(compile(RoutingPolicy(routes: [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "B", allowsPrivateAddresses: true),
                                                   DomainRoute(domain: "media.example", network: .publicInternet, target: "A")],
                                            targets: ["A": config("A"), "B": config("B", "192.0.2.11")]), clients: clients).routes)
        let c = p.inspect(RuleInspectionRequest(name: "wiki.corp.example", qtype: 1)).route
        #expect(c?.kind == .privateNetwork && c?.matchedDomain == "corp.example" && c?.acceptsPrivateAddresses == true && c?.evaluation == .simulated)
        #expect(p.inspect(RuleInspectionRequest(name: "v.media.example", qtype: 1)).route?.kind == .publicRoute)
        #expect(p.inspect(RuleInspectionRequest(name: "www.example.org", qtype: 1)).route?.kind == .mainResolver)
        #expect(p.inspect(RuleInspectionRequest(name: "nas.home.arpa", qtype: 1)).route?.kind == .localZone)
    }
}

// MARK: Publication, persistence, migration and rollback (extension side)

@Suite struct Phase4CommitTests {
    func tempDir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4-\(UUID().uuidString)") }
    func runtimeJSON(_ routing: RoutingPolicy?, enabled: Bool = false) throws -> Data {
        var r = FilterSettings.Runtime(enabled: enabled, blockMode: .nxdomain, cacheEnabled: true); r.routing = routing
        return try JSONEncoder().encode(r)
    }
    func apply(_ rt: ProxyRuntime, _ json: Data, version: UInt64) async -> String? {
        await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: version) { c.resume(returning: $0) } }
    }
    let corp = RoutingPolicy(routes: [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "B", allowsPrivateAddresses: true),
                                      DomainRoute(domain: "media.example", network: .publicInternet, target: "A")],
                             targets: ["A": config("A"), "B": config("B", "192.0.2.11")])

    @Test func routesAreCommittedWithTheSettingsAndRestoredAfterARestart() async throws {
        let dir = tempDir(), clients = Phase4Clients([:])
        let a = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make)
        #expect(await apply(a, try runtimeJSON(corp), version: 1) == nil)
        #expect(a.pipeline.routesInForce().entries.count == 2)
        #expect(clients.count == 0, "no transport client exists until a query uses the route (built lazily)")
        let report = await a.statusReport()
        #expect(report.settingsDigest != nil && report.policyVersion == 1)
        // Build 66's copy holds what it can express (the private route), so a rollback keeps it.
        let mirror = ProxyStore(directory: dir).loadForwarders()
        #expect(mirror.map(\.domain) == ["corp.example"])
        let b = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make); b.loadPersisted()
        #expect(b.pipeline.routesInForce().source == corp)
        #expect(await b.statusReport().settingsDigest == report.settingsDigest)
    }

    @Test func aRefusedOrStaleOrUnsavedPolicyChangesNothing() async throws {
        let dir = tempDir(), clients = Phase4Clients([:])
        let armed = Armed()
        let store = ProxyStore(directory: dir) { data, url in
            if armed.isSet { throw CocoaError(.fileWriteNoPermission) }
            try data.write(to: url, options: .atomic)
        }
        let rt = ProxyRuntime(store: store, makeUpstream: clients.make)
        #expect(await apply(rt, try runtimeJSON(corp), version: 2) == nil)
        let held = rt.pipeline.routesInForce().signature, made = clients.count
        var bad = corp; bad.routes[1].allowsPrivateAddresses = true
        #expect(await apply(rt, try runtimeJSON(bad), version: 3) != nil)
        #expect(await apply(rt, try runtimeJSON(.empty), version: 2) == ProxyControl.stalePolicyReply)
        armed.arm()
        #expect(await apply(rt, try runtimeJSON(.empty), version: 4) != nil)
        #expect(rt.pipeline.routesInForce().signature == held && rt.currentPolicyVersion == 2, "the last good policy stays in force")
        #expect(clients.count == made, "a refused commit makes no clients")
    }

    @Test func settingsWithoutRoutesKeepTheRoutesInMemoryAndOnDisk() async throws {
        let dir = tempDir(), clients = Phase4Clients([:])
        let a = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make)
        #expect(await apply(a, try runtimeJSON(corp), version: 1) == nil)
        #expect(await apply(a, try runtimeJSON(nil, enabled: true), version: 2) == nil)
        #expect(a.pipeline.routesInForce().source == corp)
        let b = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make); b.loadPersisted()
        #expect(b.pipeline.routesInForce().source == corp, "the public route survives a restart, not only the mirrored private one")
        #expect(b.pipeline.heldSegments().runtime.enabled)
    }

    @Test func simultaneousCommitsEndAtTheNewestVersion() async throws {
        let dir = tempDir(), clients = Phase4Clients([:])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make)
        let older = try runtimeJSON(.empty), newer = try runtimeJSON(corp)
        async let x = apply(rt, older, version: 5)
        async let y = apply(rt, newer, version: 6)
        _ = await (x, y)
        #expect(rt.currentPolicyVersion == 6 && rt.pipeline.routesInForce().source == corp)
    }

    @Test func build66ForwardersAreMigratedAndAnUnreadableCopyIsLeftAlone() async throws {
        let dir = tempDir()
        try ProxyStore(directory: dir).saveForwarders([ConditionalForwarder(domain: "corp.example", resolver: config("B", "192.0.2.11"))])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: Phase4Clients([:]).make); rt.loadPersisted()
        let routes = rt.pipeline.routesInForce().source?.routes ?? []
        #expect(routes.count == 1 && routes[0].domain == "corp.example" && routes[0].network == .privateNetwork && routes[0].allowsPrivateAddresses)

        let bad = tempDir()
        try FileManager.default.createDirectory(at: bad, withIntermediateDirectories: true)
        let file = bad.appendingPathComponent("forwarders.json")
        try Data("{not json".utf8).write(to: file)
        let r2 = ProxyRuntime(store: ProxyStore(directory: bad), makeUpstream: Phase4Clients([:]).make); r2.loadPersisted()
        #expect(await r2.statusReport().routingNote != nil)
        #expect(try Data(contentsOf: file) == Data("{not json".utf8), "never overwritten")
    }

    @Test func theLegacyForwarderCallCommitsThroughTheSamePathAndKeepsOtherRoutes() async throws {
        let dir = tempDir(), clients = Phase4Clients(["B": 8, "C": 9])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make, verificationTimeout: .seconds(2))
        #expect(await apply(rt, try runtimeJSON(corp), version: 1) == nil)
        let list = [ConditionalForwarder(domain: "lab.example", resolver: config("C", "192.0.2.12"))]
        let ack = await rt.applyForwarders(try JSONEncoder().encode(list))
        #expect(ack.applied, "\(ack.error ?? "")")
        let routes = rt.pipeline.routesInForce().source?.routes ?? []
        #expect(Set(routes.map(\.domain)) == ["lab.example", "media.example"], "the list replaces the private whole-domain routes only")
        #expect(rt.currentPolicyVersion == 2)
    }

    @Test func verificationIsSeparateFromTheCommitAndReportsFailures() async throws {
        let rt = ProxyRuntime(store: ProxyStore(directory: tempDir()), makeUpstream: Phase4Clients(["B": 8], failing: ["F"]).make, verificationTimeout: .seconds(2))
        func verify(_ d: Data) async -> RouteVerificationAck? {
            let out: Data? = await withCheckedContinuation { c in rt.verifyRoute(d) { c.resume(returning: $0) } }
            return out.flatMap { try? JSONDecoder().decode(RouteVerificationAck.self, from: $0) }
        }
        let ok = try JSONEncoder().encode(RouteVerificationRequest(domain: "corp.example", network: .privateNetwork, resolver: config("B", "192.0.2.11")))
        #expect(await verify(ok)?.verified == true)
        let failing = try JSONEncoder().encode(RouteVerificationRequest(domain: "corp.example", network: .privateNetwork, resolver: config("F", "192.0.2.13")))
        let f = await verify(failing)
        #expect(f?.verified == false && f?.error != nil)
        let badName = try JSONEncoder().encode(RouteVerificationRequest(domain: "192.0.2.1", network: .privateNetwork, resolver: config("B", "192.0.2.11")))
        #expect(await verify(badName)?.verified == false)
        #expect(await verify(Data("junk".utf8))?.verified == false)
        #expect(rt.currentPolicyVersion == 0 && rt.pipeline.routesInForce().entries.isEmpty, "verifying commits nothing")
    }

    @Test func aBuild66DecoderReadsPhase4SettingsAndTheyFitItsLimit() throws {
        // Build 66 decodes the keys it knows and ignores others: the same decoder must accept a key it has never seen.
        var full = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
        let names = (0..<RoutingPolicy.maxRoutes).map { i in String(repeating: "a", count: 60) + ".\(String(repeating: "b", count: 60)).\(String(repeating: "c", count: 60)).r\(i).example" }
        full.routing = RoutingPolicy(routes: names.map { DomainRoute(domain: $0, network: .publicInternet, target: "T\(($0.count) % 8)") },
                                     targets: Dictionary(uniqueKeysWithValues: (0..<8).map { ("T\($0)", config("T\($0)", "192.0.2.\(30 + $0)")) }))
        let json = try JSONEncoder().encode(full)
        #expect(json.count < FilterSettings.Runtime.maxEncodedBytes, "\(json.count) bytes")
        var obj = try JSONSerialization.jsonObject(with: json) as! [String: Any]
        obj["aKeyFromTheFuture"] = ["x": 1]
        let decoded = try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(decoded.routing?.routes.count == RoutingPolicy.maxRoutes && decoded.enabled)
    }
}

// MARK: App-side store: migration, mirror, rollback and re-upgrade

@Suite struct Phase4RouteStoreTests {
    func suite() -> (UserDefaults, String) { let n = TestPreferences.name("p4-routes"); return (UserDefaults(suiteName: n)!, n) }
    func legacy(_ list: [(String, String)]) throws -> Data { try JSONEncoder().encode(list.map { RouteStore.LegacyForwarder(domain: $0.0, profileID: $0.1) }) }

    @Test func build66ListIsMigratedAndLeftInPlace() throws {
        let (d, n) = suite(); defer { d.removePersistentDomain(forName: n) }
        let old = try legacy([("Corp.Example", "P1"), ("bad name!", "P2")])
        d.set(old, forKey: RouteStore.legacyKey)
        let loaded = RouteStore(defaults: d).load()
        #expect(loaded.routes == [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)])
        #expect(loaded.note != nil, "an entry that could not be migrated is reported")
        #expect(d.data(forKey: RouteStore.legacyKey) == old, "Build 66's list is untouched")
        #expect(RouteStore(defaults: d).load().routes == loaded.routes, "a second launch reads the migrated routes")
    }

    @Test func savingMirrorsWhatBuild66CanExpressAndRollbackEditsAreMerged() throws {
        let (d, n) = suite(); defer { d.removePersistentDomain(forName: n) }
        let store = RouteStore(defaults: d)
        let routes = [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true),
                      DomainRoute(domain: "media.example", network: .publicInternet, target: "P1"),
                      DomainRoute(domain: "lab.example", network: .privateNetwork, target: "catalogue-x", allowsPrivateAddresses: true)]
        try store.save(routes) { $0.hasPrefix("P") }
        let mirror = try JSONDecoder().decode([RouteStore.LegacyForwarder].self, from: d.data(forKey: RouteStore.legacyKey)!)
        #expect(mirror == [.init(domain: "corp.example", profileID: "P1")], "only custom-profile private whole-domain routes")
        #expect(RouteStore(defaults: d).load().routes == routes && RouteStore(defaults: d).load().note == nil)

        // Rolled back to Build 66, which edited its list; then upgraded again.
        d.set(try legacy([("corp.example", "P1"), ("new.example", "P3")]), forKey: RouteStore.legacyKey)
        let merged = RouteStore(defaults: d).load()
        #expect(Set(merged.routes.map(\.domain)) == ["corp.example", "new.example", "media.example", "lab.example"],
                "Build 66's edits are taken; routes it never held a copy of are kept")
        #expect(merged.note != nil)

        // Build 66 removed a route it held a copy of, and named a domain that had a Phase 4 route: its list wins for both.
        try RouteStore(defaults: d).save(merged.routes) { $0.hasPrefix("P") }
        d.set(try legacy([("lab.example", "P4")]), forKey: RouteStore.legacyKey)
        let again = RouteStore(defaults: d).load().routes
        #expect(Set(again.map(\.domain)) == ["lab.example", "media.example"])
        #expect(again.first { $0.domain == "lab.example" }?.target == "P4")
    }

    @Test func unreadableRoutesAreKeptAsideAndNeverOverwrittenSilently() throws {
        let (d, n) = suite(); defer { d.removePersistentDomain(forName: n) }
        let junk = Data("{broken".utf8)
        d.set(junk, forKey: RouteStore.key)
        d.set(try legacy([("corp.example", "P1")]), forKey: RouteStore.legacyKey)
        let loaded = RouteStore(defaults: d).load()
        #expect(loaded.routes.map(\.domain) == ["corp.example"] && loaded.note != nil)
        #expect(d.data(forKey: RouteStore.key) == junk, "loading does not write over it")
        #expect(d.data(forKey: RouteStore.unreadableKey) == junk)
        try RouteStore(defaults: d).save(loaded.routes) { _ in true }
        #expect(d.data(forKey: RouteStore.unreadableKey) == junk, "the copy aside survives the next save")
    }

    @Test func anUnreadableBuild66ListIsReportedAndLeftAlone() throws {
        let (d, n) = suite(); defer { d.removePersistentDomain(forName: n) }
        let junk = Data("nope".utf8)
        d.set(junk, forKey: RouteStore.legacyKey)
        let loaded = RouteStore(defaults: d).load()
        #expect(loaded.routes.isEmpty && loaded.note != nil)
        #expect(d.data(forKey: RouteStore.legacyKey) == junk && d.data(forKey: RouteStore.key) == nil)
    }
}

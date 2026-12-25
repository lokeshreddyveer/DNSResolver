import DNSCore
@testable import DNSFilterCore
import Foundation
import Network
import Testing
@testable import DNSProxyCore
@testable import Persistence

// Phase 4 stabilization of Batches A to C (independent audit P4-ABC-01 to 10). Each suite reproduces one finding. Synthetic names,
// temporary stores and defaults suites, mock or loopback resolvers; nothing touches the owner's data.

private func config(_ name: String, _ address: String = "192.0.2.40") -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
}
private func rcodeOf(_ d: Data?) -> Int { ReplyView(d)?.rcode ?? -1 }
private func octet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}
private func ttlsOf(_ d: Data?) -> [UInt32] { ReplyView(d)?.p.records.filter { $0.type != 41 }.map(\.ttl) ?? [] }
private let filteringOn = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
private func temporaryDirectory(_ tag: String) -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-\(tag)-\(UUID().uuidString)")
}
private func apply(_ rt: ProxyRuntime, _ r: FilterSettings.Runtime, version: UInt64) async throws -> String? {
    let json = try JSONEncoder().encode(r)
    return await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: version) { c.resume(returning: $0) } }
}
private func privateRoute(_ domain: String, _ target: String) -> DomainRoute {
    DomainRoute(domain: domain, network: .privateNetwork, target: target, allowsPrivateAddresses: true)
}

// MARK: P4-ABC-01

@Suite struct Phase4StabilizationCachedAliasTests {
    @Test func aCachedPublicAliasIsCheckedAgainstPrivateDomainsAVPNAddsLater() async {
        let up = Phase1PrivateAliasTests.publicResolver()
        let p = DNSFilterPipeline(upstream: up)
        p.setPolicy(filter: .empty, runtime: filteringOn)
        for name in ["cname.pub.example", "db.pub.example", "plain.pub.example"] { #expect(rcodeOf(await p.resolve(makeQuery(name))) == 0) }
        let calls = up.calls
        p.setDiscoveredPrivateDomains(["corp.example"])       // a VPN connects: the alias targets are now private
        #expect(rcodeOf(await p.resolve(makeQuery("cname.pub.example"))) == 5, "a cached CNAME into the new private domain is refused")
        #expect(rcodeOf(await p.resolve(makeQuery("db.pub.example"))) == 5, "a cached DNAME into it too")
        #expect(rcodeOf(await p.resolve(makeQuery("plain.pub.example"))) == 0)
        #expect(up.calls == calls, "unrelated answers stay cached, and nothing is sent to the public resolver for the refused ones")
    }

    @Test func aCachedPublicAliasIsCheckedAgainstAPrivateRouteCommittedLater() async {
        let up = Phase1PrivateAliasTests.publicResolver()
        let p = DNSFilterPipeline(upstream: up)
        p.setPolicy(filter: .empty, runtime: filteringOn)
        #expect(rcodeOf(await p.resolve(makeQuery("cname.pub.example"))) == 0)
        let routes = RouteCompiler.compile(RoutingPolicy(routes: [privateRoute("corp.example", "A")], targets: ["A": config("A")]),
                                           previous: p.routesInForce(), make: { _ in HeldUpstream(7, hold: false) }).routes
        p.setPolicy(filter: .empty, runtime: filteringOn, routes: routes)
        #expect(rcodeOf(await p.resolve(makeQuery("cname.pub.example"))) == 5)
    }
}

// MARK: P4-ABC-02

@Suite struct Phase4StabilizationRestoreTests {
    func save(_ dir: URL, _ routing: RoutingPolicy) throws {
        var r = filteringOn; r.routing = routing
        try ProxyStore(directory: dir).savePolicy(filter: Data(), runtime: try JSONEncoder().encode(r), version: 1)
    }

    @Test func aSavedRoutingThatNoLongerValidatesIsRestoredAsFarAsIsSafeAndTheRestRefused() async throws {
        let dir = temporaryDirectory("p4s-restore"); defer { try? FileManager.default.removeItem(at: dir) }
        // Read back under stricter rules: one private network's resolver is no longer allowed (`StrictPolicy` refuses cleartext DNS), a
        // public route sits inside another private network, and one public route is sound.
        var refusedResolver = config("A"); refusedResolver.transport = .cleartext; refusedResolver.port = 53
        let saved = RoutingPolicy(routes: [privateRoute("corp.example", "A"), privateRoute("lab.example", "C"),
                                           DomainRoute(domain: "www.lab.example", network: .publicInternet, target: "B"),
                                           DomainRoute(domain: "media.example", network: .publicInternet, target: "B")],
                                  targets: ["A": refusedResolver, "B": config("B", "192.0.2.41"), "C": config("C", "192.0.2.42")])
        #expect(RouteValidator.issue(saved) != nil)
        try save(dir, saved)
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { cfg in HeldUpstream(cfg.displayName == "C" ? 6 : 7, hold: false) })
        rt.loadPersisted()
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 5, "refused: never sent to the main resolver")
        #expect(octet(await rt.pipeline.resolve(makeQuery("db.lab.example"))) == 6, "a private network that can be restored is")
        #expect(octet(await rt.pipeline.resolve(makeQuery("www.lab.example"))) == 6, "and keeps its names from the public route inside it")
        #expect(octet(await rt.pipeline.resolve(makeQuery("v.media.example"))) == 7, "a sound public route is restored")
        #expect(octet(await rt.pipeline.resolve(makeQuery("www.example.org"))) == 1)
        let note = try #require(await rt.statusReport().routingNote)
        #expect(note.contains("refused"))
        // A change that does not name routes keeps them, on disk exactly as saved, and still refused.
        var settings = filteringOn; settings.blockMode = .nullAddress
        #expect(try await apply(rt, settings, version: 2) == nil)
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 5)
        let kept = try #require(ProxyStore(directory: dir).loadPolicy())
        #expect(try JSONDecoder().decode(FilterSettings.Runtime.self, from: kept.runtime).routing == saved, "the owner's routes are kept as saved")
        // Valid routes published again replace it.
        var fixed = filteringOn; fixed.routing = RoutingPolicy(routes: [privateRoute("corp.example", "A")], targets: ["A": config("A")])
        #expect(try await apply(rt, fixed, version: 3) == nil)
        #expect(octet(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 7)
        #expect(await rt.statusReport().routingNote == nil)
    }

    @Test func aSavedExceptionThatBecameTooBroadIsLeftOutAndTheRoutesStay() async throws {
        let dir = temporaryDirectory("p4s-broad"); defer { try? FileManager.default.removeItem(at: dir) }
        try save(dir, RoutingPolicy(routes: [privateRoute("corp.example", "A")], targets: ["A": config("A")],
                                    exceptions: [DomainException(domain: "co.uk", kind: .local, expiry: nil),
                                                 DomainException(domain: "ads.example", kind: .local, expiry: nil)]))
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(7, hold: false) })
        rt.loadPersisted()
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        #expect(octet(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 7, "the private route is restored")
        let local = try #require(rt.pipeline.routesInForce().localExceptions)
        #expect(local.match(Array("bbc.co.uk".utf8), at: nil) == nil, "the exception for a whole public suffix is not applied")
        #expect(local.match(Array("x.ads.example".utf8), at: nil) != nil, "the others are")
        #expect(await rt.statusReport().routingNote != nil)
    }
}

// MARK: P4-ABC-03

@Suite struct Phase4StabilizationPrivateExceptionTests {
    @Test func noExceptionAppliesInsideAPrivateRoute() async {
        let c = TestClock()
        let policy = RoutingPolicy(routes: [privateRoute("internal.example.com", "A"), privateRoute("internal.example.net", "A")],
                                   targets: ["A": config("A", "192.0.2.50"), "R": config("R")],
                                   exceptions: [DomainException(domain: "example.com", kind: .combined, target: "R", expiry: .starting(at: c.now, for: 600)),
                                                DomainException(domain: "example.net", kind: .local, expiry: nil)])
        let p = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
        p.exceptionClock = { c.now }
        let rules = "||blocked.internal.example.com^$important\n||blocked.internal.example.net^\n||ads.example.com^$important\n||go.example.org^$dnsrewrite=blocked.internal.example.com\n"
        p.setPolicy(filter: compiled(rules), runtime: filteringOn,
                    routes: RouteCompiler.compile(policy, previous: .empty, make: { cfg in HeldUpstream(cfg.displayName == "A" ? 5 : 7, hold: false) }).routes)
        #expect(rcodeOf(await p.resolve(makeQuery("blocked.internal.example.com"))) == 3, "the block rule applies inside the private network")
        #expect(rcodeOf(await p.resolve(makeQuery("blocked.internal.example.net"))) == 3, "for a permanent local exception too")
        #expect(rcodeOf(await p.resolve(makeQuery("go.example.org"))) == 3, "and for a rewrite whose alias leads there")
        #expect(octet(await p.resolve(makeQuery("db.internal.example.com"))) == 5, "the private network's resolver still answers its names")
        #expect(octet(await p.resolve(makeQuery("ads.example.com"))) == 7, "outside it both parts apply together")
        let t = p.inspect(RuleInspectionRequest(name: "blocked.internal.example.com", qtype: 1))
        #expect(t.decision == .blocked)
        #expect(t.exceptionID == nil, "the rule tester says the same")
    }
}

// MARK: P4-ABC-04

@Suite struct Phase4StabilizationRevocationTests {
    let filter = compiled("||ads.example^$important\n")
    func pipeline(_ x: [DomainException], main: any DNSUpstream, clock c: TestClock) -> DNSFilterPipeline {
        let p = DNSFilterPipeline(upstream: main)
        p.exceptionClock = { c.now }
        commit(p, x)
        return p
    }
    func commit(_ p: DNSFilterPipeline, _ x: [DomainException]) {
        let routes = RouteCompiler.compile(RoutingPolicy(exceptions: x), previous: p.routesInForce(), make: { _ in HeldUpstream(7, hold: false) }).routes
        p.setPolicy(filter: filter, runtime: filteringOn, routes: routes)
    }

    @Test(arguments: [nil, 600.0]) func removingALocalExceptionRevokesTheAnswerInFlight(_ duration: TimeInterval?) async {
        let c = TestClock(), main = HeldUpstream(1)
        let p = pipeline([DomainException(domain: "ads.example", kind: .local, expiry: duration.map { .starting(at: c.now, for: $0) })], main: main, clock: c)
        let q = Task { await p.resolve(makeQuery("x.ads.example")) }
        let other = Task { await p.resolve(makeQuery("www.example.org")) }
        await main.arrived(2)
        commit(p, [])
        main.release()
        #expect(rcodeOf(await q.value) == 2, "the exception that allowed it is gone: SERVFAIL, and the retry is decided afresh")
        #expect(octet(await other.value) == 1, "a query no exception allowed is delivered")
        #expect(rcodeOf(await p.resolve(makeQuery("x.ads.example"))) == 3)
    }

    @Test func anExceptionReplacedByAnotherThatCoversTheNameKeepsItsAnswerWithinTheNewTerms() async {
        let c = TestClock(), main = HeldUpstream(1)
        let p = pipeline([DomainException(domain: "ads.example", kind: .local, expiry: nil)], main: main, clock: c)
        let q = Task { await p.resolve(makeQuery("x.ads.example")) }
        await main.arrived(1)
        commit(p, [DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 120))])
        main.release()
        let r = await q.value
        #expect(octet(r) == 1)
        #expect(ttlsOf(r).allSatisfy { $0 <= 120 }, "held to the exception now in force")
    }
}

// MARK: P4-ABC-05

@Suite struct Phase4StabilizationLegacyExceptionTests {
    @Test func whenEveryBuild66ExceptionIsRejectedNoneApplies() async throws {
        let dir = temporaryDirectory("p4s-legacy"); defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        var r = filteringOn; r.temporaryExceptions = [TemporaryException(domain: "co.uk", until: c.now.wall + 600)]
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now })
        #expect(try await apply(rt, r, version: 1) == nil)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        rt.pipeline.setFilter(compiled("||bbc.co.uk^\n"))
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("bbc.co.uk"))) == 3, "the rejected exception does not allow it")
        // The same after a restart.
        let again = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now }); again.loadPersisted()
        again.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        again.pipeline.setFilter(compiled("||bbc.co.uk^\n"))
        #expect(rcodeOf(await again.pipeline.resolve(makeQuery("bbc.co.uk"))) == 3)
    }
}

// MARK: P4-ABC-06

@Suite struct Phase4StabilizationLegacyForwarderTests {
    @Test func build66ForwarderChangesKeepEveryResolverAnExceptionUses() async throws {
        let dir = temporaryDirectory("p4s-fwd"); defer { try? FileManager.default.removeItem(at: dir) }
        var r = filteringOn
        r.routing = RoutingPolicy(targets: ["R": config("R")], exceptions: [DomainException(domain: "media.example", kind: .upstream, target: "R", expiry: nil)])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { cfg in HeldUpstream(cfg.displayName == "R" ? 7 : 5, hold: false) })
        #expect(try await apply(rt, r, version: 1) == nil)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        #expect(octet(await rt.pipeline.resolve(makeQuery("v.media.example"))) == 7)
        let ack = await rt.applyForwarders(try JSONEncoder().encode([ConditionalForwarder(domain: "corp.example", resolver: config("A", "192.0.2.50"))]))
        #expect(ack.applied)
        #expect(octet(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 5)
        #expect(octet(await rt.pipeline.resolve(makeQuery("v.media.example"))) == 7, "the exception's resolver is kept")
    }
}

// MARK: P4-ABC-07

@Suite struct Phase4StabilizationRollbackTests {
    @Test func theBuild66CopyLeavesOutWhatItCannotApplyWhole() {
        let c = TestClock()
        let list = [DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 600)),
                    DomainException(domain: "media.example", kind: .combined, target: "R", expiry: .starting(at: c.now, for: 600)),
                    DomainException(domain: "tv.example", kind: .upstream, target: "R", expiry: .starting(at: c.now, for: 600))]
        #expect(DomainException.legacyCopy(list, now: c.now.wall).map(\.domain) == ["ads.example"],
                "a combined exception is not copied as a bare allowance that would send its names to the main resolver")
    }

    @Test func aRollbackEditKeepsTheSavedRoutesOwnSettings() throws {
        let suite = TestPreferences.name("p4s-rollback")
        let d = try #require(UserDefaults(suiteName: suite)); defer { d.removePersistentDomain(forName: suite) }
        let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: false)
        try RouteStore(defaults: d).save([corp], isCustomProfile: { _ in true })
        // Build 66, rolled back to, adds a domain to its list; then this version starts again.
        d.set(try JSONEncoder().encode([RouteStore.LegacyForwarder(domain: "corp.example", profileID: "P1"),
                                        RouteStore.LegacyForwarder(domain: "new.example", profileID: "P3")]), forKey: RouteStore.legacyKey)
        let loaded = RouteStore(defaults: d).load()
        #expect(loaded.routes.first { $0.domain == "corp.example" }?.allowsPrivateAddresses == false, "rebinding protection is not silently lost")
        #expect(loaded.routes.contains { $0.domain == "new.example" })
    }
}

// MARK: P4-ABC-08

@Suite struct Phase4StabilizationShownEndTests {
    @Test func theAppShowsTheEndAndStateTheProxyKeeps() {
        let c = TestClock()
        let x = DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 3600))
        c.advance(600); c.setWall(c.now.wall - 7200)                 // the clock is set back two hours
        #expect(x.expiry?.remaining(at: c.now) == 3000, "the proxy: 50 minutes left")
        #expect(x.shownEnd(at: c.now) == c.now.wall + 3000, "shown: 50 minutes from now")
        #expect(x.expiry?.until != c.now.wall + 3000, "the saved end, which the list showed, is two hours off")
        c.advance(3000)
        #expect(x.shownEnd(at: c.now) == nil, "ended for the proxy, so no longer listed")
        #expect(x.expiry.map { $0.until > c.now.wall } == true, "though the saved end, which the list compared, has not passed")
        #expect(DomainException(domain: "p.example", kind: .local, expiry: nil).shownEnd(at: c.now) == .distantFuture)
    }
}

// MARK: P4-ABC-09

/// Real DoT connections to a loopback resolver; what is open is counted by the server.
@Suite(.serialized) struct Phase4StabilizationTransportTests {
    typealias Server = Phase3DoTPipelineTests.LoopbackDoTServer
    static func make(_ s: Server) -> @Sendable (DNSProxyConfiguration) -> any DNSUpstream {
        let port = s.port, cert = s.certificate
        return { c in
            var l = c; l.addresses = ["127.0.0.1"]; l.port = port; l.serverName = "dot.test.local"
            return DoTClient(config: l, pacer: AdaptivePacer(), open: nil, pipelining: DoTPipelining(), anchorsForTesting: [cert])
        }
    }
    /// Waits (bounded) until the server has `n` connections open.
    static func open(_ s: Server, _ n: Int) async -> Bool {
        for _ in 0..<500 { if s.openConnections == n { return true }; try? await Task.sleep(for: .milliseconds(10)) }
        return s.openConnections == n
    }

    /// Sockets open in this process (the loopback servers' ends included: they run here too). Printed, not asserted: other suites
    /// open sockets in the same process.
    static func sockets() -> Int {
        let pid = getpid()
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return -1 }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride)
        let got = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
        return fds.prefix(Int(got) / MemoryLayout<proc_fdinfo>.stride).filter { $0.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) }.count
    }

    @Test func theLargestRoutingUsesOneConnectionPerResolverAndClosesThemAll() async throws {
        var servers: [Server] = []
        for _ in 0..<8 { let s = try Server(.answer); try await s.start(); servers.append(s) }
        defer { servers.forEach { $0.stop() } }
        let byName = Dictionary(uniqueKeysWithValues: (0..<8).map { ("T\($0)", servers[$0]) })
        let makers = byName.mapValues { Self.make($0) }
        let dir = temporaryDirectory("p4s-aggregate"); defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { c in makers[c.displayName]!(c) })
        rt.pipeline.drainGrace = .milliseconds(20)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        var targets: [String: DNSProxyConfiguration] = [:]
        for i in 0..<8 { targets["T\(i)"] = config("T\(i)", "192.0.2.\(50 + i)") }
        var r = filteringOn
        r.routing = RoutingPolicy(routes: (0..<256).map { privateRoute("r\($0).corp.example", "T\($0 % 8)") }, targets: targets)
        let before = Self.sockets()
        #expect(try await apply(rt, r, version: 1) == nil)
        #expect(servers.allSatisfy { $0.connections == 0 }, "nothing connects until a route is used")
        for i in 0..<256 { #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("h.r\(i).corp.example"))) == 0) }
        let used = Self.sockets()
        #expect(servers.map(\.openConnections) == Array(repeating: 1, count: 8), "one connection per resolver, shared by its 32 routes")
        r.routing = .empty
        #expect(try await apply(rt, r, version: 2) == nil)
        for s in servers { #expect(await Self.open(s, 0)) }
        print("P4SSOCKETS before=\(before) used=\(used) after=\(Self.sockets()) servers=8 routes=256")
    }

    @Test func routeConnectionsCloseOnRemovalNaturalEndRapidReplacementAndStop() async throws {
        let server = try Server(.answer); try await server.start(); defer { server.stop() }
        let dir = temporaryDirectory("p4s-transport"); defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: Self.make(server), exceptionClock: { c.now })
        rt.pipeline.drainGrace = .milliseconds(20)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        var r = filteringOn
        // A route, used, then removed.
        r.routing = RoutingPolicy(routes: [privateRoute("corp.example", "A")], targets: ["A": config("A")])
        #expect(try await apply(rt, r, version: 1) == nil)
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 0)
        #expect(await Self.open(server, 1))
        r.routing = .empty
        #expect(try await apply(rt, r, version: 2) == nil)
        #expect(await Self.open(server, 0), "removed: drained, then closed")
        // An upstream exception that ends on its own: the next commit, of anything, closes its connection.
        r.routing = RoutingPolicy(targets: ["R": config("R")], exceptions: [DomainException(domain: "media.example", kind: .upstream, target: "R",
                                                                                            expiry: .starting(at: c.now, for: 60))])
        #expect(try await apply(rt, r, version: 3) == nil)
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("v.media.example"))) == 0)
        #expect(await Self.open(server, 1))
        c.advance(61)
        #expect(octet(await rt.pipeline.resolve(makeQuery("w.media.example"))) == 1, "ended: the main resolver answers")
        var settingsOnly = filteringOn; settingsOnly.blockMode = .nullAddress
        #expect(try await apply(rt, settingsOnly, version: 4) == nil)
        #expect(await Self.open(server, 0), "the ended exception's resolver is closed at the next commit")
        // Rapid replacement between two resolvers: only the one in use stays open.
        for i in 0..<20 {
            r.routing = RoutingPolicy(routes: [privateRoute("corp.example", i % 2 == 0 ? "A" : "B")], targets: ["A": config("A"), "B": config("B", "192.0.2.41")])
            #expect(try await apply(rt, r, version: UInt64(5 + i)) == nil)
            #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("q\(i).corp.example"))) == 0)
        }
        #expect(await Self.open(server, 1), "one resolver in use, one connection")
        // The proxy stops: every route connection closes. A route used again afterwards connects again.
        rt.stop()
        #expect(await Self.open(server, 0), "stopped: nothing left open")
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("after.corp.example"))) == 0, "a stopped route's resolver is not left unusable")
        rt.stop()
        #expect(await Self.open(server, 0))
    }
}

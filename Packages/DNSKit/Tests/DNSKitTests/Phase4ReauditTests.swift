import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence

// Phase 4 re-audit of Batches A to C (P4-R01 to R06). Each suite reproduces one finding. Synthetic names, temporary stores, mock or
// loopback resolvers; nothing touches the owner's data.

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
private func saveRouting(_ dir: URL, _ routing: RoutingPolicy) throws {
    var r = filteringOn; r.routing = routing
    try ProxyStore(directory: dir).savePolicy(filter: Data(), runtime: try JSONEncoder().encode(r), version: 1)
}

// MARK: P4-R01

@Suite struct Phase4ReauditRecoveryTests {
    @Test(arguments: [false, true]) func conflictingRoutesForOneDomainAreRefusedWhicheverComesFirst(_ reversed: Bool) async throws {
        let dir = temporaryDirectory("p4r-conflict"); defer { try? FileManager.default.removeItem(at: dir) }
        // The same domain (once in another spelling of it) routed publicly and privately: only damage can save that.
        var routes = [DomainRoute(domain: "corp.example", network: .publicInternet, target: "B"), privateRoute("Corp.Example.", "A")]
        if reversed { routes.reverse() }
        try saveRouting(dir, RoutingPolicy(routes: routes, targets: ["A": config("A"), "B": config("B", "192.0.2.41")]))
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { c in HeldUpstream(c.displayName == "A" ? 6 : 7, hold: false) })
        rt.loadPersisted()
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 5, "neither route is chosen by its position: refused")
        let t = rt.pipeline.inspect(RuleInspectionRequest(name: "db.corp.example", qtype: 1))
        #expect(t.route?.kind == .unavailable)
    }

    @Test func theRefusedStateCannotBeNamedBySavedData() async throws {
        let dir = temporaryDirectory("p4r-reserved"); defer { try? FileManager.default.removeItem(at: dir) }
        var refused = config("A"); refused.transport = .cleartext; refused.port = 53
        try saveRouting(dir, RoutingPolicy(routes: [privateRoute("corp.example", "A")],
                                           targets: ["A": refused, RouteRecovery.refusedTarget: config("X", "192.0.2.43")]))
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(7, hold: false) })
        rt.loadPersisted()
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 5, "a resolver saved under the reserved key is never used")
        let control = RoutingPolicy(routes: [privateRoute("lab.example", "\u{1}k")], targets: ["\u{1}k": config("K")])
        #expect(RouteValidator.issue(control) != nil, "a resolver key with a control character is refused at every commit")
    }
}

// MARK: P4-R02

@Suite struct Phase4ReauditExceptionTests {
    let filter = compiled("||ads.example^$important\n||go.example.org^$dnsrewrite=x.ads.example\n||www.example.com^$important\n")
    func pipeline(_ policy: RoutingPolicy, main: any DNSUpstream, clock c: TestClock, maxInFlight: Int = 64,
                  make: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream = { _ in HeldUpstream(7, hold: false) }) -> DNSFilterPipeline {
        let p = DNSFilterPipeline(upstream: main, maxInFlight: maxInFlight)
        p.exceptionClock = { c.now }
        commit(p, policy, make: make)
        return p
    }
    func commit(_ p: DNSFilterPipeline, _ policy: RoutingPolicy, make: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream = { _ in HeldUpstream(7, hold: false) }) {
        p.setPolicy(filter: filter, runtime: filteringOn, routes: RouteCompiler.compile(policy, previous: p.routesInForce(), make: make).routes)
    }
    func waitUntilQueued(_ p: DNSFilterPipeline) async {
        while await p.admissionWaiting() == 0 { await Task.yield() }
    }

    @Test(arguments: ["removed", "ended"]) func aQueryQueuedUnderAnExceptionIsNeverSentOnceItNoLongerApplies(_ how: String) async {
        let c = TestClock(), main = HeldUpstream(1)
        let p = pipeline(RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 60))]),
                         main: main, clock: c, maxInFlight: 1)
        let first = Task { await p.resolve(makeQuery("www.example.org")) }
        await main.arrived(1)                                         // the only slot is taken
        let queued = Task { await p.resolve(makeQuery("x.ads.example")) }
        await waitUntilQueued(p)
        if how == "removed" { commit(p, RoutingPolicy(exceptions: [])) } else { c.advance(61) }
        main.release()
        _ = await first.value
        #expect(rcodeOf(await queued.value) == 2, "SERVFAIL: the retry is decided afresh")
        #expect(!main.asked.contains("x.ads.example"), "the blocked name is never sent to the resolver")
    }

    @Test func aQueuedAliasLookupUnderAnExceptionIsNeverSentOnceItIsRemoved() async {
        let c = TestClock(), main = HeldUpstream(1)
        let p = pipeline(RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: nil)]), main: main, clock: c, maxInFlight: 1)
        let first = Task { await p.resolve(makeQuery("www.example.org")) }
        await main.arrived(1)
        let queued = Task { await p.resolve(makeQuery("go.example.org")) }    // rewritten to x.ads.example, which only the exception allows
        await waitUntilQueued(p)
        commit(p, RoutingPolicy(exceptions: []))
        main.release()
        _ = await first.value
        #expect(rcodeOf(await queued.value) == 2)
        #expect(!main.asked.contains("x.ads.example"))
    }

    @Test func aCachedAnswerIsDecidedAgainstTheExceptionsInForceWhenItIsServed() async {
        let c = TestClock(), main = HeldUpstream(1, hold: false)
        let p = pipeline(RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: nil)]), main: main, clock: c)
        #expect(octet(await p.resolve(makeQuery("x.ads.example"))) == 1)
        commit(p, RoutingPolicy(exceptions: []))
        #expect(rcodeOf(await p.resolve(makeQuery("x.ads.example"))) == 3, "the cached answer is not served once the exception is gone")
        #expect(main.asked.count == 1)
    }

    /// P4-R02, the race itself: another task changes the exception after this query captured the policy that still had it, and before
    /// its cached answer is delivered. The `afterStateCapture` seam runs at exactly that point, so the query keeps its old snapshot.
    @Test(arguments: ["permanent", "temporary"])
    func aCachedAnswerIsNotDeliveredWhenItsExceptionIsRemovedAfterTheQueryCapturedThePolicy(_ kind: String) async {
        let c = TestClock(), main = HeldUpstream(1, hold: false)
        let expiry: ExceptionExpiry? = kind == "permanent" ? nil : .starting(at: c.now, for: 600)
        let p = pipeline(RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: expiry)]), main: main, clock: c)
        #expect(octet(await p.resolve(makeQuery("x.ads.example"))) == 1)          // cached under the exception
        let suite = self
        let r = await p.resolve(makeQuery("x.ads.example"), afterStateCapture: { @Sendable in suite.commit(p, RoutingPolicy(exceptions: [])) })
        #expect(rcodeOf(r) == 2, "SERVFAIL: the client's retry is decided against the policy without the exception")
        #expect(octet(r) == nil, "the cached answer is never delivered")
        #expect(main.asked.count == 1)
    }

    @Test(arguments: ["permanent", "temporary"])
    func aCachedAnswerIsHeldToTheShorterTermOfAnExceptionThatReplacedItsOwnAfterTheQueryCapturedThePolicy(_ kind: String) async {
        let c = TestClock(), main = HeldUpstream(1, hold: false)
        let expiry: ExceptionExpiry? = kind == "permanent" ? nil : .starting(at: c.now, for: 600)
        let p = pipeline(RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: expiry)]), main: main, clock: c)
        #expect(octet(await p.resolve(makeQuery("x.ads.example"))) == 1)
        let shorter = RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 30))])
        let suite = self
        let r = await p.resolve(makeQuery("x.ads.example"), afterStateCapture: { @Sendable in suite.commit(p, shorter) })
        #expect(octet(r) == 1)
        #expect(!ttlsOf(r).isEmpty && ttlsOf(r).allSatisfy { $0 <= 30 }, "the client keeps it no longer than the exception now in force: \(ttlsOf(r))")
        #expect(main.asked.count == 1)
    }

    /// The routed part of an exception (upstream or combined) is held by the route check every cached answer already passes: a replaced or
    /// removed exception route is a new route generation, so the answer cached for the old route is not delivered.
    @Test(arguments: ["removed", "shorter"])
    func aCachedAnswerFromAnExceptionsResolverIsNotDeliveredWhenThatExceptionChangesAfterCapture(_ how: String) async {
        let c = TestClock(), main = HeldUpstream(1, hold: false)
        let policy = { (s: TimeInterval) in RoutingPolicy(targets: ["R": config("R")],
            exceptions: [DomainException(domain: "ads.example", kind: .combined, target: "R", expiry: .starting(at: c.now, for: s))]) }
        let p = pipeline(policy(600), main: main, clock: c)
        #expect(octet(await p.resolve(makeQuery("x.ads.example"))) == 7)
        let next = how == "removed" ? RoutingPolicy(exceptions: []) : policy(30)
        let suite = self
        let r = await p.resolve(makeQuery("x.ads.example"), afterStateCapture: { @Sendable in suite.commit(p, next) })
        #expect(rcodeOf(r) == 2 || (octet(r) == 7 && ttlsOf(r).allSatisfy { $0 <= 30 }), "never the old route's answer beyond the term in force")
        #expect(main.asked.isEmpty, "the main resolver is never asked")
    }

    /// The revalidation costs nothing for a query no exception allowed: a policy change after capture leaves its cached answer as it was.
    @Test func aCachedAnswerNoExceptionAllowedIsServedAsBeforeWhenThePolicyChangesAfterCapture() async {
        let c = TestClock(), main = HeldUpstream(1, hold: false)
        let p = pipeline(RoutingPolicy(exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: nil)]), main: main, clock: c)
        #expect(octet(await p.resolve(makeQuery("www.example.org"))) == 1)
        let suite = self
        let r = await p.resolve(makeQuery("www.example.org"), afterStateCapture: { @Sendable in suite.commit(p, RoutingPolicy(exceptions: [])) })
        #expect(octet(r) == 1)
        #expect(ttlsOf(r).allSatisfy { $0 > 30 })
        #expect(main.asked.count == 1)
    }

    /// The precedence, defined: the most specific route chooses the resolver (an exception's route before a configured one of the same
    /// name); an exception's local part allows every name it covers outside private networks, whichever resolver answers.
    @Test func aMoreSpecificPublicRouteAnswersWhileTheCombinedExceptionStillAllows() async {
        let c = TestClock()
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "www.example.com", network: .publicInternet, target: "B")],
                                   targets: ["B": config("B", "192.0.2.41"), "R": config("R")],
                                   exceptions: [DomainException(domain: "example.com", kind: .combined, target: "R", expiry: .starting(at: c.now, for: 600))])
        let p = pipeline(policy, main: HeldUpstream(1, hold: false), clock: c, make: { cfg in HeldUpstream(cfg.displayName == "B" ? 5 : 7, hold: false) })
        #expect(octet(await p.resolve(makeQuery("a.www.example.com"))) == 5, "allowed by the exception, answered by the more specific route")
        #expect(octet(await p.resolve(makeQuery("a.example.com"))) == 7)
        let t = p.inspect(RuleInspectionRequest(name: "a.www.example.com", qtype: 1), now: c.now.wall)
        #expect(t.decision == .allowed && t.route?.matchedDomain == "www.example.com")
        c.advance(600)
        #expect(rcodeOf(await p.resolve(makeQuery("b.www.example.com"))) == 3, "both parts end together")
    }

    @Test func overlappingCombinedExceptionsAnswerFromTheMostSpecificAndHoldToBothTerms() async {
        let c = TestClock()
        let policy = RoutingPolicy(targets: ["R": config("R"), "S": config("S", "192.0.2.44")],
                                   exceptions: [DomainException(domain: "ads.example", kind: .combined, target: "R", expiry: .starting(at: c.now, for: 600)),
                                                DomainException(domain: "a.ads.example", kind: .combined, target: "S", expiry: .starting(at: c.now, for: 60))])
        let p = pipeline(policy, main: HeldUpstream(1, hold: false), clock: c, make: { cfg in HeldUpstream(cfg.displayName == "S" ? 6 : 7, hold: false) })
        let r = await p.resolve(makeQuery("x.a.ads.example"))
        #expect(octet(r) == 6)
        #expect(ttlsOf(r).allSatisfy { $0 <= 60 })
        c.advance(61)
        #expect(octet(await p.resolve(makeQuery("y.a.ads.example"))) == 7, "the broader one still allows it and now answers it")
    }

    @Test func theRuleTesterShowsTheEndThatIsEnforced() async {
        let c = TestClock()
        let policy = RoutingPolicy(targets: ["R": config("R")],
                                   exceptions: [DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 3600)),
                                                DomainException(domain: "media.example", kind: .upstream, target: "R", expiry: .starting(at: c.now, for: 3600))])
        let p = pipeline(policy, main: HeldUpstream(1, hold: false), clock: c)
        c.advance(600); c.setWall(c.now.wall - 7200)                  // the clock is set back two hours
        let local = p.inspect(RuleInspectionRequest(name: "x.ads.example", qtype: 1), now: c.now.wall)
        #expect(local.temporaryExceptionUntil == c.now.wall + 3000)
        let routed = p.inspect(RuleInspectionRequest(name: "v.media.example", qtype: 1), now: c.now.wall)
        #expect(routed.route?.exceptionUntil == c.now.wall + 3000)
    }
}

// MARK: P4-R03

@Suite struct Phase4ReauditPublicationTests {
    static func v(_ name: String, _ address: String) -> DNSProxyConfiguration { var c = config(name, address); c.profileID = "P1"; return c }

    @Test func aBuild66ForwarderNeverReplacesTheResolverAnotherRouteOrExceptionUses() async throws {
        let dir = temporaryDirectory("p4r-key"); defer { try? FileManager.default.removeItem(at: dir) }
        var r = filteringOn
        r.routing = RoutingPolicy(targets: ["P1": Self.v("V1", "192.0.2.40")],
                                  exceptions: [DomainException(domain: "media.example", kind: .upstream, target: "P1", expiry: nil)])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { c in HeldUpstream(c.displayName == "V1" ? 7 : 5, hold: false) })
        #expect(try await apply(rt, r, version: 1) == nil)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        let ack = await rt.applyForwarders(try JSONEncoder().encode([ConditionalForwarder(domain: "corp.example", resolver: Self.v("V2", "192.0.2.45"))]))
        #expect(ack.applied)
        #expect(octet(await rt.pipeline.resolve(makeQuery("v.media.example"))) == 7, "the exception keeps the resolver it was verified with")
        #expect(octet(await rt.pipeline.resolve(makeQuery("db.corp.example"))) == 5)
    }

    @Test func twoForwardersOfOneProfileWithDifferentSettingsKeepTheirOwnResolvers() {
        let p = RoutingPolicy.fromLegacy([ConditionalForwarder(domain: "corp.example", resolver: Self.v("V1", "192.0.2.40")),
                                          ConditionalForwarder(domain: "lab.example", resolver: Self.v("V2", "192.0.2.45"))])
        let byDomain = Dictionary(uniqueKeysWithValues: p.routes.map { ($0.domain, p.targets[$0.target!]?.displayName) })
        #expect(byDomain == ["corp.example": "V1", "lab.example": "V2"])
        #expect(RouteValidator.issue(p) == nil)
    }

    @Test func concurrentChangesKeepMemoryDiskAndTheBuild66CopyInStep() async throws {
        let dir = temporaryDirectory("p4r-concurrent"); defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(7, hold: false) })
        for k in 0..<12 {
            var r = filteringOn
            r.routing = RoutingPolicy(routes: [privateRoute("lab\(k).example", "C")], targets: ["C": config("C", "192.0.2.42")])
            // Spelled as a person might type it: the copy must hold the names in force, not the list as it arrived.
            let json = try JSONEncoder().encode([ConditionalForwarder(domain: "Corp\(k).Example.", resolver: config("F", "192.0.2.46"))])
            async let a = rt.applyForwarders(json)
            async let b = apply(rt, r, version: UInt64(100 + k * 10))
            _ = try await (a, b)
            let store = ProxyStore(directory: dir)
            let source = try #require(rt.pipeline.routesInForce().source)
            let saved = try #require(store.loadPolicy())
            #expect(try JSONDecoder().decode(FilterSettings.Runtime.self, from: saved.runtime).routing == source, "what is in force is what is saved")
            #expect(store.loadForwarders().map(\.domain).sorted() == source.legacyForwarders.map(\.domain).sorted(),
                    "the earlier version's copy matches it")
        }
    }
}

// MARK: P4-R05

@Suite struct Phase4ReauditReportedEndTests {
    @Test func afterARestartTheReportedEndIsTheEnforcedOneWhicheverWayTheClockMoves() async throws {
        let dir = temporaryDirectory("p4r-end"); defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        let x = DomainException(domain: "ads.example", kind: .local, expiry: .starting(at: c.now, for: 3600))
        var r = filteringOn; r.routing = RoutingPolicy(exceptions: [x])
        let first = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now })
        #expect(try await apply(first, r, version: 1) == nil)
        func close(_ a: Date??, _ b: Date) -> Bool { if case .some(.some(let d)) = a { return abs(d.timeIntervalSince(b)) < 0.001 }; return false }
        #expect(close(await first.statusReport().exceptionTerms?.end(of: x.id, at: c.now), c.now.wall + 3600))
        // A restart ten minutes later: the exception is anchored to the new boot from the wall clock, once.
        c.reboot(after: 600)
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now })
        rt.loadPersisted()
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        rt.pipeline.setFilter(compiled("||ads.example^\n"))
        let terms = try #require(await rt.statusReport().exceptionTerms)
        #expect(close(terms.end(of: x.id, at: c.now), c.now.wall + 3000))
        for shift in [-7200.0, 14400] {                               // the clock set back two hours, then forward four
            c.setWall(c.now.wall + shift)
            #expect(close(terms.end(of: x.id, at: c.now), c.now.wall + 3000), "the report read before the change still gives the enforced end")
            #expect(close(await rt.statusReport().exceptionTerms?.end(of: x.id, at: c.now), c.now.wall + 3000))
            #expect(octet(await rt.pipeline.resolve(makeQuery("a\(Int(shift)).ads.example"))) == 1, "and it is enforced")
        }
        // What the list showed before (the saved end, read against the wall clock in another boot) is not that end: here it has
        // the exception ended while it is enforced.
        #expect(x.shownEnd(at: c.now).map { abs($0.timeIntervalSince(c.now.wall + 3000)) <= 60 } != true)
        c.advance(3001)
        #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("b.ads.example"))) == 3)
        #expect(terms.end(of: x.id, at: c.now) == .some(nil), "ended")
        let other = ExceptionClock(wall: c.now.wall, continuous: 1, bootSession: "boot-C")
        #expect(terms.end(of: x.id, at: other) == nil, "a report from another boot says nothing")
        #expect(terms.end(of: "unknown", at: c.now) == nil, "nor about an exception published after it")
    }
}

// MARK: P4-R06

@Suite(.serialized) struct Phase4ReauditRetentionTests {
    typealias T = Phase4StabilizationTransportTests
    #if DEBUG
    static let debugBuild = true
    #else
    static let debugBuild = false
    #endif

    /// No commit after the end: nothing is sent on the ended exception's connection, and it stays open until the next commit (of
    /// anything) or the proxy stops. A server that closes it is not noticed sooner: the serial model (the default) reads nothing on an
    /// idle connection, and finds it closed only when it would use it. Bounded: one client per resolver, at most 8 connections each
    /// (`DoTClient.maxConnections`), for at most 8 resolvers made in the app or 64 read from a migrated policy (`hardMaxTargets`).
    @Test func anExceptionThatEndsWithNoLaterSaveKeepsItsIdleConnectionOnlyUntilTheServerOrTheProxyClosesIt() async throws {
        for closes in [false, true] {
            let server = try T.Server(closes ? .closeAfterFirst : .answer); try await server.start(); defer { server.stop() }
            let dir = temporaryDirectory("p4r-retain"); defer { try? FileManager.default.removeItem(at: dir) }
            let c = TestClock()
            let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: T.make(server), exceptionClock: { c.now })
            rt.pipeline.drainGrace = .milliseconds(20)
            rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
            var r = filteringOn
            r.routing = RoutingPolicy(targets: ["R": config("R")],
                                      exceptions: [DomainException(domain: "media.example", kind: .upstream, target: "R", expiry: .starting(at: c.now, for: 60))])
            #expect(try await apply(rt, r, version: 1) == nil)
            let before = T.sockets()
            #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("v.media.example"))) == 0)
            let used = T.sockets()
            c.advance(61)
            #expect(octet(await rt.pipeline.resolve(makeQuery("w.media.example"))) == 1, "ended: the main resolver answers")
            #expect(server.connections == 1, "nothing more is sent to the ended exception's resolver")
            try await Task.sleep(for: .milliseconds(300))
            let idle = T.sockets()
            #expect(server.openConnections == 1, closes ? "half closed by the server; this end is closed at the next commit or stop" : "retained, idle")
            print("P4RRETAIN serverCloses=\(closes) sockets before=\(before) used=\(used) idleAfterEnd=\(idle) serverOpen=\(server.openConnections)")
            rt.stop()
            #expect(await T.open(server, 0), "stopped: nothing left open")
        }
    }

    /// In a process of its own: what one retained client and one idle connection cost, for each of the 8 resolvers the app lets the owner
    /// add (one connection each; the full pools are measured below). Debug builds only: the loopback server's test trust anchor is accepted only there, so
    /// in Release every loopback TLS connection is refused and nothing would be measured.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4R_RETAIN"] != nil && Self.debugBuild))
    func theCostOfIdleConnectionsLeftByEndedExceptions() async throws {
        var servers: [T.Server] = []
        for _ in 0..<8 { let s = try T.Server(.answer); try await s.start(); servers.append(s) }
        defer { servers.forEach { $0.stop() } }
        let makers = Dictionary(uniqueKeysWithValues: (0..<8).map { ("T\($0)", T.make(servers[$0])) })
        let dir = temporaryDirectory("p4r-retain-cost"); defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { cfg in makers[cfg.displayName]!(cfg) }, exceptionClock: { c.now })
        rt.pipeline.drainGrace = .milliseconds(20)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        var targets: [String: DNSProxyConfiguration] = [:]
        for i in 0..<8 { targets["T\(i)"] = config("T\(i)", "192.0.2.\(50 + i)") }
        var r = filteringOn
        r.routing = RoutingPolicy(targets: targets, exceptions: (0..<8).map {
            DomainException(domain: "x\($0).example", kind: .upstream, target: "T\($0)", expiry: .starting(at: c.now, for: 60))
        })
        #expect(try await apply(rt, r, version: 1) == nil)
        for i in 0..<8 { _ = await rt.pipeline.resolve(makeQuery("warm.x\(i).example")) }
        r.routing = .empty
        #expect(try await apply(rt, r, version: 2) == nil)                // closes them: the baseline has no route connection
        for s in servers { #expect(await T.open(s, 0)) }
        try await Task.sleep(for: .milliseconds(300))
        r.routing = RoutingPolicy(targets: targets, exceptions: (0..<8).map {
            DomainException(domain: "x\($0).example", kind: .upstream, target: "T\($0)", expiry: .starting(at: c.now, for: 60))
        })
        #expect(try await apply(rt, r, version: 3) == nil)
        try await Task.sleep(for: .milliseconds(300))
        let (h0, s0, f0) = (BenchProbe.heapInUse(), T.sockets(), BenchProbe.footprintMB())
        for i in 0..<8 { #expect(rcodeOf(await rt.pipeline.resolve(makeQuery("v.x\(i).example"))) == 0) }
        c.advance(61)
        for i in 0..<8 { #expect(octet(await rt.pipeline.resolve(makeQuery("w.x\(i).example"))) == 1) }
        try await Task.sleep(for: .milliseconds(300))
        let (h1, s1, f1) = (BenchProbe.heapInUse(), T.sockets(), BenchProbe.footprintMB())
        print(String(format: "P4RRETAINCOST clients=8 heapKB=%.1f blocks=%d sockets=%d footprintMB=%.2f perClientHeapKB=%.1f",
                     Double(h1.bytes - h0.bytes) / 1024, h1.blocks - h0.blocks, s1 - s0, f1 - f0, Double(h1.bytes - h0.bytes) / 1024 / 8))
        rt.stop()
        for s in servers { #expect(await T.open(s, 0)) }
    }

    /// R06 (re-audit): the same after bursts have filled each resolver's pool. A DoT client (serial model) has at most `maxConnections`
    /// (8) open at once, in use or idle, so this is the most an ended exception can leave behind per resolver. `DNS_BENCH_P4R_POOL` gives the number
    /// of resolvers (default 8, the most the app lets the owner add); debug builds only, for the reason above.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4R_POOL"] != nil && Self.debugBuild))
    func theCostOfFullPoolsLeftByExceptionsThatEndOnTheirOwn() async throws {
        let n = Int(ProcessInfo.processInfo.environment["DNS_BENCH_P4R_POOL"] ?? "") ?? 8
        var servers: [T.Server] = []
        for _ in 0..<n { let s = try T.Server(.answer); try await s.start(); servers.append(s) }
        defer { servers.forEach { $0.stop() } }
        // The production transport: the serial model (`DoTClient.defaultPipelining`; `T.make` turns the pipelining prototype on).
        let makers = Dictionary(uniqueKeysWithValues: (0..<n).map { i in
            let port = servers[i].port, cert = servers[i].certificate
            return ("T\(i)", { @Sendable (c: DNSProxyConfiguration) -> any DNSUpstream in
                var l = c; l.addresses = ["127.0.0.1"]; l.port = port; l.serverName = "dot.test.local"
                return DoTClient(config: l, pacer: AdaptivePacer(), open: nil, pipelining: DoTClient.defaultPipelining, anchorsForTesting: [cert])
            })
        })
        let dir = temporaryDirectory("p4r-pool-cost"); defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { cfg in makers[cfg.displayName]!(cfg) }, exceptionClock: { c.now })
        rt.pipeline.drainGrace = .milliseconds(20)
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")
        var targets: [String: DNSProxyConfiguration] = [:]
        for i in 0..<n { targets["T\(i)"] = config("T\(i)", "192.0.2.\(50 + i)") }
        var r = filteringOn
        r.routing = RoutingPolicy(targets: targets, exceptions: (0..<n).map {
            DomainException(domain: "x\($0).example", kind: .upstream, target: "T\($0)", expiry: .starting(at: c.now, for: 60))
        })
        #expect(try await apply(rt, r, version: 1) == nil)
        try await Task.sleep(for: .milliseconds(300))
        let (h0, s0, f0) = (BenchProbe.heapInUse(), T.sockets(), BenchProbe.footprintMB())
        // Bursts of 16 different names per resolver at once (the coalescer would merge identical ones) until every pool is full.
        var burst = 0
        while burst < 20, servers.contains(where: { $0.openConnections < DoTClient.maxConnections }) {
            let b = burst, pipeline = rt.pipeline
            await withTaskGroup(of: Void.self) { g in
                for i in 0..<n { for k in 0..<16 { g.addTask { _ = await pipeline.resolve(makeQuery("b\(b)-\(k).x\(i).example")) } } }
            }
            burst += 1
        }
        let filled = servers.map(\.openConnections)
        c.advance(61)                                                     // every exception ends on its own; nothing is saved
        for i in 0..<n { #expect(octet(await rt.pipeline.resolve(makeQuery("w.x\(i).example"))) == 1, "ended: the main resolver answers") }
        try await Task.sleep(for: .milliseconds(300))
        let (h1, s1, f1) = (BenchProbe.heapInUse(), T.sockets(), BenchProbe.footprintMB())
        let held = servers.map(\.openConnections), total = held.reduce(0, +)
        #expect(held.allSatisfy { $0 <= DoTClient.maxConnections }, "never more than a client's connection limit: \(held)")
        #expect(held == filled, "retained, idle, until the next commit or stop")
        print(String(format: "P4RPOOLCOST resolvers=%d bursts=%d filled=%@ retained=%d heapKB=%.1f blocks=%d sockets=%d footprintMB=%.2f perConnectionHeapKB=%.1f",
                     n, burst, filled.map(String.init).joined(separator: ","), total, Double(h1.bytes - h0.bytes) / 1024, h1.blocks - h0.blocks,
                     s1 - s0, f1 - f0, total > 0 ? Double(h1.bytes - h0.bytes) / 1024 / Double(total) : 0))
        rt.stop()
        for s in servers { #expect(await T.open(s, 0), "stopped: nothing left open") }
    }
}

import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Phase 4, Batch B: exceptions (local, upstream, combined), their clocks, the bundled Public Suffix List, and the app-side editor.
// Every test uses its own temporary store or defaults suite and synthetic names; nothing touches the owner's data.

private func resolver(_ name: String, _ address: String = "192.0.2.40") -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
}
private func lastOctet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}
private func rcode(_ d: Data?) -> Int { ReplyView(d)?.rcode ?? -1 }
private func ttls(_ d: Data?) -> [UInt32] { ReplyView(d)?.p.records.filter { $0.type != 41 }.map(\.ttl) ?? [] }

/// A clock tests move by hand: wall time, the continuous clock (nanoseconds) and the boot session.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var value: ExceptionClock
    init(_ wall: Date = Date(timeIntervalSince1970: 2_000_000_000), continuous: UInt64 = 1_000_000_000_000, boot: String? = "boot-A") {
        value = ExceptionClock(wall: wall, continuous: continuous, bootSession: boot)
    }
    var now: ExceptionClock { lock.withLock { value } }
    /// Time passes on both clocks (sleep included: the continuous clock counts it).
    func advance(_ s: TimeInterval) { lock.withLock { value.wall += s; value.continuous += UInt64(s * 1e9) } }
    /// Only the wall clock moves (the owner or the network sets it).
    func setWall(_ d: Date) { lock.withLock { value.wall = d } }
    /// A restart: a new boot session, the continuous clock starting again.
    func reboot(after s: TimeInterval, to boot: String = "boot-B") { lock.withLock { value.wall += s; value.continuous = 5_000_000_000; value.bootSession = boot } }
    func loseBootSession() { lock.withLock { value.bootSession = nil } }
}

private func exception(_ domain: String, _ kind: DomainException.Kind = .local, match: DomainRoute.Match = .domainAndSubdomains, target: String? = nil,
                       for duration: TimeInterval? = 600, at clock: TestClock, id: String = UUID().uuidString) -> DomainException {
    DomainException(id: id, domain: domain, match: match, kind: kind, target: target,
                    expiry: duration.map { ExceptionExpiry.starting(at: clock.now, for: $0) })
}

/// A pipeline with a filter that blocks `blocked`, the main resolver answering 10.0.0.1, and `policy` committed with its exceptions.
private func pipeline(_ policy: RoutingPolicy, blocked: String = "||ads.example^$important\n", clock: TestClock, main: any DNSUpstream = HeldUpstream(1, hold: false),
                      make: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream = { _ in HeldUpstream(7, hold: false) },
                      legacy: [TemporaryException] = [], maxInFlight: Int = 64) -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: main, maxInFlight: maxInFlight)
    p.exceptionClock = { clock.now }
    let routes = RouteCompiler.compile(policy, previous: .empty, make: make).routes
    p.setPolicy(filter: compiled(blocked), runtime: FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true, temporaryExceptions: legacy),
                routes: routes)
    return p
}

// MARK: Clocks

@Suite struct Phase4ExceptionClockTests {
    @Test func anExceptionHoldsOnlyWhileEveryClockAgrees() {
        let c = TestClock()
        let e = ExceptionExpiry.starting(at: c.now, for: 600)
        #expect(e.remaining(at: c.now) == 600)
        c.advance(300)
        #expect(e.remaining(at: c.now) == 300)
        c.advance(300)
        #expect(e.remaining(at: c.now) == nil, "ends exactly on time")
    }

    @Test func withinABootOnlyTheContinuousClockDecides() {
        let c = TestClock()
        let e = ExceptionExpiry.starting(at: c.now, for: 600)
        c.advance(500)
        c.setWall(e.createdAt.addingTimeInterval(10))        // wall clock moved back 490 s
        #expect(e.remaining(at: c.now) == 100, "setting the clock back never extends it")
        c.setWall(e.createdAt.addingTimeInterval(-3600))
        #expect(e.remaining(at: c.now) == 100, "nor ends it: the time that passed is what counts")
        c.setWall(e.until.addingTimeInterval(86_400))        // wall moved far forward
        #expect(e.remaining(at: c.now) == 100, "setting it forward does not end it early")
    }

    @Test func clockForwardThenBackNeverBringsAnEndedExceptionBack() {
        let c = TestClock()
        let e = ExceptionExpiry.starting(at: c.now, for: 600)
        c.advance(600)
        #expect(e.remaining(at: c.now) == nil)
        c.setWall(e.until.addingTimeInterval(3600))          // forward
        #expect(e.remaining(at: c.now) == nil)
        c.setWall(e.createdAt.addingTimeInterval(1))         // then back, to inside the original window
        #expect(e.remaining(at: c.now) == nil, "an ended exception stays ended whatever the wall clock says")
    }

    @Test func sleepCountsAndARestartFallsBackToTheWallClockOnly() {
        let c = TestClock()
        let e = ExceptionExpiry.starting(at: c.now, for: 3600)
        c.advance(1800)                                      // includes sleep: the continuous clock keeps counting
        #expect(e.remaining(at: c.now) == 1800)
        c.reboot(after: 600)
        #expect(e.remaining(at: c.now) == 1200, "after a restart of the Mac, with no anchor (the app's own view), the wall clock decides")
        c.reboot(after: 1300)
        #expect(e.remaining(at: c.now) == nil)
    }

    @Test func missingOrUnreadableClockDataEndsIt() {
        let c = TestClock()
        var e = ExceptionExpiry.starting(at: c.now, for: 600)
        e.bootSession = nil
        #expect(e.remaining(at: c.now) == nil, "an exception without its boot session is not trusted")
        e = ExceptionExpiry.starting(at: c.now, for: 600); e.continuousStart = nil
        #expect(e.remaining(at: c.now) == nil)
        let ok = ExceptionExpiry.starting(at: c.now, for: 600)
        c.loseBootSession()
        #expect(ok.remaining(at: c.now) == nil, "the current boot session cannot be read")
        let d = TestClock(); let f = ExceptionExpiry.starting(at: d.now, for: 600)
        var back = d.now; back.continuous -= 1
        #expect(f.remaining(at: back) == nil, "a continuous clock earlier than the start in the same session")
    }

    @Test func theRealClockReadsTheBootSession() {
        let c = ExceptionClock.now()
        #expect(c.bootSession?.isEmpty == false)
        #expect(ExceptionExpiry.starting(at: c, for: 60).remaining(at: ExceptionClock.now()) != nil)
    }
}

// MARK: Matching, validation and legacy compatibility

@Suite struct Phase4ExceptionMatchTests {
    @Test func matchKindsCoverWhatTheySay() {
        let c = TestClock()
        let set = LocalExceptions(exceptions: [exception("a.example", match: .exact, at: c), exception("b.example", match: .subdomainsOnly, at: c),
                                               exception("c.example", at: c), exception("d.example", .upstream, target: "R", at: c)])
        func m(_ n: String) -> Bool { set.match(Array(n.utf8), at: c.now) != nil }
        #expect(m("a.example") && !m("x.a.example"))
        #expect(!m("b.example") && m("x.b.example"))
        #expect(m("c.example") && m("x.y.c.example") && !m("xc.example"))
        #expect(!m("d.example"), "an upstream-only exception does not allow anything past the filter")
    }

    @Test func aPermanentExceptionWinsAndTheLongestLastingIsReported() {
        let c = TestClock()
        let set = LocalExceptions(exceptions: [exception("a.example", for: 60, at: c), exception("x.a.example", for: 900, at: c),
                                               exception("p.example", for: 60, at: c), exception("p.example", match: .exact, for: nil, at: c)])
        #expect(set.match(Array("x.a.example".utf8), at: c.now)?.remaining(at: c.now) == 900)
        #expect(set.match(Array("p.example".utf8), at: c.now)?.isPermanent == true)
        #expect(set.match(Array("p.example".utf8), at: nil)?.isPermanent == true, "with no clock only permanent ones apply")
        #expect(set.match(Array("a.example".utf8), at: nil) == nil)
    }

    @Test func theValidatorKeepsPrivateAndLocalNamespacesAndRefusesNonsense() {
        let c = TestClock()
        let base = RoutingPolicy(routes: [DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P", allowsPrivateAddresses: true)],
                                 targets: ["P": resolver("P"), "R": resolver("R", "192.0.2.41")])
        func issue(_ x: [DomainException]) -> String? { var p = base; p.exceptions = x; return RouteValidator.issue(p) }
        #expect(issue([exception("media.example", .combined, target: "R", at: c)]) == nil)
        #expect(issue([exception("wiki.corp.example", at: c)])?.contains("private network") == true)
        #expect(issue([exception("nas.home.arpa", at: c)])?.contains("answered on this Mac") == true)
        #expect(issue([exception("localhost", at: c)]) != nil)
        #expect(issue([exception("a.example", at: c), exception("a.example", at: c)])?.contains("two exceptions") == true)
        #expect(issue([exception("a.example", .upstream, at: c)])?.contains("needs an encrypted resolver") == true)
        #expect(issue([exception("a.example", .local, target: "R", at: c)]) != nil)
        #expect(issue([exception("A.example", at: c)]) != nil, "canonical names only")
        let one = exception("a.example", at: c, id: "same")
        #expect(issue([one, exception("b.example", at: c, id: "same")])?.contains("identity") == true)
    }

    @Test func theDecoderBoundsExceptions() throws {
        let c = TestClock()
        let many = RoutingPolicy(exceptions: (0...RoutingPolicy.hardMaxExceptions).map { exception("d\($0).example", at: c) })
        #expect(throws: (any Error).self) { try JSONDecoder().decode(RoutingPolicy.self, from: JSONEncoder().encode(many)) }
        let p = RoutingPolicy(exceptions: [exception("a.example", at: c)])
        #expect(try JSONDecoder().decode(RoutingPolicy.self, from: JSONEncoder().encode(p)) == p)
        #expect(try JSONDecoder().decode(RoutingPolicy.self, from: Data("{}".utf8)).exceptions == nil, "absent means: not managed here")
    }

    @Test func settingsExceptionsApplyUntilPublishedExceptionsReplaceThem() async {
        let c = TestClock(Date())
        let legacy = [TemporaryException(domain: "ads.example", until: Date().addingTimeInterval(600))]
        // Routes without exceptions of their own (a Build 66 policy, migrated forwarders): the settings' list applies.
        let old = pipeline(RoutingPolicy(), clock: c, legacy: legacy)
        #expect(lastOctet(await old.resolve(makeQuery("x.ads.example"))) == 1)
        // Published exceptions, even none, replace it: the settings' list is then only the copy for a rolled-back version.
        let new = pipeline(RoutingPolicy(exceptions: []), clock: c, legacy: legacy)
        #expect(rcode(await new.resolve(makeQuery("x.ads.example"))) == 3)
    }

    @Test func theBuild66CopyHoldsWhatBuild66CanExpress() {
        let c = TestClock()
        let list = [exception("a.example", at: c), exception("b.example", match: .exact, at: c), exception("c.example", for: nil, at: c),
                    exception("d.example", .upstream, target: "R", at: c), exception("e.example", .combined, target: "R", for: 60, at: c)]
        let copy = DomainException.legacyCopy(list, now: c.now.wall)
        // P4-ABC-07: a combined exception (e.example) is no longer copied: Build 66 could apply only its local half.
        #expect(copy.map(\.domain) == ["a.example"], "temporary, local only, domain and subdomains; soonest first")
    }
}

// MARK: Routing and the query path

@Suite struct Phase4ExceptionPipelineTests {
    @Test func aLocalExceptionOverridesEveryBlockRuleUntilItEnds() async {
        let c = TestClock()
        let p = pipeline(RoutingPolicy(exceptions: [exception("ads.example", for: 600, at: c)]), clock: c)
        #expect(lastOctet(await p.resolve(makeQuery("x.ads.example"))) == 1)
        c.advance(600)
        #expect(rcode(await p.resolve(makeQuery("x.ads.example"))) == 3, "blocked again once it ends; nothing was rebuilt")
    }

    @Test func anUpstreamExceptionRoutesAndStillFilters() async {
        let c = TestClock()
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("media.example", .upstream, target: "R", at: c),
                                                                                 exception("ads.example", .upstream, target: "R", at: c)]), clock: c)
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 7)
        #expect(rcode(await p.resolve(makeQuery("x.ads.example"))) == 3, "an upstream-only exception is still filtered")
        c.advance(600)
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 1, "after it ends the main resolver answers")
    }

    @Test func bothPartsOfACombinedExceptionStartAndEndTogether() async {
        let c = TestClock()
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("ads.example", .combined, target: "R", for: 300, at: c)]), clock: c)
        #expect(lastOctet(await p.resolve(makeQuery("x.ads.example"))) == 7, "allowed and answered by the chosen resolver")
        c.advance(300)
        #expect(rcode(await p.resolve(makeQuery("x.ads.example"))) == 3, "blocked again and never sent to the resolver")
    }

    @Test func anExceptionBeatsAConfiguredRouteAtTheSameNameButNotPrivateOrVPNNames() async {
        let c = TestClock()
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "A"),
                                            DomainRoute(domain: "corp.example", network: .privateNetwork, target: "A", allowsPrivateAddresses: true)],
                                   targets: ["A": resolver("A", "192.0.2.50"), "R": resolver("R")],
                                   exceptions: [exception("media.example", .upstream, target: "R", at: c), exception("vpn.example", .upstream, target: "R", at: c)])
        let p = pipeline(policy, clock: c, make: { cfg in HeldUpstream(cfg.displayName == "A" ? 5 : 7, hold: false) })
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 7)
        p.setDiscoveredPrivateDomains(["vpn.example"])
        #expect(rcode(await p.resolve(makeQuery("host.vpn.example"))) == 5, "a VPN's domain is refused visibly, never sent elsewhere")
        c.advance(600)
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 5, "the configured route applies again")
    }

    @Test func clientsKeepAnAnswerNoLongerThanTheExceptionLasts() async {
        let c = TestClock()
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("ads.example", .local, for: 120, at: c),
                                                                                 exception("media.example", .upstream, target: "R", for: 90, at: c),
                                                                                 exception("perm.example", for: nil, at: c)]), clock: c)
        #expect(ttls(await p.resolve(makeQuery("x.ads.example"))).allSatisfy { $0 == 120 })
        c.advance(30)
        #expect(ttls(await p.resolve(makeQuery("x.ads.example"))).allSatisfy { $0 == 90 }, "a cache hit is capped too")
        #expect(ttls(await p.resolve(makeQuery("v.media.example"))).allSatisfy { $0 == 60 })
        #expect(ttls(await p.resolve(makeQuery("perm.example"))).allSatisfy { $0 == 300 }, "a permanent exception changes nothing")
        #expect(ttls(await p.resolve(makeQuery("www.example.org"))).allSatisfy { $0 == 300 })
    }

    @Test func anAnswerInFlightAcrossTheEndIsNotDelivered() async {
        let c = TestClock()
        let routed = HeldUpstream(7)
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("media.example", .upstream, target: "R", for: 60, at: c)]),
                         clock: c, make: { _ in routed })
        let q = Task { await p.resolve(makeQuery("v.media.example")) }
        await routed.arrived(1)
        c.advance(61)
        routed.release()
        #expect(rcode(await q.value) == 2, "answered under an exception that has ended: SERVFAIL, so the client asks again")
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 1, "and that query takes the main resolver")
    }

    @Test func aQueryThatWaitedPastTheEndIsNeverSent() async {
        let c = TestClock()
        let main = HeldUpstream(1), routed = HeldUpstream(7, hold: false)
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("media.example", .upstream, target: "R", for: 60, at: c)]),
                         clock: c, main: main, make: { _ in routed }, maxInFlight: 1)
        let first = Task { await p.resolve(makeQuery("www.example.org")) }
        await main.arrived(1)                                 // the only slot is taken
        let waiting = Task { await p.resolve(makeQuery("v.media.example")) }
        try? await Task.sleep(for: .milliseconds(50))         // it is admitted only after the first finishes
        c.advance(61)
        main.release()
        _ = await first.value
        #expect(rcode(await waiting.value) == 2)
        #expect(routed.asked.isEmpty, "nothing was sent on the ended exception's route")
    }

    @Test func aFailingExceptionResolverIsNeverBypassed() async {
        let c = TestClock()
        let main = HeldUpstream(1, hold: false)
        let refusing = MockUpstream { q in makeResponse(for: q, a: nil, rcode: 5) }
        let nx = MockUpstream { q in makeResponse(for: q, a: nil, rcode: 3) }
        let policy = RoutingPolicy(targets: ["F": resolver("F"), "X": resolver("X", "192.0.2.42"), "N": resolver("N", "192.0.2.43")],
                                   exceptions: [exception("fail.example", .upstream, target: "F", at: c), exception("refused.example", .upstream, target: "X", at: c),
                                                exception("nx.example", .upstream, target: "N", at: c)])
        let p = pipeline(policy, clock: c, main: main, make: { cfg in
            switch cfg.displayName {
            case "F": return HeldUpstream(9, hold: false, fails: true) as any DNSUpstream
            case "X": return refusing as any DNSUpstream
            default: return nx as any DNSUpstream
            }
        })
        #expect(rcode(await p.resolve(makeQuery("a.fail.example"))) == 2)
        #expect(rcode(await p.resolve(makeQuery("a.refused.example"))) == 5)
        #expect(rcode(await p.resolve(makeQuery("a.nx.example"))) == 3)
        #expect(main.asked.isEmpty, "no failure, REFUSED or NXDOMAIN sends the name to the main resolver")
    }

    @Test func cachedAnswersStayWithTheirRouteAndExceptionInstance() async {
        let c = TestClock()
        let main = HeldUpstream(1, hold: false)
        let first = exception("media.example", .upstream, target: "R", for: 60, at: c)
        let policy = RoutingPolicy(targets: ["R": resolver("R")], exceptions: [first])
        let p = pipeline(policy, clock: c, main: main)
        _ = await p.resolve(makeQuery("v.media.example"))
        c.advance(61)
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 1 && main.asked == ["v.media.example"],
                "the ended exception's cached answer is not served on the main route")
        // The same exception added again is a new instance: it shares no cached answer with the earlier one or the main resolver.
        var again = policy; again.exceptions = [exception("media.example", .upstream, target: "R", for: 60, at: c)]
        let before = p.routesInForce()
        let next = RouteCompiler.compile(again, previous: before, make: { _ in HeldUpstream(8, hold: false) })
        #expect(next.routes.entries[0].id != before.entries[0].id)
        p.setRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true), routes: next.routes)
        #expect(lastOctet(await p.resolve(makeQuery("v.media.example"))) == 7, "the reused client answers; no cached answer from before")
    }

    @Test func anUnchangedExceptionKeepsItsRouteIdentity() {
        let c = TestClock()
        let x = exception("media.example", .upstream, target: "R", at: c)
        let p = RoutingPolicy(targets: ["R": resolver("R")], exceptions: [x])
        let a = RouteCompiler.compile(p, previous: .empty, make: { _ in HeldUpstream(1, hold: false) })
        let b = RouteCompiler.compile(p, previous: a.routes, make: { _ in HeldUpstream(1, hold: false) })
        #expect(a.routes.signature == b.routes.signature)
        var longer = x; longer.expiry?.until += 60
        let d = RouteCompiler.compile(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [longer]), previous: b.routes, make: { _ in HeldUpstream(1, hold: false) })
        #expect(d.routes.signature != b.routes.signature, "a changed end is a new identity")
    }

    @Test func aDeletedResolverRefusesItsExceptionsDomains() async {
        let c = TestClock()
        let main = HeldUpstream(1, hold: false)
        let p = pipeline(RoutingPolicy(exceptions: [exception("media.example", .upstream, target: "gone", at: c)]), clock: c, main: main)
        #expect(rcode(await p.resolve(makeQuery("v.media.example"))) == 5)
        #expect(main.asked.isEmpty)
    }

    @Test func sixtyFourExceptionsEndingAtOnceAllEndOnTime() async {
        let c = TestClock()
        var list: [DomainException] = []
        for i in 0..<32 { list.append(exception("l\(i).ads.example", for: 120, at: c)) }
        for i in 0..<32 { list.append(exception("u\(i).media.example", .combined, target: "R", for: 120, at: c)) }
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: list), clock: c)
        for i in 0..<32 { #expect(lastOctet(await p.resolve(makeQuery("x.l\(i).ads.example"))) == 1) }
        for i in 0..<32 { #expect(lastOctet(await p.resolve(makeQuery("x.u\(i).media.example"))) == 7) }
        c.advance(120)
        var after: [Int] = []
        for i in 0..<32 { after.append(rcode(await p.resolve(makeQuery("x.l\(i).ads.example")))) }
        for i in 0..<32 { after.append(lastOctet(await p.resolve(makeQuery("x.u\(i).media.example"))).map(Int.init) ?? -1) }
        #expect(after == Array(repeating: 3, count: 32) + Array(repeating: 1, count: 32))
    }

    @Test func theRuleTesterNamesTheException() {
        let c = TestClock()
        let x = exception("ads.example", .combined, target: "R", for: 600, at: c), perm = exception("ok.example", match: .exact, for: nil, at: c)
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [x, perm]), blocked: "||ads.example^\n||ok.example^\n", clock: c)
        let r = p.inspect(RuleInspectionRequest(name: "x.ads.example", qtype: 1), now: c.now.wall)
        #expect(r.decision == .allowed && r.exceptionID == x.id && r.exceptionPermanent == false && r.temporaryExceptionUntil == x.expiry?.until)
        #expect(r.route?.fromException == true && r.route?.exceptionID == x.id && r.route?.resolverName == "R")
        let q = p.inspect(RuleInspectionRequest(name: "ok.example", qtype: 1), now: c.now.wall)
        #expect(q.decision == .allowed && q.exceptionPermanent == true && q.reason.contains("until you remove it"))
        #expect(p.inspect(RuleInspectionRequest(name: "x.ok.example", qtype: 1), now: c.now.wall).decision == .blocked)
    }
}

// MARK: Signed messages and DNSSEC

@Suite struct Phase4ExceptionWireTests {
    /// A response with one A record (TTL 300), an RRSIG (TTL 300) and, if asked, a TSIG record as the last additional record.
    func message(tsig: Bool) -> [UInt8] {
        var m = [UInt8](makeResponse(for: makeQuery("a.example"), a: [192, 0, 2, 1], ttl: 300))
        guard let p = DNSWire.parse(m) else { return [] }
        m = Array(m[0..<(p.records.last.map { $0.rdataOffset + $0.rdataLength } ?? m.count)])
        let rrsigData: [UInt8] = [0, 1, 13, 2, 0, 0, 1, 44] + [0, 0, 0, 9, 0, 0, 0, 1, 0, 7, 0] + Array(repeating: 0xAB, count: 16)
        m += [0xC0, 0x0C, 0, 46, 0, 1, 0, 0, 1, 44, 0, UInt8(rrsigData.count)] + rrsigData
        m[7] = 2                                             // two answers
        if tsig {
            let tsigData: [UInt8] = [7] + Array("hmac-sha256".utf8.prefix(7)) + [0] + Array(repeating: 1, count: 10)
            m += [0, 0, 250, 0, 255, 0, 0, 0, 0, 0, UInt8(tsigData.count)] + tsigData
            m[11] = 1
        }
        return m
    }

    @Test func ttlsAreCappedAndSignaturesKept() throws {
        var m = message(tsig: false)
        let p = try #require(DNSWire.parse(m))
        let rrsig = try #require(p.records.first { $0.type == 46 })
        let before = Array(m[rrsig.rdataOffset..<(rrsig.rdataOffset + rrsig.rdataLength)])
        #expect(!DNSWire.isTransactionSigned(p))
        DNSWire.capTTLs(&m, p, to: 42)
        let q = try #require(DNSWire.parse(m))
        #expect(q.records.allSatisfy { $0.ttl == 42 })
        #expect(Array(m[rrsig.rdataOffset..<(rrsig.rdataOffset + rrsig.rdataLength)]) == before, "the RRSIG's original TTL and signature are untouched")
        DNSWire.capTTLs(&m, q, to: 100)
        #expect(DNSWire.parse(m)?.records.allSatisfy { $0.ttl == 42 } == true, "a cap never raises a TTL")
    }

    @Test func aTransactionSignedMessageIsRecognised() throws {
        let p = try #require(DNSWire.parse(message(tsig: true)))
        #expect(DNSWire.isTransactionSigned(p))
    }
}

// MARK: Publication (extension side)

@Suite struct Phase4ExceptionCommitTests {
    func apply(_ rt: ProxyRuntime, _ r: FilterSettings.Runtime, version: UInt64) async throws -> String? {
        let json = try JSONEncoder().encode(r)
        return await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: version) { c.resume(returning: $0) } }
    }

    @Test func exceptionsAreCommittedWithTheSettingsKeptByLaterSettingsAndRestored() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4b-\(UUID().uuidString)")
        let c = TestClock(Date())
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
        r.routing = RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("ads.example", .combined, target: "R", at: c)])
        let a = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(7, hold: false) })
        #expect(try await apply(a, r, version: 1) == nil)
        #expect(a.pipeline.routesInForce().localExceptions?.isEmpty == false)
        // Settings published without routes (an app that has not reconciled yet) keep the exceptions in force and on disk.
        #expect(try await apply(a, FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true), version: 2) == nil)
        #expect(a.pipeline.routesInForce().source?.exceptions?.count == 1)
        let b = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(7, hold: false) }); b.loadPersisted()
        #expect(b.pipeline.routesInForce().source?.exceptions == r.routing?.exceptions)
        // A refused policy changes nothing.
        var bad = r; bad.routing?.exceptions = [exception("nas.home.arpa", at: c)]
        #expect(try await apply(b, bad, version: 3)?.contains("Not applied") == true)
        #expect(b.pipeline.routesInForce().source?.exceptions == r.routing?.exceptions)
    }
}

// MARK: The Public Suffix List

@Suite struct Phase4PublicSuffixTests {
    @Test func theBundledListLoadsEveryRule() throws {
        let start = ContinuousClock.now
        let text = try #require(PublicSuffixList.bundledText())
        let list = try #require(PublicSuffixList(text: text))
        let elapsed = ContinuousClock.now - start
        #expect(list.ruleCount == 10_600, "every rule of the pinned copy, IDNA rules included")
        print("P4PSL parse_ms=\(elapsed.components.attoseconds / 1_000_000_000_000_000 + elapsed.components.seconds * 1000)")
        #expect(PublicSuffixList.load() != nil)
        #expect(PublicSuffixList.licenceURL != nil, "the MPL-2.0 text ships with the list")
        #expect(PublicSuffixList.resource("public_suffix_list.dat", "lzfse")?.path.contains("DNSKit_DNSFilterCore.bundle") == true)
    }

    @Test func publicSuffixesAreFoundByTheListsAlgorithm() throws {
        let list = try #require(PublicSuffixList.load())
        #expect(list.isPublicSuffix("co.uk") && !list.isPublicSuffix("bbc.co.uk"))
        #expect(list.suffix(of: "news.bbc.co.uk") == .init(suffix: "co.uk", section: .icann))
        #expect(list.isPublicSuffix("github.io") && list.suffix(of: "me.github.io")?.section == .privateDomains)
        #expect(list.isPublicSuffix("anything.ck") && !list.isPublicSuffix("www.ck"), "wildcard, and its exception")
        #expect(list.suffix(of: "www.ck")?.suffix == "ck")
        #expect(list.isPublicSuffix("x.kawasaki.jp") && !list.isPublicSuffix("city.kawasaki.jp"))
        #expect(list.isPublicSuffix("公司.cn") && list.isPublicSuffix("xn--55qx5d.cn"), "IDNA and its A-label form")
        #expect(list.isPublicSuffix("CO.UK.") , "normalized names")
        #expect(list.isPublicSuffix("lan") && list.suffix(of: "nas.lan")?.section == nil, "an unlisted top-level label is a suffix by the default rule")
        #expect(list.isPublicSuffix("com") && !list.isPublicSuffix("example.com"))
    }

    @Test func onlyWholePublicSuffixesAreTooBroad() throws {
        let list = try #require(PublicSuffixList.load())
        #expect(BroadDomainCheck.issue(domain: "co.uk", match: .domainAndSubdomains, list: list) != nil)
        #expect(BroadDomainCheck.issue(domain: "co.uk", match: .subdomainsOnly, list: list) != nil)
        #expect(BroadDomainCheck.issue(domain: "co.uk", match: .exact, list: list) != nil, "an ICANN suffix is not a site, even exactly")
        #expect(BroadDomainCheck.issue(domain: "com", match: .exact, list: list) != nil)
        #expect(BroadDomainCheck.issue(domain: "lan", match: .exact, list: list) != nil, "a top-level label (the default rule)")
        #expect(BroadDomainCheck.issue(domain: "github.io", match: .exact, list: list) == nil, "a private-section name is a site of its own")
        #expect(BroadDomainCheck.issue(domain: "user.github.io", match: .domainAndSubdomains, list: list) == nil)
        #expect(BroadDomainCheck.issue(domain: "github.io", match: .domainAndSubdomains, list: list)?.contains("independent sites") == true)
        #expect(BroadDomainCheck.issue(domain: "bbc.co.uk", match: .domainAndSubdomains, list: list) == nil)
        #expect(BroadDomainCheck.issue(domain: "a.example", match: .domainAndSubdomains, list: nil) != nil, "cannot be checked: refused")
    }

    @Test func theParserFollowsSectionsWildcardsAndExceptions() throws {
        let text = """
        // header
        not.a.rule
        // ===BEGIN ICANN DOMAINS===
        uk
        co.uk
        *.ck
        !www.ck
        // ===END ICANN DOMAINS===
        // ===BEGIN PRIVATE DOMAINS===
        github.io  trailing words are ignored
        // ===END PRIVATE DOMAINS===
        """
        let l = try #require(PublicSuffixList(text: text))
        #expect(l.ruleCount == 5, "lines outside a section are not rules")
        #expect(!l.isPublicSuffix("not.a.rule") && l.isPublicSuffix("a.rule") == false)
        #expect(l.suffix(of: "www.ck") == .init(suffix: "ck", section: .icann))
        #expect(l.suffix(of: "x.github.io")?.section == .privateDomains)
    }
}

// MARK: Migration and the app-side editor

@Suite struct Phase4ExceptionStoreTests {
    func suite() -> (UserDefaults, String) { let n = TestPreferences.name("p4b-store"); return (UserDefaults(suiteName: n)!, n) }

    @Test func build66ExceptionsAreMigratedOnceAndRollbackEditsMerged() {
        let (d, n) = suite(); defer { UserDefaults().removePersistentDomain(forName: n) }
        let c = TestClock(Date())
        let store = RouteStore(defaults: d)
        let legacy = [TemporaryException(domain: "a.example", until: c.now.wall + 600), TemporaryException(domain: "old.example", until: c.now.wall - 1)]
        let first = store.loadExceptions(legacy: legacy, clock: c.now)
        #expect(first.exceptions.map(\.domain) == ["a.example"] && first.note == nil, "ended ones are not migrated")
        #expect(first.exceptions[0].expiry?.remaining(at: c.now) == 600 && first.exceptions[0].kind == .local)
        // A permanent exception added in this version; then a rollback where Build 66 removes a.example and adds b.example.
        try? store.save([], exceptions: first.exceptions + [exception("p.example", for: nil, at: c)], isCustomProfile: { _ in false })
        #expect(store.loadExceptions(legacy: [legacy[0]], clock: c.now).exceptions.count == 2, "an unchanged copy changes nothing")
        let merged = store.loadExceptions(legacy: [TemporaryException(domain: "b.example", until: c.now.wall + 300)], clock: c.now)
        #expect(Set(merged.exceptions.map(\.domain)) == ["p.example", "b.example"] && merged.note != nil)
        c.advance(301)
        #expect(store.loadExceptions(legacy: [], clock: c.now).exceptions.map(\.domain) == ["p.example"], "ended exceptions are dropped on load")
    }
}

/// The extension as the editor sees it (verification, publication, the routes it holds), and the settings' Build 66 copy.
@MainActor final class ExceptionHarness {
    let defaults: UserDefaults, suite: String
    var held: RoutingPolicy = .empty
    var verifications: [String] = []
    var failing: Set<String> = []
    var failPublish: String?
    var publishes = 0
    var proxyOn = true
    var legacyCopy: [TemporaryException] = []
    var profiles: [String: DNSProxyConfiguration]
    let clock = TestClock(Date())
    var editor: RouteEditor!
    init(profiles: [String: DNSProxyConfiguration], legacy: [TemporaryException] = []) {
        suite = TestPreferences.name("p4b-editor"); defaults = UserDefaults(suiteName: suite)!; self.profiles = profiles
        relaunch(legacy: legacy)
    }
    func relaunch(legacy: [TemporaryException]? = nil) {
        editor = RouteEditor(store: RouteStore(defaults: defaults), services: .init(
            verify: { [unowned self] r in
                verifications.append("\(r.domain) \(r.network.rawValue)")
                let ok = !failing.contains(r.domain)
                return .success(RouteVerificationAck(verified: ok, error: ok ? nil : "No answer for \(r.domain)."))
            },
            publish: { [unowned self] in
                if let f = failPublish { failPublish = nil; return f }
                publishes += 1
                if let p = editor.routingForPublication { held = p }
                return nil
            },
            fetchRouting: { [unowned self] in held },
            proxyActive: { [unowned self] in proxyOn },
            resolver: { [unowned self] key in profiles[key] },
            writeLegacyExceptions: { [unowned self] list in legacyCopy = list },
            clock: { [clock] in clock.now },
            broadIssues: { BroadDomainCheck.issues($0) }),
            isCustomProfile: { [unowned self] key in profiles[key] != nil }, legacyExceptions: legacy ?? legacyCopy)
    }
    deinit { UserDefaults().removePersistentDomain(forName: suite) }
}

@Suite(.serialized) @MainActor struct Phase4ExceptionEditorTests {
    let r = resolver("R")

    @Test func aLocalExceptionWorksWithoutTheProxyAndIsPublishedOnceItIsOn() async {
        let h = ExceptionHarness(profiles: [:])
        h.proxyOn = false
        await h.editor.addException(domain: "Ads.Example.", match: .domainAndSubdomains, kind: .local, target: nil, duration: 3600)
        #expect(h.editor.exceptionMessage == nil && h.editor.exceptions.map(\.domain) == ["ads.example"])
        #expect(h.publishes == 0 && h.legacyCopy.map(\.domain) == ["ads.example"], "saved, and copied for Build 66; nothing published")
        await h.editor.addException(domain: "media.example", match: .domainAndSubdomains, kind: .upstream, target: "R", duration: 3600)
        #expect(h.editor.exceptionMessage?.contains("DNS proxy") == true && h.editor.exceptions.count == 1)
        h.proxyOn = true
        await h.editor.reconcile()
        #expect(h.publishes == 1 && h.held.exceptions?.map(\.domain) == ["ads.example"])
        h.relaunch()
        #expect(h.editor.exceptions.map(\.domain) == ["ads.example"])
    }

    @Test func anUpstreamExceptionIsVerifiedForItsDomainThenPublishedWithItsResolver() async {
        let h = ExceptionHarness(profiles: ["R": r])
        await h.editor.addException(domain: "media.example", match: .exact, kind: .combined, target: "R", duration: nil)
        #expect(h.editor.exceptionMessage == nil)
        #expect(h.verifications == ["media.example publicInternet"])
        #expect(h.held.exceptions?.first?.kind == .combined && h.held.targets["R"] == r && h.held.exceptions?.first?.expiry == nil)
        #expect(h.legacyCopy.isEmpty, "a permanent, exact exception has no Build 66 form")
    }

    @Test func aFailedVerificationOrPublicationChangesNothing() async {
        let h = ExceptionHarness(profiles: ["R": r])
        await h.editor.addException(domain: "a.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        let before = (h.editor.exceptions, h.held, h.publishes)
        h.failing = ["media.example"]
        await h.editor.addException(domain: "media.example", match: .domainAndSubdomains, kind: .upstream, target: "R", duration: 600)
        #expect(h.editor.exceptionMessage?.contains("Nothing was changed") == true && h.editor.exceptions == before.0 && h.publishes == before.2)
        h.failing = []; h.failPublish = "Not applied: the disk is full"
        await h.editor.addException(domain: "media.example", match: .domainAndSubdomains, kind: .upstream, target: "R", duration: 600)
        #expect(h.editor.exceptions == before.0 && h.held == before.1 && h.editor.exceptionMessage?.contains("disk is full") == true)
        h.relaunch()
        #expect(h.editor.exceptions == before.0, "nothing was saved")
    }

    @Test func broadPublicSuffixesAndLimitsAreRefused() async {
        let h = ExceptionHarness(profiles: [:])
        await h.editor.addException(domain: "co.uk", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        #expect(h.editor.exceptionMessage?.contains("public suffix") == true && h.editor.exceptions.isEmpty)
        await h.editor.addException(domain: "co.uk", match: .exact, kind: .local, target: nil, duration: 600)
        #expect(h.editor.exceptionMessage?.contains("not a site") == true && h.editor.exceptions.isEmpty, "an ICANN suffix, even exactly")
        await h.editor.addException(domain: "github.io", match: .exact, kind: .local, target: nil, duration: 600)
        #expect(h.editor.exceptions.count == 1, "one exact name on the list's private section is a site of its own")
        await h.editor.addException(domain: "x.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 10)
        #expect(h.editor.exceptionMessage?.contains("one minute") == true)
        for i in 1..<RoutingPolicy.maxExceptions {
            await h.editor.addException(domain: "d\(i).example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        }
        #expect(h.editor.exceptions.count == RoutingPolicy.maxExceptions)
        await h.editor.addException(domain: "one-more.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        #expect(h.editor.exceptionMessage?.contains("At most 64") == true && h.editor.exceptions.count == RoutingPolicy.maxExceptions)
    }

    @Test func aTemporaryExceptionNeedsReadableClocks() async {
        let h = ExceptionHarness(profiles: [:])
        h.clock.loseBootSession()
        await h.editor.addException(domain: "a.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        #expect(h.editor.exceptions.isEmpty && h.editor.exceptionMessage?.contains("permanent") == true)
        await h.editor.addException(domain: "a.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: nil)
        #expect(h.editor.exceptions.count == 1)
    }

    @Test func deletingOrEditingTheResolverNeverRedirectsTheDomain() async {
        let h = ExceptionHarness(profiles: ["R": r])
        await h.editor.addException(domain: "media.example", match: .domainAndSubdomains, kind: .upstream, target: "R", duration: 600)
        var moved = r; moved.addresses = ["192.0.2.99"]
        h.profiles["R"] = moved; h.failing = ["media.example"]
        await h.editor.profileChanged("R")
        #expect(h.held.targets["R"] == r, "a changed resolver that fails verification is not used; the verified one stays")
        h.profiles["R"] = nil
        await h.editor.profileDeleted("R")
        #expect(h.held.targets["R"] == nil && h.held.exceptions?.count == 1, "its domain is refused (no resolver), never sent elsewhere")
    }

    @Test func endedExceptionsAreDroppedAndRemovingPublishes() async {
        let h = ExceptionHarness(profiles: [:])
        await h.editor.addException(domain: "a.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 60)
        await h.editor.addException(domain: "b.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        h.clock.advance(61)
        let id = h.editor.exceptions.first { $0.domain == "b.example" }!.id
        await h.editor.removeException(id: id)
        #expect(h.editor.exceptions.isEmpty && h.held.exceptions == [] && h.legacyCopy.isEmpty)
    }

    @Test func build66ExceptionsMigrateIntoTheEditor() async {
        let now = Date()
        let h = ExceptionHarness(profiles: [:], legacy: [TemporaryException(domain: "ads.example", until: now + 3600)])
        #expect(h.editor.exceptions.map(\.domain) == ["ads.example"] && h.editor.exceptions[0].kind == .local)
        await h.editor.reconcile()
        #expect(h.held.exceptions?.map(\.domain) == ["ads.example"])
    }
}

// MARK: Owner review checks (revision 3): expiry across restarts, signed messages, the list at the extension's boundary

/// The extension side of an exception's clock: anchors made after the Mac restarts, kept across extension restarts in one boot.
@Suite struct Phase4ExceptionAnchorTests {
    @Test func anExceptionFromAnEarlierBootIsAnchoredOnceThenCountedByThisBootsClock() throws {
        let c = TestClock()
        let x = exception("ads.example", for: 3600, at: c)
        c.advance(1800)
        c.reboot(after: 600)                                                 // 1,200 s left by the wall clock
        let a = ExceptionAnchors.anchor([x], stored: nil, clock: c.now)
        let anchored = try #require(a.exceptions.first?.expiry)
        #expect(anchored.bootSession == "boot-B" && anchored.remaining(at: c.now) == 1200)
        #expect(a.anchors?.anchors[x.id]?.remaining == 1200)
        c.setWall(c.now.wall.addingTimeInterval(-5000))                     // the clock set back after the restart
        #expect(anchored.remaining(at: c.now) == 1200, "once anchored, the wall clock no longer counts")
        c.advance(1200)
        #expect(anchored.remaining(at: c.now) == nil)
        c.setWall(x.expiry!.createdAt)                                       // back again, inside the original window
        #expect(anchored.remaining(at: c.now) == nil, "an ended exception stays ended")
    }

    @Test func anExtensionRestartInTheSameBootReusesTheAnchorWhateverTheWallClockSays() throws {
        let c = TestClock()
        let x = exception("ads.example", for: 3600, at: c)
        c.reboot(after: 600)
        let first = ExceptionAnchors.anchor([x], stored: nil, clock: c.now)
        c.advance(300)
        c.setWall(c.now.wall.addingTimeInterval(-2000))                     // set back before the extension restarts
        let again = ExceptionAnchors.anchor([x], stored: first.anchors, clock: c.now)
        #expect(again.exceptions == first.exceptions, "the same anchor: the deadline survives the restart")
        #expect(again.exceptions[0].expiry?.remaining(at: c.now) == 2700)
        // A changed exception (a new end) is anchored afresh; one no longer published is forgotten.
        var longer = x; longer.expiry?.until += 600
        let changed = ExceptionAnchors.anchor([longer], stored: again.anchors, clock: c.now)
        #expect(changed.anchors?.anchors[x.id]?.source == longer.expiry)
        #expect(ExceptionAnchors.anchor([], stored: changed.anchors, clock: c.now).anchors?.anchors.isEmpty == true)
    }

    @Test func aClockSetBackWhileTheMacWasOffCannotLengthenItBeyondTheLatestTimeSeen() throws {
        let c = TestClock()
        let x = exception("ads.example", for: 3600, at: c)
        c.advance(1000)
        let seen = ExceptionAnchors.anchor([], stored: nil, clock: c.now).anchors   // the extension saw this time at a commit
        c.reboot(after: 0)
        c.setWall(x.expiry!.createdAt.addingTimeInterval(10))               // set back while off
        let a = ExceptionAnchors.anchor([x], stored: ExceptionAnchors(bootSession: "boot-A", wallHighWater: seen!.wallHighWater, anchors: [:]), clock: c.now)
        #expect(a.exceptions[0].expiry?.remaining(at: c.now) == 2600, "counted from the latest time seen, not from the earlier clock")
    }

    @Test func anExceptionThatHadEndedIsAnchoredAsEndedAndStaysSo() throws {
        let c = TestClock()
        let x = exception("ads.example", for: 600, at: c)
        c.reboot(after: 700)
        let a = ExceptionAnchors.anchor([x], stored: nil, clock: c.now)
        #expect(a.exceptions[0].expiry?.remaining(at: c.now) == nil && a.anchors?.anchors[x.id]?.remaining == 0)
        c.setWall(x.expiry!.createdAt.addingTimeInterval(1))
        let b = ExceptionAnchors.anchor([x], stored: a.anchors, clock: c.now)
        #expect(b.exceptions[0].expiry?.remaining(at: c.now) == nil, "the clock set back after the anchor cannot revive it")
    }

    @Test func sameBootPermanentAndDamagedExceptionsAreLeftAsTheyAre() {
        let c = TestClock()
        let same = exception("a.example", for: 600, at: c), perm = exception("p.example", for: nil, at: c)
        var damaged = exception("d.example", for: 600, at: c); damaged.expiry?.continuousStart = nil
        let a = ExceptionAnchors.anchor([same, perm, damaged], stored: nil, clock: c.now)
        #expect(a.exceptions == [same, perm, damaged] && a.anchors?.anchors.isEmpty == true)
        c.reboot(after: 1)
        #expect(ExceptionAnchors.anchor([damaged], stored: nil, clock: c.now).exceptions[0].expiry?.remaining(at: c.now) == nil, "damaged: never applies")
        c.loseBootSession()
        let none = ExceptionAnchors.anchor([same], stored: a.anchors, clock: c.now)
        #expect(none.exceptions == [same] && none.exceptions[0].expiry?.remaining(at: c.now) == nil, "no readable boot session: nothing temporary applies")
    }

    @Test func build66ExceptionsAreConvertedAndAnchored() {
        let c = TestClock()
        let legacy = [TemporaryException(domain: "ads.example", until: c.now.wall + 600), TemporaryException(domain: "old.example", until: c.now.wall - 1)]
        let a = ExceptionAnchors.anchor([], legacy: legacy, stored: nil, clock: c.now)
        #expect(a.exceptions.map(\.kind) == [.local, .local] && a.exceptions.allSatisfy { $0.match == .domainAndSubdomains })
        #expect(a.exceptions[0].expiry?.remaining(at: c.now) == 600 && a.exceptions[1].expiry?.remaining(at: c.now) == nil)
        c.advance(100); c.setWall(c.now.wall - 5000)
        #expect(a.exceptions[0].expiry?.remaining(at: c.now) == 500, "from then on the continuous clock decides, as for any exception")
    }

    @Test func sixtyFourAnchoredExceptionsEndTogether() {
        let c = TestClock()
        let list = (0..<64).map { exception("e\($0).example", for: 900, at: c) }
        c.reboot(after: 300)
        let local = LocalExceptions(exceptions: ExceptionAnchors.anchor(list, stored: nil, clock: c.now).exceptions)
        #expect((0..<64).allSatisfy { local.match(Array("x.e\($0).example".utf8), at: c.now) != nil })
        c.advance(600)
        #expect((0..<64).allSatisfy { local.match(Array("x.e\($0).example".utf8), at: c.now) == nil })
    }
}

/// The extension end to end: anchors saved at a commit, reused by a restarted extension in the same boot, redone after a reboot.
@Suite struct Phase4ExceptionRestartTests {
    func apply(_ rt: ProxyRuntime, _ r: FilterSettings.Runtime, version: UInt64) async throws -> String? {
        let json = try JSONEncoder().encode(r)
        return await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: version) { c.resume(returning: $0) } }
    }
    func left(_ rt: ProxyRuntime, _ name: String, _ c: TestClock) -> TimeInterval? {
        rt.pipeline.routesInForce().localExceptions?.match(Array(name.utf8), at: c.now)?.remaining(at: c.now)
    }

    @Test func restartsKeepTheDeadlineAndAClockChangeCannotMoveIt() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4r-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
        r.routing = RoutingPolicy(exceptions: [exception("ads.example", for: 3600, at: c)])
        let a = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in HeldUpstream(7, hold: false) }, exceptionClock: { c.now })
        #expect(try await apply(a, r, version: 1) == nil)
        #expect(left(a, "x.ads.example", c) == 3600)
        // The extension restarts in the same boot, after the clock was set back: the continuous clock still decides.
        c.advance(600); c.setWall(c.now.wall - 4000)
        let b = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now }); b.loadPersisted()
        #expect(left(b, "x.ads.example", c) == 3000)
        // The Mac restarts: anchored from the wall clock once, saved, and reused by the next extension start in that boot.
        c.reboot(after: 0, to: "boot-B"); c.setWall(r.routing!.exceptions![0].expiry!.createdAt.addingTimeInterval(1000))
        let d = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now }); d.loadPersisted()
        let anchoredLeft = try #require(left(d, "x.ads.example", c))
        #expect(anchoredLeft <= 2600, "never more than at the latest time the extension had seen")
        #expect(ProxyStore(directory: dir).loadExceptionAnchors()?.bootSession == "boot-B")
        c.advance(100); c.setWall(c.now.wall - 9000)
        let e = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now }); e.loadPersisted()
        #expect(left(e, "x.ads.example", c) == anchoredLeft - 100)
        c.advance(anchoredLeft)
        #expect(left(e, "x.ads.example", c) == nil)
        c.setWall(r.routing!.exceptions![0].expiry!.createdAt)
        let f = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now }); f.loadPersisted()
        #expect(left(f, "x.ads.example", c) == nil, "ended stays ended after a restart and a clock change")
    }

    @Test func build66ExceptionsInTheSettingsAreAnchoredCheckedAndRemovable() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4l-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock()
        let r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true,
                                       temporaryExceptions: [TemporaryException(domain: "ads.example", until: c.now.wall + 600),
                                                             TemporaryException(domain: "co.uk", until: c.now.wall + 600)])
        let a = ProxyRuntime(store: ProxyStore(directory: dir), exceptionClock: { c.now })
        #expect(try await apply(a, r, version: 1) == nil)
        #expect(left(a, "x.ads.example", c) == 600)
        #expect(left(a, "bbc.co.uk", c) == nil, "an earlier version's exception for a whole public suffix is not applied")
        c.setWall(c.now.wall + 10_000)
        #expect(left(a, "x.ads.example", c) == 600, "no longer decided by the wall clock alone")
        #expect(try await apply(a, FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true), version: 2) == nil)
        #expect(left(a, "x.ads.example", c) == nil, "removed from the settings: no longer in force")
    }
}

/// Signed messages under a temporary exception: explicit refusals, never an answer that outlasts the exception.
@Suite struct Phase4SignedExceptionTests {
    /// An OPT record (EDNS, 4096 bytes): the refusal's reason is carried as an Extended DNS Error, which needs EDNS.
    static let opt: [UInt8] = [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]
    func ednsQuery(_ name: String) -> Data { var b = [UInt8](makeQuery(name)); b += Self.opt; b[11] = 1; return Data(b) }
    /// A query with EDNS and a TSIG (type 250) or SIG(0) (type 24) record as its last additional record.
    func signed(_ name: String, sig0: Bool = false) -> Data {
        var b = [UInt8](makeQuery(name)) + Self.opt
        let rdata: [UInt8] = sig0 ? [0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0] + Array(repeating: 7, count: 16)
            : [11] + Array("hmac-sha256".utf8) + [0, 0, 0, 0, 0, 0, 1, 1, 44, 0, 16] + Array(repeating: 9, count: 16) + [0x12, 0x34, 0, 0, 0, 0]
        b += [0, 0, sig0 ? 24 : 250, 0, 255, 0, 0, 0, 0, UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
        b[11] = 2
        return Data(b)
    }
    func text(_ d: Data?) -> String { d.map { String(decoding: $0, as: UTF8.self) } ?? "" }

    @Test func aSignedQueryIsRefusedUnderATemporaryExceptionOnly() async {
        let c = TestClock()
        let main = HeldUpstream(1, hold: false)
        let p = pipeline(RoutingPolicy(targets: ["R": resolver("R")], exceptions: [exception("ads.example", for: 120, at: c), exception("ok.example", for: nil, at: c),
                                                                                 exception("media.example", .upstream, target: "R", for: 120, at: c)]),
                         blocked: "||ads.example^$important\n||ok.example^\n", clock: c, main: main)
        for q in [signed("x.ads.example"), signed("x.ads.example", sig0: true), signed("v.media.example")] {
            let r = await p.resolve(q)
            #expect(rcode(r) == 5 && text(r).contains("cannot use a temporary exception"), "refused, with the reason (EDE 21)")
        }
        #expect(main.asked.isEmpty, "nothing was sent")
        #expect(lastOctet(await p.resolve(signed("x.ok.example"))) == 1, "a permanent exception keeps signed queries as before")
        #expect(lastOctet(await p.resolve(signed("www.example.org"))) == 1, "and so does every other name")
    }

    @Test func aSignedReplyIsDeliveredUnchangedOnlyWhenItFits() async throws {
        let c = TestClock()
        func signedReply(_ ttl: UInt32) -> MockUpstream {
            MockUpstream { q in
                var r = [UInt8](makeResponse(for: q, a: [10, 0, 0, 9], ttl: ttl))
                let rdata: [UInt8] = [0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0] + Array(repeating: 7, count: 16)
                r += [0, 0, 24, 0, 255, 0, 0, 0, 0, 0, UInt8(rdata.count)] + rdata
                r[10] = 0; r[11] = 1
                return Data(r)
            }
        }
        let long = pipeline(RoutingPolicy(exceptions: [exception("ads.example", for: 120, at: c)]), clock: c, main: signedReply(300))
        let refused = await long.resolve(ednsQuery("x.ads.example"))
        #expect(rcode(refused) == 5 && text(refused).contains("would outlast the temporary exception"))
        let short = pipeline(RoutingPolicy(exceptions: [exception("ads.example", for: 120, at: c)]), clock: c, main: signedReply(60))
        let ok = try #require(await short.resolve(makeQuery("x.ads.example")))
        let parsed = try #require(DNSWire.parse([UInt8](ok)))
        #expect(lastOctet(ok) == 9 && DNSWire.isTransactionSigned(parsed) && parsed.records.first { $0.type == 1 }?.ttl == 60, "unchanged")
    }

    @Test func negativeAnswersAndChainsAreCappedAndTheSOAMinimumIsKept() async throws {
        let c = TestClock()
        let nx = pipeline(RoutingPolicy(exceptions: [exception("ads.example", for: 120, at: c)]), clock: c,
                          main: MockUpstream { q in makeResponse(for: q, a: nil, rcode: 3, soaMin: 900) })
        let r = try #require(await nx.resolve(makeQuery("x.ads.example")))
        let p = try #require(DNSWire.parse([UInt8](r)))
        let soa = try #require(p.records.first { $0.type == 6 })
        let b = [UInt8](r), m = soa.rdataOffset + soa.rdataLength - 4
        #expect(p.rcode == 3 && soa.ttl == 120, "the SOA's TTL bounds the negative cache time (RFC 2308 §5)")
        #expect(UInt32(b[m]) << 24 | UInt32(b[m + 1]) << 16 | UInt32(b[m + 2]) << 8 | UInt32(b[m + 3]) == 900, "MINIMUM as published")
        let chain = pipeline(RoutingPolicy(exceptions: [exception("ads.example", for: 120, at: c)]), clock: c,
                             main: MockUpstream { q in makeResponse(for: q, cnames: ["c1.example.net", "c2.example.net"], a: [10, 0, 0, 1], ttl: 300) })
        let t = ttls(await chain.resolve(makeQuery("x.ads.example")))
        #expect(t.count == 3 && t.allSatisfy { $0 == 120 }, "every record of the chain")
    }

    @Test func anAliasAnswerThroughAnExceptionIsCapped() async {
        let c = TestClock()
        let p = pipeline(RoutingPolicy(exceptions: [exception("ads.example", for: 120, at: c)]),
                         blocked: "||ads.example^$important\n||alias.example^$dnsrewrite=NOERROR;CNAME;t.ads.example\n", clock: c)
        let r = await p.resolve(makeQuery("alias.example"))
        #expect(lastOctet(r) == 1)
        #expect(!ttls(r).isEmpty && ttls(r).allSatisfy { $0 <= 120 })
    }
}

/// D8 at the extension's boundary: a broad exception is refused whatever the app sent or the disk holds.
@Suite struct Phase4PublicSuffixBoundaryTests {
    @Test func theExtensionRefusesABroadExceptionInACommitOrOnDisk() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4p-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let c = TestClock(Date())
        var good = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
        good.routing = RoutingPolicy(exceptions: [exception("bbc.co.uk", at: c)])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        #expect(try await Phase4ExceptionRestartTests().apply(rt, good, version: 1) == nil)
        var bad = good; bad.routing = RoutingPolicy(exceptions: [exception("co.uk", at: c)])
        #expect(try await Phase4ExceptionRestartTests().apply(rt, bad, version: 2)?.contains("public suffix") == true)
        #expect(rt.pipeline.routesInForce().source == good.routing, "the policy in force is kept")
        // A saved policy that holds one (damage, or written by something else) is not restored.
        let other = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p4p-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: other) }
        try ProxyStore(directory: other).savePolicy(filter: Data(), runtime: JSONEncoder().encode(bad), version: 1)
        let restored = ProxyRuntime(store: ProxyStore(directory: other)); restored.loadPersisted()
        // P4-ABC-02: the rest of the saved routing is restored; the broad exception is not, and the status report says so.
        let local = try #require(restored.pipeline.routesInForce().localExceptions)
        #expect(local.isEmpty)
        #expect(local.match(Array("bbc.co.uk".utf8), at: c.now) == nil)
        #expect(await restored.statusReport().routingNote?.contains("not applied") == true)
    }

    @Test func routesAreNotCheckedAgainstTheList() {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "cn", network: .publicInternet, target: "A"),
                                            DomainRoute(domain: "lan", network: .privateNetwork, target: "A", allowsPrivateAddresses: true)],
                                   targets: ["A": resolver("A")])
        #expect(RouteValidator.issue(policy) == nil, "a public route for a whole suffix and a private network's own names stay allowed")
    }

    @Test func answersAreRememberedAndAgreeWithTheList() throws {
        BroadDomainCheck.forget()
        let items: [(domain: String, match: DomainRoute.Match)] = [("co.uk", .domainAndSubdomains), ("bbc.co.uk", .domainAndSubdomains), ("github.io", .exact)]
        let first = BroadDomainCheck.issues(items), again = BroadDomainCheck.issues(items)
        let list = try #require(PublicSuffixList.load())
        #expect(first == again && first == items.map { BroadDomainCheck.issue(domain: $0.domain, match: $0.match, list: list) })
        #expect(first[0] != nil && first[1] == nil && first[2] == nil)
    }
}

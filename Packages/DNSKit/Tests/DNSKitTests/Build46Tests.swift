import Foundation
import Testing
@testable import DNSProxyCore
import DNSFilterCore

// MARK: Fixtures

/// A fake resolver whose answers can be held until the test has changed the routing under them. Every answer carries its own last
/// octet, so a test can tell which resolver answered. Waiting for arrivals is event-driven (no polling, no sleeps).
final class HeldUpstream: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var holding: Bool
    private var parked: [CheckedContinuation<Void, Never>] = []
    private var arrivals: [(Int, CheckedContinuation<Void, Never>)] = []
    private var names: [String] = []
    private var messages: [Data] = []
    let last: UInt8, fails: Bool, cname: String?, delay: Duration?
    init(_ last: UInt8, hold: Bool = true, fails: Bool = false, cname: String? = nil, delay: Duration? = nil) {
        self.last = last; holding = hold; self.fails = fails; self.cname = cname; self.delay = delay
    }
    var asked: [String] { lock.withLock { names } }
    var sent: [Data] { lock.withLock { messages } }
    func query(_ m: Data) async throws -> Data {
        let name = DNSWire.parse([UInt8](m)).map { String(decoding: $0.qname, as: UTF8.self) } ?? "?"
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let (go, ready): (Bool, [CheckedContinuation<Void, Never>]) = lock.withLock {
                names.append(name); messages.append(m)
                let n = names.count
                let ready = arrivals.filter { $0.0 <= n }.map(\.1)
                arrivals.removeAll { $0.0 <= n }
                if holding { parked.append(c); return (false, ready) }
                return (true, ready)
            }
            ready.forEach { $0.resume() }
            if go { c.resume() }
        }
        if let delay { try await Task.sleep(for: delay) }
        if fails { throw DNSProxyError.timeout }
        var r = [UInt8](makeResponse(for: m, cnames: cname.map { [$0] } ?? [], a: [10, 0, 0, last], ttl: 300))
        r[10] = 0; r[11] = 0                     // the query's additional records (OPT, TSIG) are not echoed
        return Data(r)
    }
    /// Returns once `n` queries have reached this resolver.
    func arrived(_ n: Int) async {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let now: Bool = lock.withLock { if names.count >= n { return true }; arrivals.append((n, c)); return false }
            if now { c.resume() }
        }
    }
    func release() {
        let w: [CheckedContinuation<Void, Never>] = lock.withLock { holding = false; let w = parked; parked = []; return w }
        w.forEach { $0.resume() }
    }
    func close() async { release() }
}

private func answer(_ d: Data?) -> (rcode: Int, last: UInt8?) {
    guard let v = ReplyView(d) else { return (-1, nil) }
    let a = v.answers.first { $0.type == 1 }
    return (v.rcode, a.map { v.bytes[$0.rdataOffset + 3] })
}

/// A switch a test throws once; read from the store's writer.
final class Armed: @unchecked Sendable {
    private let lock = NSLock(); private var v = false
    var isSet: Bool { lock.withLock { v } }
    func arm() { lock.withLock { v = true } }
}

private let publicName = "www.example.org"
private let corpName = "wiki.corp.example"

// MARK: A45-01: routing changes and in-flight answers

/// A45-01: an answer obtained under one routing policy never answers, from the cache or the failure cache, for a name the current
/// policy routes elsewhere, and a name that just became private is never sent to the public resolver.
@Suite(.serialized) struct Build46RoutingIsolationTests {
    @Test func aPublicAnswerInFlightWhenTheNameBecomesForwardedIsNeitherDeliveredNorCached() async {
        let main = HeldUpstream(1), corp = HeldUpstream(2, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery(corpName)) }
        await main.arrived(1)
        p.setForwarders([("corp.example", corp, "Corp DoH")])
        main.release()
        #expect(answer(await first.value).rcode == 2, "the old route's answer is not delivered for a name that is now forwarded")
        let second = answer(await p.resolve(makeQuery(corpName)))
        #expect(second.rcode == 0 && second.last == 2, "the encrypted forwarder answers, not a late public answer from the cache")
        let third = answer(await p.resolve(makeQuery(corpName)))
        #expect(third.last == 2 && corp.asked.count == 1 && main.asked == [corpName], "the forwarder's answer is cached; the public resolver was asked once, before the change")
    }

    @Test func aForwardedAnswerInFlightWhenTheForwarderIsRemovedIsNeitherDeliveredNorCached() async {
        let main = HeldUpstream(1, hold: false), corp = HeldUpstream(2)
        let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("corp.example", corp, "Corp DoH")])
        let first = Task { await p.resolve(makeQuery(corpName)) }
        await corp.arrived(1)
        p.setForwarders([])
        corp.release()
        #expect(answer(await first.value).rcode == 2)
        let second = answer(await p.resolve(makeQuery(corpName)))
        #expect(second.rcode == 0 && second.last == 1 && main.asked == [corpName], "the public resolver answers now that no forwarder covers the name")
    }

    @Test func aReplacedForwardersLateAnswerIsNotDeliveredOrCached() async {
        let old = HeldUpstream(2), new = HeldUpstream(3, hold: false), main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("corp.example", old, "Corp A")])
        let first = Task { await p.resolve(makeQuery(corpName)) }
        await old.arrived(1)
        p.setForwarders([("corp.example", new, "Corp B")])                // same suffix, another resolver
        old.release()
        #expect(answer(await first.value).rcode == 2)
        let second = answer(await p.resolve(makeQuery(corpName)))
        #expect(second.rcode == 0 && second.last == 3 && new.asked.count == 1 && main.asked.isEmpty)
    }

    @Test func aLateFailureFromAReplacedForwarderIsNotRememberedForItsReplacement() async {
        let old = HeldUpstream(2, fails: true), new = HeldUpstream(3, hold: false), main = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("corp.example", old, "Corp A")])
        let first = Task { await p.resolve(makeQuery(corpName)) }
        await old.arrived(1)
        p.setForwarders([("corp.example", new, "Corp B")])                // clears remembered failures, then the old one fails late
        old.release()
        #expect(answer(await first.value).rcode == 2)
        let second = answer(await p.resolve(makeQuery(corpName)))
        #expect(second.rcode == 0 && second.last == 3, "the new forwarder is asked; the old route's late failure is not served from the failure cache")
    }

    @Test func aLateFailureUnderAnOlderRoutingPolicyIsNotRememberedUnderTheNewOne() async {
        let main = HeldUpstream(1, fails: true)
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery(publicName)) }
        await main.arrived(1)
        p.setDiscoveredPrivateDomains(["vpn.example"])                     // a VPN came up; the failure cache is not cleared by this
        main.release()
        #expect(answer(await first.value).rcode == 2)
        _ = await p.resolve(makeQuery(publicName))
        #expect(main.asked.count == 2, "the name is asked again under the new policy instead of answered from the old one's failure")
        _ = await p.resolve(makeQuery(publicName))
        #expect(main.asked.count == 2, "a failure under the current policy is remembered as before (RFC 9520)")
    }

    @Test func aDiscoveredPrivateDomainStopsALateAnswerAndTheNextQueryIsRefused() async {
        let main = HeldUpstream(1)
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery("host.vpn.example")) }
        await main.arrived(1)
        p.setDiscoveredPrivateDomains(["vpn.example"])
        main.release()
        #expect(answer(await first.value).rcode == 2)
        #expect(answer(await p.resolve(makeQuery("host.vpn.example"))).rcode == 5, "a private name with no encrypted forwarder is refused")
        #expect(main.asked.count == 1, "the public resolver was not asked again")
    }

    @Test func aQueryWaitingToBeSentWhenItsNameBecomesPrivateIsNeverSentToThePublicResolver() async {
        let main = HeldUpstream(1, hold: false), corp = HeldUpstream(2, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let r = await p.resolve(makeQuery(corpName), afterStateCapture: { @Sendable in
            p.setForwarders([("corp.example", corp, "Corp DoH")])
        })
        #expect(answer(r).rcode == 2)
        #expect(main.asked.isEmpty && corp.asked.isEmpty, "nothing was sent on the route the query captured")
        #expect(answer(await p.resolve(makeQuery(corpName))).last == 2)
    }

    @Test func aPublicAnswerAliasingIntoANewlyPrivateDomainIsRefusedAndNotCached() async {
        let main = HeldUpstream(1, cname: "app.corp.example")
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery(publicName)) }
        await main.arrived(1)
        p.setDiscoveredPrivateDomains(["corp.example"])
        main.release()
        #expect(answer(await first.value).rcode == 5)
        #expect(answer(await p.resolve(makeQuery(publicName))).rcode == 5)
        #expect(main.asked.count == 2, "the refused answer was not cached")
    }

    @Test func aNameWhoseRouteDidNotChangeIsStillAnsweredAndThenCached() async {
        let main = HeldUpstream(1), corp = HeldUpstream(2, hold: false)
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery(publicName)) }
        await main.arrived(1)
        p.setForwarders([("corp.example", corp, "Corp DoH")])
        main.release()
        let r = answer(await first.value)
        #expect(r.rcode == 0 && r.last == 1, "an unaffected public name is still delivered")
        _ = await p.resolve(makeQuery(publicName))
        _ = await p.resolve(makeQuery(publicName))
        #expect(main.asked.count == 2, "the late answer is not stored under the new policy; the next answer is, and serves the third query")
        #expect(corp.asked.isEmpty)
    }

    @Test func aNetworkPathChangeAloneDoesNotDiscardAnInFlightAnswer() async {
        let main = HeldUpstream(1)
        let p = DNSFilterPipeline(upstream: main)
        let first = Task { await p.resolve(makeQuery(publicName)) }
        await main.arrived(1)
        await p.networkPathChanged()
        main.release()
        #expect(answer(await first.value).last == 1)
        let next = answer(await p.resolve(makeQuery(publicName)))
        #expect(next.last == 1 && main.asked.count == 1, "the route is unchanged: the answer is cached")
    }

    @Test func aResolverSwitchStillDrainsTheOldResolversAnswerWithoutCachingIt() async {
        let a = HeldUpstream(1), b = HeldUpstream(2, hold: false)
        let p = DNSFilterPipeline(upstream: a)
        let first = Task { await p.resolve(makeQuery(publicName)) }
        await a.arrived(1)
        p.setUpstream(b, name: "B")
        a.release()
        #expect(answer(await first.value).last == 1, "graceful drain: the query that captured A is answered by A")
        let next = answer(await p.resolve(makeQuery(publicName)))
        #expect(next.last == 2 && b.asked.count == 1)
    }

    @Test func routeIdentityComparesTheForwarderItself() {
        // Phase 4: a route's identity is its route ID, kept while the route and its resolver stay the same and new otherwise.
        let x = HeldUpstream(1), y = HeldUpstream(1)
        func forward(_ routes: CompiledRoutes) -> PrivateRoute {
            RouteResolver.route(Array("host.corp.example".utf8), routes: routes, discovered: PrivateDomainPolicy().index, now: .now)
        }
        let withX = RouteCompiler.compile(forwarders: [("corp.example", x, "X")], previous: .empty).routes
        let againX = RouteCompiler.compile(forwarders: [("corp.example", x, "X")], previous: withX).routes
        let withY = RouteCompiler.compile(forwarders: [("corp.example", y, "X")], previous: againX).routes
        #expect(DNSFilterPipeline.sameRoute(forward(withX), forward(againX)))
        #expect(!DNSFilterPipeline.sameRoute(forward(againX), forward(withY)), "a replaced forwarder is another route")
        #expect(!DNSFilterPipeline.sameRoute(forward(withX), .publicResolver))
        #expect(DNSFilterPipeline.sameRoute(.publicResolver, .publicResolver))
    }
}

// MARK: A45-02: only ordinary queries share an exchange or a cache entry

private func appendRecord(_ q: Data, type: UInt16, rdata: [UInt8]) -> Data {
    var b = [UInt8](q)
    let ar = (Int(b[10]) << 8 | Int(b[11])) + 1
    b[10] = UInt8(ar >> 8); b[11] = UInt8(ar & 0xFF)
    b += [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 255, 0, 0, 0, 0, UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
    return Data(b)
}
/// A TSIG (RFC 8945) or SIG(0) (RFC 2931) signed query; the signature bytes are opaque here and are never inspected or changed.
private func signedQuery(_ name: String, id: UInt16, sigType: UInt16) -> Data {
    let base = stabQuery(name, id: id, opt: (version: 0, doBit: false, payload: 1232, options: []))
    return appendRecord(base, type: sigType, rdata: dnsName("hmac-sha256") + [0, 0, 0x65, 0x5C, 0x2A, 0x00, 1, 0x2C, 0, 4, 0xDE, 0xAD, 0xBE, UInt8(id & 0xFF)] + [UInt8(id >> 8), UInt8(id & 0xFF), 0, 0, 0, 0])
}

@Suite struct Build46EligibilityTests {
    func key(_ q: Data) -> QueryCoalescer.Key? {
        let b = [UInt8](q), p = DNSWire.parse(b)!
        return QueryCoalescer.key(query: b, p, route: "resolver", target: HeldUpstream(0), resolverGeneration: 0, networkGeneration: 0, policyGeneration: 0)
    }
    func cacheable(_ q: Data) -> Bool { DNSCache.isCacheable(DNSWire.parse([UInt8](q))!) }

    @Test func onlyOrdinaryQueriesAreShareable() {
        let plain = stabQuery("e.example.org")
        let padded = stabQuery("e.example.org", opt: (version: 0, doBit: true, payload: 1232, options: [(12, [0, 0]), (10, [UInt8](repeating: 1, count: 8)), (8, [0, 1, 24, 0, 192, 0, 2])]))
        #expect(key(plain) != nil && cacheable(plain))
        #expect(key(padded) != nil && cacheable(padded), "padding, cookies and client subnet keep an ordinary query ordinary")
        for t: UInt16 in [249, 250, 251, 252] {
            let q = stabQuery("e.example.org", type: t)
            #expect(key(q) == nil && !cacheable(q), "qtype \(t) (TKEY, TSIG, IXFR, AXFR) belongs to one transaction")
        }
        for s: UInt16 in [250, 24] {
            let q = signedQuery("e.example.org", id: 7, sigType: s)
            #expect(key(q) == nil && !cacheable(q), "a query signed with type \(s) is authenticated for one transaction")
        }
        let unknownOption = stabQuery("e.example.org", opt: (version: 0, doBit: false, payload: 1232, options: [(65001, [1, 2])]))
        #expect(key(unknownOption) == nil && !cacheable(unknownOption), "an option this proxy does not know may change the answer")
        let notify = { var b = [UInt8](stabQuery("e.example.org")); b[2] = (b[2] & 0x87) | (4 << 3); return Data(b) }()
        #expect(key(notify) == nil && !cacheable(notify), "only standard queries")
    }

    @Test func signedQueriesAreForwardedAloneAndUnchangedAndNeverAnsweredFromCache() async {
        for sigType: UInt16 in [250, 24] {
            let up = HeldUpstream(1, hold: false, delay: .milliseconds(80))
            let p = DNSFilterPipeline(upstream: up)
            let queries = (0..<8).map { signedQuery("signed.example.org", id: UInt16(100 + $0), sigType: sigType) }
            let replies = await withTaskGroup(of: (UInt16, Data?).self) { g in
                for q in queries { g.addTask { (DNSWire.parse([UInt8](q))!.id, await p.resolve(q)) } }
                return await g.reduce(into: []) { $0.append($1) }
            }
            #expect(up.asked.count == 8, "type \(sigType): each signed query has its own exchange (saw \(up.asked.count))")
            #expect(Set(up.sent) == Set(queries), "each is forwarded byte for byte, signature included")
            for (id, r) in replies { #expect(ReplyView(r)?.p.id == id && answer(r).rcode == 0) }
            _ = await p.resolve(queries[0])
            #expect(up.asked.count == 9, "a signed query is never answered from the cache")
        }
    }

    @Test func ordinaryQueriesStillShareOneExchangeAndTheCache() async {
        let up = HeldUpstream(1, hold: false, delay: .milliseconds(80))
        let p = DNSFilterPipeline(upstream: up)
        _ = await withTaskGroup(of: Void.self) { g in for i in 0..<8 { g.addTask { _ = await p.resolve(stabQuery("o.example.org", id: UInt16(i))) } } }
        _ = await p.resolve(stabQuery("o.example.org", id: 99))
        #expect(up.asked.count == 1)
    }

    @Test func malformedEDNSIsStillRefusedWithFORMERRAndNeverForwarded() async {
        let up = HeldUpstream(1, hold: false)
        let p = DNSFilterPipeline(upstream: up)
        let twoOPT = stabQuery("m.example.org", opt: (version: 0, doBit: false, payload: 1232, options: []), secondOPT: true)
        let trailing = stabQuery("m.example.org", opt: (version: 0, doBit: false, payload: 1232, options: [])) + Data([0xAB])
        for q in [twoOPT, trailing] { #expect(answer(await p.resolve(q)).rcode == 1) }
        #expect(up.asked.isEmpty)
    }
}

// MARK: A45-03: damaged policy persistence

/// One compiled blob per rule text, for the lifetime of one test.
final class BlobMemo: @unchecked Sendable {
    private let lock = NSLock(); private var made: [String: Data] = [:]
    func blob(_ rules: String, _ make: () -> Data) -> Data {
        lock.withLock { if let b = made[rules] { return b }; let b = make(); made[rules] = b; return b }
    }
}

@Suite(.serialized) struct Build46PolicyPersistenceTests {
    func dir() -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("b46-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    func settings(_ enabled: Bool = true, _ mode: BlockMode = .nullAddress) -> Data {
        try! JSONEncoder().encode(FilterSettings.Runtime(enabled: enabled, blockMode: mode, cacheEnabled: true))
    }
    /// Each rule text is compiled once per test. These tests check that the filter published is the one held, saved and restored
    /// (a round trip); a second compilation of the same text records a new creation time (whole seconds), so comparing against a
    /// fresh compilation failed whenever a second boundary fell between the two (about 1 run in 40).
    private let blobs = BlobMemo()
    func blob(_ rules: String) -> Data { blobs.blob(rules) { FilterBlob.encode(compiled(rules)) } }
    func runtime(_ d: URL, writer: (@Sendable (Data, URL) throws -> Void)? = nil) -> ProxyRuntime {
        ProxyRuntime(store: ProxyStore(directory: d, writer: writer), extensionBuild: "t")
    }
    func apply(_ r: ProxyRuntime, _ f: Data, _ s: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in r.applyPolicy(filter: f, runtime: s, version: v) { c.resume(returning: $0) } }
    }
    func applyRuntime(_ r: ProxyRuntime, _ s: Data) async -> String? { await withCheckedContinuation { c in r.applyRuntime(s) { c.resume(returning: $0) } } }
    func applyFilter(_ r: ProxyRuntime, _ f: Data) async -> String? { await withCheckedContinuation { c in r.applyFilter(f) { c.resume(returning: $0) } } }
    func file(_ d: URL, _ n: String) -> Data? { try? Data(contentsOf: d.appendingPathComponent(n)) }
    func damage(_ d: URL, _ n: String) throws {
        var b = try Data(contentsOf: d.appendingPathComponent(n)); b[b.count / 2] ^= 0xFF
        try b.write(to: d.appendingPathComponent(n))
    }
    func held(_ r: ProxyRuntime) async -> (version: UInt64?, digest: String?, rules: Int) {
        let s = await r.statusReport(); return (s.policyVersion, s.policyDigest, s.filterRules)
    }
    let a = "||a.example^", b = "||b.example^", c = "||c.example^"

    @Test func theLiveFilterIsReportedByItsExactDigestBeforeAndAfterARestart() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = runtime(d)
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        #expect(await held(r).digest == PolicyFingerprint.blobDigest(blob(a)))
        #expect(await applyRuntime(r, settings(true, .nxdomain)) == nil)
        #expect(await held(r).digest == PolicyFingerprint.blobDigest(blob(a)), "a settings-only change keeps the filter and its digest")
        let again = runtime(d); again.loadPersisted()
        let h = await held(again)
        #expect(h.digest == PolicyFingerprint.blobDigest(blob(a)) && again.currentPolicyVersion == 2)
    }

    @Test func equalRuleCountsWithDifferentRulesAreDifferentFilters() async {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = runtime(d)
        #expect(await apply(r, blob(b), settings(), 1) == nil)
        let h = await held(r)
        #expect(h.rules == 1 && h.digest != PolicyFingerprint.blobDigest(blob(a)), "one rule each, but not the filter the app recorded")
        let record = AppliedPolicyRecord(fingerprint: "f", filterVersion: 1, rules: 1, rulesPerList: [:], unsupported: 0,
                                         runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true), filterDigest: PolicyFingerprint.blobDigest(blob(a)))
        #expect(!record.stillApplied(fingerprint: "f", extensionVersion: h.version, extensionRules: h.rules, extensionDigest: h.digest, lastIssued: 1))
    }

    @Test func aDamagedLatestFileRefusesAPartialChangeWhileTheFilterRunsAndChangesNothing() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = runtime(d)
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        #expect(await apply(r, blob(b), settings(), 2) == nil)          // latest = B (v2), fallback = A (v1)
        try damage(d, "policy.bin")
        let before = (file(d, "policy.bin"), file(d, "policy.prev.bin"))
        #expect(await applyRuntime(r, settings(false)) == ProxyControl.fullPolicyRequiredReply, "the older fallback's filter (A) is never paired with new settings")
        #expect(await applyFilter(r, blob(c)) == ProxyControl.fullPolicyRequiredReply, "nor are its settings paired with a new filter")
        #expect(file(d, "policy.bin") == before.0 && file(d, "policy.prev.bin") == before.1, "nothing was written")
        let h = await held(r)
        #expect(h.version == 2 && h.digest == PolicyFingerprint.blobDigest(blob(b)), "the policy in force is unchanged")
        #expect(await apply(r, blob(b), settings(false), 3) == nil, "the whole policy repairs it")
        let again = runtime(d); again.loadPersisted()
        let h2 = await held(again)
        #expect(again.currentPolicyVersion == 3 && h2.digest == PolicyFingerprint.blobDigest(blob(b)))
        #expect(ProxyStore.decodePolicy(file(d, "policy.prev.bin")!)?.version == 1, "the damaged file never replaced the good fallback")
    }

    @Test func afterARestartOnTheFallbackAPartialChangeIsStillRefused() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = runtime(d)
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        #expect(await apply(r, blob(b), settings(), 2) == nil)
        try damage(d, "policy.bin")
        let again = runtime(d); again.loadPersisted()
        let h = await held(again)
        #expect(again.currentPolicyVersion == 1 && h.digest == PolicyFingerprint.blobDigest(blob(a)), "the last-known-good generation is restored whole")
        #expect(await applyRuntime(again, settings(false)) == ProxyControl.fullPolicyRequiredReply)
        #expect(again.currentPolicyVersion == 1)
    }

    @Test func withBothFilesDamagedNothingIsServedAsAnEmptyFilterAndPartialChangesAreRefused() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = runtime(d)
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        #expect(await apply(r, blob(b), settings(), 2) == nil)
        try damage(d, "policy.bin"); try damage(d, "policy.prev.bin")
        let before = file(d, "policy.bin")
        let again = runtime(d); again.loadPersisted()
        let h = await held(again)
        #expect(again.currentPolicyVersion == 0 && h.digest == nil)
        #expect(await applyRuntime(again, settings(false)) == ProxyControl.fullPolicyRequiredReply, "an empty filter is never saved as if it were the policy")
        #expect(file(d, "policy.bin") == before)
        #expect(await apply(again, blob(c), settings(), 3) == nil)
        #expect((await held(again)).digest == PolicyFingerprint.blobDigest(blob(c)))
    }

    @Test func anInterruptedWriteLeavesTheLastKnownGoodPolicyInForceAndOnDisk() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let tear = Armed()
        let writer: @Sendable (Data, URL) throws -> Void = { data, url in
            if url.lastPathComponent == "policy.bin", tear.isSet {
                try data.prefix(data.count / 2).write(to: url)                 // a non-atomic write cut off half way
                throw CocoaError(.fileWriteUnknown)
            }
            try data.write(to: url, options: .atomic)
        }
        let r = runtime(d, writer: writer)
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        #expect(await apply(r, blob(b), settings(), 2) == nil)
        tear.arm()
        #expect(await apply(r, blob(c), settings(), 3)?.hasPrefix("Not applied") == true)
        let h = await held(r)
        #expect(r.currentPolicyVersion == 2 && h.digest == PolicyFingerprint.blobDigest(blob(b)))
        let again = runtime(d); again.loadPersisted()
        let h2 = await held(again)
        #expect(again.currentPolicyVersion == 2 && h2.digest == PolicyFingerprint.blobDigest(blob(b)), "the fallback holds the generation that was in force")
    }

    @Test func aFailedWriteChangesNothing() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let fail = Armed()
        let r = runtime(d, writer: { data, url in if fail.isSet { throw CocoaError(.fileWriteOutOfSpace) }; try data.write(to: url, options: .atomic) })
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        let before = file(d, "policy.bin")
        fail.arm()
        #expect(await applyRuntime(r, settings(false))?.hasPrefix("Not applied") == true)
        #expect(await apply(r, blob(b), settings(), 2)?.hasPrefix("Not applied") == true)
        let h = await held(r)
        #expect(file(d, "policy.bin") == before && r.currentPolicyVersion == 1 && h.digest == PolicyFingerprint.blobDigest(blob(a)))
    }

    @Test func theFallbackIsRotatedAtomicallyAndALeftoverFromAnInterruptedRotationIsHarmless() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = runtime(d)
        #expect(await apply(r, blob(a), settings(), 1) == nil)
        try Data("partial".utf8).write(to: d.appendingPathComponent("policy.prev.tmp"))      // a rotation cut off before its rename
        #expect(await apply(r, blob(b), settings(), 2) == nil)
        #expect(!FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.prev.tmp").path))
        #expect(ProxyStore.decodePolicy(file(d, "policy.prev.bin")!)?.version == 1)
        #expect(ProxyStore.decodePolicy(file(d, "policy.bin")!)?.version == 2)
    }

    @Test func aPartialSaveOnTopOfAnotherVersionThanTheOneInForceIsRefused() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let s = ProxyStore(directory: d)
        try s.savePolicy(filter: blob(a), runtime: settings(), version: 5)
        let before = file(d, "policy.bin")
        #expect(throws: ProxyStore.PolicyStoreError.baselineUnavailable) { try s.savePolicy(filter: nil, runtime: settings(false), version: 6, expectedVersion: 4) }
        #expect(file(d, "policy.bin") == before)
        try s.savePolicy(filter: nil, runtime: settings(false), version: 6, expectedVersion: 5)
        #expect(s.loadPolicy()?.filter == blob(a) && s.loadPolicy()?.version == 6)
    }
}

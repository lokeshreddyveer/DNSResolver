import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 6 Batch A: aggregate traffic numbers (latency histograms, answer classes, RCODEs, EDE codes, cache use).

typealias P6Opt = [(UInt16, [UInt8])]

func p6OptRR(_ options: P6Opt, extRcode: UInt8 = 0) -> [UInt8] {
    var rd: [UInt8] = []
    for (c, v) in options { rd += DNSWire.be16(c) + DNSWire.be16(UInt16(v.count)) + v }
    return [0, 0, 41] + DNSWire.be16(1232) + [extRcode, 0, 0, 0] + DNSWire.be16(UInt16(rd.count)) + rd
}
/// An EDNS query (one OPT record, no options).
func p6EDNSQuery(_ name: String, type: UInt16 = 1, id: UInt16 = 0x2468) -> Data {
    stabQuery(name, type: type, id: id, opt: (version: 0, doBit: false, payload: 1232, options: []))
}
/// A reply to `q`: answers owned by the question name, an OPT record with `options` when given.
func p6Reply(_ q: Data, answers: [(UInt16, [UInt8])] = [(1, [192, 0, 2, 1])], options: P6Opt? = nil, rcode: UInt8 = 0,
                       extRcode: UInt8 = 0, ttl: UInt32 = 300, soa: Bool = false) -> Data {
    let qb = [UInt8](q), p = DNSWire.parse(qb)!
    var r = Array(qb[0..<p.questionEnd])
    r[2] = 0x81; r[3] = 0x80 | rcode
    r[6] = 0; r[7] = UInt8(answers.count); r[8] = 0; r[9] = soa ? 1 : 0
    r[10] = 0; r[11] = options == nil ? 0 : 1
    for (t, rd) in answers { r += [0xC0, 0x0C] + DNSWire.be16(t) + [0, 1] + DNSWire.be32(ttl) + DNSWire.be16(UInt16(rd.count)) + rd }
    if soa {                                                    // RFC 2308: the negative answer's TTL comes from its SOA
        let rd = dnsName("ns.example.org") + dnsName("host.example.org") + [UInt32](arrayLiteral: 1, 7200, 900, 86400, 300).flatMap(DNSWire.be32)
        r += dnsName("example.org") + [0, 6, 0, 1] + DNSWire.be32(300) + DNSWire.be16(UInt16(rd.count)) + rd
    }
    if let options { r += p6OptRR(options, extRcode: extRcode) }
    return Data(r)
}
func p6EDE(_ code: UInt16, _ text: String = "") -> (UInt16, [UInt8]) { (15, DNSWire.be16(code) + Array(text.utf8)) }

func p6Pipeline(_ up: any DNSUpstream, rules: String = "", cache: Bool = true) -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: up, upstreamName: "witness")
    p.setPolicy(filter: compiled(rules), runtime: .init(enabled: !rules.isEmpty, blockMode: .nxdomain, cacheEnabled: cache))
    return p
}
extension DNSFilterPipeline {
    var p6Traffic: TrafficSummary { currentEra().traffic! }
}

/// A transport that pads like the shipped ones and answers with `options` in the reply's OPT record: for a query without EDNS the
/// OPT record is the one the transport added, and `QueryPadding.restore` removes it (with its EDE options) before the pipeline sees it.
final class P6PaddedResolver: DNSUpstream, @unchecked Sendable {
    let options: P6Opt, rcode: UInt8, answers: [(UInt16, [UInt8])], soa: Bool
    init(options: P6Opt, rcode: UInt8 = 0, answers: [(UInt16, [UInt8])] = [(1, [192, 0, 2, 7])], soa: Bool = false) {
        self.options = options; self.rcode = rcode; self.answers = answers; self.soa = soa
    }
    func query(_ m: Data) async throws -> Data {
        let (padded, plan) = QueryPadding.pad(m)
        return try QueryPadding.restore(p6Reply(padded, answers: answers, options: options, rcode: rcode, soa: soa), plan)
    }
    func close() async {}
}

/// A resolver that holds each query until the test releases it.
final class P6GatedResolver: DNSUpstream, @unchecked Sendable {
    private let started = AsyncStream<Void>.makeStream(), gate = AsyncStream<Void>.makeStream()
    func query(_ m: Data) async throws -> Data {
        started.continuation.yield()
        for await _ in gate.stream { break }
        return p6Reply(m)
    }
    func waitForQuery() async { for await _ in started.stream { break } }
    func release() { gate.continuation.yield() }
    func close() async {}
}

@Suite struct Phase6LatencyHistogramTests {
    @Test func everyTimeFallsInsideItsSlot() {
        #expect(LatencyHistogram.slot(micros: 0) == 0 && LatencyHistogram.slot(micros: 15) == 0 && LatencyHistogram.slot(micros: 16) == 1)
        #expect(LatencyHistogram.upperBound(slot: 0) == 16 && LatencyHistogram.upperBound(slot: 1) == 20 && LatencyHistogram.upperBound(slot: 4) == 32)
        var us: UInt64 = 1
        while us < 20_000_000 {
            let s = LatencyHistogram.slot(micros: us)
            if s < LatencyHistogram.slots - 1 { #expect(us < LatencyHistogram.upperBound(slot: s), "\(us) µs in slot \(s)") }
            if s > 0 { #expect(us >= LatencyHistogram.upperBound(slot: s - 1), "\(us) µs below slot \(s)") }
            us = us * 21 / 20 + 1
        }
        #expect(LatencyHistogram.slot(micros: .max) == LatencyHistogram.slots - 1, "beyond the range: the last slot, no trap")
        // Slots stay within about a fifth of their lower edge above 16 µs.
        for s in 2..<(LatencyHistogram.slots - 1) {
            let lo = Double(LatencyHistogram.upperBound(slot: s - 1)), hi = Double(LatencyHistogram.upperBound(slot: s))
            #expect(hi / lo <= 1.26, "slot \(s)")
        }
    }

    @Test func percentilesAreBoundedEstimates() {
        var h = LatencyHistogram()
        #expect(h.percentile(0.5) == nil && h.summary.count == 0 && h.summary.maxMicros == nil)
        h.add(.microseconds(1_234))
        #expect(h.percentile(0.5) == 1_234 && h.percentile(0.95) == 1_234, "never more than the longest time seen")
        h = LatencyHistogram()
        for ms in 1...1000 { h.add(.microseconds(ms * 1000)) }             // 1 ms ... 1 s, evenly
        let p50 = Double(h.percentile(0.5)!), p95 = Double(h.percentile(0.95)!)
        #expect(p50 >= 500_000 && p50 <= 500_000 * 1.26, "median estimate \(p50)")
        #expect(p95 >= 950_000 && p95 <= 1_000_000, "p95 estimate \(p95)")
        h.add(.seconds(-1)); h.add(.zero)
        #expect(h.buckets[0] == 2, "negative or zero durations count as the shortest, never trap")
        let s = h.summary
        #expect(s.medianIfMeaningful != nil && s.p95IfMeaningful != nil)
        var few = LatencyHistogram(); for _ in 0..<9 { few.add(.milliseconds(5)) }
        #expect(few.summary.medianIfMeaningful == nil && few.summary.p95IfMeaningful == nil, "too few samples are labelled, not shown as fact")
    }
}

@Suite struct Phase6ResolverSignalTests {
    @Test func everyEDEOptionIsReadAndTheTextNever() throws {
        let q = p6EDNSQuery("x.example.org")
        let r = [UInt8](p6Reply(q, options: [p6EDE(15, "blocked secret.example"), (12, [0, 0]), p6EDE(17), p6EDE(15), p6EDE(70), (15, [9])]))
        let s = ResolverSignals.of(r, try #require(DNSWire.parse(r)))
        #expect(s.edeMask == (1 << 15 | 1 << 17), "two codes; the repeated 15 once")
        #expect(s.edeOther == 2, "an unassigned code (70) and an option too short to hold one")
        #expect(s.saysFiltered && !s.saysProhibited)
    }

    @Test func malformedOptionsNeverTrap() throws {
        let q = p6EDNSQuery("x.example.org")
        var r = [UInt8](p6Reply(q, options: [p6EDE(3)]))
        r[r.count - 3] = 0x40                                            // the option claims more data than the record holds
        if let p = DNSWire.parse(r) { _ = ResolverSignals.of(r, p) }
        let plain = [UInt8](p6Reply(makeQuery("y.example.org")))
        #expect(ResolverSignals.of(plain, try #require(DNSWire.parse(plain))) == ResolverSignals(), "no OPT record: nothing")
    }

    @Test func answerClasses() throws {
        func cls(_ d: Data, _ signals: P6Opt? = nil) throws -> AnswerClass? {
            let r = [UInt8](d), p = try #require(DNSWire.parse(r))
            return AnswerClass.of(r, p, signals: ResolverSignals.of(r, p))
        }
        let a = makeQuery("a.example.org"), aaaa = makeQuery("a.example.org", type: 28), e = p6EDNSQuery("a.example.org")
        #expect(try cls(p6Reply(a)) == .positive)
        #expect(try cls(p6Reply(a, answers: [])) == .nodata)
        #expect(try cls(p6Reply(a, answers: [(5, dnsName("cdn.example.net"))])) == .nodata, "a CNAME with no address of the type asked")
        #expect(try cls(p6Reply(a, answers: [], rcode: 3)) == .nxdomain, "an ordinary NXDOMAIN is an answer, not a block or a failure")
        #expect(try cls(p6Reply(a, answers: [(1, [0, 0, 0, 0])])) == .suspectedBlocked)
        #expect(try cls(p6Reply(aaaa, answers: [(28, [UInt8](repeating: 0, count: 16))])) == .suspectedBlocked)
        #expect(try cls(p6Reply(a, answers: [(1, [0, 0, 0, 0]), (1, [192, 0, 2, 9])])) == .positive, "one real address: not a block")
        #expect(try cls(p6Reply(e, answers: [], options: [p6EDE(15)], rcode: 3)) == .providerFiltered, "EDE Blocked on NXDOMAIN")
        #expect(try cls(p6Reply(e, options: [p6EDE(17)])) == .providerFiltered, "EDE Filtered")
        #expect(try cls(p6Reply(e, options: [p6EDE(3)])) == .positive, "EDE Stale Answer is not a block")
        #expect(try cls(p6Reply(a, answers: [], rcode: 2)) == nil && cls(p6Reply(a, answers: [], rcode: 5)) == nil, "SERVFAIL and REFUSED are not answers")
    }

    @Test func rcodeSlotsHoldExtendedCodesAndNothingOverflows() {
        var t = TrafficDetail()
        for rc in [0, 3, 16, 23, 24, 4095, -1] { t.delivered(nil, rcode: rc, elapsed: .milliseconds(1), fromCache: false) }
        let s = t.summary
        #expect(s.rcodes == ["0": 1, "3": 1, "16": 1, "23": 1, "other": 3])
        var sig = ResolverSignals(); sig.edeMask = 1 << 0 | 1 << 63; sig.edeOther = 255
        t.exchanged(.milliseconds(2), signals: sig); t.exchanged(.milliseconds(2), signals: sig)
        #expect(t.summary.ede == ["0": 2, "63": 2, "other": 510] && t.summary.edeReplies == 2)
    }
}

@Suite struct Phase6PipelineTrafficTests {
    @Test func freshThenCachedAnswersAreTimedAndCountedApart() async throws {
        let up = MockUpstream { p6Reply($0) }
        let p = p6Pipeline(up)
        _ = await p.resolve(makeQuery("www.example.org"))
        _ = await p.resolve(makeQuery("www.example.org", id: 9))
        let t = p.p6Traffic, st = p.currentEra().stats
        #expect(up.calls == 1 && st.cached == 1 && st.allowed == 2)
        #expect(t.upstream.count == 1 && t.cached.count == 1 && t.total.count == 2)
        #expect(t.cacheMisses == 1 && t.positive == 2 && t.rcodes == ["0": 2])
        let o = QueryOutcomes(era: p.currentEra())
        #expect(o.cacheHitRatio == 0.5)
        #expect(t.cached.maxMicros! <= t.total.maxMicros!)
    }

    @Test func nxdomainAndNodataAreAnswersNotFailures() async {
        let up = ScriptedUpstream { name, _, q in name.hasPrefix("gone") ? p6Reply(q, answers: [], rcode: 3) : p6Reply(q, answers: []) }
        let p = p6Pipeline(up)
        _ = await p.resolve(makeQuery("gone.example.org"))
        _ = await p.resolve(makeQuery("empty.example.org"))
        let t = p.p6Traffic, st = p.currentEra().stats
        #expect(t.nxdomain == 1 && t.nodata == 1 && t.positive == 0)
        #expect(st.failed == 0 && st.unsuccessful == 0 && st.allowed == 2)
        #expect(QueryOutcomes(era: p.currentEra()).transportFailures == 0)
    }

    @Test func resolverErrorsAndTransportFailuresAreKeptApart() async {
        let up = ScriptedUpstream { name, _, q in name.hasPrefix("down") ? nil : p6Reply(q, answers: [], rcode: 2) }    // nil: a timeout
        let p = p6Pipeline(up)
        _ = await p.resolve(makeQuery("broken.example.org"))
        _ = await p.resolve(makeQuery("down.example.org"))
        let t = p.p6Traffic, o = QueryOutcomes(era: p.currentEra())
        #expect(t.rcodes == ["2": 1], "the resolver's SERVFAIL counted by RCODE; a local SERVFAIL is not a resolver reply")
        #expect(t.positive + t.nodata + t.nxdomain + t.providerFiltered + t.prohibited + t.suspectedBlocked == 0)
        #expect(o.upstreamServfail == 1 && o.failed == 1 && o.timeouts == 1 && o.transportFailures == 1)
        #expect(t.upstream.count == 1, "only the exchange that returned a reply is timed")
    }

    @Test func localBlockingAndProviderBlockingAreDistinct() async {
        let up = ScriptedUpstream { name, _, q in name.hasPrefix("prov") ? p6Reply(q, answers: [(1, [0, 0, 0, 0])]) : p6Reply(q) }
        let p = p6Pipeline(up, rules: "||ads.example.org^")
        _ = await p.resolve(makeQuery("ads.example.org"))
        _ = await p.resolve(makeQuery("provider-blocked.example.org"))
        let t = p.p6Traffic, st = p.currentEra().stats
        #expect(st.blocked == 1 && t.suspectedBlocked == 1 && t.providerFiltered == 0)
        #expect(t.rcodes == ["0": 1], "a locally blocked lookup never reached a resolver")
    }

    @Test func edeCodesAreCountedForEDNSAndForMacOSFormQueries() async {
        // An EDNS query: the resolver's OPT record reaches the pipeline.
        let p1 = p6Pipeline(P6PaddedResolver(options: [p6EDE(15, "secret.example"), p6EDE(3)]))
        _ = await p1.resolve(p6EDNSQuery("e.example.org"))
        #expect(p1.p6Traffic.ede == ["3": 1, "15": 1] && p1.p6Traffic.edeReplies == 1 && p1.p6Traffic.providerFiltered == 1)
        // A query without EDNS (the macOS form): the OPT record is the transport's own and removed with its EDE options, which are
        // noted first. The app still gets a reply without OPT.
        let p2 = p6Pipeline(P6PaddedResolver(options: [p6EDE(17), (12, [UInt8](repeating: 0, count: 16))]))
        let r = await p2.resolve(makeQuery("m.example.org"))
        #expect(DNSWire.parse([UInt8](r!))?.ednsPresent == false)
        #expect(p2.p6Traffic.ede == ["17": 1] && p2.p6Traffic.providerFiltered == 1)
    }

    @Test func aSharedExchangeIsOneUpstreamSampleAndEveryLookupIsCounted() async {
        let up = MockUpstream { q in Thread.sleep(forTimeInterval: 0.05); return p6Reply(q) }
        let p = p6Pipeline(up, cache: false)
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<8 { g.addTask { _ = await p.resolve(makeQuery("shared.example.org", id: UInt16(i))) } }
        }
        let t = p.p6Traffic
        #expect(up.calls == 1 && t.upstream.count == 1 && t.total.count == 8 && t.positive == 8)
        #expect(t.cacheMisses == 0 && t.cached.count == 0, "with the cache off there are no misses to count")
    }

    @Test func aResolverSwitchStartsNewNumbersAndKeepsTheSession() async {
        let p = p6Pipeline(MockUpstream { p6Reply($0) })
        _ = await p.resolve(makeQuery("a.example.org"))
        p.setUpstream(MockUpstream { p6Reply($0, answers: [], rcode: 3) }, name: "second")
        _ = await p.resolve(makeQuery("b.example.org"))
        _ = await p.resolve(makeQuery("c.example.org"))
        #expect(p.p6Traffic.nxdomain == 2 && p.p6Traffic.positive == 0 && p.p6Traffic.total.count == 2)
        let before = p.eraHistory().last?.traffic
        #expect(before?.positive == 1 && before?.nxdomain == 0 && before?.total.count == 1)
        let session = p.sessionTraffic()
        #expect(session.positive == 1 && session.nxdomain == 2 && session.total.count == 3)
    }

    @Test func aResetClearsTheNumbersAndALookupThatStraddlesItIsNotCounted() async {
        let up = P6GatedResolver()
        let p = p6Pipeline(up)
        let first = Task { await p.resolve(makeQuery("a.example.org")) }
        await up.waitForQuery(); up.release()
        _ = await first.value
        #expect(p.p6Traffic.total.count == 1 && p.p6Traffic.cacheMisses == 1)
        let straddling = Task { await p.resolve(makeQuery("late.example.org")) }
        await up.waitForQuery()                                  // the lookup is counted as started and its exchange is in flight
        p.resetStats()
        up.release()
        _ = await straddling.value
        #expect(p.p6Traffic.total.count == 0 && p.p6Traffic.upstream.count == 0 && p.p6Traffic.cacheMisses == 0 && p.p6Traffic.positive == 0)
        #expect(p.sessionTraffic().total.count == 0 && p.sessionTraffic().upstream.count == 0)
    }

    @Test func concurrentLookupsKeepEveryCountConsistent() async {
        let up = ScriptedUpstream { name, _, q in
            switch name.first {
            case "n": return p6Reply(q, answers: [], rcode: 3)
            case "e": return p6Reply(q, answers: [])
            case "s": return p6Reply(q, answers: [], rcode: 2)
            default: return p6Reply(q)
            }
        }
        let p = p6Pipeline(up, rules: "||blocked.example^")
        let names = (0..<400).map { i in ["n", "e", "s", "p", "blocked.example"][i % 5] + (i % 5 == 4 ? "" : "\(i).example.org") }
        await withTaskGroup(of: Void.self) { g in
            for (i, n) in names.enumerated() { g.addTask { _ = await p.resolve(makeQuery(n, id: UInt16(i))) } }
        }
        let t = p.p6Traffic, st = p.currentEra().stats
        #expect(st.total == 400 && st.accounted == 400)
        #expect(t.positive + t.nodata + t.nxdomain + t.providerFiltered + t.prohibited + t.suspectedBlocked + st.upstreamServfail + st.upstreamRefused == st.allowed + st.upstreamServfail + st.upstreamRefused)
        #expect(t.rcodes.values.reduce(0, +) == st.allowed + st.upstreamServfail + st.upstreamRefused)
        #expect(t.total.count == t.rcodes.values.reduce(0, +))
        #expect(st.cached + t.cacheMisses == 400 - st.blocked, "every lookup that reached the cache was a hit or a miss")
    }
}

@Suite struct Phase6CacheSummaryTests {
    @Test func storedEvictedAndExpiredAreCounted() throws {
        let c = DNSCache(capacity: 16)
        let t0 = ContinuousClock.now
        for i in 0..<16 {
            let q = makeQuery("n\(i).example.org"), p = try #require(DNSWire.parse([UInt8](q)))
            c.store(p, response: [UInt8](p6Reply(q)), ttl: i < 4 ? 1 : 300, now: t0)
        }
        var s = c.summary()
        #expect(s.entries == 16 && s.capacity == 16 && s.stored == 16 && s.evicted == 0 && s.expired == 0)
        // Full: the next store drops the four expired entries and then the least recently used tenth (one entry).
        let q = makeQuery("more.example.org"), p = try #require(DNSWire.parse([UInt8](q)))
        c.store(p, response: [UInt8](p6Reply(q)), ttl: 300, now: t0 + .seconds(5))
        s = c.summary()
        #expect(s.stored == 17 && s.expired == 4 && s.evicted == 0, "expired entries go first; the live ones fit")
        // An expired entry found by a lookup is counted as expired too.
        let q2 = makeQuery("short.example.org"), p2 = try #require(DNSWire.parse([UInt8](q2)))
        c.store(p2, response: [UInt8](p6Reply(q2)), ttl: 1, now: t0)
        _ = c.lookup(p2, id: 1, now: t0 + .seconds(3))
        #expect(c.summary().expired == 5)
    }

    @Test func lruEvictionsAreCounted() throws {
        let c = DNSCache(capacity: 20)
        for i in 0..<21 {
            let q = makeQuery("n\(i).example.org"), p = try #require(DNSWire.parse([UInt8](q)))
            c.store(p, response: [UInt8](p6Reply(q)), ttl: 300)
        }
        let s = c.summary()
        #expect(s.evicted == 2 && s.expired == 0 && s.entries == 19, "a tenth of 20 made room for the 21st")
    }
}

@Suite struct Phase6ReportTests {
    func tempStore() -> ProxyStore { ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("p6a-\(UUID().uuidString)")) }

    @Test func theStatusReportCarriesTheNumbersAndNoNames() async throws {
        let rt = ProxyRuntime(store: tempStore(), extensionBuild: "t")
        rt.pipeline.setUpstream(P6PaddedResolver(options: [p6EDE(15, "leak-me.example.net")]), name: "witness")
        _ = await rt.pipeline.resolve(makeQuery("private-name-7f3a.example.org"))
        _ = await rt.pipeline.resolve(p6EDNSQuery("private-name-7f3a.example.org", type: 28))
        let r = await rt.statusReport()
        #expect(r.outcomes?.traffic?.total.count == 2 && r.session?.traffic?.total.count == 2)
        #expect(r.outcomes?.traffic?.ede["15"] == 2 && r.cache?.capacity == 4096 && r.cache?.stored == 2)
        let json = String(decoding: try JSONEncoder().encode(r), as: UTF8.self)
        #expect(!json.contains("private-name-7f3a") && !json.contains("leak-me"), "no looked-up name and no resolver text in the report")
    }

    @Test func olderReportsStillDecode() throws {
        let old = #"{"total":5,"failed":1,"failedInWarmup":0,"upstreamServfail":0,"failedBy":{"resolver timeout":1}}"#
        let o = try JSONDecoder().decode(QueryOutcomes.self, from: Data(old.utf8))
        #expect(o.traffic == nil && o.cacheHitRatio == nil && o.timeouts == 1 && o.transportFailures == 1)
        let era = #"{"generation":1,"name":"x","started":0,"stats":{"total":0,"allowed":0,"blocked":0,"rewritten":0,"cached":0,"failed":0,"since":0,"filterRules":0,"filteringEnabled":false,"upstream":""}}"#
        #expect(try JSONDecoder().decode(ResolverEra.self, from: Data(era.utf8)).traffic == nil)
    }

    @Test func transportCausesAreClassified() {
        for c in ["resolver timeout", "connection reset", "TLS/QUIC security error", FailureCause.invalidReply, "malformed response", FailureCause.noIPv6Route] {
            #expect(FailureCause.isTransport(c), "\(c)")
        }
        for c in [FailureCause.cancelled, FailureCause.paced, FailureCause.overloaded, FailureCause.routingChanged, FailureCause.noResolver, FailureCause.aliasLoop] {
            #expect(!FailureCause.isTransport(c), "\(c)")
        }
    }
}

@Suite struct Phase6CachedClassTests {
    /// For a query without EDNS the resolver's EDE options leave with the transport's OPT record before the answer is cached. The cache
    /// keeps the codes, so a provider block signalled only by NXDOMAIN + EDE 15 is the same class fresh and from the cache.
    @Test func aCachedProviderBlockIsStillAProviderBlock() async {
        let up = P6PaddedResolver(options: [p6EDE(15)], rcode: 3, answers: [], soa: true)
        let p = p6Pipeline(up)
        _ = await p.resolve(makeQuery("filtered.example.org"))
        _ = await p.resolve(makeQuery("filtered.example.org", id: 77))
        let t = p.p6Traffic
        #expect(p.currentEra().stats.cached == 1)
        #expect(t.providerFiltered == 2 && t.nxdomain == 0, "fresh and cached alike")
        #expect(t.ede == ["15": 1] && t.edeReplies == 1, "EDE codes count resolver replies, not cache hits")
    }
}

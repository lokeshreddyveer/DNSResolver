@testable import DNSDiagnostics
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 6 Batch B: the numbers the Diagnostics Traffic card needs from the engine, and the card's presentation in every state.

private func store() -> ProxyStore { ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("p6b-\(UUID().uuidString)")) }
private func runtime(_ up: any DNSUpstream) -> ProxyRuntime {
    let rt = ProxyRuntime(store: store(), extensionBuild: "t")
    rt.pipeline.setUpstream(up, name: "witness")
    return rt
}
private func present(_ r: ProxyStatusReport?, native: Bool = false, running: Bool = true, link: Bool = false, now: Date = Date()) -> TrafficPresentation {
    TrafficPresentation(.init(nativeEngine: native, proxyRunning: running, linkIssue: link, report: r, now: now))
}
private func row(_ p: TrafficPresentation, _ id: String) -> TrafficPresentation.Row? { p.sections.flatMap(\.rows).first { $0.id == id } }
private func tile(_ p: TrafficPresentation, _ id: String) -> TrafficPresentation.Tile? { p.tiles.first { $0.id == id } }
/// Every string the card would show or speak.
private func allText(_ p: TrafficPresentation) -> String {
    var s = [p.message, p.period, p.breakdown].compactMap { $0 }
    for t in p.tiles { s += [t.title, t.value, t.note ?? "", t.spoken] }
    for sec in p.sections { s += [sec.title, sec.footnote ?? ""]; for r in sec.rows { s += [r.label, r.value, r.note ?? ""] } }
    for e in p.resolvers { s += [e.name, e.period, e.summary] }
    return s.joined(separator: "\n")
}

@Suite struct Phase6BatchBEngineTests {
    @Test func prohibitedIsNotFilteringAndZeroAddressesAreOnlySuspected() throws {
        func cls(_ d: Data) throws -> AnswerClass? {
            let r = [UInt8](d), p = try #require(DNSWire.parse(r))
            return AnswerClass.of(r, p, signals: ResolverSignals.of(r, p))
        }
        let e = p6EDNSQuery("x.example.org")
        #expect(try cls(p6Reply(e, answers: [], options: [p6EDE(18)])) == .prohibited)
        #expect(try cls(p6Reply(e, answers: [], options: [p6EDE(18)], rcode: 3)) == .prohibited, "NXDOMAIN with Prohibited: still not filtering")
        #expect(try cls(p6Reply(e, answers: [], options: [p6EDE(35)], rcode: 3)) == .providerFiltered, "Blocked by Upstream DNS Server")
        #expect(try cls(p6Reply(e, answers: [], options: [p6EDE(18), p6EDE(17)], rcode: 3)) == .providerFiltered, "an explicit filter code decides")
        #expect(try cls(p6Reply(e, answers: [(1, [0, 0, 0, 0])], options: [p6EDE(17)])) == .providerFiltered, "said so, not merely suspected")
        #expect(try cls(p6Reply(e, answers: [(1, [0, 0, 0, 0])])) == .suspectedBlocked)
        #expect(try cls(p6Reply(e, answers: [], options: [p6EDE(18)], rcode: 5)) == nil, "REFUSED is not an answer: RCODE and EDE tables only")
    }

    @Test func exchangesAndSharedLookupsAreCountedApartFromLookups() async {
        let up = MockUpstream { q in Thread.sleep(forTimeInterval: 0.05); return p6Reply(q) }
        let p = p6Pipeline(up, cache: false)
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<8 { g.addTask { _ = await p.resolve(makeQuery("shared.example.org", id: UInt16(i))) } }
        }
        let t = p.p6Traffic
        #expect(up.calls == 1 && t.exchanges == 1 && t.sharedLookups == 7 && t.total.count == 8)
    }

    @Test func failedExchangesCountAsExchangesButAreNotTimed() async {
        let up = ScriptedUpstream { name, _, q in
            if name.hasPrefix("slow") { return nil }                                     // throws a timeout
            if name.hasPrefix("bad") { var r = [UInt8](p6Reply(q)); r[0] ^= 0xFF; return Data(r) }   // another ID: unusable
            return p6Reply(q)
        }
        let p = p6Pipeline(up)
        for n in ["ok.example.org", "slow.example.org", "bad.example.org"] { _ = await p.resolve(makeQuery(n)) }
        _ = await p.resolve(makeQuery("ok.example.org", id: 5))                         // a cache hit sends nothing
        let t = p.p6Traffic
        #expect(t.exchanges == 3 && t.upstream.count == 1 && t.cached.count == 1)
        let o = QueryOutcomes(era: p.currentEra())
        #expect(o.timeouts == 1 && o.failedBy[FailureCause.invalidReply] == 1 && o.transportFailures == 2)
    }

    @Test func outcomesCarryAllowedRewrittenAndTheirOwnStart() async throws {
        let p = p6Pipeline(MockUpstream { p6Reply($0) })
        _ = await p.resolve(makeQuery("a.example.org"))
        _ = await p.resolve(stabQuery("v.example.org", opt: (version: 1, doBit: false, payload: 1232, options: [])))   // BADVERS, answered here
        let era = QueryOutcomes(era: p.currentEra()), session = QueryOutcomes(p.stats())
        #expect(era.allowed == 1 && era.rewritten == 1 && session.allowed == 1 && session.rewritten == 1)
        let before = try #require(era.since)
        try await Task.sleep(for: .milliseconds(20))
        p.resetStats()
        let after = QueryOutcomes(era: p.currentEra())
        #expect(try #require(after.since) > before, "a Reset starts a new collection period")
        #expect(after.total == 0 && after.traffic?.total.count == 0)
        #expect(QueryOutcomes(p.stats()).since.map { $0 > before } == true)
    }

    @Test func theReportSaysWhetherTheCacheIsOn() {
        #expect(p6Pipeline(MockUpstream { p6Reply($0) }, cache: false).cacheSummary().enabled == false)
        #expect(p6Pipeline(MockUpstream { p6Reply($0) }, cache: true).cacheSummary().enabled == true)
    }

    @Test func aSaturatedCacheEvictsAndStaysWithinCapacity() async {
        let up = MockUpstream { p6Reply($0) }
        let p = DNSFilterPipeline(upstream: up, upstreamName: "witness", cache: DNSCache(capacity: 16))
        p.setPolicy(filter: compiled(""), runtime: .init(enabled: false, blockMode: .nxdomain, cacheEnabled: true))
        for i in 0..<40 { _ = await p.resolve(makeQuery("n\(i).example.org")) }
        let c = p.cacheSummary()
        #expect(c.capacity == 16 && c.entries <= 16 && c.stored == 40 && c.evicted > 0 && c.expired == 0)
        #expect(c.evicted + UInt64(c.entries) == c.stored, "everything stored is either still there or was removed for room")
    }

    @Test func anExtensionRestartStartsFromZero() async {
        let st = store()
        let a = ProxyRuntime(store: st, extensionBuild: "t"); a.pipeline.setUpstream(MockUpstream { p6Reply($0) }, name: "witness")
        _ = await a.pipeline.resolve(makeQuery("a.example.org"))
        #expect(await a.statusReport().session?.traffic?.total.count == 1)
        let b = ProxyRuntime(store: st, extensionBuild: "t")                           // a new process: nothing is kept on disk
        let r = await b.statusReport()
        #expect(r.session?.total == 0 && r.session?.traffic?.total.count == 0 && r.cache?.stored == 0)
    }
}

@Suite struct Phase6TrafficPresentationTests {
    func readyReport(_ up: any DNSUpstream = MockUpstream { p6Reply($0) }, lookups: [String] = []) async -> ProxyStatusReport {
        let rt = runtime(up)
        for n in lookups { _ = await rt.pipeline.resolve(makeQuery(n)) }
        return await rt.statusReport()
    }

    @Test func everyUnavailableStateIsNamedAndNativeComesFirst() async {
        let r = await readyReport(lookups: ["a.example.org"])
        #expect(present(r, native: true).availability == .native, "a stale proxy report never describes Native traffic")
        #expect(present(r, native: true).tiles.isEmpty && present(r, native: true).message?.contains("Native") == true)
        #expect(present(r, running: false).availability == .proxyOff)
        #expect(present(r, link: true).availability == .unreachable, "an interrupted control channel shows no stale numbers")
        #expect(present(r, link: true).tiles.isEmpty)
        #expect(present(nil).availability == .waiting)
        var old = r; old.session?.traffic = nil
        #expect(present(old).availability == .unsupported)
        old.session = nil
        #expect(present(old).availability == .unsupported)
        #expect(present(r).availability == .ready && present(r).message == nil)
    }

    @Test func zeroTrafficIsZeroAndMissingSamplesAreSaidSo() async {
        let p = present(await readyReport())
        #expect(tile(p, "traffic.total")?.value == "0" && tile(p, "traffic.failed")?.value == "0")
        #expect(tile(p, "traffic.hitRate")?.value == "—" && tile(p, "traffic.hitRate")?.note == "No cacheable lookups yet")
        #expect(tile(p, "traffic.latency")?.value == "—" && tile(p, "traffic.latency")?.note == "No exchanges yet")
        #expect(row(p, "latency.upstream")?.value == "No samples yet")
        #expect(row(p, "ede.none") != nil && row(p, "rcode.none") != nil)
        #expect(p.period?.hasPrefix("Since ") == true)
    }

    @Test func tooFewSamplesAreNeverShownAsAnEstimate() async {
        let names = (0..<15).map { "n\($0).example.org" }
        let p = present(await readyReport(lookups: Array(names.prefix(5))))
        #expect(tile(p, "traffic.latency")?.value == "—" && tile(p, "traffic.latency")?.note == "Needs 10 exchanges (5 so far)")
        let q = present(await readyReport(lookups: names))
        let v = tile(q, "traffic.latency")?.value ?? ""
        #expect(v.hasPrefix("≈ ") || v == "under 1 ms", "15 exchanges: a median estimate, not \(v)")
        let upstream = row(q, "latency.upstream")?.value ?? ""
        #expect(!upstream.contains("needs 10") && upstream.contains("95th needs 40"), "\(upstream)")
        #expect(q.sections.first { $0.id == "latency" }?.title == "Latency (estimates)")
    }

    @Test func nxdomainAndNodataAreNotFailures() async {
        let up = ScriptedUpstream { name, _, q in name.hasPrefix("gone") ? p6Reply(q, answers: [], rcode: 3) : p6Reply(q, answers: []) }
        let p = present(await readyReport(up, lookups: ["gone.example.org", "empty.example.org"]))
        #expect(tile(p, "traffic.failed")?.value == "0" && row(p, "failures.connection")?.value == "0" && row(p, "failures.timeouts")?.value == "0")
        #expect(row(p, "answers.nxdomain")?.value == "1" && row(p, "answers.nodata")?.value == "1")
    }

    @Test func providerSignalsAreLabelledByWhatTheyProve() async {
        let up = ScriptedUpstream { name, _, q in
            switch name.first {
            case "f": return p6Reply(q, answers: [], options: [p6EDE(17)], rcode: 3)
            case "p": return p6Reply(q, answers: [], options: [p6EDE(18)], rcode: 3)
            default: return p6Reply(q, answers: [(1, [0, 0, 0, 0])])
            }
        }
        let rt = runtime(up)
        for n in ["f.example.org", "p.example.org", "z.example.org"] { _ = await rt.pipeline.resolve(p6EDNSQuery(n)) }
        let p = present(await rt.statusReport())
        #expect(row(p, "answers.filtered")?.value == "1" && row(p, "answers.prohibited")?.value == "1" && row(p, "answers.suspected")?.value == "1")
        #expect(row(p, "answers.suspected")?.note?.contains("not a confirmed block") == true)
        #expect(row(p, "answers.prohibited")?.note?.contains("not a filtering decision") == true)
        #expect(row(p, "ede.17")?.label == "Filtered (17)" && row(p, "ede.17")?.note == "Filtering")
        #expect(row(p, "ede.18")?.label == "Prohibited (18)" && row(p, "ede.18")?.note == "Access refused")
        #expect(p.sections.first { $0.id == "ede" }?.footnote?.contains("not counted again") == true)
        #expect(row(p, "rcode.3")?.label == "NXDOMAIN (3)" && row(p, "rcode.0")?.label == "NOERROR (0)")
    }

    @Test func filteringOffStillShowsTrafficAndSaysFilteringIsOff() async {
        var r = await readyReport(lookups: ["a.example.org"])
        r.filteringEnabled = false
        let p = present(r)
        #expect(p.availability == .ready && tile(p, "traffic.total")?.value == "1")
        #expect(row(p, "lookups.blocked")?.note == "Local filtering is off")
        r.filteringEnabled = true
        #expect(row(present(r), "lookups.blocked")?.note == nil)
    }

    @Test func largeCountsStayShortInTilesAndExactInRows() async {
        var r = await readyReport(lookups: ["a.example.org"])
        r.session?.total = .max; r.session?.failed = 12_345_678
        let p = present(r)
        let t = tile(p, "traffic.total")!
        #expect(t.value.count <= 8, "\(t.value)")
        #expect(t.spoken.contains(UInt64.max.formatted(.number.grouping(.automatic))))
        #expect(row(p, "lookups.total")?.value == UInt64.max.formatted(.number.grouping(.automatic)))
        #expect(tile(p, "traffic.failed")?.value.count ?? 99 <= 8)
    }

    @Test func cacheOffAndCacheFullAreShownAsSuch() async {
        var r = await readyReport(lookups: ["a.example.org"])
        r.cache?.enabled = false
        let p = present(r)
        #expect(tile(p, "traffic.hitRate")?.value == "Off" && row(p, "cache.state")?.value == "Off")
        r.cache = CacheSummary(entries: 4096, capacity: 4096, stored: 9000, evicted: 4904, expired: 0); r.cache?.enabled = true
        let q = present(r)
        #expect(row(q, "cache.entries")?.value == "4,096 of 4,096 (100%)")
        #expect(row(q, "cache.turnover")?.value == "9,000 stored · 4,904 removed for room · 0 expired")
    }

    @Test func resolverSessionsListTheCurrentOneFirst() async {
        let rt = runtime(MockUpstream { p6Reply($0) })
        _ = await rt.pipeline.resolve(makeQuery("a.example.org"))
        rt.pipeline.setUpstream(MockUpstream { p6Reply($0) }, name: "second")
        _ = await rt.pipeline.resolve(makeQuery("b.example.org"))
        _ = await rt.pipeline.resolve(makeQuery("c.example.org"))
        let p = present(await rt.statusReport())
        #expect(p.resolvers.first?.current == true && p.resolvers.first?.name == "second")
        #expect(p.resolvers.first?.summary.hasPrefix("2 lookups") == true)
        #expect(p.resolvers.contains { !$0.current && $0.name == "witness" && $0.summary.hasPrefix("1 lookups") })
    }

    @Test func failureCausesAreGroupedWithoutTheirDetail() {
        #expect(TrafficPresentation.category(of: "resolver timeout") == "Timed out")
        #expect(TrafficPresentation.category(of: "TLS/QUIC security error") == "Encryption or certificate")
        #expect(TrafficPresentation.category(of: "connection reset") == "Connection")
        #expect(TrafficPresentation.category(of: FailureCause.cancelled) == "Stopped here")
        #expect(TrafficPresentation.category(of: FailureCause.invalidReply) == "Unusable reply")
        #expect(TrafficPresentation.edeCategory(nil) == "Other" && TrafficPresentation.edeCategory(35) == "Filtering")
    }

    @Test func noLookedUpNameOrResolverTextReachesTheCard() async {
        let up = P6PaddedResolver(options: [p6EDE(17, "blocked private-7f3a.example.org per policy")], rcode: 3, answers: [], soa: true)
        let rt = runtime(up)
        _ = await rt.pipeline.resolve(makeQuery("private-7f3a.example.org"))
        let text = allText(present(await rt.statusReport()))
        #expect(!text.contains("private-7f3a") && !text.contains("per policy"))
    }

    @Test func thePeriodSaysWhenAndHowLong() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(TrafficPresentation.period(since: start, now: start + 30).hasSuffix("under a minute"))
        #expect(TrafficPresentation.period(since: start, now: start + 2 * 3600 + 13 * 60).hasSuffix("2 h 13 min"))
        #expect(TrafficPresentation.period(since: start, now: start + 3 * 86_400 + 3600).hasSuffix("3 d 1 h"))
        #expect(TrafficPresentation.estimate(400) == "under 1 ms" && TrafficPresentation.estimate(14_336) == "≈ 14 ms")
        #expect(TrafficPresentation.millis(400) == "< 1 ms" && TrafficPresentation.millis(4_500) == "4.5 ms" && TrafficPresentation.millis(14_000) == "14 ms")
    }
}

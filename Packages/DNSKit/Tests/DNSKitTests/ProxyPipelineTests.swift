import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

func dnsName(_ n: String) -> [UInt8] {
    var out: [UInt8] = []
    for l in n.split(separator: ".") { out.append(UInt8(l.utf8.count)); out.append(contentsOf: l.utf8) }
    return out + [0]
}
func makeQuery(_ name: String, type: UInt16 = 1, id: UInt16 = 0x1234) -> Data {
    var b: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    b += dnsName(name); b += [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
    return Data(b)
}
/// Response with optional CNAME chain then an A record; `ttl` applies to all.
func makeResponse(for q: Data, cnames: [String] = [], a: [UInt8]? = [1, 2, 3, 4], ttl: UInt32 = 300, rcode: UInt8 = 0, soaMin: UInt32? = nil) -> Data {
    let qb = [UInt8](q)
    let p = DNSWire.parse(qb)!
    var r = Array(qb[0..<p.questionEnd])
    r[2] = 0x81; r[3] = 0x80 | rcode
    r[10] = 0; r[11] = 0                      // no additional records are written (an EDNS query's ARCOUNT is not copied)
    var answers: [[UInt8]] = []
    func rec(_ type: UInt16, _ rdata: [UInt8], _ ttl: UInt32) -> [UInt8] {
        [0xC0, 0x0C, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1, UInt8(ttl >> 24), UInt8((ttl >> 16) & 0xFF), UInt8((ttl >> 8) & 0xFF), UInt8(ttl & 0xFF),
         UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
    }
    for c in cnames { answers.append(rec(5, dnsName(c), ttl)) }
    if let a, rcode == 0 { answers.append(rec(1, a, ttl)) }
    r[6] = 0; r[7] = UInt8(answers.count)
    var authority: [UInt8] = []
    if let soaMin { authority = rec(6, dnsName("ns.x") + dnsName("h.x") + [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1] + [UInt8(soaMin >> 24), UInt8((soaMin >> 16) & 0xFF), UInt8((soaMin >> 8) & 0xFF), UInt8(soaMin & 0xFF)], 600); r[9] = 1 }
    for x in answers { r += x }
    r += authority
    return Data(r)
}

final class MockUpstream: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var _calls = 0
    var calls: Int { lock.lock(); defer { lock.unlock() }; return _calls }
    private func bump() { lock.lock(); _calls += 1; lock.unlock() }
    var handler: @Sendable (Data) -> Data?
    init(_ h: @escaping @Sendable (Data) -> Data?) { handler = h }
    func query(_ message: Data) async throws -> Data {
        bump()
        guard let r = handler(message) else { throw DNSProxyError.timeout }
        return r
    }
    func close() async {}
}

func compiled(_ text: String) -> CompiledFilter {
    var rules: [FilterRule] = []; var rep = ParseReport()
    RuleParser.parse(text, into: &rules, report: &rep)
    return FilterCompiler.compile(rules).0
}

@Suite struct DNSWireTests {
    @Test func parsesAndSynthesizes() throws {
        let q = makeQuery("Ads.Example.com")
        let p = try #require(DNSWire.parse([UInt8](q)))
        #expect(String(decoding: p.qname, as: UTF8.self) == "ads.example.com")
        let b = DNSWire.blocked(query: [UInt8](q), p, mode: .nullAddress)
        let bp = try #require(DNSWire.parse(b))
        #expect(bp.isResponse && bp.rcode == 0 && bp.answerCount == 1 && bp.id == 0x1234)
        #expect(Array(b.suffix(4)) == [0, 0, 0, 0])
        #expect(DNSWire.parse(DNSWire.blocked(query: [UInt8](q), p, mode: .nxdomain))?.rcode == 3)
    }
    @Test func malformedInputNeverCrashes() {
        #expect(DNSWire.parse([]) == nil)
        #expect(DNSWire.parse([UInt8](repeating: 0xFF, count: 40)) == nil)
        var loop = [UInt8](makeQuery("a.b")); loop[12] = 0xC0; loop[13] = 12          // pointer to itself
        #expect(DNSWire.parse(loop) == nil)
        var trunc = [UInt8](makeResponse(for: makeQuery("a.b"))); trunc.removeLast(3)
        #expect(DNSWire.parse(trunc) == nil)
        var seed: UInt64 = 42
        let base = [UInt8](makeResponse(for: makeQuery("fuzz.example.com"), cnames: ["x.y.z"]))
        for _ in 0..<5000 {
            var m = base
            for _ in 0..<4 { seed = seed &* 6364136223846793005 &+ 1442695040888963407; m[Int(seed >> 33) % m.count] = UInt8(truncatingIfNeeded: seed >> 17) }
            _ = DNSWire.parse(m)     // must return, not trap
        }
    }
    @Test func cacheTTLRules() throws {
        let q = makeQuery("a.example")
        let ok = [UInt8](makeResponse(for: q, ttl: 120)); #expect(DNSWire.cacheTTL(ok, DNSWire.parse(ok)!) == 120)
        let z = [UInt8](makeResponse(for: q, ttl: 0)); #expect(DNSWire.cacheTTL(z, DNSWire.parse(z)!) == nil)
        let nx = [UInt8](makeResponse(for: q, rcode: 3, soaMin: 45)); #expect(DNSWire.cacheTTL(nx, DNSWire.parse(nx)!) == 45)
        let sf = [UInt8](makeResponse(for: q, rcode: 2)); #expect(DNSWire.cacheTTL(sf, DNSWire.parse(sf)!) == nil)
    }
}

@Suite struct PipelineTests {
    func pipeline(_ rules: String, enabled: Bool = true, mode: BlockMode = .nullAddress, up: MockUpstream) -> DNSFilterPipeline {
        let p = DNSFilterPipeline(upstream: up, upstreamName: "mock")
        p.setFilter(compiled(rules))
        p.setRuntime(.init(enabled: enabled, blockMode: mode, cacheEnabled: true))
        return p
    }
    let ok = { @Sendable (q: Data) -> Data? in makeResponse(for: q) }

    @Test func blocksWithoutAskingUpstreamAndCountsIt() async throws {
        let up = MockUpstream(ok)
        let p = pipeline("||ads.example^\n", up: up)
        let r = try #require(await p.resolve(makeQuery("x.ads.example")))
        #expect(Array(r.suffix(4)) == [0, 0, 0, 0])
        #expect(up.calls == 0)
        let r2 = try #require(await p.resolve(makeQuery("good.example")))
        #expect(DNSWire.parse([UInt8](r2))?.answerCount == 1)
        let s = p.stats(); #expect(s.total == 2 && s.blocked == 1 && s.allowed == 1)
    }
    @Test func filteringOffForwardsEverything() async throws {
        let up = MockUpstream(ok)
        let p = pipeline("||ads.example^\n", enabled: false, up: up)
        _ = await p.resolve(makeQuery("ads.example"))
        #expect(up.calls == 1 && p.stats().blocked == 0)
    }
    @Test func allowlistBeatsBlocklist() async {
        let up = MockUpstream(ok)
        let p = pipeline("||example^\n@@||fine.example^\n", up: up)
        _ = await p.resolve(makeQuery("fine.example"))
        #expect(up.calls == 1)
    }
    @Test func cnameChainIsBlocked() async throws {
        let up = MockUpstream { makeResponse(for: $0, cnames: ["edge.tracker.net"]) }
        let p = pipeline("||tracker.net^\n", up: up)
        let r = try #require(await p.resolve(makeQuery("metrics.shop.example")))
        #expect(Array(r.suffix(4)) == [0, 0, 0, 0])
        #expect(p.stats().blocked == 1)
        // An explicit allow for the original name skips the CNAME check.
        let p2 = pipeline("||tracker.net^\n@@||metrics.shop.example^\n", up: up)
        let r2 = try #require(await p2.resolve(makeQuery("metrics.shop.example")))
        #expect(Array(r2.suffix(4)) == [1, 2, 3, 4])
    }
    @Test func cacheServesRepeatsAndFilteringStillAppliesToHits() async throws {
        let up = MockUpstream { makeResponse(for: $0, cnames: ["edge.tracker.net"], ttl: 300) }
        let p = pipeline("", up: up)
        _ = await p.resolve(makeQuery("a.example", id: 1))
        let hit = try #require(await p.resolve(makeQuery("a.example", id: 2)))
        #expect(up.calls == 1 && DNSMessage.id(hit) == 2)
        // New rules apply immediately to cached answers (CNAME), without flushing the cache.
        p.setFilter(compiled("||tracker.net^\n"))
        let blocked = try #require(await p.resolve(makeQuery("a.example", id: 3)))
        #expect(Array(blocked.suffix(4)) == [0, 0, 0, 0] && up.calls == 1)
    }
    @Test func changingResolverClearsCache() async {
        let up = MockUpstream(ok)
        let p = pipeline("", up: up)
        _ = await p.resolve(makeQuery("a.example")); _ = await p.resolve(makeQuery("a.example"))
        #expect(up.calls == 1)
        let up2 = MockUpstream(ok)
        p.setUpstream(up2, name: "other")
        _ = await p.resolve(makeQuery("a.example"))
        #expect(up2.calls == 1)
    }
    @Test func upstreamFailureAndForgedRepliesBecomeServfail() async throws {
        let p = pipeline("", up: MockUpstream { _ in nil })
        let r = try #require(await p.resolve(makeQuery("a.example")))
        #expect(DNSWire.parse([UInt8](r))?.rcode == 2)
        let forged = MockUpstream { _ in makeResponse(for: makeQuery("evil.example", id: 0x1234)) }   // answers another question
        let p2 = pipeline("", up: forged)
        let r2 = try #require(await p2.resolve(makeQuery("a.example")))
        #expect(DNSWire.parse([UInt8](r2))?.rcode == 2)
        #expect(await p2.resolve(Data([1, 2, 3])) == nil)    // garbage is dropped
    }
    @Test func rewriteAnswersLocally() async throws {
        let up = MockUpstream(ok)
        let p = pipeline("||router.home^$dnsrewrite=192.168.1.1\n", up: up)
        let r = try #require(await p.resolve(makeQuery("router.home")))
        #expect(Array(r.suffix(4)) == [192, 168, 1, 1] && up.calls == 0)
    }
    @Test func concurrentLoadIsBoundedAndCorrect() async {
        let up = MockUpstream(ok)
        let p = pipeline("||ads.example^\n", up: up)
        // Every query is answered. Blocked ones never touch the upstream or the gate, so they all succeed; the rest either succeed
        // or are shed with SERVFAIL once the bounded queue is full, and the counters account for each one.
        let results = await withTaskGroup(of: (Bool, Int?).self) { g -> [(Bool, Int?)] in
            for i in 0..<2000 {
                g.addTask {
                    let blocked = i % 2 == 0
                    let r = await p.resolve(makeQuery(blocked ? "ads.example" : "h\(i).example", id: UInt16(i)))
                    return (blocked, r.map { Int($0[3] & 0x0F) })
                }
            }
            var out: [(Bool, Int?)] = []; for await x in g { out.append(x) }; return out
        }
        #expect(results.count == 2000 && results.allSatisfy { $0.1 != nil })
        #expect(results.filter { $0.0 }.allSatisfy { $0.1 != 2 })                 // blocked: never a SERVFAIL
        let s = p.stats()
        #expect(s.total == 2000 && s.blocked == 1000)
        #expect(s.allowed + s.failed == 1000)
        #expect(s.allowed == results.filter { !$0.0 && $0.1 != 2 }.count)
    }
}

@Suite struct EffectivenessGuardTests {
    func run(_ name: String, type: UInt16 = 1, runtime: FilterSettings.Runtime, upstreamCalls: inout Int) async -> DNSWire.Parsed? {
        let up = MockUpstream { makeResponse(for: $0) }
        let p = DNSFilterPipeline(upstream: up, upstreamName: "m")
        p.setFilter(compiled("||ads.example^\n")); p.setRuntime(runtime)
        let r = await p.resolve(makeQuery(name, type: type))
        upstreamCalls = up.calls
        return r.flatMap { DNSWire.parse([UInt8]($0)) }
    }
    @Test func ddrIsAnsweredLocallyEvenWithFilteringOff() async {
        var calls = 0
        let r = await run("_dns.resolver.arpa", type: 64, runtime: .init(enabled: false, blockMode: .nullAddress, cacheEnabled: true), upstreamCalls: &calls)
        #expect(r?.rcode == 0 && r?.answerCount == 0 && calls == 0)     // NODATA: no designated resolver is advertised
    }
    @Test func firefoxCanaryOnlyWhenFilteringAndEnabled() async {
        var c1 = 0, c2 = 0, c3 = 0
        let on = await run("use-application-dns.net", runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true), upstreamCalls: &c1)
        #expect(on?.rcode == 3 && c1 == 0)
        _ = await run("use-application-dns.net", runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true, keepEffective: false), upstreamCalls: &c2)
        #expect(c2 == 1)                                                  // option off: forwarded normally
        _ = await run("use-application-dns.net", runtime: .init(enabled: false, blockMode: .nullAddress, cacheEnabled: true), upstreamCalls: &c3)
        #expect(c3 == 1)                                                  // filtering off: not our business
    }
    @Test func privateRelayFallbackIsOptIn() async {
        var a = 0, b = 0
        let off = await run("mask.icloud.com", runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true), upstreamCalls: &a)
        #expect(off?.rcode == 0 && a == 1)
        let on = await run("mask-h2.icloud.com", runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true, privateRelayFallback: true), upstreamCalls: &b)
        #expect(on?.rcode == 3 && b == 0)
    }
    @Test func unrelatedNamesAreNeverIntercepted() async {
        let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true, privateRelayFallback: true)
        for name in ["_dns.resolver.arpa.example.com", "x.use-application-dns.net", "use-application-dns.net.example.org",
                     "icloud.com", "mask.icloud.com.example", "example.arpa", "_dns.example.com"] {
            var calls = 0
            let r = await run(name, type: 64, runtime: rt, upstreamCalls: &calls)
            #expect(calls == 1 && r?.rcode == 0, "\(name) must reach the upstream untouched")
        }
        // resolver.arpa itself is never forwarded (RFC 9462 §6.1) and gets NODATA, like every name under it (§4, §6.4).
        var calls = 0
        let r = await run("resolver.arpa", type: 64, runtime: rt, upstreamCalls: &calls)
        #expect(calls == 0 && r?.rcode == 0 && r?.answerCount == 0)
    }
    @Test func oldRuntimeJSONStillDecodes() throws {
        let old = Data(#"{"enabled":true,"blockMode":"nxdomain","cacheEnabled":true}"#.utf8)
        let r = try JSONDecoder().decode(FilterSettings.Runtime.self, from: old)
        #expect(r.keepEffective && !r.privateRelayFallback)
    }
}

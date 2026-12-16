import CryptoKit
import DNSFilterCore
import Foundation
import Testing
@testable import DNSCore
@testable import DNSProxyCore

// Stabilization batch of 2026-12-13 (owner decision on R1–R5). Each suite states the defect it reproduces and the standard or
// advisory that defines the expected behaviour. Research record: Documentation/Testing/research-2026-12-13-r1-r5.md.

/// Builds a query with explicit header flags and an optional OPT record (version, DO, payload size, options).
func stabQuery(_ name: String, type: UInt16 = 1, id: UInt16 = 0x4242, flags: UInt16 = 0x0100,
               opt: (version: UInt8, doBit: Bool, payload: UInt16, options: [(UInt16, [UInt8])])? = nil, secondOPT: Bool = false) -> Data {
    var b: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), UInt8(flags >> 8), UInt8(flags & 0xFF), 0, 1, 0, 0, 0, 0, 0, 0]
    b += dnsName(name) + [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
    func optRecord(_ o: (version: UInt8, doBit: Bool, payload: UInt16, options: [(UInt16, [UInt8])])) -> [UInt8] {
        var rd: [UInt8] = []
        for (c, v) in o.options { rd += [UInt8(c >> 8), UInt8(c & 0xFF), UInt8(v.count >> 8), UInt8(v.count & 0xFF)] + v }
        return [0, 0, 41, UInt8(o.payload >> 8), UInt8(o.payload & 0xFF), 0, o.version, o.doBit ? 0x80 : 0, 0, UInt8(rd.count >> 8), UInt8(rd.count & 0xFF)] + rd
    }
    if let o = opt {
        b[11] = secondOPT ? 2 : 1
        b += optRecord(o)
        if secondOPT { b += optRecord(o) }
    }
    return Data(b)
}

/// Decoded view of a reply for the assertions below.
struct ReplyView {
    let bytes: [UInt8]
    let p: DNSWire.Parsed
    init?(_ d: Data?) { guard let d, let p = DNSWire.parse([UInt8](d)) else { return nil }; self.bytes = [UInt8](d); self.p = p }
    var rcode: Int { p.rcode }
    var fullRcode: Int { p.fullRcode }
    var aa: Bool { p.flags & 0x0400 != 0 }
    var ad: Bool { p.flags & 0x0020 != 0 }
    var cd: Bool { p.flags & 0x0010 != 0 }
    var answers: [DNSWire.Record] { p.records.filter { $0.section == 0 } }
    var authority: [DNSWire.Record] { p.records.filter { $0.section == 1 } }
    var opts: [DNSWire.Record] { p.records.filter { $0.type == 41 } }
    /// The SOA in the authority section: owner, MNAME, RNAME, record TTL and MINIMUM.
    var soa: (owner: String, mname: String, rname: String, ttl: UInt32, minimum: UInt32)? {
        guard let s = authority.first(where: { $0.type == 6 }) else { return nil }
        return soaFields(s)
    }
    func soaFields(_ s: DNSWire.Record) -> (owner: String, mname: String, rname: String, ttl: UInt32, minimum: UInt32)? {
        guard let (owner, _) = DNSWire.name(bytes, at: s.nameOffset), let (m, a) = DNSWire.name(bytes, at: s.rdataOffset),
              let (r, c) = DNSWire.name(bytes, at: a), let minimum = DNSWire.u32(bytes, c + 16) else { return nil }
        return (String(decoding: owner, as: UTF8.self), String(decoding: m, as: UTF8.self), String(decoding: r, as: UTF8.self), s.ttl, minimum)
    }
    /// OPT fields: UDP size, EDNS version, DO, and the option codes it carries.
    var optInfo: (payload: Int, version: UInt8, doBit: Bool, codes: [UInt16])? {
        guard let o = opts.first, let size = DNSWire.u16(bytes, o.ttlOffset - 2) else { return nil }
        return (size, p.ednsVersion, p.dnssecOK, p.ednsOptionCodes)
    }
    /// The Extended DNS Error info code (RFC 8914 option 15), if present.
    var ede: UInt16? {
        guard let o = opts.first else { return nil }
        var i = o.rdataOffset; let end = o.rdataOffset + o.rdataLength
        while i + 4 <= end, let code = DNSWire.u16(bytes, i), let len = DNSWire.u16(bytes, i + 2) {
            if code == 15, len >= 2, let info = DNSWire.u16(bytes, i + 4) { return UInt16(info) }
            i += 4 + len
        }
        return nil
    }
    var minimumTTL: UInt32? { p.records.filter { $0.type != 41 }.map(\.ttl).min() }
}

// MARK: R2: standards-compliant locally generated responses

@Suite struct NegativeResponseTests {
    typealias Rec = PrivateDomainTests.Recording
    let filtering = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)

    @Test func everyNameAndTypeUnderResolverArpaIsNoDataNeverNXDomainNeverForwarded() async throws {
        // RFC 9462 §4 (no Designated Resolvers: NODATA for the resolver.arpa zone), §6.1 (forwarders do not forward it) and
        // §6.4 (NODATA for any type of any name under resolver.arpa).
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        for (n, t) in [("resolver.arpa", UInt16(64)), ("resolver.arpa", 1), ("x.resolver.arpa", 1), ("_dns.resolver.arpa", 64),
                       ("a.b.RESOLVER.ARPA", 28), ("resolver.arpa", 6)] {
            let r = try #require(ReplyView(await p.resolve(stabQuery(n, type: t))))
            #expect(r.rcode == 0 && r.answers.isEmpty, "\(n)/\(t): NODATA, got rcode \(r.rcode) with \(r.answers.count) answers")
            #expect(r.soa?.owner == "resolver.arpa", "\(n)/\(t): the negative answer carries the zone's SOA (RFC 2308 §3)")
        }
        #expect(main.asked.isEmpty)
    }

    @Test func locallyServedZonesAnswerAuthoritativelyWithTheZoneSOA() async throws {
        // RFC 6303 §3/§4: NXDOMAIN below the apex, NODATA (or the SOA) at the apex, AA set, SOA "@ nobody.invalid." with the
        // record TTL equal to MINIMUM (RFC 2308 §5). A short TTL, because forwarders the owner configures can change the answer.
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let below = try #require(ReplyView(await p.resolve(stabQuery("nas.home.arpa"))))
        #expect(below.rcode == 3 && below.aa)
        let s = try #require(below.soa)
        #expect(s.owner == "home.arpa" && s.mname == "home.arpa" && s.rname == "nobody.invalid")
        #expect(s.ttl == s.minimum && s.ttl <= 60)
        let apex = try #require(ReplyView(await p.resolve(stabQuery("home.arpa", type: 1))))
        #expect(apex.rcode == 0 && apex.answers.isEmpty && apex.aa && apex.soa?.owner == "home.arpa", "the apex exists: NODATA, not NXDOMAIN")
        let soa = try #require(ReplyView(await p.resolve(stabQuery("home.arpa", type: 6))))
        #expect(soa.rcode == 0 && soa.answers.count == 1 && soa.answers.first?.type == 6, "an SOA query at the apex gets the SOA")
        let rev = try #require(ReplyView(await p.resolve(stabQuery("4.3.2.10.in-addr.arpa", type: 12))))
        #expect(rev.rcode == 3 && rev.soa?.owner == "10.in-addr.arpa")
        #expect(main.asked.isEmpty)
    }

    @Test func blockedAnswersCarryAnSOAAShortTTLAndTheFilteredCode() async throws {
        // RFC 2308: a negative answer without an SOA is not cacheable, so clients re-ask at once; RFC 8914 §4.18: EDE 17 Filtered
        // ("you requested that we filter domains like this one").
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        p.setPolicy(filter: compiled("||ads.example^"), runtime: filtering)
        let opt = (version: UInt8(0), doBit: false, payload: UInt16(4096), options: [(UInt16, [UInt8])]())
        let nx = try #require(ReplyView(await p.resolve(stabQuery("ads.example", opt: opt))))
        #expect(nx.rcode == 3 && nx.soa?.owner == "ads.example" && nx.soa!.ttl <= 10 && nx.soa!.minimum <= 10)
        #expect(nx.ede == 17 && !nx.aa)
        p.setPolicy(filter: compiled("||ads.example^"), runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        let null = try #require(ReplyView(await p.resolve(stabQuery("ads.example"))))
        #expect(null.rcode == 0 && null.answers.count == 1 && (null.minimumTTL ?? 999) <= 10)
        let txt = try #require(ReplyView(await p.resolve(stabQuery("ads.example", type: 16))))
        #expect(txt.rcode == 0 && txt.answers.isEmpty && txt.soa != nil, "NODATA for other types carries the SOA too")
        p.setPolicy(filter: compiled("||ads.example^"), runtime: .init(enabled: true, blockMode: .refused, cacheEnabled: true))
        let refused = try #require(ReplyView(await p.resolve(stabQuery("ads.example", opt: opt))))
        #expect(refused.rcode == 5 && refused.soa == nil && refused.ede == 17)
        #expect(main.asked.isEmpty)
    }

    @Test func aTemporaryAllowlistExceptionTakesEffectOnTheNextQuery() async throws {
        let main = Rec(7); let p = DNSFilterPipeline(upstream: main)
        p.setPolicy(filter: compiled("||ads.example^"), runtime: filtering)
        let blocked = try #require(ReplyView(await p.resolve(stabQuery("ads.example"))))
        #expect(blocked.rcode == 3 && (blocked.soa?.minimum ?? 999) <= 10, "clients may keep the block for at most a few seconds")
        p.setPolicy(filter: compiled("||ads.example^\n@@||ads.example^"), runtime: filtering)
        let allowed = try #require(ReplyView(await p.resolve(stabQuery("ads.example"))))
        #expect(allowed.rcode == 0 && allowed.answers.count == 1 && main.asked == ["ads.example"], "nothing in the proxy keeps the old block")
    }

    @Test func theOPTRecordIsBuiltNotEchoed() async throws {
        // RFC 6891 §6.1.1/§7: an OPT only when the query had one; ours carries our payload size, version 0, DO copied (RFC 3225),
        // and none of the client's options (cookie, padding, unknown codes).
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        p.setPolicy(filter: compiled("||ads.example^"), runtime: filtering)
        let opt = (version: UInt8(0), doBit: true, payload: UInt16(4096), options: [(UInt16(10), [UInt8](repeating: 7, count: 8)), (UInt16(65001), [1, 2, 3])])
        let r = try #require(ReplyView(await p.resolve(stabQuery("ads.example", opt: opt))))
        let o = try #require(r.optInfo)
        #expect(r.opts.count == 1 && o.payload == 1232 && o.version == 0 && o.doBit)
        #expect(o.codes == [15], "only our own Extended DNS Error, never the client's options")
        let plain = try #require(ReplyView(await p.resolve(stabQuery("ads.example"))))
        #expect(plain.opts.isEmpty, "no OPT in the query, none in the reply")
    }

    @Test func anUnsupportedEDNSVersionGetsBADVERSLocally() async throws {
        // RFC 6891 §6.1.3: BADVERS (16) = extended RCODE 1 with header RCODE 0, and the OPT names the version we do support.
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let r = try #require(ReplyView(await p.resolve(stabQuery("www.example.org", opt: (version: 1, doBit: false, payload: 1232, options: [])))))
        #expect(r.rcode == 0 && r.fullRcode == 16 && r.optInfo?.version == 0 && r.answers.isEmpty)
        #expect(main.asked.isEmpty)
    }

    @Test func aFormatErrorCausedByOPTIncludesAnOPT() async throws {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let r = try #require(ReplyView(await p.resolve(stabQuery("www.example.org", opt: (version: 0, doBit: false, payload: 1232, options: []), secondOPT: true))))
        #expect(r.rcode == 1 && r.opts.count == 1, "RFC 6891 §7: FORMERR for OPT problems MUST include an OPT")
        #expect(main.asked.isEmpty)
    }

    @Test func synthesizedRepliesClearADAndCopyCD() async throws {
        // RFC 4035 §3.2.3 / RFC 6840 §5.8: AD only for data that was authenticated; RFC 4035 §3.2.2: CD is copied.
        let p = DNSFilterPipeline(upstream: Rec(1))
        p.setPolicy(filter: compiled("||ads.example^"), runtime: filtering)
        for name in ["ads.example", "nas.home.arpa", "resolver.arpa", "localhost"] {
            let r = try #require(ReplyView(await p.resolve(stabQuery(name, flags: 0x0130))))      // RD + AD + CD
            #expect(!r.ad && r.cd, "\(name)")
        }
    }

    @Test func aPrivateDomainWithoutAForwarderIsRefusedVisiblyNeverNXDomain() async throws {
        // RFC 1035 §4.1.1 REFUSED ("for policy reasons") with RFC 8914 EDE 18 Prohibited ("local policy").
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        p.setDiscoveredPrivateDomains(["corp.example"])
        let r = try #require(ReplyView(await p.resolve(stabQuery("wiki.corp.example", opt: (version: 0, doBit: false, payload: 1232, options: [])))))
        #expect(r.rcode == 5 && r.ede == 18 && r.soa == nil)
        #expect(main.asked.isEmpty)
    }

    @Test func aPublicAnswerAliasingIntoAPrivateDomainIsRefusedNotServfail() async throws {
        final class Aliasing: DNSUpstream, @unchecked Sendable {
            func query(_ m: Data) async throws -> Data {
                var r = [UInt8](makeResponse(for: m, cnames: ["intranet.corp.example"], a: [10, 1, 2, 3], ttl: 300))
                r[10] = 0; r[11] = 0           // the helper copies the query's ARCOUNT; this reply carries no OPT
                return Data(r)
            }
            func close() async {}
        }
        let p = DNSFilterPipeline(upstream: Aliasing())
        p.setDiscoveredPrivateDomains(["corp.example"])
        let r = try #require(ReplyView(await p.resolve(stabQuery("alias.example.org", opt: (version: 0, doBit: false, payload: 1232, options: [])))))
        #expect(r.rcode == 5 && r.ede == 18)
    }

    @Test func aFailureServedFromTheFailureCacheSaysSo() async throws {
        // RFC 8914 §4.14: EDE 13 Cached Error for a SERVFAIL returned from the failure cache (RFC 9520 §3.2).
        let dead = Rec(1, works: false); let p = DNSFilterPipeline(upstream: dead)
        let opt = (version: UInt8(0), doBit: false, payload: UInt16(1232), options: [(UInt16, [UInt8])]())
        let first = try #require(ReplyView(await p.resolve(stabQuery("down.example.org", opt: opt))))
        #expect(first.rcode == 2 && first.ede != 13)
        let second = try #require(ReplyView(await p.resolve(stabQuery("down.example.org", opt: opt))))
        #expect(second.rcode == 2 && second.ede == 13 && dead.asked.count == 1)
    }

    @Test func aFailureOnThePublicRouteDoesNotRefuseANameThatNowHasAForwarder() async throws {
        let dead = Rec(1, works: false), corp = Rec(9)
        let p = DNSFilterPipeline(upstream: dead)
        _ = await p.resolve(stabQuery("wiki.corp.example"))
        p.setForwarders([("corp.example", corp, "Corp DoH")])
        let r = try #require(ReplyView(await p.resolve(stabQuery("wiki.corp.example"))))
        #expect(r.rcode == 0 && corp.asked == ["wiki.corp.example"], "the failure was remembered for another route")
    }
}

// MARK: R3: reserved namespaces (IANA Locally-Served Zones and Special-Use Domain Names registries)

@Suite struct ReservedNamespaceTests {
    typealias Rec = PrivateDomainTests.Recording
    static let zeros31 = Array(repeating: "0", count: 31).joined(separator: ".")

    @Test(arguments: [
        "1.2.0.192.in-addr.arpa", "5.100.51.198.in-addr.arpa", "9.113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",   // RFC 6303 §4.2-4.3
        "1.\(zeros31).ip6.arpa", "0.\(zeros31).ip6.arpa",                                                                    // ::1 and :: (RFC 6303 §4.4-4.5)
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",                                          // 2001:db8::/32 (RFC 6303 §4.6)
        "foo.service.arpa", "service.arpa", "_srp._udp.default.service.arpa",                                                  // RFC 9665 §8.4
        "NAS.HOME.ARPA", "4.3.2.1.10.IN-ADDR.ARPA", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.E.F.IP6.ARPA",
        "x.16.172.in-addr.arpa", "x.31.172.in-addr.arpa", "1.1.64.100.in-addr.arpa", "1.1.127.100.in-addr.arpa",
        "1.0.0.127.in-addr.arpa", "a.b.onion", "printer.local", "x.test", "x.invalid",
    ])
    func reservedNamesAreAnsweredLocally(_ name: String) async {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let r = ReplyView(await p.resolve(stabQuery(name, type: name.hasSuffix(".arpa") || name.hasSuffix(".ARPA") ? 12 : 1)))
        #expect(r != nil && main.asked.isEmpty, "\(name) must not reach the public resolver")
        #expect(r?.rcode == 3 || r?.rcode == 0)
    }

    @Test(arguments: [
        "1.1.1.11.in-addr.arpa", "1.15.172.in-addr.arpa", "1.32.172.in-addr.arpa", "1.1.63.100.in-addr.arpa", "1.1.128.100.in-addr.arpa",
        "1.1.0.192.in-addr.arpa", "1.101.51.198.in-addr.arpa", "1.254.255.255.in-addr.arpa", "8.b.d.0.1.0.0.3.ip6.arpa",
        "1.c.e.f.ip6.arpa", "2.\(zeros31).ip6.arpa", "localhost.example.com", "service.arpa.example.com", "myservice.arpa",
        "notlocal", "x.notlocal", "home.arpa.example.net", "ipv4only.arpa", "170.0.0.192.in-addr.arpa", "name.alt", "www.example.com",
    ])
    func adjacentPublicNamesAreForwarded(_ name: String) async {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        _ = await p.resolve(stabQuery(name, type: name.hasSuffix(".arpa") ? 12 : 1))
        #expect(main.asked == [name.lowercased()], "\(name) is ordinary public data")
    }

    @Test func aSingleLabelContainingADotIsNotUnderTheZoneItSpells() async {
        // The wire label "a.local" is one label (escaped "a\.local"); it is not a name under "local" or under a forwarded domain.
        let main = Rec(1), corp = Rec(9); let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("corp.example", corp, "Corp DoH")])
        for labels in [["a.local"], ["x.corp", "example"]] {
            var b: [UInt8] = [0x11, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
            for l in labels { b.append(UInt8(l.utf8.count)); b += l.utf8 }
            b += [0, 0, 1, 0, 1]
            _ = await p.resolve(Data(b))
        }
        #expect(main.asked.count == 2 && corp.asked.isEmpty, "label boundaries are whole wire labels, asked: \(main.asked) / \(corp.asked)")
    }

    @Test func theServiceArpaDSQueryIsAnsweredPubliclyAndNothingElseIs() async {
        // RFC 9665 §8.4 item 2: MUST NOT be forwarded, except the DS query, which MUST get the correct answer.
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        _ = await p.resolve(stabQuery("service.arpa", type: 43, opt: (version: 0, doBit: true, payload: 1232, options: [])))
        _ = await p.resolve(stabQuery("service.arpa", type: 2))
        _ = await p.resolve(stabQuery("default.service.arpa", type: 43))
        #expect(main.asked == ["service.arpa"])
    }

    @Test func aConfiguredEncryptedForwarderStillTakesPrecedenceOverALocallyServedZone() async {
        let main = Rec(1), lan = Rec(5); let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("168.192.in-addr.arpa", lan, "LAN DoT"), ("home.arpa", lan, "LAN DoT")])
        _ = await p.resolve(stabQuery("5.1.168.192.in-addr.arpa", type: 12))
        _ = await p.resolve(stabQuery("nas.home.arpa"))
        #expect(lan.asked == ["5.1.168.192.in-addr.arpa", "nas.home.arpa"] && main.asked.isEmpty)
    }

    @Test func localhostAndResolverArpaAreNeverForwardedEvenToAForwarder() async {
        let main = Rec(1), fwd = Rec(5); let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("localhost", fwd, "X"), ("resolver.arpa", fwd, "X")])
        let lo = ReplyView(await p.resolve(stabQuery("app.localhost")))
        _ = await p.resolve(stabQuery("_dns.resolver.arpa", type: 64))
        #expect(lo?.answers.count == 1 && fwd.asked.isEmpty && main.asked.isEmpty, "RFC 6761 §6.3 and RFC 9462 §6.1")
    }

    @Test func malformedQuestionsReachNoResolver() async {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let bad: [[UInt8]] = [
            [0x11, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 5, 0x6C, 0x6F],                         // truncated label
            [0x11, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1],                  // self-pointing name
            [0x11, 0x22, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 64] + [UInt8](repeating: 0x61, count: 64) + [0, 0, 1, 0, 1],    // 64-byte label
        ]
        for b in bad { _ = await p.resolve(Data(b)) }
        #expect(main.asked.isEmpty)
    }
}

// MARK: R1: DNSCrypt client keys rotate across network changes; certificates are kept

@Suite("DNSCrypt key rotation (dormant transport)")
struct DNSCryptKeyRotationTests {
    @Test func aNetworkChangeReplacesTheClientKeyAndKeepsTheVerifiedCertificate() async throws {
        // draft-denis-dprive-dnscrypt §"Client key pair": clients that change networks SHOULD replace their keys. The resolver keeps
        // its keys for every valid certificate, so the certificate is reused: no new (unencrypted) certificate query is made.
        let server = MockDNSCryptServer()
        defer { server.stop() }
        var c = DNSProxyConfiguration(displayName: "mock", serverName: "2.dnscrypt-cert.mock.example", addresses: ["127.0.0.1"], port: server.udp.port, transport: .dnscrypt)
        c.publicKey = server.providerKeyHex
        let client = DNSCryptClient(config: c)
        _ = try await client.query(DNSWireHelper.query("a.example"))
        _ = try await client.query(DNSWireHelper.query("b.example"))
        #expect(server.clientKeys.count == 1, "one key per network")
        await client.networkPathChanged()
        _ = try await client.query(DNSWireHelper.query("c.example"))
        #expect(server.clientKeys.count == 2, "a new network uses a new client key")
        #expect(server.certificateRequests == 1, "the verified certificate is kept: no extra unencrypted certificate fetch")
        await client.close()
        _ = try await client.query(DNSWireHelper.query("d.example"))
        #expect(server.clientKeys.count == 3 && server.certificateRequests == 2, "close() forgets both")
    }

    @Test func theProductionGateStillRefusesDNSCrypt() {
        #expect(!StrictPolicy.allows(.dnscrypt), "certificate discovery is an unencrypted query; the transport stays unavailable")
    }
}

// MARK: R5: concurrent identical queries share one upstream exchange

@Suite struct QueryCoalescingTests {
    final class Slow: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var n = 0; private var ids: [UInt16] = []
        let delay: Duration; let reply: @Sendable (Data) -> Data?
        init(delay: Duration = .milliseconds(80), reply: @escaping @Sendable (Data) -> Data? = { makeResponse(for: $0, a: [10, 0, 0, 1], ttl: 60) }) {
            self.delay = delay; self.reply = reply
        }
        var calls: Int { lock.withLock { n } }
        func query(_ m: Data) async throws -> Data {
            lock.withLock { n += 1 }
            try await Task.sleep(for: delay)
            guard let r = reply(m) else { throw DNSProxyError.timeout }
            return r
        }
        func close() async {}
    }

    @Test func fiftyIdenticalConcurrentQueriesCauseOneUpstreamExchange() async {
        let up = Slow(); let p = DNSFilterPipeline(upstream: up, cache: DNSCache())
        p.setRuntime(.init(enabled: false, blockMode: .nullAddress, cacheEnabled: false))
        let replies = await withTaskGroup(of: (UInt16, Data?).self) { g in
            for i in 0..<50 { let id = UInt16(1000 + i); g.addTask { (id, await p.resolve(stabQuery("same.example.org", id: id))) } }
            return await g.reduce(into: []) { $0.append($1) }
        }
        #expect(up.calls == 1, "saw \(up.calls) upstream exchanges for one question")
        for (id, r) in replies {
            let v = ReplyView(r)
            #expect(v?.p.id == id && v?.rcode == 0 && v?.answers.count == 1, "each client gets its own transaction ID")
        }
    }
}

// MARK: R5 safety

@Suite struct QueryCoalescingSafetyTests {
    typealias Slow = QueryCoalescingTests.Slow
    func burst(_ p: DNSFilterPipeline, _ n: Int, _ make: @escaping @Sendable (Int) -> Data) async -> [ReplyView?] {
        await withTaskGroup(of: ReplyView?.self) { g in
            for i in 0..<n { g.addTask { ReplyView(await p.resolve(make(i))) } }
            return await g.reduce(into: []) { $0.append($1) }
        }
    }
    func noCache(_ p: DNSFilterPipeline) { p.setRuntime(.init(enabled: false, blockMode: .nullAddress, cacheEnabled: false)) }

    @Test func aMalformedReplyIsAFailureForEveryWaiterAndIsNeverCachedOrRepaired() async {
        // GHSA-4qjf-2hgm-92q6: a reply with an empty question must not be repaired and shared. Here it fails for all.
        let up = Slow(reply: { q in var r = [UInt8](makeResponse(for: q)); r[5] = 0; return Data(r) })      // QDCOUNT 0
        let p = DNSFilterPipeline(upstream: up)
        let rs = await burst(p, 20) { stabQuery("bad.example.org", id: UInt16($0)) }
        #expect(up.calls == 1 && rs.allSatisfy { $0?.rcode == 2 }, "every waiter gets SERVFAIL from the one invalid exchange")
        let again = ReplyView(await p.resolve(stabQuery("bad.example.org")))
        #expect(again?.rcode == 2 && again?.answers.isEmpty == true && up.calls == 1, "nothing was cached; the failure is remembered briefly")
    }

    @Test func differentFlagsEDNSOrLetterCaseNeverShareAnExchange() async {
        let up = Slow(); let p = DNSFilterPipeline(upstream: up); noCache(p)
        let variants: [Data] = [
            stabQuery("v.example.org"), stabQuery("v.example.org", flags: 0x0110),                          // CD
            stabQuery("v.example.org", flags: 0x0000),                                                       // RD clear
            stabQuery("v.example.org", opt: (version: 0, doBit: true, payload: 1232, options: [])),         // DO
            stabQuery("v.example.org", opt: (version: 0, doBit: false, payload: 1232, options: [(8, [0, 1, 24, 0, 192, 0, 2])])),   // ECS
            stabQuery("V.Example.org"), stabQuery("v.example.org", type: 28),
        ]
        _ = await withTaskGroup(of: Void.self) { g in for v in variants { g.addTask { _ = await p.resolve(v) } } }
        #expect(up.calls == variants.count, "only equivalent requests merge: saw \(up.calls) exchanges for \(variants.count) variants")
    }

    @Test func paddingAloneDoesNotPreventSharing() async {
        let up = Slow(); let p = DNSFilterPipeline(upstream: up); noCache(p)
        _ = await burst(p, 6) { i in stabQuery("pad.example.org", id: UInt16(i), opt: (version: 0, doBit: false, payload: 1232, options: [(12, [UInt8](repeating: 0, count: i))])) }
        #expect(up.calls == 1)
    }

    @Test func aPolicyNetworkOrResolverSwitchStartsANewExchange() async throws {
        for change in 0..<3 {
            let up = Slow(delay: .milliseconds(200)), other = Slow(delay: .milliseconds(10))
            let p = DNSFilterPipeline(upstream: up); noCache(p)
            let first = Task { await self.burst(p, 5) { stabQuery("s.example.org", id: UInt16($0)) } }
            try await Task.sleep(for: .milliseconds(50))
            switch change {
            case 0: p.setPolicy(filter: compiled("||unrelated.example^"), runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: false))
            case 1: await p.networkPathChanged()
            default: p.setUpstream(other, name: "other")
            }
            let second = await burst(p, 5) { stabQuery("s.example.org", id: UInt16(100 + $0)) }
            _ = await first.value
            #expect(up.calls + other.calls == 2, "change \(change): a query after the switch never receives the in-flight reply from before it")
            #expect(second.allSatisfy { $0?.rcode == 0 })
        }
    }

    @Test func cancellingOneWaiterLeavesTheOthersAndCancellingAllEndsTheExchange() async throws {
        let up = Slow(delay: .milliseconds(300)); let p = DNSFilterPipeline(upstream: up); noCache(p)
        let a = Task { await p.resolve(stabQuery("c.example.org", id: 1)) }
        let b = Task { await p.resolve(stabQuery("c.example.org", id: 2)) }
        try await Task.sleep(for: .milliseconds(50))
        a.cancel()
        let rb = ReplyView(await b.value)
        #expect(rb?.rcode == 0 && rb?.p.id == 2 && up.calls == 1, "the remaining client still gets the shared answer")
        _ = await a.value
        let c = Task { await p.resolve(stabQuery("d.example.org", id: 3)) }
        try await Task.sleep(for: .milliseconds(50))
        c.cancel()
        _ = await c.value
        try await Task.sleep(for: .milliseconds(50))
        #expect(p.coalescer.inFlight == 0, "an exchange nobody waits for is cancelled, not left running")
    }

    @Test func theCoalescerIsBoundedAndFallsBackToItsOwnExchange() async {
        let c = QueryCoalescer(maxFlights: 1, maxWaitersPerFlight: 2)
        let q = [UInt8](stabQuery("b.example.org")); let p = DNSWire.parse(q)!
        let k = QueryCoalescer.key(query: q, p, route: "r", target: NSObject(), resolverGeneration: 0, networkGeneration: 0, policyGeneration: 0)!
        let k2 = QueryCoalescer.key(query: [UInt8](stabQuery("other.example.org")), DNSWire.parse([UInt8](stabQuery("other.example.org")))!, route: "r",
                                    target: NSObject(), resolverGeneration: 0, networkGeneration: 0, policyGeneration: 0)!
        let started = Counter()
        let ex: @Sendable () async -> QueryCoalescer.Outcome = { started.bump(); try? await Task.sleep(for: .milliseconds(150)); return .failure("x") }
        let results = await withTaskGroup(of: Bool.self) { g in
            for _ in 0..<3 { g.addTask { await c.run(k, exchange: ex) != nil } }
            g.addTask { try? await Task.sleep(for: .milliseconds(20)); return await c.run(k2, exchange: ex) != nil }
            return await g.reduce(into: [Bool]()) { $0.append($1) }
        }
        #expect(results.filter { !$0 }.count == 2, "one waiter past the per-question bound and one question past the table bound were turned away")
        #expect(started.value == 1 && c.inFlight == 0)
    }

    @Test func manyDistinctQuestionsStayWithinTheBoundsAndLeaveNothingBehind() async {
        let up = Slow(delay: .milliseconds(20)); let p = DNSFilterPipeline(upstream: up, maxInFlight: 64, maxQueued: 512); noCache(p)
        let rs = await burst(p, 3000) { stabQuery("m\($0).example.org", id: UInt16($0)) }
        #expect(rs.allSatisfy { $0 != nil } && p.coalescer.inFlight == 0)
        #expect(rs.filter { $0?.rcode == 0 }.count + rs.filter { $0?.rcode == 2 }.count == 3000, "answered or shed with SERVFAIL, never lost")
    }

    @Test func aFailedSharedExchangeIsRecordedOnceAndRecoversAfterAPathChange() async {
        final class Flaky: DNSUpstream, @unchecked Sendable {
            private let lock = NSLock(); private var n = 0
            var calls: Int { lock.withLock { n } }
            func query(_ m: Data) async throws -> Data {
                let k = lock.withLock { n += 1; return n }
                try await Task.sleep(for: .milliseconds(60))
                if k == 1 { throw DNSProxyError.rateLimited(retryAfter: nil) }
                return makeResponse(for: m, a: [10, 0, 0, 9], ttl: 60)
            }
            func close() async {}
        }
        let up = Flaky(); let p = DNSFilterPipeline(upstream: up); noCache(p)
        let first = await burst(p, 10) { stabQuery("rl.example.org", id: UInt16($0)) }
        #expect(first.allSatisfy { $0?.rcode == 2 } && up.calls == 1, "one rate-limited exchange, not ten")
        _ = await p.resolve(stabQuery("rl.example.org"))
        #expect(up.calls == 1, "RFC 9520: the failure is not retried at once")
        await p.networkPathChanged()
        let after = ReplyView(await p.resolve(stabQuery("rl.example.org")))
        #expect(after?.rcode == 0 && up.calls == 2)
    }

    final class Counter: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        func bump() { lock.withLock { n += 1 } }
        var value: Int { lock.withLock { n } }
    }
}

// MARK: R4: unchanged effective policy

@Suite struct PolicyFingerprintTests {
    func dir() -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("r4-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    let a = FilterListSource(id: "a", name: "A", url: "https://lists.example/a.txt", category: nil)
    let b = FilterListSource(id: "b", name: "B", url: "https://lists.example/b.txt", category: nil)

    @Test func theFingerprintChangesWithEveryInputAndOnlyThen() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        try Data("||x.example^\n".utf8).write(to: d.appendingPathComponent("a.txt"))
        try Data("||y.example^\n".utf8).write(to: d.appendingPathComponent("b.txt"))
        let base = PolicyFingerprint.ofSavedLists([a, b], userRules: "", directory: d)
        #expect(base != nil && base == PolicyFingerprint.ofSavedLists([a, b], userRules: "", directory: d), "deterministic")
        var inMemory = PolicyFingerprint.Builder(userRules: "")
        inMemory.add(source: a, contentDigest: PolicyFingerprint.digest(Data("||x.example^\n".utf8)))
        inMemory.add(source: b, contentDigest: PolicyFingerprint.digest(Data("||y.example^\n".utf8)))
        #expect(inMemory.finalize() == base, "the compiled bytes and the saved files give the same fingerprint")
        #expect(PolicyFingerprint.ofSavedLists([b, a], userRules: "", directory: d) != base, "precedence order")
        #expect(PolicyFingerprint.ofSavedLists([a], userRules: "", directory: d) != base, "enabled lists")
        #expect(PolicyFingerprint.ofSavedLists([a, b], userRules: "@@||x.example^", directory: d) != base, "custom rules")
        var moved = a; moved.url = "https://lists.example/a2.txt"
        #expect(PolicyFingerprint.ofSavedLists([moved, b], userRules: "", directory: d) != base, "list address")
        try Data("||x.example^\n||z.example^\n".utf8).write(to: d.appendingPathComponent("a.txt"))
        #expect(PolicyFingerprint.ofSavedLists([a, b], userRules: "", directory: d) != base, "list content")
        try FileManager.default.removeItem(at: d.appendingPathComponent("a.txt"))
        #expect(PolicyFingerprint.ofSavedLists([a, b], userRules: "", directory: d) != base, "a missing copy")
        try Data(count: 100).write(to: d.appendingPathComponent("a.txt"))
        #expect(PolicyFingerprint.ofSavedLists([a, b], userRules: "", directory: d, limit: 10) == nil, "a copy past the bound is never vouched for")
    }

    @Test func aRecordIsReusedOnlyWhileTheExtensionProvablyHoldsIt() {
        let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        let r = AppliedPolicyRecord(fingerprint: "f", filterVersion: 10, rules: 5, rulesPerList: [:], unsupported: 0, runtime: rt, filterDigest: "d1")
        #expect(r.stillApplied(fingerprint: "f", extensionVersion: 10, extensionRules: 5, extensionDigest: "d1", lastIssued: 12))
        #expect(r.stillApplied(fingerprint: "f", extensionVersion: 12, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "later settings-only publications keep the filter")
        #expect(!r.stillApplied(fingerprint: "g", extensionVersion: 10, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "changed policy")
        #expect(!r.stillApplied(fingerprint: nil, extensionVersion: 10, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "unknown policy")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: nil, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "extension not reachable")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 0, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "extension reset or reinstalled")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 9, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "extension holds an older policy")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 13, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "a version this app never issued")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 10, extensionRules: 0, extensionDigest: "d1", lastIssued: 12), "the version without its filter (a damaged saved policy)")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 10, extensionRules: nil, extensionDigest: "d1", lastIssued: 12), "rule count not reported")
        // A45-03: the same rule count is not the same filter.
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 10, extensionRules: 5, extensionDigest: "d2", lastIssued: 12), "a different filter with equal rule count")
        #expect(!r.stillApplied(fingerprint: "f", extensionVersion: 10, extensionRules: 5, extensionDigest: nil, lastIssued: 12), "an extension that reports no digest")
        var old = r; old.filterDigest = nil
        #expect(!old.stillApplied(fingerprint: "f", extensionVersion: 10, extensionRules: 5, extensionDigest: "d1", lastIssued: 12), "a record from an older build")
    }

    @Test func theRecordSurvivesRelaunchAndIsGoneOnceCleared() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let r = AppliedPolicyRecord(fingerprint: "f", filterVersion: 3, rules: 1, rulesPerList: ["a": 1], unsupported: 0,
                                    runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true), filterDigest: "abc")
        try r.save(to: d)
        #expect(AppliedPolicyRecord.load(from: d) == r)
        AppliedPolicyRecord.clear(in: d)
        #expect(AppliedPolicyRecord.load(from: d) == nil)
    }

    @Test func identicalDownloadedContentIsNotRewritten() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let f = d.appendingPathComponent("a.txt")
        #expect(try SavedList.store(Data("one\n".utf8), at: f, limit: 1000))
        let old = Date(timeIntervalSinceNow: -7200)
        try FileManager.default.setAttributes([.modificationDate: old], ofItemAtPath: f.path)
        let inode = try FileManager.default.attributesOfItem(atPath: f.path)[.systemFileNumber] as? Int
        #expect(try SavedList.store(Data("one\n".utf8), at: f, limit: 1000) == false, "same bytes: no write")
        let after = try FileManager.default.attributesOfItem(atPath: f.path)
        #expect(after[.systemFileNumber] as? Int == inode, "the same file, not an atomic replacement")
        #expect(((after[.modificationDate] as? Date) ?? old) > old.addingTimeInterval(3600), "confirmation time is updated: the list is not stale")
        #expect(try SavedList.store(Data("two\n".utf8), at: f, limit: 1000), "changed bytes are written")
        #expect(try Data(contentsOf: f) == Data("two\n".utf8))
    }

    @Test func theIssuedVersionCounterSurvivesRelaunch() async {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let g = PublishGuard()
        let p1 = PolicyPublisher(directory: d, publishGuard: g, extensionVersion: { nil }, send: { _, _, _ in nil })
        _ = await p1.publish(filter: nil, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true), ticket: g.ticket())
        let p2 = PolicyPublisher(directory: d, publishGuard: g, extensionVersion: { nil }, send: { _, _, _ in nil })
        #expect(p1.lastIssued == 1 && p2.lastIssued == 1)
    }
}

// MARK: Found by the frozen full run: private-domain watch lifetime

@Suite struct PrivateDomainWatchLifetimeTests {
    @Test func aNotificationAfterTheRuntimeIsGoneDoesNothing() {
        var rt: ProxyRuntime? = ProxyRuntime(store: ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("watch-\(UUID().uuidString)")))
        let target = ProxyRuntime.PrivateDomainWatchTarget(rt!)
        let calls = QueryCoalescingSafetyTests.Counter()
        rt!.discoverPrivateDomains = { calls.bump(); return [] }          // never reads the machine's configuration
        target.fire()
        #expect(calls.value == 1)
        rt = nil
        target.fire()                                                       // before the fix: a call into freed memory
        #expect(target.runtime == nil && calls.value == 1)
    }
}

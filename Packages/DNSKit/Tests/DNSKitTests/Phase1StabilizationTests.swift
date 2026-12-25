import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Regression tests for the Phase 1 independent audit (P1-A01 to P1-A07): reply size limits, private-alias isolation, protocol
/// guards and query eligibility for rewrites to aliases, local-zone targets, and the rule tester's attribution and alias outcome.
/// Mock resolvers and synthetic names only.

private func ednsQuery(_ name: String, type: UInt16 = 1, flags: UInt16 = 0x0100, dnssecOK: Bool = false, options: [UInt8] = []) -> Data {
    var b = [UInt8](makeQuery(name, type: type))
    b[2] = UInt8(flags >> 8); b[3] = UInt8(flags & 0xFF)
    b[11] = 1
    b += [0, 0, 41, 0x04, 0xD0, 0, 0, dnssecOK ? 0x80 : 0, 0, UInt8(options.count >> 8), UInt8(options.count & 0xFF)] + options
    return Data(b)
}
/// `makeQuery` with one extra record in the additional section (`type`, class ANY, as TSIG and SIG(0) are sent).
private func signedQuery(_ name: String, recordType: UInt16, type: UInt16 = 1) -> Data {
    var b = [UInt8](makeQuery(name, type: type))
    b[11] = 1
    let rdata: [UInt8] = [UInt8](repeating: 7, count: 24)
    b += [0, UInt8(recordType >> 8), UInt8(recordType & 0xFF), 0, 255, 0, 0, 0, 0, 0, UInt8(rdata.count)] + rdata
    return Data(b)
}
private func classQuery(_ name: String, qclass: UInt16, type: UInt16 = 1) -> Data {
    var b = [UInt8](makeQuery(name, type: type))
    b[b.count - 2] = UInt8(qclass >> 8); b[b.count - 1] = UInt8(qclass & 0xFF)
    return Data(b)
}
private func answer(_ q: Data, _ records: [(UInt16, [UInt8])], owner: [UInt8] = [0xC0, 0x0C], ownerOf: [Int: [UInt8]] = [:]) -> Data {
    let qb = [UInt8](q)
    let p = DNSWire.parse(qb)!
    var r = Array(qb[0..<p.questionEnd])
    r[2] = 0x81 | (qb[2] & 0x01); r[3] = 0x80
    r[4] = 0; r[5] = 1; r[6] = 0; r[7] = UInt8(records.count); r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0
    for (i, (t, rd)) in records.enumerated() {
        r += (ownerOf[i] ?? owner) + [UInt8(t >> 8), UInt8(t & 0xFF), 0, 1, 0, 0, 1, 0x2C, UInt8(rd.count >> 8), UInt8(rd.count & 0xFF)] + rd
    }
    return Data(r)
}
private func qname(_ d: Data) -> String { String(decoding: DNSWire.parse([UInt8](d))!.qname, as: UTF8.self) }
private func pipeline(_ rules: String, _ upstream: MockUpstream, keepEffective: Bool = true, relay: Bool = false) -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: upstream, upstreamName: "mock")
    p.setPolicy(filter: compiled(rules), runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true, keepEffective: keepEffective,
                                                       privateRelayFallback: relay))
    return p
}
private func records(_ d: Data?, section: Int = 0) -> [(String, UInt16, [UInt8])] {
    guard let d, let p = DNSWire.parse([UInt8](d)) else { return [] }
    let b = [UInt8](d)
    return p.records.filter { $0.section == section && $0.type != 41 }.map { r in
        (String(decoding: DNSWire.name(b, at: r.nameOffset)!.name, as: UTF8.self), r.type, Array(b[r.rdataOffset..<(r.rdataOffset + r.rdataLength)]))
    }
}
private func rcode(_ d: Data?) -> Int { d.flatMap { DNSWire.parse([UInt8]($0)) }?.fullRcode ?? -1 }
private func ede(_ d: Data?) -> UInt16? {
    guard let d, let p = DNSWire.parse([UInt8](d)), let opt = p.records.first(where: { $0.type == 41 }), opt.rdataLength >= 6 else { return nil }
    let b = [UInt8](d)
    guard b[opt.rdataOffset] == 0, b[opt.rdataOffset + 1] == 15 else { return nil }
    return UInt16(b[opt.rdataOffset + 4]) << 8 | UInt16(b[opt.rdataOffset + 5])
}

// MARK: P1-A01

@Suite struct Phase1ReplySizeTests {
    /// 70 TXT rewrites of 1,000 bytes for one name: about 70 KB of answers. Build 61 wrapped the record count and the TCP length.
    static let bigRules = (0..<70).map { i in "||big.example^$dnsrewrite=NOERROR;TXT;" + String(format: "%03d", i) + String(repeating: "x", count: 997) }.joined(separator: "\n")

    @Test func anAnswerTooLargeForADNSMessageIsServfailNotTruncatedOrWrapped() async throws {
        let up = MockUpstream { _ in nil }
        let p = pipeline(Self.bigRules, up)
        for q in [makeQuery("big.example", type: 16), ednsQuery("big.example", type: 16)] {
            let r = try #require(await p.resolve(q))
            #expect(r.count <= DNSWire.maxMessage)
            #expect(rcode(r) == 2 && records(r).isEmpty)
            #expect(DNSWire.parse([UInt8](r)) != nil)
            #expect(TCPFramer.frame(r) != nil)
        }
        #expect(ede(await p.resolve(ednsQuery("big.example", type: 16))) == 0)
        #expect(up.calls == 0)
        // Below the limit every record is kept, in a reply that parses to its end.
        let fewer = (0..<60).map { "||ok.example^$dnsrewrite=NOERROR;TXT;\($0)" + String(repeating: "y", count: 998) }.joined(separator: "\n")
        let r = try #require(await pipeline(fewer, up).resolve(makeQuery("ok.example", type: 16)))
        #expect(rcode(r) == 0 && records(r).count == 60 && r.count <= DNSWire.maxMessage)
    }

    /// F3-03 (freeze 3 re-audit): no record a rule produces is dropped silently. The reply carries every answer that fits in a DNS
    /// message; the compiled filter carries at most `FilterCompiler.maxRewritesPerName` records per name, and records past that
    /// bound are reported (counted as unsupported, and named under "Your rules") instead of vanishing.
    @Test func everyRewriteRecordIsAnsweredOrReported() async throws {
        func address(_ i: Int) -> String { "10.0.\(i / 250).\(i % 250 + 1)" }
        // 300 typed records for one name: each is its own rule, so all 300 are in force and all 300 are answered.
        let typed = (0..<300).map { "||many.example^$dnstype=A,dnsrewrite=NOERROR;A;\(address($0))" }.joined(separator: "\n")
        let p = pipeline(typed, MockUpstream { _ in nil })
        let r = await p.resolve(makeQuery("many.example"))
        #expect(rcode(r) == 0 && records(r).count == 300)
        // The reply builder itself drops nothing that fits.
        let q = [UInt8](makeQuery("many.example"))
        let spec = DNSWire.LocalReply(rcode: .noError, answers: (0..<300).map { .a([10, 0, UInt8($0 / 250), UInt8($0 % 250 + 1)]) })
        #expect(DNSWire.parse(DNSWire.reply(query: q, DNSWire.parse(q)!, spec))?.records.count == 300)

        // 300 plain records for one name: the first 255 are kept, the other 45 are reported, and the extension gets the same 255.
        let plain = (0..<300).map { "||plain.example^$dnsrewrite=NOERROR;A;\(address($0))" }.joined(separator: "\n")
        let a = FilterAssembler.assemble([], userRules: plain)
        #expect(a.unsupported == 45)
        let kept = a.filter.verdict(name: Array("plain.example".utf8), qtype: 1)
        guard case .rewrite(let list) = kept else { Issue.record("not rewritten"); return }
        #expect(list.count == FilterCompiler.maxRewritesPerName && list.count == 255)
        let decoded = try FilterBlob.decode(FilterBlob.encode(a.filter))
        guard case .rewrite(let after) = decoded.verdict(name: Array("plain.example".utf8), qtype: 1) else { Issue.record("lost in the blob"); return }
        #expect(after == list)
        let issues = RuleValidator.validate(plain)
        #expect(issues.contains { $0.kind == .conflict && $0.message.contains("255") && $0.lines.first == 256 && $0.lines.count == 45 })
        // 255 is not reported.
        #expect(!RuleValidator.validate((0..<255).map { "||plain.example^$dnsrewrite=NOERROR;A;\(address($0))" }.joined(separator: "\n")).contains { $0.message.contains("255") })
    }

    @Test func tcpFramingNeverWrapsTheLengthField() throws {
        let max = Data(repeating: 1, count: 65_535)
        let framed = try #require(TCPFramer.frame(max))
        #expect(framed.count == 65_537 && framed[0] == 0xFF && framed[1] == 0xFF)
        #expect(TCPFramer.frame(Data(repeating: 1, count: 65_536)) == nil)
        #expect(TCPFramer.frame(Data(repeating: 1, count: 70_000)) == nil)
        // Sequential frames on one stream stay aligned, including one at the limit.
        let small = [UInt8](makeQuery("a.example"))
        var f = TCPFramer()
        let stream = try #require(TCPFramer.frame(Data(small))) + framed + #require(TCPFramer.frame(Data(small)))
        let out = f.append(stream)
        #expect(out.count == 3 && out[0] == Data(small) && out[1] == max && out[2] == Data(small))
    }

    @Test func fitUDPKeepsTheQuestionOrSendsNothing() {
        let q = [UInt8](makeQuery("x.example"))
        // A reply whose records do not parse (an answer count it does not have), larger than the limit.
        var broken = q
        broken[2] = 0x81; broken[3] = 0x80; broken[7] = 3
        broken += [UInt8](repeating: 0xEE, count: 600)
        let fitted = DNSWire.fitUDP(broken, limit: 512)
        #expect(fitted.count == q.count && fitted[2] & 0x02 != 0 && fitted[6...11].allSatisfy { $0 == 0 })
        #expect(Array(fitted[12...]) == Array(q[12...]))
        #expect(DNSWire.fitUDP([UInt8](repeating: 0xEE, count: 600), limit: 512).isEmpty)
        #expect(DNSWire.fitUDP(q, limit: 512) == q)
    }
}

// MARK: P1-A02

@Suite struct Phase1PrivateAliasTests {
    static func https(_ priority: UInt16, _ target: String) -> [UInt8] { [UInt8(priority >> 8), UInt8(priority & 0xFF)] + dnsName(target) }

    /// A new mock for each test: tests run in parallel and count their own calls.
    static func publicResolver() -> MockUpstream { MockUpstream { q in
        switch qname(q) {
        case "cname.pub.example", "go-cname.pub.example": return answer(q, [(5, dnsName("db.corp.example")), (1, [192, 0, 2, 1])])
        case "db.pub.example", "go-dname.pub.example":
            // DNAME pub.example -> corp.example: db.pub.example continues at db.corp.example, which is private.
            return answer(q, [(39, dnsName("corp.example")), (1, [192, 0, 2, 2])], ownerOf: [0: dnsName("pub.example")])
        case "svc.pub.example": return answer(q, [(64, https(1, "svc.corp.example"))])
        case "web.pub.example", "go-https.pub.example": return answer(q, [(65, https(0, "edge.corp.example"))])
        case "bad.pub.example", "go-bad.pub.example": return answer(q, [(65, [0, 1, 40, 0x61])])           // TargetName runs past the record
        case "hint.pub.example": return answer(q, [(65, [0, 1, 0] + [0, 4, 0, 3, 192, 0, 2])])               // bad hint, TargetName "."
        default: return answer(q, [(1, [192, 0, 2, 9])])
        }
    } }

    @Test func everyAliasKindIntoAPrivateDomainIsRefused() async {
        let up = Self.publicResolver()
        let p = pipeline("", up)
        p.setDiscoveredPrivateDomains(["db.corp.example", "svc.corp.example", "edge.corp.example"])
        for (name, type) in [("cname.pub.example", UInt16(1)), ("db.pub.example", 1), ("svc.pub.example", 64), ("web.pub.example", 65)] {
            let r = await p.resolve(makeQuery(name, type: type))
            #expect(rcode(r) == 5, "\(name) must not be answered with public data")
        }
        // Phase 5 Batch D: a TargetName that runs past its record is now an invalid reply at validation (SERVFAIL), before the private
        // alias check is reached; it is still never answered with public data.
        let bad = await p.resolve(makeQuery("bad.pub.example", type: 65))
        #expect(rcode(bad) == 2 && records(bad).isEmpty, "bad.pub.example must not be answered with public data")
        let before = up.calls
        _ = await p.resolve(makeQuery("db.pub.example"))
        #expect(up.calls == before + 1, "a refused answer is not cached")
        // An answer that does not lead into a private name is delivered, including one whose only fault is a bad SvcParam.
        #expect(rcode(await p.resolve(makeQuery("hint.pub.example", type: 65))) == 0)
        #expect(rcode(await p.resolve(makeQuery("plain.pub.example"))) == 0)
    }

    @Test func theSameHoldsForTheAnswerToARewrittenAlias() async {
        let up = Self.publicResolver()
        let p = pipeline("""
        ||a.example^$dnsrewrite=go-cname.pub.example
        ||b.example^$dnsrewrite=go-dname.pub.example
        ||c.example^$dnsrewrite=go-https.pub.example
        ||d.example^$dnsrewrite=go-bad.pub.example
        """, up)
        // go-dname.pub.example continues at go-dname.corp.example through the DNAME: only that substituted name is private.
        p.setDiscoveredPrivateDomains(["db.corp.example", "edge.corp.example", "go-dname.corp.example"])
        #expect(rcode(await p.resolve(makeQuery("a.example"))) == 5)
        #expect(rcode(await p.resolve(makeQuery("b.example"))) == 5)
        #expect(rcode(await p.resolve(makeQuery("c.example", type: 65))) == 5)
        let d = await p.resolve(makeQuery("d.example", type: 65))
        #expect(rcode(d) == 2 && records(d).isEmpty, "Phase 5 Batch D: the malformed answer is invalid at validation (SERVFAIL)")
        // Where the substituted name is not private, the same answer is delivered (a removed private domain stays private for a
        // hold-down period, so a fresh pipeline shows it).
        let open = pipeline("||b.example^$dnsrewrite=go-dname.pub.example\n", up)
        open.setDiscoveredPrivateDomains(["db.corp.example"])
        let r = await open.resolve(makeQuery("b.example"))
        #expect(rcode(r) == 0 && records(r).map(\.1) == [5, 39, 1])
    }

    @Test func dnameSubstitutionFollowsRFC6672() {
        var b = [UInt8](makeQuery("a.b.pub.example"))
        b[2] = 0x81; b[3] = 0x80; b[7] = 1
        b += dnsName("pub.example") + [0, 39, 0, 1, 0, 0, 0, 60, 0, UInt8(dnsName("corp.example").count)] + dnsName("corp.example")
        let p = DNSWire.parse(b)!
        let out = DNSWire.dnameSubstitutions(b, p, names: [Array("a.b.pub.example".utf8), Array("pub.example".utf8), Array("xpub.example".utf8)])
        #expect(out == [Array("a.b.corp.example".utf8)])                    // the owner itself and a mere text suffix are not below it
    }
}

// MARK: P1-A03

@Suite struct Phase1AliasGuardTests {
    @Test func aliasTargetsMeetTheBuiltInGuards() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 0, 2, 1])]) }
        let p = pipeline("""
        ||canary.example^$dnsrewrite=use-application-dns.net
        ||relay.example^$dnsrewrite=mask.icloud.com
        ||relay2.example^$dnsrewrite=mask-h2.icloud.com
        ||ddr.example^$dnsrewrite=_dns.resolver.arpa
        ||chain.example^$dnsrewrite=hop.example
        ||hop.example^$dnsrewrite=use-application-dns.net
        """, up, keepEffective: true, relay: true)
        for name in ["canary.example", "relay.example", "relay2.example", "chain.example"] {
            let r = await p.resolve(makeQuery(name))
            #expect(rcode(r) == 3 && records(r).allSatisfy { $0.1 == 5 }, "\(name)")
            #expect(records(r, section: 1).map(\.1) == [6])
        }
        let ddr = await p.resolve(makeQuery("ddr.example", type: 64))
        #expect(rcode(ddr) == 0 && records(ddr).map(\.1) == [5] && records(ddr, section: 1).first?.0 == "resolver.arpa")
        #expect(up.calls == 0)
        // With the opt-in guards off, the canary and relay names are ordinary targets again; resolver.arpa never is.
        let q = pipeline("||canary.example^$dnsrewrite=use-application-dns.net\n||ddr.example^$dnsrewrite=x.resolver.arpa\n", up, keepEffective: false, relay: false)
        #expect(records(await q.resolve(makeQuery("canary.example"))).map(\.1) == [5, 1])
        #expect(records(await q.resolve(makeQuery("ddr.example"))).map(\.1) == [5])
        #expect(up.calls == 1)
    }
}

// MARK: P1-A04

@Suite struct Phase1AliasEligibilityTests {
    final class Seen: @unchecked Sendable { let lock = NSLock(); var queries: [[UInt8]] = []
        func add(_ q: Data) { lock.lock(); queries.append([UInt8](q)); lock.unlock() }
        var last: DNSWire.Parsed? { lock.lock(); defer { lock.unlock() }; return queries.last.flatMap { DNSWire.parse($0) } }
    }

    @Test func theSubqueryAsksWhatTheClientAsked() async throws {
        let seen = Seen()
        let up = MockUpstream { q in seen.add(q); return answer(q, [(1, [192, 0, 2, 4])]) }
        let p = pipeline("||old.example^$dnsrewrite=new.example\n", up)
        // RD, CD and DO set: all travel. Phase 5 Batch D (owner decision D3): a Client Subnet carrying an address no longer travels;
        // a zero-prefix request ("do not use my address", RFC 7871 §7.1.2) does. Build 76: the IPv4 zero-prefix request takes the
        // removed subnet's place; an app's own request (here IPv6) travels as it is.
        let ecs: [UInt8] = [0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2]
        _ = await p.resolve(ednsQuery("old.example", flags: 0x0110, dnssecOK: true, options: ecs))
        let a = try #require(seen.last)
        #expect(a.flags & 0x0110 == 0x0110 && a.dnssecOK && a.ednsPresent && a.clientSubnet == [0, 1, 0, 0] && a.qclass == 1)
        _ = await p.resolve(ednsQuery("old.example", flags: 0x0110, dnssecOK: true, options: [0, 8, 0, 4, 0, 2, 0, 0]))
        let z = try #require(seen.last)
        #expect(z.clientSubnet == [0, 2, 0, 0] && z.dnssecOK)
        // No RD, no CD, no EDNS: none is added.
        _ = await p.resolve(makeQuery("old.example", type: 28).replacingFlags(0x0000))
        let b = try #require(seen.last)
        #expect(b.flags & 0x0110 == 0 && !b.ednsPresent && !b.dnssecOK && b.qtype == 28)
        #expect(up.calls == 3)
    }

    @Test func unusualQueriesAreRefusedNotRewrittenOrForwarded() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 0, 2, 4])]) }
        let p = pipeline("||old.example^$dnsrewrite=new.example\n", up)
        for (label, q) in [("TSIG", signedQuery("old.example", recordType: 250)), ("SIG(0)", signedQuery("old.example", recordType: 24)),
                           ("class CH", classQuery("old.example", qclass: 3)), ("NSID", ednsQuery("old.example", options: [0, 3, 0, 0]))] {
            let r = await p.resolve(q)
            #expect(rcode(r) == 5, "\(label)")
            #expect(records(r).isEmpty, "\(label)")
        }
        #expect(ede(await p.resolve(ednsQuery("old.example", options: [0, 3, 0, 0]))) == 21)
        #expect(up.calls == 0)
        // An ordinary query with known options (cookie, padding) is still rewritten.
        let ok = await p.resolve(ednsQuery("old.example", options: [0, 12, 0, 2, 0, 0]))
        #expect(records(ok).map(\.1) == [5, 1] && up.calls == 1)
        #expect(p.stats().total == p.stats().accounted)
    }

    /// F3-02 (freeze 3 re-audit): CNAME and ANY queries for a rewritten name are answered with the alias directly, not followed; the
    /// same eligibility decides that path too, so an unusual query is refused whatever type it asks for.
    @Test func unusualCNAMEAndANYQueriesAreRefusedToo() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 0, 2, 4])]) }
        let p = pipeline("||old.example^$dnsrewrite=new.example\n", up)
        for type: UInt16 in [5, 255] {
            for (label, q) in [("TSIG", signedQuery("old.example", recordType: 250, type: type)), ("SIG(0)", signedQuery("old.example", recordType: 24, type: type)),
                               ("class CH", classQuery("old.example", qclass: 3, type: type)), ("NSID", ednsQuery("old.example", type: type, options: [0, 3, 0, 0]))] {
                let r = await p.resolve(q)
                #expect(rcode(r) == 5 && records(r).isEmpty, "\(label) type \(type)")
            }
            #expect(ede(await p.resolve(ednsQuery("old.example", type: type, options: [0, 3, 0, 0]))) == 21)
            // An ordinary query of that type still gets the alias itself, made here.
            let ok = await p.resolve(ednsQuery("old.example", type: type, options: [0, 12, 0, 2, 0, 0]))
            #expect(rcode(ok) == 0 && records(ok).map(\.1) == [5] && records(ok).first?.2 == dnsName("new.example"), "type \(type)")
        }
        #expect(up.calls == 0)
        #expect(p.stats().total == p.stats().accounted)
    }
}

private extension Data {
    func replacingFlags(_ f: UInt16) -> Data { var b = [UInt8](self); b[2] = UInt8(f >> 8); b[3] = UInt8(f & 0xFF); return Data(b) }
}

// MARK: P1-A06

@Suite struct Phase1AliasLocalZoneTests {
    @Test func aliasesIntoLocalZonesAnswerAsThoseZonesDo() async {
        let up = MockUpstream { _ in nil }
        let p = pipeline("""
        ||lo.example^$dnsrewrite=localhost
        ||sub.example^$dnsrewrite=app.localhost
        ||printer.example^$dnsrewrite=printer.home.arpa
        ||apex.example^$dnsrewrite=home.arpa
        """, up)
        let a = records(await p.resolve(makeQuery("lo.example", type: 1)))
        #expect(a.map(\.1) == [5, 1] && a[1].0 == "localhost" && a[1].2 == [127, 0, 0, 1])
        let aaaa = records(await p.resolve(makeQuery("sub.example", type: 28)))
        #expect(aaaa.map(\.1) == [5, 28] && aaaa[1].0 == "app.localhost" && aaaa[1].2 == [UInt8](repeating: 0, count: 15) + [1])
        let txt = await p.resolve(makeQuery("lo.example", type: 16))
        #expect(rcode(txt) == 0 && records(txt).map(\.1) == [5] && records(txt, section: 1).first?.0 == "localhost")
        let nx = await p.resolve(makeQuery("printer.example"))
        #expect(rcode(nx) == 3 && records(nx).map(\.1) == [5] && records(nx, section: 1).first?.0 == "home.arpa")
        let apex = await p.resolve(makeQuery("apex.example"))
        #expect(rcode(apex) == 0 && records(apex).map(\.1) == [5] && records(apex, section: 1).map(\.1) == [6])
        #expect(up.calls == 0)
    }

    /// F3-04 (freeze 3 re-audit): an SOA query through an alias to a zone's apex gets the zone's SOA as its answer, as the apex asked
    /// directly does; below the apex it stays negative, with the SOA in the authority section.
    @Test func soaQueriesThroughAnAliasMatchTheZoneAskedDirectly() async {
        let up = MockUpstream { _ in nil }
        let p = pipeline("""
        ||apex.example^$dnsrewrite=home.arpa
        ||lo.example^$dnsrewrite=localhost
        ||printer.example^$dnsrewrite=printer.home.arpa
        ||app.example^$dnsrewrite=app.localhost
        """, up)
        for (alias, target) in [("apex.example", "home.arpa"), ("lo.example", "localhost"), ("printer.example", "printer.home.arpa"), ("app.example", "app.localhost")] {
            let direct = await p.resolve(makeQuery(target, type: 6))
            let viaAlias = await p.resolve(makeQuery(alias, type: 6))
            #expect(rcode(viaAlias) == rcode(direct), "\(alias)")
            #expect(records(viaAlias).map(\.1) == [5] + records(direct).map(\.1), "\(alias): the alias, then what the zone answers")
            #expect(Array(records(viaAlias).dropFirst().map(\.0)) == records(direct).map(\.0), "\(alias): owned by the target")
            #expect(records(viaAlias, section: 1).map(\.1) == records(direct, section: 1).map(\.1), "\(alias)")
        }
        #expect(records(await p.resolve(makeQuery("apex.example", type: 6))).map(\.1) == [5, 6])
        #expect(up.calls == 0)
    }
}

// MARK: P1-A05, P1-A07

@Suite struct Phase1TesterAttributionTests {
    static let runtime = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
    static func inspect(_ rules: String, _ name: String, _ qtype: UInt16 = 1) -> RuleInspection {
        RuleInspector.inspect(.init(name: name, qtype: qtype), filter: compiled(rules), runtime: runtime, exceptions: RuntimeExceptions(runtime), source: .preview)
    }

    @Test func theDecidingRewriteIsTheOneTheAnswerCarries() {
        let rules = "||example.org^$dnsrewrite=192.0.2.1\n|api.example.org^$dnsrewrite=192.0.2.2\n"
        let r = Self.inspect(rules, "api.example.org")
        #expect(r.rewrites == ["192.0.2.2"])
        #expect(r.decidingRule?.rule.hasSuffix("192.0.2.2") == true)
        #expect(Self.inspect(rules, "www.example.org").decidingRule?.rule.hasSuffix("192.0.2.1") == true)
        // An exception removes the more specific value: the answer is then NODATA (no value left at that level), still from that rule.
        let excepted = Self.inspect(rules + "@@|api.example.org^$dnsrewrite=192.0.2.2\n", "api.example.org")
        #expect(excepted.decidingRule?.rule.hasSuffix("192.0.2.2") != true || excepted.decidingRule?.tier != .rewrite)
        // NODATA for a type no value has: the rule that made it is named.
        let nodata = Self.inspect(rules, "api.example.org", 28)
        #expect(nodata.decision == .rewritten && nodata.decidingRule?.rule.hasSuffix("192.0.2.2") == true)
        // Explain's deciding rewrites follow the verdict; the verdict itself is unchanged.
        let f = compiled(rules)
        let e = f.explain(name: Array("api.example.org".utf8), qtype: 1, active: [])
        #expect(e.verdict == f.verdict(name: Array("api.example.org".utf8), qtype: 1) && e.decidingRewrites.count == 1)
    }

    @Test func theTesterFollowsAliasRewritesOffline() {
        let rules = """
        ||local.example^$dnsrewrite=hop.example
        ||hop.example^$dnsrewrite=192.0.2.5
        ||out.example^$dnsrewrite=public.example
        ||blk.example^$dnsrewrite=ads.tracker.example
        ||tracker.example^
        ||l1.example^$dnsrewrite=l2.example
        ||l2.example^$dnsrewrite=l1.example
        """
        let local = Self.inspect(rules, "local.example")
        #expect(local.decision == .rewritten && !local.responseDependent && local.reason.contains("nothing is sent"))
        let out = Self.inspect(rules, "out.example")
        #expect(out.decision == .rewritten && out.responseDependent && !out.reason.contains("nothing is sent"))
        let blk = Self.inspect(rules, "blk.example")
        #expect(blk.decision == .blocked && blk.decidingRule?.rule == "||tracker.example^")
        #expect(Self.inspect(rules, "l1.example").reason.contains("SERVFAIL"))
        // A CNAME query gets the alias record itself: answered here.
        #expect(!Self.inspect(rules, "out.example", 5).responseDependent && Self.inspect(rules, "out.example", 5).reason.contains("nothing is sent"))
    }

    @Test func theLiveTesterKnowsGuardsAndRoutes() {
        let p = pipeline("""
        ||lo.example^$dnsrewrite=localhost
        ||corp.example^$dnsrewrite=db.private.example
        ||canary.example^$dnsrewrite=use-application-dns.net
        ||out.example^$dnsrewrite=public.example
        """, MockUpstream { _ in nil })
        p.setDiscoveredPrivateDomains(["private.example"])
        let lo = p.inspect(.init(name: "lo.example", qtype: 1))
        #expect(!lo.responseDependent && lo.reason.contains("locally served zone"))
        let corp = p.inspect(.init(name: "corp.example", qtype: 1))
        #expect(!corp.responseDependent && corp.reason.contains("refused"))
        let canary = p.inspect(.init(name: "canary.example", qtype: 1))
        #expect(!canary.responseDependent && canary.reason.contains("guard"))
        #expect(p.inspect(.init(name: "out.example", qtype: 1)).responseDependent)
    }
}

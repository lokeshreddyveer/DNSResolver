import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Phase 1 in the DNS proxy pipeline: the response stage (aliases, DNAME, SVCB/HTTPS, addresses), rebinding protection,
/// temporary exceptions, synthesized record answers and alias rewrites. Mock resolver, synthetic names only.
private func ednsQuery(_ name: String, type: UInt16 = 1, dnssecOK: Bool = false) -> Data {
    var b = [UInt8](makeQuery(name, type: type))
    b[11] = 1
    b += [0, 0, 41, 0x04, 0xD0, 0, 0, dnssecOK ? 0x80 : 0, 0, 0, 0]
    return Data(b)
}
/// A reply to `q` with these answer records (owner: the query name unless given), and optional authority/additional records.
private func answer(_ q: Data, _ records: [(UInt16, [UInt8])], rcode: UInt8 = 0, owner: [UInt8] = [0xC0, 0x0C], additional: [(UInt16, [UInt8])] = []) -> Data {
    let qb = [UInt8](q)
    let p = DNSWire.parse(qb)!
    var r = Array(qb[0..<p.questionEnd])
    r[2] = 0x81; r[3] = 0x80 | rcode
    r[6] = 0; r[7] = UInt8(records.count); r[8] = 0; r[9] = 0; r[10] = 0; r[11] = UInt8(additional.count)
    for (t, rd) in records + additional { r += owner + [UInt8(t >> 8), UInt8(t & 0xFF), 0, 1, 0, 0, 1, 0x2C, UInt8(rd.count >> 8), UInt8(rd.count & 0xFF)] + rd }
    return Data(r)
}
private func qname(_ d: Data) -> String { String(decoding: DNSWire.parse([UInt8](d))!.qname, as: UTF8.self) }
private func pipeline(_ rules: String, _ upstream: MockUpstream, rebinding: Bool = false, rebindingExceptions: [String] = [],
                      temporary: [TemporaryException] = []) -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: upstream, upstreamName: "mock")
    p.setPolicy(filter: compiled(rules), runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true, rebindingProtection: rebinding,
                                                       rebindingExceptions: rebindingExceptions, temporaryExceptions: temporary))
    return p
}
/// (owner, type, rdata) of every answer-section record.
private func records(_ d: Data?) -> [(String, UInt16, [UInt8])] {
    guard let d, let p = DNSWire.parse([UInt8](d)) else { return [] }
    let b = [UInt8](d)
    return p.records.filter { $0.section == 0 }.map { r in
        (String(decoding: DNSWire.name(b, at: r.nameOffset)!.name, as: UTF8.self), r.type, Array(b[r.rdataOffset..<(r.rdataOffset + r.rdataLength)]))
    }
}
private func ede(_ d: Data?) -> UInt16? {
    guard let d, let p = DNSWire.parse([UInt8](d)), let opt = p.records.first(where: { $0.type == 41 }), opt.rdataLength >= 6 else { return nil }
    let b = [UInt8](d)
    guard b[opt.rdataOffset] == 0, b[opt.rdataOffset + 1] == 15 else { return nil }
    return UInt16(b[opt.rdataOffset + 4]) << 8 | UInt16(b[opt.rdataOffset + 5])
}
private func flags(_ d: Data?) -> (rcode: Int, ad: Bool) {
    guard let d, let p = DNSWire.parse([UInt8](d)) else { return (-1, false) }
    return (p.rcode, p.flags & 0x0020 != 0)
}

@Suite struct Phase1ResponseStageTests {
    @Test func aliasTargetsOfEveryKindAreChecked() async {
        let up = MockUpstream { q in
            switch qname(q) {
            case "cname.example": return answer(q, [(5, dnsName("x.tracker.example")), (1, [192, 0, 2, 1])])
            case "dname.example": return answer(q, [(39, dnsName("tracker.example")), (5, dnsName("a.tracker.example"))])
            case "alias-mode.example": return answer(q, [(65, [0, 0] + dnsName("cdn.tracker.example"))])
            case "service-mode.example": return answer(q, [(65, [0, 1] + dnsName("svc.tracker.example") + [0, 1, 0, 3, 2, 0x68, 0x33])])
            case "root-target.example": return answer(q, [(65, [0, 1, 0] + [0, 1, 0, 3, 2, 0x68, 0x33])])
            default: return answer(q, [(1, [192, 0, 2, 9])])
            }
        }
        let p = pipeline("||tracker.example^\n@@||allowed.example^\n", up)
        _ = await p.resolve(makeQuery("cname.example"))
        _ = await p.resolve(makeQuery("dname.example"))
        _ = await p.resolve(makeQuery("alias-mode.example", type: 65))
        _ = await p.resolve(makeQuery("service-mode.example", type: 65))
        #expect(p.stats().blocked == 4)
        let ok = await p.resolve(makeQuery("root-target.example", type: 65))
        #expect(records(ok).count == 1 && p.stats().blocked == 4)          // TargetName "." points nowhere else; delivered unchanged
    }

    @Test func anAllowedNameIsNotBlockedByItsAnswer() async {
        let up = MockUpstream { q in answer(q, [(5, dnsName("x.tracker.example")), (1, [198, 51, 100, 3])]) }
        let p = pipeline("||tracker.example^\n198.51.100.0/24\n@@||allowed.example^\n", up)
        let r = await p.resolve(makeQuery("allowed.example"))
        #expect(records(r).count == 2 && p.stats().blocked == 0)
    }

    @Test func addressRulesIncludingSVCBHints() async {
        let up = MockUpstream { q in
            switch qname(q) {
            case "a.example": return answer(q, [(1, [198, 51, 100, 3])])
            case "exempt.example": return answer(q, [(1, [198, 51, 100, 7])])
            case "hint.example": return answer(q, [(65, [0, 1, 0] + [0, 4, 0, 8, 192, 0, 2, 1, 198, 51, 100, 50])])
            case "v6.example": return answer(q, [(28, [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [1])])
            default: return answer(q, [(1, [192, 0, 2, 1])])
            }
        }
        let p = pipeline("198.51.100.0/24\n@@198.51.100.7\n2001:db8::/32\n", up)
        _ = await p.resolve(makeQuery("a.example"))
        #expect(p.stats().blocked == 1)
        _ = await p.resolve(makeQuery("exempt.example"))
        #expect(p.stats().blocked == 1)
        _ = await p.resolve(makeQuery("hint.example", type: 65))
        _ = await p.resolve(makeQuery("v6.example", type: 28))
        #expect(p.stats().blocked == 3)
        _ = await p.resolve(makeQuery("fine.example"))
        #expect(p.stats().blocked == 3 && p.stats().allowed == 2)
    }

    @Test func malformedSVCBIsBlockedOnlyWhenItMustBeRead() async {
        // ipv4hint of 3 bytes: not whole addresses.
        let bad: [UInt8] = [0, 1, 0] + [0, 4, 0, 3, 192, 0, 2]
        let up = MockUpstream { q in answer(q, [(65, bad)]) }
        let p = pipeline("198.51.100.0/24\n", up)
        _ = await p.resolve(makeQuery("x.example", type: 65))
        #expect(p.stats().blocked == 1)
        let q = pipeline("", up)                                     // no rules, no rebinding: nothing reads the record, delivered as before
        let r = await q.resolve(makeQuery("x.example", type: 65))
        #expect(records(r).count == 1 && q.stats().blocked == 0)
    }

    @Test func compressionLoopsInTargetsAreMalformedNotFollowed() {
        var b = [UInt8](makeQuery("x.example"))
        b[2] = 0x81; b[3] = 0x80; b[7] = 1
        let at = b.count
        b += [0xC0, 0x0C, 0, 39, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, UInt8(at + 12)]    // DNAME whose target points at itself
        let p = DNSWire.parse(b)!
        #expect(DNSWire.aliasTargets(b, p).malformed)
    }
}

@Suite struct Phase1RebindingTests {
    static let privateAnswer = MockUpstream { q in
        switch qname(q) {
        case "hint.example": return answer(q, [(65, [0, 1, 0] + [0, 6, 0, 16, 0xfd] + [UInt8](repeating: 0, count: 14) + [1])])
        case "additional.example": return answer(q, [(5, dnsName("t.example"))], additional: [(1, [10, 0, 0, 1])])
        case "mapped.example": return answer(q, [(28, [UInt8](repeating: 0, count: 10) + [0xff, 0xff, 192, 168, 0, 1])])
        case "public.example": return answer(q, [(1, [93, 184, 216, 34])])
        default: return answer(q, [(1, [192, 168, 1, 10])])
        }
    }

    @Test func privateAnswersFromThePublicResolverAreReplaced() async throws {
        let p = pipeline("@@||allowed.example^\n", Self.privateAnswer, rebinding: true, rebindingExceptions: ["plex.direct"])
        for (n, t) in [("evil.example", 1), ("allowed.example", 1), ("hint.example", 65), ("additional.example", 1), ("mapped.example", 28)] as [(String, UInt16)] {
            let r = await p.resolve(ednsQuery(n, type: t))
            #expect(records(r).isEmpty && flags(r).rcode == 0 && ede(r) == 15, "\(n)")
        }
        #expect(p.stats().blocked == 5)
        #expect(records(await p.resolve(makeQuery("x.plex.direct"))).count == 1)
        #expect(records(await p.resolve(makeQuery("public.example"))).count == 1)
        #expect(p.stats().blocked == 5)
    }

    @Test func offByDefaultAndExemptForPrivateForwarders() async {
        let off = pipeline("", Self.privateAnswer)
        #expect(records(await off.resolve(makeQuery("evil.example"))).count == 1)
        let p = pipeline("||nothing.example^\n", Self.privateAnswer, rebinding: true)
        let forwarder = MockUpstream { q in answer(q, [(1, [10, 1, 2, 3])]) }
        p.setForwarders([(domain: "corp.example", upstream: forwarder, name: "corp")])
        #expect(records(await p.resolve(makeQuery("intranet.corp.example"))).count == 1 && forwarder.calls == 1)
        #expect(p.stats().blocked == 0)
    }

    @Test func cacheHitsAreInspectedAgain() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 168, 1, 10])]) }
        let p = pipeline("||nothing.example^\n", up)
        #expect(records(await p.resolve(makeQuery("cached.example"))).count == 1)
        p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true, rebindingProtection: true))
        #expect(records(await p.resolve(makeQuery("cached.example"))).isEmpty)
        #expect(up.calls == 1 && p.stats().blocked == 1)
    }
}

@Suite struct Phase1ExceptionTests {
    @Test func temporaryExceptionsOverrideBlocksUntilTheyExpire() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 0, 2, 1])]) }
        let soon = Date().addingTimeInterval(60), past = Date().addingTimeInterval(-1)
        let p = pipeline("||ads.example^$important\n||tracker.example^\n", up, temporary: [.init(domain: "ads.example", until: soon), .init(domain: "old.ads.example", until: past)])
        #expect(records(await p.resolve(makeQuery("x.ads.example"))) .first?.2 == [192, 0, 2, 1])
        #expect(p.stats().blocked == 0 && up.calls == 1)
        let q = pipeline("||ads.example^$important\n", up, temporary: [.init(domain: "ads.example", until: past)])
        _ = await q.resolve(makeQuery("x.ads.example"))
        #expect(q.stats().blocked == 1 && up.calls == 1)
    }
}

@Suite struct Phase1RewriteWireTests {
    @Test func recordRewritesOnTheWire() async throws {
        let up = MockUpstream { _ in nil }
        let p = pipeline("""
        ||mail.example^$dnsrewrite=NOERROR;MX;10 mx.example
        ||txt.example^$dnsrewrite=NOERROR;TXT;v=hello
        ||_sip._tcp.example^$dnsrewrite=NOERROR;SRV;5 60 5060 sip.example
        ||9.2.0.192.in-addr.arpa^$dnsrewrite=NOERROR;PTR;host.example
        """, up)
        let mx = await p.resolve(ednsQuery("mail.example", type: 15, dnssecOK: true))
        #expect(records(mx).first?.1 == 15 && records(mx).first?.2 == [0, 10] + dnsName("mx.example"))
        #expect(!flags(mx).ad && ede(mx) == 4)
        #expect(records(await p.resolve(makeQuery("txt.example", type: 16))).first?.2 == [7] + Array("v=hello".utf8))
        #expect(records(await p.resolve(makeQuery("_sip._tcp.example", type: 33))).first?.2 == [0, 5, 0, 60, 0x13, 0xC4] + dnsName("sip.example"))
        #expect(records(await p.resolve(makeQuery("9.2.0.192.in-addr.arpa", type: 12))).first?.2 == dnsName("host.example"))
        let none = await p.resolve(makeQuery("mail.example", type: 1))
        #expect(records(none).isEmpty && flags(none).rcode == 0)                  // NODATA for the other types
        #expect(up.calls == 0 && p.stats().rewritten == 5 && p.stats().total == 5 && p.stats().accounted == 5)     // five queries
    }

    @Test func aliasRewritesResolveTheTarget() async throws {
        let up = MockUpstream { q in
            let p = DNSWire.parse([UInt8](q))!
            #expect(p.dnssecOK)                                              // DO travels with the alias lookup
            return qname(q) == "new.example" ? answer(q, [(1, [192, 0, 2, 44]), (46, [0, 1, 2, 3])]) : nil
        }
        let p = pipeline("||old.example^$dnsrewrite=new.example\n", up)
        let r = await p.resolve(ednsQuery("old.example", dnssecOK: true))
        let rr = records(r)
        #expect(rr.count == 2)                                               // RRSIG of the target is left out: the alias is not signed
        #expect(rr[0].0 == "old.example" && rr[0].1 == 5 && rr[0].2 == dnsName("new.example"))
        #expect(rr[1].0 == "new.example" && rr[1].1 == 1 && rr[1].2 == [192, 0, 2, 44])
        #expect(!flags(r).ad && ede(r) == 4 && up.calls == 1)
        let again = await p.resolve(ednsQuery("old.example", dnssecOK: true))
        #expect(records(again).count == 2 && up.calls == 1)                 // the target's answer came from the cache
        let cname = await p.resolve(makeQuery("old.example", type: 5))
        #expect(records(cname).map(\.1) == [5] && up.calls == 1)
        let s = p.stats()
        #expect(s.total == s.accounted)
    }

    @Test func aliasChainsAreLocalBoundedAndLoopFree() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 0, 2, 1])]) }
        let p = pipeline("""
        ||a.example^$dnsrewrite=b.example
        ||b.example^$dnsrewrite=c.example
        ||c.example^$dnsrewrite=192.0.2.5
        ||loop1.example^$dnsrewrite=loop2.example
        ||loop2.example^$dnsrewrite=loop1.example
        ||to-blocked.example^$dnsrewrite=ads.tracker.example
        ||tracker.example^
        """ + (0..<9).map { "\n||h\($0).example^$dnsrewrite=h\($0 + 1).example" }.joined(), up)
        let chain = records(await p.resolve(makeQuery("a.example")))
        #expect(chain.map(\.1) == [5, 5, 1] && chain.last?.0 == "c.example" && chain.last?.2 == [192, 0, 2, 5])
        #expect(flags(await p.resolve(makeQuery("loop1.example"))).rcode == 2)
        #expect(flags(await p.resolve(makeQuery("h0.example"))).rcode == 2)      // 9 hops: over the bound
        _ = await p.resolve(makeQuery("to-blocked.example"))
        #expect(p.stats().blocked == 1 && up.calls == 0)
    }

    @Test func theAliasTargetsAnswerIsFiltered() async {
        let up = MockUpstream { q in answer(q, [(5, dnsName("edge.tracker.example")), (1, [192, 0, 2, 1])]) }
        let p = pipeline("||old.example^$dnsrewrite=new.example\n||tracker.example^\n", up)
        _ = await p.resolve(makeQuery("old.example"))
        #expect(p.stats().blocked == 1 && p.stats().rewritten == 0)
    }

    @Test func nxdomainForTheTargetIsPassedOnWithTheAlias() async {
        let up = MockUpstream { q in answer(q, [], rcode: 3) }
        let p = pipeline("||old.example^$dnsrewrite=gone.example\n", up)
        let r = await p.resolve(makeQuery("old.example"))
        #expect(flags(r).rcode == 3 && records(r).map(\.1) == [5])
    }

    /// The target's answer passes the same guards as a direct query: public data never answers for a private name, an answer
    /// from a route that changed in flight is not delivered (A45-01), and neither kind is stored.
    @Test func theTargetsAnswerPassesTheDirectQueryGuards() async {
        let up = MockUpstream { q in answer(q, [(5, dnsName("db.corp.example")), (1, [192, 0, 2, 7])]) }
        let p = pipeline("||go.example^$dnsrewrite=public.example\n", up)
        let corp = MockUpstream { q in answer(q, [(1, [10, 0, 0, 7])]) }
        p.setForwarders([(domain: "corp.example", upstream: corp, name: "corp")])
        #expect(flags(await p.resolve(makeQuery("go.example"))).rcode == 5)
        #expect(flags(await p.resolve(makeQuery("go.example"))).rcode == 5)
        #expect(up.calls == 2 && corp.calls == 0, "refused answers are not cached")

        let holder = PipelineHolder()
        let moving = MockUpstream { q in
            holder.p?.setForwarders([(domain: "moved.example", upstream: MockUpstream { _ in nil }, name: "moved")])   // the route changes in flight
            return answer(q, [(1, [192, 0, 2, 8])])
        }
        let m = pipeline("||go.example^$dnsrewrite=a.moved.example\n", moving); holder.p = m
        #expect(flags(await m.resolve(makeQuery("go.example"))).rcode == 2)
        #expect(m.stats().failedBy[FailureCause.routingChanged] == 1 && moving.calls == 1)
    }

    /// Rebinding protection exempts an alias answer when the target is an exception or a special-use name, not only the query name.
    @Test func rebindingExemptionsApplyToTheAliasTarget() async {
        let up = MockUpstream { q in answer(q, [(1, [192, 168, 1, 5])]) }
        let p = pipeline("||myplex.example^$dnsrewrite=box.plex.direct\n||evil.example^$dnsrewrite=inside.example\n", up,
                         rebinding: true, rebindingExceptions: ["plex.direct"])
        let ok = await p.resolve(makeQuery("myplex.example"))
        #expect(records(ok).map(\.1) == [5, 1] && records(ok).last?.2 == [192, 168, 1, 5])
        let replaced = await p.resolve(ednsQuery("evil.example", type: 1, dnssecOK: false))
        #expect(records(replaced).isEmpty && ede(replaced) == 15)
        #expect(p.stats().blocked == 1 && p.stats().rewritten == 1)
    }
}

@Suite struct Phase1PipelineInspectTests {
    @Test func inspectUsesTheLivePolicyAndRouting() {
        let p = pipeline("||ads.example^\n", MockUpstream { _ in nil }, rebinding: true)
        #expect(p.inspect(.init(name: "x.ads.example", qtype: 1)).decision == .blocked)
        #expect(p.inspect(.init(name: "_dns.resolver.arpa", qtype: 64)).decision == .protocolGuard)
        #expect(p.inspect(.init(name: "evil.example", qtype: 1, answers: ["192.168.0.1"])).decision == .blocked)
        p.setForwarders([(domain: "corp.example", upstream: MockUpstream { _ in nil }, name: "corp")])
        #expect(p.inspect(.init(name: "a.corp.example", qtype: 1, answers: ["10.0.0.1"])).decision == .notMatched)    // private route: exempt
        p.setPolicy(filter: compiled("||other.example^\n"), runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        #expect(p.inspect(.init(name: "x.ads.example", qtype: 1)).decision == .notMatched)                          // the new generation answers
    }
}

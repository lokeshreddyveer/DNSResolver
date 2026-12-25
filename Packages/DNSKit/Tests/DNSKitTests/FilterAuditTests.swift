import CryptoKit
import Foundation
import Testing
@testable import DNSFilterCore
@testable import DNSProxyCore
@testable import Persistence

@Suite struct FilterAuditTests {
    private func compile(_ text: String) -> CompiledFilter {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &rules, report: &rep)
        return FilterCompiler.compile(rules).0
    }
    private func name(_ s: String) -> [UInt8] { Array(s.utf8) }

    @Test func listRulesCannotRedirect() {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse("203.0.113.5 bank.example\n||x.example^$dnsrewrite=203.0.113.9\n0.0.0.0 ads.example\n", into: &rules, report: &rep)
        let f = FilterCompiler.compile(RuleParser.blocklistOnly(rules)).0
        #expect(f.verdict(name: name("bank.example"), qtype: 1) == .blocked)
        #expect(f.verdict(name: name("x.example"), qtype: 1) == .none)
        #expect(f.verdict(name: name("ads.example"), qtype: 1) == .blocked)
    }

    @Test func manyDnstypesNeitherCrashNorMultiply() {
        let f = compile("||x.example^$dnstype=" + Array(repeating: "A", count: 400).joined(separator: "|") + "\n")
        let blob = FilterBlob.encode(f)
        #expect((try? FilterBlob.decode(blob)) != nil)
        #expect(f.verdict(name: name("x.example"), qtype: 1) == .blocked)
        #expect(f.verdict(name: name("x.example"), qtype: 28) == .none)
    }

    @Test func emptyDnstypeIsRefused() {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse("||x.example^$dnstype=\n", into: &rules, report: &rep)
        #expect(rules.isEmpty && rep.unsupported == 1)
    }

    @Test func typedRewriteIsKept() throws {
        let f = compile("||nas.home^$dnstype=A,dnsrewrite=192.168.1.5\n||nas.home^$dnstype=AAAA,dnsrewrite=NOERROR;;\n")
        let g = try FilterBlob.decode(FilterBlob.encode(f))
        for filter in [f, g] {
            #expect(filter.verdict(name: name("nas.home"), qtype: 1) == .rewrite([.a([192, 168, 1, 5])]))
            #expect(filter.verdict(name: name("nas.home"), qtype: 28) == .rewrite([.rcode(.noError)]))
            #expect(filter.verdict(name: name("nas.home"), qtype: 16) == .none)
        }
    }

    @Test func importantAllowBeatsImportantBlock() {
        let f = compile("||x.example^$important\n@@||x.example^$important\n")
        #expect(f.verdict(name: name("x.example"), qtype: 1) == .allowed)
    }

    @Test func duplicateRewritesAreMerged() {
        let f = compile("||a.example^$dnsrewrite=1.2.3.4\n||a.example^$dnsrewrite=1.2.3.4\n")
        #expect(f.verdict(name: name("a.example"), qtype: 1) == .rewrite([.a([1, 2, 3, 4])]))
    }

    @Test func typedLookupUsesSubdomainSuffix() {
        let f = compile("||x.example^$dnstype=TXT\n")
        #expect(f.verdict(name: name("a.b.x.example"), qtype: 16) == .blocked)
        #expect(f.verdict(name: name("a.b.x.example"), qtype: 1) == .none)
    }

    @Test func structurallyBadBlobWithValidChecksumIsRejected() throws {
        var blob = FilterBlob.encode(compile("||x.example^$dnstype=A\n"))
        // Replace the body's last byte (the typed rule's rewrite tag) with an invalid tag, then re-seal the checksum.
        var body = blob.prefix(blob.count - 32)
        body[body.count - 1] = 9
        blob = Data(body) + Data(SHA256.hash(data: body))
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(blob) }
    }

    @Test func listTextHandlesLatin1AndBOM() {
        let latin = Data([0xEF, 0xBB, 0xBF] + Array("||a.example^ ".utf8) + [0xE9] + Array("\n||b.example^\n".utf8))
        let t = FilterTextDecoder.decode(latin)
        #expect(t?.hasPrefix("||a.example") == true)
    }

    @Test func udpReplyIsTruncatedToTheClientLimit() {
        let q = { () -> [UInt8] in
            var q: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
            for l in "x.example".split(separator: ".") { q.append(UInt8(l.count)); q += Array(l.utf8) }
            return q + [0, 0, 1, 0, 1]
        }()
        var big = q; big[2] |= 0x80; big[7] = 1        // one answer
        big += [UInt8](repeating: 0, count: 700)
        #expect(DNSWire.udpLimit(query: q) == 512)
        let cut = DNSWire.fitUDP(big, limit: 512)
        #expect(cut.count < 512 && cut[2] & 0x02 != 0 && cut[7] == 0)
        #expect(DNSWire.fitUDP(q, limit: 512) == q)
    }

    @Test func unreadableFilterSettingsAreBackedUp() {
        let d = UserDefaults(suiteName: TestPreferences.name("audit-filter"))!
        d.set(Data("not json".utf8), forKey: "filter.settings.v1")
        _ = FilterSettingsStore(defaults: d).load()
        #expect(d.data(forKey: "filter.settings.v1.unreadable-backup") != nil)
    }
}

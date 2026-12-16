@testable import DNSFilterCore
import Foundation
import Testing

private func compile(_ text: String) -> (CompiledFilter, ParseReport) {
    var rules: [FilterRule] = []; var rep = ParseReport()
    RuleParser.parse(text, into: &rules, report: &rep)
    return (FilterCompiler.compile(rules).0, rep)
}
private func v(_ f: CompiledFilter, _ n: String, _ t: UInt16 = 1) -> FilterVerdict { f.verdict(name: Array(n.utf8), qtype: t) }

@Suite struct FilterRuleTests {
    @Test func hostsAndDomainsMatchExactOnly() {
        let (f, r) = compile("# c\n0.0.0.0 ads.example.com tracker.example.com\n127.0.0.1 localhost\nplain.example.net\n")
        #expect(r.rules == 3)
        #expect(v(f, "ads.example.com") == .blocked)
        #expect(v(f, "x.ads.example.com") == .none)      // hosts lines do not cover subdomains
        #expect(v(f, "plain.example.net") == .blocked)
        #expect(v(f, "localhost") == .none)
    }
    @Test func adguardSuffixRulesCoverSubdomains() {
        let (f, _) = compile("||example.org^\n")
        #expect(v(f, "example.org") == .blocked)
        #expect(v(f, "a.b.example.org") == .blocked)
        #expect(v(f, "notexample.org") == .none)
        #expect(v(f, "example.org.evil.com") == .none)
    }
    @Test func allowOverridesBlockButImportantOverridesAllow() {
        let (f, _) = compile("||ads.example^\n@@||ok.ads.example^\n||ok.ads.example^$important\n@@||b.example^\n||b.example^\n||c.example^$important\n@@||c.example^\n")
        #expect(v(f, "ads.example") == .blocked)
        #expect(v(f, "ok.ads.example") == .blocked)       // important wins over the allow
        #expect(v(f, "b.example") == .allowed)
        #expect(v(f, "c.example") == .blocked)
    }
    @Test func allowlistExactDoesNotAllowSubdomains() {
        let (f, _) = compile("||example.org^\n@@|example.org^\n")
        #expect(v(f, "example.org") == .allowed)
        #expect(v(f, "www.example.org") == .blocked)
    }
    @Test func badfilterDisablesTheMatchingRule() {
        let (f, _) = compile("||example.org^\n||example.org^$badfilter\n||other.org^\n")
        #expect(v(f, "example.org") == .none)
        #expect(v(f, "other.org") == .blocked)
    }
    @Test func dnstypeRestrictsByRecordType() {
        let (f, _) = compile("||only-aaaa.example^$dnstype=AAAA\n")
        #expect(v(f, "only-aaaa.example", 28) == .blocked)
        #expect(v(f, "only-aaaa.example", 1) == .none)
    }
    @Test func rewrites() {
        let (f, _) = compile("||router.home^$dnsrewrite=192.168.1.1\n||gone.example^$dnsrewrite=NXDOMAIN\n||v6.example^$dnsrewrite=NOERROR;AAAA;2001:db8::1\n10.0.0.5 nas.home\n")
        #expect(v(f, "router.home") == .rewrite([.a([192, 168, 1, 1])]))
        #expect(v(f, "gone.example") == .rewrite([.rcode(.nameError)]))
        #expect(v(f, "v6.example", 28) == .rewrite([.aaaa([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]))
        #expect(v(f, "v6.example", 1) == .rewrite([.rcode(.noError)]))     // name rewritten, but no A record to give
        #expect(v(f, "nas.home") == .rewrite([.a([10, 0, 0, 5])]))
    }
    @Test func unsupportedSyntaxIsSkippedAndCounted() {
        // Phase 1: regular expressions and wildcards became supported; the rest is still skipped and counted.
        let (f, r) = compile("/ads[0-9]+\\.com/\n||x.example^$client=1.2.3.4\n||mid.*.example^\n||ex.example/path\n||bad!x.example^\n||fine.example^\n")
        #expect(r.unsupported == 3)
        #expect(f.ruleCount == 3)
        #expect(v(f, "fine.example") == .blocked)
        #expect(v(f, "ads12.com") == .blocked && v(f, "mid.x.example") == .blocked)
        #expect(v(f, "x.example") == .none)
    }
    @Test func caseAndTrailingDotAreNormalized() {
        let (f, _) = compile("||Example.ORG.^\n")
        #expect(v(f, "example.org") == .blocked)
    }
}

@Suite struct FilterBlobTests {
    @Test func roundTrips() throws {
        let (f, _) = compile("||a.example^\n@@||b.example^\n0.0.0.0 c.example\n||d.example^$dnstype=A\n||r.example^$dnsrewrite=1.2.3.4\n")
        let g = try FilterBlob.decode(FilterBlob.encode(f))
        #expect(g.ruleCount == f.ruleCount)
        for n in ["a.example", "b.example", "c.example", "x.a.example", "r.example", "zzz.example"] { #expect(v(g, n) == v(f, n)) }
        #expect(v(g, "d.example", 1) == .blocked)
    }
    @Test func rejectsCorruptionAndTruncation() throws {
        let (f, _) = compile("||a.example^\n")
        var d = FilterBlob.encode(f)
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(d.dropLast(3)) }
        d[10] ^= 0xFF
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(d) }
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(Data()) }
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(Data(repeating: 0x41, count: 200)) }
    }
}

@Suite struct CollisionSafeMatchingTests {
    @Test func sipHashMatchesTheReferenceVectors() {
        let key = HashKey.reference
        #expect(DomainHash.siphash24([], key) == 0x726fdb47dd0e0e31)
        #expect(DomainHash.siphash24(Array(0..<15), key) == 0xa129ca6149be45e5)
    }
    @Test func suffixWalkEqualsHashingEachSuffixDirectly() {
        let key = HashKey.random()
        for name in ["a.b.example.org", "x", "averyveryverylongsubdomainlabel.another-long-label.example.co.uk", "a.b"] {
            let bytes = Array(name.utf8)
            var seen: [UInt64] = []; var starts: [Int] = []
            DomainHash.forEachSuffix(bytes, key: key) { h, s in seen.append(h); starts.append(s); return true }
            var expected: [UInt64] = []; var es: [Int] = []
            var i = bytes.count
            while i > 0 { i -= 1; if i == 0 || bytes[i - 1] == 0x2E { expected.append(DomainHash.hash(Array(bytes[i...]), key: key)); es.append(i) } }
            #expect(seen == expected && starts == es, "\(name)")
        }
    }
    /// Every hash is forced to 0, so every rule collides with every name. Exact verification must still decide correctly.
    @Test func forcedCollisionsNeverCauseAWrongMatch() {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse("||blocked.example^\n|only.exact.example^\n*.sub.example\n@@||allowed.blocked.example^\n", into: &rules, report: &rep)
        let f = FilterCompiler.compile(rules, degenerate: true).0
        func q(_ n: String) -> FilterVerdict { f.verdict(name: Array(n.utf8), qtype: 1) }
        #expect(q("blocked.example") == .blocked)
        #expect(q("a.b.blocked.example") == .blocked)
        #expect(q("allowed.blocked.example") == .allowed)
        #expect(q("notblocked.example") == .none)           // label boundary
        #expect(q("blocked.example.evil.com") == .none)
        #expect(q("example") == .none)
        #expect(q("only.exact.example") == .blocked)
        #expect(q("x.only.exact.example") == .none)
        #expect(q("sub.example") == .none)                  // wildcard excludes the apex
        #expect(q("a.sub.example") == .blocked)
        #expect(q("zzzzzzzz.example") == .none)             // same hash (0), same length class, different bytes
        #expect(q("blockee.example") == .none)              // same length as "blocked.example", one byte different
    }
    @Test func blobStoresDomainsNotHashes() throws {
        let (f, _) = compile("||blocked.example^\n")
        let blob = FilterBlob.encode(f)
        #expect(blob.range(of: Data("blocked.example".utf8)) != nil)
        // Two loads use different random keys and still agree.
        let a = try FilterBlob.decode(blob), b = try FilterBlob.decode(blob)
        #expect(a.key != b.key && a == b)
        #expect(v(a, "x.blocked.example") == .blocked && v(b, "x.blocked.example") == .blocked)
    }
    @Test func decodeRejectsNonCanonicalOrUnsortedNames() throws {
        func blob(_ names: [[UInt8]]) -> Data {
            var f = CompiledFilter()
            f.block.suffix = DomainSet(domains: names, key: f.key)
            f.recount()
            return FilterBlob.encode(f)
        }
        _ = try FilterBlob.decode(blob([Array("ok.example".utf8)]))
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(blob([Array("Upper.example".utf8)])) }
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(blob([Array("trailing.dot.".utf8)])) }
        #expect(throws: FilterBlobError.self) { try FilterBlob.decode(blob([Array("a..b".utf8)])) }
    }
}

@Suite struct NormalizationTests {
    @Test func caseAndTrailingDot() {
        #expect(DomainHash.normalize("EXAMPLE.Org.").map { String(decoding: $0, as: UTF8.self) } == "example.org")
        #expect(DomainHash.normalize("..") == nil && DomainHash.normalize("") == nil && DomainHash.normalize(".") == nil)
        #expect(DomainHash.normalize("a..b") == nil && DomainHash.normalize(".a.b") == nil)
        #expect(DomainHash.normalize(String(repeating: "a", count: 64) + ".com") == nil)
        #expect(DomainHash.normalize("bad host.com") == nil && DomainHash.normalize("a/b.com") == nil)
    }
    @Test func internationalNamesBecomePunycode() {
        #expect(DomainHash.normalize("münchen.de").map { String(decoding: $0, as: UTF8.self) } == "xn--mnchen-3ya.de")
        #expect(DomainHash.normalize("MÜNCHEN.de").map { String(decoding: $0, as: UTF8.self) } == "xn--mnchen-3ya.de")
        #expect(DomainHash.normalize("例え.jp").map { String(decoding: $0, as: UTF8.self) } == "xn--r8jz45g.jp")
        let (f, r) = compile("||münchen.de^\n")
        #expect(r.unsupported == 0 && v(f, "xn--mnchen-3ya.de") == .blocked && v(f, "www.xn--mnchen-3ya.de") == .blocked)
    }
    @Test func subdomainBoundariesAndWildcards() {
        let (f, _) = compile("||example.org^\n*.only-below.net\n||*.cdn.example.com^\n|exact.io^\n")
        #expect(v(f, "example.org") == .blocked && v(f, "a.example.org") == .blocked)
        #expect(v(f, "badexample.org") == .none && v(f, "example.org.evil") == .none && v(f, "org") == .none)
        #expect(v(f, "only-below.net") == .none && v(f, "x.only-below.net") == .blocked && v(f, "y.x.only-below.net") == .blocked)
        #expect(v(f, "cdn.example.com") == .none && v(f, "a.cdn.example.com") == .blocked)
        #expect(v(f, "exact.io") == .blocked && v(f, "www.exact.io") == .none)
    }
    @Test func hostsLinesAreExactOnly() {
        let (f, _) = compile("0.0.0.0 ads.example\nplain.example\n")
        #expect(v(f, "ads.example") == .blocked && v(f, "x.ads.example") == .none)
        #expect(v(f, "plain.example") == .blocked && v(f, "x.plain.example") == .none)
    }
    @Test func precedenceMatrix() {
        let (f, _) = compile("||a.example^\n@@||a.example^\n||b.example^$important\n@@||b.example^\n||c.example^\n@@||sub.c.example^\n||r.example^\n||r.example^$dnsrewrite=NXDOMAIN\n@@||r.example^\n")
        #expect(v(f, "a.example") == .allowed)                       // allow beats block
        #expect(v(f, "b.example") == .blocked)                       // $important beats allow
        #expect(v(f, "c.example") == .blocked && v(f, "sub.c.example") == .allowed)
        #expect(v(f, "r.example") == .rewrite([.rcode(.nameError)])) // rewrite beats everything
    }
    @Test func typedRulesVerifyBytesToo() {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse("||t.example^$dnstype=AAAA\n", into: &rules, report: &rep)
        let f = FilterCompiler.compile(rules, degenerate: true).0
        #expect(f.verdict(name: Array("t.example".utf8), qtype: 28) == .blocked)
        #expect(f.verdict(name: Array("t.example".utf8), qtype: 1) == .none)
        #expect(f.verdict(name: Array("u.example".utf8), qtype: 28) == .none)
    }
}

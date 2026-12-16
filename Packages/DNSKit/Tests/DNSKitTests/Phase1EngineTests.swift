import CryptoKit
@testable import DNSFilterCore
import Foundation
import Testing

/// Phase 1: the filtering engine (parser, patterns, precedence, rewrites, address rules, blob, inspector, validator).
/// Synthetic names only (`.example`, `.test`, documentation addresses).
private func p1(_ text: String) -> (CompiledFilter, ParseReport) {
    var rules: [FilterRule] = []; var rep = ParseReport(collectProblems: true)
    RuleParser.parse(text, into: &rules, report: &rep)
    return (FilterCompiler.compile(rules).0, rep)
}
private func v(_ f: CompiledFilter, _ n: String, _ t: UInt16 = 1) -> FilterVerdict { f.verdict(name: Array(n.utf8), qtype: t) }
private func b(_ s: String) -> [UInt8] { Array(s.utf8) }

@Suite struct Phase1PatternTests {
    @Test func wildcardsFollowAdGuardAnchors() {
        let (f, r) = p1("||ads*.example^\n|cdn-*.test^\n*track*\n")
        #expect(r.unsupported == 0 && r.rules == 3)
        #expect(v(f, "ads1.example") == .blocked)
        #expect(v(f, "x.ads-eu.example") == .blocked)         // `||` = start of any label
        #expect(v(f, "bads1.example") == .none)                // not on a label boundary
        #expect(v(f, "ads1.example.org") == .none)             // `^` ends the name
        #expect(v(f, "cdn-7.test") == .blocked)
        #expect(v(f, "x.cdn-7.test") == .none)                 // `|` = start of the name
        #expect(v(f, "mytracker.example.org") == .blocked)     // keyword
        #expect(v(f, "tra-ck.example") == .none)
    }

    @Test func regularExpressionsMatchLikeASearch() throws {
        let (f, r) = p1("/^ad[0-9]+\\./\n/(^|\\.)metrics\\.test$/\n@@/^ad7\\./\n")
        #expect(r.unsupported == 0)
        #expect(v(f, "ad12.example") == .blocked)
        #expect(v(f, "bad12.example") == .none)
        #expect(v(f, "ad7.example") == .allowed)
        #expect(v(f, "metrics.test") == .blocked && v(f, "a.metrics.test") == .blocked && v(f, "ametrics.test") == .none)
        // Case-insensitive, and the source is kept as written (\D is not \d).
        let p = try HostPattern.regex("^\\D+$")
        #expect(p.matches(b("abc")) && !p.matches(b("a1c")))
        #expect(try HostPattern.regex("ABC").matches(b("xabcx")))
    }

    @Test func constructsThatNeedBacktrackingAreRefusedWithAReason() {
        for (re, fragment) in [("(a)\\1", "back-references"), ("a(?=b)", "look-around"), ("\\bads", "word boundaries"), ("a{40}", "above 32"),
                               ("a*+", "possessive"), ("[b-a]", "reversed"), ("(ab", "unbalanced"), ("ab)", "unbalanced")] {
            #expect(throws: HostPattern.CompileError.self) { try HostPattern.regex(re) }
            let (_, r) = p1("/\(re)/\n")
            #expect(r.unsupported == 1)
            #expect(r.problems.first?.reason.contains(fragment) == true, "\(re): \(r.problems.first?.reason ?? "-")")
        }
    }

    /// Patterns that make a backtracking engine take exponential time run in time linear in the name here.
    @Test func catastrophicPatternsStayLinear() throws {
        let name = b(String(repeating: "a", count: 250))
        for re in ["(a+)+$", "(a|aa)*b", "(a*)*c", "^(a|a?)+$z", "(.*a){6}x"] {
            let p = try HostPattern.regex(re)
            let t0 = DispatchTime.now().uptimeNanoseconds
            for _ in 0..<100 { _ = p.matches(name) }
            let per = Double(DispatchTime.now().uptimeNanoseconds - t0) / 100
            #expect(per < 200_000, "\(re): \(per) ns per match")          // a 250-byte name, under 0.2 ms even in a debug build
        }
        #expect(try HostPattern.regex("(a+)+$").matches(name))
        #expect(try !HostPattern.regex("(a|aa)*b").matches(name))
    }

    @Test func automatonBoundsRefusePatternsThatWouldExplode() {
        // (a|b)*a(a|b){k} needs 2^k deterministic states.
        #expect(throws: HostPattern.CompileError.self) { try HostPattern.regex("(a|b)*a(a|b){12}") }
        #expect((try? HostPattern.regex("(a|b)*a(a|b){3}")) != nil)
        #expect(throws: HostPattern.CompileError.self) { try HostPattern.regex(String(repeating: "x", count: 600)) }
    }

    /// The automaton decides exactly what a regular-expression engine decides, on many names and a set of expressions.
    @Test func agreesWithFoundationRegex() throws {
        let exprs = ["^ad[0-9]+\\.", "(^|\\.)cdn\\.example$", "track", "^[a-z]{2,4}-[0-9]+\\.test$", "x.?y", "^(foo|bar)+\\.", "[^.]+\\.[^.]+$",
                     "\\d{3}", "^a.*z$", "(ab|cd)e?f", "\\w+-\\w+", "^$", "ex[ae]mple"]
        var seed: UInt64 = 7
        func next() -> UInt64 { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return seed >> 33 }
        let alphabet = Array("abcdefxyz0123456789-.".utf8)
        var names: [[UInt8]] = ["ad12.example", "cdn.example", "x.cdn.example", "tracker.test", "ab-12.test", "foobar.example", "a.b", "xy", "xzy", "abef", "cdf", "example", "exemple", "123"].map { b($0) }
        for _ in 0..<1500 { names.append((0..<(Int(next() % 20) + 1)).map { _ in alphabet[Int(next() % UInt64(alphabet.count))] }) }
        for e in exprs {
            let mine = try HostPattern.regex(e)
            let theirs = try NSRegularExpression(pattern: e, options: [.caseInsensitive])
            for n in names {
                let s = String(decoding: n, as: UTF8.self)
                let expected = theirs.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
                #expect(mine.matches(n) == expected, "\(e) on \(s)")
            }
        }
    }

    @Test func surgeAndShadowrocketDomainLines() {
        let (f, r) = p1("DOMAIN-SUFFIX,ads.example,REJECT\nDOMAIN,exact.example\nDOMAIN-KEYWORD,beacon,REJECT-TINYGIF\nDOMAIN-SUFFIX,cn.example,DIRECT\nDOMAIN-WILDCARD,img?.test\nIP-CIDR,198.51.100.0/24,REJECT,no-resolve\nUSER-AGENT,x*,REJECT\n")
        #expect(v(f, "x.ads.example") == .blocked && v(f, "exact.example") == .blocked && v(f, "a.exact.example") == .none)
        #expect(v(f, "abeacon.example") == .blocked)
        #expect(v(f, "a.cn.example") == .none)                 // DIRECT routes traffic: not a DNS rule
        #expect(v(f, "img1.test") == .blocked && v(f, "img12.test") == .none)
        #expect(f.ipBlock.count == 1)
        #expect(r.problems.contains { $0.reason.contains("DIRECT") })
        #expect(r.unsupported == 2)                             // DIRECT and USER-AGENT
    }

    /// P1-02: a wildcard becomes regex source only through `globRegex`, so a list line cannot smuggle regex syntax in, and "."
    /// is a literal dot.
    @Test func wildcardsCannotInjectRegexSyntax() {
        let (f, r) = p1("DOMAIN-WILDCARD,img(1|2)?.test\nDOMAIN-WILDCARD,a.b?.test\n")
        #expect(r.unsupported == 1 && r.problems.first?.reason.contains("not a valid wildcard") == true)
        #expect(v(f, "a.b1.test") == .blocked && v(f, "axb1.test") == .none && v(f, "img1.test") == .none)
        let (g, s) = p1("(a|b)*.example = 192.0.2.1\nx?.example = 192.0.2.2\n")
        #expect(s.unsupported == 1 && s.problems.first?.reason.contains("not a valid wildcard") == true)
        #expect(v(g, "x1.example") != .none && v(g, "a.example") == .none && v(g, "b1.example") == .none)
    }
}

@Suite struct Phase1ModifierTests {
    @Test func denyallowExcludesDomains() {
        // Separate lists: "*$denyallow=com|net" alone already blocks sub.example.org (it is neither .com nor .net).
        let (f, _) = p1("*$denyallow=com|net\n")
        #expect(v(f, "anything.test") == .blocked && v(f, "sub.example.org") == .blocked)
        #expect(v(f, "a.com") == .none && v(f, "net") == .none)
        let (g, _) = p1("||example.org^$denyallow=sub.example.org\n")
        #expect(v(g, "example.org") == .blocked && v(g, "x.example.org") == .blocked)
        #expect(v(g, "sub.example.org") == .none && v(g, "a.sub.example.org") == .none && v(g, "asub.example.org") == .blocked)
    }

    @Test func dnstypeExclusions() {
        let (f, _) = p1("||only.example^$dnstype=~A|~CNAME\n||mixed.example^$dnstype=~A|AAAA\n")
        #expect(v(f, "only.example", 1) == .none && v(f, "only.example", 5) == .none)
        #expect(v(f, "only.example", 28) == .blocked && v(f, "only.example", 65) == .blocked)
        #expect(v(f, "mixed.example", 28) == .blocked && v(f, "mixed.example", 16) == .none)   // AdGuard: "~A|AAAA" is "AAAA"
    }

    @Test func rewriteExceptions() {
        let (f, _) = p1("||home.example^$dnsrewrite=192.0.2.1\n||home.example^$dnsrewrite=192.0.2.2\n@@||a.home.example^$dnsrewrite\n@@||b.home.example^$dnsrewrite=192.0.2.1\n")
        #expect(v(f, "home.example") == .rewrite([.a([192, 0, 2, 1]), .a([192, 0, 2, 2])]))
        #expect(v(f, "a.home.example") == .none)
        #expect(v(f, "b.home.example") == .rewrite([.a([192, 0, 2, 2])]))
    }

    @Test func clientModifiersAreRefusedWithReasons() {
        let (_, r) = p1("||x.example^$client=192.0.2.1\n||y.example^$ctag=device_pc\n||z.example^$respgeo=US\n||w.example^$removeparam=x\n")
        #expect(r.unsupported == 4 && r.problems.count == 4)
        #expect(r.problems[0].line == 1 && r.problems[3].line == 4 && r.problems[3].reason.contains("removeparam"))
    }

    @Test func badfilterReachesPatternsAndAddressRules() {
        let (f, _) = p1("||ads*.example^\n||ads*.example^$badfilter\n198.51.100.7\n198.51.100.7$badfilter\n")
        #expect(v(f, "ads1.example") == .none && f.ipBlock.isEmpty)
    }

    @Test func normalizationAndInvalidNames() {
        let (f, r) = p1("||Ex-AMPLE.Test.^\n||münchen.example^\n||bad_label!.example^\n||a..b^\n")
        #expect(v(f, "ex-ample.test") == .blocked)
        #expect(v(f, "xn--mnchen-3ya.example") == .blocked)
        #expect(r.unsupported == 2 && r.problems.allSatisfy { $0.reason.contains("not a valid") })
    }
}

@Suite struct Phase1RewriteTests {
    @Test func recordRewrites() {
        let (f, r) = p1("""
        ||alias.example^$dnsrewrite=target.example
        ||c.example^$dnsrewrite=NOERROR;CNAME;t.example
        ||mail.example^$dnsrewrite=NOERROR;MX;10 mx.example
        ||txt.example^$dnsrewrite=NOERROR;TXT;hello world
        ||_sip._tcp.example^$dnsrewrite=NOERROR;SRV;10 60 5060 sip.example
        ||4.2.0.192.in-addr.arpa^$dnsrewrite=NOERROR;PTR;host.example
        """)
        #expect(r.unsupported == 0)
        #expect(v(f, "alias.example") == .rewrite([.cname(b("target.example"))]))
        #expect(v(f, "c.example", 28) == .rewrite([.cname(b("t.example"))]))
        #expect(v(f, "mail.example", 15) == .rewrite([.mx(preference: 10, exchange: b("mx.example"))]))
        #expect(v(f, "mail.example", 1) == .rewrite([.rcode(.noError)]))
        #expect(v(f, "txt.example", 16) == .rewrite([.txt([b("hello world")])]))
        #expect(v(f, "_sip._tcp.example", 33) == .rewrite([.srv(priority: 10, weight: 60, port: 5060, target: b("sip.example"))]))
        #expect(v(f, "4.2.0.192.in-addr.arpa", 12) == .rewrite([.ptr(b("host.example"))]))
    }

    @Test func invalidRewritesAreRefusedWithReasons() {
        let (_, r) = p1("""
        ||a.example^$dnsrewrite=NOERROR;MX;70000 mx.example
        ||b.example^$dnsrewrite=NOERROR;SRV;1 1 0 sip.example
        ||c.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3
        ||d.example^$dnsrewrite=NOERROR;A;2001:db8::1
        ||e.example^$dnsrewrite=NXDOMAIN;A;192.0.2.1
        ||f.example^$dnsrewrite=not a name!
        """)
        #expect(r.unsupported == 6 && r.rules == 0)
        #expect(r.problems.map(\.line) == [1, 2, 3, 4, 5, 6])
        #expect(r.problems[2].reason.contains("HTTPS"))
    }

    @Test func mostSpecificRewriteWinsAndSameLevelAddsUp() {
        let (f, _) = p1("||example.test^$dnsrewrite=192.0.2.1\n|www.example.test^$dnsrewrite=192.0.2.2\n|www.example.test^$dnsrewrite=192.0.2.3\n*.example.test = 192.0.2.9\n")
        #expect(v(f, "www.example.test") == .rewrite([.a([192, 0, 2, 2]), .a([192, 0, 2, 3])]))
        #expect(v(f, "other.example.test") == .rewrite([.a([192, 0, 2, 1]), .a([192, 0, 2, 9])]))     // same level: suffix and subdomains
        #expect(v(f, "example.test") == .rewrite([.a([192, 0, 2, 1])]))
    }

    @Test func conflictingRewritesFollowTheOrder() {
        let (f, _) = p1("||x.example^$dnsrewrite=192.0.2.1\n||x.example^$dnsrewrite=alias.example\n||y.example^$dnsrewrite=alias.example\n||y.example^$dnsrewrite=REFUSED\n")
        #expect(v(f, "x.example") == .rewrite([.cname(b("alias.example"))]))      // a CNAME owns the name
        #expect(v(f, "y.example") == .rewrite([.rcode(.refused)]))                // an rcode beats everything
    }

    @Test func mappings() {
        let (f, r) = p1("nas.home = 192.168.1.5, fd00::5\n*.dev.test = 192.0.2.7\nold.example = new.example\n*cdn?.test = 192.0.2.8\nx.example = server:8.8.8.8\ny.example = 1.2.3.4, alias.example\n")
        #expect(v(f, "nas.home", 1) == .rewrite([.a([192, 168, 1, 5])]))
        #expect(v(f, "nas.home", 28) == .rewrite([.aaaa([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5])]))
        #expect(v(f, "a.dev.test") == .rewrite([.a([192, 0, 2, 7])]) && v(f, "dev.test") == .none)
        #expect(v(f, "old.example") == .rewrite([.cname(b("new.example"))]))
        #expect(v(f, "mycdn1.test") == .rewrite([.a([192, 0, 2, 8])]) && v(f, "mycdn12.test") == .none)
        #expect(r.unsupported == 2)
    }

    @Test func listsNeverRewrite() {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse("||a.example^$dnsrewrite=evil.example\nb.example = 192.0.2.1\n192.0.2.2 c.example\n||d.example^\n", into: &rules, report: &rep)
        let kept = RuleParser.blocklistOnly(rules)
        let f = FilterCompiler.compile(kept).0
        #expect(v(f, "a.example") == .none && v(f, "b.example") == .none)
        #expect(v(f, "c.example") == .blocked && v(f, "d.example") == .blocked)        // a hosts line with an address becomes a block
    }
}

@Suite struct Phase1PrecedenceTests {
    /// Every pair of tiers on one name: the stronger one decides, whatever the match kind.
    @Test func tierMatrix() {
        let cases: [(String, FilterVerdict)] = [
            ("||n.example^\n@@||n.example^", .allowed),
            ("||n.example^$important\n@@||n.example^", .blocked),
            ("||n.example^$important\n@@||n.example^$important", .allowed),
            ("|n.example^\n@@/^n\\./", .allowed),                                   // exact block vs regex allow: allow wins
            ("/^n\\./$important\n@@|n.example^", .blocked),                         // regex $important vs exact allow
            ("@@||example^\n||n.example^", .allowed),                               // a broad allow beats a specific block
            ("||n.example^$dnsrewrite=192.0.2.1\n||n.example^$important", .rewrite([.a([192, 0, 2, 1])])),
            ("||n.example^$dnstype=AAAA\n@@||n.example^$dnstype=A", .none),          // tested with TXT: neither rule applies
            ("*n.exam*\n@@||n.example^$denyallow=n.example", .blocked),              // denyallow removes the allow
        ]
        for (text, expected) in cases {
            let (f, _) = p1(text)
            let got = text.contains("$dnstype=AAAA") ? v(f, "n.example", 16) : v(f, "n.example")
            #expect(got == expected, "\(text)")
        }
    }

    @Test func explainAgreesWithVerdict() {
        let text = """
        ||ads.example^
        @@||ok.ads.example^
        ||ok.ads.example^$important
        /^t[0-9]+\\./
        *beacon*
        ||x.test^$dnstype=AAAA
        ||y.test^$dnstype=~A
        @@||z.test^$important
        ||z.test^$important
        *$denyallow=example|test
        ||rw.test^$dnsrewrite=192.0.2.1
        @@||n.rw.test^$dnsrewrite
        """
        let (f, _) = p1(text)
        var seed: UInt64 = 99
        func next() -> UInt64 { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return seed >> 33 }
        let labels = ["ads", "ok", "t1", "t22", "beacon", "x", "y", "z", "rw", "n", "a", "b", "mybeacons"]
        let tlds = ["example", "test", "org"]
        for _ in 0..<3000 {
            let depth = Int(next() % 3) + 1
            let name = ((0..<depth).map { _ in labels[Int(next() % UInt64(labels.count))] } + [tlds[Int(next() % 3)]]).joined(separator: ".")
            let qtype: UInt16 = [1, 28, 16, 65][Int(next() % 4)]
            let e = f.explain(name: b(name), qtype: qtype)
            #expect(e.verdict == f.verdict(name: b(name), qtype: qtype), "\(name) \(qtype)")
            if e.verdict == .blocked { #expect(e.matches.contains { $0.tier == .block || $0.tier == .important }) }
            if e.verdict == .allowed { #expect(e.matches.contains { $0.tier == .allow || $0.tier == .importantAllow }) }
        }
    }

    @Test func responseStage() {
        let (f, _) = p1("||tracker.example^\n198.51.100.0/24\n@@198.51.100.7\n2001:db8:bad::/48$important\n@@2001:db8:bad::1\n")
        #expect(f.responseDecision(qtype: 1, aliasTargets: [b("cdn.tracker.example")], addresses: []) == .alias(target: b("cdn.tracker.example"), rule: nil))
        #expect(f.responseDecision(qtype: 1, aliasTargets: [b("cdn.other.example")], addresses: [[198, 51, 100, 7]]) == .pass)
        if case .address(let net, _) = f.responseDecision(qtype: 1, aliasTargets: [], addresses: [[198, 51, 100, 8]]) { #expect(net.text == "198.51.100.0/24") } else { Issue.record("not blocked") }
        let v6 = IPNetwork.parseAddress("2001:db8:bad::1")!
        // `$important` on an address rule beats a plain allow.
        if case .address = f.responseDecision(qtype: 28, aliasTargets: [], addresses: [v6]) {} else { Issue.record("important address rule not applied") }
    }
}

@Suite struct Phase1AddressTests {
    @Test func networksAndMatching() {
        #expect(IPNetwork("10.1.2.3/8")?.text == "10.0.0.0/8")
        #expect(IPNetwork("2001:db8::1/32")?.text == "2001:db8::/32")
        #expect(IPNetwork("1.2.3.4/33") == nil && IPNetwork("1.2.3") == nil && IPNetwork("example.com") == nil && IPNetwork("1.2.3.4/+8") == nil)
        let s = AddressSet([IPNetwork("10.0.0.0/8")!, IPNetwork("10.1.0.0/16")!, IPNetwork("2001:db8::/32")!, IPNetwork("::/0")!])
        #expect(s.match([10, 1, 2, 3])?.prefix == 16)
        #expect(s.match([11, 0, 0, 1]) == nil)
        #expect(s.match(IPNetwork.parseAddress("2001:db8::5")!)?.prefix == 32)
        #expect(s.match(IPNetwork.parseAddress("fe80::1")!)?.prefix == 0)
    }

    @Test func rebindingRanges() {
        let nonPublic = ["127.0.0.1", "10.2.3.4", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.1.1", "0.0.0.0", "::1", "::", "fe80::1", "fd12:3456::1", "fc00::1",
                         "::ffff:192.168.1.1", "64:ff9b::10.0.0.1"]
        let publicOnes = ["8.8.8.8", "172.32.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1", "::ffff:8.8.8.8", "64:ff9b::8.8.8.8", "fe00::1"]
        for a in nonPublic { #expect(RebindingRanges.isNonPublic(IPNetwork.parseAddress(a)!), "\(a)") }
        for a in publicOnes { #expect(!RebindingRanges.isNonPublic(IPNetwork.parseAddress(a)!), "\(a)") }
    }
}

@Suite struct Phase1BlobTests {
    static let everything = """
    ||ads.example^
    @@||ok.ads.example^
    |exact.example^$important
    @@||imp.example^$important
    *.sub.example
    ||ads*.test^
    /^t[0-9]+\\./$important
    *beacon*$dnstype=~A
    *$denyallow=com|net
    @@||n.rw.test^$dnsrewrite
    ||rw.test^$dnsrewrite=192.0.2.1
    ||c.test^$dnsrewrite=alias.test
    ||m.test^$dnsrewrite=NOERROR;MX;5 .
    ||t.test^$dnsrewrite=NOERROR;TXT;\(String(repeating: "x", count: 300))
    ||s.test^$dnsrewrite=NOERROR;SRV;0 0 0 .
    ||p.test^$dnstype=PTR,dnsrewrite=NOERROR;PTR;h.test
    nas.home = 192.168.1.5, fd00::5
    198.51.100.0/24
    @@198.51.100.7
    2001:db8::/32$important
    """

    @Test func roundTripKeepsEveryFeature() throws {
        let (f, r) = p1(Self.everything)
        #expect(r.unsupported == 0, "\(r.problems)")
        let g = try FilterBlob.decode(FilterBlob.encode(f))
        #expect(g == f && g.ruleCount == f.ruleCount)
        for (n, t) in [("ads.example", 1), ("ok.ads.example", 1), ("ads7.test", 1), ("t9.example", 28), ("xbeacon.test", 28), ("xbeacon.test", 1), ("a.org", 1),
                       ("n.rw.test", 1), ("rw.test", 1), ("c.test", 28), ("m.test", 15), ("t.test", 16), ("s.test", 33), ("p.test", 12), ("nas.home", 28)] as [(String, UInt16)] {
            #expect(v(g, n, t) == v(f, n, t), "\(n)")
        }
        #expect(g.responseDecision(qtype: 1, aliasTargets: [], addresses: [[198, 51, 100, 9]]) != .pass)
        #expect(g.responseDecision(qtype: 1, aliasTargets: [], addresses: [[198, 51, 100, 7]]) == .pass)
    }

    /// A Build 56 (version 4) blob still loads, so the saved policy keeps protecting across the upgrade.
    @Test func version4BlobStillLoads() throws {
        var d = Data("DNSF".utf8)
        func u32(_ v: UInt32) { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        u32(4); d.append(contentsOf: [UInt8](repeating: 0, count: 8))
        for i in 0..<12 {
            if i == 0 { u32(1); d.append(11); u32(11); d.append(contentsOf: Array("ads.example".utf8)) }   // block suffix
            else { u32(0); u32(0) }
        }
        u32(1); d.append(0); d.append(1); d.append(9); d.append(contentsOf: Array("t.example".utf8)); d.append(1); u32(28); d.append(0)   // typed AAAA
        for _ in 0..<3 { u32(0) }
        d.append(contentsOf: SHA256Helper.hash(d))
        let f = try FilterBlob.decode(d)
        #expect(v(f, "x.ads.example") == .blocked)
        #expect(v(f, "t.example", 28) == .blocked && v(f, "t.example", 1) == .none)
    }

    @Test func damagedPatternsAndAddressesAreRejected() throws {
        let (f, _) = p1("/^ok\\./\n198.51.100.0/24\n")
        var blob = [UInt8](FilterBlob.encode(f))
        // Replace the regex source "^ok\." with "(ok\." (the same length): it no longer compiles, so the blob is refused.
        let src = Array("^ok\\.".utf8)
        let at = try #require(blob.firstRange(of: src))
        blob[at.lowerBound] = UInt8(ascii: "(")
        blob.removeLast(32); blob += SHA256Helper.hash(Data(blob))
        #expect(throws: FilterBlobError.corrupt) { try FilterBlob.decode(Data(blob)) }
        // A network with host bits set is not canonical.
        var b2 = [UInt8](FilterBlob.encode(f))
        let net: [UInt8] = [4, 24, 198, 51, 100, 0]
        let at2 = try #require(b2.firstRange(of: net))
        b2[at2.upperBound - 1] = 5
        b2.removeLast(32); b2 += SHA256Helper.hash(Data(b2))
        #expect(throws: FilterBlobError.corrupt) { try FilterBlob.decode(Data(b2)) }
    }

    @Test func fuzzedBlobsNeverCrash() {
        let (f, _) = p1(Self.everything)
        let base = [UInt8](FilterBlob.encode(f))
        var seed: UInt64 = 5
        for _ in 0..<3000 {
            var m = base
            for _ in 0..<3 { seed = seed &* 6364136223846793005 &+ 1442695040888963407; m[Int(seed >> 33) % (m.count - 32)] = UInt8(truncatingIfNeeded: seed >> 13) }
            m.removeLast(32); m += SHA256Helper.hash(Data(m))          // valid checksum: the structure checks must hold on their own
            _ = try? FilterBlob.decode(Data(m))
        }
    }

    @Test func patternBoundsAreEnforcedAtCompile() {
        var text = ""
        for i in 0..<(PatternIndex.maxAlways + 10) { text += "/^(a|\(i))/\n" }   // no literal at the top level: tried on every query
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &rules, report: &rep)
        let (f, c) = FilterCompiler.compile(rules)
        #expect(c.patternsRejected > 0 && f.patternCount <= PatternIndex.maxAlways)
        #expect((try? FilterBlob.decode(FilterBlob.encode(f))) != nil)
    }
}

enum SHA256Helper {
    static func hash(_ d: Data) -> [UInt8] { Array(SHA256.hash(data: d)) }
}

@Suite struct Phase1InspectorTests {
    let runtime = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true, rebindingProtection: true, rebindingExceptions: ["plex.direct"])

    func inspect(_ f: CompiledFilter, _ name: String, _ t: UInt16 = 1, answers: [String] = [], runtime: FilterSettings.Runtime? = nil, now: Date = Date()) -> RuleInspection {
        let rt = runtime ?? self.runtime
        return RuleInspector.inspect(.init(name: name, qtype: t, answers: answers), filter: f, runtime: rt, exceptions: RuntimeExceptions(rt), now: now, source: .preview)
    }

    @Test func decisionsAndDecidingRules() {
        let (f, _) = p1("||ads.example^\n@@||ok.ads.example^\n||ok.ads.example^$important\n@@||fine.ads.example^\n||rw.test^$dnsrewrite=192.0.2.1\n||tracker.example^\n198.51.100.0/24\n")
        let a = inspect(f, "x.ads.example")
        #expect(a.decision == .blocked && a.decidingRule == RuleMatch(tier: .block, rule: "||ads.example^"))
        let b2 = inspect(f, "ok.ads.example")
        #expect(b2.decision == .blocked && b2.decidingRule?.tier == .important && b2.matches.contains { $0.tier == .allow })
        #expect(inspect(f, "fine.ads.example").decision == .allowed)
        let r = inspect(f, "rw.test")
        #expect(r.decision == .rewritten && r.rewrites == ["192.0.2.1"])
        let n = inspect(f, "plain.test")
        #expect(n.decision == .notMatched && n.responseDependent)
        let viaAlias = inspect(f, "plain.test", answers: ["cdn.tracker.example"])
        #expect(viaAlias.decision == .blocked && viaAlias.stage == .response && viaAlias.decidingRule?.rule == "||tracker.example^")
        let viaAddress = inspect(f, "plain.test", answers: ["198.51.100.20"])
        #expect(viaAddress.decision == .blocked && viaAddress.stage == .response)
        #expect(inspect(f, "bad..name").decision == .invalidName)
    }

    @Test func temporaryExceptionsExpireWhereTheyAreChecked() {
        let (f, _) = p1("||ads.example^$important\n")
        let now = Date()
        let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true, temporaryExceptions: [.init(domain: "ads.example", until: now.addingTimeInterval(60))])
        #expect(inspect(f, "x.ads.example", runtime: rt, now: now).decision == .allowed)
        #expect(inspect(f, "x.ads.example", runtime: rt, now: now.addingTimeInterval(61)).decision == .blocked)
        let x = RuntimeExceptions(rt)
        #expect(x.temporaryException(for: b("ads.example"), now: now) != nil)
        #expect(x.temporaryException(for: b("bads.example"), now: now) == nil)
    }

    @Test func rebindingInTheTester() {
        let (f, _) = p1("@@||allowed.example^\n")
        #expect(inspect(f, "evil.example", answers: ["192.168.1.1"]).decision == .blocked)
        #expect(inspect(f, "allowed.example", answers: ["10.0.0.1"]).decision == .blocked)        // an allow rule does not lift it
        #expect(inspect(f, "x.plex.direct", answers: ["192.168.1.1"]).decision == .notMatched)    // its own exception list
        #expect(inspect(f, "evil.example", answers: ["93.184.216.34"]).decision == .notMatched)
        let off = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        #expect(inspect(f, "evil.example", answers: ["192.168.1.1"], runtime: off).decision == .notMatched)
    }
}

@Suite struct Phase1ValidatorTests {
    @Test func reportsProblemsAndConflicts() {
        let issues = RuleValidator.validate("""
        ||a.example^
        @@||a.example^
        ||b.example^$important
        @@||b.example^
        ||c.example^$dnsrewrite=x.example
        ||c.example^$dnsrewrite=y.example
        ||d.example^$dnsrewrite=192.0.2.1
        ||d.example^
        ||e.example^
        ||e.example^
        ||f.example^$client=1.2.3.4
        """)
        #expect(issues.contains { $0.kind == .conflict && $0.lines == [1, 2] && $0.message.contains("allow wins") })
        #expect(issues.contains { $0.kind == .conflict && $0.message.contains("$important block rule wins") })
        #expect(issues.contains { $0.kind == .conflict && $0.message.contains("2 aliases") })
        #expect(issues.contains { $0.kind == .conflict && $0.message.contains("rewrite wins") })
        #expect(issues.contains { $0.kind == .duplicate && $0.lines == [9, 10] })
        #expect(issues.contains { $0.kind == .invalid && $0.lines == [11] })
        #expect(RuleValidator.validate("||ok.example^\n@@||other.example^\n").isEmpty)
    }
}

@Suite struct Phase1SettingsTests {
    @Test func olderSettingsStillDecodeAndBoundsHold() throws {
        let old = #"{"enabled":true,"blockMode":"nxdomain","cacheEnabled":true,"keepEffective":true,"privateRelayFallback":false}"#
        let r = try JSONDecoder().decode(FilterSettings.Runtime.self, from: Data(old.utf8))
        #expect(r.enabled && !r.rebindingProtection && r.temporaryExceptions.isEmpty)
        var big = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        big.temporaryExceptions = (0...FilterSettings.maxTemporaryExceptions).map { .init(domain: "d\($0).example", until: Date()) }
        let data = try JSONEncoder().encode(big)
        #expect(throws: (any Error).self) { try JSONDecoder().decode(FilterSettings.Runtime.self, from: data) }
        var full = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        full.temporaryExceptions = (0..<FilterSettings.maxTemporaryExceptions).map { .init(domain: String(repeating: "a", count: 60) + ".\($0).example", until: Date()) }
        full.rebindingExceptions = (0..<FilterSettings.maxRebindingExceptions).map { String(repeating: "b", count: 60) + ".\($0).example" }
        #expect(try JSONEncoder().encode(full).count < FilterSettings.Runtime.maxEncodedBytes)
    }
}

/// Phase 1 performance audit: each shortcut decides exactly as the path it skips.
@Suite struct Phase1FastPathTests {
    @Test func theNameSummaryNeverHidesARule() throws {
        var text = Phase1BlobTests.everything + "\n"
        for i in 0..<300 {
            text += "||t\(i).example^$dnstype=AAAA\n||r\(i).test^$dnsrewrite=192.0.2.\(i % 250 + 1)\n|x\(i).example^$dnsrewrite=NXDOMAIN\n*.s\(i).test = 192.0.2.9\n"
        }
        let (fast, _) = p1(text)
        let summary = try #require(fast.nameSummary)
        let keys = Array(fast.typedIndex.keys) + Array(fast.rewriteSuffix.keys) + Array(fast.rewriteExact.keys) + Array(fast.rewriteSub.keys)
        #expect(keys.count > 1_000)
        #expect(keys.allSatisfy { CompiledFilter.summaryMayHold(summary, DomainHash.hash($0, key: fast.key)) })

        var slow = fast; slow.nameSummary = nil          // every lookup made
        var names = ["ads.example", "ok.ads.example", "exact.example", "a.sub.example", "rw.test", "n.rw.test", "c.test", "m.test", "t.test",
                     "s.test", "p.test", "nas.home", "unrelated.example", "beacon.example"]
        for i in 0..<300 { names += ["t\(i).example", "a.t\(i).example", "r\(i).test", "x\(i).example", "y.x\(i).example", "s\(i).test", "z.s\(i).test", "t\(i).example.org"] }
        let decoded = try FilterBlob.decode(FilterBlob.encode(fast))      // a new key: the summary is rebuilt for it
        #expect(decoded.nameSummary != nil && decoded.key != fast.key)
        var differences: [String] = []
        for n in names {
            for t: UInt16 in [1, 12, 15, 16, 28, 33, 65] {
                if fast.verdict(name: b(n), qtype: t) != slow.verdict(name: b(n), qtype: t) { differences.append("verdict \(n) \(t)") }
                if fast.explain(name: b(n), qtype: t) != slow.explain(name: b(n), qtype: t) { differences.append("explain \(n) \(t)") }
                if decoded.verdict(name: b(n), qtype: t) != slow.verdict(name: b(n), qtype: t) { differences.append("decoded \(n) \(t)") }
            }
        }
        #expect(differences.isEmpty, "\(differences.prefix(10))")
        #expect(v(fast, "a.t7.example", 28) == .blocked && v(fast, "x7.example") == .rewrite([.rcode(.nameError)]))

        // A change to the rewrite tables drops the summary, so the new entry is never hidden.
        var changed = fast
        changed.rewriteSuffix[b("new.test")] = [.rcode(.refused)]
        #expect(changed.nameSummary == nil && v(changed, "a.new.test") == .rewrite([.rcode(.refused)]))
    }

    @Test func aPlainRuleStaysSmallAndARewriteKeepsTheOtherFields() {
        #expect(MemoryLayout<FilterRule>.stride <= 48)
        var r = FilterRule(allow: false, important: false, match: .suffix, domain: b("a.example"), types: [28], rewrite: .rcode(.refused), identity: "x",
                           isBadfilter: false, typesExcluded: true, denyallow: [b("b.a.example")])
        r.rewrite = nil
        #expect(r.rewrite == nil && r.typesExcluded && r.denyallow == [b("b.a.example")] && r.types == [28])
        r.rewrite = .rcode(.nameError)
        #expect(r.rewrite == .rcode(.nameError) && r.typesExcluded)
        var plain = FilterRule(allow: false, important: false, match: .exact, domain: b("p.example"), types: [], rewrite: .rcode(.refused), identity: "p", isBadfilter: false)
        plain.rewrite = nil
        #expect(plain == FilterRule(allow: false, important: false, match: .exact, domain: b("p.example"), types: [], rewrite: nil, identity: "p", isBadfilter: false))
    }

    @Test func theParserShortcutsKeepEveryForm() {
        let (f, r) = p1("*.sub.example\n*.ads*.test\n||198.51.100.7^\nhost.example = 192.0.2.9\n0.0.0.0 h.example\n||q.example^$dnsrewrite=192.0.2.2\n|a=b.example^\n")
        #expect(v(f, "a.sub.example") == .blocked && v(f, "sub.example") == .none)
        #expect(v(f, "x.ads1.test") == .blocked)
        #expect(f.ipBlock.count == 1)
        #expect(v(f, "host.example") == .rewrite([.a([192, 0, 2, 9])]))
        #expect(v(f, "h.example") == .blocked && v(f, "q.example") == .rewrite([.a([192, 0, 2, 2])]))
        #expect(r.rules == 6 && r.unsupported == 1)        // `|a=b.example^` is an AdGuard rule (not a mapping) and not a valid name
    }
}

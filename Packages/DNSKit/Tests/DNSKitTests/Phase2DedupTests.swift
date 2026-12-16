import DNSFilterCore
import Foundation
import Testing

/// Phase 2, batch C: plain name rules covered by a broader rule of the same tier are left out of the compiled policy. Decisions,
/// the deciding rule and (with `RuleInspector.restoringCovered`) the rule tester's full listing must stay what they were.
@Suite struct Phase2DedupTests {
    /// Small deterministic generator, so a failure can be replayed.
    struct LCG { var s: UInt64; mutating func next(_ n: Int) -> Int { s = s &* 6364136223846793005 &+ 1442695040888963407; return Int((s >> 33) % UInt64(n)) } }

    static let tiers: [RuleTier] = [.importantAllow, .important, .allow, .block]
    static let universe: [String] = {
        var out = ["x"], level = ["x"]
        for _ in 0..<3 { level = level.flatMap { p in ["a", "b", "c"].map { "\($0).\(p)" } }; out += level }
        return out
    }()

    struct Entry: Hashable { var tier: RuleTier; var kind: FilterRule.Match; var domain: String }

    static func text(_ e: Entry) -> String {
        let form: String
        switch e.kind { case .suffix: form = "||\(e.domain)^"; case .exact: form = "|\(e.domain)^"; default: form = "||*.\(e.domain)^" }
        switch e.tier {
        case .importantAllow: return "@@" + form + "$important"
        case .important: return form + "$important"
        case .allow: return "@@" + form
        default: return form
        }
    }

    static func matches(_ e: Entry, _ name: String) -> Bool {
        switch e.kind {
        case .suffix: return name == e.domain || name.hasSuffix("." + e.domain)
        case .exact: return name == e.domain
        default: return name.hasSuffix("." + e.domain)
        }
    }

    /// What the policy reported before batch C: per tier, per suffix position (broadest first), the highest-priority entry there.
    static func referenceListing(_ entries: Set<Entry>, _ name: String) -> [RuleMatch] {
        let labels = name.split(separator: ".").map(String.init)
        let positions = (0..<labels.count).reversed().map { labels[$0...].joined(separator: ".") }      // broadest first
        var out: [RuleMatch] = []
        for tier in tiers {
            for (i, p) in positions.enumerated() {
                let full = i == positions.count - 1
                let order: [FilterRule.Match] = full ? [.suffix, .exact] : [.suffix, .subdomains]
                if let k = order.first(where: { entries.contains(Entry(tier: tier, kind: $0, domain: p)) }) {
                    out.append(RuleMatch(tier: tier, rule: text(Entry(tier: tier, kind: k, domain: p))))
                }
            }
        }
        return out
    }

    static func referenceVerdict(_ entries: Set<Entry>, _ name: String) -> FilterVerdict {
        func any(_ t: RuleTier) -> Bool { entries.contains { $0.tier == t && matches($0, name) } }
        if any(.importantAllow) { return .allowed }
        if any(.important) { return .blocked }
        if any(.allow) { return .allowed }
        if any(.block) { return .blocked }
        return .none
    }

    static func compile(_ text: String, degenerate: Bool = false) -> (CompiledFilter, CompileReport) {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &rules, report: &rep)
        return FilterCompiler.compile(rules, degenerate: degenerate)
    }

    @Test func coveredRulesNeverChangeDecisionsTheDecidingRuleOrTheListing() {
        var rng = LCG(s: 0x5EED_C0DE)
        let kinds: [FilterRule.Match] = [.suffix, .exact, .subdomains]
        var removedSomewhere = 0
        for round in 0..<300 {
            var entries = Set<Entry>()
            let n = 1 + rng.next(14)
            for _ in 0..<n {
                entries.insert(Entry(tier: Self.tiers[rng.next(round % 3 == 0 ? 4 : 1) + (round % 3 == 0 ? 0 : 3)],
                                     kind: kinds[rng.next(3)], domain: Self.universe[rng.next(Self.universe.count)]))
            }
            let text = entries.map(Self.text).sorted().joined(separator: "\n")
            for degenerate in [false, true] where !degenerate || round % 10 == 0 {
                let (f, report) = Self.compile(text, degenerate: degenerate)
                removedSomewhere += report.covered
                #expect(f.ruleCount + report.covered == entries.count, "round \(round): \(text)")
                let sources = [RuleSourceText(name: "List", text: text, isList: true)]
                for name in Self.universe + ["a.a.a.a.x", "y"] {
                    let e = f.explain(name: Array(name.utf8), qtype: 1)
                    #expect(e.verdict == Self.referenceVerdict(entries, name), "round \(round) \(name): \(text)")
                    let reference = Self.referenceListing(entries, name)
                    // The deciding rule (first of the winning tier) is the reference's.
                    for tier in Self.tiers {
                        #expect(e.matches.first { $0.tier == tier } == reference.first { $0.tier == tier }, "round \(round) \(name) \(tier): \(text)")
                    }
                    let restored = RuleInspector.restoringCovered(e.matches, name: name, sources: sources)
                    #expect(restored.matches == reference, "round \(round) \(name): \(text)")
                    for m in restored.matches where !e.matches.contains(m) { #expect(restored.sources[m.rule] == ["List"]) }
                }
            }
        }
        #expect(removedSomewhere > 100)          // the generator does produce covered rules
    }

    @Test func hostsEntriesUnderABroaderBlockAreLeftOutAndTracedBack() {
        let adguard = "||tracker.example^\n||ads.example^\n"
        let hosts = "0.0.0.0 a.tracker.example\n0.0.0.0 b.c.tracker.example\n0.0.0.0 other.example\n"
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(adguard + hosts, into: &rules, report: &rep)
        let (f, report) = FilterCompiler.compile(rules)
        #expect(report.covered == 2)
        #expect(report.duplicates == 0)
        #expect(f.ruleCount == 3)
        let e = f.explain(name: Array("b.c.tracker.example".utf8), qtype: 1)
        #expect(e.verdict == .blocked)
        #expect(e.matches == [RuleMatch(tier: .block, rule: "||tracker.example^")])
        let restored = RuleInspector.restoringCovered(e.matches, name: "b.c.tracker.example",
                                                      sources: [RuleSourceText(name: "AdGuard", text: adguard, isList: true),
                                                                RuleSourceText(name: "Hosts", text: hosts, isList: true)])
        #expect(restored.matches == [RuleMatch(tier: .block, rule: "||tracker.example^"), RuleMatch(tier: .block, rule: "|b.c.tracker.example^")])
        #expect(restored.sources == ["|b.c.tracker.example^": ["Hosts"]])
    }

    @Test func aRuleSwitchedOffByBadfilterIsNotListedAgain() {
        let text = "||x.example^\n||a.x.example^\n||a.x.example^$badfilter\n"
        let (f, _) = Self.compile(text)
        let e = f.explain(name: Array("a.x.example".utf8), qtype: 1)
        let restored = RuleInspector.restoringCovered(e.matches, name: "a.x.example", sources: [RuleSourceText(name: "L", text: text, isList: true)])
        #expect(restored.matches == [RuleMatch(tier: .block, rule: "||x.example^")])
    }

    @Test func coverageStaysInsideATier() {
        // An allow under a broader block, and a block under a broader allow, are both kept: they are different tiers.
        let (f, report) = Self.compile("||x.example^\n@@||a.x.example^\n@@||y.example^\n||b.y.example^\n||c.y.example^$important\n")
        #expect(report.covered == 0)
        #expect(f.ruleCount == 5)
        #expect(f.verdict(name: Array("a.x.example".utf8), qtype: 1) == .allowed)
        #expect(f.verdict(name: Array("c.y.example".utf8), qtype: 1) == .blocked)
    }

    @Test func rulesWithModifiersAreNeverLeftOut() {
        let (f, report) = Self.compile("||x.example^\n||a.x.example^$dnstype=AAAA\n||b.x.example^$denyallow=c.b.x.example\n")
        #expect(report.covered == 0)
        #expect(f.ruleCount == 3)
    }

    @Test func theSmallerPolicyRoundTripsThroughTheBlob() throws {
        let (f, report) = Self.compile("||x.example^\n||a.x.example^\n|b.x.example^\n||*.x.example^\n||*.c.x.example^\n||y.example^\n|y.example^\n")
        #expect(report.covered == 4)                 // `||a.x.example^` stays: suffix entries under a broader suffix are kept
        let back = try FilterBlob.decode(FilterBlob.encode(f))
        #expect(back == f)
        #expect(back.ruleCount == 3)
        for n in ["x.example", "a.x.example", "d.c.x.example", "y.example", "q.y.example"] { #expect(back.verdict(name: Array(n.utf8), qtype: 1) == .blocked) }
        #expect(back.verdict(name: Array("example".utf8), qtype: 1) == .none)
    }

    @Test func overlapCountsWhatEachListAddsWithinItsOwnTier() {
        let a = "||example.com^\n||only-a.net^\n||shared.org^\n"
        let b = "0.0.0.0 ads.example.com\n0.0.0.0 only-b.org\n||*.sub.example.com^\n||shared.org^\n||x.only-a.net^$dnstype=AAAA\n"
        let c = "@@||example.com^\n"
        let counts = ListOverlap.measure([("a", a), ("b", b), ("c", c)])
        // a: example.com and only-a.net are covered by nothing broader elsewhere (b's entries are narrower, c is an allow rule);
        // shared.org is also in b.
        #expect(counts["a"] == ListOverlap.Count(entries: 3, unique: 2))
        // b: ads.example.com and *.sub.example.com sit under a's ||example.com^; shared.org is in a; the $dnstype rule is not counted.
        #expect(counts["b"] == ListOverlap.Count(entries: 4, unique: 1))
        #expect(counts["c"] == ListOverlap.Count(entries: 1, unique: 1))
        #expect(ListOverlap.measure([("only", a)])["only"] == ListOverlap.Count(entries: 3, unique: 3))
    }
}

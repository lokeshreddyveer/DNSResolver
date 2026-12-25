import CryptoKit
import Foundation

public enum FilterVerdict: Sendable, Equatable {
    case none
    case allowed          // an explicit allow rule matched
    case blocked
    case rewrite([Rewrite])
}

/// A rule that needs more than a name lookup to decide: record types, `$denyallow`, a rewrite exception, or a pattern
/// (wildcard, keyword, regular expression). The name is kept from Build 56, when only `$dnstype` rules lived here.
public struct TypedRule: Sendable, Equatable {
    public var allow: Bool, important: Bool
    public var match: FilterRule.Match
    public var domain: [UInt8]                  // empty for a pattern
    public var types: [UInt16]                  // empty = every type
    public var rewrite: Rewrite? = nil
    public var typesExcluded = false
    public var denyallow: [[UInt8]] = []
    public var pattern: HostPattern? = nil
    public var rewriteException = false

    public init(allow: Bool, important: Bool, match: FilterRule.Match, domain: [UInt8], types: [UInt16], rewrite: Rewrite? = nil,
                typesExcluded: Bool = false, denyallow: [[UInt8]] = [], pattern: HostPattern? = nil, rewriteException: Bool = false) {
        self.allow = allow; self.important = important; self.match = match; self.domain = domain; self.types = types; self.rewrite = rewrite
        self.typesExcluded = typesExcluded; self.denyallow = denyallow; self.pattern = pattern; self.rewriteException = rewriteException
    }

    @inline(__always) func applies(to qtype: UInt16) -> Bool {
        types.isEmpty || (typesExcluded ? !types.contains(qtype) : types.contains(qtype))
    }
    /// `$denyallow`: false when `name` is one of the excluded domains or below one.
    @inline(__always) func covers(_ name: [UInt8]) -> Bool {
        for d in denyallow where CompiledFilter.isSameOrBelow(name, d) { return false }
        return true
    }
}

/// The three ways a rule can match a name.
public struct RuleBucket: Sendable, Equatable {
    public var suffix = DomainSet(), exact = DomainSet(), subdomains = DomainSet()
    var count: Int { suffix.count + exact.count + subdomains.count }
    /// `h` indexes `name[start...]`; the bytes are verified inside `contains`.
    @inline(__always) func matches(_ h: UInt64, _ name: [UInt8], _ start: Int) -> Bool {
        if suffix.contains(h, name, from: start) { return true }
        if start == 0 { return exact.contains(h, name, from: 0) }
        return subdomains.contains(h, name, from: start)
    }
    /// Phase 2 (batch C): removes the exact (`|name^`, hosts lines) and subdomain (`||*.name^`) entries that the bucket already
    /// matches through a broader entry, and returns how many. An exact entry goes when `||name^` or `||parent^` is in the bucket,
    /// or `||*.parent^` for a proper parent; a subdomain entry `||*.d^` goes when `||d^`, `||parent^` or `||*.parent^` is. Each
    /// removed entry matches a strict subset of the names some other entry matches, so the broadest entry of every chain stays and
    /// the bucket matches exactly the same names as before; the same suffix position also reports the same kind to the inspector
    /// (`matchKind`), so the deciding rule does not change. Suffix entries under a broader suffix entry are kept: measured on real
    /// lists, checking them cost more compile time than the memory they would free (Phase 2 batch C benchmarks).
    @discardableResult
    mutating func dropCovered(key: HashKey, degenerate: Bool) -> Int {
        guard suffix.count + subdomains.count > 0, exact.count + subdomains.count > 0 else { return 0 }
        // `own`: the name itself may be matched by a suffix entry (true for both kinds checked here).
        func covered(_ name: [UInt8]) -> Bool {
            var hit = false
            DomainHash.forEachSuffix(name, key: key, degenerate: degenerate) { h, start in
                if suffix.contains(h, name, from: start) { hit = true; return false }
                if start > 0, subdomains.contains(h, name, from: start) { hit = true; return false }
                return true
            }
            return hit
        }
        // Every flag is decided against the full bucket first; only then are the sets compacted (in place).
        var keepExact: [Bool]? = nil, keepSub: [Bool]? = nil
        if exact.count > 0 {
            var keep = [Bool](repeating: true, count: exact.count), any = false
            exact.forEachName { i, name in if covered(name) { keep[i] = false; any = true } }
            if any { keepExact = keep }
        }
        if subdomains.count > 0 {
            var keep = [Bool](repeating: true, count: subdomains.count), any = false
            subdomains.forEachName { i, name in if covered(name) { keep[i] = false; any = true } }
            if any { keepSub = keep }
        }
        var removed = 0
        if let k = keepExact { removed += exact.retain(k) }
        if let k = keepSub { removed += subdomains.retain(k) }
        return removed
    }
    /// Which kind matched (the inspector's slower path).
    func matchKind(_ h: UInt64, _ name: [UInt8], _ start: Int) -> FilterRule.Match? {
        if suffix.contains(h, name, from: start) { return .suffix }
        if start == 0 { return exact.contains(h, name, from: 0) ? .exact : nil }
        return subdomains.contains(h, name, from: start) ? .subdomains : nil
    }
}

/// The tiers of the precedence model (`Documentation/Filtering-syntax.md`), strongest first after rewrites.
public enum RuleTier: String, Codable, Sendable, CaseIterable {
    case rewrite, rewriteException, importantAllow, important, allow, block
}

/// One rule that matched, as rule text, and the tier it belongs to.
public struct RuleMatch: Sendable, Equatable, Codable, Hashable {
    public var tier: RuleTier
    public var rule: String
    public init(tier: RuleTier, rule: String) { self.tier = tier; self.rule = rule }
}

public struct FilterExplanation: Sendable, Equatable {
    public var verdict: FilterVerdict
    /// Every rule that matched the name (unique, strongest tier first), whether or not it decided.
    public var matches: [RuleMatch]
    /// P1-A05: for a rewrite verdict, the rewrite rules whose values made the answer: the most specific ones that matched, without
    /// those a rewrite exception removed (all of them, at that level, when no value fits the record type and the answer is NODATA).
    public var decidingRewrites: [RuleMatch] = []
    public init(verdict: FilterVerdict, matches: [RuleMatch], decidingRewrites: [RuleMatch] = []) {
        self.verdict = verdict; self.matches = matches; self.decidingRewrites = decidingRewrites
    }
}

/// What an answer from the resolver revealed (response stage of the precedence model).
public enum ResponseDecision: Sendable, Equatable {
    case pass
    /// An alias target (CNAME, DNAME, SVCB/HTTPS target) is blocked by a name rule.
    case alias(target: [UInt8], rule: RuleMatch?)
    /// An address in the answer matched a block rule on addresses.
    case address(IPNetwork, rule: RuleMatch)
}

protocol MatchSink {
    static var collects: Bool { get }
    mutating func add(_ tier: RuleTier, _ rule: @autoclosure () -> String)
    /// A rewrite (or, with `exception`, a rewrite exception; nil value: all values) offered at `score` (higher is more specific).
    mutating func rewrite(_ value: Rewrite?, _ score: Int, exception: Bool, _ rule: @autoclosure () -> String)
}
struct NoSink: MatchSink {
    static var collects: Bool { false }
    @inline(__always) mutating func add(_ tier: RuleTier, _ rule: @autoclosure () -> String) {}
    @inline(__always) mutating func rewrite(_ value: Rewrite?, _ score: Int, exception: Bool, _ rule: @autoclosure () -> String) {}
}
struct CollectSink: MatchSink {
    static var collects: Bool { true }
    var items: [RuleMatch] = []
    var offers: [(match: RuleMatch, value: Rewrite, score: Int)] = []
    var exceptAll = false
    var exceptValues: [Rewrite] = []
    mutating func add(_ tier: RuleTier, _ rule: @autoclosure () -> String) { let m = RuleMatch(tier: tier, rule: rule()); if !items.contains(m) { items.append(m) } }
    mutating func rewrite(_ value: Rewrite?, _ score: Int, exception: Bool, _ rule: @autoclosure () -> String) {
        let m = RuleMatch(tier: exception ? .rewriteException : .rewrite, rule: rule())
        if !items.contains(m) { items.append(m) }
        if exception { if let value { exceptValues.append(value) } else { exceptAll = true }; return }
        if let value { offers.append((m, value, score)) }
    }
    /// The rules behind `list`, the rewrite `CompiledFilter.decide` chose (P1-A05): `Tally.offer` keeps only the highest score.
    func deciding(_ list: [Rewrite]) -> [RuleMatch] {
        guard !exceptAll, let top = offers.map(\.score).max() else { return [] }
        let live = offers.filter { $0.score == top && !exceptValues.contains($0.value) }
        var out = live.filter { list.contains($0.value) }.map(\.match)
        if out.isEmpty, list == [.rcode(.noError)] { out = live.map(\.match) }         // NODATA: no value had the record type
        var seen = Set<RuleMatch>()
        return out.filter { seen.insert($0).inserted }
    }
}

/// Immutable filter. Rules are stored as canonical domain names; the hash index is rebuilt at load with a random
/// per-process key and every hit is verified against the real bytes, so collisions cannot cause wrong decisions.
public struct CompiledFilter: Sendable, Equatable {
    public var block = RuleBucket(), allow = RuleBucket(), important = RuleBucket(), importantAllow = RuleBucket()
    public var typed: [TypedRule] = []
    // A change to the rewrites drops the name summary until `recount` rebuilds it (without one, every lookup is made).
    public var rewriteSuffix: [[UInt8]: [Rewrite]] = [:] { didSet { nameSummary = nil } }
    public var rewriteExact: [[UInt8]: [Rewrite]] = [:] { didSet { nameSummary = nil } }
    public var rewriteSub: [[UInt8]: [Rewrite]] = [:] { didSet { nameSummary = nil } }
    /// Rules on addresses in answers, by tier.
    public var ipBlock = AddressSet(), ipAllow = AddressSet(), ipImportant = AddressSet(), ipImportantAllow = AddressSet()
    public var ruleCount = 0
    /// Runtime-only: typed rules by domain, so a query looks up its own name's rules instead of scanning all of them.
    var typedIndex: [[UInt8]: [Int]] = [:]
    /// Runtime-only: pattern rules (in `typed`) by a trigram of their literal.
    var patternIndex = PatternIndex()
    /// Runtime-only: one bit, by the low bits of the name's keyed hash, for every name that has typed rules or rewrites (the keys of
    /// `typedIndex` and the three rewrite tables). A clear bit proves that no such name equals the suffix being checked, so `verdict`
    /// skips the copy of the suffix and the table lookups for it; a set bit always goes on to the exact lookups. nil: no summary
    /// (degenerate hashing, or tables changed since `recount`), so every lookup is made.
    var nameSummary: [UInt64]? = nil
    public var createdAt: Date = Date(timeIntervalSince1970: 0)
    /// Phase 2, batch E: named parts of the policy that apply only when the runtime settings say so (rule groups, scheduled lists).
    /// Each is a complete filter of its own; a query combines the rules of the main filter and of the segments that apply now, tier
    /// by tier, exactly as if they were one filter. Empty for a policy without groups or scheduled lists.
    public var segments: [FilterSegment] = [] { didSet { segmentRules = segments.reduce(0) { $0 + $1.filter.ruleCount } } }
    public private(set) var segmentRules = 0
    /// Rules in the whole policy: the main filter and every segment, applying now or not.
    public var totalRuleCount: Int { ruleCount + segmentRules }
    /// Runtime-only index key. Not part of equality and never written out.
    let key: HashKey
    /// Test hook: forces every hash to 0 so all lookups collide. Never set in production.
    let degenerate: Bool

    public init(key: HashKey = .random(), degenerate: Bool = false) { self.key = key; self.degenerate = degenerate }
    public static let empty = CompiledFilter()
    /// No rules at all, in the main filter or in any segment.
    public var isEmpty: Bool { totalRuleCount == 0 }
    public var hasAddressRules: Bool { !(ipBlock.isEmpty && ipImportant.isEmpty) }
    /// No rules apply to a query while segments `active` apply.
    public func isEmpty(active: ActiveSegments) -> Bool {
        ruleCount == 0 && active.limited(to: segments.count).allSatisfy { segments[$0].filter.ruleCount == 0 }
    }
    /// Address rules apply to answers while segments `active` apply.
    public func hasAddressRules(active: ActiveSegments) -> Bool {
        hasAddressRules || active.limited(to: segments.count).contains { segments[$0].filter.hasAddressRules }
    }
    public var patternCount: Int { typed.reduce(0) { $0 + ($1.pattern == nil ? 0 : 1) } }

    public static func == (a: CompiledFilter, b: CompiledFilter) -> Bool {
        a.block == b.block && a.allow == b.allow && a.important == b.important && a.importantAllow == b.importantAllow && a.typed == b.typed
            && a.rewriteSuffix == b.rewriteSuffix && a.rewriteExact == b.rewriteExact && a.rewriteSub == b.rewriteSub
            && a.ipBlock == b.ipBlock && a.ipAllow == b.ipAllow && a.ipImportant == b.ipImportant && a.ipImportantAllow == b.ipImportantAllow
            && a.segments == b.segments
    }

    /// `name` equals `domain` or is below it, on label boundaries.
    @inline(__always) static func isSameOrBelow(_ name: [UInt8], _ domain: [UInt8]) -> Bool {
        let n = name.count, d = domain.count
        guard d <= n else { return false }
        if d < n, name[n - d - 1] != 0x2E { return false }
        var k = 0
        while k < d { if name[n - d + k] != domain[k] { return false }; k += 1 }
        return true
    }

    /// The query-stage decision for `name` and `qtype` (precedence model, tiers 3 and 5-8; tier 4, temporary exceptions, belongs
    /// to the settings and is applied by the caller between a rewrite and everything else).
    public func verdict(name: [UInt8], qtype: UInt16) -> FilterVerdict {
        var sink = NoSink()
        return evaluate(name, qtype, &sink)
    }

    /// The same decision as `verdict`, with every rule that matched. Slower; for the rule tester only.
    public func explain(name: [UInt8], qtype: UInt16) -> FilterExplanation { explain(name: name, qtype: qtype, active: []) }

    /// The query-stage decision with the segments `active` applying too (indexes into `segments`). With none, exactly `verdict`.
    public func verdict(name: [UInt8], qtype: UInt16, active: ActiveSegments) -> FilterVerdict {
        if active.isEmpty { return verdict(name: name, qtype: qtype) }
        var sink = NoSink()
        return evaluate(name, qtype, active: active, &sink)
    }

    /// `explain` with the segments `active` applying too.
    public func explain(name: [UInt8], qtype: UInt16, active: ActiveSegments) -> FilterExplanation {
        var sink = CollectSink()
        let v = active.isEmpty ? evaluate(name, qtype, &sink) : evaluate(name, qtype, active: active, &sink)
        let order = Dictionary(uniqueKeysWithValues: RuleTier.allCases.enumerated().map { ($1, $0) })
        var deciding: [RuleMatch] = []
        if case .rewrite(let list) = v { deciding = sink.deciding(list) }
        return FilterExplanation(verdict: v, matches: sink.items.sorted { order[$0.tier]! < order[$1.tier]! }, decidingRewrites: deciding)
    }

    /// The main filter's rules and those of each applying segment, gathered into one tally and decided once: a block rule in one
    /// part and an allow rule in another meet in the same precedence order as within one filter.
    ///
    /// Segments decoded with the main filter share its hash key, so each suffix of the name is hashed once and looked up in every
    /// part; a part with another key (compiled on its own) is looked up separately.
    func evaluate<S: MatchSink>(_ name: [UInt8], _ qtype: UInt16, active: ActiveSegments, _ sink: inout S) -> FilterVerdict {
        var tally = Tally()
        let active = active.limited(to: segments.count)
        var shared = ActiveSegments(), separate = ActiveSegments()
        for i in active { if segments[i].filter.key == key && segments[i].filter.degenerate == degenerate { shared.insert(i) } else { separate.insert(i) } }
        let hasTyped = !typedIndex.isEmpty
        let hasRewrites = !rewriteSuffix.isEmpty || !rewriteExact.isEmpty || !rewriteSub.isEmpty
        let summary = (hasTyped || hasRewrites) ? nameSummary : nil
        DomainHash.forEachSuffix(name, key: key, degenerate: degenerate) { h, start in
            visit(h, start, name, qtype, hasTyped, hasRewrites, summary, &tally, &sink)
            for i in shared { segments[i].filter.visit(h, start, name, qtype, &tally, &sink) }
            return true
        }
        accumulatePatterns(name, qtype, &tally, &sink)
        for i in shared { segments[i].filter.accumulatePatterns(name, qtype, &tally, &sink) }
        for i in separate { segments[i].filter.accumulate(name, qtype, &tally, &sink) }
        return Self.decide(tally, qtype: qtype)
    }

    /// What the rules that matched one query decided so far. A plain value mutated in place: state shared through local functions
    /// was boxed on the heap and checked for exclusive access on every query (Phase 1 performance audit).
    struct Tally {
        var isImportant = false, isAllowed = false, isBlocked = false, isImportantAllowed = false
        var rewrites: [Rewrite] = []
        var rewriteScore = -1
        var exceptAll = false
        var exceptValues: [Rewrite] = []

        /// A more specific rewrite replaces a less specific one; rewrites at the same level add up (several addresses).
        @inline(__always) mutating func offer(_ list: [Rewrite], _ score: Int) {
            if score > rewriteScore { rewriteScore = score; rewrites = list }
            else if score == rewriteScore { for r in list where !rewrites.contains(r) { rewrites.append(r) } }
        }
        @inline(__always) mutating func apply<S: MatchSink>(_ t: TypedRule, score: Int, _ sink: inout S) {
            if t.rewriteException {
                if let v = t.rewrite { exceptValues.append(v) } else { exceptAll = true }
                sink.rewrite(t.rewrite, score, exception: true, CompiledFilter.ruleText(t)); return
            }
            if let w = t.rewrite { offer([w], score); sink.rewrite(w, score, exception: false, CompiledFilter.ruleText(t)); return }
            if t.allow {
                if t.important { isImportantAllowed = true; sink.add(.importantAllow, CompiledFilter.ruleText(t)) }
                else { isAllowed = true; sink.add(.allow, CompiledFilter.ruleText(t)) }
            } else if t.important { isImportant = true; sink.add(.important, CompiledFilter.ruleText(t)) }
            else { isBlocked = true; sink.add(.block, CompiledFilter.ruleText(t)) }
        }
    }

    /// False when the name summary proves that no typed rule or rewrite is keyed by a name with hash `h`.
    @inline(__always) static func summaryMayHold(_ summary: [UInt64], _ h: UInt64) -> Bool {
        let bit = Int(truncatingIfNeeded: h) & (summary.count &* 64 &- 1)
        return summary[bit &>> 6] & (1 &<< UInt64(bit & 63)) != 0
    }

    @inline(__always)
    func evaluate<S: MatchSink>(_ name: [UInt8], _ qtype: UInt16, _ sink: inout S) -> FilterVerdict {
        var tally = Tally()
        accumulate(name, qtype, &tally, &sink)
        return Self.decide(tally, qtype: qtype)
    }

    /// Adds every rule of this filter that matches `name` to `tally`.
    @inline(__always)
    func accumulate<S: MatchSink>(_ name: [UInt8], _ qtype: UInt16, _ tally: inout Tally, _ sink: inout S) {
        let hasTyped = !typedIndex.isEmpty
        let hasRewrites = !rewriteSuffix.isEmpty || !rewriteExact.isEmpty || !rewriteSub.isEmpty
        let summary = (hasTyped || hasRewrites) ? nameSummary : nil
        DomainHash.forEachSuffix(name, key: key, degenerate: degenerate) { h, start in
            visit(h, start, name, qtype, hasTyped, hasRewrites, summary, &tally, &sink)
            return true
        }
        accumulatePatterns(name, qtype, &tally, &sink)
    }

    /// One suffix of `name` (hash `h`, starting at `start`) looked up in a segment, which works out its own table flags.
    @inline(__always)
    func visit<S: MatchSink>(_ h: UInt64, _ start: Int, _ name: [UInt8], _ qtype: UInt16, _ tally: inout Tally, _ sink: inout S) {
        let hasTyped = !typedIndex.isEmpty
        let hasRewrites = !rewriteSuffix.isEmpty || !rewriteExact.isEmpty || !rewriteSub.isEmpty
        visit(h, start, name, qtype, hasTyped, hasRewrites, (hasTyped || hasRewrites) ? nameSummary : nil, &tally, &sink)
    }

    /// One suffix of `name` (hash `h`, starting at `start`): the name tiers, then rewrites and typed rules keyed by that suffix.
    @inline(__always)
    func visit<S: MatchSink>(_ h: UInt64, _ start: Int, _ name: [UInt8], _ qtype: UInt16, _ hasTyped: Bool, _ hasRewrites: Bool, _ summary: [UInt64]?,
                             _ tally: inout Tally, _ sink: inout S) {
        let n = name.count
        if S.collects {
            let tail = String(decoding: name[start...], as: UTF8.self)
            if let k = importantAllow.matchKind(h, name, start) { tally.isImportantAllowed = true; sink.add(.importantAllow, "@@" + Self.form(k, tail) + "$important") }
            if let k = important.matchKind(h, name, start) { tally.isImportant = true; sink.add(.important, Self.form(k, tail) + "$important") }
            if let k = allow.matchKind(h, name, start) { tally.isAllowed = true; sink.add(.allow, "@@" + Self.form(k, tail)) }
            if let k = block.matchKind(h, name, start) { tally.isBlocked = true; sink.add(.block, Self.form(k, tail)) }
        } else {
            if important.matches(h, name, start) { tally.isImportant = true }
            if importantAllow.matches(h, name, start) { tally.isImportantAllowed = true }
            if allow.matches(h, name, start) { tally.isAllowed = true }
            if block.matches(h, name, start) { tally.isBlocked = true }
        }
        guard hasRewrites || hasTyped else { return }
        if let summary, !Self.summaryMayHold(summary, h) { return }
        let tail = Array(name[start...])
        if hasRewrites {
            let level = 2 * (n - start)
            if let r = rewriteSuffix[tail] { tally.offer(r, level); for w in r { sink.rewrite(w, level, exception: false, Self.form(.suffix, String(decoding: tail, as: UTF8.self)) + "$dnsrewrite=" + w.text) } }
            if start == 0 { if let r = rewriteExact[tail] { tally.offer(r, level + 1); for w in r { sink.rewrite(w, level + 1, exception: false, Self.form(.exact, String(decoding: tail, as: UTF8.self)) + "$dnsrewrite=" + w.text) } } }
            else if let r = rewriteSub[tail] { tally.offer(r, level); for w in r { sink.rewrite(w, level, exception: false, Self.form(.subdomains, String(decoding: tail, as: UTF8.self)) + "$dnsrewrite=" + w.text) } }
        }
        if hasTyped, let ids = typedIndex[tail] {
            for i in ids {
                let t = typed[i]
                guard t.applies(to: qtype) else { continue }
                let applies: Bool
                switch t.match { case .suffix: applies = true; case .exact: applies = start == 0; case .subdomains: applies = start > 0; case .pattern: applies = false }
                guard applies, t.covers(name) else { continue }
                tally.apply(t, score: 2 * (n - start) + (t.match == .exact ? 1 : 0), &sink)
            }
        }
    }

    /// Pattern rules (wildcards, keywords, regular expressions) that match `name`.
    @inline(__always)
    func accumulatePatterns<S: MatchSink>(_ name: [UInt8], _ qtype: UInt16, _ tally: inout Tally, _ sink: inout S) {
        if !patternIndex.isEmpty {
            patternIndex.forEachCandidate(name) { id in
                let t = typed[id]
                guard t.applies(to: qtype), let p = t.pattern, p.matches(name), t.covers(name) else { return }
                tally.apply(t, score: 0, &sink)              // a pattern is the least specific form
            }
        }
    }

    /// The precedence model applied to what matched: rewrite, $important allow, $important block, allow, block.
    @inline(__always)
    static func decide(_ tally: Tally, qtype: UInt16) -> FilterVerdict {
        var rewrites = tally.rewrites
        if tally.exceptAll { rewrites = [] } else if !tally.exceptValues.isEmpty { rewrites.removeAll { tally.exceptValues.contains($0) } }
        if !rewrites.isEmpty {
            // An rcode answers for the name whatever the type; a CNAME owns the name (RFC 1034 §3.6.2), so it excludes records.
            if let rc = rewrites.first(where: { $0.recordType == nil }) { return .rewrite([rc]) }
            if let c = rewrites.first(where: { if case .cname = $0 { true } else { false } }) { return .rewrite([c]) }
            let matching = rewrites.filter { $0.recordType == qtype }
            return .rewrite(matching.isEmpty ? [.rcode(.noError)] : matching)
        }
        if tally.isImportantAllowed { return .allowed }
        if tally.isImportant { return .blocked }
        if tally.isAllowed { return .allowed }
        if tally.isBlocked { return .blocked }
        return .none
    }

    // MARK: Response stage

    /// Tiers 10-11: alias targets checked with the name rules, then addresses with the address rules. Only for a query the query stage
    /// left undecided (the caller skips it for an allowed or rewritten name).
    public func responseDecision(qtype: UInt16, aliasTargets: [[UInt8]], addresses: [[UInt8]]) -> ResponseDecision {
        for t in aliasTargets where verdict(name: t, qtype: qtype) == .blocked {
            return .alias(target: t, rule: nil)
        }
        guard hasAddressRules else { return .pass }
        for a in addresses {
            if ipImportantAllow.match(a) != nil { continue }
            if let net = ipImportant.match(a) { return .address(net, rule: .init(tier: .important, rule: "\(net.text)$important")) }
            if ipAllow.match(a) != nil { continue }
            if let net = ipBlock.match(a) { return .address(net, rule: .init(tier: .block, rule: net.text)) }
        }
        return .pass
    }

    /// `responseDecision` with the segments `active` applying too: alias targets meet every applying rule, and each address is
    /// checked tier by tier across the main filter and those segments.
    public func responseDecision(qtype: UInt16, aliasTargets: [[UInt8]], addresses: [[UInt8]], active: ActiveSegments) -> ResponseDecision {
        let active = active.limited(to: segments.count)
        if active.isEmpty { return responseDecision(qtype: qtype, aliasTargets: aliasTargets, addresses: addresses) }
        for t in aliasTargets where verdict(name: t, qtype: qtype, active: active) == .blocked {
            return .alias(target: t, rule: nil)
        }
        guard hasAddressRules(active: active) else { return .pass }
        // The first network that a part's `pick` table holds for an address: the main filter, then each applying segment. No copies.
        func first(_ pick: (CompiledFilter) -> IPNetwork?) -> IPNetwork? {
            if let net = pick(self) { return net }
            for i in active { if let net = pick(segments[i].filter) { return net } }
            return nil
        }
        for a in addresses {
            if first({ $0.ipImportantAllow.match(a) }) != nil { continue }
            if let net = first({ $0.ipImportant.match(a) }) { return .address(net, rule: .init(tier: .important, rule: "\(net.text)$important")) }
            if first({ $0.ipAllow.match(a) }) != nil { continue }
            if let net = first({ $0.ipBlock.match(a) }) { return .address(net, rule: .init(tier: .block, rule: net.text)) }
        }
        return .pass
    }

    /// The inspector's version of `responseDecision`: the same answer, with the rule that decided an alias target.
    public func explainResponse(qtype: UInt16, aliasTargets: [[UInt8]], addresses: [[UInt8]], active: ActiveSegments = []) -> ResponseDecision {
        switch responseDecision(qtype: qtype, aliasTargets: aliasTargets, addresses: addresses, active: active) {
        case .alias(let t, _):
            let e = explain(name: t, qtype: qtype, active: active)
            return .alias(target: t, rule: e.matches.first { $0.tier == .important || $0.tier == .block })
        case let other: return other
        }
    }

    // MARK: Rule text (inspector)

    static func form(_ m: FilterRule.Match, _ d: String) -> String {
        switch m { case .suffix: "||\(d)^"; case .exact: "|\(d)^"; case .subdomains: "||*.\(d)^"; case .pattern: d }
    }
    static let typeNames: [UInt16: String] = Dictionary(RuleParser.typeCodes.map { ($1, $0) }, uniquingKeysWith: { a, _ in a })

    static func ruleText(_ t: TypedRule) -> String {
        var s = t.allow ? "@@" : ""
        s += t.pattern?.ruleText ?? Self.form(t.match, String(decoding: t.domain, as: UTF8.self))
        var mods: [String] = []
        if t.important { mods.append("important") }
        if !t.types.isEmpty { mods.append("dnstype=" + t.types.map { (t.typesExcluded ? "~" : "") + (Self.typeNames[$0] ?? String($0)) }.joined(separator: "|")) }
        if !t.denyallow.isEmpty { mods.append("denyallow=" + t.denyallow.map { String(decoding: $0, as: UTF8.self) }.joined(separator: "|")) }
        if t.rewriteException { mods.append("dnsrewrite" + (t.rewrite.map { "=" + $0.text } ?? "")) }
        else if let w = t.rewrite { mods.append("dnsrewrite=" + w.text) }
        return mods.isEmpty ? s : s + "$" + mods.joined(separator: ",")
    }
}

public struct CompileReport: Sendable, Equatable {
    public var rules = 0
    public var unsupported = 0
    public var badfiltered = 0
    public var duplicates = 0
    /// Plain name rules left out because a broader rule of the same kind (block, allow, $important) already covers every name they
    /// match (Phase 2, batch C). Decisions are unchanged; the rule tester finds them again in the sources.
    public var covered = 0
    /// Pattern rules left out because a bound on patterns was reached (they are counted as unsupported by the assembler).
    public var patternsRejected = 0
    /// F3-03: plain rewrite records left out because their name already carries `FilterCompiler.maxRewritesPerName` (counted as
    /// unsupported by the assembler, and named under "Your rules" by `RuleValidator`).
    public var rewritesRejected = 0
    /// Pattern rules admitted and their automaton states (P2-A07: what this part takes from the policy's shared pattern budget).
    public var patternRules = 0
    public var patternStates = 0
}

public enum FilterCompiler {
    /// Bound on automaton states across every pattern of one filter (memory: about 84 bytes per state).
    public static let maxPatternStates = 65_536
    /// F3-03: rewrite records one name may carry in the compiled filter (`FilterBlob` writes the count in one byte). A plain rewrite
    /// past this bound is left out and reported (`CompileReport.rewritesRejected`, and by `RuleValidator`), never dropped silently.
    public static let maxRewritesPerName = 255

    /// `alsoDisabled`: identities switched off by `$badfilter` rules elsewhere in the policy (P2-A03: the main filter's, for a
    /// segment). `patternAllowance`: what is left of the policy's pattern budget for this part (P2-A07: one budget for the main
    /// filter and every segment together).
    public static func compile(_ rules: [FilterRule], key: HashKey = .random(), degenerate: Bool = false, now: Date = Date(),
                               alsoDisabled: Set<String> = [],
                               patternAllowance: (rules: Int, states: Int) = (PatternIndex.maxPatterns, maxPatternStates)) -> (CompiledFilter, CompileReport) {
        var report = CompileReport()
        var disabled = Set(rules.filter(\.isBadfilter).map(\.identity))
        disabled.formUnion(alsoDisabled)
        struct Acc { var s: [[UInt8]] = [], e: [[UInt8]] = [], d: [[UInt8]] = [] }
        var blk = Acc(), alw = Acc(), imp = Acc(), impAlw = Acc()
        var typed: [TypedRule] = []
        var ipB: [IPNetwork] = [], ipA: [IPNetwork] = [], ipI: [IPNetwork] = [], ipIA: [IPNetwork] = []
        var rs: [[UInt8]: [Rewrite]] = [:], re: [[UInt8]: [Rewrite]] = [:], rd: [[UInt8]: [Rewrite]] = [:]
        var patternStates = 0, patternRules = 0
        var seenTyped = Set<String>()
        func add(_ a: inout Acc, _ r: FilterRule) {
            switch r.match { case .suffix: a.s.append(r.domain); case .exact: a.e.append(r.domain); case .subdomains: a.d.append(r.domain); case .pattern: break }
        }
        for r in rules {
            if r.isBadfilter { continue }
            if disabled.contains(r.identity) { report.badfiltered += 1; continue }
            if let net = r.network {
                report.rules += 1
                if r.allow { if r.important { ipIA.append(net) } else { ipA.append(net) } } else if r.important { ipI.append(net) } else { ipB.append(net) }
                continue
            }
            let special = !r.types.isEmpty || !r.denyallow.isEmpty || r.pattern != nil || r.rewriteException
            if special {
                // One copy of each distinct special rule (the identity carries the pattern and every modifier).
                guard seenTyped.insert(r.identity + (r.rewrite.map { "|" + $0.text } ?? "")).inserted else { report.rules += 1; continue }
                if let p = r.pattern {
                    guard patternRules < patternAllowance.rules, patternStates + p.stateCount <= patternAllowance.states else { report.patternsRejected += 1; continue }
                    patternRules += 1; patternStates += p.stateCount
                }
                report.rules += 1
                typed.append(.init(allow: r.allow, important: r.important, match: r.match, domain: r.domain, types: r.types,
                                   rewrite: (r.allow && !r.rewriteException) ? nil : r.rewrite, typesExcluded: r.typesExcluded,
                                   denyallow: r.denyallow, pattern: r.pattern, rewriteException: r.rewriteException))
                continue
            }
            report.rules += 1
            if let w = r.rewrite {
                // F3-03: at most `maxRewritesPerName` records for one name (the bound `FilterBlob` can carry), the first in rule order.
                func put(_ dict: inout [[UInt8]: [Rewrite]]) {
                    let list = dict[r.domain] ?? []
                    if list.contains(w) { return }
                    guard list.count < maxRewritesPerName else { report.rewritesRejected += 1; return }
                    dict[r.domain, default: []].append(w)
                }
                switch r.match {
                case .suffix: put(&rs)
                case .exact: put(&re)
                case .subdomains: put(&rd)
                case .pattern: break
                }
            } else if r.allow { if r.important { add(&impAlw, r) } else { add(&alw, r) } } else if r.important { add(&imp, r) } else { add(&blk, r) }
        }
        var f = CompiledFilter(key: key, degenerate: degenerate)
        func bucket(_ a: Acc) -> RuleBucket {
            var b = RuleBucket()
            b.suffix = DomainSet(domains: a.s, key: key, degenerate: degenerate)
            b.exact = DomainSet(domains: a.e, key: key, degenerate: degenerate)
            b.subdomains = DomainSet(domains: a.d, key: key, degenerate: degenerate)
            return b
        }
        f.block = bucket(blk); f.allow = bucket(alw); f.important = bucket(imp); f.importantAllow = bucket(impAlw)
        report.covered = f.block.dropCovered(key: key, degenerate: degenerate) + f.allow.dropCovered(key: key, degenerate: degenerate)
            + f.important.dropCovered(key: key, degenerate: degenerate) + f.importantAllow.dropCovered(key: key, degenerate: degenerate)
        f.typed = typed; f.rewriteSuffix = rs; f.rewriteExact = re; f.rewriteSub = rd
        f.ipBlock = AddressSet(ipB); f.ipAllow = AddressSet(ipA); f.ipImportant = AddressSet(ipI); f.ipImportantAllow = AddressSet(ipIA)
        let dropped = f.recount()
        report.patternsRejected += dropped
        report.duplicates = max(0, report.rules - f.ruleCount - report.covered)
        report.patternRules = patternRules; report.patternStates = patternStates
        f.createdAt = now
        return (f, report)
    }
}

extension CompiledFilter {
    /// Rebuilds the runtime indexes and the count. Returns how many pattern rules the pattern index refused (they are removed).
    @discardableResult
    mutating func recount() -> Int {
        typedIndex = [:]
        patternIndex = PatternIndex()
        var refused = 0
        var kept: [TypedRule] = []
        kept.reserveCapacity(typed.count)
        for t in typed {
            if let p = t.pattern {
                guard patternIndex.add(p, id: kept.count) else { refused += 1; continue }
            } else {
                typedIndex[t.domain, default: []].append(kept.count)
            }
            kept.append(t)
        }
        typed = kept
        nameSummary = degenerate ? nil : Self.summary(of: [Array(typedIndex.keys), Array(rewriteSuffix.keys), Array(rewriteExact.keys), Array(rewriteSub.keys)], key: key)
        ruleCount = block.count + allow.count + important.count + importantAllow.count + typed.count + rewriteSuffix.count + rewriteExact.count + rewriteSub.count
            + ipBlock.count + ipAllow.count + ipImportant.count + ipImportantAllow.count
        return refused
    }

    /// About 16 bits per name (a clear bit for roughly 94% of other names), at least 1,024 bits and at most 8 Mbit (1 MB).
    static func summary(of names: [[[UInt8]]], key: HashKey) -> [UInt64] {
        let count = names.reduce(0) { $0 + $1.count }
        var bits = 1024
        while bits < count * 16, bits < 1 << 23 { bits <<= 1 }
        var words = [UInt64](repeating: 0, count: bits / 64)
        for group in names {
            for d in group {
                let bit = Int(truncatingIfNeeded: DomainHash.hash(d, key: key)) & (bits - 1)
                words[bit >> 6] |= 1 << UInt64(bit & 63)
            }
        }
        return words
    }
}

// MARK: Binary format (canonical names and pattern sources; validated on load, never trusted blindly)

public enum FilterBlobError: Error, Equatable, Sendable { case tooLarge, truncated, badMagic, badVersion, badChecksum, corrupt }

/// Version 5 (Phase 1) adds pattern rules, `$denyallow`, `$dnstype` exclusions, rewrite exceptions, record rewrites (CNAME, PTR,
/// MX, TXT, SRV) and address rules. Version 4 blobs (Build 56) still load, so a saved policy survives the upgrade.
/// One named part of a policy (batch E): a rule group or a scheduled list, compiled on its own.
public struct FilterSegment: Sendable, Equatable {
    public var id: String
    public var filter: CompiledFilter
    public init(id: String, filter: CompiledFilter) { self.id = id; self.filter = filter }
    public static let maxSegments = 64
    /// Letters, digits, dot, dash and underscore; 1 to 64 of them.
    public static func isValidID(_ id: String) -> Bool {
        (1...64).contains(id.utf8.count) && id.utf8.allSatisfy { c in
            (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x2E || c == 0x2D || c == 0x5F
        }
    }
}

/// Which segments of a policy apply: a set of indexes into `CompiledFilter.segments` (at most `FilterSegment.maxSegments`, 64), held
/// in one word. A plain value: asking which segments apply, per query, allocates nothing and shares nothing between threads.
public struct ActiveSegments: Sendable, Hashable, Sequence, ExpressibleByArrayLiteral, CustomStringConvertible {
    public private(set) var bits: UInt64
    public init(bits: UInt64 = 0) { self.bits = bits }
    public init<S: Sequence>(_ indexes: S) where S.Element == Int { bits = 0; for i in indexes { insert(i) } }
    public init(arrayLiteral elements: Int...) { self.init(elements) }
    public var isEmpty: Bool { bits == 0 }
    public var count: Int { bits.nonzeroBitCount }
    public func contains(_ i: Int) -> Bool { (0..<64).contains(i) && bits & (1 << UInt64(i)) != 0 }
    /// Indexes outside 0..<64 are ignored.
    public mutating func insert(_ i: Int) { if (0..<64).contains(i) { bits |= 1 << UInt64(i) } }
    /// Only the indexes below `n` (the segments a policy has).
    @inline(__always) public func limited(to n: Int) -> ActiveSegments { n >= 64 ? self : ActiveSegments(bits: bits & ((1 << UInt64(Swift.max(0, n))) &- 1)) }
    public struct Iterator: IteratorProtocol {
        var rest: UInt64
        @inline(__always) public mutating func next() -> Int? {
            guard rest != 0 else { return nil }
            let i = rest.trailingZeroBitCount; rest &= rest &- 1; return i
        }
    }
    public func makeIterator() -> Iterator { Iterator(rest: bits) }
    public var description: String { "\(Array(self))" }
}

/// Version 6 (Phase 2, batch E) is version 5 followed by the policy's segments, each a complete version 5 blob with its own
/// checksum. It is written only for a policy that has segments, so every other policy stays byte for byte a version 5 blob.
public enum FilterBlob {
    static let magic: [UInt8] = Array("DNSF".utf8)
    static let version: UInt32 = 5
    static let segmentsVersion: UInt32 = 6
    public static let maxBytes = 256 * 1024 * 1024
    static let maxEntries = 16_000_000
    static let maxTypedEntries = 1_000_000
    static let maxTypes = 16
    static let maxTotalEntries = 24_000_000
    static let maxAddressEntries = 1_000_000

    public static func encode(_ f: CompiledFilter) -> Data {
        var d = Data(magic)
        func u16(_ v: UInt16) { d.append(UInt8(v >> 8)); d.append(UInt8(v & 0xFF)) }
        func u32(_ v: UInt32) { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        func u64(_ v: UInt64) { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        func name(_ n: [UInt8]) { d.append(UInt8(n.count)); d.append(contentsOf: n) }
        func rewrite(_ r: Rewrite) {
            switch r {
            case .a(let b): d.append(1); d.append(contentsOf: b)
            case .aaaa(let b): d.append(2); d.append(contentsOf: b)
            case .rcode(let c): d.append(3); d.append(c.rawValue)
            case .cname(let t): d.append(4); name(t)
            case .ptr(let t): d.append(5); name(t)
            case .mx(let p, let x): d.append(6); u16(p); name(x)
            case .txt(let s): d.append(7); d.append(UInt8(min(s.count, 255))); for x in s.prefix(255) { name(x) }
            case .srv(let p, let w, let port, let t): d.append(8); u16(p); u16(w); u16(port); name(t)
            }
        }
        u32(f.segments.isEmpty ? version : segmentsVersion)
        u64(UInt64(max(0, f.createdAt.timeIntervalSince1970)))
        for b in [f.block, f.allow, f.important, f.importantAllow] {
            for s in [b.suffix, b.exact, b.subdomains] {
                u32(UInt32(s.count))
                d.append(contentsOf: s.lengths)
                u32(UInt32(s.pool.count))
                d.append(contentsOf: s.pool)
            }
        }
        u32(UInt32(f.typed.count))
        for t in f.typed {
            let flags: UInt8 = (t.allow ? 1 : 0) | (t.important ? 2 : 0) | (t.typesExcluded ? 4 : 0) | (t.rewriteException ? 8 : 0)
                | (t.pattern != nil ? 16 : 0) | (t.rewrite != nil ? 32 : 0)
            d.append(flags); d.append(t.match.rawValue)
            if let p = t.pattern { d.append(p.syntax.rawValue); let s = Array(p.source.utf8); u16(UInt16(s.count)); d.append(contentsOf: s) }
            else { name(t.domain) }
            let types = Array(t.types.prefix(maxTypes))
            d.append(UInt8(types.count))
            for x in types { u16(x) }
            if let w = t.rewrite { rewrite(w) }
            d.append(UInt8(t.denyallow.count))
            for x in t.denyallow { name(x) }
        }
        for dict in [f.rewriteSuffix, f.rewriteExact, f.rewriteSub] {
            u32(UInt32(dict.count))
            for (n, list) in dict.sorted(by: { $0.key.lexicographicallyPrecedes($1.key) }) {
                // At most `FilterCompiler.maxRewritesPerName` (255) by construction; the bound here only keeps the count in one byte.
                name(n); d.append(UInt8(min(list.count, FilterCompiler.maxRewritesPerName)))
                for r in list.prefix(FilterCompiler.maxRewritesPerName) { rewrite(r) }
            }
        }
        for set in [f.ipImportantAllow, f.ipImportant, f.ipAllow, f.ipBlock] {
            u32(UInt32(set.count))
            for n in set.networks { d.append(UInt8(n.bytes.count)); d.append(n.prefix); d.append(contentsOf: n.bytes) }
        }
        if !f.segments.isEmpty {
            u32(UInt32(f.segments.count))
            for seg in f.segments {
                let id = Array(seg.id.utf8.prefix(64)); d.append(UInt8(id.count)); d.append(contentsOf: id)
                var inner = seg.filter; inner.segments = []
                let body = encode(inner)
                u32(UInt32(body.count)); d.append(body)
            }
        }
        d.append(contentsOf: SHA256.hash(data: d))
        return d
    }

    /// The index key is chosen here, per load, and is not part of the blob.
    public static func decode(_ data: Data, key: HashKey = .random(), degenerate: Bool = false) throws -> CompiledFilter {
        try decode(data, key: key, degenerate: degenerate, allowSegments: true)
    }

    static func decode(_ data: Data, key: HashKey, degenerate: Bool, allowSegments: Bool) throws -> CompiledFilter {
        guard data.count <= maxBytes else { throw FilterBlobError.tooLarge }
        guard data.count >= 4 + 4 + 8 + 32 else { throw FilterBlobError.truncated }
        let body = data.prefix(data.count - 32)
        guard Data(SHA256.hash(data: body)) == data.suffix(32) else { throw FilterBlobError.badChecksum }
        var p = Reader(body)                                // reads the caller's bytes in place (Phase 7 Batch 7C: no copy of the blob)
        guard Array(try p.bytes(4)) == magic else { throw FilterBlobError.badMagic }
        let v = try p.u32()
        guard v == 4 || v == version || (v == segmentsVersion && allowSegments) else { throw FilterBlobError.badVersion }
        var f = CompiledFilter(key: key, degenerate: degenerate)
        f.createdAt = Date(timeIntervalSince1970: TimeInterval(try p.u64()))
        func set() throws -> DomainSet {
            let n = Int(try p.u32())
            guard n <= maxEntries else { throw FilterBlobError.corrupt }
            let lengths = try p.array(n)
            let poolLen = Int(try p.u32())
            guard poolLen <= maxBytes else { throw FilterBlobError.corrupt }
            let pool = try p.array(poolLen)
            return try DomainSet(lengths: lengths, pool: pool, key: key, degenerate: degenerate)
        }
        func name(rootOK: Bool = false) throws -> [UInt8] {
            let n = Int(try p.u8())
            let b = Array(try p.bytes(n))
            if b.isEmpty && rootOK { return b }
            guard DomainHash.isCanonical(b[...]) else { throw FilterBlobError.corrupt }
            return b
        }
        func be16() throws -> UInt16 { let b = try p.bytes(2); return UInt16(b[b.startIndex]) << 8 | UInt16(b[b.startIndex + 1]) }
        func rewriteValue() throws -> Rewrite {
            switch try p.u8() {
            case 1: return .a(Array(try p.bytes(4)))
            case 2: return .aaaa(Array(try p.bytes(16)))
            case 3: guard let rc = DNSRcode(rawValue: try p.u8()) else { throw FilterBlobError.corrupt }; return .rcode(rc)
            case 4 where v >= 5: return .cname(try name())
            case 5 where v >= 5: return .ptr(try name())
            case 6 where v >= 5: let pr = try be16(); return .mx(preference: pr, exchange: try name(rootOK: true))
            case 7 where v >= 5:
                let c = Int(try p.u8()); guard c > 0 else { throw FilterBlobError.corrupt }
                var s: [[UInt8]] = []
                for _ in 0..<c { let l = Int(try p.u8()); guard l > 0 else { throw FilterBlobError.corrupt }; s.append(Array(try p.bytes(l))) }
                return .txt(s)
            case 8 where v >= 5:
                let pr = try be16(), w = try be16(), port = try be16(), t = try name(rootOK: true)
                guard port > 0 || t.isEmpty else { throw FilterBlobError.corrupt }
                return .srv(priority: pr, weight: w, port: port, target: t)
            default: throw FilterBlobError.corrupt
            }
        }
        func bucket() throws -> RuleBucket { var b = RuleBucket(); b.suffix = try set(); b.exact = try set(); b.subdomains = try set(); return b }
        f.block = try bucket(); f.allow = try bucket(); f.important = try bucket(); f.importantAllow = try bucket()
        let tn = Int(try p.u32()); guard tn <= maxTypedEntries else { throw FilterBlobError.corrupt }
        var patternStates = 0
        for _ in 0..<tn {
            let flags = try p.u8()
            guard let m = FilterRule.Match(rawValue: try p.u8()) else { throw FilterBlobError.corrupt }
            if v == 4 {
                let n = try name(); let c = Int(try p.u8())
                guard c > 0, c <= maxTypes, flags & ~3 == 0, m != .pattern else { throw FilterBlobError.corrupt }
                var types: [UInt16] = []
                for _ in 0..<c { types.append(UInt16(truncatingIfNeeded: try p.u32())) }
                let rw: Rewrite? = try p.u8() == 1 ? rewriteValue() : nil
                f.typed.append(.init(allow: flags & 1 != 0, important: flags & 2 != 0, match: m, domain: n, types: types, rewrite: rw))
                continue
            }
            guard flags & ~63 == 0, (flags & 16 != 0) == (m == .pattern) else { throw FilterBlobError.corrupt }
            var pattern: HostPattern? = nil
            var domain: [UInt8] = []
            if flags & 16 != 0 {
                guard let syntax = HostPattern.Syntax(rawValue: try p.u8()) else { throw FilterBlobError.corrupt }
                let len = Int(try be16())
                guard len > 0, len <= HostPattern.maxSourceLength, let src = String(data: try p.bytes(len), encoding: .utf8) else { throw FilterBlobError.corrupt }
                // The automaton is rebuilt from its source here: the blob never carries tables to trust.
                guard let built = try? (syntax == .regex ? HostPattern.regex(src) : HostPattern.wildcard(src)), built.source == src else { throw FilterBlobError.corrupt }
                patternStates += built.stateCount
                guard patternStates <= FilterCompiler.maxPatternStates else { throw FilterBlobError.corrupt }
                pattern = built
            } else {
                domain = try name()
            }
            let c = Int(try p.u8())
            guard c <= maxTypes, (c > 0) || (flags & 4 == 0) else { throw FilterBlobError.corrupt }
            var types: [UInt16] = []
            for _ in 0..<c { types.append(try be16()) }
            let rw: Rewrite? = flags & 32 != 0 ? try rewriteValue() : nil
            guard !(flags & 1 != 0 && rw != nil && flags & 8 == 0) else { throw FilterBlobError.corrupt }     // an allow rule never rewrites
            let dn = Int(try p.u8())
            guard dn <= RuleParser.maxDenyallow else { throw FilterBlobError.corrupt }
            var deny: [[UInt8]] = []
            for _ in 0..<dn { deny.append(try name()) }
            f.typed.append(.init(allow: flags & 1 != 0, important: flags & 2 != 0, match: m, domain: domain, types: types, rewrite: rw,
                                 typesExcluded: flags & 4 != 0, denyallow: deny, pattern: pattern, rewriteException: flags & 8 != 0))
        }
        func rewrites() throws -> [[UInt8]: [Rewrite]] {
            let n = Int(try p.u32()); guard n <= maxEntries else { throw FilterBlobError.corrupt }
            var out: [[UInt8]: [Rewrite]] = [:]
            for _ in 0..<n {
                let dom = try name(); let c = Int(try p.u8())
                var list: [Rewrite] = []
                for _ in 0..<c { list.append(try rewriteValue()) }
                out[dom] = list
            }
            return out
        }
        f.rewriteSuffix = try rewrites(); f.rewriteExact = try rewrites(); f.rewriteSub = try rewrites()
        if v >= 5 {
            func addresses() throws -> AddressSet {
                let n = Int(try p.u32()); guard n <= maxAddressEntries else { throw FilterBlobError.corrupt }
                var list: [IPNetwork] = []
                list.reserveCapacity(n)
                for _ in 0..<n {
                    let fam = Int(try p.u8()), prefix = Int(try p.u8())
                    guard fam == 4 || fam == 16 else { throw FilterBlobError.corrupt }
                    let b = Array(try p.bytes(fam))
                    guard let net = IPNetwork(bytes: b, prefix: prefix), net.bytes == b else { throw FilterBlobError.corrupt }
                    list.append(net)
                }
                let s = AddressSet(list)
                guard s.count == n else { throw FilterBlobError.corrupt }        // duplicates are not canonical
                return s
            }
            f.ipImportantAllow = try addresses(); f.ipImportant = try addresses(); f.ipAllow = try addresses(); f.ipBlock = try addresses()
        }
        var segments: [FilterSegment] = []
        if v == segmentsVersion {
            let n = Int(try p.u32())
            guard n >= 1, n <= FilterSegment.maxSegments else { throw FilterBlobError.corrupt }       // version 6 always has segments
            var ids = Set<String>()
            for _ in 0..<n {
                let len = Int(try p.u8())
                guard let id = String(data: try p.bytes(len), encoding: .utf8), FilterSegment.isValidID(id), ids.insert(id).inserted else { throw FilterBlobError.corrupt }
                let size = Int(try p.u32())
                guard size <= maxBytes else { throw FilterBlobError.corrupt }
                // A segment is a whole version 5 (or 4) blob with its own checksum, and never has segments of its own.
                let inner = try decode(try p.slice(size), key: key, degenerate: degenerate, allowSegments: false)
                segments.append(FilterSegment(id: id, filter: inner))
            }
        }
        guard p.atEnd else { throw FilterBlobError.corrupt }
        guard f.recount() == 0 else { throw FilterBlobError.corrupt }          // the app never publishes patterns its index refuses
        if !segments.isEmpty {
            // P2-A07: the pattern bounds hold for the whole policy, not for each part: the compiler shares one budget among the main
            // filter and its segments, so a policy past it was not made by this app.
            var states = 0, count = 0
            for t in f.typed + segments.flatMap(\.filter.typed) { if let pt = t.pattern { states += pt.stateCount; count += 1 } }
            guard states <= FilterCompiler.maxPatternStates, count <= PatternIndex.maxPatterns else { throw FilterBlobError.corrupt }
        }
        f.segments = segments
        guard f.totalRuleCount <= maxTotalEntries else { throw FilterBlobError.corrupt }
        return f
    }

    struct Reader {
        let d: Data; var i: Int
        init(_ d: Data) { self.d = d; i = d.startIndex }
        var atEnd: Bool { i == d.endIndex }
        mutating func bytes(_ n: Int) throws -> Data {
            guard n >= 0, d.endIndex - i >= n else { throw FilterBlobError.truncated }
            defer { i += n }
            return d.subdata(in: i..<(i + n))
        }
        /// Phase 7 Batch 7C: one copy straight into the array a domain set keeps (not a `Data` copy first, then the array).
        mutating func array(_ n: Int) throws -> [UInt8] {
            guard n >= 0, d.endIndex - i >= n else { throw FilterBlobError.truncated }
            defer { i += n }
            return Array(d[i..<(i + n)])
        }
        /// The next `n` bytes without copying them (a segment is decoded where it lies).
        mutating func slice(_ n: Int) throws -> Data {
            guard n >= 0, d.endIndex - i >= n else { throw FilterBlobError.truncated }
            defer { i += n }
            return d[i..<(i + n)]
        }
        mutating func u8() throws -> UInt8 { try bytes(1)[0] }
        mutating func u32() throws -> UInt32 { try bytes(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian }
        mutating func u64() throws -> UInt64 { try bytes(8).withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }.littleEndian }
    }
}

extension FilterRule {
    /// The rule text the inspector reports for this rule once compiled (the same text `CompiledFilter.explain` produces), so a
    /// reported rule can be traced back to the line, list or user rule it came from.
    public var canonicalText: String {
        if let net = network { return (allow ? "@@" : "") + net.text + (important ? "$important" : "") }
        let d = String(decoding: domain, as: UTF8.self)
        if !types.isEmpty || !denyallow.isEmpty || pattern != nil || rewriteException {
            return CompiledFilter.ruleText(TypedRule(allow: allow, important: important, match: match, domain: domain, types: types,
                                                     rewrite: (allow && !rewriteException) ? nil : rewrite, typesExcluded: typesExcluded,
                                                     denyallow: denyallow, pattern: pattern, rewriteException: rewriteException))
        }
        if let w = rewrite { return CompiledFilter.form(match, d) + "$dnsrewrite=" + w.text }
        return (allow ? "@@" : "") + CompiledFilter.form(match, d) + (important ? "$important" : "")
    }

    /// Text a line producing this rule contains (a name, a pattern, its literal part, or a network), to find candidate lines quickly.
    public var searchKeys: [String] {
        if let net = network { return [net.text.split(separator: "/").first.map(String.init) ?? net.text] }
        if let p = pattern {
            var keys = [p.source]
            if !p.literal.isEmpty { keys.append(String(decoding: p.literal, as: UTF8.self)) }
            return keys
        }
        return [String(decoding: domain, as: UTF8.self)]
    }
}

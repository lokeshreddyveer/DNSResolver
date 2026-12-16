import Foundation

/// Phase 2 (batch C): how much each list adds to the others in use. Computed only when the owner asks (about a second of work for
/// half a million entries), from the saved lists, never on a rebuild.
public enum ListOverlap {
    public struct Count: Sendable, Equatable {
        /// Plain name entries in the list (one per name and form; rules with modifiers, patterns and address rules are not counted).
        public var entries: Int
        /// Of those, the entries that no other list matches with an equal or broader entry of the same kind (block, allow,
        /// `$important` block, `$important` allow). Removing the list would stop exactly these from matching through it.
        public var unique: Int
        public init(entries: Int, unique: Int) { self.entries = entries; self.unique = unique }
    }

    /// One set of buckets per list, in the compiled filter's tier order.
    static func buckets(_ text: String, key: HashKey) -> [RuleBucket] {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &rules, report: &rep)
        rules = RuleParser.blocklistOnly(rules)
        var acc = [[[[UInt8]]]](repeating: [[], [], []], count: 4)
        for r in rules where r.network == nil && r.types.isEmpty && r.denyallow.isEmpty && r.pattern == nil && r.rewrite == nil
            && !r.rewriteException && !r.isBadfilter {
            let tier = r.allow ? (r.important ? 0 : 2) : (r.important ? 1 : 3)
            switch r.match { case .suffix: acc[tier][0].append(r.domain); case .exact: acc[tier][1].append(r.domain); case .subdomains: acc[tier][2].append(r.domain); case .pattern: break }
        }
        return acc.map { a in
            var b = RuleBucket()
            b.suffix = DomainSet(domains: a[0], key: key); b.exact = DomainSet(domains: a[1], key: key); b.subdomains = DomainSet(domains: a[2], key: key)
            return b
        }
    }

    /// True when `b` matches every name that an entry of `kind` for `name` matches (an equal entry counts).
    static func covers(_ b: RuleBucket, _ name: [UInt8], _ kind: FilterRule.Match, key: HashKey) -> Bool {
        guard b.count > 0 else { return false }
        var hit = false
        DomainHash.forEachSuffix(name, key: key) { h, start in
            if b.suffix.contains(h, name, from: start) { hit = true; return false }
            if start > 0 || kind == .subdomains, b.subdomains.contains(h, name, from: start) { hit = true; return false }
            if start == 0, kind == .exact, b.exact.contains(h, name, from: 0) { hit = true; return false }
            return true
        }
        return hit
    }

    /// Counts for each list, by id. A list with no plain entries is given 0 and 0.
    public static func measure(_ lists: [(id: String, text: String)]) -> [String: Count] {
        let key = HashKey.random()
        let all = lists.map { buckets($0.text, key: key) }
        var out: [String: Count] = [:]
        for (i, l) in lists.enumerated() {
            var entries = 0, unique = 0
            for tier in 0..<4 {
                let own = all[i][tier]
                let others = all.indices.filter { $0 != i }.map { all[$0][tier] }.filter { $0.count > 0 }
                for (set, kind) in [(own.suffix, FilterRule.Match.suffix), (own.exact, .exact), (own.subdomains, .subdomains)] {
                    entries += set.count
                    set.forEachName { _, name in
                        if !others.contains(where: { covers($0, name, kind, key: key) }) { unique += 1 }
                    }
                }
            }
            out[l.id] = Count(entries: entries, unique: unique)
        }
        return out
    }
}

import Foundation

/// Builds one compiled filter from the cached lists and the user's own rules, with a bound on the whole and a rule that a damaged
/// list never produces a silently smaller filter.
public enum FilterAssembler {
    /// Rules across every list and the user's rules together. 417k rules (the largest common bundle) is far below it.
    public static let maxTotalRules = 3_000_000
    public static let maxUserRuleBytes = 2 * 1024 * 1024
    /// Bytes of list text across every list, checked before any of it is parsed (the biggest common bundle is a few MB).
    public static let maxTotalBytes = 192 * 1024 * 1024

    public struct Input: Sendable {
        public var source: FilterListSource
        /// The decoded cached text; nil when there is none or it could not be read.
        public var text: String?
        /// A cached file exists on disk (so `text == nil` means it is damaged, not merely not downloaded yet).
        public var cacheFileExists: Bool
        /// How many rules this list contributed to the filter now protecting the owner (0: it was not part of it). A list that was
        /// part of it is expected to still be there, and to still hold rules.
        public var lastGoodRules: Int
        /// Size of the list text in bytes, when it was measured before being read (defaults to the decoded text's size).
        public var textBytes: Int?
        public init(source: FilterListSource, text: String?, cacheFileExists: Bool, lastGoodRules: Int = 0, textBytes: Int? = nil) {
            self.source = source; self.text = text; self.cacheFileExists = cacheFileExists; self.lastGoodRules = lastGoodRules; self.textBytes = textBytes
        }
    }

    /// Batch E: one segment of the policy. `listIDs`: lists compiled into this segment instead of the main filter (a scheduled
    /// list); `rules`: the owner's rules of a rule group, in the same syntax as "Your rules".
    public struct SegmentInput: Sendable, Equatable {
        public var id: String
        public var listIDs: [String]
        public var rules: String
        public init(id: String, listIDs: [String] = [], rules: String = "") { self.id = id; self.listIDs = listIDs; self.rules = rules }
    }

    public struct Result: Sendable {
        public var filter: CompiledFilter
        public var rulesPerList: [String: Int]
        public var unsupported: Int
        /// Lists whose cached copy exists but could not be read. A filter built without them must not replace a working one.
        public var damaged: [String]
        public var overLimit: Bool
        /// True when it is safe to give this filter to the proxy in place of the current one.
        public var isComplete: Bool { damaged.isEmpty && !overLimit }
    }

    public static func assemble(_ inputs: [Input], userRules: String, segments specs: [SegmentInput] = []) -> Result {
        var all: [FilterRule] = []
        // Batch E: a list in a segment is compiled there, not in the main filter. Segments beyond the bound, or with an invalid id,
        // make the build incomplete rather than silently dropping rules.
        var segmentOf: [String: Int] = [:]
        var segmentRules = Array(repeating: [FilterRule](), count: specs.count)
        let badSegments = specs.count > FilterSegment.maxSegments || !specs.allSatisfy { FilterSegment.isValidID($0.id) }
            || Set(specs.map(\.id)).count != specs.count
        for (i, spec) in specs.enumerated() { for id in spec.listIDs { segmentOf[id] = i } }
        var total = 0
        var report = ParseReport()
        var per: [String: Int] = [:]
        var damaged: [String] = []
        var over = false
        // Bytes first: nothing is parsed when the lists together are already past what may be held.
        let totalBytes = inputs.reduce(0) { $0 + ($1.textBytes ?? $1.text?.utf8.count ?? 0) }
        if totalBytes > maxTotalBytes {
            return Result(filter: FilterCompiler.compile([]).0, rulesPerList: [:], unsupported: 0, damaged: [], overLimit: true)
        }
        for i in inputs {
            guard let text = i.text else {
                // No readable copy. If one was never there, that is "not downloaded yet"; if the working filter was built with it, or a
                // file exists that cannot be read, the working filter is kept rather than silently replaced by a smaller one.
                if i.cacheFileExists || i.lastGoodRules > 0 { damaged.append(i.source.id) }
                continue
            }
            var rep = ParseReport(); var rules: [FilterRule] = []
            RuleParser.parse(text, into: &rules, report: &rep)
            let blocking = RuleParser.blocklistOnly(rules)      // a list can block, never redirect
            per[i.source.id] = rep.rules; report.unsupported += rep.unsupported
            // An error page, an empty file, or one with nothing a list may enforce (P2-A02), or whose every rule a `$badfilter`
            // switches off (F3-01), is not an update.
            if i.lastGoodRules > 0, !RuleParser.enforcesAnything(blocking) { damaged.append(i.source.id); continue }
            if total + blocking.count > maxTotalRules { over = true; continue }
            total += blocking.count
            if let seg = segmentOf[i.source.id] { segmentRules[seg] += blocking } else { all += blocking }
        }
        // The owner's rules, "Your rules" and every group together, are bounded as one.
        if userRules.utf8.count + specs.reduce(0, { $0 + $1.rules.utf8.count }) > maxUserRuleBytes { over = true }
        else {
            RuleParser.parse(userRules, into: &all, report: &report)
            for (i, spec) in specs.enumerated() where !spec.rules.isEmpty { RuleParser.parse(spec.rules, into: &segmentRules[i], report: &report) }
        }
        let segmentTotal = segmentRules.reduce(0) { $0 + $1.count }
        if all.count + segmentTotal > maxTotalRules { over = true; all.removeLast(min(all.count, all.count + segmentTotal - maxTotalRules)) }
        var (filter, compiled) = FilterCompiler.compile(all)
        var rejected = compiled.patternsRejected + compiled.rewritesRejected
        if !badSegments, !specs.isEmpty {
            // P2-A03: a `$badfilter` in the main filter (always in force) switches off the same rule in every segment too, as it did
            // when every rule was in one filter. One in a segment applies within that segment only: a segment cannot switch off a
            // rule elsewhere only while it applies. Such a rule is counted with the lines that are not supported, not silently
            // treated as working (Documentation/Filtering-syntax.md).
            let baseDisabled = Set(all.lazy.filter(\.isBadfilter).map(\.identity))
            rejected += crossSegmentBadfilters(base: all, segments: segmentRules)
            // P2-A07: one pattern budget for the whole policy, the main filter first, then the segments in order.
            var allowance = (rules: PatternIndex.maxPatterns - compiled.patternRules, states: FilterCompiler.maxPatternStates - compiled.patternStates)
            var parts: [FilterSegment] = []
            for (i, spec) in specs.enumerated() {
                // One key: a name is hashed once for every part.
                let (f, r) = FilterCompiler.compile(segmentRules[i], key: filter.key, alsoDisabled: baseDisabled, patternAllowance: allowance)
                allowance.rules -= r.patternRules; allowance.states -= r.patternStates
                rejected += r.patternsRejected + r.rewritesRejected
                parts.append(FilterSegment(id: spec.id, filter: f))
            }
            filter.segments = parts
        }
        // Pattern rules over the pattern bounds, and rewrite records past a name's bound, are left out and counted with the other
        // unusable lines.
        return Result(filter: filter, rulesPerList: per, unsupported: report.unsupported + rejected, damaged: damaged, overLimit: over || badSegments)
    }

    /// P2-A03: `$badfilter` rules in a segment whose target also occurs outside that segment (in the main filter or another
    /// segment), where they cannot switch it off. Costs nothing unless a segment holds a `$badfilter` rule.
    static func crossSegmentBadfilters(base: [FilterRule], segments: [[FilterRule]]) -> Int {
        let bad = segments.map { Set($0.lazy.filter(\.isBadfilter).map(\.identity)) }
        let wanted = bad.reduce(into: Set<String>()) { $0.formUnion($1) }
        guard !wanted.isEmpty else { return 0 }
        var parts: [String: Set<Int>] = [:]                     // identity -> parts holding that rule (-1: the main filter)
        for r in base where !r.isBadfilter && wanted.contains(r.identity) { parts[r.identity, default: []].insert(-1) }
        for (j, rules) in segments.enumerated() {
            for r in rules where !r.isBadfilter && wanted.contains(r.identity) { parts[r.identity, default: []].insert(j) }
        }
        var n = 0
        for (i, ids) in bad.enumerated() { for id in ids where parts[id]?.contains(where: { $0 != i }) == true { n += 1 } }
        return n
    }
}

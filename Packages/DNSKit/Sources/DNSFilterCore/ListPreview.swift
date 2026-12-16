import Foundation

/// Phase 2 (batch D): what a list would add, shown before it is added. Built from a copy already screened by `ListFetcher.validate`
/// (size, NUL bytes, HTML), so it is bounded by the list size limit. Nothing in it is ever rendered as markup: samples are plain text
/// with control characters removed and a bounded length.
public struct ListPreview: Sendable, Equatable {
    public enum Format: String, CaseIterable, Sendable {
        case adblock, hosts, domains, ruleSet, mappings
        public var title: String {
            switch self {
            case .adblock: "AdGuard or adblock rules"
            case .hosts: "hosts file lines"
            case .domains: "plain domain names"
            case .ruleSet: "rule-set lines (Surge, Shadowrocket)"
            case .mappings: "name mappings"
            }
        }
    }
    public struct Sample: Sendable, Equatable { public var line: Int; public var text: String; public var reason: String }

    public var bytes: Int
    /// Rules the filter would use from it.
    public var rules: Int
    /// Lines that are not comments and that the filter cannot use.
    public var unsupported: Int
    /// Rule lines by the syntax they are written in (comments and blank lines are not counted).
    public var formats: [Format: Int]
    /// The first few lines that cannot be used, with why.
    public var samples: [Sample]
    /// Plain name entries in it, and how many of them the lists already in use cover (an equal or broader entry of the same kind).
    public var entries: Int
    public var covered: Int

    public static let maxSamples = 5
    public static let maxSampleLength = 120

    /// `text`: the candidate (already validated). `inUse`: the saved copies of the lists in use, to measure how much it overlaps them.
    public static func analyze(_ text: String, bytes: Int, inUse: [String]) -> ListPreview {
        var formats: [Format: Int] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            if let f = format(of: line) { formats[f, default: 0] += 1 }
        }
        var rules: [FilterRule] = []; var rep = ParseReport(collectProblems: true)
        RuleParser.parse(text, into: &rules, report: &rep)
        let samples = rep.problems.prefix(maxSamples).map { Sample(line: $0.line, text: sanitized($0.text), reason: $0.reason) }
        let (entries, covered) = ListOverlap.coverage(of: text, by: inUse)
        return ListPreview(bytes: bytes, rules: rep.rules, unsupported: rep.unsupported, formats: formats, samples: Array(samples),
                           entries: entries, covered: covered)
    }

    /// Printable, single-line, at most `maxSampleLength` characters.
    static func sanitized(_ s: String) -> String {
        let clean = String(String.UnicodeScalarView(s.unicodeScalars.map { $0.properties.generalCategory == .control || $0.properties.generalCategory == .format ? " " : $0 }))
        return clean.count > maxSampleLength ? String(clean.prefix(maxSampleLength - 1)) + "…" : clean
    }

    /// The syntax a line is written in, by its shape (the parser decides whether it is usable). nil for blank lines and comments.
    static func format(of raw: Substring) -> Format? {
        let line = raw.trimmingCharacters(in: .whitespaces)
        guard let first = line.first, first != "!", first != "#", first != "[" else { return nil }
        if line.hasPrefix("DOMAIN") || line.hasPrefix("IP-CIDR") { return .ruleSet }
        if line.hasPrefix("||") || line.hasPrefix("|") || line.hasPrefix("@@") || line.hasPrefix("/") || line.contains("^") || line.contains("$") { return .adblock }
        let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        if parts.count >= 2, IPNetwork.parseAddress(String(parts[0])) != nil { return .hosts }
        if line.contains("=") { return .mappings }
        return .domains
    }
}

extension ListOverlap {
    /// How many plain name entries `text` has, and how many of them the lists in `others` already cover.
    public static func coverage(of text: String, by others: [String]) -> (entries: Int, covered: Int) {
        let key = HashKey.random()
        let mine = buckets(text, key: key)
        let theirs = others.map { buckets($0, key: key) }
        var entries = 0, covered = 0
        for tier in 0..<4 {
            let sets = theirs.map { $0[tier] }.filter { $0.count > 0 }
            for (set, kind) in [(mine[tier].suffix, FilterRule.Match.suffix), (mine[tier].exact, .exact), (mine[tier].subdomains, .subdomains)] {
                entries += set.count
                guard !sets.isEmpty else { continue }
                set.forEachName { _, name in if sets.contains(where: { covers($0, name, kind, key: key) }) { covered += 1 } }
            }
        }
        return (entries, covered)
    }
}

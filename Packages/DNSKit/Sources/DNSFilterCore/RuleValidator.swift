import Foundation

/// Something in the owner's own rules worth knowing before it takes effect: a line that cannot be used, or rules that conflict
/// (and which one the precedence model lets win).
public struct RuleIssue: Codable, Sendable, Equatable, Hashable {
    public enum Kind: String, Codable, Sendable { case invalid, conflict, duplicate }
    public var kind: Kind
    public var lines: [Int]
    public var message: String
    public init(kind: Kind, lines: [Int], message: String) { self.kind = kind; self.lines = lines; self.message = message }
}

/// Checks the owner's rules (not downloaded lists): every unusable line with its reason, and conflicts between rules for the same
/// name. Bounded: at most `maxIssues` issues are reported.
public enum RuleValidator {
    public static let maxIssues = 200

    public static func validate(_ text: String) -> [RuleIssue] {
        var issues: [RuleIssue] = []
        struct Entry { var line: Int; var rule: FilterRule }
        var entries: [Entry] = []
        var report = ParseReport(collectProblems: true)
        var n = 0
        for raw in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            n += 1
            guard !raw.isEmpty else { continue }
            var rules: [FilterRule] = []
            RuleParser.parseLine(String(raw), line: n, into: &rules, report: &report)
            entries += rules.map { Entry(line: n, rule: $0) }
        }
        for p in report.problems { issues.append(.init(kind: .invalid, lines: [p.line], message: "Line \(p.line) is skipped: \(p.reason).")) }

        // Rules grouped by what they match: the same name (with the same match kind) or the same pattern.
        func key(_ r: FilterRule) -> String {
            if let net = r.network { return "ip|\(net.text)" }
            if let p = r.pattern { return "p|\(p.syntax.rawValue)|\(p.source)" }
            return "\(r.match.rawValue)|\(String(decoding: r.domain, as: UTF8.self))"
        }
        func label(_ r: FilterRule) -> String {
            if let net = r.network { return net.text }
            if let p = r.pattern { return p.ruleText }
            return CompiledFilter.form(r.match, String(decoding: r.domain, as: UTF8.self))
        }
        var seen: [String: Int] = [:]
        var groups: [String: [Entry]] = [:]
        var order: [String] = []
        for e in entries where !e.rule.isBadfilter {
            let id = e.rule.identity + (e.rule.rewrite.map { "|" + $0.text } ?? "")
            if let first = seen[id] { issues.append(.init(kind: .duplicate, lines: [first, e.line], message: "Lines \(first) and \(e.line) are the same rule.")); continue }
            seen[id] = e.line
            let k = key(e.rule)
            if groups[k] == nil { order.append(k) }
            groups[k, default: []].append(e)
        }
        for k in order {
            guard let g = groups[k], g.count > 1 else { continue }
            let name = label(g[0].rule)
            let plain = g.filter { $0.rule.types.isEmpty && $0.rule.denyallow.isEmpty && !$0.rule.rewriteException }
            let rewrites = plain.filter { $0.rule.rewrite != nil && !$0.rule.allow }
            let blocks = plain.filter { !$0.rule.allow && $0.rule.rewrite == nil }
            let allows = plain.filter { $0.rule.allow }
            let lines = { (x: [Entry]) in x.map(\.line) }
            let cnames = rewrites.filter { if case .cname = $0.rule.rewrite { true } else { false } }
            let rcodes = rewrites.filter { $0.rule.rewrite?.recordType == nil }
            if cnames.count > 1 {
                issues.append(.init(kind: .conflict, lines: lines(cnames), message: "\(name) has \(cnames.count) aliases (CNAME); only the first is used."))
            }
            if !cnames.isEmpty, rewrites.count > cnames.count + rcodes.count {
                issues.append(.init(kind: .conflict, lines: lines(rewrites), message: "\(name) has an alias (CNAME) and records; a name with an alias has no other records, so the records are not used."))
            }
            // F3-03: the compiled filter keeps the first `maxRewritesPerName` records of one name; the rest are named here.
            let records = rewrites.filter { $0.rule.rewrite?.recordType != nil && $0.rule.pattern == nil && $0.rule.network == nil }
            if records.count > FilterCompiler.maxRewritesPerName {
                let past = Array(records.dropFirst(FilterCompiler.maxRewritesPerName))
                issues.append(.init(kind: .conflict, lines: lines(past),
                                    message: "\(name) has \(records.count) records; only the first \(FilterCompiler.maxRewritesPerName) are used, the most one name can carry."))
            }
            if !rcodes.isEmpty, rewrites.count > rcodes.count {
                issues.append(.init(kind: .conflict, lines: lines(rewrites), message: "\(name) has a response-code rewrite and other rewrites; the response code wins."))
            }
            if !rewrites.isEmpty, !(blocks.isEmpty && allows.isEmpty) {
                issues.append(.init(kind: .conflict, lines: lines(rewrites + blocks + allows), message: "\(name) is rewritten and also blocked or allowed; the rewrite wins."))
            }
            let importantBlocks = blocks.filter(\.rule.important), importantAllows = allows.filter(\.rule.important)
            if !importantBlocks.isEmpty, !allows.isEmpty {
                issues.append(.init(kind: .conflict, lines: lines(importantBlocks + allows),
                                    message: importantAllows.isEmpty ? "\(name) is allowed, but an $important block rule wins over the allow."
                                                                     : "\(name) has $important block and allow rules; the $important allow wins."))
            } else if !blocks.isEmpty, !allows.isEmpty {
                issues.append(.init(kind: .conflict, lines: lines(blocks + allows), message: "\(name) is both blocked and allowed; the allow wins."))
            }
        }
        return Array(issues.prefix(maxIssues))
    }
}

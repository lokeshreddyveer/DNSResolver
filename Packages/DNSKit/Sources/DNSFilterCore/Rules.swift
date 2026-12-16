import Foundation

public enum DNSRcode: UInt8, Sendable, Hashable { case noError = 0, formatError = 1, serverFailure = 2, nameError = 3, refused = 5 }

/// What a `$dnsrewrite` (or a hosts line with a real address, or a mapping) answers instead of asking upstream.
/// Names are canonical (lower case, punycode, no trailing dot); an empty SRV target is the root ("no service", RFC 2782).
public enum Rewrite: Sendable, Equatable, Hashable {
    case a([UInt8])         // 4 bytes
    case aaaa([UInt8])      // 16 bytes
    case rcode(DNSRcode)    // NXDOMAIN, REFUSED, SERVFAIL, NOERROR with no data
    case cname([UInt8])
    case ptr([UInt8])
    indirect case mx(preference: UInt16, exchange: [UInt8])   // indirect: keeps every Rewrite one pointer wide
    case txt([[UInt8]])     // character-strings, each 1-255 bytes
    indirect case srv(priority: UInt16, weight: UInt16, port: UInt16, target: [UInt8])

    /// The record type this rewrite answers, nil for an rcode.
    public var recordType: UInt16? {
        switch self {
        case .a: 1
        case .aaaa: 28
        case .rcode: nil
        case .cname: 5
        case .ptr: 12
        case .mx: 15
        case .txt: 16
        case .srv: 33
        }
    }

    /// The `$dnsrewrite` value that writes this rewrite.
    public var text: String {
        func n(_ b: [UInt8]) -> String { b.isEmpty ? "." : String(decoding: b, as: UTF8.self) }
        switch self {
        case .a(let b): return IPNetwork(bytes: b, prefix: 32)?.text ?? "?"
        case .aaaa(let b): return IPNetwork(bytes: b, prefix: 128)?.text ?? "?"
        case .rcode(let c): return ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"][Int(c.rawValue)]
        case .cname(let t): return "NOERROR;CNAME;\(n(t))"
        case .ptr(let t): return "NOERROR;PTR;\(n(t))"
        case .mx(let p, let x): return "NOERROR;MX;\(p) \(n(x))"
        case .txt(let s): return "NOERROR;TXT;" + s.map { String(decoding: $0, as: UTF8.self) }.joined()
        case .srv(let p, let w, let port, let t): return "NOERROR;SRV;\(p) \(w) \(port) \(n(t))"
        }
    }
}

public struct FilterRule: Sendable, Equatable {
    /// `suffix`: the name and every subdomain (`||x^`). `exact`: the name only. `subdomains`: below the name but not the name itself
    /// (`*.x`). `pattern`: a wildcard, keyword or regular expression (`pattern` holds it; `domain` is empty).
    public enum Match: UInt8, Sendable { case suffix = 0, exact = 1, subdomains = 2, pattern = 3 }
    // Stored fields are ordered so the flags share one word: a plain rule is 48 bytes (Build 56: 57, stride 64), which matters for
    // lists of a million rules and for when their array has to grow (Phase 1 performance audit).
    public var allow: Bool
    public var important: Bool
    public var match: Match
    public var isBadfilter: Bool
    public var domain: [UInt8]        // canonical: lowercase ASCII (punycode), no trailing dot
    public var types: [UInt16]        // empty = all types
    public var identity: String       // identity used by $badfilter (exact string equality)

    /// The fields only a few rules use, in one shared immutable box: lists hold up to millions of plain rules, and inline these
    /// fields would double the size of every one of them (measured: Phase 1 completion report, §7). nil for a plain rule.
    private final class Extra: Sendable {
        let rewrite: Rewrite?, typesExcluded: Bool, denyallow: [[UInt8]], pattern: HostPattern?, rewriteException: Bool, network: IPNetwork?
        init(_ rewrite: Rewrite?, _ typesExcluded: Bool, _ denyallow: [[UInt8]], _ pattern: HostPattern?, _ rewriteException: Bool, _ network: IPNetwork?) {
            self.rewrite = rewrite; self.typesExcluded = typesExcluded; self.denyallow = denyallow; self.pattern = pattern
            self.rewriteException = rewriteException; self.network = network
        }
        /// nil when every field has its plain-rule value.
        static func make(_ rewrite: Rewrite?, _ typesExcluded: Bool, _ denyallow: [[UInt8]], _ pattern: HostPattern?, _ rewriteException: Bool,
                         _ network: IPNetwork?) -> Extra? {
            guard rewrite != nil || typesExcluded || !denyallow.isEmpty || pattern != nil || rewriteException || network != nil else { return nil }
            return Extra(rewrite, typesExcluded, denyallow, pattern, rewriteException, network)
        }
    }
    private var extra: Extra?

    /// The answer the rule gives in place of the resolver's (hosts line with a real address, `$dnsrewrite`, a mapping).
    public var rewrite: Rewrite? {
        get { extra?.rewrite }
        set { extra = Extra.make(newValue, typesExcluded, denyallow, pattern, rewriteException, network) }
    }
    /// `$dnstype=~A|~CNAME`: the rule applies to every type except `types`.
    public var typesExcluded: Bool { extra?.typesExcluded ?? false }
    /// `$denyallow=a.example|b.example`: names equal to or below these are not covered by the rule.
    public var denyallow: [[UInt8]] { extra?.denyallow ?? [] }
    public var pattern: HostPattern? { extra?.pattern }
    /// `@@…$dnsrewrite` (all rewrites) or `@@…$dnsrewrite=value` (that rewrite, carried in `rewrite`): turns rewrites off.
    public var rewriteException: Bool { extra?.rewriteException ?? false }
    /// A rule on addresses in answers (`||1.2.3.4^`, `10.0.0.0/8`, `IP-CIDR,…`) rather than on names.
    public var network: IPNetwork? { extra?.network }

    public init(allow: Bool, important: Bool, match: Match, domain: [UInt8], types: [UInt16], rewrite: Rewrite?, identity: String, isBadfilter: Bool,
                typesExcluded: Bool = false, denyallow: [[UInt8]] = [], pattern: HostPattern? = nil, rewriteException: Bool = false, network: IPNetwork? = nil) {
        self.allow = allow; self.important = important; self.match = match; self.isBadfilter = isBadfilter; self.domain = domain; self.types = types
        self.identity = identity
        extra = Extra.make(rewrite, typesExcluded, denyallow, pattern, rewriteException, network)
    }

    public static func == (a: FilterRule, b: FilterRule) -> Bool {
        a.allow == b.allow && a.important == b.important && a.match == b.match && a.domain == b.domain && a.types == b.types
            && a.rewrite == b.rewrite && a.identity == b.identity && a.isBadfilter == b.isBadfilter && a.typesExcluded == b.typesExcluded
            && a.denyallow == b.denyallow && a.pattern == b.pattern && a.rewriteException == b.rewriteException && a.network == b.network
    }
}

/// One line the parser could not use, and why (collected for the owner's own rules only, so the editor can say what is wrong).
public struct RuleProblem: Sendable, Equatable, Codable, Hashable {
    public var line: Int
    public var text: String
    public var reason: String
    public init(line: Int, text: String, reason: String) { self.line = line; self.text = text; self.reason = reason }
}

public struct ParseReport: Sendable, Equatable {
    public var rules = 0
    public var unsupported = 0
    public var comments = 0
    /// Filled only when `collectProblems` is set, and at most `maxProblems` entries.
    public var problems: [RuleProblem] = []
    public var collectProblems = false
    public static let maxProblems = 200
    public init(collectProblems: Bool = false) { self.collectProblems = collectProblems }

    mutating func reject(_ line: Int, _ text: String, _ reason: String) {
        unsupported += 1
        guard collectProblems, problems.count < Self.maxProblems else { return }
        problems.append(.init(line: line, text: String(text.prefix(160)), reason: reason))
    }
}

/// Parses hosts files, domain lists, the DNS subset of AdGuard filtering syntax, Surge/Shadowrocket domain rule lines and
/// Surge-style host mappings. See `Documentation/Filtering-syntax.md` for the full grammar and the precedence model.
/// Every line is either used whole or skipped and counted (with a reason when problems are collected), never half-applied.
public enum RuleParser {
    static let nullAddresses: Set<String> = ["0.0.0.0", "127.0.0.1", "::", "::1", "0", "[::]"]
    static let hostsNoise: Set<String> = ["localhost", "localhost.localdomain", "broadcasthost", "local", "ip6-localhost",
                                          "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes",
                                          "ip6-allrouters", "ip6-allhosts", "0.0.0.0"]

    public static let typeCodes: [String: UInt16] = ["A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
                                                     "AAAA": 28, "SRV": 33, "NAPTR": 35, "DNAME": 39, "DS": 43, "DNSKEY": 48,
                                                     "SVCB": 64, "HTTPS": 65, "CAA": 257, "ANY": 255]
    public static let maxDenyallow = 64
    public static let maxTXTBytes = 1024

    /// Rules from a downloaded or shared list are never allowed to answer with an address of their own: a hosts line with a real
    /// address becomes a plain block and `$dnsrewrite` (and every other rewrite) is dropped. Only the user's own rules may rewrite.
    public static func blocklistOnly(_ rules: [FilterRule]) -> [FilterRule] {
        rules.compactMap { r in
            guard r.rewrite != nil, !r.rewriteException else { return r }
            guard r.identity.hasPrefix("r|e|"), r.types.isEmpty else { return nil }
            var b = r; b.rewrite = nil
            b.identity = "b|e|" + String(decoding: r.domain, as: UTF8.self)
            return b
        }
    }

    /// F3-01: the distinct rules in force among `rules`: one for each identity (a rule written twice counts once), leaving out
    /// `$badfilter` rules and the rules they switch off. The identities are the parsed rules' own strings, so the set shares their
    /// storage and nothing is compiled.
    public static func rulesInForce(_ rules: [FilterRule]) -> Int {
        var off = Set<String>()
        for r in rules where r.isBadfilter { off.insert(r.identity) }
        var seen = Set<String>(minimumCapacity: rules.count)
        for r in rules where !r.isBadfilter && !off.contains(r.identity) { seen.insert(r.identity) }
        return seen.count
    }

    /// F3-01: true when `rules` keep at least one rule in force. Stops at the first such rule; the rules a `$badfilter` switches off
    /// are gathered only when the list has one.
    public static func enforcesAnything(_ rules: [FilterRule]) -> Bool {
        guard rules.contains(where: \.isBadfilter) else { return !rules.isEmpty }
        let off = Set(rules.lazy.filter(\.isBadfilter).map(\.identity))
        return rules.contains { !$0.isBadfilter && !off.contains($0.identity) }
    }

    public static func parse(_ text: String, into rules: inout [FilterRule], report: inout ParseReport) {
        var n = 0
        for line in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            n += 1
            if line.isEmpty { continue }
            parseLine(String(line), line: n, into: &rules, report: &report)
        }
    }

    public static func parseLine(_ raw: String, line n: Int = 0, into rules: inout [FilterRule], report: inout ParseReport) {
        let line = raw.trimmingCharacters(in: .whitespaces)
        if line.isEmpty { return }
        if line.hasPrefix("!") || line.hasPrefix("#") || line.hasPrefix("[") { report.comments += 1; return }

        // Surge / Shadowrocket rule-set lines: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-WILDCARD, IP-CIDR, IP-CIDR6.
        if let f = line.utf8.first, f == UInt8(ascii: "D") || f == UInt8(ascii: "I"), let kind = ruleSetKind(line) {
            parseRuleSetLine(line, kind: kind, n: n, into: &rules, report: &report); return
        }
        // Surge-style mapping: `host = 1.2.3.4, ::1` or `host = alias.example`. AdGuard rules hold "=" only in modifiers or in a
        // regex (`/a(?=b)/`), and a mapping's left side is a host or wildcard, never starting with "/", "|" or "@".
        if let f = line.utf8.first, f != UInt8(ascii: "/"), f != UInt8(ascii: "|"), f != UInt8(ascii: "@"), isMapping(line) {
            parseMapping(line, n: n, into: &rules, report: &report); return
        }

        let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        if tokens.count >= 2, let ip = addressKind(String(tokens[0])) {
            for t in tokens.dropFirst() {
                if t.hasPrefix("#") { break }
                let host = String(t)
                if hostsNoise.contains(host.lowercased()) { continue }
                guard let name = DomainHash.normalize(host) else { report.reject(n, line, "“\(host)” is not a valid host name"); continue }
                if nullAddresses.contains(String(tokens[0])) {
                    rules.append(.init(allow: false, important: false, match: .exact, domain: name, types: [], rewrite: nil,
                                       identity: "b|e|\(String(decoding: name, as: UTF8.self))", isBadfilter: false))
                } else {
                    rules.append(.init(allow: false, important: false, match: .exact, domain: name, types: [], rewrite: ip,
                                       identity: "r|e|\(String(decoding: name, as: UTF8.self))|\(tokens[0])", isBadfilter: false))
                }
                report.rules += 1
            }
            return
        }
        if tokens.count >= 2, tokens[0].contains("$") {
            // Modifier values may hold spaces (`$dnsrewrite=NOERROR;MX;10 mx.example`): the whole line is one rule.
            parseAdGuard(line, n: n, into: &rules, report: &report); return
        }
        if tokens.count != 1 {
            // "host # comment" style lines are treated as the host alone; anything else is not understood.
            if tokens.count >= 2, tokens[1].hasPrefix("#") { } else { report.reject(n, line, "unexpected spaces in the rule"); return }
        }
        parseAdGuard(String(tokens[0]), n: n, into: &rules, report: &report)
    }

    /// Holds "=" and no "$", in one pass over the bytes (the parser's hottest check for hosts lines).
    @inline(__always) static func isMapping(_ line: String) -> Bool {
        var equals = false
        for b in line.utf8 {
            if b == UInt8(ascii: "$") { return false }
            if b == UInt8(ascii: "=") { equals = true }
        }
        return equals
    }

    static func addressKind(_ s: String) -> Rewrite? {
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, s, &v4) == 1 {
            return .a(withUnsafeBytes(of: &v4) { Array($0) })
        }
        let t = (s.hasPrefix("[") && s.hasSuffix("]")) ? String(s.dropFirst().dropLast()) : s
        if inet_pton(AF_INET6, t, &v6) == 1 {
            return .aaaa(withUnsafeBytes(of: &v6) { Array($0) })
        }
        if s == "0" { return .a([0, 0, 0, 0]) }
        return nil
    }

    // MARK: AdGuard syntax

    static func parseAdGuard(_ line: String, n: Int, into rules: inout [FilterRule], report: inout ParseReport) {
        var body = Substring(line)
        var allow = false
        if body.hasPrefix("@@") { allow = true; body = body.dropFirst(2) }

        var modifiers: [Substring] = []
        var regex: Substring? = nil
        if body.utf8.first == UInt8(ascii: "/") {
            // `/regex/` or `/regex/$modifiers`. The last slash closes the expression.
            guard let close = body.lastIndex(of: "/"), close > body.startIndex else { report.reject(n, line, "a regular expression must end with “/”"); return }
            regex = body[body.index(after: body.startIndex)..<close]
            let rest = body[body.index(after: close)...]
            if rest.hasPrefix("$") { modifiers = rest.dropFirst().split(separator: ",", omittingEmptySubsequences: false) }
            else if !rest.isEmpty { report.reject(n, line, "text after the closing “/” of a regular expression"); return }
        } else if let dollar = body.lastIndex(of: "$") {
            modifiers = body[body.index(after: dollar)...].split(separator: ",", omittingEmptySubsequences: false)
            body = body[..<dollar]
        }

        // Modifiers first: a rule with one this filter does not implement is skipped whole (AdGuard: "the whole rule must be ignored").
        var important = false, badfilter = false, typesExcluded = false
        var types: [UInt16] = []
        var rewrite: Rewrite?
        var rewriteException = false
        var denyallow: [[UInt8]] = []
        var canonical: [String] = []
        for m in modifiers {
            let (k, v) = { () -> (String, String) in
                if let eq = m.firstIndex(of: "=") { return (String(m[..<eq]).lowercased(), String(m[m.index(after: eq)...])) }
                return (String(m).lowercased(), "")
            }()
            switch k {
            case "important": important = true
            case "badfilter": badfilter = true
            case "dnstype":
                var include: [UInt16] = [], exclude: [UInt16] = []
                for t in v.split(separator: "|", omittingEmptySubsequences: false) {
                    let neg = t.hasPrefix("~")
                    guard let code = typeCodes[(neg ? t.dropFirst() : t).uppercased()] else { report.reject(n, line, "unknown record type “\(t)” in $dnstype"); return }
                    if neg { if !exclude.contains(code) { exclude.append(code) } } else if !include.contains(code) { include.append(code) }
                }
                // An empty list would otherwise mean "every type"; refuse it. Inclusions win over exclusions (AdGuard: "~A|B" is "B").
                guard !include.isEmpty || !exclude.isEmpty else { report.reject(n, line, "$dnstype needs at least one record type"); return }
                types = (include.isEmpty ? exclude : include).sorted()
                typesExcluded = include.isEmpty
                canonical.append("dnstype=\(typesExcluded ? "~" : "")\(types.map(String.init).joined(separator: "|"))")
            case "denyallow":
                for d in v.split(separator: "|", omittingEmptySubsequences: false) {
                    guard let name = DomainHash.normalize(String(d)) else { report.reject(n, line, "“\(d)” in $denyallow is not a domain"); return }
                    if !denyallow.contains(name) { denyallow.append(name) }
                }
                guard !denyallow.isEmpty, denyallow.count <= maxDenyallow else { report.reject(n, line, "$denyallow needs 1 to \(maxDenyallow) domains"); return }
                denyallow.sort { $0.lexicographicallyPrecedes($1) }
                canonical.append("denyallow=" + denyallow.map { String(decoding: $0, as: UTF8.self) }.joined(separator: "|"))
            case "dnsrewrite":
                if allow {
                    // An exception: every rewrite of the names it covers, or only the rewrite with this value.
                    rewriteException = true
                    if !v.isEmpty {
                        switch parseRewrite(v) { case .success(let rw): rewrite = rw; case .failure(let e): report.reject(n, line, e.reason); return }
                    }
                } else {
                    switch parseRewrite(v) { case .success(let rw): rewrite = rw; case .failure(let e): report.reject(n, line, e.reason); return }
                }
                canonical.append("dnsrewrite=\(v)")
            case "client", "ctag": report.reject(n, line, "$\(k) selects other devices; this filter serves only this Mac"); return
            case "respgeo": report.reject(n, line, "$respgeo needs a location database; not supported"); return
            default: report.reject(n, line, "unsupported modifier $\(k)"); return
            }
        }
        if canonical.count > 1 { canonical.sort() }
        let mods = canonical.count == 1 ? canonical[0] : canonical.joined(separator: ",")

        if let regex {
            let pattern: HostPattern
            do { pattern = try HostPattern.regex(String(regex)) } catch { report.reject(n, line, "\(error)"); return }
            append(&rules, &report, allow: allow, important: important, match: .pattern, domain: [], types: types, typesExcluded: typesExcluded,
                   rewrite: rewrite, rewriteException: rewriteException, denyallow: denyallow, pattern: pattern, badfilter: badfilter,
                   identity: "\(allow ? "a" : "b")|r|\(pattern.source)|\(important)|\(mods)")
            return
        }

        // Rules on answer addresses: `||1.2.3.4^`, `1.2.3.4`, `10.0.0.0/8`, `2001:db8::/32`.
        var core = body
        var anchoredStart = false
        if core.hasPrefix("||") { core = core.dropFirst(2); anchoredStart = true } else if core.hasPrefix("|") { core = core.dropFirst(); anchoredStart = true }
        if core.hasSuffix("^") || core.hasSuffix("|") { core = core.dropLast() }
        // `mayBeAddress` admits no "*", and `normalize` returns no name holding one, so the scan for "*" waits until both have failed.
        if IPNetwork.mayBeAddress(core), let net = IPNetwork(String(core)) {
            guard types.isEmpty, rewrite == nil, !rewriteException, denyallow.isEmpty else { report.reject(n, line, "rules on answer addresses take only $important"); return }
            rules.append(.init(allow: allow, important: important, match: .exact, domain: [], types: [], rewrite: nil,
                               identity: "\(allow ? "a" : "b")|ip|\(net.text)|\(important)", isBadfilter: badfilter, network: net))
            report.rules += 1
            return
        }

        var match = anchoredStart && body.hasPrefix("||") ? FilterRule.Match.suffix : .exact
        var name: [UInt8]? = nil
        if core.utf8.first == UInt8(ascii: "*"), core.utf8.dropFirst().first == UInt8(ascii: ".") {
            if let d = DomainHash.normalize(String(core.dropFirst(2))) { match = .subdomains; name = d }    // every name below the domain
        } else {
            name = DomainHash.normalize(String(core))
        }
        if let name {
            append(&rules, &report, allow: allow, important: important, match: match, domain: name, types: types, typesExcluded: typesExcluded,
                   rewrite: rewrite, rewriteException: rewriteException, denyallow: denyallow, pattern: nil, badfilter: badfilter,
                   identity: "\(allow ? "a" : "b")|\(match.rawValue)|\(String(decoding: name, as: UTF8.self))|\(important)|\(mods)")
            return
        }
        guard core.utf8.contains(UInt8(ascii: "*")) else {
            report.reject(n, line, core.contains("/") ? "URL paths are browser rules, not DNS rules" : "“\(core)” is not a valid host name or pattern"); return
        }
        let pattern: HostPattern
        do { pattern = try HostPattern.wildcard(String(body)) } catch { report.reject(n, line, "\(error)"); return }
        append(&rules, &report, allow: allow, important: important, match: .pattern, domain: [], types: types, typesExcluded: typesExcluded,
               rewrite: rewrite, rewriteException: rewriteException, denyallow: denyallow, pattern: pattern, badfilter: badfilter,
               identity: "\(allow ? "a" : "b")|w|\(pattern.source)|\(important)|\(mods)")
    }

    @inline(__always) static func append(_ rules: inout [FilterRule], _ report: inout ParseReport, allow: Bool, important: Bool, match: FilterRule.Match, domain: [UInt8],
                       types: [UInt16], typesExcluded: Bool, rewrite: Rewrite?, rewriteException: Bool, denyallow: [[UInt8]], pattern: HostPattern?,
                       badfilter: Bool, identity: String) {
        rules.append(.init(allow: allow, important: important, match: match, domain: domain, types: types,
                           rewrite: (allow && !rewriteException) ? nil : rewrite, identity: identity, isBadfilter: badfilter,
                           typesExcluded: typesExcluded, denyallow: denyallow, pattern: pattern, rewriteException: rewriteException))
        report.rules += 1
    }

    // MARK: Rewrites

    struct RewriteError: Error { var reason: String }

    /// `1.2.3.4`, `::1`, `NXDOMAIN` (and the other rcodes), `alias.example` (a CNAME), or `RCODE;TYPE;VALUE` with TYPE one of
    /// A, AAAA, CNAME, PTR, MX (`preference exchange`), TXT, SRV (`priority weight port target`).
    static func parseRewrite(_ v: String) -> Result<Rewrite, RewriteError> {
        let parts = v.split(separator: ";", omittingEmptySubsequences: false).map(String.init)
        if parts.count == 3 {
            let rc = parts[0].uppercased()
            if parts[1].isEmpty && parts[2].isEmpty {
                return rcode(rc).map { .success($0) } ?? .failure(.init(reason: "unknown response code “\(parts[0])”"))
            }
            guard rc == "NOERROR" else { return .failure(.init(reason: "records can only be given with NOERROR")) }
            return record(type: parts[1].uppercased(), value: parts[2])
        }
        if parts.count == 1 {
            if let r = rcode(parts[0].uppercased()) { return .success(r) }       // as in Build 56: any letter case
            if let a = addressKind(parts[0]) { return .success(a) }
            if let t = DomainHash.normalize(parts[0]) { return .success(.cname(t)) }
            return .failure(.init(reason: "“\(parts[0])” is not an address, a response code or a host name"))
        }
        return .failure(.init(reason: "a rewrite is VALUE or RCODE;TYPE;VALUE"))
    }

    static func record(type: String, value: String) -> Result<Rewrite, RewriteError> {
        func name(_ s: Substring, rootOK: Bool = false) -> [UInt8]? { s == "." && rootOK ? [] : DomainHash.normalize(String(s)) }
        func u16(_ s: Substring) -> UInt16? { UInt16(s) }
        let f = value.split(separator: " ", omittingEmptySubsequences: true)
        switch type {
        case "A": if case .a(let b)? = addressKind(value), !value.contains(":") { return .success(.a(b)) }
            return .failure(.init(reason: "“\(value)” is not an IPv4 address"))
        case "AAAA": if case .aaaa(let b)? = addressKind(value), value.contains(":") { return .success(.aaaa(b)) }
            return .failure(.init(reason: "“\(value)” is not an IPv6 address"))
        case "CNAME", "PTR":
            guard f.count == 1, let t = name(f[0]) else { return .failure(.init(reason: "\(type) needs one host name")) }
            return .success(type == "CNAME" ? .cname(t) : .ptr(t))
        case "MX":
            guard f.count == 2, let p = u16(f[0]), let x = name(f[1], rootOK: true) else { return .failure(.init(reason: "MX is “preference exchange”, preference 0-65535")) }
            return .success(.mx(preference: p, exchange: x))
        case "TXT":
            let bytes = Array(value.utf8)
            guard !bytes.isEmpty, bytes.count <= maxTXTBytes else { return .failure(.init(reason: "TXT text must be 1 to \(maxTXTBytes) bytes")) }
            return .success(.txt(stride(from: 0, to: bytes.count, by: 255).map { Array(bytes[$0..<min($0 + 255, bytes.count)]) }))
        case "SRV":
            guard f.count == 4, let pr = u16(f[0]), let w = u16(f[1]), let port = u16(f[2]), let t = name(f[3], rootOK: true) else {
                return .failure(.init(reason: "SRV is “priority weight port target”, numbers 0-65535"))
            }
            guard port > 0 || t.isEmpty else { return .failure(.init(reason: "SRV port 0 is only valid with the target “.”")) }
            return .success(.srv(priority: pr, weight: w, port: port, target: t))
        case "HTTPS", "SVCB": return .failure(.init(reason: "HTTPS and SVCB rewrites are not supported"))
        default: return .failure(.init(reason: "rewrites to \(type.isEmpty ? "an empty type" : type) records are not supported"))
        }
    }

    static func rcode(_ s: String) -> Rewrite? {
        switch s {
        case "NXDOMAIN": .rcode(.nameError)
        case "REFUSED": .rcode(.refused)
        case "NOERROR": .rcode(.noError)
        case "SERVFAIL": .rcode(.serverFailure)
        default: nil
        }
    }

    // MARK: Surge / Shadowrocket

    enum RuleSetKind: String { case domain = "DOMAIN", suffix = "DOMAIN-SUFFIX", keyword = "DOMAIN-KEYWORD", wildcard = "DOMAIN-WILDCARD", cidr = "IP-CIDR", cidr6 = "IP-CIDR6" }

    static func ruleSetKind(_ line: String) -> RuleSetKind? {
        guard let comma = line.firstIndex(of: ",") else { return nil }
        return RuleSetKind(rawValue: line[..<comma].uppercased())
    }

    /// `KIND,value[,POLICY][,options]`. Only lines without a policy (rule-set files) or with a REJECT policy block; DIRECT and proxy
    /// policies route traffic and are not DNS decisions, so they are skipped with that reason.
    static func parseRuleSetLine(_ line: String, kind: RuleSetKind, n: Int, into rules: inout [FilterRule], report: inout ParseReport) {
        let f = line.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        guard f.count >= 2, !f[1].isEmpty else { report.reject(n, line, "\(kind.rawValue) needs a value"); return }
        if f.count >= 3, !f[2].isEmpty, f[2].lowercased() != "no-resolve" {
            guard f[2].uppercased().hasPrefix("REJECT") else { report.reject(n, line, "the \(f[2]) policy routes traffic; only REJECT rules are DNS blocks"); return }
        }
        let v = f[1]
        switch kind {
        case .domain, .suffix:
            guard let d = DomainHash.normalize(v) else { report.reject(n, line, "“\(v)” is not a valid host name"); return }
            let m: FilterRule.Match = kind == .domain ? .exact : .suffix
            append(&rules, &report, allow: false, important: false, match: m, domain: d, types: [], typesExcluded: false, rewrite: nil,
                   rewriteException: false, denyallow: [], pattern: nil, badfilter: false,
                   identity: "b|\(m.rawValue)|\(String(decoding: d, as: UTF8.self))|false|")
        case .keyword, .wildcard:
            let glob = kind == .keyword ? "*\(v.lowercased())*" : "|\(v.lowercased())|"
            if kind == .wildcard, v.contains("?") {
                // Surge wildcards also have "?" (one character): written as the equivalent anchored regular expression.
                guard let re = globRegex(v), let p = try? HostPattern.regex(re) else { report.reject(n, line, "“\(v)” is not a valid wildcard"); return }
                append(&rules, &report, allow: false, important: false, match: .pattern, domain: [], types: [], typesExcluded: false, rewrite: nil,
                       rewriteException: false, denyallow: [], pattern: p, badfilter: false, identity: "b|r|\(p.source)|false|")
                return
            }
            do {
                let p = try HostPattern.wildcard(glob)
                append(&rules, &report, allow: false, important: false, match: .pattern, domain: [], types: [], typesExcluded: false, rewrite: nil,
                       rewriteException: false, denyallow: [], pattern: p, badfilter: false, identity: "b|w|\(p.source)|false|")
            } catch { report.reject(n, line, "\(error)") }
        case .cidr, .cidr6:
            guard let net = IPNetwork(v), (net.bytes.count == 4) == (kind == .cidr) else { report.reject(n, line, "“\(v)” is not an \(kind == .cidr ? "IPv4" : "IPv6") network"); return }
            rules.append(.init(allow: false, important: false, match: .exact, domain: [], types: [], rewrite: nil,
                               identity: "b|ip|\(net.text)|false", isBadfilter: false, network: net))
            report.rules += 1
        }
    }

    /// A Surge-style wildcard over the whole name (`*` any characters, `?` one) as an anchored regular expression. Only characters a
    /// host name can hold are accepted, so nothing in the line is ever read as regular-expression syntax.
    static func globRegex(_ glob: String) -> String? {
        var re = "^"
        for c in glob.lowercased() {
            switch c {
            case "*": re += ".*"
            case "?": re += "."
            case ".": re += "\\."
            case "a"..."z", "0"..."9", "-", "_": re.append(c)
            default: return nil
            }
        }
        return re + "$"
    }

    /// `host = 1.2.3.4, 5.6.7.8, ::1` (addresses), `host = alias.example` (a CNAME), with `host` exact, `*.domain` (below it) or a
    /// wildcard matched against the whole name (`*` any characters, `?` one). A mapping is a rewrite: user rules only.
    static func parseMapping(_ line: String, n: Int, into rules: inout [FilterRule], report: inout ParseReport) {
        guard let eq = line.firstIndex(of: "=") else { return }
        let left = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
        let values = line[line.index(after: eq)...].split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !left.isEmpty, !values.isEmpty else { report.reject(n, line, "a mapping is “host = address[, address…]” or “host = alias”"); return }
        if values.contains(where: { $0.hasPrefix("server:") || $0.hasPrefix("script:") }) {
            report.reject(n, line, "per-domain DNS servers are not part of filtering (they belong to split DNS)"); return
        }
        var rewrites: [Rewrite] = []
        for v in values {
            if let a = addressKind(v), v != "0" { rewrites.append(a); continue }
            if values.count == 1, let t = DomainHash.normalize(v) { rewrites.append(.cname(t)); continue }
            report.reject(n, line, "“\(v)” is not an address" + (values.count > 1 ? " (an alias must be the only value)" : "")); return
        }
        var match = FilterRule.Match.exact, domain: [UInt8] = [], pattern: HostPattern? = nil
        if left.hasPrefix("*."), !left.dropFirst(2).contains("*"), !left.contains("?"), let d = DomainHash.normalize(String(left.dropFirst(2))) {
            match = .subdomains; domain = d
        } else if !left.contains("*") && !left.contains("?") {
            guard let d = DomainHash.normalize(left) else { report.reject(n, line, "“\(left)” is not a valid host name"); return }
            domain = d
        } else {
            guard let re = globRegex(left) else { report.reject(n, line, "“\(left)” is not a valid wildcard"); return }
            do { pattern = try HostPattern.regex(re); match = .pattern } catch { report.reject(n, line, "\(error)"); return }
        }
        let key = pattern?.source ?? String(decoding: domain, as: UTF8.self)
        for rw in rewrites {
            append(&rules, &report, allow: false, important: false, match: match, domain: domain, types: [], typesExcluded: false, rewrite: rw,
                   rewriteException: false, denyallow: [], pattern: pattern, badfilter: false, identity: "m|\(match.rawValue)|\(key)|\(rw.text)")
        }
    }
}

/// Reads list bytes as text: UTF-8 (older cached copies may be Latin-1), without a byte-order mark.
public enum FilterTextDecoder {
    public static func decode(_ data: Data) -> String? {
        let body = data.starts(with: [0xEF, 0xBB, 0xBF]) ? data.dropFirst(3) : data[...]
        return String(data: Data(body), encoding: .utf8) ?? String(data: Data(body), encoding: .isoLatin1)
    }
}

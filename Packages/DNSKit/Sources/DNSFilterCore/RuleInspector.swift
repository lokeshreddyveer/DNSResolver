import Foundation

/// What the owner asks the rule tester: a name, a record type and, optionally, answers to test the response stage with (addresses
/// or alias target names, as a resolver might return them). Nothing is looked up on the network.
public struct RuleInspectionRequest: Codable, Sendable, Equatable {
    public var name: String
    public var qtype: UInt16
    public var answers: [String]
    public init(name: String, qtype: UInt16, answers: [String] = []) { self.name = name; self.qtype = qtype; self.answers = answers }
    public static let maxAnswers = 16
}

/// The tester's answer, decided by the same code and the same compiled policy that decide real queries.
public struct RuleInspection: Codable, Sendable, Equatable {
    public enum Decision: String, Codable, Sendable {
        case blocked, allowed, rewritten, notMatched, invalidName
        /// Answered by a built-in protocol guard (resolver.arpa, the Firefox canary, Private Relay names when opted in).
        case protocolGuard
    }
    public enum Stage: String, Codable, Sendable { case query, response }
    /// Where the decision was made: the policy the DNS proxy holds now, or a preview built in the app from the owner's own rules.
    public enum Source: String, Codable, Sendable { case activePolicy, preview }

    public var name: String
    public var qtype: UInt16
    public var decision: Decision
    public var stage: Stage
    public var reason: String
    public var decidingRule: RuleMatch?
    public var matches: [RuleMatch]
    public var rewrites: [String]
    /// True when the query stage leaves the name undecided (or only allowed) and rules on answers could still block it: the
    /// outcome then depends on what the resolver returns. Supplying answers tests that stage.
    public var responseDependent: Bool
    public var temporaryExceptionUntil: Date?
    /// Batch B: the exception that allowed the name (its identity, and whether it is permanent). nil from an older extension.
    public var exceptionID: String?
    public var exceptionPermanent: Bool?
    public var filteringEnabled: Bool
    public var source: Source
    public var policyVersion: UInt64?
    public var policyDigest: String?
    /// P2-A06: the ids of the policy's segments (rule groups, scheduled lists) that applied when the name was tested. The app names
    /// a rule's sources only among the parts of the policy that applied. nil from an older extension.
    public var activeSegments: [String]?
    /// Phase 4: where the name would be sent. nil from an older extension, and for a preview built in the app.
    public var route: RouteExplanation?

    public init(name: String, qtype: UInt16, decision: Decision, stage: Stage = .query, reason: String, decidingRule: RuleMatch? = nil, matches: [RuleMatch] = [],
                rewrites: [String] = [], responseDependent: Bool = false, temporaryExceptionUntil: Date? = nil, filteringEnabled: Bool, source: Source,
                policyVersion: UInt64? = nil, policyDigest: String? = nil) {
        self.name = name; self.qtype = qtype; self.decision = decision; self.stage = stage; self.reason = reason; self.decidingRule = decidingRule
        self.matches = matches; self.rewrites = rewrites; self.responseDependent = responseDependent; self.temporaryExceptionUntil = temporaryExceptionUntil
        self.filteringEnabled = filteringEnabled; self.source = source; self.policyVersion = policyVersion; self.policyDigest = policyDigest
    }
}

/// Phase 4: the upstream route the tester found for a name. Decided by the same table real queries use; nothing is sent, so this
/// is always a simulation, never a verified lookup.
public struct RouteExplanation: Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable {
        /// The main resolver (no route, or a carve-out back to it).
        case mainResolver
        /// A private network's encrypted resolver.
        case privateNetwork
        /// Another encrypted resolver for an internet domain.
        case publicRoute
        /// Answered on this Mac (localhost, special-use names, private reverse zones).
        case localZone
        /// A domain a VPN or network declared private, with no encrypted resolver: refused, nothing is sent.
        case privateWithoutResolver
        /// A route whose resolver is missing: refused, nothing is sent elsewhere.
        case unavailable
    }
    public enum Evaluation: String, Codable, Sendable { case simulated }
    public var kind: Kind
    /// The route's or zone's domain, when one matched.
    public var matchedDomain: String?
    /// The resolver's display name, when the name goes to a chosen resolver.
    public var resolverName: String?
    /// Rebinding protection does not apply to the answer (a route that accepts private addresses, or a local answer).
    public var acceptsPrivateAddresses: Bool
    public var evaluation: Evaluation
    /// Batch B: the route belongs to an exception (its identity, and when it ends; nil when permanent).
    public var fromException: Bool?
    public var exceptionID: String?
    public var exceptionUntil: Date?
    public init(kind: Kind, matchedDomain: String? = nil, resolverName: String? = nil, acceptsPrivateAddresses: Bool = false, evaluation: Evaluation = .simulated) {
        self.kind = kind; self.matchedDomain = matchedDomain; self.resolverName = resolverName
        self.acceptsPrivateAddresses = acceptsPrivateAddresses; self.evaluation = evaluation
    }
}

public enum RuleInspector {
    /// Longest alias chain a rewrite may build (CNAME rewrites that lead to more CNAME rewrites); the DNS proxy uses the same limit.
    public static let maxAliasHops = 8

    /// The decision for `request` under `filter` and `runtime`, following the precedence model step by step. `exemptFromRebinding`
    /// is true when the name is not answered by the public resolver (a private domain, a local zone): the caller knows the routing.
    /// P1-A07: for a rewrite to an alias the chain is followed here, offline, as the DNS proxy follows it. `aliasGuard` says whether
    /// a built-in guard answers a name; `aliasRoute` explains a target that is answered or refused without a resolver (a locally
    /// served zone, a private domain with no encrypted resolver) and returns nil for one that is looked up. Without them (a preview
    /// in the app) a target that no rule answers is described as looked up. `exceptionApplies` (the proxy's routing) is false for a name
    /// inside a private network, where no exception applies (P4-ABC-03); without it every exception applies.
    public static func inspect(_ request: RuleInspectionRequest, filter: CompiledFilter, runtime: FilterSettings.Runtime, exceptions: RuntimeExceptions,
                               exemptFromRebinding: Bool = false, now: Date = Date(), clock: ExceptionClock? = nil, source: RuleInspection.Source,
                               active: ActiveSegments = [], exceptionApplies: (([UInt8]) -> Bool)? = nil, aliasGuard: (([UInt8]) -> Bool)? = nil,
                               aliasRoute: (([UInt8]) -> String?)? = nil) -> RuleInspection {
        let qtype = request.qtype
        guard let name = DomainHash.normalize(request.name.trimmingCharacters(in: .whitespaces)) else {
            return RuleInspection(name: request.name, qtype: qtype, decision: .invalidName, reason: "Not a valid host name.", filteringEnabled: runtime.enabled, source: source)
        }
        let text = String(decoding: name, as: UTF8.self)
        // Batch B: the exception clocks as the proxy read them for this test, or a reading at `now` (a preview in the app).
        let reading: ExceptionClock = clock ?? { var c = ExceptionClock.now(); c.wall = now; return c }()
        func result(_ d: RuleInspection.Decision, _ reason: String, stage: RuleInspection.Stage = .query, rule: RuleMatch? = nil, rewrites: [String] = [],
                    dependent: Bool = false, until: Date? = nil, matches: [RuleMatch]) -> RuleInspection {
            var r = RuleInspection(name: text, qtype: qtype, decision: d, stage: stage, reason: reason, decidingRule: rule, matches: matches, rewrites: rewrites,
                                   responseDependent: dependent, temporaryExceptionUntil: until, filteringEnabled: runtime.enabled, source: source)
            r.activeSegments = filter.segments.indices.filter { active.contains($0) }.map { filter.segments[$0].id }
            return r
        }
        let e = filter.explain(name: name, qtype: qtype, active: active)
        let m = e.matches
        if case .rewrite(let list) = e.verdict {
            // P1-A05: the rule whose value the answer carries (the most specific one, not excepted), not the first one listed.
            let rule = e.decidingRewrites.first ?? m.first { $0.tier == .rewrite }
            let texts = list.map(\.text)
            /// The outcome of a rewrite to an alias, step by step as `DNSFilterPipeline.answerAlias` decides it.
            func aliasOutcome(_ first: [UInt8]) -> RuleInspection {
                func shown(_ n: [UInt8]) -> String { String(decoding: n, as: UTF8.self) }
                var chain = [first], seen: Set<[UInt8]> = [name, first], current = first
                func path() -> String { chain.map(shown).joined(separator: " → ") }
                func rewritten(_ reason: String, dependent: Bool = false) -> RuleInspection {
                    result(.rewritten, "Rewritten to the alias \(path()). " + reason, rule: rule, rewrites: texts, dependent: dependent, matches: m)
                }
                while true {
                    if aliasGuard?(current) == true {
                        return rewritten("A built-in guard answers \(shown(current)), so the whole answer is made here; nothing is sent to the resolver.")
                    }
                    let v = filter.verdict(name: current, qtype: qtype, active: active)
                    if case .rewrite(let l) = v {
                        if case .cname(let next)? = l.first {
                            guard seen.insert(next).inserted, chain.count < maxAliasHops else {
                                return rewritten("It continues to \(shown(next)), which loops or exceeds \(maxAliasHops) aliases, so the query fails (SERVFAIL); nothing is sent to the resolver.")
                            }
                            chain.append(next); current = next; continue
                        }
                        return rewritten("Your rules answer \(shown(current)) too (\(l.map(\.text).joined(separator: ", "))), so the whole answer is made here; nothing is sent to the resolver.")
                    }
                    if exceptions.local.match(current, at: reading) != nil, exceptionApplies?(current) ?? true { break }
                    if v == .blocked {
                        let tm = filter.explain(name: current, qtype: qtype, active: active).matches
                        return result(.blocked, "Rewritten to the alias \(path()), which a block rule covers, so the query is answered as blocked; nothing is sent to the resolver.",
                                      rule: tm.first { $0.tier == .important } ?? tm.first { $0.tier == .block }, rewrites: texts, matches: m)
                    }
                    break
                }
                if let local = aliasRoute?(current) { return rewritten(local) }
                return rewritten("The alias records are made here, but \(shown(current)) is looked up through its own route (the resolver or a private forwarder), and that answer is still checked by your rules.",
                                 dependent: true)
            }
            if case .cname(let first)? = list.first, qtype != 5, qtype != 255 {
                return aliasOutcome(first)
            }
            return result(.rewritten, "Answered by your rule; nothing is sent to the resolver. Rewritten answers are never marked as DNSSEC-validated.",
                          rule: rule, rewrites: texts, matches: m)
        }
        // Answers given (or imagined) by the resolver: addresses and alias targets.
        var addresses: [[UInt8]] = [], targets: [[UInt8]] = []
        for a in request.answers.prefix(RuleInspectionRequest.maxAnswers) {
            let t = a.trimmingCharacters(in: .whitespaces)
            if let b = IPNetwork.parseAddress(t) { addresses.append(b) } else if let n = DomainHash.normalize(t) { targets.append(n) }
        }
        let rebindingOn = runtime.enabled && runtime.rebindingProtection && !exemptFromRebinding && !exceptions.rebindingExempt(name)
        let privateAnswer = addresses.first(where: RebindingRanges.isNonPublic)
        func rebindingResult(after reason: String) -> RuleInspection? {
            guard rebindingOn, let a = privateAnswer else { return nil }
            let shown = IPNetwork(bytes: a, prefix: a.count * 8)?.text ?? "?"
            return result(.blocked, "\(reason) The answer \(shown) is a non-public address and rebinding protection is on, so the answer is replaced by “no data”.", stage: .response, matches: m)
        }
        if let hit = exceptions.local.match(name, at: reading), exceptionApplies?(name) ?? true {
            let r: RuleInspection
            if let until = hit.end(at: reading) {
                r = rebindingResult(after: "A temporary exception allows this name.")
                    ?? result(.allowed, "A temporary exception allows this name until \(until.formatted(date: .omitted, time: .shortened)); it overrides every block rule.",
                              dependent: rebindingOn && addresses.isEmpty, until: until, matches: m)
            } else {
                r = rebindingResult(after: "An exception allows this name.")
                    ?? result(.allowed, "An exception allows this name until you remove it; it overrides every block rule.",
                              dependent: rebindingOn && addresses.isEmpty, matches: m)
            }
            var out = r
            out.exceptionID = hit.id; out.exceptionPermanent = hit.isPermanent
            return out
        }
        switch e.verdict {
        case .allowed:
            let rule = m.first { $0.tier == .importantAllow } ?? m.first { $0.tier == .allow }
            if let r = rebindingResult(after: "An allow rule matches.") { return r }
            return result(.allowed, rule?.tier == .importantAllow ? "An $important allow rule matches; it beats every block rule." : "An allow rule matches and no $important block rule does; answers are not checked against block rules.",
                          rule: rule, dependent: rebindingOn && addresses.isEmpty, matches: m)
        case .blocked:
            let rule = m.first { $0.tier == .important } ?? m.first { $0.tier == .block }
            return result(.blocked, rule?.tier == .important ? "An $important block rule matches; only an $important allow rule or a temporary exception beats it." : "A block rule matches and no allow rule does.",
                          rule: rule, matches: m)
        case .rewrite: break
        case .none: break
        }
        // Response stage.
        switch filter.explainResponse(qtype: qtype, aliasTargets: targets, addresses: addresses, active: active) {
        case .alias(let t, let rule):
            return result(.blocked, "The answer is an alias of \(String(decoding: t, as: UTF8.self)), which a block rule covers.", stage: .response, rule: rule, matches: m)
        case .address(let net, let rule):
            return result(.blocked, "The answer contains an address in \(net.text), which a rule on answer addresses blocks.", stage: .response, rule: rule, matches: m)
        case .pass: break
        }
        if let r = rebindingResult(after: "No rule matches.") { return r }
        let dependent = request.answers.isEmpty && (!filter.isEmpty(active: active) || rebindingOn)
        return result(.notMatched, dependent ? "No rule matches the name. The answer is still checked: an alias to a blocked name\(filter.hasAddressRules(active: active) ? ", a blocked address" : "")\(rebindingOn ? ", or a non-public address (rebinding protection)" : "") would block it."
                                             : "No rule matches; the name is resolved normally.", dependent: dependent, matches: m)
    }
}

/// Text the policy was built from, for tracing a reported rule back to where it came from.
public struct RuleSourceText: Sendable {
    public var name: String
    public var text: String
    /// A downloaded or added list (its rules pass `RuleParser.blocklistOnly`, and its lines are matched case-sensitively, as saved);
    /// false for the owner's own rules.
    public var isList: Bool
    public init(name: String, text: String, isList: Bool) { self.name = name; self.text = text; self.isList = isList }
}

extension RuleInspector {
    static let nameTiers: [RuleTier] = [.importantAllow, .important, .allow, .block]

    static func decorate(_ form: String, _ tier: RuleTier) -> String {
        switch tier {
        case .importantAllow: "@@" + form + "$important"
        case .important: form + "$important"
        case .allow: "@@" + form
        default: form
        }
    }

    /// Phase 2 (batch C): the compiler leaves out a plain name rule that a broader rule of the same tier covers
    /// (`RuleBucket.dropCovered`), so the policy reports, for each tier, only the broadest of a chain of matching rules. Decisions
    /// and the deciding rule are unchanged; this finds the narrower rules again in `sources`, so the tester still lists every rule
    /// that matches `name` and where each one comes from. Each found rule is placed after the broader rule of its tier that covers
    /// it. A rule switched off by `$badfilter` in any source is not listed. Returns the matches and, for each rule it added, its sources.
    public static func restoringCovered(_ matches: [RuleMatch], name: String, sources: [RuleSourceText]) -> (matches: [RuleMatch], sources: [String: [String]]) {
        guard let bytes = DomainHash.normalize(name.trimmingCharacters(in: .whitespaces)) else { return (matches, [:]) }
        // Label boundaries, broadest suffix first: the order in which the policy reports matches.
        var starts: [Int] = [0]
        for (i, b) in bytes.enumerated() where b == 0x2E { starts.append(i + 1) }
        starts.reverse()
        func tail(_ s: Int) -> String { String(decoding: bytes[s...], as: UTF8.self) }
        func forms(_ s: Int) -> [String] {
            let t = tail(s)
            return [CompiledFilter.form(.suffix, t), CompiledFilter.form(s == 0 ? .exact : .subdomains, t)]
        }
        let reported = Set(matches.map { "\($0.tier.rawValue)|\($0.rule)" })

        struct Candidate { var tier: RuleTier; var anchor: RuleMatch; var texts: [String] }
        var candidates: [Candidate] = []
        var broadestKey: String? = nil, broadestStart = -1
        for tier in nameTiers {
            var anchor: RuleMatch? = nil
            for s in starts {
                let texts = forms(s).map { decorate($0, tier) }
                if let hit = texts.first(where: { reported.contains("\(tier.rawValue)|\($0)") }) { anchor = RuleMatch(tier: tier, rule: hit); continue }
                guard let a = anchor else { continue }           // nothing broader matched in this tier: nothing here was left out
                candidates.append(Candidate(tier: tier, anchor: a, texts: texts))
                if s > broadestStart { broadestStart = s; broadestKey = tail(s) }
            }
        }
        guard !candidates.isEmpty, let key = broadestKey else { return (matches, [:]) }

        // Every candidate's line holds `key` (each is a suffix of the name at or below it), so one test per line finds them all.
        var wanted: [String: String] = [:]                       // rule text -> identity
        for c in candidates { for t in c.texts {
            var r: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parseLine(t, into: &r, report: &rep)
            if let rule = r.first { wanted[t] = rule.identity }
        } }
        var found: [String: [String]] = [:], disabled = Set<String>()
        for src in sources {
            for line in src.text.split(whereSeparator: \.isNewline) {
                guard src.isList ? line.contains(key) : line.range(of: key, options: .caseInsensitive) != nil else { continue }
                var got: [FilterRule] = []; var rep = ParseReport()
                RuleParser.parseLine(String(line), into: &got, report: &rep)
                if src.isList { got = RuleParser.blocklistOnly(got) }
                for r in got {
                    if r.isBadfilter { disabled.insert(r.identity); continue }
                    let t = r.canonicalText
                    if wanted[t] != nil, !(found[t]?.contains(src.name) ?? false) { found[t, default: []].append(src.name) }
                }
            }
        }
        var after: [RuleMatch: [RuleMatch]] = [:], out: [String: [String]] = [:]
        for c in candidates {
            // The policy reports one rule per tier and position, preferring `||name^`; the first one that exists is the one it would show.
            guard let t = c.texts.first(where: { found[$0] != nil && !disabled.contains(wanted[$0] ?? "") }) else { continue }
            after[c.anchor, default: []].append(RuleMatch(tier: c.tier, rule: t))
            out[t] = found[t]
        }
        guard !after.isEmpty else { return (matches, [:]) }
        var merged: [RuleMatch] = []
        for m in matches { merged.append(m); merged += after[m] ?? [] }
        return (merged, out)
    }
}

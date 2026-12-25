import DNSFilterCore
import DNSProxyCore
import Foundation

/// Phase 6 Batch C: the text the lookup tool shows for one result. Pure, so every outcome is unit-tested; the view only lays it out.
/// It states what the DNS proxy observed and nothing more: a fact the engine did not report is shown as unknown, never guessed.
public struct LookupPresentation: Equatable, Sendable {
    public enum Tone: String, Sendable { case good, neutral, warning, bad }
    public struct Row: Equatable, Sendable, Identifiable {
        public var id: String
        public var label: String
        public var value: String
        public var note: String?
        init(_ id: String, _ label: String, _ value: String, note: String? = nil) { self.id = id; self.label = label; self.value = value; self.note = note }
    }
    public struct RecordRow: Equatable, Sendable, Identifiable {
        public var id: String
        public var section: String
        public var name: String
        public var type: String
        public var ttl: String
        public var value: String
        /// "Cut at 1,024 characters" or "Not readable as TYPE; shown in the generic form".
        public var note: String?
        public var spoken: String
    }

    public var headline: String
    public var detail: String
    public var tone: Tone
    /// What was asked, as sent ("example.com · AAAA").
    public var asked: String?
    /// Batch C follow-up: where the answer came from, at a glance ("Fresh answer", "From the cache"); nil otherwise.
    public var badge: String?
    public var rows: [Row] = []
    public var notices: [Row] = []
    public var noticesFootnote: String?
    public var records: [RecordRow] = []
    public var recordsNote: String?
    public var notes: [String] = []
    /// Plain text for Copy results: the same facts and records, nothing else.
    public var copyText: String = ""
    /// True when there is more than the headline to show.
    public var hasDetails: Bool { !rows.isEmpty || !records.isEmpty || !notices.isEmpty }

    public init(_ r: DiagnosticLookupResult) {
        let type = DiagnosticRecordTypes.name(r.qtype)
        asked = r.name.map { "\($0) · \(type)" }
        tone = .neutral
        detail = ""
        switch r.status {
        case .busy:
            headline = "Another lookup is still running"; detail = "One lookup runs at a time. Wait for it to finish or cancel it."; tone = .warning
            return
        case .rateLimited:
            let wait = r.retryAfterSeconds.map { " Try again in \($0) s." } ?? ""
            headline = "Limit reached"; detail = "At most \(DiagnosticLookupGate.perMinute) lookups a minute.\(wait)"; tone = .warning
            return
        case .invalidRequest:
            headline = "Not a name that can be looked up"
            detail = "Enter a host name such as example.com (letters, digits, hyphens and underscores; at most 253 characters), and one of the listed record types."
            tone = .warning
            return
        case .cancelled:
            headline = "Lookup cancelled"; detail = "Nothing more is sent for this lookup."
            return
        case .completed: break
        }
        (headline, detail, tone) = Self.outcome(r, type: type)
        badge = r.fresh ? Self.freshLabel(decision: r.decision, source: r.source) : r.source == .cache ? "From the cache" : nil
        rows = Self.facts(r)
        (notices, noticesFootnote) = Self.notices(r)
        records = r.records.enumerated().map { i, rec in Self.record(rec, index: i) }
        if r.records.isEmpty {
            recordsNote = r.decision == .failed ? nil : "No records in the reply."
        } else if r.recordsOmitted > 0 {
            recordsNote = "\(r.recordsOmitted) more \(r.recordsOmitted == 1 ? "record" : "records") not shown (at most \(r.records.count))."
        }
        if r.fresh { notes.append(Self.freshNote(decision: r.decision, source: r.source)) }
        if r.resolverChanged { notes.append("The resolver changed while this lookup ran. The answer came from the one in use when it started.") }
        if r.policyChanged { notes.append("Filtering, exceptions or routes changed while this lookup ran, so the matching rule is not shown.") }
        copyText = Self.copy(self, r)
    }

    // MARK: Fresh answer

    /// What a Fresh answer turned out to be. Only a lookup that went to the resolver is a fresh answer from it; a name decided on this
    /// Mac (local filtering, a rewrite, a local zone, a route without a resolver) sends nothing, Fresh answer or not.
    public static func freshLabel(decision: DiagnosticLookupResult.Decision?, source: DiagnosticLookupResult.Source?) -> String {
        switch source {
        case .exchange?: return decision == .failed ? "Fresh answer asked · no reply from the resolver" : "Fresh answer from the resolver"
        case .local?:
            switch decision {
            case .blockedByRule?, .blockedByAnswerRule?, .blockedByRebindingProtection?: return "Blocked on this Mac · resolver not asked"
            default: return "Decided on this Mac · resolver not asked"
            }
        default: return "Fresh answer · resolver not reached"
        }
    }

    static func freshNote(decision: DiagnosticLookupResult.Decision?, source: DiagnosticLookupResult.Source?) -> String {
        switch source {
        case .exchange? where decision != .failed:
            return "Fresh answer: this lookup went to the resolver. The cache was not read or changed, and no earlier, remembered or shared result was used. Filtering, routes, exceptions and rebinding protection applied as usual."
        case .local?:
            return "Fresh answer was asked for, but this name is decided on this Mac (local filtering, a rewrite, a local zone or a route), so nothing was sent to the resolver. The cache was not read or changed."
        default:
            return "Fresh answer: the cache was not read or changed, and the resolver did not answer this lookup. Nothing else was tried."
        }
    }

    // MARK: Outcome

    static func outcome(_ r: DiagnosticLookupResult, type: String) -> (String, String, Tone) {
        let ede = r.resolverEDE.map { "\(TrafficPresentation.edeNames[Int($0)] ?? "code") (\($0))" }.joined(separator: ", ")
        switch r.decision ?? .failed {
        case .resolverAnswer:
            switch r.answer ?? .other {
            case .positive:
                let n = r.records.filter { $0.section == 0 }.count + (r.recordsOmitted)
                return ("Answered", "The resolver returned \(n) \(n == 1 ? "record" : "records")\(r.source == .cache ? ", from the cache" : "").", .good)
            case .nodata:
                return ("No \(type) records (NODATA)", "The name exists but has no records of this type. This is an answer, not a connection failure.", .neutral)
            case .nxdomain:
                return ("Name does not exist (NXDOMAIN)", "The resolver says there is no such name. This is an answer, not a connection failure.", .neutral)
            case .providerFiltered:
                return ("Blocked by the resolver", "The resolver reported filtering: \(ede). DNS Resolver's own filtering did not block it.", .warning)
            case .prohibited:
                return ("Refused by the resolver's access rules", "Extended DNS Error 18 (Prohibited): an access rule at the resolver, not a filtering decision.", .warning)
            case .suspectedBlocked:
                return ("Possibly blocked by the resolver",
                        "Every address is 0.0.0.0 or ::, a form many filtering resolvers use. This is an estimate: the resolver did not say it blocked the name.", .warning)
            case .other:
                let rc = r.resolverRcode ?? r.rcode ?? -1
                switch rc {
                case 2: return ("The resolver could not answer (SERVFAIL)", "The connection worked; the resolver itself reported a failure" + (ede.isEmpty ? "." : ": \(ede)."), .bad)
                case 5: return ("The resolver refused (REFUSED)", "The connection worked; the resolver declined the query" + (ede.isEmpty ? "." : ": \(ede)."), .bad)
                default: return ("The resolver answered \(rcodeText(rc))", "An answer the tool does not classify further.", .neutral)
                }
            }
        case .blockedByRule:
            return ("Blocked by your filtering", "A local rule matched before anything was sent to a resolver.", .warning)
        case .blockedByAnswerRule:
            return ("Blocked by a rule on the answer", "The resolver answered, but an alias target or address in its answer matched a block rule.", .warning)
        case .blockedByRebindingProtection:
            return ("Removed by rebinding protection", "The resolver's answer pointed to a private or local address, so the DNS proxy returned an empty answer.", .warning)
        case .rewritten:
            return ("Answered by a rewrite rule", "A local rewrite rule decided this answer.", .neutral)
        case .protocolGuard:
            return ("Answered by a built-in guard", "DNS Resolver answers this name itself (resolver discovery, the Firefox canary, or Private Relay names when that option is on), so DNS stays on the encrypted resolver.", .neutral)
        case .localZone:
            return ("Answered on this Mac", "A locally served name (localhost, a special-use name or a private reverse zone). Nothing was sent.", .neutral)
        case .privateWithoutResolver:
            return ("Refused: private domain", "A VPN or this network declared the domain private and no encrypted resolver is set for it. Nothing was sent.", .warning)
        case .routeUnavailable:
            return ("Refused: route unavailable", "The name is routed to an encrypted resolver that is not available. Nothing was sent elsewhere.", .bad)
        case .aliasIntoPrivate:
            return ("Refused: alias into a private domain", "The public answer pointed into a private domain, so it was not delivered.", .warning)
        case .refusedLocally:
            return ("Refused by DNS Resolver", "The DNS proxy refused this query without sending it.", .warning)
        case .failed:
            return failure(r)
        }
    }

    static func failure(_ r: DiagnosticLookupResult) -> (String, String, Tone) {
        let cause = r.failure ?? "unknown"
        if r.source == .rememberedFailure {
            return ("Recent failure remembered", "This name failed moments ago, so the DNS proxy answered SERVFAIL without asking again (RFC 9520): \(cause). Try again shortly.", .bad)
        }
        switch cause {
        case FailureCause.invalidReply:
            return ("Malformed response", "The resolver's reply did not match the question or could not be read. It was discarded, never repaired.", .bad)
        case FailureCause.timeout:
            return ("No answer: the resolver timed out", "Nothing came back over the encrypted connection in time. This is a connection problem, not an answer about the name.", .bad)
        case FailureCause.routingChanged:
            return ("Routing changed during the lookup", "The name's route changed while the lookup ran, so the answer was not delivered. Try again.", .warning)
        case FailureCause.noResolver:
            return ("No resolver", "The DNS proxy has no resolver to ask.", .bad)
        case FailureCause.overloaded, FailureCause.paced:
            return ("The DNS proxy is busy", "The query waited too long for its turn: \(cause).", .bad)
        case FailureCause.cancelled:
            return ("Lookup cancelled", "Nothing more is sent for this lookup.", .neutral)
        default:
            let transport = r.failureIsTransport ?? FailureCause.isTransport(cause)
            return (transport ? "No answer: connection failure" : "No answer",
                    transport ? "The encrypted connection to the resolver failed: \(cause). This is not an answer about the name." : "The lookup could not be completed: \(cause).", .bad)
        }
    }

    // MARK: Facts

    static func rcodeText(_ rc: Int) -> String { "\(TrafficPresentation.rcodeNames[rc] ?? "RCODE") (\(rc))" }

    static func facts(_ r: DiagnosticLookupResult) -> [Row] {
        var out: [Row] = []
        if let rc = r.rcode { out.append(Row("lookup.rcode", "Response code", rcodeText(rc))) }
        if let rc = r.resolverRcode, r.decision != .resolverAnswer, rc != r.rcode {
            out.append(Row("lookup.resolverRcode", "Resolver's response code", rcodeText(rc), note: "Before DNS Resolver changed the reply"))
        }
        let source: String = switch r.source {
        case .cache?: "Cache: an earlier answer from the resolver"
        case .exchange?: r.fresh ? "Resolver: a new encrypted exchange for this lookup alone" : "Resolver: a new encrypted exchange"
        case .sharedExchange?: "Resolver: shared an identical request already in flight"
        case .rememberedFailure?: "A remembered failure: nothing was sent"
        case .local?: "DNS Resolver on this Mac: nothing was sent"
        case nil: "Not determined"
        }
        out.append(Row("lookup.source", "Answered by", source))
        if let c = r.cache, r.source != .local {
            let text = switch c {
            case .off: "Off"; case .hit: "Hit"; case .miss: "Miss"; case .notCacheable: "Not used for this query"
            case .bypassed: "Not read or written (Fresh answer)"
            }
            out.append(Row("lookup.cache", "Cache", text))
        }
        if let route = r.route {
            let d = r.routeDomain.map { ": \($0)" } ?? ""
            let text = switch route {
            case .mainResolver: "Main resolver"
            case .publicRoute: "Domain route\(d)"
            case .privateNetwork: "Private network route\(d)"
            case .localZone: "Locally served zone\(d)"
            case .privateWithoutResolver: "Private domain without an encrypted resolver"
            case .unavailable: "Route to an unavailable resolver\(d)"
            }
            out.append(Row("lookup.route", "Route", text))
        }
        if let name = r.resolverName, r.source != .local, r.source != .rememberedFailure || r.route != nil {
            out.append(Row("lookup.resolver", "Resolver", name))
        }
        if let e = r.exception {
            out.append(Row("lookup.exception", "Exception", e == .temporary ? "A temporary exception allowed this name" : "A permanent exception allowed this name"))
        }
        out.append(filtering(r))
        out.append(Row("lookup.time", "Time", TrafficPresentation.millis(r.micros), note: "Measured inside the DNS proxy, from the query to its reply"))
        out.append(contentsOf: dnssec(r))
        return out
    }

    /// The filtering row, from the rule tester's account of the same policy, shown only where it agrees with what the lookup observed.
    static func filtering(_ r: DiagnosticLookupResult) -> Row {
        func row(_ v: String, _ note: String? = nil) -> Row { Row("lookup.filtering", "Filtering", v, note: note) }
        guard let rule = r.rule else {
            return row(r.policyChanged ? "Not shown: the policy changed during the lookup" : "Not reported")
        }
        guard rule.filteringEnabled else { return row("Off") }
        let text = rule.decidingRule.map { "\($0.rule)" }
        switch r.decision {
        case .blockedByRule?:
            if rule.decision == .blocked, rule.stage == .query { return row("Blocked", text.map { "Rule: \($0)" }) }
            return row("Blocked by a local rule", "The deciding rule could not be confirmed")
        case .blockedByAnswerRule?:
            if rule.decision == .blocked, rule.stage == .response { return row("Blocked on the answer", text.map { "Rule: \($0)" }) }
            return row("Blocked on the answer", "The deciding rule could not be confirmed")
        case .rewritten?:
            if rule.decision == .rewritten { return row("Rewritten", text.map { "Rule: \($0)" } ?? rule.rewrites.first.map { "Rule: \($0)" }) }
            return row("Rewritten by a local rule", "The deciding rule could not be confirmed")
        case .protocolGuard?:
            return row("Built-in guard")
        default:
            if r.exception != nil { return row("Allowed by an exception") }
            switch rule.decision {
            case .allowed: return row("Allowed", text.map { "Rule: \($0)" })
            case .notMatched: return row("No rule matched")
            default: return row("Not blocked")
            }
        }
    }

    static func dnssec(_ r: DiagnosticLookupResult) -> [Row] {
        guard let f = r.flags else { return [] }
        var set: [String] = []
        if f.aa { set.append("AA") }; if f.tc { set.append("TC") }; if f.ra { set.append("RA") }; if f.ad { set.append("AD") }; if f.cd { set.append("CD") }
        var out = [Row("lookup.flags", "Header flags", set.isEmpty ? "None" : set.joined(separator: " "))]
        let value: String, note: String
        if r.decision != .resolverAnswer {
            value = "Not applicable"; note = "This reply was made on this Mac, not by the resolver."
        } else if f.ad {
            value = "Validated by the resolver (AD)"
            note = "The resolver says it checked the DNSSEC signatures. DNS Resolver does not validate DNSSEC itself."
        } else if r.dnssecRequested {
            value = "Not marked as validated (AD clear)"
            note = "The resolver did not say it validated this answer: the zone may be unsigned, or the resolver does not validate."
        } else {
            value = "Not requested"
            note = "Asked the way macOS asks, which does not request validation status. Choose DS, DNSKEY or RRSIG to ask for it."
        }
        out.append(Row("lookup.dnssec", "DNSSEC", value, note: note))
        return out
    }

    static func notices(_ r: DiagnosticLookupResult) -> ([Row], String?) {
        var out: [Row] = []
        for c in r.resolverEDE {
            out.append(Row("lookup.ede.\(c)", "\(TrafficPresentation.edeNames[Int(c)] ?? "Unassigned code") (\(c))", "From the resolver",
                           note: TrafficPresentation.edeCategory(Int(c))))
        }
        if r.resolverEDEOther > 0 {
            out.append(Row("lookup.ede.other", "Unassigned or malformed codes", "\(r.resolverEDEOther) from the resolver"))
        }
        for c in r.localEDE where !r.resolverEDE.contains(c) || r.decision != .resolverAnswer {
            out.append(Row("lookup.localEDE.\(c)", "\(TrafficPresentation.edeNames[Int(c)] ?? "Unassigned code") (\(c))", "Added by DNS Resolver",
                           note: TrafficPresentation.edeCategory(Int(c))))
        }
        guard !out.isEmpty else { return ([], nil) }
        return (out, "Extended DNS Error codes (RFC 8914) by number and registered name. Any text a resolver attaches is never shown or kept.")
    }

    static func record(_ rec: DiagnosticLookupResult.Record, index: Int) -> RecordRow {
        let type = DiagnosticRecordTypes.name(rec.type)
        var note: String?
        if rec.malformed { note = "Not readable as \(type); shown in the generic form" }
        else if rec.truncated { note = "Cut at \(DiagnosticLookupResult.maxRecordValue.formatted()) characters" }
        let section = rec.section == 0 ? "Answer" : "Authority"
        return RecordRow(id: "lookup.record.\(index)", section: section, name: rec.name, type: type, ttl: "\(rec.ttl) s", value: rec.value, note: note,
                         spoken: "\(section): \(type) record for \(rec.name), time to live \(rec.ttl) seconds: \(rec.value)" + (note.map { ". \($0)" } ?? ""))
    }

    static func copy(_ p: LookupPresentation, _ r: DiagnosticLookupResult) -> String {
        var lines: [String] = []
        if let a = p.asked { lines.append("Lookup: \(a)" + (r.fresh ? " · " + freshLabel(decision: r.decision, source: r.source) : "")) }
        lines.append("Result: \(p.headline)")
        lines.append(p.detail)
        for row in p.rows { lines.append("\(row.label): \(row.value)" + (row.note.map { " (\($0))" } ?? "")) }
        for n in p.notices { lines.append("Extended DNS Error: \(n.label), \(n.value.lowercased())") }
        if !p.records.isEmpty {
            lines.append("Records:")
            for rec in p.records { lines.append("\(rec.section.lowercased())\t\(rec.name)\t\(rec.ttl)\t\(rec.type)\t\(rec.value)") }
        }
        if let n = p.recordsNote { lines.append(n) }
        lines.append(contentsOf: p.notes)
        return lines.joined(separator: "\n")
    }
}

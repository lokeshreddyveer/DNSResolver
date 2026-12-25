import DNSProxyCore
import Foundation

// Phase 6 Batch B: what the Diagnostics Traffic card shows, worked out from the status report the app already reads. Plain values, so
// every state (zero, unavailable, unsupported, waiting, too few samples) is decided here and tested, and the view only lays it out.
// Nothing here asks the DNS proxy for anything or makes a lookup.

public struct TrafficPresentation: Equatable, Sendable {
    /// Why there are no numbers to show, or `.ready`.
    public enum Availability: Equatable, Sendable {
        /// The Native engine is in use: macOS resolves lookups itself and the DNS proxy's numbers do not describe that traffic.
        case native
        /// The DNS proxy is not running.
        case proxyOff
        /// The DNS proxy is running and has not reported yet (just started, or a resolver change in progress).
        case waiting
        /// The app cannot reach the DNS proxy's control channel just now.
        case unreachable
        /// The running DNS proxy is an older build that does not report these numbers.
        case unsupported
        case ready
    }

    /// One large figure in the summary row. `value` is short enough for the narrowest window; `spoken` is the full figure.
    public struct Tile: Equatable, Sendable, Identifiable {
        public let id: String, title: String, value: String, note: String?, spoken: String
    }
    /// One labelled figure in a detail section.
    public struct Row: Equatable, Sendable, Identifiable {
        public let id: String, label: String, value: String, note: String?
        public init(_ id: String, _ label: String, _ value: String, note: String? = nil) { self.id = id; self.label = label; self.value = value; self.note = note }
    }
    public struct Section: Equatable, Sendable, Identifiable {
        public let id: String, title: String, rows: [Row], footnote: String?
    }
    /// One resolver activation in the period: the current one first, then earlier ones (most recent first).
    public struct ResolverSession: Equatable, Sendable, Identifiable {
        public let id: String, name: String, period: String, summary: String, current: Bool
    }

    public let availability: Availability
    /// Why the numbers are missing, in a sentence; nil when ready.
    public let message: String?
    /// "Since 14:02 · 2 h 13 min": when the counts started (the DNS proxy's start, filtering being switched on, or a Reset).
    public let period: String?
    public let tiles: [Tile]
    /// The counts behind the tiles, in one line.
    public let breakdown: String?
    public let sections: [Section]
    public let resolvers: [ResolverSession]

    public struct Input: Sendable {
        public var nativeEngine: Bool
        public var proxyRunning: Bool
        public var linkIssue: Bool
        public var report: ProxyStatusReport?
        public var now: Date
        public init(nativeEngine: Bool, proxyRunning: Bool, linkIssue: Bool, report: ProxyStatusReport?, now: Date) {
            self.nativeEngine = nativeEngine; self.proxyRunning = proxyRunning; self.linkIssue = linkIssue; self.report = report; self.now = now
        }
    }

    public init(_ i: Input) {
        func unavailable(_ a: Availability, _ m: String) -> TrafficPresentation {
            TrafficPresentation(availability: a, message: m, period: nil, tiles: [], breakdown: nil, sections: [], resolvers: [])
        }
        if i.nativeEngine {
            self = unavailable(.native, "The Native engine is in use, so macOS sends lookups itself and the DNS proxy sees none of them. These numbers are collected only with the DNS proxy engine.")
            return
        }
        guard i.proxyRunning else { self = unavailable(.proxyOff, "The DNS proxy is not running. Numbers appear while it is in use."); return }
        if i.linkIssue { self = unavailable(.unreachable, "The DNS proxy is not answering status requests just now. Numbers return when it does."); return }
        guard let r = i.report else { self = unavailable(.waiting, "Waiting for the DNS proxy to report."); return }
        guard let s = r.session, let t = s.traffic else {
            self = unavailable(.unsupported, "The DNS proxy running now is an older build that does not report these numbers. They appear after it is updated.")
            return
        }
        self = Self.ready(r, s, t, now: i.now)
    }

    private init(availability: Availability, message: String?, period: String?, tiles: [Tile], breakdown: String?, sections: [Section], resolvers: [ResolverSession]) {
        self.availability = availability; self.message = message; self.period = period; self.tiles = tiles
        self.breakdown = breakdown; self.sections = sections; self.resolvers = resolvers
    }

    // MARK: Ready

    private static func ready(_ r: ProxyStatusReport, _ s: QueryOutcomes, _ t: TrafficSummary, now: Date) -> TrafficPresentation {
        let allowed = s.allowed ?? 0, blocked = s.blocked ?? 0, rewritten = s.rewritten ?? 0, cached = s.cached ?? 0
        let refused = s.upstreamRefused ?? 0
        let failedAll = s.failed &+ s.upstreamServfail &+ refused
        let hitRate = s.cacheHitRatio
        let cacheOff = r.cache?.enabled == false

        let tiles = [
            Tile(id: "traffic.total", title: "Lookups", value: compact(s.total), note: nil, spoken: "\(number(s.total)) lookups"),
            Tile(id: "traffic.hitRate", title: "Cache hit rate", value: cacheOff ? "Off" : hitRate.map(percent) ?? "—",
                 note: cacheOff ? nil : hitRate == nil ? "No cacheable lookups yet" : nil,
                 spoken: cacheOff ? "Cache is off" : hitRate.map { "Cache hit rate \(percent($0))" } ?? "Cache hit rate: no cacheable lookups yet"),
            latencyTile(t.upstream),
            Tile(id: "traffic.failed", title: "Failed", value: compact(failedAll), note: nil, spoken: "\(number(failedAll)) failed"),
        ]
        var parts = ["\(number(allowed)) answered"]
        if cached > 0 { parts[0] += " (\(number(cached)) from the cache)" }
        parts.append("\(number(blocked)) blocked by local filtering")
        let byProvider = t.providerFiltered &+ t.prohibited
        if byProvider > 0 { parts.append("\(number(byProvider)) declined by the resolver") }
        if t.suspectedBlocked > 0 { parts.append("\(number(t.suspectedBlocked)) suspected resolver blocks") }
        if rewritten > 0 { parts.append("\(number(rewritten)) answered here") }

        return TrafficPresentation(availability: .ready, message: nil, period: s.since.map { period(since: $0, now: now) }, tiles: tiles,
                                   breakdown: parts.joined(separator: " · "),
                                   sections: [lookups(s, r.filteringEnabled), answers(t), failures(s), latency(t), cache(s, r.cache),
                                              exchanges(s, t), rcodes(t), ede(t)].compactMap { $0 },
                                   resolvers: sessions(r, now: now))
    }

    private static func latencyTile(_ l: TrafficSummary.Latency) -> Tile {
        let title = "Resolver median (est.)"
        guard l.count > 0 else { return Tile(id: "traffic.latency", title: title, value: "—", note: "No exchanges yet", spoken: "Resolver median: no exchanges yet") }
        guard let p = l.medianIfMeaningful else {
            let n = "Needs \(TrafficSummary.Latency.minimumForMedian) exchanges (\(l.count) so far)"
            return Tile(id: "traffic.latency", title: title, value: "—", note: n, spoken: "Resolver median: \(n)")
        }
        return Tile(id: "traffic.latency", title: title, value: estimate(p), note: nil, spoken: "Resolver median, estimated, \(spokenEstimate(p))")
    }

    private static func lookups(_ s: QueryOutcomes, _ filtering: Bool) -> Section {
        let failedAll = s.failed &+ s.upstreamServfail &+ (s.upstreamRefused ?? 0)
        return Section(id: "lookups", title: "Lookups from apps", rows: [
            Row("lookups.total", "All lookups", number(s.total)),
            Row("lookups.answered", "Answered with resolver data", number(s.allowed ?? 0), note: "Fresh or from the cache"),
            Row("lookups.blocked", "Blocked by local filtering", number(s.blocked ?? 0), note: filtering ? nil : "Local filtering is off"),
            Row("lookups.rewritten", "Answered here", number(s.rewritten ?? 0), note: "Rewrites and answers this Mac gives itself"),
            Row("lookups.failed", "Failed", number(failedAll)),
        ], footnote: nil)
    }

    private static func answers(_ t: TrafficSummary) -> Section {
        Section(id: "answers", title: "Resolver answers", rows: [
            Row("answers.positive", "With records", number(t.positive)),
            Row("answers.nodata", "No records of that type (NODATA)", number(t.nodata)),
            Row("answers.nxdomain", "Name does not exist (NXDOMAIN)", number(t.nxdomain)),
            Row("answers.filtered", "Resolver reported filtering", number(t.providerFiltered), note: "Extended DNS Error Blocked, Censored, Filtered or Blocked by Upstream (15, 16, 17, 35)"),
            Row("answers.prohibited", "Resolver refused this client", number(t.prohibited), note: "Extended DNS Error Prohibited (18): an access rule, not a filtering decision"),
            Row("answers.suspected", "Suspected resolver blocking", number(t.suspectedBlocked), note: "Only 0.0.0.0 or :: addresses, as many filtering resolvers answer; an estimate, not a confirmed block"),
        ], footnote: "Counted for every answer an app received, fresh or from the cache. NODATA and NXDOMAIN are normal answers, not connection failures.")
    }

    /// Fixed failure causes (no addresses or names), grouped for reading.
    static func category(of cause: String) -> String {
        switch cause {
        case FailureCause.timeout: return "Timed out"
        case "TLS/QUIC security error", "QUIC handshake not completed": return "Encryption or certificate"
        case "rate limited by resolver": return "Rate limited by the resolver"
        case FailureCause.invalidReply, "malformed response", "HTTP error", "HTTP version rejected": return "Unusable reply"
        default: return FailureCause.isTransport(cause) ? "Connection" : "Stopped here"
        }
    }

    private static func failures(_ s: QueryOutcomes) -> Section {
        var byCategory: [String: UInt64] = [:]
        for (cause, n) in s.failedBy where n > 0 { byCategory[category(of: cause), default: 0] &+= n }
        let order = ["Timed out", "Connection", "Encryption or certificate", "Unusable reply", "Rate limited by the resolver", "Stopped here"]
        var rows = [Row("failures.timeouts", "Timed out", number(s.timeouts)),
                    Row("failures.connection", "Other connection failures", number(s.transportFailures &- s.timeouts))]
        for c in order.dropFirst(2) where (byCategory[c] ?? 0) > 0 {
            let note = c == "Stopped here" ? "Cancelled, queue full, or the route changed mid-lookup: decisions made on this Mac" : nil
            rows.append(Row("failures.\(c)", c, number(byCategory[c]!), note: note))
        }
        rows.append(Row("failures.servfail", "SERVFAIL from the resolver", number(s.upstreamServfail)))
        rows.append(Row("failures.refused", "REFUSED by the resolver", number(s.upstreamRefused ?? 0)))
        return Section(id: "failures", title: "Failures", rows: rows,
                       footnote: "Connection failures include timeouts, encryption and unusable replies. Ones that happened in the first seconds after a resolver change: \(number(s.failedInWarmup)).")
    }

    private static func latencyRow(_ id: String, _ label: String, _ l: TrafficSummary.Latency, unit: String) -> Row {
        guard l.count > 0 else { return Row(id, label, "No samples yet") }
        let median = l.medianIfMeaningful.map(estimate) ?? "needs \(TrafficSummary.Latency.minimumForMedian)"
        let p95 = l.p95IfMeaningful.map(estimate) ?? "needs \(TrafficSummary.Latency.minimumForP95)"
        return Row(id, label, "median \(median) · 95th \(p95)", note: "\(number(l.count)) \(unit)")
    }

    private static func latency(_ t: TrafficSummary) -> Section {
        Section(id: "latency", title: "Latency (estimates)", rows: [
            latencyRow("latency.upstream", "Resolver exchange", t.upstream, unit: t.upstream.count == 1 ? "exchange" : "exchanges"),
            latencyRow("latency.cached", "Answer from the cache", t.cached, unit: t.cached.count == 1 ? "lookup" : "lookups"),
            latencyRow("latency.total", "Whole lookup", t.total, unit: t.total.count == 1 ? "lookup" : "lookups"),
        ], footnote: "Estimated from fixed time ranges about a fifth wide, and never above the longest time seen. A median needs \(TrafficSummary.Latency.minimumForMedian) samples and the 95th percentile \(TrafficSummary.Latency.minimumForP95). Resolver exchange is timed from sending to the reply; the other two from the app's request to its answer.")
    }

    private static func cache(_ s: QueryOutcomes, _ c: CacheSummary?) -> Section? {
        guard let c else { return nil }
        if c.enabled == false {
            return Section(id: "cache", title: "Cache", rows: [Row("cache.state", "Cache", "Off", note: "Every lookup goes to the resolver")], footnote: nil)
        }
        let hits = s.cached ?? 0, misses = s.traffic?.cacheMisses ?? 0
        let fill = c.capacity > 0 ? " (\(percent(Double(c.entries) / Double(c.capacity))))" : ""
        return Section(id: "cache", title: "Cache", rows: [
            Row("cache.hitRate", "Hit rate", s.cacheHitRatio.map(percent) ?? "No cacheable lookups yet"),
            Row("cache.hits", "Hits and misses", "\(number(hits)) hits · \(number(misses)) misses"),
            Row("cache.entries", "Entries", "\(number(UInt64(c.entries))) of \(number(UInt64(c.capacity)))\(fill)"),
            Row("cache.turnover", "Turnover", "\(number(c.stored)) stored · \(number(c.evicted)) removed for room · \(number(c.expired)) expired"),
        ], footnote: "Turnover counts since the DNS proxy started. The cache is emptied when the resolver changes.")
    }

    private static func exchanges(_ s: QueryOutcomes, _ t: TrafficSummary) -> Section {
        Section(id: "exchanges", title: "Resolver exchanges", rows: [
            Row("exchanges.sent", "Queries sent to resolvers", number(t.exchanges)),
            Row("exchanges.shared", "Lookups that shared one", number(t.sharedLookups), note: "Waited for the same question already in flight"),
            Row("exchanges.ede", "Replies with Extended DNS Errors", number(t.edeReplies)),
        ], footnote: "Lookups answered from the cache or by local filtering send nothing. One exchange can answer several identical lookups.")
    }

    static let rcodeNames: [Int: String] = [0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN",
                                            7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE", 11: "DSOTYPENI", 16: "BADVERS",
                                            17: "BADKEY", 18: "BADTIME", 19: "BADMODE", 20: "BADNAME", 21: "BADALG", 22: "BADTRUNC", 23: "BADCOOKIE"]

    private static func rcodes(_ t: TrafficSummary) -> Section? {
        let rows = sortedCodes(t.rcodes).map { code, n in
            Row("rcode.\(code.map(String.init) ?? "other")", code.map { "\(rcodeNames[$0] ?? "RCODE") (\($0))" } ?? "Other codes", number(n))
        }
        return Section(id: "rcodes", title: "Response codes", rows: rows.isEmpty ? [Row("rcode.none", "None yet", "0")] : rows,
                       footnote: "Answers apps received from resolvers, fresh or from the cache.")
    }

    /// IANA Extended DNS Error Codes (RFC 8914 and later registrations, registry updated 2026-12-07).
    static let edeNames: [Int: String] = [
        0: "Other Error", 1: "Unsupported DNSKEY Algorithm", 2: "Unsupported DS Digest Type", 3: "Stale Answer", 4: "Forged Answer",
        5: "DNSSEC Indeterminate", 6: "DNSSEC Bogus", 7: "Signature Expired", 8: "Signature Not Yet Valid", 9: "DNSKEY Missing",
        10: "RRSIGs Missing", 11: "No Zone Key Bit Set", 12: "NSEC Missing", 13: "Cached Error", 14: "Not Ready", 15: "Blocked",
        16: "Censored", 17: "Filtered", 18: "Prohibited", 19: "Stale NXDomain Answer", 20: "Not Authoritative", 21: "Not Supported",
        22: "No Reachable Authority", 23: "Network Error", 24: "Invalid Data", 25: "Signature Expired before Valid", 26: "Too Early",
        27: "Unsupported NSEC3 Iterations Value", 28: "Unable to conform to policy", 29: "Synthesized", 30: "Invalid Query Type",
        31: "Rate Limited", 32: "Over Quota", 33: "Negative Trust Anchor", 34: "New Delegation Only", 35: "Blocked by Upstream DNS Server",
    ]
    /// The category each code is read under.
    static func edeCategory(_ code: Int?) -> String {
        switch code {
        case 15, 16, 17, 35: return "Filtering"
        case 18: return "Access refused"
        case 1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 25, 27, 33: return "DNSSEC"
        case 3, 13, 19: return "Stale or cached"
        case 14, 20, 21, 22, 23, 31, 32: return "Resolver availability"
        default: return "Other"
        }
    }

    private static func ede(_ t: TrafficSummary) -> Section? {
        guard !t.ede.isEmpty else {
            return Section(id: "ede", title: "Extended DNS Errors", rows: [Row("ede.none", "None reported", "0")],
                           footnote: "Codes resolvers attach to explain a reply (RFC 8914). Counted once per fresh resolver reply.")
        }
        let rows = sortedCodes(t.ede).map { code, n in
            Row("ede.\(code.map(String.init) ?? "other")", code.map { "\(edeNames[$0] ?? "Unassigned code") (\($0))" } ?? "Unassigned or malformed",
                number(n), note: edeCategory(code))
        }
        return Section(id: "ede", title: "Extended DNS Errors", rows: rows,
                       footnote: "Counted once per fresh resolver reply: an answer served again from the cache is not counted again. Only the numeric code is kept; text a resolver adds is never read.")
    }

    private static func sessions(_ r: ProxyStatusReport, now: Date) -> [ResolverSession] {
        var out: [ResolverSession] = []
        if let o = r.outcomes {
            out.append(ResolverSession(id: "era.\(o.generation ?? -1)", name: o.resolver ?? "Current resolver",
                                       period: o.since.map { period(since: $0, now: now) } ?? "", summary: eraSummary(o), current: true))
        }
        for e in (r.history ?? []).reversed() {
            let span = clock(e.started) + "–" + (e.ended.map(clock) ?? "")
            out.append(ResolverSession(id: "era.\(e.generation)", name: e.name, period: span, summary: eraSummary(e.outcomes), current: false))
        }
        return out
    }

    private static func eraSummary(_ o: QueryOutcomes) -> String {
        let failed = o.failed &+ o.upstreamServfail &+ (o.upstreamRefused ?? 0)
        var s = "\(number(o.total)) lookups · \(number(failed)) failed"
        if let p = o.traffic?.upstream.medianIfMeaningful { s += " · median \(estimate(p))" }
        return s
    }

    // MARK: Formatting

    static func number(_ n: UInt64) -> String { n.formatted(.number.grouping(.automatic)) }
    /// Short enough for a tile at the narrowest window: full below a million, then 1.2M, 3.4B, 5.6T; past the trillions (where the
    /// compact names stop) in scientific notation.
    static func compact(_ n: UInt64) -> String {
        if n < 1_000_000 { return number(n) }
        if n < 1_000_000_000_000_000 { return Double(n).formatted(.number.notation(.compactName).precision(.fractionLength(0...1))) }
        return Double(n).formatted(.number.notation(.scientific).precision(.significantDigits(2)))
    }
    static func percent(_ v: Double) -> String { v.formatted(.percent.precision(.fractionLength(v > 0 && v < 0.1 ? 1 : 0))) }
    static func millis(_ micros: UInt64) -> String {
        let ms = Double(micros) / 1000
        if ms < 1 { return "< 1 ms" }
        if ms < 10 { return String(format: "%.1f ms", ms) }
        if ms < 10_000 { return String(format: "%.0f ms", ms) }
        return String(format: "%.0f s", ms / 1000)
    }
    /// An estimate as shown: "≈ 14 ms", or "under 1 ms" (never "≈ < 1 ms").
    static func estimate(_ micros: UInt64) -> String { micros < 1000 ? "under 1 ms" : "≈ " + millis(micros) }
    static func spokenEstimate(_ micros: UInt64) -> String { micros < 1000 ? "under 1 ms" : "about " + millis(micros) }
    static func clock(_ d: Date) -> String { d.formatted(date: .omitted, time: .shortened) }
    /// "Since 14:02 · 2 h 13 min"; the date as well when the period did not start today.
    static func period(since: Date, now: Date) -> String {
        let start = Calendar.current.isDate(since, inSameDayAs: now) ? clock(since) : since.formatted(date: .abbreviated, time: .shortened)
        let secs = max(0, Int(now.timeIntervalSince(since)))
        let length: String
        if secs < 60 { length = "under a minute" }
        else if secs < 3600 { length = "\(secs / 60) min" }
        else if secs < 86_400 { length = "\(secs / 3600) h \(secs % 3600 / 60) min" }
        else { length = "\(secs / 86_400) d \(secs % 86_400 / 3600) h" }
        return "Since \(start) · \(length)"
    }
    /// Codes in numeric order, "other" last; keys that are neither are ignored.
    private static func sortedCodes(_ d: [String: UInt64]) -> [(Int?, UInt64)] {
        let numbered = d.compactMap { k, v in Int(k).map { ($0, v) } }.sorted { $0.0 < $1.0 }.map { (Optional($0.0), $0.1) }
        return numbered + (d["other"].map { [(nil, $0)] } ?? [])
    }
}

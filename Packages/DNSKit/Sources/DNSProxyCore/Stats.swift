import Foundation
import Network

/// Aggregate counters only: no domain names, no per-client data, nothing written per query.
public struct DNSProxyStats: Codable, Sendable, Equatable {
    public var total: UInt64 = 0
    public var allowed: UInt64 = 0
    public var blocked: UInt64 = 0
    public var rewritten: UInt64 = 0
    public var cached: UInt64 = 0
    public var failed: UInt64 = 0
    public var since: Date = Date()
    public var filterRules: Int = 0
    public var filterBuilt: Date? = nil
    public var filteringEnabled: Bool = false
    public var upstream: String = ""
    /// Why queries failed (a locally generated SERVFAIL), by cause. Bounded set of fixed labels, never a name.
    public var failedBy: [String: UInt64] = [:]
    /// Failures within the first seconds after the current resolver was installed (cold start), a subset of `failed`.
    public var failedInWarmup: UInt64 = 0
    /// Answers the resolver itself produced with RCODE SERVFAIL (passed through, counted as allowed, not as `failed`).
    public var upstreamServfail: UInt64 = 0
    /// Answers the resolver itself produced with RCODE REFUSED (passed through unchanged; the resolver declined, so the user's
    /// lookup failed). Counted on its own, never as allowed.
    public var upstreamRefused: UInt64 = 0
    /// The last minute only (the counters above are cumulative since the extension started, or since they were reset).
    /// `recentFailed`: lookups the transport could not complete (a locally generated SERVFAIL: timeout, connection, invalid reply).
    /// `recentResolverErrors`: sound replies in which the resolver itself answered SERVFAIL or REFUSED. Kept apart, so a resolver
    /// that declines some names is not reported as an unreachable one (and a REFUSED is not assumed to be intentional blocking).
    public var recentTotal: UInt64 = 0
    public var recentFailed: UInt64 = 0
    public var recentResolverErrors: UInt64 = 0
    /// How the transport behaved, separately from the final query outcomes: tries that failed but were recovered, connections
    /// opened, and the pacing a resolver's load shedding has caused. nil when the resolver's client does not track it.
    public var transport: TransportTelemetry.Snapshot? = nil
    public init() {}
    enum CodingKeys: String, CodingKey { case total, allowed, blocked, rewritten, cached, failed, since, filterRules, filterBuilt, filteringEnabled, upstream, failedBy, failedInWarmup, upstreamServfail, upstreamRefused, recentTotal, recentFailed, recentResolverErrors, transport }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        total = try c.decode(UInt64.self, forKey: .total); allowed = try c.decode(UInt64.self, forKey: .allowed)
        blocked = try c.decode(UInt64.self, forKey: .blocked); rewritten = try c.decode(UInt64.self, forKey: .rewritten)
        cached = try c.decode(UInt64.self, forKey: .cached); failed = try c.decode(UInt64.self, forKey: .failed)
        since = try c.decode(Date.self, forKey: .since); filterRules = try c.decode(Int.self, forKey: .filterRules)
        filterBuilt = try c.decodeIfPresent(Date.self, forKey: .filterBuilt)
        filteringEnabled = try c.decode(Bool.self, forKey: .filteringEnabled); upstream = try c.decode(String.self, forKey: .upstream)
        failedBy = try c.decodeIfPresent([String: UInt64].self, forKey: .failedBy) ?? [:]
        failedInWarmup = try c.decodeIfPresent(UInt64.self, forKey: .failedInWarmup) ?? 0
        upstreamServfail = try c.decodeIfPresent(UInt64.self, forKey: .upstreamServfail) ?? 0
        upstreamRefused = try c.decodeIfPresent(UInt64.self, forKey: .upstreamRefused) ?? 0
        recentTotal = try c.decodeIfPresent(UInt64.self, forKey: .recentTotal) ?? 0
        recentFailed = try c.decodeIfPresent(UInt64.self, forKey: .recentFailed) ?? 0
        recentResolverErrors = try c.decodeIfPresent(UInt64.self, forKey: .recentResolverErrors) ?? 0
        transport = try c.decodeIfPresent(TransportTelemetry.Snapshot.self, forKey: .transport)
    }
    /// Every counted query ends in exactly one of: allowed, blocked, answered locally (`rewritten`: rewrites and the
    /// discovery guards), failed locally, or an error the resolver returned (SERVFAIL, REFUSED). `cached` is a subset of `allowed`.
    /// So `total == allowed + blocked + rewritten + failed + upstreamServfail + upstreamRefused`.
    public var accounted: UInt64 { allowed + blocked + rewritten + failed + upstreamServfail + upstreamRefused }
    /// Lookups that ended in an error the user saw: local failures plus SERVFAIL and REFUSED returned by the resolver.
    public var unsuccessful: UInt64 { failed + upstreamServfail + upstreamRefused }
    public var blockedFraction: Double { total == 0 ? 0 : Double(blocked) / Double(total) }
}

/// The cause labels for a locally generated SERVFAIL. A fixed vocabulary so the counters stay bounded and carry no query data.
public enum FailureCause {
    /// P3-10: what to do when a resolver could not be reached because this network cannot route its address family (nil for any
    /// other cause). Another port or protocol would not help; other addresses of the resolver would.
    public static func routeFamilyGuidance(_ cause: String?) -> String? {
        guard cause == noIPv4Route || cause == noIPv6Route else { return nil }
        let missing = cause == noIPv4Route ? "IPv4" : "IPv6", other = missing == "IPv4" ? "IPv6" : "IPv4"
        return "This network has no \(missing) connectivity, and the resolver could not be reached over \(other). If the profile lists only \(missing) addresses for it, add its \(other) addresses, or choose a resolver that has them. Your previous resolver was not changed."
    }

    public static let unsupportedOpcode = "unsupported opcode"
    public static let noResolver = "no resolver"
    public static let overloaded = "overloaded (queue full)"
    /// Shed before the send because the resolver's rate limit left no turn within the pre-send budget (D36-05). A local decision.
    public static let paced = "paced (resolver rate limit backlog)"
    /// The network path changed mid-query and its connection was retired on purpose (D36-08).
    public static let routeChanged = "network path changed"
    /// The private domains or forwarders changed while the query was in flight, and the name now takes another route (A45-01). The
    /// answer from the old route is not delivered; the client asks again and gets the new route.
    public static let routingChanged = "routing changed during the lookup"
    /// The query was cancelled (the client went away, or it was waiting on a shared exchange that was abandoned).
    public static let cancelled = "cancelled"
    /// P3-10: the network path cannot route the address family of the resolver addresses that were left to try.
    public static let noIPv4Route = "no IPv4 route on this network"
    public static let noIPv6Route = "no IPv6 route on this network"
    public static let invalidReply = "invalid reply (id or question mismatch)"
    /// Phase 1: alias rewrites that lead back to themselves or past `DNSFilterPipeline.maxAliasHops`.
    public static let aliasLoop = "alias rewrites loop or are longer than 8"
    /// Phase 1: the resolver failed to answer the name an alias rewrite points to.
    public static let aliasTargetFailed = "the resolver could not answer the alias target"

    /// A plain-language reason for a failed connection attempt, for the verification message the app shows.
    public static func reason(_ cause: String, serverName: String) -> String {
        switch cause {
        case "TLS/QUIC security error": return "its certificate could not be verified for \(serverName), so nothing was sent to it"
        case "connection refused": return "the connection was refused"
        case "connection reset": return "the connection was reset"
        case "network unreachable": return "the network cannot reach it"
        case FailureCause.noIPv4Route: return "this network carries no IPv4, and none of its addresses that the network can route connected"
        case FailureCause.noIPv6Route: return "this network carries no IPv6, and none of its addresses that the network can route connected"
        case "resolver timeout": return "it did not answer in time"
        case "QUIC handshake not completed": return "the encrypted QUIC handshake never completed (it did not answer, or its certificate was not accepted for \(serverName)); no query was sent"
        case "HTTP version rejected": return "it rejected the HTTP version offered (HTTP 505)"
        case "HTTP error": return "it rejected the HTTP request"
        case "malformed response": return "it did not return a valid DNS answer over this protocol"
        case "connection closed": return "the connection was closed"
        default: return cause
        }
    }

    /// Maps an upstream error to a stable label: timeouts, closed connections, TLS/QUIC failures, refusals and so on.
    public static func classify(_ e: Error) -> String {
        if let p = e as? DNSProxyError {
            switch p {
            case .timeout: return "resolver timeout"
            case .handshakeIncomplete: return "QUIC handshake not completed"
            case .closed: return "connection closed"
            case .reconnectPaused: return "waiting to reconnect after failed attempts"
            case .badResponse: return "malformed response"
            case .noAddresses: return "no resolver address"
            case .notPermitted: return "refused by policy"
            case .familyUnroutable(let v6): return v6 ? FailureCause.noIPv6Route : FailureCause.noIPv4Route
            case .doqExcessiveLoad: return "rate limited by resolver"
            case .httpStatus(let c): return c == 505 ? "HTTP version rejected" : (c == 429 ? "rate limited by resolver" : "HTTP error")
            case .overloaded: return FailureCause.paced
            case .routeChanged: return FailureCause.routeChanged
            case .rateLimited: return "rate limited by resolver"
            case .http2(let c): return c == 0xb ? "rate limited by resolver" : (c == 0 ? "connection closed" : "HTTP error")
            }
        }
        if e is CancellationError { return "cancelled" }
        if let n = e as? NWError {
            switch n {
            case .tls: return "TLS/QUIC security error"
            case .posix(let code):
                switch code {
                case .ECONNREFUSED: return "connection refused"
                case .ENOTCONN: return "connection closed"
                case .ECONNRESET, .EPIPE, .ECONNABORTED: return "connection reset"
                case .ENETUNREACH, .EHOSTUNREACH, .ENETDOWN, .EHOSTDOWN: return "network unreachable"
                case .ETIMEDOUT: return "resolver timeout"
                default: return "network error (posix \(code.rawValue))"
                }
            case .dns: return "network error (dns)"
            default: return "network error"
            }
        }
        return "other error"
    }
}

/// A rolling one-minute count in one-second buckets (total, failed).
struct MinuteWindow {
    /// 60 one-second buckets: bounded whatever the traffic. `failed` = transport failures, `resolverErrors` = SERVFAIL/REFUSED answers.
    private var buckets = [(sec: Int, total: UInt64, failed: UInt64, resolverErrors: UInt64)](repeating: (-1, 0, 0, 0), count: 60)
    mutating func add(total dt: UInt64, failed df: UInt64, resolverErrors de: UInt64 = 0) {
        guard dt > 0 || df > 0 || de > 0 else { return }
        let sec = Int(Date().timeIntervalSinceReferenceDate), i = sec % 60
        if buckets[i].sec != sec { buckets[i] = (sec, 0, 0, 0) }
        buckets[i].total += dt; buckets[i].failed += df; buckets[i].resolverErrors += de
    }
    var sums: (total: UInt64, failed: UInt64, resolverErrors: UInt64) {
        let sec = Int(Date().timeIntervalSinceReferenceDate)
        var t: UInt64 = 0, f: UInt64 = 0, e: UInt64 = 0
        for b in buckets where b.sec > sec - 60 && b.sec <= sec { t += b.total; f += b.failed; e += b.resolverErrors }
        return (t, f, e)
    }
}

/// What one activation of a resolver (one `setUpstream`) did while it was the one serving: its own counters, never mixed with
/// another resolver's. A query is attributed to the resolver that was current when it started, even if it finishes after a switch.
public final class EraRef: @unchecked Sendable {
    public let generation: Int
    public let name: String
    public let started: Date
    var ended: Date?
    var stats = DNSProxyStats()
    var window = MinuteWindow()
    /// Phase 6 Batch A: this activation's histograms, answer classes, RCODEs and EDE codes.
    var traffic = TrafficDetail()
    init(generation: Int, name: String) { self.generation = generation; self.name = name; started = Date(); stats.since = started; stats.upstream = name }
}

/// A finished or current activation, for the status report and diagnostics.
public struct ResolverEra: Codable, Sendable, Equatable {
    public var generation: Int
    public var name: String
    public var started: Date
    public var ended: Date?
    public var stats: DNSProxyStats
    /// Phase 6 Batch A (nil from an older extension).
    public var traffic: TrafficSummary? = nil
}

struct QueryTicket: Sendable {
    let era: EraRef; let seq: Int
    /// Phase 6 Batch C: set for a diagnostic lookup, whose outcome is observed here and never counted (`StatsCounter` skips the ticket).
    /// Batch D: also set for an app's query while query inspection runs; that trace is not `diagnostic`, so the query counts as usual.
    var trace: LookupTrace? = nil
}

final class StatsCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var s = DNSProxyStats()                 // the session: since the proxy started (or since filtering was switched on)
    private var sessionWindow = MinuteWindow()
    private var sessionTraffic = TrafficDetail()
    private var current = EraRef(generation: 0, name: "")
    private var history: [EraRef] = []              // finished activations, oldest first, at most `maxHistory`
    static let maxHistory = 8
    private var nextGeneration = 1

    private var resetSeq = 0
    /// The resolver activation a query started under, and the statistics-reset count at that moment.
    func ticket(_ era: EraRef, trace: LookupTrace? = nil) -> QueryTicket { lock.lock(); defer { lock.unlock() }; return QueryTicket(era: era, seq: resetSeq, trace: trace) }

    /// Applies `f` to the session and to the ticket's era (the current one when there is no ticket). A query that began before a
    /// statistics reset is not counted afterwards: its start was wiped, so counting its end would put failures above totals.
    func bump(_ t: QueryTicket? = nil, _ f: (inout DNSProxyStats) -> Void) {
        lock.lock()
        if let t, t.seq != resetSeq || t.trace?.diagnostic == true { lock.unlock(); return }
        let era: EraRef? = t?.era
        let before = s
        f(&s)
        let o = Self.resolverOutcomes(from: before, to: s)
        sessionWindow.add(total: o.total, failed: o.failed, resolverErrors: o.resolverErrors)
        let e = era ?? current
        let ebefore = e.stats
        f(&e.stats)
        let eo = Self.resolverOutcomes(from: ebefore, to: e.stats)
        e.window.add(total: eo.total, failed: eo.failed, resolverErrors: eo.resolverErrors)
        lock.unlock()
    }
    /// Phase 6 Batch A: `bump` and the traffic numbers in one critical section (an answer's outcome and its latency, class and RCODE).
    /// The traffic numbers are changed in place: no array is copied per lookup.
    func bump(_ t: QueryTicket?, _ f: (inout DNSProxyStats) -> Void, traffic g: (inout TrafficDetail) -> Void) {
        lock.lock()
        if let t, t.seq != resetSeq || t.trace?.diagnostic == true { lock.unlock(); return }
        let before = s
        f(&s)
        let o = Self.resolverOutcomes(from: before, to: s)
        sessionWindow.add(total: o.total, failed: o.failed, resolverErrors: o.resolverErrors)
        let e = t?.era ?? current
        let ebefore = e.stats
        f(&e.stats)
        let eo = Self.resolverOutcomes(from: ebefore, to: e.stats)
        e.window.add(total: eo.total, failed: eo.failed, resolverErrors: eo.resolverErrors)
        g(&sessionTraffic); g(&e.traffic)
        lock.unlock()
    }
    /// Phase 6 Batch A: the traffic numbers alone (an exchange's latency and EDE codes, a cache miss), under the same rules: the
    /// ticket's activation, and nothing from a lookup that began before a Reset.
    func traffic(_ t: QueryTicket?, _ g: (inout TrafficDetail) -> Void) {
        lock.lock(); defer { lock.unlock() }
        if let t, t.seq != resetSeq || t.trace?.diagnostic == true { return }
        g(&sessionTraffic)
        g(&(t?.era ?? current).traffic)
    }
    func sessionTrafficSummary() -> TrafficSummary { lock.lock(); defer { lock.unlock() }; return sessionTraffic.summary }
    /// What a change in the counters means for the recent-failure rate. The denominator is the lookups that depended on the resolver
    /// (answered by it, or failed), counted when they finish: answers served from the cache or by a local rule say nothing about its
    /// health. `failed` is what the transport could not complete; a SERVFAIL or REFUSED the resolver itself returned is a sound
    /// reply over a working connection, so it is counted apart in `resolverErrors` (resolution health), never in `failed`
    /// (transport health). Both are part of the denominator.
    static func resolverOutcomes(from a: DNSProxyStats, to b: DNSProxyStats) -> (total: UInt64, failed: UInt64, resolverErrors: UInt64) {
        let failed = b.failed &- a.failed
        let resolverErrors = (b.upstreamServfail &- a.upstreamServfail) &+ (b.upstreamRefused &- a.upstreamRefused)
        let answered = (b.allowed &- a.allowed) &- (b.cached &- a.cached)
        return (answered &+ failed &+ resolverErrors, failed, resolverErrors)
    }
    func currentEra() -> EraRef { lock.lock(); defer { lock.unlock() }; return current }

    /// Closes the current activation (kept in the history) and opens a new one named `name`.
    @discardableResult func startEra(name: String) -> EraRef {
        lock.lock(); defer { lock.unlock() }
        if !current.name.isEmpty || current.stats.total > 0 {
            current.ended = Date()
            history.append(current)
            if history.count > Self.maxHistory { history.removeFirst(history.count - Self.maxHistory) }
        }
        let e = EraRef(generation: nextGeneration, name: name)
        nextGeneration += 1
        // Settings that describe the proxy rather than the resolver carry over.
        e.stats.filterRules = s.filterRules; e.stats.filterBuilt = s.filterBuilt; e.stats.filteringEnabled = s.filteringEnabled
        current = e
        return e
    }

    func snapshot() -> DNSProxyStats {
        lock.lock(); defer { lock.unlock() }
        var out = s
        let w = sessionWindow.sums
        out.recentTotal = w.total; out.recentFailed = w.failed; out.recentResolverErrors = w.resolverErrors
        return out
    }
    private func view(_ e: EraRef) -> ResolverEra {
        var st = e.stats
        let w = e.window.sums
        st.recentTotal = w.total; st.recentFailed = w.failed; st.recentResolverErrors = w.resolverErrors
        return ResolverEra(generation: e.generation, name: e.name, started: e.started, ended: e.ended, stats: st, traffic: e.traffic.summary)
    }
    func currentEraView() -> ResolverEra { lock.lock(); defer { lock.unlock() }; return view(current) }
    func historyViews() -> [ResolverEra] { lock.lock(); defer { lock.unlock() }; return history.map(view) }

    func reset() {
        lock.lock()
        resetSeq += 1
        let keep = s; s = DNSProxyStats(); s.filterRules = keep.filterRules; s.filterBuilt = keep.filterBuilt
        s.filteringEnabled = keep.filteringEnabled; s.upstream = keep.upstream; sessionWindow = MinuteWindow(); sessionTraffic = TrafficDetail()
        let c = current
        c.stats = DNSProxyStats(); c.stats.since = Date(); c.stats.upstream = c.name
        c.stats.filterRules = keep.filterRules; c.stats.filterBuilt = keep.filterBuilt; c.stats.filteringEnabled = keep.filteringEnabled
        c.window = MinuteWindow(); c.traffic = TrafficDetail()
        lock.unlock()
    }
}

import Foundation

// Phase 6 Batch A: aggregate traffic numbers. Fixed-size counters and histograms only: no names, no per-query records, nothing written
// to disk, nothing sent anywhere. They live with the existing counters (`StatsCounter`), per resolver activation and for the session,
// and reset with them (Reset, filtering switched on, an extension restart).

/// What a resolver said about a reply besides its records, gathered without allocating: the Extended DNS Error codes it carried
/// (RFC 8914). Several EDE options in one reply are all read; a code is counted once per reply.
struct ResolverSignals: Sendable, Equatable {
    /// Bit n set: the reply carried EDE INFO-CODE n (0...63).
    var edeMask: UInt64 = 0
    /// EDE options with a code of 64 or more (unassigned today), or too short to hold a code.
    var edeOther: UInt8 = 0
    var hasEDE: Bool { edeMask != 0 || edeOther != 0 }
    /// RFC 8914 §4.16–4.18 Blocked, Censored, Filtered, and IANA code 35 Blocked by Upstream DNS Server (a forwarder passing on its
    /// resolver's block): the resolver says it withheld the answer because of a block list or policy.
    static let filteringCodes: UInt64 = 1 << 15 | 1 << 16 | 1 << 17 | 1 << 35
    var saysFiltered: Bool { edeMask & Self.filteringCodes != 0 }
    /// RFC 8914 §4.19: Prohibited. The resolver refuses this client (an access control), which says nothing about the name.
    var saysProhibited: Bool { edeMask & (1 << 18) != 0 }

    mutating func formUnion(_ o: ResolverSignals) { edeMask |= o.edeMask; edeOther = edeOther &+ o.edeOther }

    /// Reads every EDE option of the reply's OPT record. The option's EXTRA-TEXT is never read: it is the resolver's free text and can
    /// contain names.
    static func of(_ r: [UInt8], _ rp: DNSWire.Parsed) -> ResolverSignals {
        var s = ResolverSignals()
        guard rp.ednsPresent, let opt = rp.records.last(where: { $0.type == 41 }) else { return s }
        var i = opt.rdataOffset
        let end = min(r.count, opt.rdataOffset + opt.rdataLength)
        while i + 4 <= end {
            let code = UInt16(r[i]) << 8 | UInt16(r[i + 1]), len = Int(r[i + 2]) << 8 | Int(r[i + 3])
            let data = i + 4
            guard data + len <= end else { break }
            if code == 15 {
                if len >= 2 {
                    let info = Int(r[data]) << 8 | Int(r[data + 1])
                    if info < 64 { s.edeMask |= 1 << UInt64(info) } else { s.edeOther = s.edeOther &+ 1 }
                } else { s.edeOther = s.edeOther &+ 1 }
            }
            i = data + len
        }
        return s
    }
}

/// Filled by the transport while it handles one exchange: the transport removes the OPT record it added to a query that had none
/// (`QueryPadding.restore`), and with it the resolver's EDE options, so it notes their codes here first. Written by the exchange's own
/// task (transports send one try at a time) and read by the same exchange after the transport returns, so no lock is needed.
final class ExchangeNotes: @unchecked Sendable {
    var signals = ResolverSignals()
}

/// Upstream, cached and total lookup times, in a fixed histogram: slot 0 holds under 16 µs; above that each doubling of time is
/// split into four slots (about 19 % wide), up to about 16 s in slot 80, which also holds anything longer. Percentiles read from it
/// are estimates: the upper edge of the slot the percentile falls in, never more than the longest time seen.
struct LatencyHistogram: Sendable {
    static let slots = 81
    var buckets = [UInt64](repeating: 0, count: LatencyHistogram.slots)
    var count: UInt64 = 0
    var maxMicros: UInt64 = 0

    static func slot(micros us: UInt64) -> Int {
        guard us >= 16 else { return 0 }
        let l = 63 - us.leadingZeroBitCount                     // floor(log2(us)), at least 4
        let sub = Int((us >> UInt64(l - 2)) & 3)
        return min(slots - 1, 1 + (l - 4) * 4 + sub)
    }
    /// The first time (µs) that no longer belongs to slot `i`.
    static func upperBound(slot i: Int) -> UInt64 {
        guard i > 0 else { return 16 }
        let l = UInt64((i - 1) / 4 + 4), sub = UInt64((i - 1) % 4)
        return (1 << l) + (sub + 1) << (l - 2)
    }
    mutating func add(_ d: Duration) {
        let c = d.components
        let us: UInt64 = d <= .zero ? 0 : UInt64(clamping: c.seconds) &* 1_000_000 &+ UInt64(clamping: c.attoseconds / 1_000_000_000_000)
        buckets[Self.slot(micros: us)] &+= 1
        count &+= 1
        if us > maxMicros { maxMicros = us }
    }
    /// The estimate for percentile `p` (0 < p ≤ 1), in µs; nil with no samples.
    func percentile(_ p: Double) -> UInt64? {
        guard count > 0 else { return nil }
        let target = max(1, UInt64((Double(count) * p).rounded(.up)))
        var seen: UInt64 = 0
        for i in 0..<Self.slots {
            seen &+= buckets[i]
            if seen >= target { return i == Self.slots - 1 ? maxMicros : min(Self.upperBound(slot: i), maxMicros) }
        }
        return maxMicros
    }
    var summary: TrafficSummary.Latency {
        TrafficSummary.Latency(count: count, p50Micros: percentile(0.5), p95Micros: percentile(0.95), maxMicros: count > 0 ? maxMicros : nil)
    }
}

/// The answer classes of replies that came from a resolver (fresh or from the cache) and reached the app. Mutually exclusive.
enum AnswerClass {
    /// `providerFiltered`: the resolver said so (EDE Blocked, Censored, Filtered, Blocked by Upstream DNS Server). `prohibited`: EDE Prohibited, the resolver refusing
    /// this client, kept apart from filtering. `suspectedBlocked`: every address is 0.0.0.0 or ::, the form many filtering resolvers use
    /// without saying so; a heuristic, never reported as a confirmed block.
    case positive, nodata, nxdomain, providerFiltered, prohibited, suspectedBlocked
    /// nil for a reply that is not an answer (SERVFAIL, REFUSED, NOTIMP and so on: counted by RCODE only, and its EDE codes by code).
    /// Never taken from NXDOMAIN alone, which is an ordinary answer.
    static func of(_ r: [UInt8], _ rp: DNSWire.Parsed, signals: ResolverSignals) -> AnswerClass? {
        let rc = rp.fullRcode
        guard rc == 0 || rc == 3 else { return nil }
        if signals.saysFiltered { return .providerFiltered }
        if signals.saysProhibited { return .prohibited }
        if rc == 3 { return .nxdomain }
        var addresses = 0, unspecified = 0, ofType = false
        for rec in rp.records where rec.section == 0 {
            if rec.type == rp.qtype || rp.qtype == 255 { ofType = true }
            if rec.type == 1, rec.rdataLength == 4 {
                addresses += 1
                if r[rec.rdataOffset..<rec.rdataOffset + 4].allSatisfy({ $0 == 0 }) { unspecified += 1 }
            } else if rec.type == 28, rec.rdataLength == 16 {
                addresses += 1
                if r[rec.rdataOffset..<rec.rdataOffset + 16].allSatisfy({ $0 == 0 }) { unspecified += 1 }
            }
        }
        if addresses > 0, unspecified == addresses { return .suspectedBlocked }
        return ofType ? .positive : .nodata          // NOERROR with nothing of the type asked (RFC 2308 §2.2), a CNAME chain included
    }
}

/// The numbers kept per scope (one resolver activation, or the session). Mutated in place under `StatsCounter`'s lock; arrays are
/// never copied while counting.
struct TrafficDetail: Sendable {
    static let rcodeSlots = 24                                      // 0...23 (BADVERS 16, BADCOOKIE 23); above: "other"
    static let edeSlots = 64
    var upstream = LatencyHistogram()       // one per exchange with a resolver that returned a usable reply
    var exchanges: UInt64 = 0               // queries actually sent to a resolver (answered, failed or timed out)
    var sharedLookups: UInt64 = 0           // lookups answered by another lookup's exchange (the same question in flight)
    var cached = LatencyHistogram()         // lookups answered from the cache, from arrival to the answer
    var total = LatencyHistogram()          // every lookup answered with a resolver's data (fresh or cached), arrival to answer
    var positive: UInt64 = 0, nodata: UInt64 = 0, nxdomain: UInt64 = 0
    var providerFiltered: UInt64 = 0, prohibited: UInt64 = 0, suspectedBlocked: UInt64 = 0
    var rcodes = [UInt64](repeating: 0, count: TrafficDetail.rcodeSlots + 1)
    var ede = [UInt64](repeating: 0, count: TrafficDetail.edeSlots + 1)
    var edeReplies: UInt64 = 0
    var cacheMisses: UInt64 = 0

    /// A resolver's reply (fresh or cached) delivered to the app.
    /// `answer` and `rcode` are read from the reply as the resolver sent it (or as the cache holds it), before anything here changes
    /// its bytes.
    mutating func delivered(_ answer: AnswerClass?, rcode rc: Int, elapsed: Duration, fromCache: Bool) {
        total.add(elapsed)
        if fromCache { cached.add(elapsed) }
        rcodes[rc >= 0 && rc < Self.rcodeSlots ? rc : Self.rcodeSlots] &+= 1
        switch answer {
        case .positive: positive &+= 1
        case .nodata: nodata &+= 1
        case .nxdomain: nxdomain &+= 1
        case .providerFiltered: providerFiltered &+= 1
        case .prohibited: prohibited &+= 1
        case .suspectedBlocked: suspectedBlocked &+= 1
        case nil: break
        }
    }
    /// One exchange with a resolver that returned a usable reply: its time, and the EDE codes it carried (counted once per reply).
    /// An exchange that failed counts only in `exchanges`.
    mutating func exchanged(_ elapsed: Duration, signals: ResolverSignals) {
        exchanges &+= 1
        upstream.add(elapsed)
        guard signals.hasEDE else { return }
        edeReplies &+= 1
        var m = signals.edeMask
        while m != 0 { let b = m.trailingZeroBitCount; ede[b] &+= 1; m &= m - 1 }
        if signals.edeOther > 0 { ede[Self.edeSlots] &+= UInt64(signals.edeOther) }
    }

    var summary: TrafficSummary {
        var rc: [String: UInt64] = [:], e: [String: UInt64] = [:]
        for (i, n) in rcodes.enumerated() where n > 0 { rc[i == Self.rcodeSlots ? "other" : String(i)] = n }
        for (i, n) in ede.enumerated() where n > 0 { e[i == Self.edeSlots ? "other" : String(i)] = n }
        return TrafficSummary(upstream: upstream.summary, cached: cached.summary, total: total.summary, exchanges: exchanges, sharedLookups: sharedLookups,
                              positive: positive, nodata: nodata, nxdomain: nxdomain, providerFiltered: providerFiltered, prohibited: prohibited,
                              suspectedBlocked: suspectedBlocked, rcodes: rc, ede: e, edeReplies: edeReplies, cacheMisses: cacheMisses)
    }
}

/// Phase 6 Batch A: what the status report carries for one scope. Counts, RCODE and EDE numbers, and latency estimates; no names and
/// no resolver-supplied text.
public struct TrafficSummary: Codable, Equatable, Sendable {
    public struct Latency: Codable, Equatable, Sendable {
        public var count: UInt64
        /// Estimates read from the histogram (`LatencyHistogram`): the upper edge of the slot the percentile falls in, in µs.
        public var p50Micros: UInt64?
        public var p95Micros: UInt64?
        public var maxMicros: UInt64?
        /// Too few samples for the estimate to mean much: the median needs 10, the 95th percentile 40.
        public static let minimumForMedian: UInt64 = 10, minimumForP95: UInt64 = 40
        public var medianIfMeaningful: UInt64? { count >= Self.minimumForMedian ? p50Micros : nil }
        public var p95IfMeaningful: UInt64? { count >= Self.minimumForP95 ? p95Micros : nil }
        public init(count: UInt64, p50Micros: UInt64?, p95Micros: UInt64?, maxMicros: UInt64?) {
            self.count = count; self.p50Micros = p50Micros; self.p95Micros = p95Micros; self.maxMicros = maxMicros
        }
    }
    /// Resolver exchanges, not client lookups: one per exchange that returned a usable reply (a reply shared by several waiting lookups
    /// is one exchange), timed from the send.
    public var upstream: Latency
    /// Client lookups: those answered from the cache, and all lookups answered with a resolver's data (fresh or cached), arrival to answer.
    public var cached: Latency
    public var total: Latency
    /// Queries actually sent to a resolver (answered, failed or timed out), and lookups that waited on another lookup's exchange for
    /// the same question instead of sending their own.
    public var exchanges: UInt64
    public var sharedLookups: UInt64
    /// Client lookups answered with a resolver's data (fresh or cached), by class (mutually exclusive). NXDOMAIN and NODATA are
    /// answers, not failures.
    public var positive: UInt64, nodata: UInt64, nxdomain: UInt64
    /// The resolver said it withheld the answer (EDE Blocked, Censored, Filtered or Blocked by Upstream DNS Server). Distinct from local blocking, which this app did.
    public var providerFiltered: UInt64
    /// The resolver refused this client (EDE Prohibited, an access control), kept apart from filtering.
    public var prohibited: UInt64
    /// Every address in the answer was 0.0.0.0 or ::, as many filtering resolvers answer without saying so. A heuristic: suspected,
    /// not confirmed.
    public var suspectedBlocked: UInt64
    /// Client lookups answered with a resolver's reply (fresh or cached), by RCODE (extended RCODEs included): keys "0"..."23" and "other".
    public var rcodes: [String: UInt64]
    /// Extended DNS Error codes, counted once per fresh resolver reply (a cached answer is not counted again): keys "0"..."63" and
    /// "other". Codes only, never the text.
    public var ede: [String: UInt64]
    public var edeReplies: UInt64
    /// Lookups that could have been answered from the cache and were not. With the existing `cached` count: the hit ratio.
    public var cacheMisses: UInt64
    public init(upstream: Latency, cached: Latency, total: Latency, exchanges: UInt64 = 0, sharedLookups: UInt64 = 0, positive: UInt64 = 0,
                nodata: UInt64 = 0, nxdomain: UInt64 = 0, providerFiltered: UInt64 = 0, prohibited: UInt64 = 0, suspectedBlocked: UInt64 = 0,
                rcodes: [String: UInt64] = [:], ede: [String: UInt64] = [:], edeReplies: UInt64 = 0, cacheMisses: UInt64 = 0) {
        self.upstream = upstream; self.cached = cached; self.total = total; self.exchanges = exchanges; self.sharedLookups = sharedLookups
        self.positive = positive; self.nodata = nodata; self.nxdomain = nxdomain; self.providerFiltered = providerFiltered
        self.prohibited = prohibited; self.suspectedBlocked = suspectedBlocked; self.rcodes = rcodes; self.ede = ede
        self.edeReplies = edeReplies; self.cacheMisses = cacheMisses
    }
}

/// Phase 6 Batch A: the cache as a whole (shared by the resolver and every route; emptied when the resolver changes).
public struct CacheSummary: Codable, Equatable, Sendable {
    public var entries: Int
    public var capacity: Int
    /// Since the extension started: answers stored, entries removed to make room (least recently used), and entries removed
    /// because they had expired.
    public var stored: UInt64
    public var evicted: UInt64
    public var expired: UInt64
    /// Phase 6 Batch B: whether answers are being cached under the policy in force (nil from an older extension).
    public var enabled: Bool? = nil
    public init(entries: Int, capacity: Int, stored: UInt64, evicted: UInt64, expired: UInt64) {
        self.entries = entries; self.capacity = capacity; self.stored = stored; self.evicted = evicted; self.expired = expired
    }
}

extension FailureCause {
    /// Phase 6: true for a cause that says the transport or the resolver's connection failed (timeouts included), false for a decision
    /// made here (cancelled, paced, overloaded, routing changed, no resolver, unsupported opcode, an alias loop) or a resolver's
    /// own failure to answer an alias target.
    public static func isTransport(_ cause: String) -> Bool {
        switch cause {
        case unsupportedOpcode, noResolver, overloaded, paced, routeChanged, routingChanged, cancelled, aliasLoop, aliasTargetFailed: return false
        default: return true
        }
    }
    public static let timeout = "resolver timeout"
}

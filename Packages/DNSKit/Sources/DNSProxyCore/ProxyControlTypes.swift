import DNSCore
import DNSFilterCore
import Foundation

/// Wire types for the app ⇄ extension control channel. Version 2 adds the handshake, generation-checked resolver
/// replacement and the status report; a peer that speaks another version is refused with an explicit error.
public enum ProxyControl {
    public static let protocolVersion = 7          // 5: the rule tester (`inspect`), Phase 1; 6: domain routes in the policy, `verifyRoute` (Phase 4); 7: the lookup tool (`lookup`, `cancelLookup`) and query inspection (`inspection`), Phase 6
    /// The reply to an `applyPolicy` older than the policy in force. The app recognises it by this text, then raises its version and tries again.
    public static let stalePolicyReply = PolicyPublisher.staleReply
    /// The reply to a settings-only or filter-only change when the saved copy of the policy in force is damaged (A45-03): nothing
    /// changed, and the app sends the whole policy instead.
    public static let fullPolicyRequiredReply = PolicyPublisher.fullPolicyRequiredReply
}

/// The extension's answer to the handshake.
public struct ProxyHello: Codable, Equatable, Sendable {
    public var protocolVersion: Int
    public var extensionBuild: String
    public var processID: Int32
    public var generation: UInt64
    public init(protocolVersion: Int = ProxyControl.protocolVersion, extensionBuild: String, processID: Int32, generation: UInt64) {
        self.protocolVersion = protocolVersion; self.extensionBuild = extensionBuild; self.processID = processID; self.generation = generation
    }
}

/// What the extension is actually using right now (as opposed to what the app asked for).
public struct AppliedUpstream: Codable, Equatable, Sendable {
    public var generation: UInt64
    public var displayName: String
    public var serverName: String
    public var protocolName: String
    /// What the verification query proved, in words (for example "HTTP/3 over QUIC, ALPN h3"). Each client speaks exactly one
    /// protocol and never downgrades, so a successful verified query through it proves that protocol.
    public var negotiated: String
    /// ODoH only: the relay and the target the queries are routed through.
    public var relay: String?
    public var target: String?
    public var verifiedAt: Date
    /// True when an opt-in encrypted fallback is configured (disclosed; never plaintext).
    public var hasFallback: Bool
    /// `DNSProxyConfiguration.identity` of what was verified (nil from an extension build that predates it).
    public var configID: String?
    public init(generation: UInt64, displayName: String, serverName: String, protocolName: String, negotiated: String,
                relay: String? = nil, target: String? = nil, verifiedAt: Date, hasFallback: Bool, configID: String? = nil) {
        self.configID = configID
        self.generation = generation; self.displayName = displayName; self.serverName = serverName; self.protocolName = protocolName
        self.negotiated = negotiated; self.relay = relay; self.target = target; self.verifiedAt = verifiedAt; self.hasFallback = hasFallback
    }
}

/// The acknowledgement for one `switchUpstream` request. `requestGeneration` echoes the request so a late or stale
/// acknowledgement can be recognised and ignored.
public struct UpstreamSwitchAck: Codable, Equatable, Sendable {
    public enum Outcome: String, Codable, Sendable {
        case applied          // the new resolver is verified and now serves queries
        case rejectedStale    // an equal or newer generation was already applied
        case rejectedBusy     // another switch is still being verified
        case rejectedPolicy   // the strict encrypted-only policy refuses this resolver
        case failedVerification   // the new resolver could not be reached over its encrypted transport; nothing changed
        case interrupted          // the proxy was stopped or restarted while this was being verified: no verdict on the resolver; nothing changed
    }
    public var requestGeneration: UInt64
    public var outcome: Outcome
    public var detail: String
    /// The resolver serving queries after this call (the new one when applied, otherwise the previous one, if any).
    public var current: AppliedUpstream?
    /// For failedVerification: a stable label for why (see FailureCause), so the app can give advice that fits the failure.
    public var cause: String? = nil
    /// The extension's diagnostic operation ID for this request, so the app can tie its own log lines to the extension's.
    public var operation: String? = nil
    /// For an applied change: whether the extension saved the resolver so it survives a restart (nil from an older extension).
    /// false means it is serving now but would come back with the previous resolver after a restart.
    public var persisted: Bool? = nil
    public init(requestGeneration: UInt64, outcome: Outcome, detail: String, current: AppliedUpstream?) {
        self.requestGeneration = requestGeneration; self.outcome = outcome; self.detail = detail; self.current = current
    }
    public var isApplied: Bool { outcome == .applied }
}

/// Aggregate lookup outcomes, with the cause of every locally generated SERVFAIL.
public struct QueryOutcomes: Codable, Equatable, Sendable {
    public var total: UInt64, failed: UInt64, failedInWarmup: UInt64, upstreamServfail: UInt64
    public var failedBy: [String: UInt64]
    /// The last minute (the numbers above are cumulative). nil from an older extension. `recentFailed` counts transport
    /// failures only; `recentResolverErrors` counts SERVFAIL and REFUSED answers the resolver returned (nil from an extension that
    /// counted them inside `recentFailed`).
    public var recentTotal: UInt64? = nil, recentFailed: UInt64? = nil, recentResolverErrors: UInt64? = nil
    /// Which resolver activation these numbers belong to (nil: the whole session, or an older extension). Counters are per
    /// activation: a switch to another resolver or profile starts a new set, so a previous resolver's failures are never
    /// attributed to the one now serving. The previous sets stay available in `ProxyStatusReport.history`.
    public var resolver: String? = nil
    public var generation: Int? = nil
    /// Phase 6 Batch B: when these counts started: the activation's start, the session's (the extension's start, or filtering being
    /// switched on), or the last Reset. Nil from an older extension.
    public var since: Date? = nil
    /// Answered by a local filter rule (not a resolver failure and not sent anywhere) and answered from the cache.
    public var blocked: UInt64? = nil, cached: UInt64? = nil
    /// Phase 6 Batch B: answered with a resolver's data (fresh or cached), and answered here (rewrites, local answers, FORMERR).
    public var allowed: UInt64? = nil, rewritten: UInt64? = nil
    /// REFUSED answers the resolver returned (nil from an older extension, which counted them as allowed).
    public var upstreamRefused: UInt64? = nil
    /// Transport attempts that failed but were recovered, connections opened, and any pacing; separate from final failures.
    public var transport: TransportTelemetry.Snapshot? = nil
    /// Phase 6 Batch A: latency estimates, answer classes, RCODEs, EDE codes and cache misses for the same scope (nil from an older
    /// extension).
    public var traffic: TrafficSummary? = nil
    public init(_ s: DNSProxyStats, transport: TransportTelemetry.Snapshot? = nil) {
        total = s.total; failed = s.failed; failedInWarmup = s.failedInWarmup; upstreamServfail = s.upstreamServfail; failedBy = s.failedBy
        recentTotal = s.recentTotal; recentFailed = s.recentFailed; recentResolverErrors = s.recentResolverErrors; self.transport = transport
        blocked = s.blocked; cached = s.cached; upstreamRefused = s.upstreamRefused
        allowed = s.allowed; rewritten = s.rewritten; since = s.since
    }
    public init(era e: ResolverEra, transport: TransportTelemetry.Snapshot? = nil) {
        self.init(e.stats, transport: transport)
        resolver = e.name; generation = e.generation; traffic = e.traffic    // `since`: the counts' own start (a Reset moves it)
    }
    /// Transport health: share of the last minute's resolver lookups that the transport could not complete (timeout, connection,
    /// invalid reply), 0 when there were too few to say. The resolver's own SERVFAIL/REFUSED answers are resolution health, below.
    public var recentFailureRate: Double {
        guard let t = recentTotal, let f = recentFailed, t >= Self.minSamples else { return 0 }
        return Double(f) / Double(t)
    }
    /// Degraded is declared at 20 % of at least 20 lookups and only lifted below 10 % (or when traffic stops), so one status
    /// refresh cannot flip it back and forth.
    public static let minSamples: UInt64 = 20, enterRate = 0.20, exitRate = 0.10
    public func recentlyDegraded(previously: Bool) -> Bool {
        let r = recentFailureRate
        return previously ? r >= Self.exitRate : r >= Self.enterRate
    }
    /// "4 of 31 lookups failed in the last minute".
    public var recentSummary: String? {
        guard let t = recentTotal, let f = recentFailed, t >= Self.minSamples, f > 0 else { return nil }
        return "\(f) of \(t) lookups failed in the last minute"
    }

    /// Resolution health, kept apart from transport health: the share of the last minute's resolver lookups that the resolver
    /// answered with SERVFAIL or REFUSED over a working connection. Some of those are normal (a broken domain, a resolver policy),
    /// so only a widespread share counts: Degraded at half of at least 20 lookups, lifted below a quarter (or when traffic stops).
    /// A REFUSED is never taken to mean intentional blocking.
    public static let resolutionEnterRate = 0.50, resolutionExitRate = 0.25
    public var recentResolutionErrorRate: Double {
        guard let t = recentTotal, let e = recentResolverErrors, t >= Self.minSamples else { return 0 }
        return Double(e) / Double(t)
    }
    public func recentlyResolutionDegraded(previously: Bool) -> Bool {
        let r = recentResolutionErrorRate
        return previously ? r >= Self.resolutionExitRate : r >= Self.resolutionEnterRate
    }
    /// "14 of 24 lookups in the last minute were answered with SERVFAIL or REFUSED by the resolver".
    public var recentResolutionSummary: String? {
        guard let t = recentTotal, let e = recentResolverErrors, t >= Self.minSamples, e > 0 else { return nil }
        return "\(e) of \(t) lookups in the last minute were answered with SERVFAIL or REFUSED by the resolver"
    }
    /// "12 transport tries failed and were recovered; resolver limiting to 60 queries/s" (nil when there is nothing to say).
    public var transportSummary: String? {
        guard let t = transport else { return nil }
        var parts: [String] = []
        if t.recovered > 0 { parts.append("\(t.recovered) lookups recovered after a failed try") }
        if let n = t.answeredBySecondStream, n > 0 { parts.append("\(n) lookups answered on a second stream after the first went unanswered") }
        if let r = t.pacedRatePerSecond { parts.append("pacing to about \(Int(r)) lookups/s after the resolver closed connections") }
        // P3-06: per-address results of the latest connection, shown only when an address failed (family and position, no address).
        if let a = t.lastConnection, a.contains(where: { !["connected", "cancelled", "not tried"].contains($0.outcome) }) {
            parts.append("last connection: " + a.filter { $0.outcome != "not tried" }.map(\.summary).joined(separator: ", "))
        }
        return parts.isEmpty ? nil : parts.joined(separator: "; ")
    }
    /// Phase 6: local failures that were the transport's or the connection's (timeouts included), apart from decisions made here.
    public var transportFailures: UInt64 { failedBy.reduce(0) { $0 + (FailureCause.isTransport($1.key) ? $1.value : 0) } }
    public var timeouts: UInt64 { failedBy[FailureCause.timeout] ?? 0 }
    /// Phase 6: the share of cacheable lookups answered from the cache (nil before any, or from an older extension).
    public var cacheHitRatio: Double? {
        guard let hits = cached, let misses = traffic?.cacheMisses, hits + misses > 0 else { return nil }
        return Double(hits) / Double(hits + misses)
    }
    /// "11 failed · 9 resolver timeout, 2 connection closed" (nil when nothing failed).
    public var summary: String? {
        let refused = upstreamRefused ?? 0
        let all = failed + upstreamServfail + refused
        guard all > 0 else { return nil }
        var causes = failedBy.sorted { $0.value > $1.value }.map { "\($0.value) \($0.key)" }
        if refused > 0 { causes.append("\(refused) refused by the resolver") }
        if upstreamServfail > 0 { causes.append("\(upstreamServfail) SERVFAIL from the resolver") }
        return "\(all) of \(total) failed (\(causes.joined(separator: ", ")))" + (failedInWarmup > 0 ? ", \(failedInWarmup) in the first seconds after a resolver change" : "")
    }
}

/// A resolver activation that has ended, with what happened while it was serving.
public struct ResolverEraOutcomes: Codable, Equatable, Sendable {
    public var name: String
    public var generation: Int
    public var started: Date
    public var ended: Date?
    public var outcomes: QueryOutcomes
    public init(_ e: ResolverEra) { name = e.name; generation = e.generation; started = e.started; ended = e.ended; outcomes = QueryOutcomes(era: e) }
}

/// Where a resolver change is, while the proxy works on it (nil when none is in progress).
public struct SwitchProgress: Codable, Equatable, Sendable {
    public var generation: UInt64
    public var phase: String          // "connecting" or "verifying"
    public var since: Date
    public init(generation: UInt64, phase: String, since: Date) { self.generation = generation; self.phase = phase; self.since = since }
}

/// A point-in-time report from the extension. Everything here is something the extension observed itself.
/// D36-08: what the extension knows about the resolver since the network path last changed. After a change, the resolver is
/// verified again on the new route (one encrypted query over its own transport); until that succeeds the earlier verification no
/// longer describes the current route. A path change alone proves nothing about where traffic goes.
public struct RouteCheck: Codable, Equatable, Sendable {
    public var changedAt: Date
    /// When the resolver answered a verification query after the change (nil: not yet, or it failed).
    public var verifiedAt: Date?
    /// Why the verification after the change failed, in words (nil while it is still running or after it succeeded).
    public var failure: String?
    /// P3-01: true when a real lookup the chosen resolver answered on the new route did the verifying (nil: the check did, or an
    /// older extension).
    public var verifiedByLookup: Bool? = nil
    public init(changedAt: Date, verifiedAt: Date? = nil, failure: String? = nil) { self.changedAt = changedAt; self.verifiedAt = verifiedAt; self.failure = failure }
}

/// P4-R09, P4-R11: what the queries sent through one route resolver showed since it was put in use (the extension started, or its
/// settings changed). Counts and clock readings only, never a name. A reply the resolver sent (even SERVFAIL or REFUSED) is an
/// answered exchange; a connection or transport failure, a timeout or an invalid reply is a failure. A query that never left
/// (withdrawn after a route change, cancelled, or refused for lack of capacity) is neither.
///
/// As for the main resolver (Phase 3, P3-A02 and P3-A08), an exchange counts for the network it was sent on: `current` and
/// `consecutiveFailures` hold only exchanges sent on the network in use now, and a late reply from an earlier network never replaces
/// what a later network showed. Order is the order the extension observed them in, never a time comparison; times are continuous-clock
/// readings of `bootSession` (they count sleep and do not move when the wall clock is changed).
public struct RouteResolverHealth: Codable, Equatable, Sendable {
    public struct Observation: Codable, Equatable, Sendable {
        public var answered: Bool
        /// The continuous clock, in nanoseconds, when the reply or the failure was observed.
        public var continuous: UInt64
        public init(answered: Bool, continuous: UInt64) { self.answered = answered; self.continuous = continuous }
    }
    /// The latest exchange sent on the current network; nil when none has been since the network changed (or ever).
    public var current: Observation?
    /// Exchanges sent on the current network that failed in a row, up to the latest.
    public var consecutiveFailures: Int
    /// The latest exchange observed from the most recent network that had one: the same as `current` when that is the current network,
    /// otherwise what was last seen on an earlier network (never confirmation for this one).
    public var lastObserved: Observation?
    public var answered: UInt64
    public var failed: UInt64
    public var bootSession: String?
    public init(current: Observation? = nil, consecutiveFailures: Int = 0, lastObserved: Observation? = nil, answered: UInt64 = 0,
                failed: UInt64 = 0, bootSession: String? = nil) {
        self.current = current; self.consecutiveFailures = consecutiveFailures; self.lastObserved = lastObserved
        self.answered = answered; self.failed = failed; self.bootSession = bootSession
    }
}

public struct ProxyStatusReport: Codable, Equatable, Sendable {
    public var hello: ProxyHello
    public var applied: AppliedUpstream?
    public var lastUpstreamSuccess: Date?
    public var lastUpstreamFailure: Date?
    public var consecutiveFailures: Int
    public var filteringEnabled: Bool
    public var filterRules: Int
    /// The version of the filter-and-settings policy the extension has in force (nil from an older extension).
    public var policyVersion: UInt64? = nil
    /// SHA-256 (hex) of the filter blob in force (nil from an older extension, or when no filter is in force). A45-03.
    public var policyDigest: String? = nil
    /// True while an opt-in fallback resolver (not the chosen one) is the one answering.
    public var servingFromFallback: Bool
    /// Set while the proxy runs without a supported resolver (every query is refused with SERVFAIL); says why.
    public var failClosedReason: String? = nil
    /// P5-15: true when the refusal is only because no resolver is saved yet (a first start, or a lost store): the app applies the
    /// resolver the user chose over this channel. nil from an older extension, and whenever a resolver is serving or was refused.
    public var awaitingConfiguration: Bool? = nil
    /// Sound replies in a row that were SERVFAIL/REFUSED/etc. (nil from an older extension). Not resolving is not the same as healthy.
    public var consecutiveResolverErrors: Int? = nil
    /// P3-02: upstream lookups answered in a row since the last transport failure (nil from an older extension).
    public var consecutiveAnswers: Int? = nil
    /// Batch F: each resolver of the configured chain on the current network, the chosen one first (nil without a fallback, or from
    /// an older extension).
    public var chain: [ChainMemberObservation]? = nil
    /// Lookup outcomes since this proxy started counting (aggregate, no names). nil from an older extension.
    public var outcomes: QueryOutcomes? = nil
    /// The whole session across every resolver used (historical), and the resolvers before the current one (most recent last).
    public var session: QueryOutcomes? = nil
    public var history: [ResolverEraOutcomes]? = nil
    /// A resolver change being worked on right now, and the extension's recent diagnostic records (sanitized, bounded).
    public var switching: SwitchProgress? = nil
    /// nil from an older extension, or before the first network change.
    public var routeCheck: RouteCheck? = nil
    /// Private domains the system declared and the encrypted forwarders in use (nil from an older extension).
    public var privateDomains: PrivateDomainsReport? = nil
    /// Phase 4: SHA-256 (hex) of the settings in force, domain routes included, as committed with `policyVersion`. With
    /// `policyDigest` (the filter) it names the whole effective policy. nil from an older extension.
    public var settingsDigest: String? = nil
    /// Phase 4: set when the routes could not be restored or migrated at start (why, without names); the routes in force are then
    /// the ones listed in `privateDomains`. nil when there is nothing to report.
    public var routingNote: String? = nil
    /// P4-R05: the exception ends in force, as the extension enforces them (nil from an older extension, or with no exceptions).
    public var exceptionTerms: ExceptionTermsReport? = nil
    /// P4-R09: what queries showed of each resolver that routes and exceptions use, by its key in the routing policy's targets (nil
    /// from an older extension, or with no such resolver). Evidence from queries already made, never from a probe.
    public var routeResolvers: [String: RouteResolverHealth]? = nil
    /// Phase 6 Batch A: the shared cache's size and turnover since the extension started (nil from an older extension).
    public var cache: CacheSummary? = nil
    /// Phase 6 Batch D: set while query inspection is capturing (its session, time left and entry count; never an entry).
    public var inspection: QueryInspectionStatus? = nil
    public var events: [DiagnosticEntry]? = nil
    public init(hello: ProxyHello, applied: AppliedUpstream?, lastUpstreamSuccess: Date?, lastUpstreamFailure: Date?,
                consecutiveFailures: Int, filteringEnabled: Bool, filterRules: Int, servingFromFallback: Bool) {
        self.hello = hello; self.applied = applied; self.lastUpstreamSuccess = lastUpstreamSuccess
        self.lastUpstreamFailure = lastUpstreamFailure; self.consecutiveFailures = consecutiveFailures
        self.filteringEnabled = filteringEnabled; self.filterRules = filterRules; self.servingFromFallback = servingFromFallback
    }
}

/// What to believe about a switch whose acknowledgement was lost (audit R14): ask the proxy what it is using, and report only that.
public enum SwitchReconcile: Equatable, Sendable {
    case committed                 // the proxy applied exactly this request
    case pending                   // the proxy is still verifying exactly this request: no answer yet, do not call it failed
    case notCommitted(using: String?)
    case restarted                 // a different process answers: whatever the first one did is unknown, the new one has its own state
    case unknown                   // the proxy could not be asked
    public static func decide(status: ProxyStatusReport?, generation: UInt64, configID: String, expectedProcess: Int32? = nil) -> SwitchReconcile {
        guard let r = status else { return .unknown }
        if let p = expectedProcess, p != r.hello.processID { return .restarted }
        if let a = r.applied, a.generation == generation, a.configID == configID { return .committed }
        if let s = r.switching, s.generation == generation { return .pending }
        return .notCommitted(using: r.applied.map { "\($0.displayName) over \($0.protocolName)" })
    }
}

/// Hysteresis for "recent failures", scoped to one resolver activation **in one extension process**. A restarted extension starts
/// its generation counter again, so the generation alone could repeat; the process identity makes the key unique.
public struct HealthLatch: Equatable, Sendable {
    public struct Key: Equatable, Sendable { public var process: Int32; public var generation: Int }
    public private(set) var key: Key?
    public private(set) var degraded = false
    /// Resolution health, latched with its own hysteresis (see `QueryOutcomes.recentlyResolutionDegraded`).
    public private(set) var resolutionDegraded = false
    public init() {}
    /// Folds in one report and returns whether the latch is set.
    @discardableResult public mutating func update(_ r: ProxyStatusReport) -> Bool {
        if let g = r.outcomes?.generation {
            let k = Key(process: r.hello.processID, generation: g)
            if k != key { key = k; degraded = false; resolutionDegraded = false }
        }
        let rate = r.outcomes?.recentlyDegraded(previously: degraded) ?? false
        // P3-02: the minute's failures stay counted and reported, but once the resolver has answered `recoveryStreak` lookups in a row
        // since the last failure, the outage is over: they describe the past, not the connection now. Any new failure ends the streak.
        recoveredAfterOutage = rate && Self.recovered(r)
        degraded = rate && !recoveredAfterOutage
        resolutionDegraded = r.outcomes?.recentlyResolutionDegraded(previously: resolutionDegraded) ?? false
        return degraded
    }
    /// True while the last minute still holds enough failures for Degraded, but the resolver has recovered (P3-02).
    public private(set) var recoveredAfterOutage = false
    /// P3-02: the line shown once the resolver has recovered from an outage the last minute still counts (nil otherwise).
    public func recoveryNote(for r: ProxyStatusReport) -> String? {
        guard recoveredAfterOutage, let recent = r.outcomes?.recentSummary else { return nil }
        return "Recovered. \(recent); the resolver has answered the last \(r.consecutiveAnswers ?? Self.recoveryStreak) in a row."
    }
    public static let recoveryStreak = 10
    static func recovered(_ r: ProxyStatusReport) -> Bool { r.consecutiveFailures == 0 && (r.consecutiveAnswers ?? 0) >= recoveryStreak }
}

/// Phase 3 Batch F: a suggestion drawn only from what the configured chain did on this network. It appears once the chosen resolver
/// has failed `minFailuresInARow` tries in a row here and a fallback in the same chain answered here. It names only resolvers of the
/// chain, is shown in Diagnostics, and never changes anything: the chosen resolver keeps being tried first after each cool-down.
public enum ChainAdvice {
    public static let minFailuresInARow = 3
    public struct Member: Sendable, Equatable {
        public var name: String, protocolName: String
        public init(name: String, protocolName: String) { self.name = name; self.protocolName = protocolName }
    }
    public static func text(_ observed: [ChainMemberObservation]?, members: [Member]) -> String? {
        guard let o = observed, o.count >= 2, o.count == members.count, o[0].failuresInARow >= minFailuresInARow,
              let k = o.indices.dropFirst().first(where: { o[$0].answers > 0 }) else { return nil }
        let p = members[0], f = members[k]
        var s = "On this network, \(p.name) over \(p.protocolName) failed its last \(o[0].failuresInARow) tries"
            + (o[0].lastCause.map { " (\($0))" } ?? "")
            + "; your fallback \(f.name) over \(f.protocolName) answered \(o[k].answers) lookup\(o[k].answers == 1 ? "" : "s") here."
        if f.protocolName != p.protocolName {
            s += " If this keeps happening on this network, \(f.protocolName) may suit it better than \(p.protocolName)."
        }
        return s + " Nothing was changed: \(p.name) is still tried first."
    }
}



/// Phase 4: a resolver to check before a route to it is saved. The check sends one query over the resolver's own encrypted transport
/// and changes nothing in force: a private network's resolver must answer the SOA query for the domain itself (NOERROR or NXDOMAIN),
/// as Build 66 required of forwarders; an internet route's resolver must pass the same probe a resolver switch uses.
public struct RouteVerificationRequest: Codable, Sendable, Equatable {
    public var domain: String
    public var network: DomainRoute.Network
    public var resolver: DNSProxyConfiguration
    public init(domain: String, network: DomainRoute.Network, resolver: DNSProxyConfiguration) { self.domain = domain; self.network = network; self.resolver = resolver }
}
public struct RouteVerificationAck: Codable, Sendable, Equatable {
    public var verified: Bool
    public var error: String?
    public init(verified: Bool, error: String? = nil) { self.verified = verified; self.error = error }
}

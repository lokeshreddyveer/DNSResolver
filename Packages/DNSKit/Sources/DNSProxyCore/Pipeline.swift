import DNSFilterCore
import Foundation

actor AsyncGate {
    private let limit: Int, maxWaiting: Int
    private var active = 0
    private struct Waiter { let id: Int; let cont: CheckedContinuation<Bool, Error> }
    private var waiters: [Waiter] = []
    private var nextID = 0
    init(limit: Int, maxWaiting: Int) { self.limit = limit; self.maxWaiting = maxWaiting }
    /// Permits currently held (for tests of exactly-once release).
    var activeCount: Int { active }

    /// Waits for a slot. Returns false at once if `maxWaiting` are already queued. Throws `CancellationError` if the waiting task is
    /// cancelled, and `DNSProxyError.timeout` if `deadline` passes first; in both cases the waiter leaves the queue, so an abandoned
    /// query never holds, or later takes, a slot. A true result must be paired with `leave()`.
    func enter(deadline: ContinuousClock.Instant? = nil) async throws -> Bool {
        if active < limit { active += 1; return true }
        if waiters.count >= maxWaiting { return false }
        try Task.checkCancellation()
        let id = nextID; nextID += 1
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Bool, Error>) in
                waiters.append(Waiter(id: id, cont: c))
                if let deadline { Task { try? await Task.sleep(until: deadline, clock: .continuous); self.expire(id, DNSProxyError.timeout) } }
            }
        } onCancel: { Task { await self.expire(id, CancellationError()) } }
    }
    private func expire(_ id: Int, _ error: Error) {
        guard let i = waiters.firstIndex(where: { $0.id == id }) else { return }
        waiters.remove(at: i).cont.resume(throwing: error)
    }
    func leave() {
        if waiters.isEmpty { active = max(0, active - 1) } else { waiters.removeFirst().cont.resume(returning: true) }
    }
    /// Takes a slot by `deadline` or fails with `overloaded` (a full queue, or no slot in time). Used by the transports in front of
    /// the pacer (D36-05), so time queued here counts against the same pre-send budget and a backlog is shed promptly instead of
    /// holding queries until the outer timeout. A successful return must be paired with `leave()`.
    func admit(by deadline: ContinuousClock.Instant) async throws {
        let ok: Bool
        do { ok = try await enter(deadline: deadline) } catch DNSProxyError.timeout { throw DNSProxyError.overloaded }
        guard ok else { throw DNSProxyError.overloaded }
    }
}

public struct UpstreamHealth: Sendable, Equatable {
    public var lastSuccess: Date?
    public var lastFailure: Date?
    public var consecutiveFailures = 0
    /// P3-02: upstream lookups answered in a row since the last transport failure (cache hits and local answers do not count).
    public var consecutiveAnswers = 0
    /// Replies in a row that were sound but said the resolver is not resolving (SERVFAIL, REFUSED, ...), for different questions:
    /// a client asking the same failing question again does not extend the streak, so one name retried cannot look like a
    /// resolver that stopped resolving. Only a real answer resets it.
    public var consecutiveResolverErrors = 0
    public var lastResolverError: Date?
    /// In-memory identity (a per-process hash) of the question that last extended the streak. Never exported or logged.
    var lastResolverErrorQuestion: Int?
    public init() {}
}

/// parse → local filter → cache → upstream → validate → CNAME-chain filter → cache. Never throws: a failed upstream
/// becomes SERVFAIL so the client retries. Holds no per-query state beyond aggregate counters.
public final class DNSFilterPipeline: @unchecked Sendable {
    private let lock = NSLock()
    /// The filter, the settings and the settings' exception lists in the form queries check them (rebuilt with every settings change,
    /// never per query). One immutable object, built outside the lock and swapped inside it: each query takes it with one retain
    /// rather than copying the filter's many tables while holding the lock (Phase 1 performance audit).
    private final class Policy: Sendable {
        let filter: CompiledFilter, runtime: FilterSettings.Runtime, exceptions: RuntimeExceptions
        /// Batch E: which of the filter's segments (rule groups, scheduled lists) apply now. Inert, and never consulted beyond one
        /// check, for a policy without segments.
        let clock: SegmentClock
        init(_ filter: CompiledFilter, _ runtime: FilterSettings.Runtime, _ exceptions: RuntimeExceptions) {
            self.filter = filter; self.runtime = runtime; self.exceptions = exceptions
            clock = filter.segments.isEmpty || runtime.segmentActivation.isEmpty ? .none
                : SegmentClock(ids: filter.segments.map(\.id), activation: runtime.segmentActivation)
        }
    }
    private var policy = Policy(.empty, FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true), .none)
    private var upstream: (any DNSUpstream)?
    /// Discovered private domains and configured encrypted forwarders (split DNS without plaintext).
    private var privatePolicy = PrivateDomainPolicy()
    private var health = UpstreamHealth()
    private var epoch = 0
    /// Bumped whenever the filter, the settings, the private domains or the forwarders change, and whenever the network path
    /// changes. Part of the coalescing key, so a query never shares an exchange started under different rules or on another route.
    private var policyGeneration = 0
    private var networkGeneration = 0
    /// A45-01: bumped, under `lock`, only when the routing of names changes (the discovered private domains or the forwarders). A
    /// query takes its route and this generation from one snapshot; its answer is served from or stored in the cache, and its failure
    /// remembered, only under that same generation, and it is delivered only if the name still takes the same route.
    private var routeGeneration = 0
    private var eraRef: EraRef
    private var upstreamSince = ContinuousClock.now
    /// A failure this soon after a resolver was installed is counted as a cold-start failure.
    static let warmupWindow: Duration = .seconds(5)
    /// How long a replaced resolver stays open for queries that were already in flight.
    public var drainGrace: Duration = .seconds(3)
    /// The longest one lookup may take end to end (waiting for its pacing turn and a connection slot, connecting, retrying). Past it the
    /// client gets SERVFAIL while it is probably still listening, instead of a silent timeout.
    public var queryDeadline: Duration = .seconds(7)
    let failures = FailureCache()
    let coalescer = QueryCoalescer()
    private let cache: DNSCache
    private let gate: AsyncGate
    private let counters = StatsCounter()

    public init(upstream: (any DNSUpstream)?, upstreamName: String = "", cache: DNSCache = DNSCache(),
                maxInFlight: Int = 64, maxQueued: Int = 512) {
        self.upstream = upstream; self.cache = cache
        self.gate = AsyncGate(limit: maxInFlight, maxWaiting: maxQueued)
        self.eraRef = counters.currentEra()
        counters.bump { $0.upstream = upstreamName }
    }

    // MARK: Configuration (all cheap; called on config/rule changes only)

    public func setFilter(_ f: CompiledFilter) {
        lock.lock(); policy = Policy(f, policy.runtime, policy.exceptions); policyGeneration += 1; lock.unlock()
        counters.bump { $0.filterRules = f.totalRuleCount; $0.filterBuilt = f.isEmpty ? nil : f.createdAt }
    }
    /// Replaces the filter and the settings in one critical section: a query sees the old pair or the new pair, never one of each.
    public func setPolicy(filter f: CompiledFilter, runtime r: FilterSettings.Runtime) {
        let next = Policy(f, r, RuntimeExceptions(r))
        lock.lock(); let was = policy.runtime.enabled; policy = next; policyGeneration += 1; lock.unlock()
        if r.enabled && !was { counters.reset() }
        counters.bump { $0.filterRules = f.totalRuleCount; $0.filterBuilt = f.isEmpty ? nil : f.createdAt; $0.filteringEnabled = r.enabled }
        if !r.cacheEnabled { cache.clear() }
    }

    /// P2-A01: the segment ids of the filter in force and the settings in force, read together.
    public func heldSegments() -> (ids: [String], runtime: FilterSettings.Runtime) {
        lock.withLock { (policy.filter.segments.map(\.id), policy.runtime) }
    }

    public func setRuntime(_ r: FilterSettings.Runtime) {
        let x = RuntimeExceptions(r)
        lock.lock(); let was = policy.runtime.enabled; policy = Policy(policy.filter, r, x); policyGeneration += 1; lock.unlock()
        if r.enabled && !was { counters.reset() }      // statistics describe filtering: counting starts when it is switched on
        counters.bump { $0.filteringEnabled = r.enabled }
        if !r.cacheEnabled { cache.clear() }
    }
    public func setUpstream(_ u: any DNSUpstream, name: String) {
        // One critical section swaps the resolver, its epoch, its statistics era and the cache, so a query that starts during a switch
        // sees either all of the old resolver's identity or all of the new one's, never a mixture.
        lock.lock()
        let old = upstream; upstream = u; health = UpstreamHealth(); epoch += 1; upstreamSince = .now
        cache.clear()      // answers from the old resolver must not outlive it
        eraRef = counters.startEra(name: name)      // a new resolver starts its own counters; the previous ones are kept in the history
        lock.unlock()
        counters.bump { $0.upstream = name }
        // Queries already sent to the old resolver get a grace period to finish; new queries go to the new one immediately.
        if let old { let grace = drainGrace; Task { try? await Task.sleep(for: grace); await old.close() } }
    }
    /// The system's private (supplemental match) domains changed, for example a VPN connected. Cached answers are dropped so a name
    /// that is now private is never answered from an earlier public lookup.
    public func setDiscoveredPrivateDomains(_ domains: [String]) {
        let changed: Bool = lock.withLock {
            let c = privatePolicy.discovered != domains; privatePolicy.setDiscovered(domains)
            if c { policyGeneration += 1; routeGeneration += 1 }
            return c
        }
        if changed { cache.clear() }
    }
    /// Replaces the encrypted forwarders as a whole (each one already verified by the caller). The old ones drain, then close.
    func setForwarders(_ list: [(domain: String, upstream: any DNSUpstream, name: String)]) {
        let old: [any DNSUpstream] = lock.withLock {
            let o = privatePolicy.forwarders.map(\.upstream); privatePolicy.forwarders = list; policyGeneration += 1; routeGeneration += 1; return o
        }
        cache.clear()
        failures.clear()        // a failure remembered for the old routes says nothing about the new ones
        let grace = drainGrace
        if !old.isEmpty { Task { try? await Task.sleep(for: grace); for u in old { await u.close() } } }
    }
    public func privateDomainsReport() -> PrivateDomainsReport {
        lock.withLock { PrivateDomainsReport(discovered: privatePolicy.privateDomains(), forwarders: Dictionary(privatePolicy.forwarders.map { ($0.domain, $0.name) }, uniquingKeysWith: { a, _ in a })) }
    }

    /// D36-08: the network path changed. The current resolver's connections were opened on the old route; they are retired so the next
    /// query connects on the current one (through a VPN that just came up, or directly after it went down), and failures remembered
    /// from the old route are forgotten. The resolver, its statistics era and the cache are unchanged.
    public func networkPathChanged() async {
        let (u, fwd) = lock.withLock {
            networkGeneration += 1; recoveryWatch = nil
            health.consecutiveAnswers = 0           // P3-02: recovery is shown by answers on the current network
            return (upstream, privatePolicy.forwarders.map(\.upstream))
        }
        failures.clear()
        await u?.networkPathChanged()
        for f in fwd { await f.networkPathChanged() }
    }

    /// Observations about the current resolver, reset whenever it is replaced.
    public func upstreamHealth() -> UpstreamHealth { lock.lock(); defer { lock.unlock() }; return health }
    private enum Observation { case answered, resolverError, failed }
    /// `fromPrimary` and `network`: who answered and on which network generation the query was sent. Only for the streak that
    /// ends Degraded (P3-02), which counts sound replies from the chosen resolver on the current network: a fallback answer means
    /// the chosen resolver just failed or is cooling down, so it restarts the streak; a reply sent before a network change neither
    /// extends nor restarts it. The other fields keep their meaning (an answer, from whichever resolver of the chain).
    /// Stabilization P3-A02: a resolver error (SERVFAIL, REFUSED) on the current network also restarts the streak (it is not a sound
    /// reply), and nothing observed on a previous network generation (answer, fallback answer, resolver error or failure) moves it.
    /// Stabilization P3-A08: the same holds for the other consecutive counters that decide the current status (failures and resolver
    /// errors in a row, read by the recovery latch and the Degraded thresholds): a late reply sent on a previous network neither
    /// raises nor clears them. The history (`lastSuccess`, `lastFailure`, `lastResolverError`) still records every reply.
    /// Not inlined: inlined into the asynchronous exchange it enlarged that exchange's frame enough to cost one more allocation per
    /// upstream exchange (measured in Release, stabilization round); it runs once per exchange, so the call costs nothing measurable.
    @inline(never) private func noteUpstream(_ o: Observation, epoch seen: Int, question: Int? = nil, fromPrimary: Bool = true, network: Int? = nil) {
        lock.lock()
        defer { lock.unlock() }
        guard seen == epoch else { return }     // an answer from a resolver that has since been replaced says nothing about the new one
        let current = network.map { $0 == networkGeneration } ?? true
        switch o {
        case .answered:
            health.lastSuccess = Date()
            if current {
                health.consecutiveFailures = 0
                if fromPrimary { health.consecutiveAnswers += 1 } else { health.consecutiveAnswers = 0 }
                health.consecutiveResolverErrors = 0; health.lastResolverErrorQuestion = nil
            }
        case .resolverError:      // reachable, but not resolving: not a success
            health.lastResolverError = Date()
            if current {
                if question == nil || question != health.lastResolverErrorQuestion { health.consecutiveResolverErrors += 1 }
                health.lastResolverErrorQuestion = question
                health.consecutiveAnswers = 0
            }
        case .failed:
            health.lastFailure = Date()
            if current { health.consecutiveFailures += 1; health.consecutiveAnswers = 0 }
        }
    }

    /// P3-01: waiting for the first sign that the chosen resolver works on a new route. Set by the runtime after a network change;
    /// cleared by the first sound reply from the chosen resolver itself (not a fallback, not a cache hit, not a blocked or local
    /// answer), sent and received on that same network generation and resolver. Costs one nil check per reply otherwise.
    private var recoveryWatch: (network: Int, epoch: Int, fire: @Sendable () -> Void)?
    /// Watches the current network generation and resolver; returns the network generation watched.
    @discardableResult public func watchRecovery(_ fire: @escaping @Sendable () -> Void) -> Int {
        lock.withLock { recoveryWatch = (networkGeneration, epoch, fire); return networkGeneration }
    }
    public func stopWatchingRecovery() { lock.withLock { recoveryWatch = nil } }
    private func noteRecovery(network: Int, epoch seen: Int) {
        let fire: (@Sendable () -> Void)? = lock.withLock {
            guard let w = recoveryWatch, w.network == network, w.epoch == seen, network == networkGeneration, seen == epoch else { return nil }
            recoveryWatch = nil
            return w.fire
        }
        fire?()
    }
    /// Stores under the same lock that `setUpstream` takes to bump the epoch and clear the cache, so a swap cannot interleave.
    /// The resolver generation now serving; a cached answer is served only when it came from this one.
    /// The routing generation is checked under the same lock that `setForwarders` and `setDiscoveredPrivateDomains` take to bump
    /// it, so an answer routed under the old private domains or forwarders can never be stored after the change (A45-01).
    private func storeIfCurrent(_ p: DNSWire.Parsed, _ r: [UInt8], _ ttl: UInt32, _ seen: Int, generation: Int) {
        lock.lock(); defer { lock.unlock() }
        guard seen == epoch, generation == routeGeneration else { return }
        cache.store(p, response: r, ttl: ttl, epoch: epoch, generation: generation)
    }
    /// The resolver serving queries right now, for the status report.
    public func currentUpstream() -> (any DNSUpstream)? { lock.lock(); defer { lock.unlock() }; return upstream }
    public func stop() { lock.lock(); let old = upstream; upstream = nil; epoch += 1; cache.clear(); lock.unlock(); if let old { Task { await old.close() } } }
    /// Session counters (since the proxy started, across every resolver it has used). What the Filtering screen shows.
    public func stats() -> DNSProxyStats { counters.snapshot() }
    /// Counters for the resolver serving now, and for the ones before it (most recent last).
    public func currentEra() -> ResolverEra { counters.currentEraView() }
    public func eraHistory() -> [ResolverEra] { counters.historyViews() }
    public func resetStats() { counters.reset() }

    /// Everything one query decides with, read in one critical section: the filter and settings, the resolver and its epoch, the
    /// statistics era, and the routing (private domains, forwarders) with its generations. A change that lands mid-query is never
    /// half seen.
    private struct Snapshot {
        let policy: Policy; let upstream: (any DNSUpstream)?; let epoch: Int; let eraRef: EraRef
        let privatePolicy: PrivateDomainPolicy; let routeGeneration: Int; let policyGeneration: Int; let networkGeneration: Int
        /// The segments that apply to this query, worked out once (from a cached set; no allocation when there are none).
        let active: ActiveSegments
        var filter: CompiledFilter { policy.filter }
        var runtime: FilterSettings.Runtime { policy.runtime }
        var exceptions: RuntimeExceptions { policy.exceptions }
    }
    private func state(now: Date? = nil) -> Snapshot {
        lock.lock()
        let (policy, upstream, epoch, eraRef, privatePolicy) = (self.policy, self.upstream, self.epoch, self.eraRef, self.privatePolicy)
        let (routeGeneration, policyGeneration, networkGeneration) = (self.routeGeneration, self.policyGeneration, self.networkGeneration)
        lock.unlock()
        // Outside the pipeline lock: the clock has its own, and recomputes only at a schedule boundary or a clock/time-zone change.
        let active: ActiveSegments = policy.clock.isInert ? [] : policy.clock.active(at: now ?? Date())
        return Snapshot(policy: policy, upstream: upstream, epoch: epoch, eraRef: eraRef, privatePolicy: privatePolicy,
                        routeGeneration: routeGeneration, policyGeneration: policyGeneration, networkGeneration: networkGeneration, active: active)
    }
    /// A45-01: true when the routing has not changed since generation `seen`, or the name still takes the same route under the new
    /// routing. Costs one locked integer read unless the routing actually changed.
    private func routeStillCurrent(_ route: PrivateRoute, seen: Int, qname: String, qtype: UInt16) -> Bool {
        let (gen, policy) = lock.withLock { (routeGeneration, privatePolicy) }
        guard gen != seen else { return true }
        return Self.sameRoute(route, PrivateDomains.isPublicDS(qname, qtype: qtype) ? .publicResolver : policy.route(qname))
    }
    static func sameRoute(_ a: PrivateRoute, _ b: PrivateRoute) -> Bool {
        switch (a, b) {
        case (.publicResolver, .publicResolver), (.privateWithoutForwarder, .privateWithoutForwarder): return true
        case (.local(let x), .local(let y)): return x == y
        case (.forward(let u, let d), .forward(let v, let e)): return d == e && (u as AnyObject) === (v as AnyObject)
        default: return false
        }
    }

    /// Counts the failure by cause, notes whether it happened during the cold-start window, and answers SERVFAIL locally.
    /// `cached` marks a failure answered from the failure cache (RFC 9520 §3.2), which says so with EDE 13 Cached Error.
    private func fail(_ cause: String, _ q: [UInt8], era: QueryTicket? = nil, cached: Bool = false) -> Data? {
        lock.lock(); let cold = ContinuousClock.now - upstreamSince < Self.warmupWindow; lock.unlock()
        counters.bump(era) { $0.failed += 1; $0.failedBy[cause, default: 0] += 1; if cold { $0.failedInWarmup += 1 } }
        let code: UInt16 = cached ? 13 : cause == FailureCause.noResolver ? 14 : (cause.hasPrefix("network") || cause.contains("timeout") || cause.contains("closed")
                           || cause.contains("refused") || cause.contains("reset") || cause.contains("TLS") ? 23 : 0)
        return DNSWire.servfail(query: q, infoCode: code, text: "DNS Resolver: \(cached ? "recent failure: " : "")\(cause)").map { Data($0) }
    }

    // MARK: Resolution

    public func resolve(_ queryData: Data) async -> Data? { await resolve(queryData, afterStateCapture: nil) }

    /// `afterStateCapture` is a test seam that runs right after the query has captured the resolver, filter, settings and epoch it
    /// will use, so a test can change them at exactly the moment a real race would.
    func resolve(_ queryData: Data, afterStateCapture: (@Sendable () async -> Void)?) async -> Data? {
        let q = [UInt8](queryData)
        guard let p = DNSWire.parse(q), !p.isResponse else { return nil }
        let arrival = ContinuousClock.now
        let snap = state()
        let (filter, runtime, upstream, seenEpoch, eraRef) = (snap.filter, snap.runtime, snap.upstream, snap.epoch, snap.eraRef)
        await afterStateCapture?()
        let era = counters.ticket(eraRef)
        counters.bump(era) { $0.total += 1 }
        guard p.opcode == 0 else { return fail(FailureCause.unsupportedOpcode, q, era: era) }
        // A malformed query (bytes after the last record, a second or misplaced OPT) is refused with FORMERR; it is never forwarded.
        guard DNSWire.queryIsWellFormed(q, p) else {
            counters.bump(era) { $0.rewritten += 1 }     // answered locally, so total = allowed + blocked + rewritten + failed still holds
            return Data(DNSWire.synthesize(query: q, p, rcode: .formatError))
        }

        // RFC 6891 §6.1.3: an EDNS version this proxy does not implement gets BADVERS, answered here before anything else.
        if p.ednsPresent, p.ednsVersion > 0 {
            counters.bump(era) { $0.rewritten += 1 }
            return Data(DNSWire.badVersion(query: q, p))
        }

        // Signals that would move DNS off the proxy: RFC 9462 discovery (macOS upgrades to the network's encrypted resolver,
        // bypassing the proxy), Firefox's DoH canary, and optionally iCloud Private Relay. Answered locally.
        if let guardAnswer = Self.guardAnswer(p, runtime) {
            counters.bump(era) { $0.rewritten += 1 }
            return Data(DNSWire.reply(query: q, p, guardAnswer))
        }

        // The precedence model (Documentation/Filtering-syntax.md), query stage: rewrite, temporary exception, then the rule tiers.
        let filtering = runtime.enabled && !filter.isEmpty(active: snap.active)
        var originalAllowed = false
        if filtering {
            let verdict = filter.verdict(name: p.qname, qtype: p.qtype, active: snap.active)
            if case .rewrite(let list) = verdict {
                if case .cname(let target)? = list.first {
                    // P1-A04, F3-02: one eligibility for both ways an alias is answered (the alias itself for CNAME and ANY, the
                    // followed chain for every other type), so an unusual query is refused whatever type it asks for.
                    guard Self.aliasEligible(p) else {
                        counters.bump(era) { $0.rewritten += 1 }
                        return DNSWire.refused(query: q, infoCode: 21, text: Self.aliasIneligibleText).map { Data($0) }
                    }
                    if p.qtype != 5, p.qtype != 255 {
                        return await answerAlias(q, p, first: target, snap, era: era, arrival: arrival)     // counts its own outcome
                    }
                }
                counters.bump(era) { $0.rewritten += 1 }
                return Data(DNSWire.rewritten(query: q, p, list))
            }
            if snap.exceptions.temporaryException(for: p.qname, now: Date()) != nil {
                originalAllowed = true          // tier 4: overrides every block rule; rebinding protection still applies to the answer
            } else {
                switch verdict {
                case .blocked:
                    counters.bump(era) { $0.blocked += 1 }
                    return Data(DNSWire.blocked(query: q, p, mode: runtime.blockMode))
                case .allowed: originalAllowed = true
                case .none, .rewrite: break
                }
            }
        }

        // Split DNS without plaintext: a private name never reaches the public resolver. A configured encrypted forwarder answers
        // it; a locally served zone is answered here; a discovered private domain with no forwarder is refused visibly instead of
        // leaking (and never answered with a made-up NXDOMAIN).
        let qname = String(decoding: p.qname, as: UTF8.self)
        let route: PrivateRoute = PrivateDomains.isPublicDS(qname, qtype: p.qtype) ? .publicResolver : snap.privatePolicy.route(qname)
        switch route {
        case .local(let zone):
            counters.bump(era) { $0.rewritten += 1 }
            return Data(Self.localZoneAnswer(q, p, qname: qname, zone: zone))
        case .privateWithoutForwarder:
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: private domain; no encrypted resolver is configured for it").map { Data($0) }
        case .forward, .publicResolver: break
        }

        if runtime.cacheEnabled, let hit = cache.lookup(p, id: p.id, epoch: seenEpoch, generation: snap.routeGeneration), let hp = DNSWire.parse(hit) {
            // The entry was routed under this query's generation; if the routing has changed since, the name's new route answers.
            guard routeStillCurrent(route, seen: snap.routeGeneration, qname: qname, qtype: p.qtype) else {
                return fail(FailureCause.routingChanged, q, era: era)
            }
            // The response stage runs on every cache hit too: the cache holds the resolver's answer, never a filtered one.
            if let blocked = responseBlock(q, p, hit, hp, snap, nameAllowed: originalAllowed, publicAnswer: Self.isPublic(route)) {
                counters.bump(era) { $0.blocked += 1 }
                return Data(blocked)
            }
            counters.bump(era) { $0.cached += 1; $0.allowed += 1 }
            return Data(hit)
        }

        let forwarded: Bool
        let target: any DNSUpstream
        let routeName: String
        if case .forward(let f, let domain) = route { target = f; forwarded = true; routeName = "forwarder:" + domain }
        else { guard let upstream else { return fail(FailureCause.noResolver, q, era: era) }; target = upstream; forwarded = false; routeName = "resolver" }
        // B46-02: a SIG(0) signature covers the message ID (RFC 2931), and DNS over QUIC must send ID 0 (RFC 9250 §4.2.1). Such a query
        // is refused here, visibly, rather than sent with its signature broken. (TSIG names its Original ID and survives the change.)
        if p.id != 0, target.zeroesMessageID, DNSWire.isSIG0Signed(p) {
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, infoCode: 21, text: "DNS Resolver: a SIG(0)-signed query cannot be sent unchanged over DNS over QUIC").map { Data($0) }
        }
        // RFC 9520 §3.2: a lookup that just failed is not sent upstream again at once; applications and stub resolvers retry
        // SERVFAIL immediately and unbounded retries would amplify an outage or a rate limit. Cache hits and locally answered
        // queries never get here, so they cost the resolver nothing. The route is part of the key: a failure through one
        // resolver says nothing about another.
        // B46-02: only ordinary lookups share remembered failures. A signed, transaction or otherwise unusual query is never refused
        // because an ordinary one failed (or the reverse); the transport's own connection backoff still bounds retries.
        let failureKey: FailureKey? = DNSCache.isCacheable(p) ? FailureKey(p, route: routeName, generation: snap.routeGeneration, network: snap.networkGeneration) : nil
        if let failureKey, let cause = failures.recent(failureKey, epoch: seenEpoch) { return fail(cause, q, era: era, cached: true) }
        // The deadline runs from the moment the query arrived, so time spent waiting for admission is part of it.
        let deadline = arrival + queryDeadline
        let routeGen = snap.routeGeneration, qtype = p.qtype
        let exchange: @Sendable () async -> QueryCoalescer.Outcome = { [self] in
            await self.exchange(queryData, p, target: target, forwarded: forwarded, failureKey: failureKey, seenEpoch: seenEpoch,
                                network: snap.networkGeneration, deadline: deadline,
                                routeCurrent: { self.routeStillCurrent(route, seen: routeGen, qname: qname, qtype: qtype) })
        }
        // R5: an identical query already in flight on the same route, under the same generations, shares its exchange.
        let outcome: QueryCoalescer.Outcome
        if let key = QueryCoalescer.key(query: q, p, route: routeName, target: target as AnyObject, resolverGeneration: seenEpoch,
                                        networkGeneration: snap.networkGeneration, policyGeneration: snap.policyGeneration) {
            guard deadline > ContinuousClock.now else { return fail(FailureCause.overloaded, q, era: era) }
            // The exchange enforces the deadline of the query that started it (earlier than any later waiter's), and records a
            // timeout as a failure (RFC 9520); a waiter's own cancellation reaches the coalescer directly. No second timer is needed.
            if let shared = await coalescer.run(key, exchange: exchange) { outcome = shared }
            else { outcome = await exchange() }          // a bound was reached: this query makes its own exchange
        } else {
            outcome = await exchange()
        }
        guard case .reply(var r, let rp) = outcome else {
            if case .failure(let cause) = outcome { return fail(cause, q, era: era) }
            return fail(FailureCause.invalidReply, q, era: era)
        }
        // A45-01: the private domains or forwarders changed while this was in flight and the name now takes another route (a VPN
        // connected, a forwarder was added, replaced or removed). The answer from the old route is not delivered (clients and the
        // system cache would keep it): the client gets SERVFAIL, asks again, and that query takes the new route.
        guard routeStillCurrent(route, seen: snap.routeGeneration, qname: qname, qtype: p.qtype) else { return fail(FailureCause.routingChanged, q, era: era) }
        // This client's own transaction ID (the reply may come from another client's identical query).
        DNSWire.setID(&r, p.id)

        // A public answer whose alias chain leads into a private domain is not returned or cached: public data never answers for a
        // private name. (The public resolver followed the alias itself; that part is outside this app's control.) The alias targets
        // are read once, for this check and the response stage.
        let aliases = forwarded ? nil : DNSWire.aliasTargets(r, rp)        // a private forwarder's answer is not checked here
        if let aliases, aliasesIntoPrivate(aliases, r, rp, qname: p.qname) {
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: the public answer aliases into a private domain").map { Data($0) }
        }
        if let blocked = responseBlock(q, p, r, rp, snap, nameAllowed: originalAllowed, publicAnswer: !forwarded, aliases: aliases) {
            counters.bump(era) { $0.blocked += 1 }
            return Data(blocked)
        }
        // A reply from a resolver that was replaced while the query was in flight is still returned to its caller, but never
        // stored: the cache must only hold answers from the resolver now in use.
        if runtime.cacheEnabled, let ttl = DNSWire.cacheTTL(r, rp) { storeIfCurrent(p, r, ttl, seenEpoch, generation: snap.routeGeneration) }
        // A SERVFAIL or REFUSED the resolver itself returned is delivered to the client unchanged but is not an allowed query: each
        // has its own bucket, so a resolver that declines lookups is visible in the counts and the failure summary.
        counters.bump(era) {
            switch rp.rcode {
            case 2: $0.upstreamServfail += 1
            case 5: $0.upstreamRefused += 1
            default: $0.allowed += 1
            }
        }
        return Data(r)
    }

    /// One upstream exchange: admission, the query with the remaining time, and the shared validator. Records resolver health and
    /// remembered failures once per exchange, however many queries share it. Never repairs a reply: anything that is not a complete
    /// answer to exactly this question is a failure (GHSA-4qjf-2hgm-92q6, RFC 5452 §9.1).
    /// `routeCurrent` is asked once the query is admitted, just before anything is sent (A45-01): a query that waited while the
    /// private domains or forwarders changed under it is not sent on its old route (a name that just became private never goes to
    /// the public resolver from here). That is a local decision, not the resolver's failure, so it is not remembered as one.
    private func exchange(_ queryData: Data, _ p: DNSWire.Parsed, target: any DNSUpstream, forwarded: Bool, failureKey: FailureKey?,
                          seenEpoch: Int, network: Int, deadline: ContinuousClock.Instant,
                          routeCurrent: @escaping @Sendable () -> Bool) async -> QueryCoalescer.Outcome {
        let admitted: Bool
        do { admitted = try await gate.enter(deadline: deadline) } catch {
            return .failure(error is CancellationError ? FailureCause.classify(error) : FailureCause.overloaded)
        }
        guard admitted else { return .failure(FailureCause.overloaded) }
        let remaining = deadline - ContinuousClock.now
        guard remaining > .zero else { await gate.leave(); return .failure(FailureCause.overloaded) }
        guard routeCurrent() else { await gate.leave(); return .failure(FailureCause.routingChanged) }
        let reply: Data, fromPrimary: Bool
        // B46-01: the same check travels with the query into the transport, which repeats it at the actual write and before any retry.
        // P3-08: so does the deadline, so a connection attempt inside never plans past it. It is bound inside the timed operation, not
        // around `withTimeout`: a binding around it is copied into each of its child tasks (3 allocations per lookup, measured).
        do {
            (reply, fromPrimary) = try await SendPermit.$current.withValue(routeCurrent) {
                try await withTimeout(remaining) { try await QueryBudget.$deadline.withValue(deadline) { try await target.queryReportingSource(queryData) } }
            }
        } catch {
            await gate.leave()
            // Withdrawn at the send, or failed after the name's route changed: a local decision, not this resolver's failure.
            if error is SendPermit.Withdrawn || !routeCurrent() { return .failure(FailureCause.routingChanged) }
            if error is CancellationError { return .failure(FailureCause.classify(error)) }
            if !forwarded { noteUpstream(.failed, epoch: seenEpoch, network: network) }      // a forwarder says nothing about the main resolver
            let cause = FailureCause.classify(error)
            if let failureKey { failures.record(failureKey, cause: cause, epoch: seenEpoch) }
            return .failure(cause)
        }
        await gate.leave()
        let r = [UInt8](reply)
        // A reply must be a complete answer to this exact question; anything else is dropped as invalid, and it is the resolver's
        // failure, not its success: health is recorded only after the reply has been checked.
        guard let rp = DNSWire.validateReply(query: p, reply: r) else {
            if !forwarded { noteUpstream(.failed, epoch: seenEpoch, network: network) }
            if let failureKey { failures.record(failureKey, cause: FailureCause.invalidReply, epoch: seenEpoch) }
            return .failure(FailureCause.invalidReply)
        }
        if !forwarded {
            var q = Hasher(); q.combine(p.qname); q.combine(p.qtype); q.combine(p.qclass)
            noteUpstream(rp.fullRcode == 0 || rp.fullRcode == 3 ? .answered : .resolverError, epoch: seenEpoch, question: q.finalize(),
                         fromPrimary: fromPrimary, network: network)
            // P3-01: the same proof the active verification asks for (a sound NOERROR or NXDOMAIN reply), from the chosen resolver.
            if fromPrimary, rp.fullRcode == 0 || rp.fullRcode == 3 { noteRecovery(network: network, epoch: seenEpoch) }
        }
        return .reply(r, rp)
    }

    /// The answer for a locally served zone (RFC 6303 §3; the IANA Locally-Served DNS Zones and Special-Use Domain Names
    /// registries): authoritative, NXDOMAIN below the apex, NODATA at the apex (or the SOA itself for an SOA query), with the
    /// zone's SOA so the negative answer is cacheable for a short, known time. localhost answers loopback for address queries
    /// (RFC 6761 §6.3) and NODATA otherwise.
    static func localZoneAnswer(_ q: [UInt8], _ p: DNSWire.Parsed, qname: String, zone: String) -> [UInt8] {
        let ttl = DNSWire.localZoneTTL
        switch localZoneOutcome(name: qname, qtype: p.qtype, zone: zone) {
        case .loopback:
            let answer: Rewrite = p.qtype == 1 ? .a([127, 0, 0, 1]) : .aaaa([UInt8](repeating: 0, count: 15) + [1])
            return DNSWire.reply(query: q, p, .init(rcode: .noError, answers: [answer], ttl: ttl, authoritative: true))
        case .soa:
            return DNSWire.reply(query: q, p, .init(rcode: .noError, ttl: ttl, soaZone: zone, soaInAnswer: true, authoritative: true))
        case .empty(let rcode):
            return DNSWire.reply(query: q, p, .init(rcode: rcode, ttl: ttl, soaZone: zone, authoritative: true))
        }
    }

    /// What a locally served zone answers for `name` (RFC 6303 §3, RFC 6761 §6.3): loopback addresses for A and AAAA under
    /// localhost, the zone's SOA for an SOA query at its apex, otherwise nothing, NOERROR at the apex and under localhost and
    /// NXDOMAIN below any other apex, with the SOA in the authority section. One decision for a name asked directly and for the
    /// target of an alias rewrite (P1-A06, F3-04).
    enum LocalZoneOutcome: Equatable { case loopback, soa, empty(DNSRcode) }
    static func localZoneOutcome(name: String, qtype: UInt16, zone: String) -> LocalZoneOutcome {
        if zone == "localhost", qtype == 1 || qtype == 28 { return .loopback }
        if name == zone { return qtype == 6 ? .soa : .empty(.noError) }
        return .empty(zone == "localhost" ? .noError : .nameError)
    }

    static let resolverArpa = "resolver.arpa"
    static let canaryName = Array("use-application-dns.net".utf8)
    static let relayNames: [[UInt8]] = [Array("mask.icloud.com".utf8), Array("mask-h2.icloud.com".utf8)]

    /// nil when the query is ordinary. Every name under resolver.arpa, of every type, gets NODATA with the zone's SOA (RFC 9462 §4,
    /// §6.1, §6.4: no Designated Resolvers are offered and forwarders do not forward the zone); the canary and Private Relay names
    /// get NXDOMAIN (Mozilla / Apple guidance), with an SOA for the name and the short policy TTL, because the owner can turn
    /// those settings off.
    static func guardAnswer(_ p: DNSWire.Parsed, _ r: FilterSettings.Runtime) -> DNSWire.LocalReply? { guardAnswer(name: p.qname, r) }

    /// P1-A03: the same guards for any name, so a rewrite to an alias cannot reach a guarded name through its target.
    static func guardAnswer(name qname: [UInt8], _ r: FilterSettings.Runtime) -> DNSWire.LocalReply? {
        let name = String(decoding: qname, as: UTF8.self)
        if PrivateDomains.isUnder(name, resolverArpa) {
            return .init(rcode: .noError, ttl: DNSWire.localZoneTTL, soaZone: resolverArpa, authoritative: true)
        }
        guard r.enabled else { return nil }
        if r.keepEffective, qname == canaryName { return .init(rcode: .nameError, soaZone: name) }
        if r.privateRelayFallback, relayNames.contains(qname) { return .init(rcode: .nameError, soaZone: name) }
        return nil
    }

    /// P1-A04: a rewrite to an alias is answered by a new query for the target, so it is made only for a query that can be asked again
    /// without changing its meaning: an ordinary one (`DNSCache.isCacheable`: standard opcode, no TSIG, SIG(0), TKEY or transfer, only
    /// EDNS options whose meaning is known) in class IN. Anything else is refused, never sent unchanged past the owner's rewrite.
    static func aliasEligible(_ p: DNSWire.Parsed) -> Bool { p.qclass == 1 && DNSCache.isCacheable(p) }
    static let aliasIneligibleText = "DNS Resolver: a rewrite to an alias answers only ordinary IN queries"

    /// P1-A02: true when a public answer leads into a private name through any alias it carries: a CNAME or DNAME target, the name
    /// a DNAME substitutes for `qname` or a CNAME target (RFC 6672 §2.2), or an SVCB/HTTPS TargetName (RFC 9460). When the alias
    /// records do not parse as a whole their names are read one by one; a name that cannot be read could hide a private target, so
    /// it counts as one. (A bad SvcParam alone leaves the TargetName known; such an answer is delivered as before.)
    func aliasesIntoPrivate(_ aliases: (targets: [[UInt8]], malformed: Bool), _ r: [UInt8], _ rp: DNSWire.Parsed, qname: [UInt8]) -> Bool {
        var targets = aliases.targets
        if aliases.malformed {
            guard let alone = DNSWire.aliasNamesAlone(r, rp) else { return true }
            targets = alone
        }
        let substituted = rp.records.contains { $0.section == 0 && $0.type == 39 } ? DNSWire.dnameSubstitutions(r, rp, names: [qname] + targets) : []
        if targets.isEmpty && substituted.isEmpty { return false }
        let policy = lock.withLock { privatePolicy }
        return (targets + substituted).contains { policy.isPrivate(String(decoding: $0, as: UTF8.self)) }
    }

    static func isPublic(_ route: PrivateRoute) -> Bool { if case .publicResolver = route { true } else { false } }

    /// The response stage of the precedence model (tiers 10-12), the same for a fresh answer and a cache hit. Returns the reply to
    /// send instead of `r`, or nil to deliver `r`.
    /// - Alias targets (CNAME, DNAME, SVCB/HTTPS) and answer addresses are checked against the rules, unless the name itself was
    ///   allowed (an allow rule or a temporary exception). CNAME-cloaked trackers are caught here.
    /// - Rebinding protection (opt-in) checks every answer from the public resolver, even for an allowed name; its own exceptions,
    ///   special-use names and answers from private encrypted forwarders are exempt. A hit is answered NOERROR, no data, EDE 15.
    /// An answer whose alias or SVCB records do not parse is blocked only while one of these checks needs them (they could hide a
    /// target or an address); otherwise it is delivered unchanged, as before.
    private func responseBlock(_ q: [UInt8], _ p: DNSWire.Parsed, _ r: [UInt8], _ rp: DNSWire.Parsed, _ snap: Snapshot,
                               nameAllowed: Bool, publicAnswer: Bool, aliasTarget: [UInt8]? = nil,
                               aliases: (targets: [[UInt8]], malformed: Bool)? = nil) -> [UInt8]? {
        let filter = snap.filter, runtime = snap.runtime
        guard runtime.enabled else { return nil }
        if !filter.isEmpty(active: snap.active), !nameAllowed {
            let (targets, badTargets) = aliases ?? DNSWire.aliasTargets(r, rp)
            var addresses: [[UInt8]] = [], badAddresses = false
            if filter.hasAddressRules(active: snap.active) { (addresses, badAddresses) = DNSWire.answerAddresses(r, rp) }
            if badTargets || badAddresses { return DNSWire.blocked(query: q, p, mode: runtime.blockMode) }
            switch filter.responseDecision(qtype: p.qtype, aliasTargets: targets, addresses: addresses, active: snap.active) {
            case .pass: break
            case .alias, .address: return DNSWire.blocked(query: q, p, mode: runtime.blockMode)
            }
        }
        // For a rewrite to an alias the answer belongs to the target too: an exception or special-use name on either side exempts it.
        func exempt(_ n: [UInt8]) -> Bool { snap.exceptions.rebindingExempt(n) || PrivateDomains.isSpecialUse(String(decoding: n, as: UTF8.self)) }
        if runtime.rebindingProtection, publicAnswer, !exempt(p.qname), !(aliasTarget.map(exempt) ?? false) {
            let (addresses, bad) = DNSWire.answerAddresses(r, rp)
            if bad || addresses.contains(where: RebindingRanges.isNonPublic) {
                return DNSWire.reply(query: q, p, .init(rcode: .noError, soaZone: String(decoding: p.qname, as: UTF8.self),
                                                        ede: (code: 15, text: "DNS Resolver: the answer pointed to a non-public address (rebinding protection)")))
            }
        }
        return nil
    }

    /// Longest alias chain a rewrite may build (CNAME rewrites that lead to more CNAME rewrites).
    static let maxAliasHops = RuleInspector.maxAliasHops

    /// A name rewritten to an alias (`$dnsrewrite=alias.example`, a `host = alias` mapping): follow further alias rewrites locally
    /// (at most `maxAliasHops`, loops refused), then resolve the last name like any query (its own route, the cache, the resolver),
    /// filter that answer, and reply with the CNAME chain in front of it. Never marked as validated; EDE 4 says it was made here.
    private func answerAlias(_ q: [UInt8], _ p: DNSWire.Parsed, first: [UInt8], _ snap: Snapshot, era: QueryTicket, arrival: ContinuousClock.Instant) async -> Data? {
        /// An answer made here in full: counted as answered locally.
        func local(_ reply: [UInt8]?) -> Data? {
            guard let reply else { return fail(FailureCause.invalidReply, q, era: era) }
            counters.bump(era) { $0.rewritten += 1 }
            return Data(reply)
        }
        var chain: [[UInt8]] = [first]
        var seen: Set<[UInt8]> = [p.qname, first]
        var current = first
        var currentAllowed = false
        while true {
            // P1-A03: a target is held to the same guards as a name asked directly (resolver.arpa, the canary, Private Relay).
            if let g = Self.guardAnswer(name: current, snap.runtime) {
                return local(DNSWire.aliasReply(query: q, p, chain: chain, records: [], rcode: g.rcode, soaZone: g.soaZone, soaTTL: g.ttl))
            }
            let v = snap.filter.verdict(name: current, qtype: p.qtype, active: snap.active)
            if case .rewrite(let list) = v {
                if case .cname(let next)? = list.first {
                    guard seen.insert(next).inserted, chain.count < Self.maxAliasHops else { return fail(FailureCause.aliasLoop, q, era: era) }
                    chain.append(next); current = next; continue
                }
                if case .rcode(let rc)? = list.first { return local(DNSWire.aliasReply(query: q, p, chain: chain, records: [], rcode: rc)) }
                let owner = DNSWire.wireName(current)
                let records: [[UInt8]] = list.compactMap { DNSWire.rdata($0) }.map { (type, data) in
                    owner + DNSWire.be16(type) + [0, 1] + DNSWire.be32(DNSWire.policyTTL) + DNSWire.be16(UInt16(data.count)) + data
                }
                return local(DNSWire.aliasReply(query: q, p, chain: chain, records: records, rcode: .noError))
            }
            if snap.exceptions.temporaryException(for: current, now: Date()) != nil { currentAllowed = true; break }
            if v == .blocked { counters.bump(era) { $0.blocked += 1 }; return Data(DNSWire.blocked(query: q, p, mode: snap.runtime.blockMode)) }
            currentAllowed = v == .allowed
            break
        }
        let name = String(decoding: current, as: UTF8.self)
        let route: PrivateRoute = PrivateDomains.isPublicDS(name, qtype: p.qtype) ? .publicResolver : snap.privatePolicy.route(name)
        let target: any DNSUpstream, forwarded: Bool
        switch route {
        case .local(let zone):
            // P1-A06, F3-04: the target is answered as the zone answers it when asked directly (`localZoneOutcome`), behind the
            // alias chain: loopback addresses for localhost, the SOA for an SOA query at the apex, otherwise nothing, with the SOA.
            let ttl = DNSWire.localZoneTTL
            switch Self.localZoneOutcome(name: name, qtype: p.qtype, zone: zone) {
            case .loopback:
                let data: [UInt8] = p.qtype == 1 ? [127, 0, 0, 1] : [UInt8](repeating: 0, count: 15) + [1]
                let record = DNSWire.wireName(current) + DNSWire.be16(p.qtype) + [0, 1] + DNSWire.be32(ttl) + DNSWire.be16(UInt16(data.count)) + data
                return local(DNSWire.aliasReply(query: q, p, chain: chain, records: [record], rcode: .noError))
            case .soa:
                return local(DNSWire.aliasReply(query: q, p, chain: chain, records: [DNSWire.soaRecord(q, p, zone: zone, ttl: ttl)], rcode: .noError))
            case .empty(let rcode):
                return local(DNSWire.aliasReply(query: q, p, chain: chain, records: [], rcode: rcode, soaZone: zone, soaTTL: ttl))
            }
        case .privateWithoutForwarder:
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: the alias leads to a private domain with no encrypted resolver").map { Data($0) }
        case .forward(let f, _): target = f; forwarded = true
        case .publicResolver:
            guard let u = snap.upstream else { return fail(FailureCause.noResolver, q, era: era) }
            target = u; forwarded = false
        }
        let sub = DNSWire.query(name: current, qtype: p.qtype, like: p)
        guard let sp = DNSWire.parse(sub) else { return fail(FailureCause.invalidReply, q, era: era) }
        var answer: ([UInt8], DNSWire.Parsed)
        // The same order as a direct query: the route must still hold (A45-01), public data never answers for a private name, then
        // the response stage, and only then is a fresh answer stored.
        let fresh: Bool
        if snap.runtime.cacheEnabled, let hit = cache.lookup(sp, id: sp.id, epoch: snap.epoch, generation: snap.routeGeneration), let hp = DNSWire.parse(hit) {
            answer = (hit, hp); fresh = false
        } else {
            let routeGen = snap.routeGeneration, qtype = p.qtype
            let outcome = await exchange(Data(sub), sp, target: target, forwarded: forwarded, failureKey: nil, seenEpoch: snap.epoch,
                                         network: snap.networkGeneration, deadline: arrival + queryDeadline,
                                         routeCurrent: { self.routeStillCurrent(route, seen: routeGen, qname: name, qtype: qtype) })
            guard case .reply(let r, let rp) = outcome else {
                if case .failure(let cause) = outcome { return fail(cause, q, era: era) }
                return fail(FailureCause.invalidReply, q, era: era)
            }
            answer = (r, rp); fresh = true
        }
        let (r, rp) = answer
        guard routeStillCurrent(route, seen: snap.routeGeneration, qname: name, qtype: p.qtype) else { return fail(FailureCause.routingChanged, q, era: era) }
        let aliases = forwarded ? nil : DNSWire.aliasTargets(r, rp)        // a private forwarder's answer is not checked here
        if let aliases, aliasesIntoPrivate(aliases, r, rp, qname: current) {
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: the public answer aliases into a private domain").map { Data($0) }
        }
        if let blocked = responseBlock(q, p, r, rp, snap, nameAllowed: currentAllowed, publicAnswer: !forwarded, aliasTarget: current, aliases: aliases) {
            counters.bump(era) { $0.blocked += 1 }
            return Data(blocked)
        }
        if fresh, snap.runtime.cacheEnabled, let ttl = DNSWire.cacheTTL(r, rp) { storeIfCurrent(sp, r, ttl, snap.epoch, generation: snap.routeGeneration) }
        guard rp.fullRcode == 0 || rp.fullRcode == 3, let records = DNSWire.answerRecords(r, rp),
              let reply = DNSWire.aliasReply(query: q, p, chain: chain, records: records, rcode: rp.fullRcode == 3 ? .nameError : .noError) else {
            return fail(rp.fullRcode == 2 ? FailureCause.aliasTargetFailed : FailureCause.invalidReply, q, era: era)
        }
        counters.bump(era) { $0.rewritten += 1 }
        return Data(reply)
    }

    // MARK: Rule tester (on demand, never per query)

    /// The tester's answer from exactly the filter, settings and routing this pipeline uses for queries now.
    public func inspect(_ request: RuleInspectionRequest, now: Date = Date()) -> RuleInspection {
        let snap = state(now: now)
        let name = DomainHash.normalize(request.name.trimmingCharacters(in: .whitespaces)).map { String(decoding: $0, as: UTF8.self) } ?? request.name
        if let qn = DomainHash.normalize(name) {
            let parsed = DNSWire.Parsed(id: 0, flags: 0, questionCount: 1, qname: qn, qtype: request.qtype, qclass: 1, questionEnd: 0, records: [], dnssecOK: false)
            if Self.guardAnswer(parsed, snap.runtime) != nil {
                return RuleInspection(name: name, qtype: request.qtype, decision: .protocolGuard,
                                      reason: "Answered by a built-in guard (encrypted-DNS discovery, the Firefox canary or Private Relay names), before any rule.",
                                      filteringEnabled: snap.runtime.enabled, source: .activePolicy)
            }
        }
        let route: PrivateRoute = PrivateDomains.isPublicDS(name, qtype: request.qtype) ? .publicResolver : snap.privatePolicy.route(name)
        let exempt = !Self.isPublic(route) || PrivateDomains.isSpecialUse(name)
        let qtype = request.qtype
        return RuleInspector.inspect(request, filter: snap.filter, runtime: snap.runtime, exceptions: snap.exceptions, exemptFromRebinding: exempt,
                                     now: now, source: .activePolicy, active: snap.active,
                                     aliasGuard: { Self.guardAnswer(name: $0, snap.runtime) != nil },
                                     aliasRoute: { target in
            let t = String(decoding: target, as: UTF8.self)
            switch PrivateDomains.isPublicDS(t, qtype: qtype) ? .publicResolver : snap.privatePolicy.route(t) {
            case .local: return "\(t) is in a locally served zone, so the whole answer is made here; nothing is sent to the resolver."
            case .privateWithoutForwarder: return "\(t) is a private domain with no encrypted resolver, so the query is refused; nothing is sent to the resolver."
            case .forward, .publicResolver: return nil
            }
        })
    }

    private func servfail(_ q: [UInt8]) -> Data? { DNSWire.servfail(query: q).map { Data($0) } }
}

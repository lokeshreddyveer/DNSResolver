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
    /// Queries waiting for a slot (read by tests that must know a query is queued before they change the policy under it).
    var waitingCount: Int { waiters.count }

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
        /// Phase 4: the domain routes committed with this filter and these settings (one version, swapped together).
        let routes: CompiledRoutes
        /// Batch E: which of the filter's segments (rule groups, scheduled lists) apply now. Inert, and never consulted beyond one
        /// check, for a policy without segments.
        let clock: SegmentClock
        /// Batch B: some exception in force ends, so each query takes one reading of the exception clocks.
        let needsExceptionClock: Bool
        init(_ filter: CompiledFilter, _ runtime: FilterSettings.Runtime, _ exceptions: RuntimeExceptions, routes: CompiledRoutes) {
            // Batch B: exceptions published with the routes replace the settings' Build 66 list (a selection of sets built when they
            // were compiled; nothing is rebuilt here).
            let x = routes.localExceptions.map { exceptions.with(local: $0) } ?? exceptions
            self.filter = filter; self.runtime = runtime; self.exceptions = x; self.routes = routes
            clock = filter.segments.isEmpty || runtime.segmentActivation.isEmpty ? .none
                : SegmentClock(ids: filter.segments.map(\.id), activation: runtime.segmentActivation)
            needsExceptionClock = x.local.hasTemporary || routes.hasTemporary
        }
    }
    private var policy = Policy(.empty, FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true), .none, routes: .empty)
    private var upstream: (any DNSUpstream)?
    /// Discovered private domains (split DNS without plaintext). Configured routes are part of `policy`.
    private var privatePolicy = PrivateDomainPolicy()
    private var health = UpstreamHealth()
    private var epoch = 0
    /// Bumped whenever the filter, the settings, the private domains or the forwarders change, and whenever the network path
    /// changes. Part of the coalescing key, so a query never shares an exchange started under different rules or on another route.
    private var policyGeneration = 0
    private var networkGeneration = 0
    /// A45-01: bumped, under `lock`, only when the routing of names changes (the discovered private domains or the routes). A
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
    /// Phase 6 Batch D: temporary query inspection (off by default). `inspecting` is its session, copied here by the inspector under this
    /// lock so each query learns it from the snapshot it already takes: nothing extra per query while inspection is off.
    public let inspector: QueryInspector
    private var inspecting: UInt64?

    public init(upstream: (any DNSUpstream)?, upstreamName: String = "", cache: DNSCache = DNSCache(),
                maxInFlight: Int = 64, maxQueued: Int = 512, inspector: QueryInspector = QueryInspector()) {
        self.upstream = upstream; self.cache = cache
        self.gate = AsyncGate(limit: maxInFlight, maxWaiting: maxQueued)
        self.eraRef = counters.currentEra()
        self.inspector = inspector
        counters.bump { $0.upstream = upstreamName }
        inspector.attach { [weak self] session in self?.lock.withLock { self?.inspecting = session } }
    }

    // MARK: Configuration (all cheap; called on config/rule changes only)

    public func setFilter(_ f: CompiledFilter) {
        lock.lock(); policy = Policy(f, policy.runtime, policy.exceptions, routes: policy.routes); policyGeneration += 1; lock.unlock()
        counters.bump { $0.filterRules = f.totalRuleCount; $0.filterBuilt = f.isEmpty ? nil : f.createdAt }
    }
    /// Replaces the filter and the settings in one critical section: a query sees the old pair or the new pair, never one of each.
    /// Phase 4: `routes`, when given, are swapped in the same critical section (nil keeps the routes in force).
    public func setPolicy(filter f: CompiledFilter, runtime r: FilterSettings.Runtime) { setPolicy(filter: f, runtime: r, routes: nil) }
    func setPolicy(filter f: CompiledFilter, runtime r: FilterSettings.Runtime, routes: CompiledRoutes?) {
        lock.lock()
        let next = Policy(f, r, RuntimeExceptions(r), routes: routes ?? policy.routes)
        let was = policy.runtime.enabled; swapPolicy(next)
        lock.unlock()
        if r.enabled && !was { counters.reset() }
        counters.bump { $0.filterRules = f.totalRuleCount; $0.filterBuilt = f.isEmpty ? nil : f.createdAt; $0.filteringEnabled = r.enabled }
        if !r.cacheEnabled { cache.clear() }
    }

    /// P2-A01: the segment ids of the filter in force and the settings in force, read together.
    public func heldSegments() -> (ids: [String], runtime: FilterSettings.Runtime) {
        lock.withLock { (policy.filter.segments.map(\.id), policy.runtime) }
    }

    public func setRuntime(_ r: FilterSettings.Runtime) { setRuntime(r, routes: nil) }
    func setRuntime(_ r: FilterSettings.Runtime, routes: CompiledRoutes?) {
        let x = RuntimeExceptions(r)
        lock.lock(); let was = policy.runtime.enabled; swapPolicy(Policy(policy.filter, r, x, routes: routes ?? policy.routes)); lock.unlock()
        if r.enabled && !was { counters.reset() }      // statistics describe filtering: counting starts when it is switched on
        counters.bump { $0.filteringEnabled = r.enabled }
        if !r.cacheEnabled { cache.clear() }
    }
    /// Installs `next`; the caller holds `lock`. The routing generation moves only when the set of route identities changes, so a
    /// filter or settings change leaves in-flight queries and cached answers on unchanged routes alone.
    private func swapPolicy(_ next: Policy) {
        if next.routes.signature != policy.routes.signature { routeGeneration += 1 }
        policy = next; policyGeneration += 1
    }
    /// Replaces only the routes (start-time migration of Build 66 forwarders when no settings were saved).
    func setRoutes(_ routes: CompiledRoutes) {
        lock.withLock { swapPolicy(Policy(policy.filter, policy.runtime, policy.exceptions, routes: routes)) }
    }
    /// The routes in force (the base the next compilation reuses identities and clients from).
    func routesInForce() -> CompiledRoutes { lock.withLock { policy.routes } }
    /// Clients no route uses any more: queries already sent on them get the drain grace, then they close.
    func retire(_ clients: [any DNSUpstream]) {
        guard !clients.isEmpty else { return }
        let grace = drainGrace
        Task { try? await Task.sleep(for: grace); for u in clients { await u.close() } }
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
    /// The system's private (supplemental match) domains changed, for example a VPN connected. Phase 4 (D1): the cache is not cleared.
    /// A name that is now private takes a private route, and the cache serves an answer only for the route it was stored under, so an
    /// earlier public answer can never answer it; the main resolver's other answers stay.
    public func setDiscoveredPrivateDomains(_ domains: [String]) {
        // The index is built outside the lock; it is installed only over the state it was built from (a concurrent update in between
        // makes this one start again from that update, so no domain or hold-down is lost).
        while true {
            let (base, version) = lock.withLock { (privatePolicy, privatePolicyVersion) }
            guard base.discovered != domains else { return }
            var next = base
            next.setDiscovered(domains)
            let installed: Bool = lock.withLock {
                guard privatePolicyVersion == version else { return false }
                privatePolicy = next; privatePolicyVersion &+= 1; policyGeneration += 1; routeGeneration += 1
                return true
            }
            if installed { return }
        }
    }
    /// Bumped with every installed `privatePolicy`, so an update built outside the lock knows whether its base is still current.
    private var privatePolicyVersion = 0
    /// The bare-client seam (tests, and the shape Build 66 forwarders had): private-network routes for whole domains, each answered by
    /// the given client, replacing the routes in force. Clients no longer used drain, then close. Neither the cache nor the remembered
    /// failures are cleared: both are keyed by route identity, and a replaced route has a new one.
    func setForwarders(_ list: [(domain: String, upstream: any DNSUpstream, name: String)]) {
        let retired: [any DNSUpstream] = lock.withLock {
            let built = RouteCompiler.compile(forwarders: list, previous: policy.routes)
            swapPolicy(Policy(policy.filter, policy.runtime, policy.exceptions, routes: built.routes))
            return built.retired
        }
        retire(retired)
    }
    public func privateDomainsReport() -> PrivateDomainsReport {
        lock.withLock {
            let fwd = policy.routes.entries.compactMap { e -> (String, String)? in
                guard e.route.network == .privateNetwork, e.route.match == .domainAndSubdomains, let t = e.target else { return nil }
                return (e.route.domain, t.displayName)
            }
            return PrivateDomainsReport(discovered: privatePolicy.privateDomains(), forwarders: Dictionary(fwd, uniquingKeysWith: { a, _ in a }))
        }
    }

    /// P4-R09: what queries showed of each resolver the routes in force use, by its key in the policy's targets. Read only for a
    /// status report, from the list the commit built (`CompiledRoutes.resolverKeys`), never per query.
    /// P4-R11: each record is read against the network generation in use now, so evidence from an earlier network is never current.
    public func routeResolverHealth() -> [String: RouteResolverHealth] {
        let (keys, network) = lock.withLock { (policy.routes.resolverKeys, networkGeneration) }
        guard !keys.isEmpty else { return [:] }
        let boot = exceptionClock().bootSession
        var out: [String: RouteResolverHealth] = [:]
        out.reserveCapacity(keys.count)
        for (k, t) in keys { out[k] = t.health.snapshot(network: network, bootSession: boot) }
        return out
    }

    /// D36-08: the network path changed. The current resolver's connections were opened on the old route; they are retired so the next
    /// query connects on the current one (through a VPN that just came up, or directly after it went down), and failures remembered
    /// from the old route are forgotten. The resolver, its statistics era and the cache are unchanged.
    public func networkPathChanged() async {
        let (u, fwd) = lock.withLock {
            networkGeneration += 1; recoveryWatch = nil
            health.consecutiveAnswers = 0           // P3-02: recovery is shown by answers on the current network
            return (upstream, policy.routes.upstreams)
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

    /// P4-R09, P4-R11: one exchange through a route's resolver, for the network generation it was sent on, at a continuous-clock reading.
    /// Not inlined, as `noteUpstream`: in the asynchronous exchange it enlarged the frame by one allocation per exchange (measured in
    /// Release, Build 71 review round).
    @inline(never) private func noteRoute(_ h: RouteTargetHealth, answered: Bool, network: Int) {
        h.note(answered: answered, network: network, continuous: exceptionClock().continuous)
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
    /// Phase 4: route changes no longer empty the failure cache (each route has its own key), so a failure from an exchange that ran
    /// across a routing change is not remembered: it describes the policy it started under (as a late answer is not cached). Checked
    /// and recorded under the pipeline lock, so a change cannot land in between (the failure cache's lock is only ever taken inside).
    private func recordFailure(_ key: FailureKey, cause: String, epoch: Int, generation: Int) {
        lock.withLock {
            guard generation == routeGeneration else { return }
            failures.record(key, cause: cause, epoch: epoch)
        }
    }

    private func storeIfCurrent(_ p: DNSWire.Parsed, _ r: [UInt8], _ ttl: UInt32, _ seen: Int, generation: Int, route: UInt64, signals: ResolverSignals) {
        lock.lock(); defer { lock.unlock() }
        guard seen == epoch, generation == routeGeneration else { return }
        cache.store(p, response: r, ttl: ttl, epoch: epoch, route: route, signals: signals)
    }
    /// The resolver serving queries right now, for the status report.
    public func currentUpstream() -> (any DNSUpstream)? { lock.lock(); defer { lock.unlock() }; return upstream }
    /// P4-ABC-09: the routes' clients close too (their connections with them); the routes stay, and a route used again builds a new one.
    public func stop() {
        inspector.stop()          // Batch D: inspection never outlives the proxy, and never resumes
        lock.lock(); let old = upstream; upstream = nil; epoch += 1; cache.clear(); let routed = policy.routes.upstreams; lock.unlock()
        Task {
            await old?.close()
            for u in routed { await (u as? LazyUpstream)?.release() }
        }
    }
    /// P4-R05: the exception ends in force, read once (for the status report; nothing per query). nil when the routes in force were
    /// published without exceptions.
    func exceptionTerms() -> ExceptionTermsReport? {
        let policy = lock.withLock { self.policy }
        guard let published = policy.routes.source?.exceptions, !published.isEmpty else { return nil }
        let c = exceptionClock()
        var left = policy.exceptions.local.remainingByID(at: c)
        for e in policy.routes.entries {
            if let x = e.exception, let end = x.expiry, let l = end.remaining(at: c) { left[x.id] = min(left[x.id] ?? l, l) }
        }
        return ExceptionTermsReport(published: published.map(\.id), left: left, continuous: c.continuous, bootSession: c.bootSession)
    }
    /// Queries waiting for admission (tests: a query is known to be queued, not merely started).
    func admissionWaiting() async -> Int { await gate.waitingCount }
    /// Session counters (since the proxy started, across every resolver it has used). What the Filtering screen shows.
    public func stats() -> DNSProxyStats { counters.snapshot() }
    /// Phase 6 Batch A: the session's traffic numbers, and the shared cache's size and turnover.
    public func sessionTraffic() -> TrafficSummary { counters.sessionTrafficSummary() }
    public func cacheSummary() -> CacheSummary { var c = cache.summary(); c.enabled = state().runtime.cacheEnabled; return c }
    /// Counters for the resolver serving now, and for the ones before it (most recent last).
    public func currentEra() -> ResolverEra { counters.currentEraView() }
    /// The current resolver activation's number only (Batch C: a lookup notes whether the resolver changed while it ran).
    func currentEraGeneration() -> Int { lock.withLock { eraRef.generation } }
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
        /// Batch B: the query's one reading of the exception clocks, shared by its filtering and its routing; nil when no exception in
        /// force ends (then none is read).
        let clock: ExceptionClock?
        /// Batch D: the query inspection session when one is running.
        let inspecting: UInt64?
        var filter: CompiledFilter { policy.filter }
        var runtime: FilterSettings.Runtime { policy.runtime }
        var exceptions: RuntimeExceptions { policy.exceptions }
        func route(_ qname: [UInt8], qtype: UInt16) -> PrivateRoute { DNSFilterPipeline.route(qname, qtype: qtype, policy.routes, privatePolicy, clock: clock) }
        /// The local exception allowing `name` now, if any.
        func exception(for name: [UInt8]) -> LocalExceptions.Hit? { policy.exceptions.local.match(name, at: clock) }
    }
    /// The route for one name: the DS query for home.arpa or service.arpa itself goes to the main resolver (RFC 8375, RFC 9665);
    /// everything else follows `RouteResolver` (Build 66's order, Phase 4 routes).
    static func route(_ qname: [UInt8], qtype: UInt16, _ routes: CompiledRoutes, _ discovered: PrivateDomainPolicy, clock: ExceptionClock?) -> PrivateRoute {
        if qtype == 43, PrivateDomains.isPublicDS(String(decoding: qname, as: UTF8.self), qtype: qtype) { return .publicResolver }
        return RouteResolver.route(qname, routes: routes, discovered: discovered.index, now: .now, clock: clock)
    }
    private func state(now: Date? = nil) -> Snapshot {
        lock.lock()
        let (policy, upstream, epoch, eraRef, privatePolicy) = (self.policy, self.upstream, self.epoch, self.eraRef, self.privatePolicy)
        let (routeGeneration, policyGeneration, networkGeneration) = (self.routeGeneration, self.policyGeneration, self.networkGeneration)
        let inspecting = self.inspecting
        lock.unlock()
        // Outside the pipeline lock: the clock has its own, and recomputes only at a schedule boundary or a clock/time-zone change.
        let active: ActiveSegments = policy.clock.isInert ? [] : policy.clock.active(at: now ?? Date())
        var clock: ExceptionClock? = nil
        if policy.needsExceptionClock { clock = exceptionClock(); if let now { clock?.wall = now } }
        return Snapshot(policy: policy, upstream: upstream, epoch: epoch, eraRef: eraRef, privatePolicy: privatePolicy,
                        routeGeneration: routeGeneration, policyGeneration: policyGeneration, networkGeneration: networkGeneration, active: active,
                        clock: clock, inspecting: inspecting)
    }
    /// A45-01: true when the routing has not changed since generation `seen`, or the name still takes the same route under the new
    /// routing. Costs one locked integer read unless the routing actually changed.
    private func routeStillCurrent(_ route: PrivateRoute, seen: Int, qname: [UInt8], qtype: UInt16) -> Bool {
        let (gen, routes, discovered) = lock.withLock { (routeGeneration, policy.routes, privatePolicy) }
        guard gen != seen else { return true }
        return Self.sameRoute(route, Self.route(qname, qtype: qtype, routes, discovered, clock: routes.hasTemporary ? exceptionClock() : nil))
    }
    /// Phase 4: two forwarding decisions are the same route only when they are the same route instance (identities are never reused,
    /// and a changed route or resolver gets a new one).
    static func sameRoute(_ a: PrivateRoute, _ b: PrivateRoute) -> Bool {
        switch (a, b) {
        case (.publicResolver, .publicResolver), (.privateWithoutForwarder, .privateWithoutForwarder): return true
        case (.local(let x), .local(let y)): return x == y
        case (.forward(let f), .forward(let g)): return f.id == g.id
        case (.unavailable(let x, let p), .unavailable(let y, let q)): return x == y && p == q
        default: return false
        }
    }

    /// Counts the failure by cause, notes whether it happened during the cold-start window, and answers SERVFAIL locally.
    /// `cached` marks a failure answered from the failure cache (RFC 9520 §3.2), which says so with EDE 13 Cached Error.
    private func fail(_ cause: String, _ q: [UInt8], era: QueryTicket? = nil, cached: Bool = false) -> Data? {
        era?.trace?.note { $0.decision = .failed; $0.failure = cause; if cached { $0.source = .rememberedFailure } }
        lock.lock(); let cold = ContinuousClock.now - upstreamSince < Self.warmupWindow; lock.unlock()
        counters.bump(era) { $0.failed += 1; $0.failedBy[cause, default: 0] += 1; if cold { $0.failedInWarmup += 1 } }
        let code: UInt16 = cached ? 13 : cause == FailureCause.noResolver ? 14 : (cause.hasPrefix("network") || cause.contains("timeout") || cause.contains("closed")
                           || cause.contains("refused") || cause.contains("reset") || cause.contains("TLS") ? 23 : 0)
        return DNSWire.servfail(query: q, infoCode: code, text: "DNS Resolver: \(cached ? "recent failure: " : "")\(cause)").map { Data($0) }
    }

    // MARK: Exceptions (Batch B)

    /// The exception clocks (a test seam: tests move them to cross an expiry or set the wall clock back).
    var exceptionClock: @Sendable () -> ExceptionClock = { ExceptionClock.now() }

    /// The temporary exceptions a decision depended on: the local one that allowed the name and the route's. Empty for permanent ones.
    struct ExceptionTerms: Sendable {
        var local: LocalExceptions.Hit?
        var routed: ExceptionExpiry?
        init(local: LocalExceptions.Hit?, route: PrivateRoute) {
            self.local = local?.isPermanent == false ? local : nil
            if case .forward(let f) = route { routed = f.exception?.expiry }
        }
        var isEmpty: Bool { local == nil && routed == nil }
        /// Seconds the decision still holds at `c` (`.infinity`: indefinitely), or nil when it has ended.
        func remaining(at c: ExceptionClock) -> TimeInterval? {
            var left = TimeInterval.infinity
            if let local { guard let l = local.remaining(at: c) else { return nil }; left = min(left, l) }
            if let routed { guard let r = routed.remaining(at: c) else { return nil }; left = min(left, r) }
            return left
        }
    }
    enum Delivery: Equatable { case deliver, ended, signedOutlasts }
    /// Batch B: a decision that depended on a temporary exception is delivered only while that exception still holds (`.ended`: the
    /// client gets SERVFAIL and its retry is decided afresh), and the client may keep the answer no longer than the exception lasts:
    /// every record TTL above the time left is lowered to it. That covers an answer's records, a CNAME chain and an alias answer's
    /// records, and the SOA of a negative answer (whose cache time is the lower of the SOA's TTL and its MINIMUM field, RFC 2308 §3 and §5, so
    /// lowering the TTL bounds it; MINIMUM is left as published). OPT is not a record with a TTL and is left alone. DNSSEC signatures
    /// stay valid: an RRSIG covers its RRset with the TTL set to the RRSIG's Original TTL field, which is never changed (RFC 4034
    /// §3.1.8.1, RFC 4035 §5.3.2), and a validator caches for at most the lower of the two (RFC 4035 §5.3.3).
    ///
    /// A transaction-signed reply (TSIG, RFC 8945 §4.3; SIG(0), RFC 2931 §3) is never modified, because its signature covers the TTLs:
    /// it is delivered unchanged when no TTL in it outlasts the exception, and otherwise refused (`.signedOutlasts`), never handed
    /// over with a TTL longer than the exception allows. (A signed query under a temporary exception is refused before it is sent.)
    private func delivery(_ terms: ExceptionTerms, _ r: inout [UInt8]) -> Delivery {
        guard !terms.isEmpty else { return .deliver }
        guard let left = terms.remaining(at: exceptionClock()) else { return .ended }
        guard left.isFinite, let rp = DNSWire.parse(r) else { return .deliver }
        let limit = UInt32(max(0, left.rounded(.down)))
        if DNSWire.isTransactionSigned(rp) {
            return rp.records.contains { $0.type != 41 && $0.type != 250 && $0.type != 24 && $0.ttl > limit } ? .signedOutlasts : .deliver
        }
        DNSWire.capTTLs(&r, rp, to: limit)
        return .deliver
    }
    /// EDE texts are at most 80 bytes (`DNSWire.reply`).
    static let signedUnderExceptionText = "DNS Resolver: a signed query cannot use a temporary exception"
    static let signedOutlastsText = "DNS Resolver: the signed answer would outlast the temporary exception"
    /// The reply for a decision that cannot be delivered (nil: it can).
    private func undeliverable(_ d: Delivery, _ q: [UInt8], era: QueryTicket?) -> Data?? {
        switch d {
        case .deliver: return nil
        case .ended: return .some(fail(FailureCause.routingChanged, q, era: era))
        case .signedOutlasts:
            era?.trace?.note { $0.decision = .refusedLocally }
            counters.bump(era) { $0.rewritten += 1 }
            return .some(DNSWire.refused(query: q, infoCode: 21, text: Self.signedOutlastsText).map { Data($0) })
        }
    }
    /// A route that belongs to a temporary exception is used to send only while the exception holds.
    private func routeHolds(_ route: PrivateRoute) -> Bool {
        guard case .forward(let f) = route, let e = f.exception?.expiry else { return true }
        return e.remaining(at: exceptionClock()) != nil
    }
    /// P4-ABC-04: a decision a local exception allowed holds only while the policy in force still has an exception for the name. nil: the
    /// policy has not changed since `seen` (one locked integer read), or nothing depended on an exception; `.some(nil)`: none covers the
    /// name now (removed, replaced by one that does not cover it, or ended); `.some(hit)`: the one that covers it now, whose terms apply.
    private func exceptionNow(_ hit: LocalExceptions.Hit?, seen: Int, name: [UInt8]) -> LocalExceptions.Hit?? {
        guard hit != nil else { return nil }
        let (gen, policy) = lock.withLock { (policyGeneration, policy) }
        guard gen != seen else { return nil }
        return .some(policy.exceptions.local.match(name, at: policy.needsExceptionClock ? exceptionClock() : nil))
    }
    /// P4-R02: asked just before each transport write of a query a local exception allowed (after admission, and again before a retry):
    /// true while an exception still covers the name. Nothing is read for a query no exception allowed; for one that did, one locked
    /// integer read, plus one clock reading only for a temporary exception or a changed policy.
    private func exceptionHolds(_ hit: LocalExceptions.Hit?, seen: Int, name: [UInt8]) -> Bool {
        guard let hit else { return true }
        if let now = exceptionNow(hit, seen: seen, name: name) { return now != nil }
        return hit.isPermanent || hit.remaining(at: exceptionClock()) != nil
    }
    /// How long an answer on `route` may be cached: no longer than its exception lasts.
    private func cacheTTL(_ ttl: UInt32, route: PrivateRoute) -> UInt32 {
        guard case .forward(let f) = route, let e = f.exception?.expiry else { return ttl }
        guard let left = e.remaining(at: exceptionClock()) else { return 0 }
        return min(ttl, UInt32(max(0, left.rounded(.down))))
    }

    // MARK: Resolution

    public func resolve(_ queryData: Data) async -> Data? { await resolve(queryData, afterStateCapture: nil) }

    /// `afterStateCapture` is a test seam that runs right after the query has captured the resolver, filter, settings and epoch it
    /// will use, so a test can change them at exactly the moment a real race would.
    func resolve(_ queryData: Data, afterStateCapture: (@Sendable () async -> Void)?) async -> Data? {
        await resolve(queryData, afterStateCapture: afterStateCapture, trace: nil)
    }

    /// Phase 6 Batch C: a diagnostic lookup, through exactly the same path as any query. `trace` records what happened; the lookup is not
    /// counted in the statistics or resolver health, and it never starts an exchange that ordinary queries join (`DiagnosticLookup`).
    func diagnosticResolve(_ queryData: Data, trace: LookupTrace) async -> Data? {
        await resolve(queryData, afterStateCapture: nil, trace: trace)
    }

    private func resolve(_ queryData: Data, afterStateCapture: (@Sendable () async -> Void)?, trace: LookupTrace?) async -> Data? {
        let q = [UInt8](queryData)
        guard let p = DNSWire.parse(q), !p.isResponse else { return nil }
        let arrival = ContinuousClock.now
        let snap = state()
        guard let session = snap.inspecting else {
            return await resolve(queryData, q, p, arrival: arrival, snap: snap, afterStateCapture: afterStateCapture, trace: trace)
        }
        // Batch D: inspection is on. The query goes through exactly the same path, with a trace that only observes (an app's query is
        // counted and treated as usual); the entry is offered to the inspector, which keeps it only if this session is still running.
        let observed = trace ?? LookupTrace(diagnostic: false)
        let reply = await resolve(queryData, q, p, arrival: arrival, snap: snap, afterStateCapture: afterStateCapture, trace: observed)
        let c = (ContinuousClock.now - arrival).components
        let micros = UInt64(clamping: c.seconds) &* 1_000_000 &+ UInt64(clamping: c.attoseconds / 1_000_000_000_000)
        inspector.record(session: session, .observed(p, reply: reply, trace: observed.state, micros: micros,
                                                     fromLookupTool: observed.diagnostic, fresh: observed.fresh))
        return reply
    }

    private func resolve(_ queryData: Data, _ q: [UInt8], _ p: DNSWire.Parsed, arrival: ContinuousClock.Instant, snap: Snapshot,
                         afterStateCapture: (@Sendable () async -> Void)?, trace: LookupTrace?) async -> Data? {
        let fresh = trace?.fresh == true
        let (filter, runtime, upstream, seenEpoch, eraRef) = (snap.filter, snap.runtime, snap.upstream, snap.epoch, snap.eraRef)
        await afterStateCapture?()
        let era = counters.ticket(eraRef, trace: trace)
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

        // Phase 5 Batch D: the query as the resolver will receive it (`MessagePrivacy`): a Client Subnet with an address, a cookie,
        // keepalive and the client's padding are removed from an ordinary query. The cache, the remembered failures, the coalescer and
        // every exchange use this form, so those values neither leave the Mac nor split cache entries or shared exchanges. Locally made
        // answers still answer the client's own query. A signed or unusual query is left exactly as it is.
        let (uq, up) = MessagePrivacy.upstreamQuery(q, p, addZeroPrefix: Self.addsZeroPrefixSubnet)
        let upstreamData = up.ednsOptionCodes == p.ednsOptionCodes ? queryData : Data(uq)

        // Signals that would move DNS off the proxy: RFC 9462 discovery (macOS upgrades to the network's encrypted resolver,
        // bypassing the proxy), Firefox's DoH canary, and optionally iCloud Private Relay. Answered locally.
        if let guardAnswer = Self.guardAnswer(p, runtime) {
            trace?.note { $0.decision = .protocolGuard; $0.source = .local }
            counters.bump(era) { $0.rewritten += 1 }
            return Data(DNSWire.reply(query: q, p, guardAnswer))
        }

        // The precedence model (Documentation/Filtering-syntax.md), query stage: rewrite, temporary exception, then the rule tiers.
        let filtering = runtime.enabled && !filter.isEmpty(active: snap.active)
        var originalAllowed = false
        var localHit: LocalExceptions.Hit?
        var routeFound: PrivateRoute?
        if filtering {
            let verdict = filter.verdict(name: p.qname, qtype: p.qtype, active: snap.active)
            if case .rewrite(let list) = verdict {
                if case .cname(let target)? = list.first {
                    // P1-A04, F3-02: one eligibility for both ways an alias is answered (the alias itself for CNAME and ANY, the
                    // followed chain for every other type), so an unusual query is refused whatever type it asks for.
                    guard Self.aliasEligible(p) else {
                        trace?.note { $0.decision = .refusedLocally; $0.source = .local }
                        counters.bump(era) { $0.rewritten += 1 }
                        return DNSWire.refused(query: q, infoCode: 21, text: Self.aliasIneligibleText).map { Data($0) }
                    }
                    if p.qtype != 5, p.qtype != 255 {
                        trace?.note { $0.decision = .rewritten; $0.source = .local }
                        return await answerAlias(q, p, upstream: up, first: target, snap, era: era, arrival: arrival)     // counts its own outcome
                    }
                }
                trace?.note { $0.decision = .rewritten; $0.source = .local }
                counters.bump(era) { $0.rewritten += 1 }
                return Data(DNSWire.rewritten(query: q, p, list))
            }
            // P4-ABC-03: an exception never applies inside a private network (a private route, a locally served zone, a VPN's domain),
            // whatever its kind: the name is filtered as if there were none, and its upstream part is never chosen there either. The route
            // is worked out here only for a name an exception covers, and used below.
            var hit = snap.exception(for: p.qname)
            if hit != nil {
                let r = snap.route(p.qname, qtype: p.qtype)
                routeFound = r
                if r.isPrivate { hit = nil }
            }
            if let hit {
                trace?.note { $0.exception = hit.isPermanent ? .permanent : .temporary }
                localHit = hit
                originalAllowed = true          // tier 4: overrides every block rule; rebinding protection still applies to the answer
            } else {
                switch verdict {
                case .blocked:
                    trace?.note { $0.decision = .blockedByRule; $0.source = .local }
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
        let route = routeFound ?? snap.route(p.qname, qtype: p.qtype)
        trace?.noteRoute(route, mainResolver: eraRef.name)
        switch route {
        case .local(let zone):
            trace?.note { $0.decision = .localZone; $0.source = .local }
            counters.bump(era) { $0.rewritten += 1 }
            return Data(Self.localZoneAnswer(q, p, qname: String(decoding: p.qname, as: UTF8.self), zone: zone))
        case .privateWithoutForwarder:
            trace?.note { $0.decision = .privateWithoutResolver; $0.source = .local }
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: private domain; no encrypted resolver is configured for it").map { Data($0) }
        case .unavailable:
            trace?.note { $0.decision = .routeUnavailable; $0.source = .local }
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: Self.routeUnavailableText).map { Data($0) }
        case .forward, .publicResolver: break
        }

        var terms = ExceptionTerms(local: localHit, route: route)
        // A transaction signature covers the TTLs, so an answer to a signed query could not be limited to a temporary exception's time:
        // refused, visibly, before anything is sent. Permanent exceptions and everything else keep their signed queries as before.
        if !terms.isEmpty, DNSWire.isTransactionSigned(p) {
            trace?.note { $0.decision = .refusedLocally; $0.source = .local }
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, infoCode: 21, text: Self.signedUnderExceptionText).map { Data($0) }
        }
        trace?.note { $0.cache = fresh ? .bypassed : !runtime.cacheEnabled ? .off : DNSCache.isCacheable(up) ? .miss : .notCacheable }
        if runtime.cacheEnabled, !fresh, let cached = cache.entry(up, id: p.id, epoch: seenEpoch, route: route.cacheRoute), var hp = DNSWire.parse(cached.bytes) {
            trace?.note { $0.cache = .hit; $0.source = .cache }
            var hit = cached.bytes
            (hit, hp) = MessagePrivacy.clientReply(hit, hp, upstream: up, client: p, count: uq.count)
            if let trace {
                var seen = cached.signals; seen.formUnion(ResolverSignals.of(hit, hp))
                trace.noteResolverReply(seen, answer: AnswerClass.of(hit, hp, signals: seen), rcode: hp.fullRcode)
            }
            // The entry was stored for this route instance; if the routing has changed since, the name's new route answers.
            guard routeStillCurrent(route, seen: snap.routeGeneration, qname: p.qname, qtype: p.qtype) else {
                return fail(FailureCause.routingChanged, q, era: era)
            }
            // P4-ABC-01: the cache keeps answers across changes of the private domains (D1), so a cached public answer is checked again,
            // as a fresh one is, against the private domains in force now: one whose alias now leads into a private domain is refused.
            let aliases = route.checksAliases ? DNSWire.aliasTargets(hit, hp) : nil
            if let aliases, aliasesIntoPrivate(aliases, hit, hp, qname: p.qname) {
                era.trace?.note { $0.decision = .aliasIntoPrivate }
                counters.bump(era) { $0.rewritten += 1 }
                return DNSWire.refused(query: q, text: "DNS Resolver: the public answer aliases into a private domain").map { Data($0) }
            }
            // The response stage runs on every cache hit too: the cache holds the resolver's answer, never a filtered one.
            if let blocked = responseBlock(q, p, hit, hp, snap, nameAllowed: originalAllowed, publicAnswer: route.publicAnswer, aliases: aliases, trace: trace) {
                counters.bump(era) { $0.blocked += 1 }
                return Data(blocked)
            }
            // P4-R02: another task may have removed or replaced the exception after this query captured the policy (nothing here
            // awaits, but a policy is published from other threads). The same check as a fresh answer's: nothing is read for a query no
            // exception allowed, one locked integer read for one that did.
            if let now = exceptionNow(localHit, seen: snap.policyGeneration, name: p.qname) {
                guard let now else { return fail(FailureCause.routingChanged, q, era: era) }
                terms.local = now.isPermanent ? nil : now
            }
            var signals = cached.signals
            signals.formUnion(ResolverSignals.of(hit, hp))
            let answer = AnswerClass.of(hit, hp, signals: signals), rcode = hp.fullRcode
            if let refusal = undeliverable(delivery(terms, &hit), q, era: era) { return refusal }
            let took = ContinuousClock.now - arrival
            trace?.note { $0.decision = .resolverAnswer }
            counters.bump(era, { $0.cached += 1; $0.allowed += 1 }, traffic: { $0.delivered(answer, rcode: rcode, elapsed: took, fromCache: true) })
            return Data(hit)
        }
        if runtime.cacheEnabled, DNSCache.isCacheable(up) { counters.traffic(era) { $0.cacheMisses &+= 1 } }

        let forwarded: RouteTargetHealth? = if case .forward(let f) = route { f.health } else { nil }
        let target: any DNSUpstream
        let routeName: String
        if case .forward(let f) = route { target = f.upstream; routeName = "route:\(f.id)" }
        else { guard let upstream else { return fail(FailureCause.noResolver, q, era: era) }; target = upstream; routeName = "resolver" }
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
        let failureKey: FailureKey? = DNSCache.isCacheable(up) ? FailureKey(up, route: routeName, generation: 0, network: snap.networkGeneration) : nil
        // Fresh answer (a diagnostic lookup the user asked for, within its limits) asks again even after a recent failure.
        if let failureKey, !fresh, let cause = failures.recent(failureKey, epoch: seenEpoch) { return fail(cause, q, era: era, cached: true) }
        // The deadline runs from the moment the query arrived, so time spent waiting for admission is part of it.
        let deadline = arrival + queryDeadline
        let routeGen = snap.routeGeneration, policyGen = snap.policyGeneration, qtype = p.qtype, qname = p.qname, heldBy = localHit
        let exchange: @Sendable () async -> QueryCoalescer.Outcome = { [self] in
            await self.exchange(upstreamData, up, target: target, forwarded: forwarded, failureKey: failureKey, seenEpoch: seenEpoch, era: era,
                                routeGeneration: routeGen, network: snap.networkGeneration, deadline: deadline,
                                routeCurrent: { self.routeStillCurrent(route, seen: routeGen, qname: qname, qtype: qtype) && self.routeHolds(route)
                                    && self.exceptionHolds(heldBy, seen: policyGen, name: qname) })
        }
        // R5: an identical query already in flight on the same route, under the same generations, shares its exchange.
        let outcome: QueryCoalescer.Outcome
        if !fresh, let key = QueryCoalescer.key(query: uq, up, route: routeName, target: target as AnyObject, resolverGeneration: seenEpoch,
                                        networkGeneration: snap.networkGeneration, policyGeneration: snap.policyGeneration) {
            guard deadline > ContinuousClock.now else { return fail(FailureCause.overloaded, q, era: era) }
            // The exchange enforces the deadline of the query that started it (earlier than any later waiter's), and records a
            // timeout as a failure (RFC 9520); a waiter's own cancellation reaches the coalescer directly. No second timer is needed.
            trace?.note { $0.source = .exchange }
            if let shared = await coalescer.run(key, joinOnly: trace?.diagnostic == true, joined: { trace?.note { $0.source = .sharedExchange }; counters.traffic(era) { $0.sharedLookups &+= 1 } },
                                                exchange: exchange) { outcome = shared }
            else { outcome = await exchange() }          // a bound was reached: this query makes its own exchange
        } else {
            trace?.note { $0.source = .exchange }
            outcome = await exchange()
        }
        guard case .reply(var r, let rp, let signals) = outcome else {
            if case .failure(let cause) = outcome { return fail(cause, q, era: era) }
            return fail(FailureCause.invalidReply, q, era: era)
        }
        // Phase 6 Batch A: the class and RCODE of the reply as the resolver sent it, read before its bytes are changed below.
        let answer = AnswerClass.of(r, rp, signals: signals), rcode = rp.fullRcode
        trace?.noteResolverReply(signals, answer: answer, rcode: rcode)
        // A45-01: the private domains or forwarders changed while this was in flight and the name now takes another route (a VPN
        // connected, a forwarder was added, replaced or removed). The answer from the old route is not delivered (clients and the
        // system cache would keep it): the client gets SERVFAIL, asks again, and that query takes the new route.
        guard routeStillCurrent(route, seen: snap.routeGeneration, qname: p.qname, qtype: p.qtype) else { return fail(FailureCause.routingChanged, q, era: era) }
        if let now = exceptionNow(localHit, seen: snap.policyGeneration, name: p.qname) {
            guard let now else { return fail(FailureCause.routingChanged, q, era: era) }
            terms.local = now.isPermanent ? nil : now
        }
        // This client's own transaction ID (the reply may come from another client's identical query).
        DNSWire.setID(&r, p.id)

        // A public answer whose alias chain leads into a private domain is not returned or cached: public data never answers for a
        // private name. (The public resolver followed the alias itself; that part is outside this app's control.) The alias targets
        // are read once, for this check and the response stage.
        let aliases = route.checksAliases ? DNSWire.aliasTargets(r, rp) : nil        // a private network's answer is not checked here
        if let aliases, aliasesIntoPrivate(aliases, r, rp, qname: p.qname) {
            era.trace?.note { $0.decision = .aliasIntoPrivate }
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: the public answer aliases into a private domain").map { Data($0) }
        }
        if let blocked = responseBlock(q, p, r, rp, snap, nameAllowed: originalAllowed, publicAnswer: route.publicAnswer, aliases: aliases, trace: trace) {
            counters.bump(era) { $0.blocked += 1 }
            return Data(blocked)
        }
        // A reply from a resolver that was replaced while the query was in flight is still returned to its caller, but never
        // stored: the cache must only hold answers from the resolver now in use.
        if runtime.cacheEnabled, !fresh, let ttl = DNSWire.cacheTTL(r, rp) {
            storeIfCurrent(up, r, cacheTTL(ttl, route: route), seenEpoch, generation: snap.routeGeneration, route: route.cacheRoute, signals: signals)
        }
        // What the resolver said about its own exchange with this proxy (a server cookie, keepalive, padding, a Client Subnet nobody
        // sent it) is not relayed to the app. The cache made the same decisions for itself above.
        r = MessagePrivacy.clientReply(r, rp, upstream: up, client: p, count: uq.count).0
        if let refusal = undeliverable(delivery(terms, &r), q, era: era) { return refusal }
        // A SERVFAIL or REFUSED the resolver itself returned is delivered to the client unchanged but is not an allowed query: each
        // has its own bucket, so a resolver that declines lookups is visible in the counts and the failure summary.
        let took = ContinuousClock.now - arrival
        trace?.note { $0.decision = .resolverAnswer }
        counters.bump(era, {
            switch rp.rcode {
            case 2: $0.upstreamServfail += 1
            case 5: $0.upstreamRefused += 1
            default: $0.allowed += 1
            }
        }, traffic: { $0.delivered(answer, rcode: rcode, elapsed: took, fromCache: false) })
        return Data(r)
    }

    /// One upstream exchange: admission, the query with the remaining time, and the shared validator. Records resolver health and
    /// remembered failures once per exchange, however many queries share it. Never repairs a reply: anything that is not a complete
    /// answer to exactly this question is a failure (GHSA-4qjf-2hgm-92q6, RFC 5452 §9.1).
    /// `routeCurrent` is asked once the query is admitted, just before anything is sent (A45-01): a query that waited while the
    /// private domains or forwarders changed under it is not sent on its old route (a name that just became private never goes to
    /// the public resolver from here). That is a local decision, not the resolver's failure, so it is not remembered as one.
    private func exchange(_ queryData: Data, _ p: DNSWire.Parsed, target: any DNSUpstream, forwarded: RouteTargetHealth?, failureKey: FailureKey?,
                          seenEpoch: Int, era: QueryTicket?, routeGeneration generation: Int, network: Int, deadline: ContinuousClock.Instant,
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
        // Phase 6 Batch A: what the transport removes from the reply (EDE codes), and the exchange's own time, from the send.
        let notes = ExchangeNotes(), sent = ContinuousClock.now
        // B46-01: the same check travels with the query into the transport, which repeats it at the actual write and before any retry.
        // P3-08: so does the deadline, so a connection attempt inside never plans past it. It is bound inside the timed operation, not
        // around `withTimeout`: a binding around it is copied into each of its child tasks (3 allocations per lookup, measured).
        do {
            (reply, fromPrimary) = try await SendPermit.$current.withValue(routeCurrent) {
                try await withTimeout(remaining) { try await QueryBudget.$context.withValue(.init(deadline: deadline, notes: notes)) { try await target.queryReportingSource(queryData) } }
            }
        } catch {
            await gate.leave()
            let quiet = era?.trace?.diagnostic == true
            // Phase 6 Batch B: an exchange that was started counts as one, however it ended; one withdrawn before its send does not.
            if !(error is SendPermit.Withdrawn) { counters.traffic(era) { $0.exchanges &+= 1 } }
            // Withdrawn at the send, or failed after the name's route changed: a local decision, not this resolver's failure.
            if error is SendPermit.Withdrawn || !routeCurrent() { return .failure(FailureCause.routingChanged) }
            if error is CancellationError { return .failure(FailureCause.classify(error)) }
            let cause = FailureCause.classify(error)
            // Phase 6 Batch C: a diagnostic lookup's failure is reported to it, not recorded as health or remembered.
            if quiet { return .failure(cause) }
            // A forwarder says nothing about the main resolver; its own record notes it (P4-R09).
            if let forwarded { noteRoute(forwarded, answered: false, network: network) } else { noteUpstream(.failed, epoch: seenEpoch, network: network) }
            if let failureKey { recordFailure(failureKey, cause: cause, epoch: seenEpoch, generation: generation) }
            return .failure(cause)
        }
        await gate.leave()
        let r = [UInt8](reply)
        // A reply must be a complete answer to this exact question; anything else is dropped as invalid, and it is the resolver's
        // failure, not its success: health is recorded only after the reply has been checked.
        // Phase 5 Batch D: BADCOOKIE to a query that carried no cookie (RFC 7873 §5.2.3) is a failed exchange like any other unusable
        // reply: not cached, not retried with a cookie.
        guard let rp = DNSWire.validateReply(query: p, reply: r), !MessagePrivacy.isUnsolicitedBadCookie(rp, query: p) else {
            counters.traffic(era) { $0.exchanges &+= 1 }
            if era?.trace?.diagnostic == true { return .failure(FailureCause.invalidReply) }
            if let forwarded { noteRoute(forwarded, answered: false, network: network) } else { noteUpstream(.failed, epoch: seenEpoch, network: network) }
            if let failureKey { recordFailure(failureKey, cause: FailureCause.invalidReply, epoch: seenEpoch, generation: generation) }
            return .failure(FailureCause.invalidReply)
        }
        if era?.trace?.diagnostic == true {
            // Phase 6 Batch C: not resolver health. Recorded only for the lookup itself.
        } else if let forwarded { noteRoute(forwarded, answered: true, network: network) } else {
            var q = Hasher(); q.combine(p.qname); q.combine(p.qtype); q.combine(p.qclass)
            noteUpstream(rp.fullRcode == 0 || rp.fullRcode == 3 ? .answered : .resolverError, epoch: seenEpoch, question: q.finalize(),
                         fromPrimary: fromPrimary, network: network)
            // P3-01: the same proof the active verification asks for (a sound NOERROR or NXDOMAIN reply), from the chosen resolver.
            if fromPrimary, rp.fullRcode == 0 || rp.fullRcode == 3 { noteRecovery(network: network, epoch: seenEpoch) }
        }
        // Phase 6 Batch A: once per exchange, however many lookups share it, under the activation of the lookup that started it.
        var signals = ResolverSignals.of(r, rp)
        signals.formUnion(notes.signals)
        let took = ContinuousClock.now - sent
        counters.traffic(era) { $0.exchanged(took, signals: signals) }
        return .reply(r, rp, signals)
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
        let (routes, discovered) = lock.withLock { (policy.routes, privatePolicy) }
        return (targets + substituted).contains { RouteResolver.route($0, routes: routes, discovered: discovered.index, now: .now).isPrivate }      // private dominance does not depend on exceptions
    }

    static let routeUnavailableText = "DNS Resolver: the encrypted resolver chosen for this domain is not available; nothing was sent elsewhere"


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
                               aliases: (targets: [[UInt8]], malformed: Bool)? = nil, trace: LookupTrace? = nil) -> [UInt8]? {
        let filter = snap.filter, runtime = snap.runtime
        guard runtime.enabled else { return nil }
        if !filter.isEmpty(active: snap.active), !nameAllowed {
            let (targets, badTargets) = aliases ?? DNSWire.aliasTargets(r, rp)
            var addresses: [[UInt8]] = [], badAddresses = false
            if filter.hasAddressRules(active: snap.active) { (addresses, badAddresses) = DNSWire.answerAddresses(r, rp) }
            if badTargets || badAddresses { trace?.note { $0.decision = .blockedByAnswerRule }; return DNSWire.blocked(query: q, p, mode: runtime.blockMode) }
            switch filter.responseDecision(qtype: p.qtype, aliasTargets: targets, addresses: addresses, active: snap.active) {
            case .pass: break
            case .alias, .address: trace?.note { $0.decision = .blockedByAnswerRule }; return DNSWire.blocked(query: q, p, mode: runtime.blockMode)
            }
        }
        // For a rewrite to an alias the answer belongs to the target too: an exception or special-use name on either side exempts it.
        func exempt(_ n: [UInt8]) -> Bool { snap.exceptions.rebindingExempt(n) || PrivateDomains.isSpecialUse(String(decoding: n, as: UTF8.self)) }
        if runtime.rebindingProtection, publicAnswer, !exempt(p.qname), !(aliasTarget.map(exempt) ?? false) {
            let (addresses, bad) = DNSWire.answerAddresses(r, rp)
            if bad || addresses.contains(where: RebindingRanges.isNonPublic) {
                trace?.note { $0.decision = .blockedByRebindingProtection }
                return DNSWire.reply(query: q, p, .init(rcode: .noError, soaZone: String(decoding: p.qname, as: UTF8.self),
                                                        ede: (code: 15, text: "DNS Resolver: the answer pointed to a non-public address (rebinding protection)")))
            }
        }
        return nil
    }

    /// Longest alias chain a rewrite may build (CNAME rewrites that lead to more CNAME rewrites).
    static let maxAliasHops = RuleInspector.maxAliasHops
    /// Phase 5 (Build 76): an ordinary EDNS query without a Client Subnet, or whose subnet was removed, is sent with the RFC 7871
    /// zero-prefix request ("do not use my address"). Batch G measured it on every shipped resolver: none failed or slowed, and it
    /// stopped resolvers that otherwise pass this network's own subnet to authoritative servers (crosswalk §23). A client's own
    /// zero-prefix request is kept as it is; a signed or unusual query is not changed. A query without EDNS (ordinary macOS lookups)
    /// is left as it is here and gets the request in the OPT record the transport adds for padding (`QueryPadding.pad`, Build 78).
    static let addsZeroPrefixSubnet = true

    /// A name rewritten to an alias (`$dnsrewrite=alias.example`, a `host = alias` mapping): follow further alias rewrites locally
    /// (at most `maxAliasHops`, loops refused), then resolve the last name like any query (its own route, the cache, the resolver),
    /// filter that answer, and reply with the CNAME chain in front of it. Never marked as validated; EDE 4 says it was made here.
    private func answerAlias(_ q: [UInt8], _ p: DNSWire.Parsed, upstream up: DNSWire.Parsed, first: [UInt8], _ snap: Snapshot, era: QueryTicket, arrival: ContinuousClock.Instant) async -> Data? {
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
        var currentHit: LocalExceptions.Hit?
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
            if let hit = snap.exception(for: current), !snap.route(current, qtype: p.qtype).isPrivate { currentHit = hit; currentAllowed = true; break }
            if v == .blocked { era.trace?.note { $0.decision = .blockedByRule }; counters.bump(era) { $0.blocked += 1 }; return Data(DNSWire.blocked(query: q, p, mode: snap.runtime.blockMode)) }
            currentAllowed = v == .allowed
            break
        }
        let name = String(decoding: current, as: UTF8.self)
        let route = snap.route(current, qtype: p.qtype)
        let target: any DNSUpstream, forwarded: RouteTargetHealth?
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
        case .unavailable:
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: Self.routeUnavailableText).map { Data($0) }
        case .forward(let f): target = f.upstream; forwarded = f.health
        case .publicResolver:
            guard let u = snap.upstream else { return fail(FailureCause.noResolver, q, era: era) }
            target = u; forwarded = nil
        }
        let sub = DNSWire.query(name: current, qtype: p.qtype, like: up)      // Batch D: the Client Subnet as sent upstream
        guard let sp = DNSWire.parse(sub) else { return fail(FailureCause.invalidReply, q, era: era) }
        var answer: ([UInt8], DNSWire.Parsed)
        // The same order as a direct query: the route must still hold (A45-01), public data never answers for a private name, then
        // the response stage, and only then is a fresh answer stored.
        let fresh: Bool
        let freshAnswer = era.trace?.fresh == true        // Fresh answer: no cache read or write for the alias target either
        var hopSignals = ResolverSignals()
        if snap.runtime.cacheEnabled, !freshAnswer, let hit = cache.lookup(sp, id: sp.id, epoch: snap.epoch, route: route.cacheRoute), let hp = DNSWire.parse(hit) {
            answer = (hit, hp); fresh = false
        } else {
            let routeGen = snap.routeGeneration, policyGen = snap.policyGeneration, qtype = p.qtype, targetName = current, heldBy = currentHit
            let outcome = await exchange(Data(sub), sp, target: target, forwarded: forwarded, failureKey: nil, seenEpoch: snap.epoch, era: era,
                                         routeGeneration: routeGen, network: snap.networkGeneration, deadline: arrival + queryDeadline,
                                         routeCurrent: { self.routeStillCurrent(route, seen: routeGen, qname: targetName, qtype: qtype) && self.routeHolds(route)
                                             && self.exceptionHolds(heldBy, seen: policyGen, name: targetName) })
            guard case .reply(let r, let rp, let signals) = outcome else {
                if case .failure(let cause) = outcome { return fail(cause, q, era: era) }
                return fail(FailureCause.invalidReply, q, era: era)
            }
            answer = (r, rp); fresh = true; hopSignals = signals
        }
        let (r, rp) = answer
        guard routeStillCurrent(route, seen: snap.routeGeneration, qname: current, qtype: p.qtype) else { return fail(FailureCause.routingChanged, q, era: era) }
        let aliases = route.checksAliases ? DNSWire.aliasTargets(r, rp) : nil        // a private network's answer is not checked here
        if let aliases, aliasesIntoPrivate(aliases, r, rp, qname: current) {
            era.trace?.note { $0.decision = .aliasIntoPrivate }
            counters.bump(era) { $0.rewritten += 1 }
            return DNSWire.refused(query: q, text: "DNS Resolver: the public answer aliases into a private domain").map { Data($0) }
        }
        if let blocked = responseBlock(q, p, r, rp, snap, nameAllowed: currentAllowed, publicAnswer: route.publicAnswer, aliasTarget: current, aliases: aliases, trace: era.trace) {
            counters.bump(era) { $0.blocked += 1 }
            return Data(blocked)
        }
        if fresh, !freshAnswer, snap.runtime.cacheEnabled, let ttl = DNSWire.cacheTTL(r, rp) {
            storeIfCurrent(sp, r, cacheTTL(ttl, route: route), snap.epoch, generation: snap.routeGeneration, route: route.cacheRoute, signals: hopSignals)
        }
        guard rp.fullRcode == 0 || rp.fullRcode == 3, let records = DNSWire.answerRecords(r, rp),
              var reply = DNSWire.aliasReply(query: q, p, chain: chain, records: records, rcode: rp.fullRcode == 3 ? .nameError : .noError) else {
            return fail(rp.fullRcode == 2 ? FailureCause.aliasTargetFailed : FailureCause.invalidReply, q, era: era)
        }
        var terms = ExceptionTerms(local: currentHit, route: route)
        if let now = exceptionNow(currentHit, seen: snap.policyGeneration, name: current) {
            guard let now else { return fail(FailureCause.routingChanged, q, era: era) }
            terms.local = now.isPermanent ? nil : now
        }
        if let refusal = undeliverable(delivery(terms, &reply), q, era: era) { return refusal }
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
        let route = DomainHash.normalize(name).map { snap.route($0, qtype: request.qtype) } ?? .publicResolver
        // Exempt exactly where the response stage would be: an answer from a route that accepts private addresses, a name answered
        // or refused here (no resolver answer to check), or a special-use name.
        let answeredHere: Bool = { switch route { case .local, .privateWithoutForwarder, .unavailable: true; case .forward, .publicResolver: false } }()
        let exempt = !route.publicAnswer || answeredHere || PrivateDomains.isSpecialUse(name)
        let qtype = request.qtype
        var out = RuleInspector.inspect(request, filter: snap.filter, runtime: snap.runtime, exceptions: snap.exceptions, exemptFromRebinding: exempt,
                                     now: now, clock: snap.clock, source: .activePolicy, active: snap.active,
                                     exceptionApplies: { !snap.route($0, qtype: qtype).isPrivate },
                                     aliasGuard: { Self.guardAnswer(name: $0, snap.runtime) != nil },
                                     aliasRoute: { target in
            let t = String(decoding: target, as: UTF8.self)
            switch snap.route(target, qtype: qtype) {
            case .local: return "\(t) is in a locally served zone, so the whole answer is made here; nothing is sent to the resolver."
            case .privateWithoutForwarder: return "\(t) is a private domain with no encrypted resolver, so the query is refused; nothing is sent to the resolver."
            case .unavailable: return "\(t) is routed to an encrypted resolver that is not available, so the query is refused; nothing is sent elsewhere."
            case .forward, .publicResolver: return nil
            }
        })
        out.route = Self.explain(route, clock: snap.clock)
        return out
    }

    /// `clock`: the reading the test was decided at; an exception route's end is the one enforced at it (P4-R05).
    static func explain(_ route: PrivateRoute, clock: ExceptionClock? = nil) -> RouteExplanation {
        switch route {
        case .publicResolver: return RouteExplanation(kind: .mainResolver)
        case .forward(let f):
            var e = RouteExplanation(kind: f.privateNetwork ? .privateNetwork : .publicRoute, matchedDomain: f.domain, resolverName: f.targetName,
                                     acceptsPrivateAddresses: f.allowsPrivateAddresses)
            if let x = f.exception {
                e.exceptionID = x.id; e.fromException = true
                e.exceptionUntil = clock.flatMap { c in x.expiry?.remaining(at: c).map { c.wall.addingTimeInterval($0) } } ?? x.expiry?.until
            }
            return e
        case .local(let zone): return RouteExplanation(kind: .localZone, matchedDomain: zone, acceptsPrivateAddresses: true)
        case .privateWithoutForwarder: return RouteExplanation(kind: .privateWithoutResolver)
        case .unavailable(let d, _): return RouteExplanation(kind: .unavailable, matchedDomain: d)
        }
    }

    private func servfail(_ q: [UInt8]) -> Data? { DNSWire.servfail(query: q).map { Data($0) } }
}

import DNSCore
import DNSFilterCore
import Foundation

// Phase 4 Batch A: domain routing. One immutable table per committed policy, swapped with the filter and its settings; queries
// walk their name's label-aligned suffixes once (the filter's keyed hashing) and compare bytes on every candidate, so the cost
// grows with the number of labels in the name, not with the number of routes or locally served zones.

/// One random key for every route index in this process, so a query's suffix hashes are computed once and probed in each index.
/// The hash only narrows the search; every candidate is compared byte for byte.
enum RouteHash {
    static let key = HashKey.random()
    /// The longest query name (text form, escapes included) that is routed by its suffixes. A wire name is at most 255 octets, so
    /// even fully escaped it fits; anything longer is refused rather than routed (`RouteResolver`).
    static let limit = 1024
}

/// Domain names indexed for exact, label-aligned suffix lookups.
struct SuffixIndex<Value: Sendable>: Sendable {
    struct Slot: Sendable { let name: [UInt8]; let value: Value }
    private var slots: [UInt64: [Slot]] = [:]
    /// Test seam (as the filter's `degenerate` compile): every name hashes to 0, so every lookup is a full hash collision and only
    /// the byte comparison decides. Lookups must walk the name in the same mode (`RouteResolver` takes it from the route index).
    let degenerate: Bool
    init(degenerate: Bool = false) { self.degenerate = degenerate }
    var isEmpty: Bool { slots.isEmpty }

    mutating func insert(_ name: [UInt8], _ value: Value) {
        slots[degenerate ? 0 : DomainHash.hash(name, key: RouteHash.key), default: []].append(Slot(name: name, value: value))
    }
    /// Calls `body` for every value whose name is exactly `q[start...]` (`hash` is that suffix's hash).
    @inline(__always) func forEach(_ hash: UInt64, _ q: [UInt8], _ start: Int, _ body: (Value) -> Void) {
        guard let list = slots[hash] else { return }
        for s in list where Self.equal(q, start, s.name) { body(s.value) }
    }
    @inline(__always) static func equal(_ q: [UInt8], _ start: Int, _ n: [UInt8]) -> Bool {
        guard q.count - start == n.count else { return false }
        var i = 0
        while i < n.count { if q[start + i] != n[i] { return false }; i += 1 }
        return true
    }
}

/// The locally served zones (special-use names and private reverse zones), indexed once per process. Unchanged from Build 66.
enum LocalZones {
    struct Zone: Sendable { let name: String; let isLocalhost: Bool }
    static let index = build(degenerate: false)
    /// The same zones for collision tests; built only if a test asks for it.
    static let collidingIndex = build(degenerate: true)
    private static func build(degenerate: Bool) -> SuffixIndex<Zone> {
        var i = SuffixIndex<Zone>(degenerate: degenerate)
        for z in PrivateDomains.specialUse + PrivateDomains.reverseZones { i.insert(Array(z.utf8), Zone(name: z, isLocalhost: z == "localhost")) }
        return i
    }
}

/// A resolver that routes send to: one client per distinct configuration, shared by every route that names an equal one.
public final class RouteTarget: @unchecked Sendable {
    /// nil only for a target installed through the bare-client seam (`DNSFilterPipeline.setForwarders`).
    public let config: DNSProxyConfiguration?
    /// P4-R09: what queries showed of this resolver; kept with it while it stays in use, so a changed resolver starts with none.
    let health = RouteTargetHealth()
    public let upstream: any DNSUpstream
    public let displayName: String
    /// `config.identity`, computed once (a SHA-256 over the whole configuration: too costly to recompute for every route at every
    /// commit). nil with `config`.
    let fingerprint: String?
    init(config: DNSProxyConfiguration?, upstream: any DNSUpstream, displayName: String, fingerprint: String? = nil) {
        self.config = config; self.upstream = upstream; self.displayName = displayName
        self.fingerprint = config.map { fingerprint ?? $0.identity }
    }
}

/// P4-R09, P4-R11: the passive record behind `RouteResolverHealth`, written once per upstream exchange through the resolver (never per
/// cache hit, local answer or coalesced waiter) and read by the status report. Each observation carries the network generation its
/// query was sent on; network generations only grow, so a late reply from an earlier network than the latest evidence is counted in
/// the totals but changes nothing else. Nothing here sends anything or runs on a timer.
final class RouteTargetHealth: @unchecked Sendable {
    private let lock = NSLock()
    private var latest: (observation: RouteResolverHealth.Observation, network: Int)?
    private var streak = 0
    private var answered: UInt64 = 0, failed: UInt64 = 0
    func note(answered ok: Bool, network: Int, continuous: UInt64) {
        lock.withLock {
            if ok { answered &+= 1 } else { failed &+= 1 }
            if let l = latest, network < l.network { return }
            if latest?.network != network { streak = 0 }
            latest = (.init(answered: ok, continuous: continuous), network)
            streak = ok ? 0 : streak + 1
        }
    }
    /// The record as seen from `network`, the generation in use now.
    func snapshot(network: Int, bootSession: String?) -> RouteResolverHealth {
        lock.withLock {
            let current = latest.flatMap { $0.network == network ? $0.observation : nil }
            return RouteResolverHealth(current: current, consecutiveFailures: current == nil ? 0 : streak, lastObserved: latest?.observation,
                                       answered: answered, failed: failed, bootSession: bootSession)
        }
    }
}

/// One route of a committed policy. `id` names this route instance: it is part of the cache, coalescing and failure keys, it is kept
/// while the route and its resolver stay exactly equal, and it is never reused once the route changes or goes away.
struct RouteEntry: Sendable {
    let route: DomainRoute
    let id: UInt64
    let domainBytes: [UInt8]
    /// nil: the main resolver (a public carve-out), or a resolver that is missing (`missingTarget`).
    let target: RouteTarget?
    let missingTarget: Bool
    /// Batch B: the upstream part of an exception (`.upstream` or `.combined`). It applies only while the exception is active and is
    /// skipped once it ends, without a rebuild; an exception's identity is part of the route's, so a re-added exception never shares
    /// cached answers, coalesced exchanges or remembered failures with an earlier one.
    let exception: DomainException?
}

/// Route identities are allocated from one counter per process: an identity never comes back for a different route.
enum RouteIDs {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var next: UInt64 = 0
    static func make() -> UInt64 { lock.withLock { next &+= 1; return next } }
}

/// The routes of one committed policy, ready for lookups. Immutable.
final class CompiledRoutes: @unchecked Sendable {
    let entries: [RouteEntry]
    let index: SuffixIndex<Int>
    /// The policy these came from; nil when they came from the bare-client seam.
    let source: RoutingPolicy?
    /// The sorted route identities: two tables with equal signatures route every name the same way.
    let signature: [UInt64]
    /// Batch B: the local exceptions published with these routes, which replace the settings' Build 66 `temporaryExceptions`; nil when
    /// the policy carries no exceptions of its own (a Build 66 policy, migrated forwarders, the bare-client seam).
    let localExceptions: LocalExceptions?
    /// True when an entry here ends (an exception with an expiry): a query then takes one clock reading.
    let hasTemporary: Bool
    /// P4-R09: each resolver key of the policy with the resolver it names, once (at most `RoutingPolicy.maxTargets` and the keys that
    /// name an equal configuration), so a status report reads a handful of records instead of walking every route.
    let resolverKeys: [(key: String, target: RouteTarget)]

    /// `exceptions`: the exceptions in force (as anchored to this boot), when they are not exactly `source`'s own.
    init(entries: [RouteEntry], source: RoutingPolicy?, exceptions: [DomainException]?? = nil, degenerate: Bool = false) {
        self.entries = entries; self.source = source
        var i = SuffixIndex<Int>(degenerate: degenerate)
        for (k, e) in entries.enumerated() { i.insert(e.domainBytes, k) }
        index = i
        signature = entries.map(\.id).sorted()
        localExceptions = (exceptions ?? source?.exceptions).map(LocalExceptions.init(exceptions:))
        hasTemporary = entries.contains { $0.exception?.expiry != nil }
        var keys: [(key: String, target: RouteTarget)] = [], seen = Set<String>()
        for e in entries { if let k = e.route.target, let t = e.target, seen.insert(k).inserted { keys.append((k, t)) } }
        resolverKeys = keys
    }
    static let empty = CompiledRoutes(entries: [], source: .empty)

    /// Every distinct client the table uses.
    var upstreams: [any DNSUpstream] {
        var seen = Set<ObjectIdentifier>(), out: [any DNSUpstream] = []
        for e in entries { if let t = e.target, seen.insert(ObjectIdentifier(t.upstream as AnyObject)).inserted { out.append(t.upstream) } }
        return out
    }
}

/// Equality that decides whether a route keeps its identity across a republication: the route itself and its resolver, compared in
/// full (the configuration's SHA-256 fingerprint only narrows the hash lookup). `fingerprint` must be `config?.identity`; callers pass
/// the one already computed for the target.
struct RouteIdentity: Hashable {
    let route: DomainRoute
    let config: DNSProxyConfiguration?
    let client: ObjectIdentifier?            // only for the bare-client seam, which has no configuration
    var exception: DomainException? = nil
    var fingerprint: String? = nil
    func hash(into h: inout Hasher) { h.combine(route); h.combine(fingerprint); h.combine(client); h.combine(exception) }
    static func == (a: RouteIdentity, b: RouteIdentity) -> Bool {
        a.route == b.route && a.config == b.config && a.client == b.client && a.exception == b.exception
    }
}

/// A route's client, built on the first query that uses it. Until then a route costs its configuration only: no transport object,
/// dispatch queue, pacer registration or connection state (Batch A correction 2). Once built, every call goes to that one client.
/// After `close()` it never builds one (a late query on a retired route is refused, as by a closed client).
final class LazyUpstream: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var inner: (any DNSUpstream)?
    private var closed = false
    private let config: DNSProxyConfiguration
    private let make: @Sendable (DNSProxyConfiguration) -> any DNSUpstream
    init(config: DNSProxyConfiguration, make: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream) { self.config = config; self.make = make }

    /// True once a query (or a check that needs the transport) built the client.
    var isBuilt: Bool { lock.withLock { inner != nil } }
    private var built: (any DNSUpstream)? { lock.withLock { inner } }
    private func client() -> any DNSUpstream {
        lock.withLock {
            if let inner { return inner }
            if closed { return RefusedUpstream(reason: "This route's resolver was replaced.") }
            let c = make(config); inner = c; return c
        }
    }
    func query(_ message: Data) async throws -> Data { try await client().query(message) }
    func queryReportingSource(_ message: Data) async throws -> (reply: Data, fromPrimary: Bool) { try await client().queryReportingSource(message) }
    func close() async {
        let c: (any DNSUpstream)? = lock.withLock { closed = true; return inner }
        await c?.close()
    }
    /// P4-ABC-09: the proxy stopped. The client built so far is closed and forgotten, its connections with it; the route itself was not
    /// replaced, so a later query builds a new one (unlike `close()`, which retires the route for good).
    func release() async {
        let c: (any DNSUpstream)? = lock.withLock { defer { inner = nil }; return closed ? nil : inner }
        await c?.close()
    }
    func networkPathChanged() async { await built?.networkPathChanged() }
    func servingFromFallback() async -> Bool { await built?.servingFromFallback() ?? false }
    func negotiatedDetail() async -> String? { await built?.negotiatedDetail() }
    func transportSnapshot() async -> TransportTelemetry.Snapshot? { await built?.transportSnapshot() }
    func chainObservation() async -> [ChainMemberObservation]? { nil }
    /// Routes use the primary resolver alone (`makeSingle`): only DNS over QUIC puts ID 0 on the wire.
    var zeroesMessageID: Bool { built?.zeroesMessageID ?? (config.transport == .doq) }
}

enum RouteCompiler {
    struct Result {
        let routes: CompiledRoutes
        /// Clients made for this table: closed if the table is not committed.
        let created: [any DNSUpstream]
        /// Clients of the previous table that this one no longer uses: retired (drained, then closed) once it is committed.
        let retired: [any DNSUpstream]
    }

    /// Builds the table for `policy` (already validated). Unchanged routes keep their identities and unchanged resolvers keep their
    /// clients; nothing connects here (clients connect on first use).
    /// `exceptions` replaces `policy.exceptions` in the table (not in `source`, which stays as published): the extension passes them
    /// anchored to this boot (`ExceptionAnchors`), with Build 66's list converted when the policy has none of its own.
    /// `published`: the policy as saved, when `policy` is what could be restored of it (`RouteRecovery`); the table's `source`, so a
    /// later change that does not name routes keeps the owner's routes as saved.
    static func compile(_ policy: RoutingPolicy, exceptions: [DomainException]?? = nil, previous: CompiledRoutes, degenerate: Bool = false,
                        published: RoutingPolicy? = nil, make: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream) -> Result {
        let inForce = exceptions ?? policy.exceptions
        var oldTargets: [String: [RouteTarget]] = [:]
        for e in previous.entries { if let t = e.target, let fp = t.fingerprint { oldTargets[fp, default: []].append(t) } }
        var oldIDs: [RouteIdentity: UInt64] = [:]
        for e in previous.entries {
            oldIDs[RouteIdentity(route: e.route, config: e.target?.config, client: e.target?.config == nil ? e.target.map { ObjectIdentifier($0.upstream as AnyObject) } : nil,
                                 exception: e.exception, fingerprint: e.target?.fingerprint)] = e.id
        }

        // Each target's fingerprint once per compile (Batch C: recomputing it for every route made a commit of the largest routing
        // against the table in force take 23 ms instead of about 5).
        var fingerprints: [String: String] = [:]
        func fingerprint(_ key: String, _ c: DNSProxyConfiguration) -> String {
            if let f = fingerprints[key] { return f }
            let f = c.identity; fingerprints[key] = f; return f
        }
        var made: [String: [RouteTarget]] = [:]          // this compile's targets, by fingerprint (then full equality)
        var created: [any DNSUpstream] = []
        func target(for c: DNSProxyConfiguration, _ fp: String) -> RouteTarget {
            if let t = made[fp]?.first(where: { $0.config == c }) { return t }
            let t = oldTargets[fp]?.first(where: { $0.config == c }) ?? {
                let u = LazyUpstream(config: c, make: make); created.append(u)
                return RouteTarget(config: c, upstream: u, displayName: c.displayName, fingerprint: fp)
            }()
            made[fp, default: []].append(t)
            return t
        }
        func resolve(_ key: String?) -> (config: DNSProxyConfiguration?, fingerprint: String?, target: RouteTarget?) {
            guard let key, let c = policy.targets[key] else { return (nil, nil, nil) }
            let fp = fingerprint(key, c)
            return (c, fp, target(for: c, fp))
        }

        var entries: [RouteEntry] = []
        entries.reserveCapacity(policy.routes.count)
        for r in policy.routes {
            let (config, fp, t) = resolve(r.target)
            let identity = RouteIdentity(route: r, config: config, client: nil, fingerprint: fp)
            entries.append(RouteEntry(route: r, id: oldIDs[identity] ?? RouteIDs.make(), domainBytes: Array(r.domain.utf8),
                                      target: t, missingTarget: r.target != nil && t == nil, exception: nil))
        }
        // Batch B: the upstream part of each exception, as a public route that applies while the exception does.
        for x in inForce ?? [] where x.routesUpstream {
            let r = x.upstreamRoute
            let (config, fp, t) = resolve(x.target)
            let identity = RouteIdentity(route: r, config: config, client: nil, exception: x, fingerprint: fp)
            entries.append(RouteEntry(route: r, id: oldIDs[identity] ?? RouteIDs.make(), domainBytes: Array(r.domain.utf8),
                                      target: t, missingTarget: t == nil, exception: x))
        }
        let routes = CompiledRoutes(entries: entries, source: published ?? policy, exceptions: .some(inForce), degenerate: degenerate)
        let kept = Set(routes.upstreams.map { ObjectIdentifier($0 as AnyObject) })
        let retired = previous.upstreams.filter { !kept.contains(ObjectIdentifier($0 as AnyObject)) }
        return Result(routes: routes, created: created, retired: retired)
    }

    /// The bare-client seam (tests and the Build 66 forwarder path): private-network routes for whole domains, each answered by the
    /// given client, with rebinding exemption as Build 66 forwarders had. A route keeps its identity while its domain and client stay.
    static func compile(forwarders list: [(domain: String, upstream: any DNSUpstream, name: String)], previous: CompiledRoutes) -> Result {
        var oldIDs: [RouteIdentity: UInt64] = [:]
        for e in previous.entries { oldIDs[RouteIdentity(route: e.route, config: nil, client: e.target.map { ObjectIdentifier($0.upstream as AnyObject) })] = e.id }
        var entries: [RouteEntry] = []
        var seen = Set<String>()
        for f in list {
            guard let d = PrivateDomains.normalize(f.domain), seen.insert(d).inserted else { continue }
            let r = DomainRoute(domain: d, match: .domainAndSubdomains, network: .privateNetwork, target: f.name, allowsPrivateAddresses: true)
            let identity = RouteIdentity(route: r, config: nil, client: ObjectIdentifier(f.upstream as AnyObject))
            entries.append(RouteEntry(route: r, id: oldIDs[identity] ?? RouteIDs.make(), domainBytes: Array(d.utf8),
                                      target: RouteTarget(config: nil, upstream: f.upstream, displayName: f.name), missingTarget: false, exception: nil))
        }
        let routes = CompiledRoutes(entries: entries, source: nil)
        let kept = Set(routes.upstreams.map { ObjectIdentifier($0 as AnyObject) })
        return Result(routes: routes, created: [], retired: previous.upstreams.filter { !kept.contains(ObjectIdentifier($0 as AnyObject)) })
    }
}

/// Why a routing policy cannot be committed, in the owner's own terms (domains they configured); nil when it can.
public enum RouteValidator {
    public static func issue(_ policy: RoutingPolicy) -> String? {
        // P4-R01: resolver keys are identifiers; one with a control character could stand for the refused state.
        if policy.targets.keys.contains(where: unusableKey) { return "A resolver has an identifier that cannot be used." }
        var seen = Set<String>()
        for r in policy.routes { if let why = routeIssue(r, policy.targets, seen: &seen) { return why } }
        if let why = coverageIssue(policy.routes) { return why }
        // Exceptions: every cheap check first, for all of them; the public suffix list only when those pass.
        if let why = exceptionChecks(policy).lazy.compactMap({ $0 }).first { return why }
        // D8 at this side of the boundary too: what the app checked is checked again against the same bundled list, so a damaged saved
        // policy or a malformed request cannot carry an exception for a whole public suffix. Last, after every cheap check; the list is
        // read only for an exception not checked before, then released (`BroadDomainCheck`). Never per query.
        if let xs = policy.exceptions, !xs.isEmpty, let why = BroadDomainCheck.issues(xs.map { ($0.domain, $0.match) }).lazy.compactMap({ $0 }).first {
            return why
        }
        return nil
    }

    /// A resolver key that is empty or holds a control character (the refused state's key does).
    static func unusableKey(_ key: String) -> Bool { key.isEmpty || key.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F } }

    /// Why one route cannot be used on its own terms (its name, its kind, its resolver); `seen` catches a second route of the same kind.
    static func routeIssue(_ r: DomainRoute, _ targets: [String: DNSProxyConfiguration], seen: inout Set<String>) -> String? {
        guard RoutingPolicy.canonical(r.domain) == r.domain else { return "“\(r.domain)” is not a domain name in canonical form." }
        if PrivateDomains.isLocalhost(r.domain) { return "localhost is always answered on this Mac; it cannot be routed." }
        guard seen.insert("\(r.match.rawValue) \(r.domain)").inserted else { return "\(r.domain) has two routes of the same kind." }
        switch r.network {
        case .privateNetwork:
            guard r.target != nil else { return "The private-network route for \(r.domain) needs an encrypted resolver." }
        case .publicInternet:
            guard !r.allowsPrivateAddresses else { return "Only a private-network route may accept private addresses (\(r.domain))." }
        }
        if let key = r.target, unusableKey(key) { return "The resolver for \(r.domain) has an identifier that cannot be used." }
        if let key = r.target, let c = targets[key], let why = c.validationIssue { return "The resolver for \(r.domain) is not allowed: \(why)" }
        return nil
    }

    /// A public route that a private route or a locally served zone covers entirely would never apply: refused, not kept silently.
    static func coverageIssue(_ routes: [DomainRoute]) -> String? {
        let privates = routes.filter { $0.network == .privateNetwork }
        for r in routes where r.network == .publicInternet {
            if let p = privates.first(where: { covers($0.domain, $0.match, r.domain, r.match) }) {
                return "\(r.domain) is inside the private network \(p.domain); a public route there would never be used."
            }
            if let z = PrivateDomains.localZone(r.domain) {
                return "\(r.domain) is in \(z), which is answered on this Mac; route it as a private network instead."
            }
        }
        return nil
    }

    /// Batch B: why each exception cannot be used, in order (nil: it can), without the public suffix list. Never inside a private
    /// network or a locally served zone (those stay dominant), never two for the same name and match (the later one is the issue), and
    /// an upstream part always names its resolver.
    static func exceptionChecks(_ policy: RoutingPolicy) -> [String?] {
        let privates = policy.routes.filter { $0.network == .privateNetwork }
        var ids = Set<String>(), names = Set<String>()
        return (policy.exceptions ?? []).map { x -> String? in
            guard RoutingPolicy.canonical(x.domain) == x.domain else { return "“\(x.domain)” is not a domain name in canonical form." }
            if PrivateDomains.isLocalhost(x.domain) { return "localhost is always answered on this Mac; it cannot have an exception." }
            guard ids.insert(x.id).inserted else { return "Two exceptions share one identity." }
            guard names.insert("\(x.match.rawValue) \(x.domain)").inserted else { return "\(x.domain) has two exceptions of the same kind." }
            if let e = x.expiry, !(e.until > e.createdAt) { return "The exception for \(x.domain) ends before it starts." }
            if x.routesUpstream {
                guard let key = x.target else { return "The exception for \(x.domain) needs an encrypted resolver." }
                if unusableKey(key) { return "The resolver for the exception for \(x.domain) has an identifier that cannot be used." }
                if let c = policy.targets[key], let why = c.validationIssue { return "The resolver for the exception for \(x.domain) is not allowed: \(why)" }
            } else if x.target != nil { return "A local exception (\(x.domain)) does not send its queries to another resolver." }
            if let p = privates.first(where: { covers($0.domain, $0.match, x.domain, x.match) }) {
                return "\(x.domain) is inside the private network \(p.domain); an exception there would never be used."
            }
            if let z = PrivateDomains.localZone(x.domain) { return "\(x.domain) is in \(z), which is answered on this Mac; it cannot have an exception." }
            return nil
        }
    }

    /// Why each exception cannot be used, the public suffix list included (read once, for those the cheap checks pass).
    static func exceptionIssues(_ policy: RoutingPolicy) -> [String?] {
        var out = exceptionChecks(policy)
        let xs = policy.exceptions ?? []
        let pending = out.indices.filter { out[$0] == nil }
        guard !pending.isEmpty else { return out }
        for (k, why) in BroadDomainCheck.issues(pending.map { (xs[$0].domain, xs[$0].match) }).enumerated() { out[pending[k]] = why }
        return out
    }

    /// True when every name `inner` matches is also matched by `outer`.
    static func covers(_ outer: String, _ om: DomainRoute.Match, _ inner: String, _ im: DomainRoute.Match) -> Bool {
        let below = inner != outer && PrivateDomains.isUnder(inner, outer)
        switch om {
        case .domainAndSubdomains: return inner == outer || below
        case .exact: return im == .exact && inner == outer
        case .subdomainsOnly: return below || (inner == outer && im == .subdomainsOnly)
        }
    }
}

/// P4-ABC-02: routes saved by an earlier commit that no longer pass validation when they are read back (a later version tightened a
/// rule, a resolver is no longer allowed, the bundled public suffix list grew, or the copy is damaged in a way its checksum cannot
/// show). Every commit is validated, so this happens only at a restart, and the generation in force is the one to keep: an older one
/// would put an older filter in force and was validated under the same, now stricter, rules. What can be used safely is restored;
/// a route that cannot is refused (never sent to the main resolver, as a deleted resolver's domains are); an exception that cannot
/// is not applied (filtering and the main resolver decide its names again).
enum RouteRecovery {
    /// The resolver key a refused route names: never a key of `targets` (a key with a control character is refused at every commit and
    /// removed here from a saved copy), so the route compiles as `.unavailable`.
    static let refusedTarget = "\u{0}unavailable"

    /// What to put in force for `saved` (nil `note`: `saved` itself validates), and why, for the status report.
    static func restore(_ saved: RoutingPolicy) -> (inForce: RoutingPolicy, note: String?) {
        guard let why = RouteValidator.issue(saved) else { return (saved, nil) }
        var p = saved
        var refused = 0, dropped = 0
        // P4-R01: the routes for one name and kind are taken together, whatever their order or spelling. Copies that agree are one
        // route; copies that disagree cannot say which was meant, so the name is refused (a private network if any copy was one), and
        // no copy is chosen by its position.
        var order: [String] = [], groups: [String: [DomainRoute]] = [:]
        for r in saved.routes {
            // A name that cannot be read matches no query: nothing to keep or to refuse.
            guard let d = RoutingPolicy.canonical(r.domain), !PrivateDomains.isLocalhost(d) else { dropped += 1; continue }
            var x = r; x.domain = d
            let k = "\(x.match.rawValue) \(d)"
            if groups[k] == nil { order.append(k) }
            groups[k, default: []].append(x)
        }
        var seen = Set<String>()
        p.routes = order.map { k in
            let copies = groups[k]!
            var x = copies[0]
            if copies.dropFirst().contains(where: { $0 != x }) {
                if copies.contains(where: { $0.network == .privateNetwork }) { x.network = .privateNetwork }
                x.target = Self.refusedTarget; x.allowsPrivateAddresses = false; refused += 1
                seen.insert(k)
            } else if RouteValidator.routeIssue(x, saved.targets, seen: &seen) != nil {
                x.target = Self.refusedTarget; x.allowsPrivateAddresses = false; refused += 1
            }
            dropped += copies.count - 1
            return x
        }
        // A public route a private route or a local zone covers never applies (the resolver's order decides it), so it is kept as is.
        // The reserved key never names a resolver, whatever was saved under it.
        let used = Set(p.routes.compactMap(\.target) + (saved.exceptions ?? []).compactMap(\.target))
        p.targets = saved.targets.filter { used.contains($0.key) && $0.key != Self.refusedTarget }
        var left = 0
        if let xs = saved.exceptions {
            let issues = RouteValidator.exceptionIssues(p)
            p.exceptions = zip(xs, issues).filter { $0.1 == nil }.map(\.0)
            left = xs.count - (p.exceptions?.count ?? 0)
        }
        var parts: [String] = []
        if refused > 0 { parts.append("\(refused) route\(refused == 1 ? " is" : "s are") refused (nothing is sent to another resolver)") }
        if dropped > 0 { parts.append("\(dropped) unreadable or repeated route\(dropped == 1 ? " is" : "s are") left out") }
        if left > 0 { parts.append("\(left) exception\(left == 1 ? " is" : "s are") not applied") }
        let what = parts.isEmpty ? "the rest is in force" : parts.joined(separator: "; ") + ", until routes are saved again"
        return (p, "The saved domain routes could not be restored as saved: \(why) \(what.prefix(1).uppercased() + what.dropFirst()).")
    }
}

/// The routing decision for one query name.
struct RouteForward: Sendable {
    let upstream: any DNSUpstream
    let domain: String
    let id: UInt64
    let privateNetwork: Bool
    let allowsPrivateAddresses: Bool
    let targetName: String
    /// The exception this route belongs to, if any (its end is checked again before sending and before delivery).
    let exception: DomainException?
    /// P4-R09: where exchanges through this route are recorded.
    let health: RouteTargetHealth
}

enum RouteResolver {
    /// Build 66's order, kept: localhost (fixed); private-network routes (longest); locally served zones; VPN-declared domains
    /// (refused visibly); and only when none of those covers the name, public routes and carve-outs (longest); else the main
    /// resolver. Within a length, an exact or subdomains-only route is more specific than a domain-and-subdomains one.
    /// Batch B: an exception's route applies only while the exception is active at `clock` (the query's one reading); with a nil
    /// clock only permanent exceptions apply. Within a length, an exception's route comes before a configured route.
    static func route(_ qname: [UInt8], routes: CompiledRoutes, discovered: SuffixIndex<ContinuousClock.Instant?>,
                      now: @autoclosure () -> ContinuousClock.Instant, clock exceptionClock: ExceptionClock? = nil) -> PrivateRoute {
        let s = scan(qname, routes: routes, discovered: discovered, now: now(), clock: exceptionClock)
        if s.unroutable { return .privateWithoutForwarder }      // cannot be routed by suffix: never sent anywhere
        if s.localhost { return .local(zone: "localhost") }
        if s.priv >= 0 { return decide(routes.entries[s.priv]) }
        if let zone = s.zone { return .local(zone: zone) }
        if s.vpn { return .privateWithoutForwarder }
        if s.pub >= 0 { return decide(routes.entries[s.pub]) }
        return .publicResolver
    }

    /// Batch F (D-F2): what decides a name, before it becomes a route: which compiled entry (by index), which locally served zone, a
    /// VPN-declared domain or the main resolver. The status card's preview uses this; `route` reads the same scan in the same order,
    /// so the card cannot follow a different order from the one queries take.
    enum Selection: Equatable {
        /// Too long to route by suffix: never sent anywhere.
        case unroutable
        case localhost
        case privateEntry(Int)
        case zone(String)
        case declared
        case publicEntry(Int)
        case main
    }

    static func select(_ qname: [UInt8], routes: CompiledRoutes, discovered: SuffixIndex<ContinuousClock.Instant?>,
                       now: @autoclosure () -> ContinuousClock.Instant, clock exceptionClock: ExceptionClock? = nil) -> Selection {
        let s = scan(qname, routes: routes, discovered: discovered, now: now(), clock: exceptionClock)
        if s.unroutable { return .unroutable }
        if s.localhost { return .localhost }
        if s.priv >= 0 { return .privateEntry(s.priv) }
        if let zone = s.zone { return .zone(zone) }
        if s.vpn { return .declared }
        if s.pub >= 0 { return .publicEntry(s.pub) }
        return .main
    }

    /// One walk over the name's suffixes: everything that covers it, as plain values (inlined into both callers, so the per-query
    /// path builds no intermediate value).
    @inline(__always)
    private static func scan(_ qname: [UInt8], routes: CompiledRoutes, discovered: SuffixIndex<ContinuousClock.Instant?>,
                             now: @autoclosure () -> ContinuousClock.Instant, clock exceptionClock: ExceptionClock?)
        -> (unroutable: Bool, localhost: Bool, priv: Int, zone: String?, vpn: Bool, pub: Int) {
        guard qname.count <= RouteHash.limit else { return (true, false, -1, nil, false, -1) }
        var localhost = false
        var zone: String?
        var priv = -1, privLen = -1, privRank = -1
        var pub = -1, pubLen = -1, pubRank = -1
        var vpn = false
        let hasRoutes = !routes.index.isEmpty, hasVPN = !discovered.isEmpty
        var clock: ContinuousClock.Instant?
        let degenerate = routes.index.degenerate
        assert(!hasVPN || discovered.degenerate == degenerate, "indexes probed together must hash alike")
        let zones = degenerate ? LocalZones.collidingIndex : LocalZones.index
        DomainHash.forEachSuffix(qname, key: RouteHash.key, degenerate: degenerate, limit: RouteHash.limit) { h, start in
            let len = qname.count - start
            zones.forEach(h, qname, start) { z in if z.isLocalhost { localhost = true }; zone = z.name }
            if hasRoutes {
                routes.index.forEach(h, qname, start) { i in
                    let entry = routes.entries[i], r = entry.route
                    switch r.match {
                    case .domainAndSubdomains: break
                    case .exact: guard start == 0 else { return }
                    case .subdomainsOnly: guard start > 0 else { return }
                    }
                    if let x = entry.exception, let e = x.expiry { guard let c = exceptionClock, e.remaining(at: c) != nil else { return } }
                    let rank = (r.match == .domainAndSubdomains ? 0 : 1) + (entry.exception != nil ? 2 : 0)
                    if r.network == .privateNetwork {
                        if len > privLen || (len == privLen && rank > privRank) { priv = i; privLen = len; privRank = rank }
                    } else if len > pubLen || (len == pubLen && rank > pubRank) { pub = i; pubLen = len; pubRank = rank }
                }
            }
            if hasVPN, !vpn {
                discovered.forEach(h, qname, start) { deadline in
                    guard let d = deadline else { vpn = true; return }
                    let t = clock ?? now(); clock = t
                    if d > t { vpn = true }
                }
            }
            return true
        }
        return (false, localhost, priv, zone, vpn, pub)
    }

    private static func decide(_ e: RouteEntry) -> PrivateRoute {
        guard let t = e.target else {
            return e.missingTarget ? .unavailable(domain: e.route.domain, privateNetwork: e.route.network == .privateNetwork) : .publicResolver
        }
        return .forward(RouteForward(upstream: t.upstream, domain: e.route.domain, id: e.id, privateNetwork: e.route.network == .privateNetwork,
                                     allowsPrivateAddresses: e.route.allowsPrivateAddresses, targetName: t.displayName, exception: e.exception,
                                     health: t.health))
    }
}

extension RoutingPolicy {
    /// Build 66's forwarders as routes: private networks, the domain and its subdomains, private addresses accepted (as they were).
    /// Target keys are derived from the resolver's fingerprint, so equal resolvers share one key. Entries Build 66 itself would have
    /// skipped (not a domain, or a resolver the strict policy refuses) are skipped the same way.
    static func fromLegacy(_ list: [ConditionalForwarder]) -> RoutingPolicy {
        var p = RoutingPolicy()
        var seen = Set<String>()
        for f in list {
            guard let d = PrivateDomains.normalize(f.domain).flatMap(RoutingPolicy.canonical), f.resolver.isPermitted, seen.insert(d).inserted else { continue }
            // P4-R03: a key already naming another resolver in this list is never reused for this one.
            var key = f.resolver.profileID ?? Self.identityKey(f.resolver, in: p.targets)
            if let held = p.targets[key], held != f.resolver { key = Self.identityKey(f.resolver, in: p.targets) }
            p.targets[key] = f.resolver
            p.routes.append(DomainRoute(domain: d, match: .domainAndSubdomains, network: .privateNetwork, target: key, allowsPrivateAddresses: true))
        }
        return p
    }

    /// A key for `c` from its identity that names no other resolver in `targets` (or `also`).
    static func identityKey(_ c: DNSProxyConfiguration, in targets: [String: DNSProxyConfiguration],
                            also: [String: DNSProxyConfiguration] = [:]) -> String {
        let base = "legacy-" + String(c.identity.prefix(16))
        var k = base, n = 1
        while let other = targets[k] ?? also[k], other != c { n += 1; k = "\(base)-\(n)" }
        return k
    }

    /// The routes Build 66 can express (private networks for a whole domain), for its `forwarders.json`, so a rolled-back extension
    /// keeps its private forwarders.
    var legacyForwarders: [ConditionalForwarder] {
        routes.compactMap { r in
            guard r.network == .privateNetwork, r.match == .domainAndSubdomains, let key = r.target, let c = targets[key] else { return nil }
            return ConditionalForwarder(domain: r.domain, resolver: c)
        }
    }
}

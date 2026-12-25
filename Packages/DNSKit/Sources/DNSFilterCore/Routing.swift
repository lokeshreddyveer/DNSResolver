import DNSCore
import Foundation

/// Phase 4 Batch A: which encrypted resolver answers a domain (split DNS). The app writes these; the extension receives them inside
/// the versioned settings it commits with the filter (`FilterSettings.Runtime.routing`), so a change to the routes and a change to the
/// filtering settings are applied together or not at all.
public struct DomainRoute: Codable, Sendable, Hashable {
    /// Which names under `domain` the route covers.
    public enum Match: String, Codable, Sendable, CaseIterable {
        /// The domain and every name below it.
        case domainAndSubdomains
        /// The domain itself only.
        case exact
        /// Names below the domain, not the domain itself.
        case subdomainsOnly
    }
    /// What kind of namespace the domain is. Not a security exemption by itself: see `allowsPrivateAddresses`.
    public enum Network: String, Codable, Sendable, CaseIterable {
        /// A private network's names (an intranet, a lab): answered only by the resolver chosen here, never by a public one. Takes
        /// precedence over every public route and over locally served zones, as Build 66 forwarders did.
        case privateNetwork
        /// Ordinary internet names sent to another encrypted resolver. Applies only where no private, local or VPN name covers the
        /// name being looked up.
        case publicInternet
    }

    /// Canonical form: lower case, internationalized labels as A-labels (punycode), no trailing dot.
    public var domain: String
    public var match: Match
    public var network: Network
    /// The key of the resolver in `RoutingPolicy.targets`. nil sends the names to the main resolver (a carve-out from a broader
    /// public route); only a public route may have none. A key with no resolver behind it makes the route fail visibly.
    public var target: String?
    /// Answers may hold private, loopback or link-local addresses: rebinding protection does not apply to them. Never implied by
    /// the route's kind; only a private-network route may set it.
    public var allowsPrivateAddresses: Bool

    public init(domain: String, match: Match = .domainAndSubdomains, network: Network, target: String?, allowsPrivateAddresses: Bool = false) {
        self.domain = domain; self.match = match; self.network = network; self.target = target; self.allowsPrivateAddresses = allowsPrivateAddresses
    }

    enum CodingKeys: String, CodingKey { case domain, match, network, target, allowsPrivateAddresses }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        domain = try c.decode(String.self, forKey: .domain)
        match = try c.decode(Match.self, forKey: .match)
        network = try c.decode(Network.self, forKey: .network)
        target = try c.decodeIfPresent(String.self, forKey: .target)
        allowsPrivateAddresses = try c.decodeIfPresent(Bool.self, forKey: .allowsPrivateAddresses) ?? false
        guard domain.utf8.count <= RoutingPolicy.maxNameBytes, (target?.utf8.count ?? 0) <= RoutingPolicy.maxTargetKeyBytes else {
            throw DecodingError.dataCorruptedError(forKey: .domain, in: c, debugDescription: "too long")
        }
    }
}

/// The routes and the resolvers they name, published and committed as one unit.
public struct RoutingPolicy: Codable, Sendable, Equatable {
    public var routes: [DomainRoute]
    /// Resolver configurations by key (a profile or catalogue identifier). Several keys may hold equal configurations; the extension
    /// then keeps one connection set for them.
    public var targets: [String: DNSProxyConfiguration]
    /// Phase 4 Batch B: exceptions (local, upstream or both), committed with the routes so a combined exception is applied, and
    /// expires, as one. When present (even empty) they replace the settings' Build 66 `temporaryExceptions`, which then are only the
    /// copy a rolled-back version reads; nil (a Build 66 policy, migrated forwarders) leaves those in force.
    public var exceptions: [DomainException]?

    public init(routes: [DomainRoute] = [], targets: [String: DNSProxyConfiguration] = [:], exceptions: [DomainException]? = nil) {
        self.routes = routes; self.targets = targets; self.exceptions = exceptions
    }
    public static let empty = RoutingPolicy()
    public var isEmpty: Bool { routes.isEmpty && (exceptions ?? []).isEmpty }

    /// The limits for what the owner adds (owner decision D4: initial safety limits; nothing is allocated up front to reach them).
    public static let maxRoutes = 256
    public static let maxTargets = 8
    /// Hard bounds for anything decoded from XPC or disk. Above the owner's limits so that a configuration migrated from Build 66
    /// (which had no limit on forwarders) is kept rather than dropped; the settings message's own size bound applies as well.
    public static let hardMaxRoutes = 512
    public static let hardMaxTargets = 64
    public static let maxNameBytes = 253
    public static let maxTargetKeyBytes = 128
    /// Owner decision D4: at most 64 exceptions (initial safety limit); the decode bound is a hard safety bound only.
    public static let maxExceptions = 64
    public static let hardMaxExceptions = 256

    enum CodingKeys: String, CodingKey { case routes, targets, exceptions }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        let r = try c.decodeIfPresent([DomainRoute].self, forKey: .routes) ?? []
        let t = try c.decodeIfPresent([String: DNSProxyConfiguration].self, forKey: .targets) ?? [:]
        let x = try c.decodeIfPresent([DomainException].self, forKey: .exceptions)
        guard Self.withinHardBounds(routes: r.count, targets: t, exceptions: x?.count ?? 0) else {
            throw DecodingError.dataCorruptedError(forKey: .routes, in: c, debugDescription: "too many routes, resolvers or exceptions")
        }
        routes = r; targets = t; exceptions = x
    }

    /// Phase 5 (P5-05): the bounds every policy must meet to be read back, checked where one is decoded and where one is built in
    /// memory (the Build 66 forwarder call), so a policy that could be saved can always be restored.
    public var isWithinHardBounds: Bool { Self.withinHardBounds(routes: routes.count, targets: targets, exceptions: exceptions?.count ?? 0) }
    static func withinHardBounds(routes: Int, targets: [String: DNSProxyConfiguration], exceptions: Int) -> Bool {
        routes <= hardMaxRoutes && targets.count <= hardMaxTargets && exceptions <= hardMaxExceptions
            && targets.keys.allSatisfy({ !$0.isEmpty && $0.utf8.count <= maxTargetKeyBytes })
    }

    /// The canonical form of a domain the owner typed, or nil when it is not a usable domain name. Internationalized names are
    /// converted to A-labels (the same conversion the filter uses), so they match what is on the wire. Addresses are refused.
    public static func canonical(_ input: String) -> String? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let bare = trimmed.hasSuffix(".") ? String(trimmed.dropLast()) : trimmed
        guard !bare.isEmpty, !DNSProxyConfiguration.isIPLiteral(bare), !bare.hasPrefix(".") else { return nil }
        guard let bytes = DomainHash.normalize(bare) else { return nil }
        let s = String(decoding: bytes, as: UTF8.self)
        // A name of digits and dots only would be read as an address by most software.
        guard !s.split(separator: ".").allSatisfy({ $0.allSatisfy(\.isNumber) }) else { return nil }
        return s
    }
}

// MARK: Exceptions (Phase 4 Batch B)

/// An exception for a domain: allowed past the filter (local), answered by another encrypted resolver (upstream), or both
/// (combined). A combined exception's two parts are one entry, decided by one clock reading per query, so they apply and expire
/// together. Never created automatically (no resolver failure, REFUSED, SERVFAIL or NXDOMAIN ever creates or widens one).
public struct DomainException: Codable, Sendable, Hashable, Identifiable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        /// Allowed past every block rule (Build 66 precedence, tier 4); the main resolver still answers.
        case local
        /// Answered by the chosen encrypted resolver; filtering still applies.
        case upstream
        /// Both: allowed past the filter and answered by the chosen resolver.
        case combined
    }
    /// Unique per exception (a new one for every exception added, so a re-added exception never shares state with an old one).
    public var id: String
    /// Canonical form (see `RoutingPolicy.canonical`).
    public var domain: String
    /// `.domainAndSubdomains` or `.exact` (or `.subdomainsOnly`); never a wildcard inside a label (owner decision D10).
    public var match: DomainRoute.Match
    public var kind: Kind
    /// The resolver key in `RoutingPolicy.targets` for an upstream or combined exception.
    public var target: String?
    /// nil: permanent.
    public var expiry: ExceptionExpiry?

    public init(id: String = UUID().uuidString, domain: String, match: DomainRoute.Match = .domainAndSubdomains, kind: Kind,
                target: String? = nil, expiry: ExceptionExpiry?) {
        self.id = id; self.domain = domain; self.match = match; self.kind = kind; self.target = target; self.expiry = expiry
    }
    public var allowsLocally: Bool { kind != .upstream }
    public var routesUpstream: Bool { kind != .local }
    /// The upstream part as a route: the public internet, this domain and match, its resolver; never private addresses.
    public var upstreamRoute: DomainRoute {
        DomainRoute(domain: domain, match: match, network: .publicInternet, target: target, allowsPrivateAddresses: false)
    }
    /// True while it applies at `c` (permanent ones always).
    public func isActive(at c: ExceptionClock) -> Bool { expiry.map { $0.remaining(at: c) != nil } ?? true }
    /// P4-A03, P4-R08: true only when a reading on this side can tell that it has ended exactly as the DNS proxy decides it: in the
    /// boot it was made in (the continuous clock, read the same way by both), or when its clock data is missing (it never applies
    /// anywhere). One made before the Mac restarted is anchored by the extension to this boot from the latest wall-clock time it has
    /// seen, so a wall clock moved forward or back says nothing certain about its end here, and neither does an unreadable boot
    /// session: such an exception is not called ended. It is kept as configured for the extension to enforce; keeping it never makes
    /// it active, as the extension's anchor (the same expiry, the same anchor) keeps an ended one ended.
    public func hasKnownEnd(at c: ExceptionClock) -> Bool {
        guard let e = expiry else { return false }
        guard e.duration > 0, let made = e.bootSession, e.continuousStart != nil else { return true }
        guard let now = c.bootSession, now == made else { return false }
        return e.remaining(at: c) == nil
    }
    /// P4-ABC-08: when it ends, as the DNS proxy decides it, on the wall clock of `c`: `c.wall` plus the time it has left (in the boot
    /// it was made in, the continuous clock's count, whatever the wall clock was set to). nil: it has ended, or its end cannot be read;
    /// `.distantFuture`: permanent. What the app shows, so the list and the proxy agree.
    public func shownEnd(at c: ExceptionClock) -> Date? {
        guard let e = expiry else { return .distantFuture }
        return e.remaining(at: c).map { c.wall.addingTimeInterval($0) }
    }

    /// The copy of `list` Build 66 can read (its `temporaryExceptions`): local exceptions for a domain and its subdomains that end
    /// and have not ended by the wall clock, at most `FilterSettings.maxTemporaryExceptions`, soonest first. Permanent, upstream and
    /// combined exceptions have no Build 66 form; a rolled-back version simply does not have them. (P4-ABC-07: a combined exception is
    /// one decision; copied as a bare allowance it would let Build 66 send its names, unfiltered, to the main resolver.)
    public static func legacyCopy(_ list: [DomainException], now: Date) -> [TemporaryException] {
        Array(list.compactMap { x -> TemporaryException? in
            guard x.kind == .local, x.match == .domainAndSubdomains, let e = x.expiry, e.until > now else { return nil }
            return TemporaryException(domain: x.domain, until: e.until)
        }.sorted { ($0.until, $0.domain) < ($1.until, $1.domain) }.prefix(FilterSettings.maxTemporaryExceptions))
    }

    enum CodingKeys: String, CodingKey { case id, domain, match, kind, target, expiry }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        domain = try c.decode(String.self, forKey: .domain)
        match = try c.decode(DomainRoute.Match.self, forKey: .match)
        kind = try c.decode(Kind.self, forKey: .kind)
        target = try c.decodeIfPresent(String.self, forKey: .target)
        expiry = try c.decodeIfPresent(ExceptionExpiry.self, forKey: .expiry)
        guard !id.isEmpty, id.utf8.count <= 64, domain.utf8.count <= RoutingPolicy.maxNameBytes,
              (target?.utf8.count ?? 0) <= RoutingPolicy.maxTargetKeyBytes else {
            throw DecodingError.dataCorruptedError(forKey: .domain, in: c, debugDescription: "too long")
        }
    }

    /// True when `name` (canonical bytes) is covered.
    @inline(__always) public static func covers(_ domain: [UInt8], _ match: DomainRoute.Match, _ name: [UInt8]) -> Bool {
        switch match {
        case .exact: return name == domain
        case .domainAndSubdomains: return CompiledFilter.isSameOrBelow(name, domain)
        case .subdomainsOnly: return name != domain && CompiledFilter.isSameOrBelow(name, domain)
        }
    }
}

/// When a temporary exception ends (owner review, revision 3, which replaces crosswalk §14.4's "every clock agrees"):
/// - in the boot session it was made in, only the continuous clock (`CLOCK_MONOTONIC_RAW`, which counts sleep and is not reset by an
///   app or extension restart) decides, so no wall-clock change can end it early or bring it back once it has ended;
/// - in a later boot the DNS proxy extension anchors it to that boot's continuous clock once (`ExceptionAnchors`); until then, and
///   in the app's own view, the wall clock decides, and a wall clock earlier than `createdAt` ends it.
/// Missing or unreadable clock data ends it: an exception is never extended by doubt.
public struct ExceptionExpiry: Codable, Sendable, Hashable {
    // The times are stored as the dates' own values (seconds since the reference date), not as `Date`: Foundation is built for library
    // evolution, so a struct holding a `Date` has no layout known when this package compiles, and every copy or nil test of one (this,
    // `DomainException`, `LocalExceptions.Hit`, the route a query takes) went through runtime witnesses on every query, exceptions or
    // not (measured: the forwarded-query p50 difference to Build 66). Same values, same encoding.
    private var createdAtValue: Double
    private var untilValue: Double
    public var createdAt: Date {
        get { Date(timeIntervalSinceReferenceDate: createdAtValue) }
        set { createdAtValue = newValue.timeIntervalSinceReferenceDate }
    }
    public var until: Date {
        get { Date(timeIntervalSinceReferenceDate: untilValue) }
        set { untilValue = newValue.timeIntervalSinceReferenceDate }
    }
    /// `kern.bootsessionuuid` at creation.
    public var bootSession: String?
    /// The continuous clock at creation, in nanoseconds (`CLOCK_MONOTONIC_RAW`, which on macOS keeps counting through sleep).
    public var continuousStart: UInt64?

    public init(createdAt: Date, until: Date, bootSession: String?, continuousStart: UInt64?) {
        createdAtValue = createdAt.timeIntervalSinceReferenceDate; untilValue = until.timeIntervalSinceReferenceDate
        self.bootSession = bootSession; self.continuousStart = continuousStart
    }
    private enum CodingKeys: String, CodingKey { case createdAt, until, bootSession, continuousStart }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        createdAtValue = try c.decode(Date.self, forKey: .createdAt).timeIntervalSinceReferenceDate
        untilValue = try c.decode(Date.self, forKey: .until).timeIntervalSinceReferenceDate
        bootSession = try c.decodeIfPresent(String.self, forKey: .bootSession)
        continuousStart = try c.decodeIfPresent(UInt64.self, forKey: .continuousStart)
    }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(createdAt, forKey: .createdAt)
        try c.encode(until, forKey: .until)
        try c.encodeIfPresent(bootSession, forKey: .bootSession)
        try c.encodeIfPresent(continuousStart, forKey: .continuousStart)
    }
    /// An exception starting now for `duration` seconds.
    public static func starting(at c: ExceptionClock = .now(), for duration: TimeInterval) -> ExceptionExpiry {
        ExceptionExpiry(createdAt: c.wall, until: c.wall.addingTimeInterval(duration), bootSession: c.bootSession, continuousStart: c.continuous)
    }
    public var duration: TimeInterval { untilValue - createdAtValue }

    /// Seconds left at `c`, or nil when it has ended (or cannot be shown to be active).
    ///
    /// Within the boot it was made in (or anchored to, see `ExceptionAnchors`) only the continuous clock decides: it counts sleep, an
    /// app or extension restart does not reset it, and no change of the wall clock, forward or back, can end an exception early or bring
    /// back one that has ended. In another boot with no anchor (the app's own view after the Mac restarts) the wall clock decides, and a
    /// wall clock earlier than the creation ends it. Missing clock data, or a boot session that cannot be read, ends it.
    public func remaining(at c: ExceptionClock) -> TimeInterval? {
        let total = duration
        guard total > 0, let session = bootSession, let start = continuousStart, let now = c.bootSession else { return nil }
        if session == now {
            guard c.continuous >= start else { return nil }
            let left = total - Double(c.continuous - start) / 1e9
            return left > 0 ? left : nil
        }
        let wall = c.wallValue
        guard wall >= createdAtValue, wall < untilValue else { return nil }
        return untilValue - wall
    }
}

/// What the DNS proxy extension keeps so that an exception made before the Mac restarted still ends on time: for each one, the time
/// it had left when the extension first saw it in this boot, measured from then on by this boot's continuous clock. The time left is
/// taken from the wall clock once, and never from earlier than the latest wall-clock time already seen (`wallHighWater`), so setting
/// the clock back after a restart cannot lengthen an exception beyond what it had when that time was seen; an exception that had
/// ended stays ended. Built and saved when the extension starts and at a commit, never per query and never on a timer.
///
/// Limit (documented): the time that passes while the Mac is off is known only from the wall clock. A clock set back while the Mac
/// was off, to a time later than `wallHighWater`, is not detected.
public struct ExceptionAnchors: Codable, Sendable, Equatable {
    public struct Anchor: Codable, Sendable, Equatable {
        /// The expiry as published: the anchor holds only for that exact expiry.
        public var source: ExceptionExpiry
        public var wall: Date
        public var continuous: UInt64
        /// Seconds left at `continuous`; 0 when it had already ended.
        public var remaining: TimeInterval
    }
    public var bootSession: String
    /// The latest wall-clock time the extension has seen at a start or a commit, in any boot.
    public var wallHighWater: Date
    /// By exception id.
    public var anchors: [String: Anchor]
    /// More is damage: at most the exceptions of one policy plus Build 66's list.
    public static let maxAnchors = RoutingPolicy.hardMaxExceptions + 32

    public init(bootSession: String, wallHighWater: Date, anchors: [String: Anchor]) {
        self.bootSession = bootSession; self.wallHighWater = wallHighWater; self.anchors = anchors
    }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bootSession = try c.decode(String.self, forKey: .bootSession)
        wallHighWater = try c.decode(Date.self, forKey: .wallHighWater)
        anchors = try c.decode([String: Anchor].self, forKey: .anchors)
        guard anchors.count <= Self.maxAnchors, bootSession.utf8.count <= 128 else {
            throw DecodingError.dataCorruptedError(forKey: .anchors, in: c, debugDescription: "too many anchors")
        }
    }

    /// The id a Build 66 `temporaryExceptions` entry is known by once converted.
    public static func legacyID(_ t: TemporaryException) -> String { "legacy:\(t.domain)@\(t.until.timeIntervalSince1970)" }

    /// `exceptions`, then Build 66's `legacy` exceptions converted (local, domain and subdomains), with every temporary one that was not
    /// made in the current boot re-expressed against this boot's continuous clock; and the anchors to keep. Exceptions of the current
    /// boot and permanent ones are returned unchanged; one whose clock data is missing is left as it is (it never applies).
    ///
    /// `lost`: the anchors the extension saved could not be read at a start (missing, damaged or cut short). Without them nothing
    /// bounds how far the wall clock may have been set back, so no exception from an earlier boot can be shown to be still running:
    /// each is anchored as ended, never revived or lengthened (Phase 7 Batch 7C). Exceptions of the current boot are unaffected.
    public static func anchor(_ exceptions: [DomainException], legacy: [TemporaryException] = [], stored: ExceptionAnchors?,
                              lost: Bool = false, clock c: ExceptionClock) -> (exceptions: [DomainException], anchors: ExceptionAnchors?) {
        let converted = legacy.map { t in
            DomainException(id: legacyID(t), domain: t.domain, match: .domainAndSubdomains, kind: .local, target: nil,
                            expiry: ExceptionExpiry(createdAt: .distantPast, until: t.until, bootSession: nil, continuousStart: nil))
        }
        // No readable boot session: nothing temporary can be shown to be active, and nothing is anchored.
        guard let boot = c.bootSession else { return (exceptions + converted, stored) }
        let prior = stored?.bootSession == boot ? stored?.anchors ?? [:] : [:]
        let highWater = max(c.wall, stored?.wallHighWater ?? c.wall)
        var kept: [String: Anchor] = [:]
        func anchored(_ id: String, _ e: ExceptionExpiry) -> ExceptionExpiry {
            let a: Anchor
            if let p = prior[id], p.source == e { a = p }
            else {
                let left = !lost && highWater >= e.createdAt && highWater < e.until ? e.until.timeIntervalSince(highWater) : 0
                a = Anchor(source: e, wall: c.wall, continuous: c.continuous, remaining: left)
            }
            kept[id] = a
            return ExceptionExpiry(createdAt: a.wall, until: a.wall.addingTimeInterval(a.remaining), bootSession: boot, continuousStart: a.continuous)
        }
        var out: [DomainException] = []
        out.reserveCapacity(exceptions.count + converted.count)
        for x in exceptions {
            guard let e = x.expiry, let made = e.bootSession, made != boot, e.continuousStart != nil else { out.append(x); continue }
            var y = x; y.expiry = anchored(x.id, e); out.append(y)
        }
        for x in converted { var y = x; y.expiry = x.expiry.map { anchored(x.id, $0) }; out.append(y) }
        return (out, ExceptionAnchors(bootSession: boot, wallHighWater: highWater, anchors: kept))
    }
}

/// One reading of the clocks an exception is decided by: wall time, the continuous clock and the boot session.
/// P4-R05: the ends the extension enforces, as it read them, for the app's exception list. Within a boot the app and the extension
/// read the same continuous clock, so the app works out each end at its own reading without asking again; a changed wall clock moves
/// the shown end exactly as it moves enforcement (not at all).
public struct ExceptionTermsReport: Codable, Equatable, Sendable {
    /// Every exception the routes in force were published with.
    public var published: [String]
    /// Seconds left at the reading, for each temporary exception in force (one that ended, or is not applied, is absent).
    public var left: [String: Double]
    /// The extension's reading: the continuous clock (nanoseconds) and the boot session.
    public var continuous: UInt64
    public var bootSession: String?
    public init(published: [String], left: [String: Double], continuous: UInt64, bootSession: String?) {
        self.published = published; self.left = left; self.continuous = continuous; self.bootSession = bootSession
    }
    /// The end of exception `id` at the app's reading `c`: nil when this report cannot say (it predates the exception, or was read in
    /// another boot); `.some(nil)` when the exception is not in force (it ended, or is not applied); otherwise the enforced end.
    public func end(of id: String, at c: ExceptionClock) -> Date?? {
        guard published.contains(id), c.bootSession != nil, c.bootSession == bootSession, c.continuous >= continuous else { return nil }
        guard let l = left[id] else { return .some(nil) }
        let rest = l - Double(c.continuous - continuous) / 1e9
        return .some(rest > 0 ? c.wall.addingTimeInterval(rest) : nil)
    }
}

public struct ExceptionClock: Sendable, Equatable {
    /// The wall clock as a `Date`'s own value (see `ExceptionExpiry`: a fixed layout, read on the query path).
    var wallValue: Double
    public var wall: Date {
        get { Date(timeIntervalSinceReferenceDate: wallValue) }
        set { wallValue = newValue.timeIntervalSinceReferenceDate }
    }
    public var continuous: UInt64
    public var bootSession: String?
    public init(wall: Date, continuous: UInt64, bootSession: String?) {
        wallValue = wall.timeIntervalSinceReferenceDate; self.continuous = continuous; self.bootSession = bootSession
    }

    public static func now() -> ExceptionClock { ExceptionClock(wall: Date(), continuous: clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW), bootSession: currentBootSession) }
    /// `kern.bootsessionuuid`, read once per process (it changes only with a reboot). nil if it cannot be read.
    public static let currentBootSession: String? = {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1, size < 128 else { return nil }
        var buf = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &buf, &size, nil, 0) == 0 else { return nil }
        let s = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return s.isEmpty ? nil : s
    }()

}

/// Local exceptions (allowed past every block rule, precedence tier 4) in the form a query checks them: canonical bytes, built once
/// per published policy, never per query.
public struct LocalExceptions: Sendable {
    struct Entry: Sendable {
        let name: [UInt8]
        let domain: String
        let match: DomainRoute.Match
        let id: String?                 // nil: a Build 66 `temporaryExceptions` entry
        let legacyUntil: Double?        // Build 66 entries: wall clock only, as Build 66 decided them (a `Date`'s value)
        let expiry: ExceptionExpiry?    // nil (and no legacyUntil): permanent
    }
    /// The exception that allowed a name.
    public struct Hit: Sendable, Equatable {
        public let id: String?
        public let domain: String
        public let match: DomainRoute.Match
        /// nil: permanent.
        public let expiry: ExceptionExpiry?
        let legacyUntilValue: Double?
        public var legacyUntil: Date? { legacyUntilValue.map { Date(timeIntervalSinceReferenceDate: $0) } }
        public var isPermanent: Bool { expiry == nil && legacyUntilValue == nil }
        /// The wall-clock end shown to people; nil when permanent.
        public var until: Date? { expiry?.until ?? legacyUntil }
        /// Seconds left at `c`: nil when it has ended, `.infinity` when permanent.
        public func remaining(at c: ExceptionClock?) -> TimeInterval? {
            if let legacyUntilValue { guard let c else { return nil }; let left = legacyUntilValue - c.wallValue; return left > 0 ? left : nil }
            guard let expiry else { return .infinity }
            guard let c else { return nil }
            return expiry.remaining(at: c)
        }
        /// P4-R05: the end that is enforced, as a time on the wall clock read in `c` (within a boot it follows the continuous clock, so it
        /// moves with a changed wall clock as enforcement does); nil when permanent.
        public func end(at c: ExceptionClock) -> Date? {
            guard !isPermanent else { return nil }
            return remaining(at: c).map { c.wall.addingTimeInterval($0) } ?? until
        }
    }
    let entries: [Entry]
    /// True when some entry ends: a query then needs a clock reading.
    public let hasTemporary: Bool
    public var isEmpty: Bool { entries.isEmpty }
    public static let none = LocalExceptions(entries: [])
    /// P4-R05: seconds left at `c` for each temporary exception here that has not ended, by identity (Build 66 entries have none).
    public func remainingByID(at c: ExceptionClock) -> [String: TimeInterval] {
        var out: [String: TimeInterval] = [:]
        for e in entries { if let id = e.id, let x = e.expiry, let left = x.remaining(at: c) { out[id] = min(out[id] ?? left, left) } }
        return out
    }

    private init(entries: [Entry]) { self.entries = entries; hasTemporary = entries.contains { $0.legacyUntil != nil || $0.expiry != nil } }
    /// Build 66's temporary exceptions: the domain and its subdomains, until a wall-clock time.
    public init(legacy: [TemporaryException]) {
        self.init(entries: legacy.compactMap { e in
            DomainHash.normalize(e.domain).map { Entry(name: $0, domain: String(decoding: $0, as: UTF8.self), match: .domainAndSubdomains, id: nil, legacyUntil: e.until.timeIntervalSinceReferenceDate, expiry: nil) }
        })
    }
    /// The local part of published exceptions (local and combined).
    public init(exceptions: [DomainException]) {
        self.init(entries: exceptions.compactMap { x in
            guard x.allowsLocally, let n = DomainHash.normalize(x.domain) else { return nil }
            return Entry(name: n, domain: x.domain, match: x.match, id: x.id, legacyUntil: nil, expiry: x.expiry)
        })
    }

    /// The exception allowing `name` at `clock`, if any (nil `clock`: only permanent ones can match, because no temporary one exists
    /// or its end cannot be shown not to have passed). Of several, a permanent one, else the one that lasts longest.
    @inline(__always) public func match(_ name: [UInt8], at clock: ExceptionClock?) -> Hit? {
        guard !entries.isEmpty else { return nil }
        var best: Entry?, bestLeft = -1.0
        for e in entries where DomainException.covers(e.name, e.match, name) {
            let h = Hit(id: e.id, domain: e.domain, match: e.match, expiry: e.expiry, legacyUntilValue: e.legacyUntil)
            guard let left = h.remaining(at: clock) else { continue }
            if left > bestLeft { best = e; bestLeft = left }
            if left == .infinity { break }
        }
        return best.map { Hit(id: $0.id, domain: $0.domain, match: $0.match, expiry: $0.expiry, legacyUntilValue: $0.legacyUntil) }
    }
}

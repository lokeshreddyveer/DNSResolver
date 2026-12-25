import CryptoKit
import DNSCore
import DNSFilterCore
import Foundation

/// Phase 4: the app's domain routes, stored under a key Build 66 never reads or writes, with Build 66's own forwarder list kept as a
/// mirror of the routes it can express (private networks for a whole domain, answered by a custom profile). So:
/// - an upgrade from Build 66 migrates its list, and leaves it in place;
/// - a rollback to Build 66 finds its list current, and the Phase-4-only routes wait, untouched, under the new key;
/// - a re-upgrade sees whether Build 66 changed its list (by the fingerprint of the copy written here) and merges those changes.
/// Nothing is deleted: data that cannot be read is copied aside and reported.
public final class RouteStore: @unchecked Sendable {
    public static let key = "domainRoutes.v2"
    public static let legacyKey = "privateDomainForwarders"
    public static let unreadableKey = "domainRoutes.v2.unreadable"

    /// Build 66's stored shape (`AppModel.StoredForwarder`): its JSON is exactly these two keys.
    public struct LegacyForwarder: Codable, Equatable, Sendable {
        public var domain: String
        public var profileID: String
        public init(domain: String, profileID: String) { self.domain = domain; self.profileID = profileID }
    }
    struct Stored: Codable, Equatable {
        var schema = 2
        var routes: [DomainRoute]
        /// SHA-256 (hex) of the Build 66 list as this version last wrote or read it; "" when there was none.
        var legacyMirror: String
        /// The entries of that list: the routes Build 66 holds a copy of (and so the only ones its edits can replace).
        var mirrored: [LegacyForwarder]
        /// The resolver settings last verified for each target key: what the routes use, even after the profile is edited, until the
        /// edited settings pass verification (a profile edit never silently replaces a verified resolver).
        var verified: [String: DNSProxyConfiguration] = [:]
        /// Batch B: the exceptions (nil: not migrated yet from the settings' Build 66 `temporaryExceptions`).
        var exceptions: [DomainException]? = nil
        /// The Build 66 copy of them as this version last wrote it (`DomainException.legacyCopy`): a different list in the settings
        /// means an earlier version changed it.
        var exceptionMirror: [TemporaryException] = []

        init(routes: [DomainRoute], legacyMirror: String, mirrored: [LegacyForwarder], verified: [String: DNSProxyConfiguration],
             exceptions: [DomainException]? = nil, exceptionMirror: [TemporaryException] = []) {
            self.routes = routes; self.legacyMirror = legacyMirror; self.mirrored = mirrored; self.verified = verified
            self.exceptions = exceptions; self.exceptionMirror = exceptionMirror
        }
        enum CodingKeys: String, CodingKey { case schema, routes, legacyMirror, mirrored, verified, exceptions, exceptionMirror }
        init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            schema = try c.decode(Int.self, forKey: .schema)
            routes = try c.decode([DomainRoute].self, forKey: .routes)
            legacyMirror = try c.decode(String.self, forKey: .legacyMirror)
            mirrored = try c.decodeIfPresent([LegacyForwarder].self, forKey: .mirrored) ?? []
            verified = try c.decodeIfPresent([String: DNSProxyConfiguration].self, forKey: .verified) ?? [:]
            exceptions = try c.decodeIfPresent([DomainException].self, forKey: .exceptions)
            exceptionMirror = try c.decodeIfPresent([TemporaryException].self, forKey: .exceptionMirror) ?? []
        }
    }

    public struct Loaded: Equatable, Sendable {
        public var routes: [DomainRoute]
        /// Verified resolver settings by target key (empty after a migration: the extension holds the ones Build 66 verified).
        public var verified: [String: DNSProxyConfiguration] = [:]
        /// What the owner should know about the load (a migration, a merge, data set aside), or nil.
        public var note: String?
    }

    private let defaults: UserDefaults
    public init(defaults: UserDefaults) { self.defaults = defaults }

    static func fingerprint(_ d: Data?) -> String {
        guard let d else { return "" }
        return SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
    }

    /// Build 66's forwarders as routes: private network, the domain and its subdomains, private addresses accepted (as they were).
    static func routes(fromLegacy list: [LegacyForwarder]) -> (routes: [DomainRoute], skipped: Int) {
        var out: [DomainRoute] = [], seen = Set<String>(), skipped = 0
        for f in list {
            guard let d = RoutingPolicy.canonical(f.domain), !f.profileID.isEmpty else { skipped += 1; continue }
            guard seen.insert(d).inserted else { continue }
            out.append(DomainRoute(domain: d, match: .domainAndSubdomains, network: .privateNetwork, target: f.profileID, allowsPrivateAddresses: true))
        }
        return (out, skipped)
    }

    /// The routes to use now. Writes only to migrate or merge (and to set unreadable data aside), never to drop anything.
    public func load() -> Loaded {
        let legacyData = defaults.data(forKey: Self.legacyKey)
        let legacy = legacyData.flatMap { try? JSONDecoder().decode([LegacyForwarder].self, from: $0) }
        let legacyUnreadable = legacyData != nil && legacy == nil
        let storedData = defaults.data(forKey: Self.key)
        let stored = storedData.flatMap { try? JSONDecoder().decode(Stored.self, from: $0) }
        var notes: [String] = []

        if let storedData, stored == nil {
            // Kept aside, once, before anything could write over it.
            if defaults.data(forKey: Self.unreadableKey) == nil { defaults.set(storedData, forKey: Self.unreadableKey) }
            notes.append("The saved domain routes could not be read; a copy was kept aside and they are not in use.")
        }
        if legacyUnreadable { notes.append("The private-domain list saved by an earlier version could not be read; it was left as it is.") }

        guard let stored else {
            // First run of this version (or the new data was unreadable): start from Build 66's list.
            let (routes, skipped) = Self.routes(fromLegacy: legacy ?? [])
            if skipped > 0 { notes.append("\(skipped) saved private domain\(skipped == 1 ? " was" : "s were") not a usable domain name and \(skipped == 1 ? "was" : "were") not migrated.") }
            if storedData == nil, !legacyUnreadable { try? write(Stored(routes: routes, legacyMirror: Self.fingerprint(legacyData), mirrored: legacy ?? [], verified: [:])) }
            return Loaded(routes: routes, note: notes.isEmpty ? nil : notes.joined(separator: " "))
        }
        // Build 66 changed its list after this version last wrote it (a rollback, edits, then this upgrade again). Its list replaces the
        // routes it held a copy of, and wins for any domain it now names; every other route is kept.
        if !legacyUnreadable, Self.fingerprint(legacyData) != stored.legacyMirror {
            let (fromLegacy, _) = Self.routes(fromLegacy: legacy ?? [])
            let copied = Set(stored.mirrored.compactMap { f in RoutingPolicy.canonical(f.domain).map { "\($0) \(f.profileID)" } })
            let named = Set(fromLegacy.map(\.domain))
            var merged = stored.routes.filter { r in
                guard Self.isLegacyShaped(r) else { return true }
                return !named.contains(r.domain) && !copied.contains("\(r.domain) \(r.target ?? "")")
            }
            // P4-ABC-07: a route Build 66 still names with the same resolver keeps what this version saved for it (Build 66's form always
            // accepts private addresses, so taking it would switch rebinding protection off for that route without a word).
            let saved = Dictionary(stored.routes.filter(Self.isLegacyShaped).map { ("\($0.domain) \($0.target ?? "")", $0) }, uniquingKeysWith: { a, _ in a })
            merged += fromLegacy.map { saved["\($0.domain) \($0.target ?? "")"] ?? $0 }
            // Settings verified for a target Build 66 now names for other domains are kept; Build 66 verified its own entries, and the
            // extension holds those (the app adopts them from it before anything is published).
            try? write(Stored(routes: merged, legacyMirror: Self.fingerprint(legacyData), mirrored: legacy ?? [], verified: stored.verified,
                              exceptions: stored.exceptions, exceptionMirror: stored.exceptionMirror))
            notes.append("Private-domain changes made by an earlier version were merged.")
            return Loaded(routes: merged, verified: stored.verified, note: notes.joined(separator: " "))
        }
        return Loaded(routes: stored.routes, verified: stored.verified, note: notes.isEmpty ? nil : notes.joined(separator: " "))
    }

    /// The routes an earlier version's list holds: a private network for a whole domain with a resolver.
    static func isLegacyShaped(_ r: DomainRoute) -> Bool { r.network == .privateNetwork && r.match == .domainAndSubdomains && r.target != nil }

    /// Saves the routes and refreshes Build 66's list with the ones it can express. `isCustomProfile` says which resolver keys are
    /// custom profiles (the only resolvers Build 66 could use); routes to any other resolver stay out of its list.
    /// `exceptions` nil keeps the saved ones.
    public func save(_ routes: [DomainRoute], verified: [String: DNSProxyConfiguration] = [:], exceptions: [DomainException]? = nil,
                     isCustomProfile: (String) -> Bool) throws {
        let legacy = routes.compactMap { r -> LegacyForwarder? in
            guard Self.isLegacyShaped(r), let t = r.target, isCustomProfile(t) else { return nil }
            return LegacyForwarder(domain: r.domain, profileID: t)
        }
        let legacyData = try JSONEncoder().encode(legacy)
        if let unreadable = defaults.data(forKey: Self.key), (try? JSONDecoder().decode(Stored.self, from: unreadable)) == nil,
           defaults.data(forKey: Self.unreadableKey) == nil {
            defaults.set(unreadable, forKey: Self.unreadableKey)            // never written over before it was set aside
        }
        if defaults.data(forKey: Self.legacyKey) != legacyData { defaults.set(legacyData, forKey: Self.legacyKey) }
        let previous = defaults.data(forKey: Self.key).flatMap { try? JSONDecoder().decode(Stored.self, from: $0) }
        let x = exceptions ?? previous?.exceptions
        let used = Set(routes.compactMap(\.target) + (x ?? []).compactMap(\.target))
        try write(Stored(routes: routes, legacyMirror: Self.fingerprint(legacyData), mirrored: legacy, verified: verified.filter { used.contains($0.key) },
                         exceptions: x, exceptionMirror: exceptions.map { DomainException.legacyCopy($0, now: Date()) } ?? previous?.exceptionMirror ?? []))
    }

    // MARK: Exceptions (Batch B)

    /// The exceptions to use now, given the settings' Build 66 `temporaryExceptions` (`legacy`). The first time, those are migrated
    /// (local exceptions for the domain and its subdomains, ending when they ended). Later, if the settings hold a different list
    /// than this version last wrote (an earlier version edited it after a rollback), that list replaces the exceptions it held a copy
    /// of, and wins for any domain it names; every other exception is kept. Ended exceptions are dropped. Writes only to migrate or
    /// merge.
    public func loadExceptions(legacy: [TemporaryException], clock: ExceptionClock = .now()) -> (exceptions: [DomainException], note: String?) {
        let storedData = defaults.data(forKey: Self.key)
        let stored = storedData.flatMap { try? JSONDecoder().decode(Stored.self, from: $0) }
        let now = clock.wall
        let live = legacy.filter { $0.until > now }
        func migrated(_ list: [TemporaryException]) -> [DomainException] {
            var seen = Set<String>()
            return list.compactMap { e in
                guard let d = RoutingPolicy.canonical(e.domain), seen.insert(d).inserted else { return nil }
                // Build 66 kept only the end; the remaining time is counted from now, on every clock (one reading).
                return DomainException(domain: d, match: .domainAndSubdomains, kind: .local,
                                       expiry: ExceptionExpiry(createdAt: now, until: e.until, bootSession: clock.bootSession, continuousStart: clock.continuous))
            }
        }
        guard storedData == nil || stored != nil else { return ([], nil) }       // unreadable: set aside by `load()`, nothing in use
        guard var s = stored, let current = s.exceptions else {
            let x = migrated(live)
            var s = stored ?? Stored(routes: [], legacyMirror: "", mirrored: [], verified: [:])
            s.exceptions = x; s.exceptionMirror = DomainException.legacyCopy(x, now: now)
            try? write(s)
            return (x, nil)
        }
        let kept = current.filter { !Self.hasEnded($0, at: clock) }
        let mirror = s.exceptionMirror.filter { $0.until > now }
        guard live != mirror else { return (kept, nil) }
        let copied = Set(mirror.map(\.domain)), named = Set(live.map(\.domain))
        var merged = kept.filter { x in
            guard x.kind == .local, x.match == .domainAndSubdomains, x.expiry != nil else { return true }
            return !copied.contains(x.domain) && !named.contains(x.domain)
        }
        let added = migrated(live).filter { n in !merged.contains { $0.domain == n.domain && $0.match == n.match } }
        merged += added
        merged = Array(merged.prefix(RoutingPolicy.maxExceptions))
        s.exceptions = merged; s.exceptionMirror = DomainException.legacyCopy(merged, now: now)
        try? write(s)
        return (merged, "Temporary exceptions changed by an earlier version were merged.")
    }

    /// P4-A03, P4-R08: `DomainException.hasKnownEnd`, the one rule the editor applies at every change too.
    static func hasEnded(_ x: DomainException, at clock: ExceptionClock) -> Bool { x.hasKnownEnd(at: clock) }

    /// Unchanged routes are not written again (Phase 7 Batch 7D).
    private func write(_ s: Stored) throws {
        let d = try JSONEncoder.sorted.encode(s)
        if defaults.data(forKey: Self.key) != d { defaults.set(d, forKey: Self.key) }
    }
}

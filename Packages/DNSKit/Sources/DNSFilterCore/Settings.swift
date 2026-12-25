import Foundation

public enum BlockMode: String, Codable, Sendable, CaseIterable, Identifiable {
    case nullAddress, nxdomain, refused
    public var id: String { rawValue }
    public var title: String {
        switch self { case .nullAddress: "Null address (0.0.0.0)"; case .nxdomain: "Name not found"; case .refused: "Refused" }
    }
}

/// The user's local-filtering preferences. They belong to the filter, not to the upstream resolver:
/// changing the provider never touches them.
public struct FilterSettings: Codable, Sendable, Equatable {
    public var enabled: Bool = false
    /// Phase 2: the built-in lists that are on (`FilterCatalog` ids), at most one of each group of alternatives. A new install starts
    /// with the Balanced preset; settings saved by an older build keep exactly the lists their categories stood for.
    public var catalogLists: Set<String> = FilterPreset.balanced.lists ?? [] { didSet { categories = Self.categories(of: catalogLists) } }
    /// The categories with at least one list on. Derived from `catalogLists`, and saved too, so an older build that reads these
    /// settings after a rollback sees the categories that match.
    public private(set) var categories: Set<FilterListCategory> = []
    public var customLists: [FilterListSource] = []
    public var disabledCustomLists: Set<String> = []
    /// One rule per line, same syntax as a list: `||ads.example^`, `@@||ok.example^`, `0.0.0.0 host`, `||x^$dnsrewrite=1.2.3.4`.
    public var userRules: String = ""
    public var blockMode: BlockMode = .nullAddress
    public var cacheEnabled: Bool = true
    /// Discourages encrypted-DNS upgrades that would skip the proxy: answers `use-application-dns.net` (Firefox automatic DoH only;
    /// a manually enabled secure-DNS setting is unaffected). `_dns.resolver.arpa` (RFC 9462 DDR) is always answered "no data" while the proxy runs.
    /// Cannot affect apps with built-in DoH/DoT or RFC 9463 resolver info delivered by DHCP/RA. On by default.
    public var keepFilteringEffective: Bool = true
    /// Answers NXDOMAIN for Apple's Private Relay hostnames (mask.icloud.com, mask-h2.icloud.com) so Private Relay is reported off on the network.
    /// Off by default: it is a privacy feature the user chose, and turning this on disables it.
    public var privateRelayFallback: Bool = false
    /// Opt-in DNS-rebinding protection: an answer from the public resolver that points at a loopback, private or link-local address
    /// is answered "no data" instead (`RebindingRanges`). Off by default.
    public var rebindingProtection: Bool = false
    /// Domains (and their subdomains) that may resolve to private addresses through the public resolver, e.g. `plex.direct`.
    public var rebindingExceptions: [String] = []
    /// Time-limited allow exceptions. Expired ones are ignored where they are checked and pruned by the app; nothing runs a timer.
    public var temporaryExceptions: [TemporaryException] = []
    /// How often the app refreshes the enabled lists on its own (Phase 2). App-side only: it is not part of the policy.
    public var refreshInterval: ListRefreshInterval = .daily
    /// The owner chose the Custom level: only then are built-in lists chosen one by one. Light, Balanced and Strict fix the built-in
    /// lists; choosing a list by hand (here or through a category) makes the level Custom. App-side only: the lists themselves are
    /// the policy. Settings saved before this existed have no value: their level is derived from the lists, as before.
    public var customLevel: Bool = false
    /// Batch E: named groups of the owner's own rules, each on, off, on until a time, or on during a schedule. "Your rules"
    /// (`userRules`) stays the default group, always on.
    public var ruleGroups: [RuleGroup] = []
    /// Batch E: named weekly schedules, applied to rule groups and lists.
    public var schedules: [WeeklySchedule] = []
    /// Batch E: lists that apply only during a schedule (list id to schedule id). A list without an entry applies whenever it is on.
    public var listSchedules: [String: String] = [:]

    public static let maxSchedules = 16

    public func schedule(_ id: String) -> WeeklySchedule? { schedules.first { $0.id == id && $0.isValid } }

    /// The segments the policy is compiled with: every rule group (on or off, so switching one is a settings change only), then
    /// every list that is on and has a valid schedule. Their order is the segments' order in the compiled policy.
    public var segmentInputs: [FilterAssembler.SegmentInput] {
        let all: [FilterAssembler.SegmentInput] = ruleGroups.prefix(RuleGroup.maxGroups).map { .init(id: "group." + $0.id, rules: $0.rules) }
            + activeSources.filter { listSchedules[$0.id].flatMap(schedule) != nil }.map { .init(id: "list." + $0.id, listIDs: [$0.id]) }
        // An id the policy format cannot carry (hand-edited settings) is left out rather than failing the whole build.
        var seen = Set<String>()
        return Array(all.filter { FilterSegment.isValidID($0.id) && seen.insert($0.id).inserted }.prefix(FilterSegment.maxSegments))
    }

    /// When each segment applies, for the extension. A group that is off, a schedule that no longer exists, and a list that is off
    /// have no entry, so they never apply.
    public var segmentActivation: [String: SegmentActivation] {
        var m: [String: SegmentActivation] = [:]
        for g in ruleGroups.prefix(RuleGroup.maxGroups) {
            switch g.state {
            case .off: break
            case .on: m["group." + g.id] = .on
            case .until(let d): m["group." + g.id] = .until(date: d)
            case .scheduled(let sid): if let sc = schedule(sid) { m["group." + g.id] = .windows(list: sc.windows) }
            }
        }
        for s in activeSources { if let sc = listSchedules[s.id].flatMap(schedule) { m["list." + s.id] = .windows(list: sc.windows) } }
        let ids = Set(segmentInputs.map(\.id))
        return m.filter { ids.contains($0.key) }
    }
    public init() { categories = Self.categories(of: catalogLists) }

    static func categories(of lists: Set<String>) -> Set<FilterListCategory> {
        Set(FilterCatalog.all.filter { lists.contains($0.id) }.compactMap(\.category))
    }

    /// The level: Custom when the owner chose it, else the preset these lists correspond to (Custom when none, as for settings saved
    /// by an older build).
    public var preset: FilterPreset { customLevel ? .custom : FilterPreset.matching(catalogLists) }
    /// True when built-in lists may be chosen one by one: only at the Custom level.
    public var listsEditable: Bool { preset == .custom }
    /// Light, Balanced, Strict: turns that level's built-in lists on and every other built-in list off. Custom: keeps the lists that
    /// are on and lets the owner change them. Added lists, rules and everything else stay.
    public mutating func apply(_ preset: FilterPreset) {
        if let l = preset.lists { catalogLists = l; customLevel = false } else { customLevel = true }
    }
    /// Turns one built-in list on or off. Turning on a list of a group turns the other lists of that group off.
    public mutating func setCatalogList(_ id: String, on: Bool) {
        guard FilterCatalog.all.contains(where: { $0.id == id }) else { return }
        if on { catalogLists = FilterCatalog.normalized(catalogLists.union([id]), preferring: id) } else { catalogLists.remove(id) }
        customLevel = true
    }
    /// The category switch: off turns every list of the category off; on turns its default lists on.
    public mutating func setCategory(_ c: FilterListCategory, on: Bool) {
        if on { catalogLists = FilterCatalog.normalized(catalogLists.union(FilterCatalog.defaultLists(for: c))) }
        else { catalogLists.subtract(FilterCatalog.all.filter { $0.category == c }.map(\.id)) }
        customLevel = true
    }

    /// True when `other` differs from these settings only in what the app alone uses (the refresh interval): nothing is compiled or
    /// sent for such a change.
    public func differsOnlyInAppSettings(from other: FilterSettings) -> Bool {
        var a = self, b = other
        a.refreshInterval = .daily; b.refreshInterval = .daily
        a.customLevel = false; b.customLevel = false
        return a == b
    }

    public var activeSources: [FilterListSource] {
        FilterCatalog.all.filter { catalogLists.contains($0.id) } + customLists.filter { !disabledCustomLists.contains($0.id) }
    }

    /// What the extension needs to know at runtime; the rules themselves arrive as a compiled blob.
    public struct Runtime: Codable, Sendable, Equatable {
        public var enabled: Bool
        public var blockMode: BlockMode
        public var cacheEnabled: Bool
        public var keepEffective: Bool
        public var privateRelayFallback: Bool
        public var rebindingProtection: Bool = false
        public var rebindingExceptions: [String] = []
        public var temporaryExceptions: [TemporaryException] = []
        /// Batch E: when each segment of the compiled policy applies, by segment id.
        public var segmentActivation: [String: SegmentActivation] = [:]
        /// P2-A01: every segment these settings define (each one's activation is in `segmentActivation`; no entry there means off).
        /// nil in settings from an older app. Settings sent without a filter keep, for a segment of the filter in force that they do
        /// not define, the activation it had (`bound(toHeld:previous:)`): the structural change that removed it has not been applied.
        public var definedSegments: [String]? = nil
        /// Phase 4: the domain routes and the encrypted resolvers they name, committed with these settings as one version. nil from an
        /// app that sends none (Build 66 and earlier): the routes in force are kept. Build 66 decodes these settings with only the keys
        /// it knows, so this field is ignored there and a rollback keeps the filter and its settings.
        public var routing: RoutingPolicy? = nil
        /// The largest settings message either side accepts. It carries the exception lists and, since batch E, when each rule group
        /// and scheduled list applies; every one of those is bounded, and their largest total (about 115 KB) stays well below this.
        public static let maxEncodedBytes = 256 * 1024
        public init(enabled: Bool, blockMode: BlockMode, cacheEnabled: Bool, keepEffective: Bool = true, privateRelayFallback: Bool = false,
                    rebindingProtection: Bool = false, rebindingExceptions: [String] = [], temporaryExceptions: [TemporaryException] = []) {
            self.enabled = enabled; self.blockMode = blockMode; self.cacheEnabled = cacheEnabled
            self.keepEffective = keepEffective; self.privateRelayFallback = privateRelayFallback
            self.rebindingProtection = rebindingProtection; self.rebindingExceptions = rebindingExceptions; self.temporaryExceptions = temporaryExceptions
        }
        enum CodingKeys: String, CodingKey { case enabled, blockMode, cacheEnabled, keepEffective, privateRelayFallback, rebindingProtection, rebindingExceptions, temporaryExceptions,
                                                  segmentActivation, definedSegments, routing }
        public init(from d: Decoder) throws {
            let c = try d.container(keyedBy: CodingKeys.self)
            enabled = try c.decode(Bool.self, forKey: .enabled)
            blockMode = (try? c.decode(BlockMode.self, forKey: .blockMode)) ?? .nullAddress
            cacheEnabled = try c.decode(Bool.self, forKey: .cacheEnabled)
            keepEffective = try c.decodeIfPresent(Bool.self, forKey: .keepEffective) ?? true
            privateRelayFallback = try c.decodeIfPresent(Bool.self, forKey: .privateRelayFallback) ?? false
            rebindingProtection = try c.decodeIfPresent(Bool.self, forKey: .rebindingProtection) ?? false
            // Bounded and validated here too: these settings also arrive from the app over XPC and from disk.
            let rx = try c.decodeIfPresent([String].self, forKey: .rebindingExceptions) ?? []
            guard rx.count <= FilterSettings.maxRebindingExceptions, rx.allSatisfy({ $0.utf8.count <= FilterSettings.maxNameBytes }) else {
                throw DecodingError.dataCorruptedError(forKey: .rebindingExceptions, in: c, debugDescription: "too many or too long")
            }
            rebindingExceptions = rx
            let tx = try c.decodeIfPresent([TemporaryException].self, forKey: .temporaryExceptions) ?? []
            guard tx.count <= FilterSettings.maxTemporaryExceptions, tx.allSatisfy({ $0.domain.utf8.count <= FilterSettings.maxNameBytes }) else {
                throw DecodingError.dataCorruptedError(forKey: .temporaryExceptions, in: c, debugDescription: "too many or too long")
            }
            temporaryExceptions = tx
            let sa = try c.decodeIfPresent([String: SegmentActivation].self, forKey: .segmentActivation) ?? [:]
            guard sa.count <= FilterSegment.maxSegments, sa.allSatisfy({ id, a in
                guard FilterSegment.isValidID(id) else { return false }
                if case .windows(let w) = a { return !w.isEmpty && w.count <= WeeklySchedule.maxWindows && w.allSatisfy(\.isValid) }
                return true
            }) else { throw DecodingError.dataCorruptedError(forKey: .segmentActivation, in: c, debugDescription: "invalid segment activation") }
            segmentActivation = sa
            let ds = try c.decodeIfPresent([String].self, forKey: .definedSegments)
            if let ds {
                guard ds.count <= FilterSegment.maxSegments, ds.allSatisfy(FilterSegment.isValidID) else {
                    throw DecodingError.dataCorruptedError(forKey: .definedSegments, in: c, debugDescription: "invalid segment list")
                }
            }
            definedSegments = ds
            routing = try c.decodeIfPresent(RoutingPolicy.self, forKey: .routing)
        }

        /// P2-A01: these settings applied to the filter in force when they arrive without a new one. `held`: that filter's segment
        /// ids; `previous`: the settings in force. A held segment these settings do not define (a list whose schedule was removed, a
        /// list turned off or a group deleted while the rebuild that removes it from the filter failed) keeps its previous
        /// activation, so the protection that filter gives is not changed by half of an update. Activation for segments the held
        /// filter does not have is dropped: it cannot apply, and the result stays within `FilterSegment.maxSegments` entries.
        /// Settings from an older app (`definedSegments == nil`) are returned unchanged.
        public func bound(toHeld held: [String], previous: Runtime) -> Runtime {
            guard let defined = definedSegments else { return self }
            let d = Set(defined), h = Set(held)
            var out = self
            out.segmentActivation = segmentActivation.filter { h.contains($0.key) }
            for id in held where !d.contains(id) { out.segmentActivation[id] = previous.segmentActivation[id] }
            return out
        }
    }
    public var runtime: Runtime {
        var r = Runtime(enabled: enabled, blockMode: blockMode, cacheEnabled: cacheEnabled, keepEffective: keepFilteringEffective, privateRelayFallback: privateRelayFallback,
                        rebindingProtection: rebindingProtection, rebindingExceptions: rebindingExceptions, temporaryExceptions: temporaryExceptions)
        r.segmentActivation = segmentActivation
        r.definedSegments = segmentInputs.map(\.id)
        return r
    }

    public static let maxRebindingExceptions = 200
    /// The longest name an exception may hold: a DNS name is at most 253 characters in text form (RFC 1035).
    public static let maxNameBytes = 253
    public static let maxTemporaryExceptions = 32
    public static let maxTemporaryDuration: TimeInterval = 24 * 3600

    enum CodingKeys: String, CodingKey { case enabled, categories, catalogLists, customLists, disabledCustomLists, userRules, blockMode, cacheEnabled, keepFilteringEffective, privateRelayFallback,
                                              rebindingProtection, rebindingExceptions, temporaryExceptions, refreshInterval, customLevel,
                                              ruleGroups, schedules, listSchedules }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        let legacy = (try? c.decodeIfPresent([String].self, forKey: .categories)).flatMap { $0 }.map { Set($0.compactMap(FilterListCategory.init(rawValue:))) }
            ?? Set(FilterListCategory.allCases.filter(\.defaultOn))      // an unknown name (newer version) is skipped, the rest is kept
        if let ids = (try? c.decodeIfPresent([String].self, forKey: .catalogLists)) ?? nil {
            catalogLists = FilterCatalog.normalized(Set(ids))             // unknown ids are dropped, one list per group
        } else {
            catalogLists = Set(FilterCatalog.sources(for: legacy).map(\.id))   // Build 61 and earlier: exactly the lists it used
        }
        categories = Self.categories(of: catalogLists)
        customLists = try c.decodeIfPresent([FilterListSource].self, forKey: .customLists) ?? []
        disabledCustomLists = try c.decodeIfPresent(Set<String>.self, forKey: .disabledCustomLists) ?? []
        userRules = try c.decodeIfPresent(String.self, forKey: .userRules) ?? ""
        blockMode = ((try? c.decodeIfPresent(BlockMode.self, forKey: .blockMode)) ?? nil) ?? .nullAddress
        cacheEnabled = try c.decodeIfPresent(Bool.self, forKey: .cacheEnabled) ?? true
        keepFilteringEffective = try c.decodeIfPresent(Bool.self, forKey: .keepFilteringEffective) ?? true
        privateRelayFallback = try c.decodeIfPresent(Bool.self, forKey: .privateRelayFallback) ?? false
        rebindingProtection = try c.decodeIfPresent(Bool.self, forKey: .rebindingProtection) ?? false
        // A name longer than any DNS name (a hand-edited file) is dropped here, so the settings the app sends are always accepted.
        rebindingExceptions = Array(((try? c.decodeIfPresent([String].self, forKey: .rebindingExceptions)) ?? nil ?? [])
            .filter { $0.utf8.count <= Self.maxNameBytes }.prefix(Self.maxRebindingExceptions))
        temporaryExceptions = Array(((try? c.decodeIfPresent([TemporaryException].self, forKey: .temporaryExceptions)) ?? nil ?? [])
            .filter { $0.domain.utf8.count <= Self.maxNameBytes }.prefix(Self.maxTemporaryExceptions))
        refreshInterval = ((try? c.decodeIfPresent(ListRefreshInterval.self, forKey: .refreshInterval)) ?? nil) ?? .daily
        customLevel = ((try? c.decodeIfPresent(Bool.self, forKey: .customLevel)) ?? nil) ?? false
        // Batch E. Bounded here as well: settings saved by a newer build, or edited by hand, cannot make the policy unbounded.
        // Names are capped as the editor caps them, so a hand-edited file cannot carry an oversized one into the interface.
        ruleGroups = Array((((try? c.decodeIfPresent([RuleGroup].self, forKey: .ruleGroups)) ?? nil) ?? []).prefix(RuleGroup.maxGroups))
            .map { var g = $0; g.name = String(g.name.prefix(RuleGroup.maxNameLength)); return g }
        schedules = Array((((try? c.decodeIfPresent([WeeklySchedule].self, forKey: .schedules)) ?? nil) ?? []).prefix(Self.maxSchedules))
            .map { var s = $0; s.name = String(s.name.prefix(RuleGroup.maxNameLength)); return s }
        listSchedules = ((try? c.decodeIfPresent([String: String].self, forKey: .listSchedules)) ?? nil) ?? [:]
    }
}

/// A time-limited allow exception for a domain and its subdomains (precedence tier 4).
public struct TemporaryException: Codable, Sendable, Equatable, Hashable, Identifiable {
    /// Canonical domain (lower case, punycode, no trailing dot).
    public var domain: String
    public var until: Date
    public var id: String { domain }
    public init(domain: String, until: Date) { self.domain = domain; self.until = until }
}

/// The settings' name lists in the form a query checks them: canonical bytes, decided once per settings change, not per query.
public struct RuntimeExceptions: Sendable {
    /// The local exceptions in force: Build 66's `temporaryExceptions` from these settings, or (Phase 4 Batch B) the published
    /// exceptions that replace them (`with(local:)`).
    public let local: LocalExceptions
    public let rebinding: [[UInt8]]
    public static let none = RuntimeExceptions(FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true))

    public init(_ r: FilterSettings.Runtime) {
        local = LocalExceptions(legacy: r.temporaryExceptions)
        rebinding = r.rebindingExceptions.compactMap { DomainHash.normalize($0) }
    }
    private init(local: LocalExceptions, rebinding: [[UInt8]]) { self.local = local; self.rebinding = rebinding }
    /// The same settings with `local` as the local exceptions in force.
    public func with(local: LocalExceptions) -> RuntimeExceptions { RuntimeExceptions(local: local, rebinding: rebinding) }

    /// The active exception covering `name` (by its match kind), if any, and when it ends (`Date.distantFuture`: permanent).
    /// Decided at `now` on the wall clock and the continuous clock read now.
    @inline(__always) public func temporaryException(for name: [UInt8], now: @autoclosure () -> Date) -> Date? {
        guard !local.isEmpty else { return nil }
        var c = ExceptionClock.now(); c.wall = now()
        return local.match(name, at: c).map { $0.until ?? .distantFuture }
    }

    public func rebindingExempt(_ name: [UInt8]) -> Bool { rebinding.contains { CompiledFilter.isSameOrBelow(name, $0) } }
}

extension FilterSettings.Runtime {
    /// The settings the app publishes: these, with the routes it can vouch for. `routing` nil (routes not yet reconciled with the
    /// extension at this launch, or since it restarted) keeps the extension's routes in force. With exceptions in the routes, the
    /// settings' own list is only the copy an earlier version reads; it is derived from them, so the two never disagree.
    public func publishing(routing: RoutingPolicy?, now: Date) -> Self {
        var r = self
        r.routing = routing
        if let x = routing?.exceptions { r.temporaryExceptions = DomainException.legacyCopy(x, now: now) }
        return r
    }
}

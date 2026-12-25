import DNSCore
import DNSFilterCore
import Foundation
#if os(macOS)
import SystemConfiguration
#endif

/// Split DNS without plaintext (owner decision, build 37): names that belong to a private network are never sent to the public
/// resolver. Built-in special-use and locally served names are answered locally (RFC 6761, 6762, 6303, 7686, 8375). A VPN's or
/// network's private domains (the system's supplemental match domains) are sent only to an encrypted resolver the owner configured
/// for that domain, never in plaintext, not even through the VPN; without one they fail visibly instead of leaking.
public struct ConditionalForwarder: Codable, Equatable, Sendable {
    public var domain: String
    public var resolver: DNSProxyConfiguration
    public init(domain: String, resolver: DNSProxyConfiguration) { self.domain = domain; self.resolver = resolver }
}

/// What the extension reports about private domains (no query names, only the configured and discovered domains).
public struct PrivateDomainsReport: Codable, Equatable, Sendable {
    public var discovered: [String]
    public var forwarders: [String: String]          // domain -> resolver display name
    public init(discovered: [String], forwarders: [String: String]) { self.discovered = discovered; self.forwarders = forwarders }
}

/// The reply to a forwarder change: applied all together after each was verified, or nothing changed and why.
public struct ForwardersAck: Codable, Equatable, Sendable {
    public var applied: Bool
    public var error: String?
    public var domains: [String]
    public init(applied: Bool, error: String? = nil, domains: [String]) { self.applied = applied; self.error = error; self.domains = domains }
}

public enum PrivateDomains {
    /// Special-use and private-use names that public resolvers have no business seeing, answered as empty locally served zones.
    /// Matched on whole labels. Audited against the IANA Special-Use Domain Names registry on 2026-12-13. Registry names that are
    /// deliberately NOT here: "alt" (RFC 9476: caching servers SHOULD NOT special-case it), "ipv4only.arpa" (RFC 8880 §7.2:
    /// forwarding resolvers SHOULD NOT; NAT64 prefix discovery needs the network's DNS64 resolver, which would be plaintext),
    /// "example"/"example.com/net/org" (RFC 6761 §6.5: no special handling), "6tisch.arpa" and "eap.arpa" (no resolver behaviour).
    public static let specialUse: [String] = [
        "local", "localhost", "invalid", "test", "onion", "home.arpa", "internal",   // RFC 6761/6762/7686/8375, ICANN private-use .internal
        "resolver.arpa",                                                             // RFC 9462 §6.1 (answered NODATA by the guard)
        "service.arpa",                                                              // RFC 9665 §8.4 (except the DS query, see isPublicDS)
        "localdomain", "lan", "home", "corp", "private",                             // undelegated names in common private use
    ]
    /// Locally served reverse zones: the IANA Locally-Served DNS Zones registry (RFC 6303 §4, RFC 7793), checked on 2026-12-13,
    /// plus c.f.ip6.arpa. The latter is fc00::/8, the reserved half of Unique Local space (RFC 4193 §3.1; IANA IPv6 Special-Purpose
    /// registry: fc00::/7 not globally reachable). It has no public delegation, so a lookup there only discloses private addressing.
    public static let reverseZones: [String] = {
        var z = ["10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa",
                 "2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa", "113.0.203.in-addr.arpa", "255.255.255.255.in-addr.arpa",
                 "d.f.ip6.arpa", "c.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
                 "8.b.d.0.1.0.0.2.ip6.arpa"]
        let zeros31 = Array(repeating: "0", count: 31).joined(separator: ".")
        z += ["0.\(zeros31).ip6.arpa", "1.\(zeros31).ip6.arpa"]          // :: and ::1 (RFC 6303 §4.4, §4.5)
        z += (16...31).map { "\($0).172.in-addr.arpa" }
        z += (64...127).map { "\($0).100.in-addr.arpa" }
        return z
    }()

    /// Lower-case, no surrounding dots or spaces; nil for something that is not a usable domain name.
    public static func normalize(_ d: String) -> String? {
        let n = d.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        guard !n.isEmpty, n.count <= 253, !n.contains(".."),
              n.split(separator: ".").allSatisfy({ !$0.isEmpty && $0.count <= 63 && $0.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" } })
        else { return nil }
        return n
    }

    /// `name` is `suffix` or a name below it, on whole wire labels: `badcorp` is not under `corp`, and neither is the single label
    /// `a.corp` (written `a\.corp` in the escaped text form the parser produces), because its dot is part of the label.
    public static func isUnder(_ name: String, _ suffix: String) -> Bool {
        if name == suffix { return true }
        guard name.hasSuffix("." + suffix) else { return false }
        let u = Array(name.utf8)
        var i = u.count - suffix.utf8.count - 2, escapes = 0
        while i >= 0, u[i] == 0x5C { escapes += 1; i -= 1 }
        return escapes % 2 == 0                         // an odd run of backslashes escapes the dot: it is inside a label
    }

    /// The longest matching suffix among `suffixes`, if any.
    public static func longestMatch(_ name: String, in suffixes: [String]) -> String? {
        suffixes.filter { isUnder(name, $0) }.max { $0.count < $1.count }
    }

    /// RFC 6761 §6.3: loopback for address queries under localhost, a negative answer (no data) for every other type.
    public static func isLocalhost(_ name: String) -> Bool { isUnder(name, "localhost") }
    /// RFC 8375 §4 (4B) and RFC 9665 §8.4: the DS query for home.arpa or service.arpa itself must get the correct (public)
    /// answer, the one exception to local handling (it proves the insecure delegation).
    public static func isPublicDS(_ name: String, qtype: UInt16) -> Bool { qtype == 43 && (name == "home.arpa" || name == "service.arpa") }

    /// The locally served zone `name` falls in (its apex), if any.
    public static func localZone(_ name: String) -> String? {
        longestMatch(name, in: specialUse) ?? longestMatch(name, in: reverseZones)
    }
    public static func isSpecialUse(_ name: String) -> Bool { localZone(name) != nil }

    /// The system's supplemental match domains: domains a VPN or network scoped to its own resolver (the "split DNS" part of its
    /// configuration), read with the supported SystemConfiguration API. Search domains are not included: they name where short
    /// names are completed, not which names are private. Special-use names are covered separately and are left out.
    public static func systemMatchDomains() -> [String] {
        #if os(macOS)
        guard let store = SCDynamicStoreCreate(nil, "DNSResolver.privateDomains" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/DNS" as CFString) as? [String] else { return [] }
        var out: Set<String> = []
        for k in keys {
            guard let v = SCDynamicStoreCopyValue(store, k as CFString) as? [String: Any],
                  let domains = v[kSCPropNetDNSSupplementalMatchDomains as String] as? [String] else { continue }
            for d in domains { if let n = normalize(d), !isSpecialUse(n) { out.insert(n) } }
        }
        return out.sorted()
        #else
        return []
        #endif
    }
}

/// The routing decision for one query name.
enum PrivateRoute: Sendable {
    case forward(RouteForward)          // an encrypted resolver chosen for this domain (a private network, or a public route)
    case local(zone: String)            // a locally served zone (RFC 6303) or localhost (RFC 6761): answered here
    case privateWithoutForwarder        // a discovered private domain with no encrypted forwarder: fails visibly, never leaks
    case unavailable(domain: String, privateNetwork: Bool)      // a route whose resolver is missing: fails visibly, no fallback
    case publicResolver                 // the main resolver (also a public carve-out)

    /// The route's identity in the cache, coalescing and failure keys: 0 is the main resolver.
    var cacheRoute: UInt64 { if case .forward(let f) = self { f.id } else { 0 } }
    /// True when the answer comes from a resolver other than the main one: it says nothing about the main resolver's health.
    var isAlternate: Bool { if case .forward = self { true } else { false } }
    /// The answer is held to the public-answer checks (rebinding protection when on, the alias-into-private refusal) unless the route
    /// explicitly accepts private addresses (rebinding) or is a private network (aliases).
    var publicAnswer: Bool { if case .forward(let f) = self { !f.allowsPrivateAddresses } else { true } }
    var checksAliases: Bool { if case .forward(let f) = self { !f.privateNetwork } else { true } }
    /// Private, local or VPN-declared: never answered with public data.
    var isPrivate: Bool {
        switch self {
        case .forward(let f): f.privateNetwork
        case .local, .privateWithoutForwarder: true
        case .unavailable(_, let p): p
        case .publicResolver: false
        }
    }
}

/// Discovered private domains (a VPN's or network's split-DNS domains), swapped as a whole. Routes live in `CompiledRoutes`.
struct PrivateDomainPolicy: Sendable {
    var discovered: [String] = []
    /// Domains the system stopped declaring a moment ago (a VPN disconnecting, reconnecting or switching servers). They stay private
    /// for `holdDown`, so a query in the gap before the VPN declares them again cannot reach the public resolver.
    var recentlyGone: [String: ContinuousClock.Instant] = [:]
    static let holdDown: Duration = .seconds(120)
    /// Both lists, indexed for queries: nil for a domain declared now, its hold-down deadline for one that just went.
    private(set) var index = SuffixIndex<ContinuousClock.Instant?>()
    /// Test seam: index with colliding hashes (see `SuffixIndex.degenerate`).
    var degenerate = false

    /// Replaces the declared domains, keeping the ones that just disappeared for the hold-down.
    mutating func setDiscovered(_ next: [String], now: ContinuousClock.Instant = .now) {
        for d in discovered where !next.contains(d) { recentlyGone[d] = now + Self.holdDown }
        for d in next { recentlyGone[d] = nil }
        recentlyGone = recentlyGone.filter { $0.value > now }
        discovered = next
        var i = SuffixIndex<ContinuousClock.Instant?>(degenerate: degenerate)
        for d in discovered { i.insert(Self.bytes(d), nil) }
        for (d, until) in recentlyGone { i.insert(Self.bytes(d), until) }
        index = i
    }
    static func bytes(_ d: String) -> [UInt8] { DomainHash.normalize(d) ?? Array(d.lowercased().utf8) }
    func privateDomains(now: ContinuousClock.Instant = .now) -> [String] { discovered + recentlyGone.filter { $0.value > now }.map(\.key) }

    /// The route for `name` with no domain routes configured (discovered domains, local zones and localhost only).
    func route(_ name: String, now: ContinuousClock.Instant = .now) -> PrivateRoute {
        RouteResolver.route(Array(name.utf8), routes: .empty, discovered: index, now: now)
    }
    func isPrivate(_ name: String, now: ContinuousClock.Instant = .now) -> Bool { route(name, now: now).isPrivate }
}

import DNSCore
import Foundation

/// What a provider blocks on its own servers. This is a capability of the provider, not a transport.
public enum FilterCategory: String, Hashable, Sendable, CaseIterable, Identifiable {
    case malware, ads, trackers, adult, safeSearch, custom
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .malware: "Malware & phishing"
        case .ads: "Ads"
        case .trackers: "Trackers"
        case .adult: "Adult content"
        case .safeSearch: "Safe search"
        case .custom: "Your own rules"
        }
    }
    public var symbol: String {
        switch self {
        case .malware: "exclamationmark.shield"
        case .ads: "rectangle.slash"
        case .trackers: "eye.slash"
        case .adult: "figure.and.child.holdinghands"
        case .safeSearch: "magnifyingglass"
        case .custom: "slider.horizontal.3"
        }
    }
}

/// One filtering tier of a provider (e.g. Cloudflare "Malware blocking").
public struct ProviderVariant: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let summary: String
    public let ipv4: [String]
    public let ipv6: [String]
    /// May contain `{id}` for providers that require a personal configuration ID.
    public let dohURL: String?
    public let dotHostname: String?
    /// What this tier blocks. Empty means the tier does no filtering.
    public var filters: [FilterCategory] = []
    /// Addresses of the DoH/DoT endpoints when they differ from the plain-DNS addresses (e.g. Control D). Empty means "same as plain".
    public var encryptedIPv4: [String] = []
    public var encryptedIPv6: [String] = []
    /// DoQ server name (UDP 853). May contain `{id}`.
    public var doqHostname: String? = nil
    /// True when the DoH endpoint also answers over HTTP/3.
    public var doh3: Bool = false
    /// DNSCrypt stamp (`sdns://…`) from the provider or the public DNSCrypt resolver list.
    public var dnscryptStamp: String? = nil
    /// ODoH target (`host`, path `/dns-query`); queries go through a relay chosen in Settings → Protocols.
    public var odohTarget: String? = nil
    /// Verified IPs of the ODoH target (the proxy never resolves names itself).
    public var odohAddresses: [String] = []
    /// Set when this choice is a resolver location of the provider rather than a filtering tier (for example "Mumbai").
    public var location: String? = nil
    /// Transports that answered correctly on every published address in the live check recorded in the provider's facts.
    /// Nil for providers recorded before Batch E, which were checked against documentation only.
    public var verifiedTransports: [DNSTransport]? = nil

    public var isFiltering: Bool { !filters.isEmpty }

    /// True when the resolver's own IP addresses are known, so a connection never needs a hostname lookup. A resolver without
    /// fixed addresses (for example one that steers by location through DNS) is not offered: the lookup would be unencrypted.
    public var hasFixedAddresses: Bool { !(ipv4 + ipv6 + encryptedIPv4 + encryptedIPv6).isEmpty }

    public var supportedTransports: [DNSTransport] {
        guard hasFixedAddresses || odohTarget != nil else { return [] }
        var t: [DNSTransport] = []
        if dohURL != nil { t.append(.https) }
        if dotHostname != nil { t.append(.tls) }
        if doqHostname != nil { t.append(.doq) }
        if doh3 && dohURL != nil { t.append(.doh3) }
        if dnscryptStamp != nil { t.append(.dnscrypt) }
        if odohTarget != nil { t.append(.odoh) }
        return t.filter(\.isAllowed)     // transports the encrypted-only policy refuses are never offered
    }
}

public struct DNSProvider: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let tagline: String
    public let symbol: String
    public let docsURL: URL
    /// ISO date the endpoints were last checked against official provider documentation, or nil if only recorded from memory.
    public let verifiedOn: String?
    /// Providers like NextDNS need a personal configuration ID (6 hex characters).
    public let requiresConfigurationID: Bool
    public let variants: [ProviderVariant]
    /// Operator, location, retention and maturity, for providers added from Batch E on; nil for the earlier ones.
    public var facts: ProviderFacts? = nil

    /// The name as an accessibility label. A dot between letters or digits ("DNS.SB") is read as "dot", so the name is not taken
    /// for a host or file name; the visible name is unchanged.
    public var spokenName: String { Self.spoken(name) }

    /// `name` as it is read aloud: a dot between letters or digits becomes " dot ". For names built from a provider's, such as a
    /// benchmark row ("DNS.SB · DoT").
    public static func spoken(_ name: String) -> String {
        let c = Array(name)
        var out = ""
        for (i, ch) in c.enumerated() {
            if ch == ".", i > 0, i < c.count - 1, c[i - 1].isLetter || c[i - 1].isNumber, c[i + 1].isLetter || c[i + 1].isNumber {
                out += " dot "
            } else {
                out.append(ch)
            }
        }
        return out
    }
}

/// A provider tier as offered in one mode.
public struct CatalogEntry: Identifiable, Hashable, Sendable {
    public let provider: DNSProvider
    public let variant: ProviderVariant
    public let transports: [DNSTransport]
    public var id: String { "\(provider.id).\(variant.id)" }
    public var name: String { variant.name == provider.name ? provider.name : "\(provider.name) · \(variant.name)" }
    /// `name` as it is read aloud (`DNSProvider.spoken`).
    public var spokenName: String { DNSProvider.spoken(name) }
}

public enum ProviderCatalog {
    /// Tiers offered in a mode. Filtering is a property of the tier; the mode only restricts which transports are shown.
    public static func entries(for mode: ProtectionMode) -> [CatalogEntry] {
        all.flatMap { p in
            p.variants.compactMap { v -> CatalogEntry? in
                guard v.isFiltering == (mode == .filtering) else { return nil }
                let t = mode.allowedTransports.filter(v.supportedTransports.contains)
                return t.isEmpty ? nil : CatalogEntry(provider: p, variant: v, transports: t)
            }
        }
    }

    /// The mode a stored selection belongs to (used to repair selections saved before modes existed).
    public static func mode(providerID: String, variantID: String, transport: DNSTransport) -> ProtectionMode {
        let v = provider(id: providerID)?.variants.first { $0.id == variantID }
        if v?.isFiltering == true { return .filtering }
        return .encrypted
    }

    public static let all: [DNSProvider] = [cloudflare, cloudflareFamilies, google, quad9, adGuard, nextDNS, controlD, openDNS, cleanBrowsing,
                                            // Batch E, European and Swiss (RegionalProviders.swift); appended so existing order is kept.
                                            digitaleGesellschaft, uncensoredDNS, ffmuc, dns4eu, dnssb]

    public static func provider(id: String) -> DNSProvider? { all.first { $0.id == id } }

    /// Builds a profile for a provider tier and transport, or nil if unsupported / missing a configuration ID.
    public static func profile(
        provider: DNSProvider,
        variant: ProviderVariant,
        transport: DNSTransport,
        configurationID: String? = nil,
        relay: String? = nil,
        odohRelayID: String? = nil
    ) -> DNSProfile? {
        guard transport.isAllowed, variant.supportedTransports.contains(transport) else { return nil }
        let plain = variant.ipv4 + variant.ipv6
        let encrypted = variant.encryptedIPv4 + variant.encryptedIPv6
        let addresses = encrypted.isEmpty ? plain : encrypted   // IP addresses to connect to; TLS verifies the name, nothing is resolved in the clear
        let id = "\(provider.id).\(variant.id).\(transport.rawValue)"
        let name = variant.name == provider.name ? provider.name : "\(provider.name) · \(variant.name)"

        func fill(_ template: String?) -> String? {
            guard let template else { return nil }
            guard template.contains("{id}") else { return template }
            guard let cfg = configurationID, isValidConfigurationID(cfg) else { return nil }
            return template.replacingOccurrences(of: "{id}", with: cfg.lowercased())
        }

        switch transport {
        case .cleartext:
            return nil
        case .https:
            guard let url = fill(variant.dohURL) else { return nil }
            return DNSProfile(id: id, name: name, providerID: provider.id, endpoint: .doh(url, bootstrap: addresses))
        case .tls:
            guard let host = fill(variant.dotHostname) else { return nil }
            return DNSProfile(id: id, name: name, providerID: provider.id, endpoint: .dot(host, bootstrap: addresses))
        case .doq:
            guard let host = fill(variant.doqHostname) else { return nil }
            return DNSProfile(id: id, name: name, providerID: provider.id, endpoint: .doq(host, bootstrap: addresses))
        case .doh3:
            guard let url = fill(variant.dohURL) else { return nil }
            return DNSProfile(id: id, name: name, providerID: provider.id, endpoint: .doh3(url, bootstrap: addresses))
        case .dnscrypt:
            guard let text = variant.dnscryptStamp, let stamp = try? DNSStamp.parse(text), var e = stamp.endpoint() else { return nil }
            e.relay = relay
            return DNSProfile(id: id, name: name, providerID: provider.id, endpoint: e)
        case .odoh:
            guard let host = variant.odohTarget, let relay = ODoHRelay.all.first(where: { $0.id == odohRelayID }) ?? ODoHRelay.all.first,
                  !relay.addresses.isEmpty else { return nil }
            return DNSProfile(id: id, name: name, providerID: provider.id,
                              endpoint: .odoh(target: "https://\(host)/dns-query", bootstrap: variant.odohAddresses,
                                              relay: relay.url, relayAddresses: relay.addresses))
        }
    }

    public static func isValidConfigurationID(_ s: String) -> Bool {
        s.count == 6 && s.unicodeScalars.allSatisfy { ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") || ($0 >= "A" && $0 <= "F") }
    }

    // MARK: Data. Verification dates reflect web checks against provider documentation on 2026-12-11/12.

    static let cloudflare = DNSProvider(
        id: "cloudflare", name: "Cloudflare", tagline: "Fast, privacy-focused public resolver", symbol: "bolt.horizontal.circle",
        docsURL: URL(string: "https://developers.cloudflare.com/1.1.1.1/setup/")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "standard", name: "Cloudflare", summary: "No upstream filtering",
            ipv4: ["1.1.1.1", "1.0.0.1"], ipv6: ["2606:4700:4700::1111", "2606:4700:4700::1001"],
            dohURL: "https://cloudflare-dns.com/dns-query", dotHostname: "one.one.one.one",
            doh3: true, odohTarget: "odoh.cloudflare-dns.com", odohAddresses: ["104.16.249.249", "104.16.248.249"])])

    static let cloudflareFamilies = DNSProvider(
        id: "cloudflare-families", name: "Cloudflare Families", tagline: "Blocks malware, optionally adult content", symbol: "figure.and.child.holdinghands",
        docsURL: URL(string: "https://developers.cloudflare.com/1.1.1.1/setup/")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [
            ProviderVariant(
                id: "malware", name: "Malware blocking", summary: "Blocks malware and phishing",
                ipv4: ["1.1.1.2", "1.0.0.2"], ipv6: ["2606:4700:4700::1112", "2606:4700:4700::1002"],
                dohURL: "https://security.cloudflare-dns.com/dns-query", dotHostname: "security.cloudflare-dns.com", filters: [.malware]),
            ProviderVariant(
                id: "family", name: "Malware + adult", summary: "Blocks malware, phishing and adult content",
                ipv4: ["1.1.1.3", "1.0.0.3"], ipv6: ["2606:4700:4700::1113", "2606:4700:4700::1003"],
                dohURL: "https://family.cloudflare-dns.com/dns-query", dotHostname: "family.cloudflare-dns.com", filters: [.malware, .adult]),
        ])

    static let google = DNSProvider(
        id: "google", name: "Google Public DNS", tagline: "Widely deployed, no filtering", symbol: "globe",
        docsURL: URL(string: "https://developers.google.com/speed/public-dns/docs/using")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "standard", name: "Google Public DNS", summary: "No upstream filtering",
            ipv4: ["8.8.8.8", "8.8.4.4"], ipv6: ["2001:4860:4860::8888", "2001:4860:4860::8844"],
            dohURL: "https://dns.google/dns-query", dotHostname: "dns.google", doh3: true)])

    static let quad9 = DNSProvider(
        id: "quad9", name: "Quad9", tagline: "Blocks known malicious domains", symbol: "shield.lefthalf.filled",
        docsURL: URL(string: "https://docs.quad9.net/services/")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "recommended", name: "Quad9", summary: "Malware blocking, DNSSEC",
            ipv4: ["9.9.9.9", "149.112.112.112"], ipv6: ["2620:fe::fe", "2620:fe::9"],
            dohURL: "https://dns.quad9.net/dns-query", dotHostname: "dns.quad9.net", filters: [.malware],
            doqHostname: "dns.quad9.net", doh3: true,
            dnscryptStamp: "sdns://AQMAAAAAAAAADTkuOS45LjExOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA")])

    static let adGuard = DNSProvider(
        id: "adguard", name: "AdGuard DNS", tagline: "Ad and tracker blocking", symbol: "hand.raised",
        docsURL: URL(string: "https://adguard-dns.io/kb/general/dns-providers/")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [
            ProviderVariant(
                id: "default", name: "Default", summary: "Blocks ads, trackers and phishing",
                ipv4: ["94.140.14.14", "94.140.15.15"], ipv6: ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
                dohURL: "https://dns.adguard-dns.com/dns-query", dotHostname: "dns.adguard-dns.com", filters: [.ads, .trackers, .malware],
                dnscryptStamp: "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"),
            ProviderVariant(
                id: "family", name: "Family protection", summary: "Default blocking plus adult content and safe search",
                ipv4: ["94.140.14.15", "94.140.15.16"], ipv6: ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
                dohURL: "https://family.adguard-dns.com/dns-query", dotHostname: "family.adguard-dns.com", filters: [.ads, .trackers, .malware, .adult, .safeSearch]),
            ProviderVariant(
                id: "unfiltered", name: "Non-filtering", summary: "No blocking",
                ipv4: ["94.140.14.140", "94.140.14.141"], ipv6: ["2a10:50c0::1:ff", "2a10:50c0::2:ff"],
                dohURL: "https://unfiltered.adguard-dns.com/dns-query", dotHostname: "unfiltered.adguard-dns.com",
                dnscryptStamp: "sdns://AQcAAAAAAAAAEjk0LjE0MC4xNC4xNDA6NTQ0MyC16ETWuDo-PhJo62gfvqcN48X6aNvWiBQdvy7AZrLa-iUyLmRuc2NyeXB0LnVuZmlsdGVyZWQubnMxLmFkZ3VhcmQuY29t"),
        ])

    static let nextDNS = DNSProvider(
        id: "nextdns", name: "NextDNS", tagline: "Customisable filtering with your own configuration", symbol: "slider.horizontal.3",
        docsURL: URL(string: "https://github.com/nextdns/nextdns/wiki/Configuration")!, verifiedOn: "2026-12-12", requiresConfigurationID: true,
        variants: [ProviderVariant(
            id: "personal", name: "NextDNS", summary: "Uses your configuration ID from my.nextdns.io",
            ipv4: [], ipv6: [],     // no plain-DNS addresses on purpose: only the encrypted anycast addresses below are ever used
            dohURL: "https://dns.nextdns.io/{id}", dotHostname: "{id}.dns.nextdns.io", filters: [.custom],
            // Anycast addresses from NextDNS's own CLI documentation (`https://dns.nextdns.io#45.90.28.0`). The certificate covers
            // dns.nextdns.io and *.dns.nextdns.io, so the name checked is the profile host and the ID travels in SNI and path.
            encryptedIPv4: ["45.90.28.0", "45.90.30.0"], encryptedIPv6: ["2a07:a8c0::", "2a07:a8c1::"])])

    static let controlD = DNSProvider(
        id: "controld", name: "Control D", tagline: "Free resolvers, filtering tiers", symbol: "dial.medium",
        docsURL: URL(string: "https://docs.controld.com/docs/free-dns")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "p0", name: "Unfiltered (p0)", summary: "No upstream filtering",
            ipv4: ["76.76.2.0", "76.76.10.0"], ipv6: ["2606:1a40::", "2606:1a40:1::"],
            dohURL: "https://freedns.controld.com/p0", dotHostname: "p0.freedns.controld.com",
            // Verified 2026-12-12: DoT (853) is refused on the plain-DNS addresses; the encrypted endpoints are the .11 addresses.
            encryptedIPv4: ["76.76.2.11", "76.76.10.11"], encryptedIPv6: ["2606:1a40::11"],
            doqHostname: "p0.freedns.controld.com")])

    static let openDNS = DNSProvider(
        id: "opendns", name: "OpenDNS", tagline: "Cisco’s long-running public resolver", symbol: "network",
        docsURL: URL(string: "https://support.opendns.com/hc/en-us/articles/360038086532")!, verifiedOn: nil, requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "standard", name: "OpenDNS", summary: "Standard resolver (DoT not documented for home use)",
            ipv4: ["208.67.222.222", "208.67.220.220"], ipv6: ["2620:119:35::35", "2620:119:53::53"],
            dohURL: "https://doh.opendns.com/dns-query", dotHostname: nil)])

    static let cleanBrowsing = DNSProvider(
        id: "cleanbrowsing", name: "CleanBrowsing", tagline: "Family and security filters", symbol: "checkmark.shield",
        docsURL: URL(string: "https://cleanbrowsing.org/filters")!, verifiedOn: "2026-12-11", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "security", name: "Security filter", summary: "Blocks phishing, malware and malicious domains",
            ipv4: ["185.228.168.9", "185.228.169.9"], ipv6: ["2a0d:2a00:1::2", "2a0d:2a00:2::2"],
            dohURL: "https://doh.cleanbrowsing.org/doh/security-filter/", dotHostname: "security-filter-dns.cleanbrowsing.org", filters: [.malware])])
}


/// A public Oblivious DoH relay (from the DNSCrypt project's relay list). Relay and target must be run by different parties.
public struct ODoHRelay: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let url: String
    public let addresses: [String]
    /// Checked live on 2026-12-12 against odoh.cloudflare-dns.com (Cloudflare), through a different operator each time.
    public static let all: [ODoHRelay] = [
        ODoHRelay(id: "crypto.sx", name: "crypto.sx (Fastly)", url: "https://odoh-relay.edgecompute.app/", addresses: ["151.101.113.51"]),
        ODoHRelay(id: "numa", name: "Numa (Germany)", url: "https://odoh-relay.numa.rs/relay", addresses: ["178.104.229.30"]),
        ODoHRelay(id: "sh2o", name: "sh2o (Spain)", url: "https://odoh-relay.sh2o.link/proxy", addresses: ["161.22.44.208"]),
    ]
}

/// A public Anonymized DNSCrypt relay (from the DNSCrypt project's relay list).
public struct AnonymizedRelay: Identifiable, Hashable, Sendable {
    public var id: String { address }
    public let name: String
    public let address: String      // ip:port
    /// From the DNSCrypt project's relay list. Community relays; each answered a live Quad9 query on 2026-12-12, but availability varies, so none is preselected.
    public static let all: [AnonymizedRelay] = [
        AnonymizedRelay(name: "Cryptostorm · Austria", address: "94.198.41.235:443"),
        AnonymizedRelay(name: "DNSWarden · Switzerland", address: "188.244.117.114:1443"),
        AnonymizedRelay(name: "Tiarap · Singapore", address: "174.138.29.175:1443"),
        AnonymizedRelay(name: "SalDNS · Japan", address: "163.44.124.204:50443"),
    ]
}

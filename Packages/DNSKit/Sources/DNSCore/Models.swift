import Foundation

/// Transport used between the Mac and the recursive resolver.
public enum DNSTransport: String, Codable, Sendable, CaseIterable, Identifiable {
    case cleartext, https, tls, doq, doh3, dnscrypt, odoh

    public var id: String { rawValue }

    /// Transports the system's native DNS settings API can carry (it knows only cleartext, DoH and DoT).
    public static let nativeCases: [DNSTransport] = [.https, .tls]
    /// The classic transports, offered as the "Standard" group in the profile editor.
    public static let standardCases: [DNSTransport] = [.https, .tls]
    public static let advancedCases: [DNSTransport] = [.doq, .doh3, .odoh] + (StrictPolicy.dnscryptCertificateDiscoveryVerified ? [.dnscrypt] : [])

    /// True when only the DNS proxy engine can carry this transport.
    public var needsProxy: Bool { !Self.nativeCases.contains(self) }

    public var shortName: String {
        switch self {
        case .cleartext: "DNS"
        case .https: "DoH"
        case .tls: "DoT"
        case .doq: "DoQ"
        case .doh3: "DoH3"
        case .dnscrypt: "DNSCrypt"
        case .odoh: "ODoH"
        }
    }

    public var longName: String {
        switch self {
        case .cleartext: "Standard DNS"
        case .https: "DNS over HTTPS"
        case .tls: "DNS over TLS"
        case .doq: "DNS over QUIC"
        case .doh3: "DNS over HTTP/3"
        case .dnscrypt: "DNSCrypt"
        case .odoh: "Oblivious DoH"
        }
    }

    public var isEncrypted: Bool { self != .cleartext }
}

/// A complete, transport-specific resolver description.
/// `addresses` are the resolver IPs (the DNS servers for cleartext, bootstrap addresses for DoH/DoT).
public struct ResolverEndpoint: Codable, Hashable, Sendable {
    /// True when this endpoint can only run in the DNS proxy: an advanced transport, or DoT on a port other than 853
    /// (macOS's native DNS settings can carry neither).
    public var needsProxy: Bool { transport.needsProxy || (transport == .tls && port != nil && port != 853) }

    public var transport: DNSTransport
    public var addresses: [String]
    /// DoH and DoH3: the resolver URL. ODoH: the target URL.
    public var dohURL: String?
    /// DoT and DoQ: the TLS server name.
    public var dotHostname: String?
    /// DNSCrypt: provider name (e.g. `2.dnscrypt-cert.example`) and the provider's Ed25519 public key as 64 hex characters.
    public var providerName: String?
    public var publicKey: String?
    /// Optional non-default port (DoQ, DNSCrypt).
    public var port: UInt16?
    /// Anonymization relay. DNSCrypt: `ip:port` of an Anonymized DNSCrypt relay. ODoH: the relay URL (required).
    public var relay: String?
    /// ODoH: bootstrap IPs of the relay (the proxy never resolves names itself).
    public var relayAddresses: [String]?

    public init(
        transport: DNSTransport,
        addresses: [String] = [],
        dohURL: String? = nil,
        dotHostname: String? = nil,
        providerName: String? = nil,
        publicKey: String? = nil,
        port: UInt16? = nil,
        relay: String? = nil,
        relayAddresses: [String]? = nil
    ) {
        self.transport = transport
        self.addresses = addresses
        self.dohURL = dohURL
        self.dotHostname = dotHostname
        self.providerName = providerName
        self.publicKey = publicKey
        self.port = port
        self.relay = relay
        self.relayAddresses = relayAddresses
    }

    public static func doq(_ hostname: String, bootstrap: [String], port: UInt16? = nil) -> ResolverEndpoint {
        ResolverEndpoint(transport: .doq, addresses: bootstrap, dotHostname: hostname, port: port)
    }

    public static func doh3(_ url: String, bootstrap: [String]) -> ResolverEndpoint {
        ResolverEndpoint(transport: .doh3, addresses: bootstrap, dohURL: url)
    }

    public static func dnscrypt(addresses: [String], providerName: String, publicKey: String, port: UInt16? = nil, relay: String? = nil) -> ResolverEndpoint {
        ResolverEndpoint(transport: .dnscrypt, addresses: addresses, providerName: providerName, publicKey: publicKey, port: port, relay: relay)
    }

    public static func odoh(target: String, bootstrap: [String], relay: String, relayAddresses: [String]) -> ResolverEndpoint {
        ResolverEndpoint(transport: .odoh, addresses: bootstrap, dohURL: target, relay: relay, relayAddresses: relayAddresses)
    }

    public static func cleartext(_ addresses: [String]) -> ResolverEndpoint {
        ResolverEndpoint(transport: .cleartext, addresses: addresses)
    }

    public static func doh(_ url: String, bootstrap: [String] = []) -> ResolverEndpoint {
        ResolverEndpoint(transport: .https, addresses: bootstrap, dohURL: url)
    }

    public static func dot(_ hostname: String, bootstrap: [String] = []) -> ResolverEndpoint {
        ResolverEndpoint(transport: .tls, addresses: bootstrap, dotHostname: hostname)
    }
}

/// A named, saveable resolver configuration.
public struct DNSProfile: Codable, Hashable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var providerID: String?
    public var endpoint: ResolverEndpoint

    public init(id: String = UUID().uuidString, name: String, providerID: String? = nil, endpoint: ResolverEndpoint) {
        self.id = id
        self.name = name
        self.providerID = providerID
        self.endpoint = endpoint
    }
}

/// What the user wants from DNS. System Default is not a mode: it is the absence of a configuration (Restore).
public enum ProtectionMode: String, Codable, Sendable, CaseIterable, Identifiable {
    case standard, encrypted, filtering

    /// The modes offered to the user. `standard` (plain DNS) is retired and only exists so old saved selections still decode.
    public static var allCases: [ProtectionMode] { [.encrypted, .filtering] }

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = raw == "standard" ? .encrypted : (ProtectionMode(rawValue: raw) ?? .encrypted)
    }

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .standard: "Standard DNS"
        case .encrypted: "Encrypted DNS"
        case .filtering: "Server-side filtering"
        }
    }

    public var shortTitle: String {
        switch self {
        case .standard: "Standard"
        case .encrypted: "Encrypted"
        case .filtering: "Server-side"
        }
    }

    public var summary: String {
        switch self {
        case .standard: "Traditional DNS over IPv4 and IPv6, not encrypted. Unfiltered resolvers."
        case .encrypted: "DNS over HTTPS or TLS, so the network can’t read your lookups. Unfiltered resolvers."
        case .filtering: "These resolvers filter on their own servers. For one filter that works with every resolver and alongside a VPN, use the Filtering tab instead."
        }
    }

    /// Transports offered in this mode, most preferred first.
    public var allowedTransports: [DNSTransport] {
        switch self {
        case .standard: []     // retired: plain DNS is not supported
        case .encrypted: [.https, .tls, .doq, .doh3, .dnscrypt, .odoh].filter(\.isAllowed)
        case .filtering: [.https, .tls, .doq, .doh3, .dnscrypt].filter(\.isAllowed)
        }
    }
}

extension JSONEncoder {
    /// Keys in sorted order: settings that are the same encode to the same bytes in every process (dictionary order varies between
    /// launches), so an unchanged configuration is recognised as unchanged and not saved or published again (Phase 7 Batch 7D).
    public static var sorted: JSONEncoder { let e = JSONEncoder(); e.outputFormatting = .sortedKeys; return e }
}

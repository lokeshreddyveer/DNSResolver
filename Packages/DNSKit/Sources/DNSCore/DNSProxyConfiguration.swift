import CryptoKit
import Foundation
import Network

/// Where the DNS proxy extension forwards queries. Servers are reached through fixed IP addresses
/// (never through a name lookup, which would loop back into the proxy).
public struct DNSProxyConfiguration: Codable, Equatable, Sendable {
    public var displayName: String
    public var transport: DNSTransport      // any transport; the proxy carries all of them
    public var serverName: String           // TLS server name (DNSCrypt: provider name); empty for cleartext
    public var path: String                 // DoH / DoH3 / ODoH-target request path
    public var addresses: [String]
    public var port: UInt16
    /// DNSCrypt: provider Ed25519 public key (64 hex characters).
    public var publicKey: String = ""
    /// DNSCrypt: `ip:port` of an Anonymized DNSCrypt relay. ODoH: the relay URL.
    public var relay: String = ""
    /// ODoH: bootstrap IPs for the relay.
    public var relayAddresses: [String] = []
    /// Encrypted second choice used only when this resolver cannot be reached (never plain DNS unless it is the configured fallback).
    public var fallback: [DNSProxyConfiguration] = []
    /// The profile this was built from, so the app can show which profile is in use while the proxy carries it.
    public var profileID: String?

    public init(displayName: String, serverName: String, addresses: [String], port: UInt16 = 853,
                transport: DNSTransport = .tls, path: String = "/dns-query") {
        self.displayName = displayName; self.serverName = serverName; self.addresses = addresses
        self.port = port; self.transport = transport; self.path = path
    }

    /// Builds a configuration from any endpoint. Every encrypted transport needs bootstrap addresses so the proxy never resolves a name itself.
    public init?(profile: DNSProfile) {
        self.init(endpointOf: profile)
        profileID = profile.id
        guard validationIssue == nil else { return nil }       // the one rule set, applied wherever a configuration is made
    }

    /// True only for a numeric IPv4 or IPv6 address (no name, no scope, no port). Every connection address must be one: a name handed
    /// to the network stack would be resolved through the system resolver, which is exactly the lookup this app exists to prevent.
    public static func isIPLiteral(_ s: String) -> Bool {
        // Printable ASCII only: a C string stops at a NUL, so "1.1.1.1\0name" would pass inet_pton while the dialer is handed the
        // whole string. Both parsers (the C library's and Network.framework's, which is what actually dials) must agree it is an address.
        guard !s.isEmpty, s.utf8.count <= 45, s.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }), !s.contains("%"), !s.contains("/") else { return false }
        var a4 = in_addr(), a6 = in6_addr()
        if inet_pton(AF_INET, s, &a4) == 1 { return IPv4Address(s) != nil }
        if inet_pton(AF_INET6, s, &a6) == 1 { return IPv6Address(s) != nil }
        return false
    }

    /// Every address this configuration, its ODoH relay and its fallbacks will connect to is an IP literal.
    public var hasOnlyIPLiteralAddresses: Bool {
        !addresses.isEmpty && addresses.allSatisfy(Self.isIPLiteral) && relayAddresses.allSatisfy(Self.isIPLiteral)
            && fallback.allSatisfy(\.hasOnlyIPLiteralAddresses)
    }

    private init?(endpointOf profile: DNSProfile) {
        let e = profile.endpoint
        guard !e.addresses.isEmpty, e.addresses.allSatisfy(Self.isIPLiteral), (e.relayAddresses ?? []).allSatisfy(Self.isIPLiteral) else { return nil }
        switch e.transport {
        case .tls:
            guard let host = e.dotHostname else { return nil }
            self.init(displayName: profile.name, serverName: host, addresses: e.addresses, port: e.port ?? 853)
        case .https, .doh3:
            guard let u = e.dohURL, let url = URL(string: u), let host = url.host, url.scheme == "https" else { return nil }
            self.init(displayName: profile.name, serverName: host, addresses: e.addresses, port: UInt16(exactly: url.port ?? 443) ?? 0,
                      transport: e.transport, path: Self.requestPath(url))
        case .cleartext:
            return nil      // plain DNS is never sent upstream
        case .doq:
            guard let host = e.dotHostname else { return nil }
            self.init(displayName: profile.name, serverName: host, addresses: e.addresses, port: e.port ?? 853, transport: .doq)
        case .dnscrypt:
            guard StrictPolicy.allows(.dnscrypt) else { return nil }
            guard let name = e.providerName, let key = e.publicKey, key.count == 64 else { return nil }
            self.init(displayName: profile.name, serverName: name, addresses: e.addresses, port: e.port ?? 443, transport: .dnscrypt)
            publicKey = key
            relay = e.relay ?? ""
        case .odoh:
            guard let u = e.dohURL, let url = URL(string: u), let host = url.host, let r = e.relay, let relayURL = URL(string: r), relayURL.host != nil,
                  let ra = e.relayAddresses, !ra.isEmpty else { return nil }
            self.init(displayName: profile.name, serverName: host, addresses: e.addresses, port: UInt16(exactly: url.port ?? 443) ?? 0, transport: .odoh,
                      path: Self.requestPath(url))
            relay = r
            relayAddresses = ra
        }
    }

    /// Path plus query exactly as the URL spells them (percent-encoding kept); "/dns-query" when the URL has none.
    static func requestPath(_ url: URL) -> String {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return "/dns-query" }
        let path = c.percentEncodedPath.isEmpty ? "/dns-query" : c.percentEncodedPath
        return c.percentEncodedQuery.map { "\(path)?\($0)" } ?? path
    }

    /// A canonical fingerprint of everything that decides where queries go and how: transport, server name, port, path, the
    /// bootstrap addresses in their order, the ODoH relay and its addresses, the profile it was built from, and the whole fallback
    /// list (recursively). Two configurations are the same resolver only when this is equal. Not reversible; put `logIdentity`, not
    /// this, in logs.
    public var identity: String {
        // Length-prefixed fields: no value can imitate a separator, so two different configurations never share a fingerprint.
        var parts = [transport.rawValue, serverName.lowercased(), String(port), path, addresses.joined(separator: ","),
                     relay, relayAddresses.joined(separator: ","), profileID ?? "", publicKey]
        parts.append(contentsOf: fallback.map { "fb:" + $0.identity })
        let framed = parts.map { "\($0.utf8.count):\($0)" }
        return SHA256.hash(data: Data(framed.joined(separator: "|").utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Eight hex characters that tell resolvers apart in the log of one run of this process. Keyed with a random secret made at
    /// start and never stored or logged: a plain prefix of `identity` could be matched by hashing every candidate, and the identifier
    /// space of a hosted provider's profiles is small enough to try in minutes (P7F, December 2026).
    public var logIdentity: String {
        HMAC<SHA256>.authenticationCode(for: Data(identity.utf8), using: Self.logKey).prefix(4).map { String(format: "%02x", $0) }.joined()
    }
    private static let logKey = SymmetricKey(size: .bits256)

    // MARK: Validation (one rule set for the UI, persistence, the native provider, XPC and the factory)

    public static let maxAddresses = 8
    public static let maxFallbacks = 2
    public static let maxPathBytes = 1024

    /// Why this configuration may not be used, in words that never echo its values; nil when it is complete and safe to connect with.
    /// It covers the encrypted-only policy, every address being a numeric IP, ranges, host names, the request path (it is written
    /// into a request line, so it can hold no control character or space), the relay and the fallback list (bounded, one level).
    public var validationIssue: String? { validationIssue(nested: false) }

    private func validationIssue(nested: Bool) -> String? {
        if let r = StrictPolicy.refusal(for: transport) { return r }
        guard !addresses.isEmpty, addresses.count <= Self.maxAddresses else { return "A resolver needs between 1 and \(Self.maxAddresses) IP addresses." }
        guard addresses.allSatisfy(Self.isConnectableLiteral) else { return "Every resolver address must be a plain IPv4 or IPv6 address that can be connected to; names are never looked up." }
        guard port != 0 else { return "The port must be between 1 and 65535." }
        guard displayName.utf8.count <= 200, !displayName.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f }) else { return "The profile name is invalid." }
        switch transport {
        case .tls, .doq:
            guard Self.isHostname(serverName) else { return "The TLS server name is not a valid host name." }
        case .https, .doh3, .odoh:
            guard Self.isHostname(serverName) || Self.isIPLiteral(serverName) else { return "The server name in the URL is not a valid host name." }
            guard Self.isRequestPath(path) else { return "The request path is not valid." }
        case .dnscrypt, .cleartext:
            break
        }
        if transport == .odoh {
            guard let url = URL(string: relay), url.scheme == "https", let host = url.host, Self.isHostname(host) || Self.isIPLiteral(host),
                  relay.utf8.count <= 2048, relay.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }), url.user == nil, url.password == nil, url.fragment == nil,
                  url.port == nil || url.port == 443 else { return "The relay must be a plain https:// URL on port 443." }
            guard host.lowercased() != serverName.lowercased() else { return "The relay and the target must be run by different parties." }
            guard (1...Self.maxAddresses).contains(relayAddresses.count), relayAddresses.allSatisfy(Self.isConnectableLiteral) else { return "The relay needs between 1 and \(Self.maxAddresses) IP addresses." }
        } else if !relayAddresses.isEmpty {
            return "Relay addresses belong only to Oblivious DoH."
        }
        guard fallback.count <= Self.maxFallbacks else { return "Too many fallback resolvers." }
        if !fallback.isEmpty {
            guard !nested else { return "A fallback resolver cannot have a fallback of its own." }
            for f in fallback { if let why = f.validationIssue(nested: true) { return "Fallback: \(why)" } }
        }
        return nil
    }

    /// An address the network stack may be handed: numeric, and not the unspecified or a multicast/broadcast address.
    static func isConnectableLiteral(_ s: String) -> Bool {
        guard isIPLiteral(s) else { return false }
        if let v4 = IPv4Address(s) { return !(v4.rawValue == Data(repeating: 0, count: 4) || v4.rawValue == Data(repeating: 255, count: 4) || v4.isMulticast) }
        if let v6 = IPv6Address(s) { return !(v6 == IPv6Address.any || v6.isMulticast) }
        return false
    }

    /// RFC 1123 host name: ASCII letters, digits and hyphens in 1-63 byte labels, at most 253 bytes, not an address.
    static func isHostname(_ s: String) -> Bool {
        guard !s.isEmpty, s.utf8.count <= 253, !isIPLiteral(s) else { return false }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        for l in labels {
            guard (1...63).contains(l.utf8.count), l.first != "-", l.last != "-",
                  l.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 45 }) else { return false }
        }
        return true
    }

    /// A request target: starts with "/", bounded, visible ASCII only (no space, control character or fragment).
    static func isRequestPath(_ p: String) -> Bool {
        p.hasPrefix("/") && p.utf8.count <= maxPathBytes && p.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7f && $0 != 0x23 }
    }

    public var protocolName: String { transport.shortName }

    /// "DoQ", "DNSCrypt via relay", "ODoH" … for display.
    public var displayProtocol: String {
        switch transport {
        case .dnscrypt: relay.isEmpty ? "DNSCrypt" : "Anonymized DNSCrypt"
        default: transport.shortName
        }
    }

    enum CodingKeys: String, CodingKey { case displayName, transport, serverName, path, addresses, port, publicKey, relay, relayAddresses, fallback, profileID }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        displayName = try c.decode(String.self, forKey: .displayName)
        transport = try c.decodeIfPresent(DNSTransport.self, forKey: .transport) ?? .tls
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? "/dns-query"
        addresses = try c.decode([String].self, forKey: .addresses)
        port = try c.decodeIfPresent(UInt16.self, forKey: .port) ?? 853
        publicKey = try c.decodeIfPresent(String.self, forKey: .publicKey) ?? ""
        relay = try c.decodeIfPresent(String.self, forKey: .relay) ?? ""
        relayAddresses = try c.decodeIfPresent([String].self, forKey: .relayAddresses) ?? []
        fallback = try c.decodeIfPresent([DNSProxyConfiguration].self, forKey: .fallback) ?? []
        profileID = try c.decodeIfPresent(String.self, forKey: .profileID)
    }

    // NEDNSProxyProviderProtocol.providerConfiguration must hold property-list values.
    static let key = "proxyConfiguration"
    /// The whole resolver in the form Build 74 and earlier gave macOS. It is never given to macOS now (P5-15:
    /// `SystemProxyConfiguration`); it exists to read a configuration an older build saved and to test that upgrade.
    public var legacyProviderConfiguration: [String: Any] {
        guard let data = try? JSONEncoder().encode(self) else { return [:] }
        return [Self.key: data]
    }
    public init?(providerConfiguration: [String: Any]?) {
        guard let root = providerConfiguration, let data = Self.find(Self.key, in: root, depth: 0),
              let c = try? JSONDecoder().decode(DNSProxyConfiguration.self, from: data),
              !c.addresses.isEmpty, c.isPermitted, !c.serverName.isEmpty else { return nil }
        self = c
    }

    /// What a saved provider configuration holds, told apart so a rejected (unsupported) one is never mistaken for an empty one.
    public enum Saved: Sendable, Equatable {
        case none
        case valid(DNSProxyConfiguration)
        /// Decodes, but the encrypted-only policy refuses it (for example a legacy DNSCrypt or plain-DNS resolver).
        case rejected(DNSProxyConfiguration)
    }
    public static func inspect(providerConfiguration root: [String: Any]?) -> Saved {
        guard let root, let data = find(key, in: root, depth: 0), let c = try? JSONDecoder().decode(DNSProxyConfiguration.self, from: data) else { return .none }
        if c.isPermitted, !c.addresses.isEmpty, !c.serverName.isEmpty { return .valid(c) }
        return .rejected(c)
    }

    /// False if this resolver, or its fallback, uses a transport the encrypted-only policy refuses.
    public var isPermitted: Bool { validationIssue == nil }

    /// The system may hand the provider configuration over directly or nested inside a wrapper dictionary.
    private static func find(_ key: String, in dict: [String: Any], depth: Int) -> Data? {
        if let d = dict[key] as? Data { return d }
        if let s = dict[key] as? String, let d = Data(base64Encoded: s) { return d }
        guard depth < 3 else { return nil }
        for v in dict.values {
            if let sub = v as? [String: Any], let d = find(key, in: sub, depth: depth + 1) { return d }
        }
        return nil
    }
}

/// What the app gives macOS as the DNS proxy's saved configuration (P5-15).
///
/// NetworkExtension keeps it in `/Library/Preferences/com.apple.networkextension.plist`, which every local account can read. So it
/// carries no resolver at all: only the values on `allowedKeys`, none of them identifying. The full configuration lives in the
/// extension's root-only store (`upstream.json`), written only after the app's verified switch over the authenticated control
/// channel. A start with no saved resolver waits, refusing lookups, until the app applies one.
public enum SystemProxyConfiguration {
    public static let formatKey = "format"
    /// 2: no resolver in the system's copy. Build 74 and earlier wrote the whole resolver under `proxyConfiguration`.
    public static let format = 2
    /// The explicit allowlist. Anything else in a saved configuration is removed, whatever it is.
    public static let allowedKeys: Set<String> = [formatKey]
    /// The name macOS shows for the configuration; a custom profile's own name can identify its owner.
    public static let description = "DNS Resolver"

    /// The values to save: built from the allowlist, so nothing outside it can be passed even by mistake.
    public static var values: [String: Any] { allowlisted([formatKey: format]) }

    public static func allowlisted(_ d: [String: Any]) -> [String: Any] { d.filter { allowedKeys.contains($0.key) } }

    /// True when a saved configuration holds anything outside the allowlist, or carries another name (one saved by Build 74 or
    /// earlier holds the whole resolver, path and profile ID included).
    public static func needsMinimizing(_ saved: [String: Any]?, savedDescription: String?) -> Bool {
        if let saved, !Set(saved.keys).isSubset(of: allowedKeys) { return true }
        if let savedDescription, savedDescription != description { return true }
        return false
    }
}

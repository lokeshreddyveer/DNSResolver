import Foundation
import Network

public enum DNSValidationError: Error, Equatable, LocalizedError, Sendable {
    case emptyName
    case noAddresses
    case tooManyAddresses
    case invalidAddress(String)
    case reservedAddress(String)
    case missingDoHURL
    case invalidDoHURL(String)
    case missingDoTHostname
    case invalidHostname(String)
    case invalidField(String)
    case notAllowed(String)

    public var errorDescription: String? {
        switch self {
        case .emptyName: "Give the profile a name."
        case .noAddresses: "Add at least one IPv4 or IPv6 address."
        case .tooManyAddresses: "Use at most 8 resolver addresses."
        case .invalidAddress(let s): "“\(s)” is not a valid IPv4 or IPv6 address."
        case .reservedAddress(let s): "“\(s)” cannot be used as a DNS server."
        case .missingDoHURL: "Enter the full https:// resolver URL."
        case .invalidDoHURL(let why): "Invalid DoH URL: \(why)"
        case .missingDoTHostname: "Enter the resolver’s TLS hostname."
        case .invalidHostname(let s): "“\(s)” is not a valid hostname."
        case .invalidField(let s): s
        case .notAllowed(let s): s
        }
    }
}

public enum DNSValidator {
    public static let maxAddresses = 8
    public static let maxURLLength = 2048

    /// Canonical text form of an IPv4/IPv6 literal, or nil if it is not one.
    /// Uses the system parsers (Network.framework), never a regular expression.
    public static func canonicalAddress(_ raw: String) -> String? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, !s.contains("%"), !s.contains("/"), !s.contains("[") else { return nil }
        // The system parser accepts shorthand ("1.1.1" → 1.1.0.1) and octal/hex forms; DNS settings must be dotted quads.
        if isStrictDottedQuad(s), let v4 = IPv4Address(s) { return v4.debugDescription }
        if let v6 = IPv6Address(s) { return v6.debugDescription }
        return nil
    }

    static func isStrictDottedQuad(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { p in
            guard (1...3).contains(p.count), p.allSatisfy({ $0 >= "0" && $0 <= "9" }) else { return false }
            if p.count > 1 && p.first == "0" { return false }
            return Int(p).map { $0 <= 255 } ?? false
        }
    }

    static func isReserved(_ canonical: String) -> Bool {
        if let v4 = IPv4Address(canonical) {
            return v4.rawValue == Data(repeating: 0, count: 4)
                || v4.rawValue == Data(repeating: 255, count: 4)
                || v4.isMulticast
        }
        if let v6 = IPv6Address(canonical) {
            return v6 == IPv6Address.any || v6.isMulticast
        }
        return true
    }

    /// RFC 1123 hostname with at least two labels. Returns the lowercase form without trailing dot.
    public static func canonicalHostname(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.count <= 253, canonicalAddress(s) == nil else { return nil }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return nil }
        for label in labels {
            guard (1...63).contains(label.count), label.first != "-", label.last != "-" else { return nil }
            for u in label.unicodeScalars {
                let ok = (u >= "a" && u <= "z") || (u >= "0" && u <= "9") || u == "-"
                if !ok { return nil }
            }
        }
        return s
    }

    public static func validateAddresses(_ addresses: [String], required: Bool) throws -> [String] {
        if required && addresses.isEmpty { throw DNSValidationError.noAddresses }
        guard addresses.count <= maxAddresses else { throw DNSValidationError.tooManyAddresses }
        var out: [String] = []
        for a in addresses {
            guard let c = canonicalAddress(a) else { throw DNSValidationError.invalidAddress(a) }
            guard !isReserved(c) else { throw DNSValidationError.reservedAddress(a) }
            if !out.contains(c) { out.append(c) }
        }
        return out
    }

    public static func validateDoHURL(_ raw: String) throws -> String { try validateHTTPSURL(raw, requirePath: true) }

    /// A relay URL may be the site root ("/"); everything else is checked like a DoH URL.
    public static func validateRelayURL(_ raw: String) throws -> String { try validateHTTPSURL(raw, requirePath: false) }

    private static func validateHTTPSURL(_ raw: String, requirePath: Bool) throws -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { throw DNSValidationError.missingDoHURL }
        guard s.count <= maxURLLength else { throw DNSValidationError.invalidDoHURL("too long") }
        guard var c = URLComponents(string: s) else { throw DNSValidationError.invalidDoHURL("not a URL") }
        guard c.scheme?.lowercased() == "https" else { throw DNSValidationError.invalidDoHURL("must start with https://") }
        guard c.user == nil, c.password == nil else { throw DNSValidationError.invalidDoHURL("credentials are not allowed") }
        guard c.fragment == nil else { throw DNSValidationError.invalidDoHURL("fragments are not allowed") }
        guard let host = c.host, !host.isEmpty else { throw DNSValidationError.invalidDoHURL("missing host") }
        let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard canonicalHostname(bare) != nil || canonicalAddress(bare) != nil else {
            throw DNSValidationError.invalidDoHURL("invalid host")
        }
        if let port = c.port, port != 443 { throw DNSValidationError.invalidDoHURL("only port 443 is supported") }
        guard !requirePath || c.path.count > 1 else { throw DNSValidationError.invalidDoHURL("include the full path, e.g. /dns-query") }
        if c.path.isEmpty { c.path = "/" }
        c.scheme = "https"
        c.host = host.lowercased()
        guard let out = c.string else { throw DNSValidationError.invalidDoHURL("not a URL") }
        return out
    }

    private static func checkPort(_ p: UInt16?) throws {
        if let p, p == 0 { throw DNSValidationError.invalidField("The port must be between 1 and 65535.") }
    }

    /// Validates and returns the canonical form (used for comparisons with the installed configuration).
    public static func validate(_ endpoint: ResolverEndpoint) throws -> ResolverEndpoint {
        var e = endpoint
        // A saved profile keeps only what its transport uses, so it compares equal to what macOS reports back.
        func keep(port: Bool = false, provider: Bool = false, key: Bool = false, relay: Bool = false, relayAddresses: Bool = false) {
            if !port { e.port = nil }
            if !provider { e.providerName = nil }
            if !key { e.publicKey = nil }
            if !relay { e.relay = nil }
            if !relayAddresses { e.relayAddresses = nil }
        }
        if let why = StrictPolicy.refusal(for: endpoint.transport) { throw DNSValidationError.notAllowed(why) }
        switch endpoint.transport {
        case .cleartext:
            keep()
            e.addresses = try validateAddresses(endpoint.addresses, required: true)
            e.dohURL = nil
            e.dotHostname = nil
        case .https:
            keep()
            e.addresses = try validateAddresses(endpoint.addresses, required: true)   // resolver IPs are mandatory: the hostname is never looked up in the clear
            guard let url = endpoint.dohURL else { throw DNSValidationError.missingDoHURL }
            e.dohURL = try validateDoHURL(url)
            e.dotHostname = nil
        case .tls:
            keep(port: true)
            try checkPort(endpoint.port)
            if e.port == 853 { e.port = nil }   // the standard port is the default, so it is stored as such
            e.addresses = try validateAddresses(endpoint.addresses, required: true)   // resolver IPs are mandatory: the hostname is never looked up in the clear
            guard let host = endpoint.dotHostname, !host.trimmingCharacters(in: .whitespaces).isEmpty else {
                throw DNSValidationError.missingDoTHostname
            }
            guard let c = canonicalHostname(host) else { throw DNSValidationError.invalidHostname(host) }
            e.dotHostname = c
            e.dohURL = nil
        case .doq:
            keep(port: true)
            e.addresses = try validateAddresses(endpoint.addresses, required: true)
            guard let host = endpoint.dotHostname, !host.trimmingCharacters(in: .whitespaces).isEmpty else { throw DNSValidationError.missingDoTHostname }
            guard let c = canonicalHostname(host) else { throw DNSValidationError.invalidHostname(host) }
            e.dotHostname = c; e.dohURL = nil
            try checkPort(endpoint.port)
        case .doh3:
            keep()
            e.addresses = try validateAddresses(endpoint.addresses, required: true)
            guard let url = endpoint.dohURL else { throw DNSValidationError.missingDoHURL }
            e.dohURL = try validateDoHURL(url); e.dotHostname = nil
        case .dnscrypt:
            keep(port: true, provider: true, key: true, relay: true)
            e.addresses = try validateAddresses(endpoint.addresses, required: true)
            let name = (endpoint.providerName ?? "").trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty, name.count <= 253, name.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f }) else {
                throw DNSValidationError.invalidField("Enter the DNSCrypt provider name (for example 2.dnscrypt-cert.example.com).")
            }
            e.providerName = name
            let key = (endpoint.publicKey ?? "").replacingOccurrences(of: ":", with: "").replacingOccurrences(of: " ", with: "").lowercased()
            guard key.count == 64, key.allSatisfy({ $0.isHexDigit }) else {
                throw DNSValidationError.invalidField("The DNSCrypt provider public key is 64 hexadecimal characters.")
            }
            e.publicKey = key
            try checkPort(endpoint.port)
            e.dohURL = nil; e.dotHostname = nil
            if let r = endpoint.relay?.trimmingCharacters(in: .whitespaces), !r.isEmpty {
                let (h, p) = DNSStamp.splitHostPort(r)
                guard let ch = canonicalAddress(h) else { throw DNSValidationError.invalidField("The relay must be an IP address with an optional port, like 203.0.113.9:443.") }
                e.relay = ch.contains(":") ? "[\(ch)]:\(p ?? 443)" : "\(ch):\(p ?? 443)"
            } else { e.relay = nil }
        case .odoh:
            keep(relay: true, relayAddresses: true)
            e.addresses = try validateAddresses(endpoint.addresses, required: true)
            guard let url = endpoint.dohURL else { throw DNSValidationError.missingDoHURL }
            e.dohURL = try validateDoHURL(url); e.dotHostname = nil
            guard let relay = endpoint.relay, !relay.isEmpty else { throw DNSValidationError.invalidField("Oblivious DoH needs a relay URL.") }
            e.relay = try validateRelayURL(relay)
            e.relayAddresses = try validateAddresses(endpoint.relayAddresses ?? [], required: true)
            if let t = URL(string: e.dohURL ?? "")?.host, let r = URL(string: e.relay ?? "")?.host, t.lowercased() == r.lowercased() {
                throw DNSValidationError.invalidField("The relay and the target must be run by different parties.")
            }
        }
        return e
    }

    public static func validate(_ profile: DNSProfile) throws -> DNSProfile {
        var p = profile
        p.name = profile.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !p.name.isEmpty, p.name.count <= 80 else { throw DNSValidationError.emptyName }
        p.endpoint = try validate(profile.endpoint)
        return p
    }
}

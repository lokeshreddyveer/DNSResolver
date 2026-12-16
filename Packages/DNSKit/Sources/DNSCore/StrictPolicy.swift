import Foundation

/// The encrypted-only policy. Nothing in the app sends a DNS query to a resolver without encryption: no plain UDP/TCP DNS, no
/// plain bootstrap lookups, no fallback to the network's resolver. A transport that cannot meet the policy is unavailable
/// everywhere (catalog, editor, validation, proxy) rather than quietly replaced by another one.
public enum StrictPolicy {
    /// DNSCrypt fetches its resolver certificate with an ordinary, unencrypted TXT query (DNSCrypt v2 specification,
    /// "Certificate retrieval"). The certificate is signed, but the exchange itself is not encrypted, so DNSCrypt stays
    /// unavailable until a way to fetch certificates over an encrypted channel has been verified.
    public static let dnscryptCertificateDiscoveryVerified = false

    public static func allows(_ transport: DNSTransport) -> Bool {
        switch transport {
        case .cleartext: false
        case .dnscrypt: dnscryptCertificateDiscoveryVerified
        case .https, .tls, .doq, .doh3, .odoh: true
        }
    }

    /// Why a transport is refused, in words for the user. nil when it is allowed.
    public static func refusal(for transport: DNSTransport) -> String? {
        switch transport {
        case .cleartext:
            "Plain (unencrypted) DNS is not supported. Choose a DNS over HTTPS, TLS, QUIC, HTTP/3 or Oblivious DoH resolver."
        case .dnscrypt:
            dnscryptCertificateDiscoveryVerified ? nil
                : "DNSCrypt is unavailable: it fetches its certificate with an unencrypted DNS query, which this app does not send."
        default: nil
        }
    }
}

extension DNSTransport {
    /// False for a transport the encrypted-only policy refuses (see `StrictPolicy`).
    public var isAllowed: Bool { StrictPolicy.allows(self) }
}

extension DNSProfile {
    /// Why this profile cannot be applied under the encrypted-only policy, in words for the user. nil when it can.
    public var policyIssue: String? {
        if let r = StrictPolicy.refusal(for: endpoint.transport) { return r }
        if endpoint.addresses.isEmpty {
            return "Add the resolver’s IP addresses. The app never looks a resolver’s name up in the clear."
        }
        return nil
    }
}

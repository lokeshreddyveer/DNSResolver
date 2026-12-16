import DNSCore
import DNSProviders
import Foundation
import Testing
@testable import DNSProxyCore

/// Every built-in provider, tier and transport, and the custom-profile paths, against the encrypted-only rules. Pure data checks: no network.
@Suite struct StrictCatalogAuditTests {
    /// Each (provider, tier, transport) the catalog offers, with a sample NextDNS configuration ID so that tier is covered too.
    static var allProfiles: [(String, DNSProfile)] {
        var out: [(String, DNSProfile)] = []
        for p in ProviderCatalog.all {
            for v in p.variants {
                for t in v.supportedTransports {
                    if let prof = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: "abc123") { out.append(("\(p.name)/\(v.name)/\(t.shortName)", prof)) }
                }
            }
        }
        return out
    }

    @Test func theCatalogOffersNothingTheStrictPolicyRefuses() {
        #expect(!Self.allProfiles.isEmpty)
        for (name, prof) in Self.allProfiles {
            #expect(prof.endpoint.transport.isAllowed, "\(name) uses a refused transport")
            #expect(prof.policyIssue == nil, "\(name): \(prof.policyIssue ?? "")")
        }
    }

    @Test func everyBuiltInProfileIsIPLiteralOnlyAndWellFormed() {
        for (name, prof) in Self.allProfiles {
            guard let cfg = DNSProxyConfiguration(profile: prof) else { Issue.record("\(name) cannot become a proxy configuration"); continue }
            #expect(cfg.hasOnlyIPLiteralAddresses && !cfg.addresses.isEmpty, "\(name): addresses \(cfg.addresses)")
            #expect(cfg.isPermitted, "\(name) not permitted")
            #expect(!cfg.serverName.isEmpty && !DNSProxyConfiguration.isIPLiteral(cfg.serverName) || cfg.transport == .https, "\(name): server name \(cfg.serverName)")
            if cfg.transport == .tls { #expect(cfg.port == 853, "\(name) port \(cfg.port)") }
            if cfg.transport == .doq { #expect(cfg.port == 853 || cfg.port == 784 || cfg.port == 8853, "\(name) port \(cfg.port)") }
            if cfg.transport == .odoh {
                #expect(cfg.relay.hasPrefix("https://"), "\(name) relay \(cfg.relay)")
                #expect(!cfg.relayAddresses.isEmpty && cfg.relayAddresses.allSatisfy(DNSProxyConfiguration.isIPLiteral), "\(name) relay addresses \(cfg.relayAddresses)")
                #expect(URL(string: cfg.relay)?.host != cfg.serverName, "\(name): relay and target are the same party")
            }
            for f in cfg.fallback { #expect(f.hasOnlyIPLiteralAddresses && f.transport.isAllowed, "\(name) fallback") }
            // A URL-based profile carries https only.
            if let u = prof.endpoint.dohURL { #expect(u.hasPrefix("https://"), "\(name): \(u)") }
        }
    }

    @Test func everyBuiltInProfileBuildsAnEncryptedUpstream() {
        for (name, prof) in Self.allProfiles {
            guard let cfg = DNSProxyConfiguration(profile: prof) else { continue }
            let u = UpstreamFactory.makeSingle(cfg)
            #expect(!(u is RefusedUpstream), "\(name) was refused by the factory")
        }
    }

    @Test func customProfilesAreHeldToTheSameRules() {
        // Hostname as a resolver address: refused (the app never looks a resolver's name up in the clear).
        for t: DNSTransport in [.https, .tls, .doq, .doh3] {
            var e = ResolverEndpoint(transport: t, addresses: ["dns.example.org"])
            e.dohURL = (t == .https || t == .doh3) ? "https://dns.example.org/dns-query" : nil
            e.dotHostname = (t == .tls || t == .doq) ? "dns.example.org" : nil
            #expect(throws: Error.self) { _ = try DNSValidator.validate(e) }
        }
        // Plain DNS and DNSCrypt: refused.
        #expect(throws: Error.self) { _ = try DNSValidator.validate(ResolverEndpoint(transport: .cleartext, addresses: ["9.9.9.9"])) }
        // http:// URL, credentials in the URL, a non-standard port: refused.
        for url in ["http://dns.example.org/dns-query", "https://user:pw@dns.example.org/dns-query", "https://dns.example.org:8443/dns-query"] {
            var e = ResolverEndpoint(transport: .https, addresses: ["9.9.9.9"]); e.dohURL = url
            #expect(throws: Error.self) { _ = try DNSValidator.validate(e) }
        }
        // A valid custom DoH profile becomes a permitted, IP-literal configuration.
        var ok = ResolverEndpoint(transport: .https, addresses: ["9.9.9.9", "2620:fe::fe"]); ok.dohURL = "https://dns.quad9.net/dns-query"
        if let v = try? DNSValidator.validate(DNSProfile(name: "custom", endpoint: ok)), let c = DNSProxyConfiguration(profile: v) {
            #expect(c.isPermitted && c.hasOnlyIPLiteralAddresses)
        } else { Issue.record("a valid custom DoH profile was rejected") }
    }
}

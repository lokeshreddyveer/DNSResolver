import DNSCore
import DNSProviders
import Foundation
import Testing
@testable import DNSProxyCore

/// Custom resolver profiles end to end (DNS_LIVE_CUSTOM=1): validator → proxy configuration → upstream → a real encrypted query.
/// Correct profiles must answer; a profile whose IP address does not belong to the certificate name must fail with a TLS security
/// error on every transport, with nothing answered by anyone else. Prints `CUSTOM>>>` lines.
@Suite("Live custom profiles", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_CUSTOM"] == "1"))
struct LiveCustomProfileTests {
    struct Case { let label: String; let endpoint: ResolverEndpoint; let shouldWork: Bool }

    static func upstream(_ e: ResolverEndpoint) throws -> any DNSUpstream {
        let v = try DNSValidator.validate(DNSProfile(name: "custom", endpoint: e))
        guard let cfg = DNSProxyConfiguration(profile: v) else { throw DNSValidationError.invalidField("not a proxy configuration") }
        return UpstreamFactory.makeSingle(cfg)
    }

    static var cases: [Case] {
        let numaIP = "178.104.229.30", sh2oIP = "161.22.44.208"
        // The target's addresses come from the catalog's own Cloudflare ODoH profile.
        let base = ProviderCatalog.all.first { $0.id == "cloudflare" }.flatMap { p in p.variants.first.flatMap { ProviderCatalog.profile(provider: p, variant: $0, transport: .odoh) } }
        let tAddr = base?.endpoint.addresses ?? ["1.1.1.1"], tURL = base?.endpoint.dohURL ?? "https://odoh.cloudflare-dns.com/dns-query"
        return [
            Case(label: "DoH correct (dns.google, 8.8.8.8)", endpoint: ResolverEndpoint(transport: .https, addresses: ["8.8.8.8", "8.8.4.4"], dohURL: "https://dns.google/dns-query"), shouldWork: true),
            Case(label: "DoH IP-literal URL (https://1.1.1.1/dns-query)", endpoint: ResolverEndpoint(transport: .https, addresses: ["1.1.1.1"], dohURL: "https://1.1.1.1/dns-query"), shouldWork: true),
            Case(label: "DoH IPv6 address only", endpoint: ResolverEndpoint(transport: .https, addresses: ["2606:4700:4700::1111"], dohURL: "https://cloudflare-dns.com/dns-query"), shouldWork: true),
            Case(label: "DoH wrong IP for name (Google IP, Cloudflare name)", endpoint: ResolverEndpoint(transport: .https, addresses: ["8.8.8.8"], dohURL: "https://cloudflare-dns.com/dns-query"), shouldWork: false),
            Case(label: "DoT correct (one.one.one.one)", endpoint: ResolverEndpoint(transport: .tls, addresses: ["1.1.1.1"], dotHostname: "one.one.one.one"), shouldWork: true),
            Case(label: "DoT wrong IP for name", endpoint: ResolverEndpoint(transport: .tls, addresses: ["1.1.1.1"], dotHostname: "dns.google"), shouldWork: false),
            Case(label: "DoQ correct (dns.quad9.net)", endpoint: ResolverEndpoint(transport: .doq, addresses: ["9.9.9.9"], dotHostname: "dns.quad9.net"), shouldWork: true),
            Case(label: "DoQ wrong IP for name", endpoint: ResolverEndpoint(transport: .doq, addresses: ["9.9.9.9"], dotHostname: "dns.google"), shouldWork: false),
            Case(label: "DoH3 correct (cloudflare-dns.com)", endpoint: ResolverEndpoint(transport: .doh3, addresses: ["1.1.1.1"], dohURL: "https://cloudflare-dns.com/dns-query"), shouldWork: true),
            Case(label: "DoH3 wrong IP for name", endpoint: ResolverEndpoint(transport: .doh3, addresses: ["1.1.1.1"], dohURL: "https://dns.google/dns-query"), shouldWork: false),
            Case(label: "ODoH correct (numa relay, Cloudflare target)", endpoint: ResolverEndpoint(transport: .odoh, addresses: tAddr, dohURL: tURL, relay: "https://odoh-relay.numa.rs/relay", relayAddresses: [numaIP]), shouldWork: true),
            Case(label: "ODoH relay IP belongs to another relay", endpoint: ResolverEndpoint(transport: .odoh, addresses: tAddr, dohURL: tURL, relay: "https://odoh-relay.numa.rs/relay", relayAddresses: [sh2oIP]), shouldWork: false),
        ]
    }

    @Test func everyCustomShapeBehavesAsDeclared() async {
        var lines: [String] = []
        for c in Self.cases {
            var row = c.label + " | "
            do {
                let u = try Self.upstream(c.endpoint)
                let t0 = ContinuousClock.now
                do {
                    let r = try await u.query(makeEDNSQuery("custom-\(UInt32.random(in: 0...999999)).example.com"))
                    let d = ContinuousClock.now - t0
                    row += "answered \(r.count) bytes in \(Int(Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15)) ms"
                    row += c.shouldWork ? " | PASS" : " | FAIL (should have been refused)"
                    if let d = await u.negotiatedDetail() { row += " | \(d)" }
                } catch {
                    let cause = FailureCause.classify(error)
                    row += "failed: \(cause)"
                    row += c.shouldWork ? " | FAIL" : (cause == "TLS/QUIC security error" || cause == "QUIC handshake not completed" ? " | PASS (authentication refused)" : " | CHECK (failed, but not as a TLS error)")
                }
                await u.close()
            } catch { row += "profile refused: \(error.localizedDescription) | \(c.shouldWork ? "FAIL" : "PASS (refused up front)")" }
            print("CUSTOM>>> " + row); lines.append(row)
        }
        if let out = ProcessInfo.processInfo.environment["DNS_CUSTOM_OUT"] { try? lines.joined(separator: "\n").write(toFile: out, atomically: true, encoding: .utf8) }
    }
}

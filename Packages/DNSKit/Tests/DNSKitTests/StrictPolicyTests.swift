import Foundation
import Testing
@testable import DNSCore
@testable import DNSProviders
@testable import DNSProxyCore

/// The encrypted-only policy: nothing offered, built, validated or started may use plain DNS or an unencrypted bootstrap.
@Suite struct StrictPolicyTests {
    @Test func everyOfferedProfileValidatesAndHasResolverAddresses() {
        var bad: [String] = []
        for p in ProviderCatalog.all { for v in p.variants { for t in v.supportedTransports {
            guard let prof = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: "abc123") else { continue }
            do { _ = try DNSValidator.validate(prof) } catch { bad.append("\(p.id).\(v.id).\(t.rawValue): \(error)") }
        } } }
        #expect(bad.isEmpty, "\(bad)")
    }
}

extension StrictPolicyTests {
    @Test func plainDNSIsRefusedEverywhere() async throws {
        let plain = ResolverEndpoint(transport: .cleartext, addresses: ["9.9.9.9"])
        // validation
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(plain) }
        // proxy configuration
        #expect(DNSProxyConfiguration(profile: DNSProfile(name: "p", endpoint: plain)) == nil)
        // a stored or pushed configuration with a refused transport is rejected, including as a fallback
        let c = DNSProxyConfiguration(displayName: "x", serverName: "", addresses: ["9.9.9.9"], port: 53, transport: .cleartext)
        #expect(!c.isPermitted && DNSProxyConfiguration(providerConfiguration: c.legacyProviderConfiguration) == nil)
        var ok = try #require(DNSProxyConfiguration(profile: DNSProfile(name: "d", endpoint: .dot("dns.quad9.net", bootstrap: ["9.9.9.9"]))))
        #expect(ok.isPermitted)
        ok.fallback = [c]
        #expect(!ok.isPermitted)
        // the proxy factory never opens a socket for a refused transport; queries fail closed
        let up = UpstreamFactory.make(c)
        await #expect(throws: DNSProxyError.self) { _ = try await up.query(Data([0, 1])) }
        // a hand-edited saved profile can still be decoded (so it can be shown and replaced) but never applied
        let json = #"{"id":"x","name":"Old","endpoint":{"transport":"cleartext","addresses":["1.1.1.1"]}}"#
        let old = try JSONDecoder().decode(DNSProfile.self, from: Data(json.utf8))
        #expect(old.endpoint.transport == .cleartext && !old.endpoint.transport.isAllowed)
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(old.endpoint) }
    }

    @Test func noCatalogEntryOffersPlainOrUnverifiedTransports() {
        for mode in ProtectionMode.allCases {
            for e in ProviderCatalog.entries(for: mode) {
                #expect(e.transports.allSatisfy { $0.isAllowed }, "\(e.id)")
                #expect(!e.transports.contains(.cleartext) && !e.transports.contains(.dnscrypt))
            }
        }
        #expect(ProviderCatalog.entries(for: .standard).isEmpty)
        #expect(!DNSTransport.advancedCases.contains(.dnscrypt))
    }

    @Test func oldStandardModeSelectionsDecodeAsEncrypted() throws {
        let m = try JSONDecoder().decode(ProtectionMode.self, from: Data("\"standard\"".utf8))
        #expect(m == .encrypted)
    }

    @Test func resolverWithoutFixedAddressesIsRejected() {
        // The hostname would have to be looked up in the clear.
        #expect(throws: DNSValidationError.noAddresses) { try DNSValidator.validate(.doh("https://dns.example/dns-query")) }
        #expect(throws: DNSValidationError.noAddresses) { try DNSValidator.validate(.dot("dns.example")) }
    }
}

extension StrictPolicyTests {
    @Test func installedPlainDNSIsReportedNotAdopted() async throws {
        let platform = MockDNSPlatform()
        await platform.simulateExternalChange(InstalledConfiguration(endpoint: ResolverEndpoint(transport: .cleartext, addresses: ["9.9.9.9"]), isEnabled: true, name: "old"))
        let c = DNSCoordinator(platform: platform, store: InMemoryAppliedStateStore())
        await c.refresh()
        let st = await c.state
        if case .conflicting(let why) = st { #expect(why.contains("Plain")) } else { Issue.record("state \(st)") }
    }

    @Test func savedPlainProfileExplainsItself() {
        let p = DNSProfile(name: "old", endpoint: ResolverEndpoint(transport: .cleartext, addresses: ["1.1.1.1"]))
        #expect(p.policyIssue?.contains("Plain") == true)
        #expect(DNSProfile(name: "x", endpoint: .doh("https://x.example/dns-query")).policyIssue != nil)       // no addresses
        #expect(DNSProfile(name: "x", endpoint: .doh("https://x.example/dns-query", bootstrap: ["9.9.9.9"])).policyIssue == nil)
    }
}

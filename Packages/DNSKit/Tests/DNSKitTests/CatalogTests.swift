import Testing
import DNSCore
@testable import DNSProviders

@Suite struct CatalogTests {
    @Test func idsAreUnique() {
        let ids = ProviderCatalog.all.map(\.id)
        #expect(Set(ids).count == ids.count)
        for p in ProviderCatalog.all { #expect(Set(p.variants.map(\.id)).count == p.variants.count) }
    }

    @Test func everyGeneratedProfileValidates() throws {
        var count = 0
        for p in ProviderCatalog.all {
            for v in p.variants {
                for t in v.supportedTransports {
                    let profile = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: "a1b2c3")
                    let unwrapped = try #require(profile, "\(p.id)/\(v.id)/\(t)")
                    _ = try DNSValidator.validate(unwrapped)
                    count += 1
                }
            }
        }
        #expect(count > 20)
    }

    @Test func profileIDsUnique() {
        var seen = Set<String>()
        for p in ProviderCatalog.all { for v in p.variants { for t in v.supportedTransports {
            if let pr = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: "abcdef") {
                #expect(seen.insert(pr.id).inserted)
            }
        } } }
    }

    @Test func requiredProvidersPresent() {
        let ids = Set(ProviderCatalog.all.map(\.id))
        for id in ["cloudflare", "cloudflare-families", "google", "quad9", "adguard", "nextdns", "controld", "opendns", "cleanbrowsing"] {
            #expect(ids.contains(id))
        }
    }

    @Test func mullvadIsNotShipped() {
        #expect(ProviderCatalog.provider(id: "mullvad") == nil)
    }

    @Test func nextDNSNeedsValidConfigurationID() throws {
        let p = try #require(ProviderCatalog.provider(id: "nextdns"))
        let v = p.variants[0]
        #expect(ProviderCatalog.profile(provider: p, variant: v, transport: .https) == nil)
        #expect(ProviderCatalog.profile(provider: p, variant: v, transport: .https, configurationID: "zzzzzz") == nil)
        #expect(ProviderCatalog.profile(provider: p, variant: v, transport: .cleartext, configurationID: "abc123") == nil)
        // Reached only through its documented anycast addresses, never a name lookup, never plain DNS.
        #expect(v.hasFixedAddresses && v.ipv4.isEmpty && v.ipv6.isEmpty)
        let doh = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: .https, configurationID: "ABC123"))
        #expect(doh.endpoint.addresses == ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"])
        #expect(doh.endpoint.dohURL == "https://dns.nextdns.io/abc123" && doh.endpoint.transport == .https)
        let dot = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: .tls, configurationID: "ABC123"))
        #expect(dot.endpoint.dotHostname == "abc123.dns.nextdns.io")      // the profile ID is in SNI, and the name is verified
        let validated = try DNSValidator.validate(dot)
        #expect(!validated.endpoint.addresses.isEmpty)
        #expect(v.supportedTransports.allSatisfy { $0.isEncrypted })
    }

    @Test func cloudflareMatchesDocumentedValues() throws {
        let p = try #require(ProviderCatalog.provider(id: "cloudflare"))
        let v = p.variants[0]
        #expect(v.ipv4 == ["1.1.1.1", "1.0.0.1"])
        #expect(v.dohURL == "https://cloudflare-dns.com/dns-query")
        #expect(v.dotHostname == "one.one.one.one")
    }

    @Test func openDNSHasNoDoT() throws {
        let p = try #require(ProviderCatalog.provider(id: "opendns"))
        #expect(!p.variants[0].supportedTransports.contains(.tls))
    }

    @Test func modesPartitionTheCatalog() {
        let std = ProviderCatalog.entries(for: .standard)      // retired: plain DNS is not offered
        let enc = ProviderCatalog.entries(for: .encrypted)
        let fil = ProviderCatalog.entries(for: .filtering)
        #expect(std.isEmpty && !enc.isEmpty && !fil.isEmpty)
        for e in std + enc { #expect(!e.variant.isFiltering, "\(e.id) filters but is in an unfiltered mode") }
        for e in fil { #expect(e.variant.isFiltering) }
        for e in enc { #expect(!e.transports.contains(.cleartext)) }
        for e in fil { #expect(!e.transports.isEmpty) }
    }

    @Test func filteringIsSeparateFromTransport() throws {
        let fil = ProviderCatalog.entries(for: .filtering)
        // Filtering tiers are offered over every transport the provider documents, including DoH and DoT.
        let adguard = try #require(fil.first { $0.id == "adguard.default" })
        #expect(Set(adguard.transports) == [.https, .tls])   // plain DNS is never offered; DNSCrypt is unavailable under the encrypted-only policy
        #expect(adguard.variant.filters.contains(.ads))
        // Pure resolvers never claim to filter.
        for id in ["cloudflare", "google", "controld", "opendns"] {
            let p = try #require(ProviderCatalog.provider(id: id))
            #expect(p.variants.allSatisfy { !$0.isFiltering }, "\(id)")
        }
        #expect(ProviderCatalog.provider(id: "adguard")?.variants.first { $0.id == "unfiltered" }?.isFiltering == false)
    }

    @Test func everyFilteringTierMapsToAValidProfileInEachOfItsTransports() throws {
        for e in ProviderCatalog.entries(for: .filtering) {
            for t in e.transports {
                let p = try #require(ProviderCatalog.profile(provider: e.provider, variant: e.variant, transport: t, configurationID: "abc123"), "\(e.id)/\(t)")
                _ = try DNSValidator.validate(p)
            }
        }
    }

    @Test func modeIsInferredForOldSelections() {
        #expect(ProviderCatalog.mode(providerID: "quad9", variantID: "recommended", transport: .https) == .filtering)
        #expect(ProviderCatalog.mode(providerID: "cloudflare", variantID: "standard", transport: .cleartext) == .encrypted)   // plain DNS is retired
        #expect(ProviderCatalog.mode(providerID: "cloudflare", variantID: "standard", transport: .tls) == .encrypted)
        #expect(ProviderCatalog.mode(providerID: "gone", variantID: "x", transport: .https) == .encrypted)
    }

    @Test func controlDEncryptedEndpointsUseTheirOwnAddresses() throws {
        let p = try #require(ProviderCatalog.provider(id: "controld"))
        let v = p.variants[0]
        let dot = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: .tls))
        let doh = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: .https))
        #expect(ProviderCatalog.profile(provider: p, variant: v, transport: .cleartext) == nil)
        #expect(dot.endpoint.addresses.contains("76.76.2.11") && !dot.endpoint.addresses.contains("76.76.2.0"))
        #expect(doh.endpoint.addresses.contains("76.76.2.11"))
    }
}

import DNSFilterCore
import Foundation
import Testing
@testable import DNSCore
@testable import DNSProviders
@testable import DNSProxyCore
@testable import Persistence

/// Batch E (European and Swiss scope, owner decisions 2026-12-17): Digitale Gesellschaft, UncensoredDNS, Freifunk München, DNS4EU,
/// then DNS.SB from the revised table (DoT only). LibreDNS was investigated and is not shipped (it does not validate DNSSEC).
/// Offline checks of the shipped catalog data and of how it reaches routing, exceptions, persistence and both engines; the live
/// evidence is LiveRegionalTests (opt-in) and Documentation/Testing/provider-verification-matrix.md.
@Suite struct Phase4BatchECatalogTests {
    static let batchE = ["digitale-gesellschaft", "uncensoreddns", "ffmuc", "dns4eu", "dnssb"]
    static let earlier = ["cloudflare", "cloudflare-families", "google", "quad9", "adguard", "nextdns", "controld", "opendns", "cleanbrowsing"]
    static var providers: [DNSProvider] { batchE.compactMap(ProviderCatalog.provider(id:)) }

    @Test func batchEProvidersShipWithFactsAndNothingElseChanged() {
        #expect(Self.providers.count == Self.batchE.count, "missing: \(Set(Self.batchE).subtracting(Self.providers.map(\.id)))")
        // Existing providers are kept, first and in their order, without facts; the deferred regional providers are not shipped.
        #expect(Array(ProviderCatalog.all.map(\.id).prefix(Self.earlier.count)) == Self.earlier)
        #expect(ProviderCatalog.all.count == Self.earlier.count + Self.batchE.count)
        for id in Self.earlier { #expect(ProviderCatalog.provider(id: id)?.facts == nil, "\(id)") }
        for id in ["dns4in", "dnscrypt-india", "dnssb-india", "libredns"] { #expect(ProviderCatalog.provider(id: id) == nil, "\(id) is not shipped") }
        // DNS.SB ships only its global service: its India endpoint is deferred and must never appear under the global entry.
        let sbNames = (ProviderCatalog.provider(id: "dnssb")?.variants ?? []).flatMap { [$0.dohURL, $0.dotHostname, $0.doqHostname] }.compactMap { $0 }
        #expect(!sbNames.isEmpty && sbNames.allSatisfy { !$0.contains("in-blr") })
        for p in Self.providers {
            #expect(p.facts != nil, "\(p.id) has no facts")
            #expect(p.verifiedOn == p.facts?.checked)
            #expect(!p.requiresConfigurationID)
        }
    }

    /// Only transports that passed the live check are offered; never cleartext, DNSCrypt or ODoH for these providers.
    @Test func onlyVerifiedEncryptedTransportsAreOffered() {
        let expected: [String: Set<DNSTransport>] = [
            "digitale-gesellschaft": [.https, .tls, .doq, .doh3], "uncensoreddns": [.https, .tls],
            "ffmuc": [.https, .tls, .doq, .doh3], "dns4eu": [.https, .tls], "dnssb": [.tls],
        ]
        for p in Self.providers {
            for v in p.variants {
                let offered = Set(v.supportedTransports)
                #expect(offered == Set(v.verifiedTransports ?? []), "\(p.id).\(v.id): offered \(offered)")
                #expect(offered == expected[p.id], "\(p.id).\(v.id): offered \(offered)")
                #expect(v.dnscryptStamp == nil && v.odohTarget == nil)
                // A documented transport that failed its live check is explained, and never offered.
                for n in p.facts?.notOffered ?? [] { #expect(!offered.contains(n.transport), "\(p.id).\(v.id): \(n.transport) offered") }
            }
        }
        let unc = Set((ProviderCatalog.provider(id: "uncensoreddns")?.facts?.notOffered ?? []).map(\.transport))
        #expect(unc == [.doq, .doh3])
        let sb = Set((ProviderCatalog.provider(id: "dnssb")?.facts?.notOffered ?? []).map(\.transport))
        #expect(sb == [.https, .doh3])
    }

    /// Every address is an IP literal printed by the operator; each profile validates, connects only to those addresses with the
    /// operator's TLS name, and carries no fallback.
    @Test func profilesConnectOnlyToPublishedAddresses() throws {
        for p in Self.providers {
            for v in p.variants {
                let published = Set(v.ipv4 + v.ipv6)
                #expect(published.allSatisfy(DNSProxyConfiguration.isIPLiteral), "\(p.id).\(v.id)")
                #expect(!v.ipv4.isEmpty && !v.ipv6.isEmpty, "\(p.id).\(v.id) should publish both families")
                for t in v.supportedTransports {
                    let profile = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: t))
                    let c = try #require(DNSProxyConfiguration(profile: profile), "\(profile.id) does not validate")
                    #expect(c.validationIssue == nil)
                    #expect(Set(c.addresses) == published, "\(profile.id) connects to \(c.addresses)")
                    #expect(!c.serverName.isEmpty && !DNSProxyConfiguration.isIPLiteral(c.serverName))
                    #expect(c.fallback.isEmpty, "\(profile.id) carries an implicit fallback")
                    #expect(UpstreamFactory.makeSingle(c) is any DNSUpstream)
                }
            }
        }
    }

    /// FFMUC publishes one name per transport on the same addresses.
    @Test func ffmucUsesItsNamePerTransport() throws {
        let p = try #require(ProviderCatalog.provider(id: "ffmuc"))
        let v = p.variants[0]
        func name(_ t: DNSTransport) throws -> String {
            let profile = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: t))
            return try #require(DNSProxyConfiguration(profile: profile)).serverName
        }
        #expect(try name(.https) == "doh.ffmuc.net")
        #expect(try name(.tls) == "dot.ffmuc.net")
        #expect(try name(.doq) == "doq.ffmuc.net")
        #expect(try name(.doh3) == "doh.ffmuc.net")      // HTTP/3 on the DoH name, as the operator documents (h3://doh.ffmuc.net)
    }

    @Test func operatorCountryIsKeptApartFromResolverLocation() throws {
        let eu = try #require(ProviderCatalog.provider(id: "dns4eu"))
        #expect(eu.facts?.operatorCountry == "Czech Republic" && eu.facts?.resolverLocation == "European Union")
        let rows = eu.facts!.detailRows(for: eu.variants[0])
        #expect(rows.first { $0.key == "Operator" }?.value.contains("Czech Republic") == true)
        #expect(rows.first { $0.key == "Resolver location" }?.value == "European Union")
        let ffmuc = try #require(ProviderCatalog.provider(id: "ffmuc")?.facts)
        #expect(ffmuc.operatorCountry == "Germany" && ffmuc.resolverLocation.contains("Vienna"))
        // A German operator answering from anycast sites worldwide is not shown as a German-located service.
        let sb = try #require(ProviderCatalog.provider(id: "dnssb"))
        #expect(sb.facts?.operatorCountry == "Germany" && sb.facts?.reach == .global)
        #expect(sb.facts?.detailRows(for: sb.variants[0]).first { $0.key == "Resolver location" }?.value.contains("Germany") == false)
    }

    /// The Copenhagen unicast endpoint comes first; the anycast address is not labelled as Denmark-only.
    @Test func uncensoredUnicastFirstAndAnycastNotLabelledDenmarkOnly() throws {
        let p = try #require(ProviderCatalog.provider(id: "uncensoreddns"))
        #expect(p.variants.map(\.id) == ["unicast", "anycast"])
        let unicast = p.variants[0], anycast = p.variants[1]
        #expect(unicast.location == "Copenhagen, Denmark")
        #expect(anycast.location?.contains("United States") == true)
        #expect(Set(anycast.ipv4 + anycast.ipv6).isDisjoint(with: unicast.ipv4 + unicast.ipv6))
        let encrypted = ProviderCatalog.entries(for: .encrypted).map(\.id)
        let u = try #require(encrypted.firstIndex(of: "uncensoreddns.unicast"))
        let a = try #require(encrypted.firstIndex(of: "uncensoreddns.anycast"))
        #expect(u < a)
        // A Copenhagen selection never reaches the anycast network: on every transport its profile connects only to the unicast
        // addresses, under the unicast name, and the two choices share no address.
        for t in unicast.supportedTransports {
            let up = try #require(ProviderCatalog.profile(provider: p, variant: unicast, transport: t))
            let ap = try #require(ProviderCatalog.profile(provider: p, variant: anycast, transport: t))
            let uc = try #require(DNSProxyConfiguration(profile: up))
            let ac = try #require(DNSProxyConfiguration(profile: ap))
            #expect(Set(uc.addresses) == Set(unicast.ipv4 + unicast.ipv6))
            #expect(uc.serverName == "unicast.uncensoreddns.org" && ac.serverName == "anycast.uncensoreddns.org")
            #expect(Set(uc.addresses).isDisjoint(with: ac.addresses))
            #expect(uc.fallback.isEmpty)
        }
    }

    @Test func retentionIsNeverOverstated() throws {
        func facts(_ id: String) throws -> ProviderFacts { try #require(ProviderCatalog.provider(id: id)?.facts) }
        // DNS4EU keeps anonymised data and FFMUC keeps short-lived front-end logs: neither may read as keeping nothing.
        if case .noLogsDeclared = try facts("dns4eu").retention { Issue.record("DNS4EU shown as keeping no logs") }
        if case .noLogsDeclared = try facts("ffmuc").retention { Issue.record("FFMUC shown as keeping no logs") }
        #expect(try facts("ffmuc").retentionLine.contains("14 days"))
        #expect(try facts("dns4eu").retentionLine.contains("6 months"))
        // UncensoredDNS: the operator's FAQ declares no user or usage logs and aggregate query counts; shown as its statement.
        #expect(try facts("uncensoreddns").retention == .noLogsDeclared)
        #expect(try facts("uncensoreddns").retentionLine.contains("operator’s statement"))
        #expect(try facts("uncensoreddns").note?.contains("capacity planning") == true)
        // A declared no-logs policy is shown as the operator's statement, not as a fact.
        #expect(try facts("digitale-gesellschaft").retentionLine.contains("operator’s statement"))
    }

    @Test func modesPlaceFilteredAndUnfilteredChoicesCorrectly() {
        let filtering = Set(ProviderCatalog.entries(for: .filtering).map(\.id))
        let encrypted = Set(ProviderCatalog.entries(for: .encrypted).map(\.id))
        for id in ["dns4eu.protective", "dns4eu.child", "dns4eu.noads", "dns4eu.child-noads"] { #expect(filtering.contains(id), "\(id)") }
        for id in ["dns4eu.unfiltered", "digitale-gesellschaft.standard", "ffmuc.standard", "uncensoreddns.unicast", "uncensoreddns.anycast",
                   "dnssb.standard"] {
            #expect(encrypted.contains(id), "\(id)")
        }
        #expect(filtering.isDisjoint(with: encrypted))
        // DNS4EU's usage terms and its court-ordered blocks are shown on every option, the unfiltered one included.
        let eu = ProviderCatalog.provider(id: "dns4eu")!
        for v in eu.variants { #expect(eu.facts!.detailRows(for: v).contains { $0.key == "Usage" && $0.value.contains("Court-ordered") }) }
    }

    @Test func nativeEngineGetsOnlyWhatItCanCarry() throws {
        for p in Self.providers {
            for v in p.variants {
                for t in v.supportedTransports {
                    #expect(t.needsProxy == !DNSTransport.nativeCases.contains(t))
                    let profile = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: t))
                    if t == .https { #expect(profile.endpoint.dohURL != nil && !profile.endpoint.addresses.isEmpty) }
                    if t == .tls { #expect(profile.endpoint.dotHostname != nil && !profile.endpoint.addresses.isEmpty) }
                }
            }
        }
    }

    /// Nothing changes for existing users: the default stays Cloudflare, a saved Batch E selection round-trips, and the mode of a
    /// saved selection is inferred from the tier.
    @Test func defaultIsUnchangedAndSelectionsPersist() throws {
        #expect(SelectionState().providerID == "cloudflare")
        for (p, v, t) in [("digitale-gesellschaft", "standard", DNSTransport.doq), ("uncensoreddns", "unicast", .tls), ("dns4eu", "child-noads", .tls), ("ffmuc", "standard", .https)] {
            let s = SelectionState(providerID: p, variantID: v, transport: t, mode: ProviderCatalog.mode(providerID: p, variantID: v, transport: t))
            let back = try JSONDecoder().decode(SelectionState.self, from: JSONEncoder().encode(s))
            #expect(back == s)
        }
        #expect(ProviderCatalog.mode(providerID: "dns4eu", variantID: "child", transport: .https) == .filtering)
        #expect(ProviderCatalog.mode(providerID: "dns4eu", variantID: "unfiltered", transport: .https) == .encrypted)
    }

    /// Found by the Phase 4 freeze UI suite: the Diagnostics benchmark pill labelled "DNS.SB" failed the accessibility audit ("label not
    /// human-readable"). Every provider name reads as words where it is a control's whole label; the visible name is unchanged.
    @Test func everyProviderNameReadsAsWords() {
        #expect(DNSProvider.spoken("DNS.SB") == "DNS dot SB")
        #expect(DNSProvider.spoken("crypto.sx (Fastly)") == "crypto dot sx (Fastly)")
        #expect(DNSProvider.spoken("Malware + adult.") == "Malware + adult.", "a dot that ends a sentence stays")
        for p in ProviderCatalog.all {
            #expect(p.spokenName.range(of: "[A-Za-z0-9]\\.[A-Za-z0-9]", options: .regularExpression) == nil, "\(p.name)")
            #expect(p.spokenName.replacingOccurrences(of: " dot ", with: ".") == p.name)
        }
        // Every entry as the Providers screen labels it (provider · tier), and as a benchmark row names it (provider · protocol).
        for mode in ProtectionMode.allCases {
            for e in ProviderCatalog.entries(for: mode) {
                #expect(e.spokenName.range(of: "[A-Za-z0-9]\\.[A-Za-z0-9]", options: .regularExpression) == nil, "\(e.name)")
                for t in e.transports {
                    let row = DNSProvider.spoken("\(e.provider.name) · \(t.shortName)")
                    #expect(row.range(of: "[A-Za-z0-9]\\.[A-Za-z0-9]", options: .regularExpression) == nil, "\(row)")
                }
            }
        }
    }

    @Test func detailRowsAreConciseAndOrdered() throws {
        for p in Self.providers {
            for v in p.variants {
                let rows = p.facts!.detailRows(for: v)
                #expect(Array(rows.map(\.key).prefix(3)) == ["Operator", "Resolver location", "Query logs"])
                for r in rows { #expect(r.value.count <= 200, "\(p.id): \(r.key) is too long for a details row") }
            }
        }
    }
}

/// Batch E resolvers as routing and exception targets: the same engine path as any other encrypted resolver.
@Suite struct Phase4BatchERoutingTests {
    static let t0 = Date(timeIntervalSinceReferenceDate: 800_000_000)
    static func reading(_ s: Double) -> ExceptionClock { ExceptionClock(wall: t0.addingTimeInterval(s), continuous: UInt64(s * 1e9), bootSession: "boot-E") }
    static func lasting(_ s: Double) -> ExceptionExpiry {
        ExceptionExpiry(createdAt: t0, until: t0.addingTimeInterval(s), bootSession: "boot-E", continuousStart: 0)
    }
    static func config(_ provider: String, _ variant: String, _ t: DNSTransport) throws -> DNSProxyConfiguration {
        let p = try #require(ProviderCatalog.provider(id: provider))
        let v = try #require(p.variants.first { $0.id == variant })
        let profile = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: t))
        return try #require(DNSProxyConfiguration(profile: profile))
    }

    /// The app's catalog target key ("catalog:" + provider.variant.transport) must split into exactly three parts for every new
    /// resolver, or a route or exception pointing at it would read as "no longer available".
    @Test func catalogTargetKeysRoundTrip() throws {
        for p in Phase4BatchECatalogTests.providers {
            for v in p.variants {
                for t in [DNSTransport.https, .tls] where v.supportedTransports.contains(t) {
                    let id = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: "")).id
                    let parts = id.split(separator: ".").map(String.init)
                    #expect(parts == [p.id, v.id, t.rawValue], "\(id)")
                }
            }
        }
    }

    /// A route and a timed upstream exception to Batch E resolvers are decided by the engine like any other: the route forwards,
    /// the exception forwards while active and stops at its end, and a private-network route still takes precedence.
    @Test func routesAndTimedExceptionsUseBatchEResolvers() throws {
        let ch = try Self.config("digitale-gesellschaft", "standard", .tls)
        let eu = try Self.config("dns4eu", "unfiltered", .https)
        let policy = RoutingPolicy(
            routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "CH"),
                     DomainRoute(domain: "corp.example", network: .privateNetwork, target: "CH")],
            targets: ["CH": ch, "EU": eu],
            exceptions: [DomainException(id: "X", domain: "video.example", kind: .upstream, target: "EU", expiry: Self.lasting(60))])
        let compiled = RouteCompiler.compile(policy, previous: .empty, make: { _ in RoutePreview.NeverSends() }).routes
        func route(_ name: String, at s: Double) -> PrivateRoute {
            RouteResolver.route(PrivateDomainPolicy.bytes(name), routes: compiled, discovered: PrivateDomainPolicy().index, now: .now, clock: Self.reading(s))
        }
        guard case .forward(let r) = route("www.media.example", at: 10) else { Issue.record("route not forwarded"); return }
        #expect(r.targetName == ch.displayName && !r.privateNetwork)          // the engine names a route by its resolver
        guard case .forward(let x) = route("video.example", at: 10) else { Issue.record("active exception not forwarded"); return }
        #expect(x.targetName == eu.displayName && x.exception?.id == "X")
        if case .forward(let ended) = route("video.example", at: 61), ended.exception != nil { Issue.record("ended exception still forwards") }
        guard case .forward(let c) = route("host.corp.example", at: 10) else { Issue.record("private route not forwarded"); return }
        #expect(c.privateNetwork)
        // The preview agrees with the engine for the same policy and reading.
        let preview = RoutePreview.entries(policy, declaredPrivate: [], clock: Self.reading(10))
        #expect(preview.allSatisfy { $0.decision == .operational }, "\(preview)")
        #expect(RoutePreview.entries(policy, declaredPrivate: [], clock: Self.reading(61)).contains { $0.exceptionID == "X" && $0.decision == .ended })
    }
}

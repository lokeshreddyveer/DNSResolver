import DNSCore
import Foundation
import Network
import Testing
@testable import DNSProxyCore

// Audit R04 / R18: one validation rule at every entry point, and an identity that covers every field that changes where traffic goes.

@Suite struct ConfigurationValidationTests {
    func base(_ t: DNSTransport = .tls) -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "Test", serverName: "dns.example", addresses: ["9.9.9.9"], port: t == .tls ? 853 : 443, transport: t)
        if t == .odoh {
            c.serverName = "target.example"; c.relay = "https://relay.example/proxy"; c.relayAddresses = ["1.1.1.1"]; c.path = "/dns-query"
        }
        return c
    }

    @Test func wellFormedConfigurationsAreAccepted() {
        for t in [DNSTransport.tls, .https, .doh3, .doq, .odoh] { #expect(base(t).validationIssue == nil, "\(t)") }
    }

    @Test func addressesAreBoundedAndNumeric() {
        var c = base()
        c.addresses = []; #expect(c.validationIssue != nil)
        c.addresses = Array(repeating: "9.9.9.9", count: 9); #expect(c.validationIssue != nil)
        for bad in ["9.9.9.9\u{0}", "9.9.9.9\r\n", "dns.example", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1", "9.9.9.9 ", "٩.٩.٩.٩"] {
            c.addresses = [bad]; #expect(c.validationIssue != nil, "\(bad.debugDescription)")
        }
        c.addresses = ["9.9.9.9", "2620:fe::fe"]; #expect(c.validationIssue == nil)
    }

    @Test func isIPLiteralAgreesWithTheNetworkParser() {
        for s in ["1.1.1.1", "1.1.1.1\u{0}", "1.1.1.1\n", "::1", "::1%en0", "01.1.1.1", "1.1.1.1.", "0x1.1.1.1", "1.1.1", "2001:db8::1", "[::1]"] {
            if DNSProxyConfiguration.isIPLiteral(s) {
                #expect(IPv4Address(s) != nil || IPv6Address(s) != nil, "accepted but unparsable \(s.debugDescription)")
            }
        }
    }

    @Test func portHostPathAndNameAreValidated() {
        var c = base(.https)
        c.port = 0; #expect(c.validationIssue != nil); c.port = 443
        for bad in ["dns.example\r\nHost: x", "dns example", "-x.example", "a..b", String(repeating: "a", count: 64) + ".example", ""] {
            c.serverName = bad; #expect(c.validationIssue != nil, "\(bad.debugDescription)")
        }
        c.serverName = "dns.example"
        for bad in ["dns-query", "/a b", "/a\r\nX: y", "/a#frag", "/" + String(repeating: "a", count: 1100), "/\u{7f}"] {
            c.path = bad; #expect(c.validationIssue != nil, "\(bad.debugDescription)")
        }
        c.path = "/dns-query?x=1"; #expect(c.validationIssue == nil)
    }

    @Test func hostilePortsInProfilesNeverTrap() {
        for url in ["https://h.example:70000/dns-query", "https://h.example:-1/dns-query", "https://h.example:99999999999/x"] {
            if let p = Optional(DNSProfile(name: "x", endpoint: ResolverEndpoint(transport: .https, addresses: ["9.9.9.9"], dohURL: url))), let c = DNSProxyConfiguration(profile: p) {
                #expect(c.validationIssue != nil || c.port != 0)
            }
        }
    }

    @Test func odohRelayRules() {
        var c = base(.odoh)
        for bad in ["http://relay.example/p", "https://relay.example:8443/p", "https://u:p@relay.example/p", "https://relay.example/p#f", "https://target.example/p", "https://relay.example/a b", ""] {
            c.relay = bad; #expect(c.validationIssue != nil, "\(bad)")
        }
        c.relay = "https://relay.example/proxy"; c.relayAddresses = []; #expect(c.validationIssue != nil)
        c.relayAddresses = ["relay.example"]; #expect(c.validationIssue != nil)
        c.relayAddresses = ["1.1.1.1"]; #expect(c.validationIssue == nil)
        var t = base(.tls); t.relayAddresses = ["1.1.1.1"]; #expect(t.validationIssue != nil)
    }

    @Test func fallbackIsBoundedAndNotNested() {
        var c = base()
        let f = base(.https)
        c.fallback = [f, f]; #expect(c.validationIssue == nil)
        c.fallback = [f, f, f]; #expect(c.validationIssue != nil)
        var nested = f; nested.fallback = [base()]
        c.fallback = [nested]; #expect(c.validationIssue != nil)
        var badFallback = f; badFallback.addresses = ["dns.example"]
        c.fallback = [badFallback]; #expect(c.validationIssue != nil)
    }

    @Test func plaintextTransportsAreRefused() {
        var c = base(); c.transport = .cleartext; #expect(c.validationIssue != nil); #expect(!c.isPermitted)
        c.transport = .dnscrypt; #expect(!c.isPermitted)
    }

    @Test func refusalNeverEchoesValues() {
        var c = base(); c.addresses = ["secret-host.internal"]
        #expect(c.validationIssue?.contains("secret-host") == false)
    }

    @Test func identityCoversEveryRoutingField() {
        let b = base(.https)
        var variants: [DNSProxyConfiguration] = []
        func mut(_ f: (inout DNSProxyConfiguration) -> Void) { var c = b; f(&c); variants.append(c) }
        mut { $0.transport = .doh3 }
        mut { $0.serverName = "other.example" }
        mut { $0.port = 8443 }
        mut { $0.path = "/other" }
        mut { $0.addresses = ["9.9.9.9", "1.1.1.1"] }
        mut { $0.addresses = ["1.1.1.1", "9.9.9.9"] }
        mut { $0.profileID = "p1" }
        mut { $0.publicKey = "abcd" }
        mut { $0.relay = "https://r.example/x" }
        mut { $0.relayAddresses = ["8.8.8.8"] }
        mut { $0.fallback = [base()] }
        var fb2 = base(); fb2.addresses = ["1.0.0.1"]
        mut { $0.fallback = [fb2] }
        var ids = Set(variants.map(\.identity)); ids.insert(b.identity)
        #expect(ids.count == variants.count + 1, "every routing field must change the identity")
        #expect(b.identity.count == 64)
        // Keyed per run (7F): stable within the process, eight hex characters, and not a prefix anyone can recompute from a guess.
        #expect(b.logIdentity.count == 8 && b.logIdentity.allSatisfy(\.isHexDigit))
        #expect(b.logIdentity == base(.https).logIdentity)
        #expect(b.logIdentity != String(b.identity.prefix(8)))
        #expect(b.identity == base(.https).identity)
    }

    @Test func factoryRefusesInvalidConfigurationInsteadOfConnecting() async {
        var c = base(); c.addresses = ["dns.example"]
        let u = UpstreamFactory.make(c)
        do { _ = try await u.query(Data([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1])); Issue.record("must not answer") } catch {}
    }
}

extension ConfigurationValidationTests {
    @Test func identityIsUnambiguousWhereFieldsMeet() {
        var a = DNSProxyConfiguration(displayName: "X", serverName: "dns.test.example", addresses: ["192.0.2.1"], transport: .tls)
        var b = a
        a.profileID = "ab"; a.publicKey = "c"
        b.profileID = "a"; b.publicKey = "bc"
        #expect(a.identity != b.identity, "moving a character across a field boundary is a different configuration")
        var c = a; c.path = "/x"; c.profileID = nil
        var d = a; d.path = ""; d.profileID = "/x"
        #expect(c.identity != d.identity)
    }
}

@Suite struct FallbackChainTests {
    final class Fake: DNSUpstream, @unchecked Sendable {
        let works: Bool; let tag: UInt8
        init(_ tag: UInt8, works: Bool) { self.tag = tag; self.works = works }
        func query(_ m: Data) async throws -> Data {
            guard works else { throw DNSProxyError.timeout }
            return makeResponse(for: m, a: [10, 0, 0, tag], ttl: 60)
        }
        func close() async {}
    }
    @Test func bothAllowedFallbackEntriesAreUsedInOrder() async throws {
        let chain = UpstreamFactory.chain([Fake(1, works: false), Fake(2, works: false), Fake(3, works: true)])
        let r = try await chain.query(makeQuery("www.example.org"))
        #expect([UInt8](r).last == 3, "the second fallback answers after the primary and the first fallback failed")
        #expect(await chain.servingFromFallback())
    }
}

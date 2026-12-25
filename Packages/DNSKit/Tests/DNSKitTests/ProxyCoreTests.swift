import Testing
import Foundation
import DNSCore
@testable import DNSProxyCore

private let exampleQuery = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
                                 7, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 3, 0x63, 0x6f, 0x6d, 0, 0, 1, 0, 1])

@Suite struct ProxyCoreTests {
    @Test func servfailKeepsIDAndQuestion() throws {
        let r = try #require(DNSMessage.servfail(for: exampleQuery))
        #expect(DNSMessage.id(r) == 0x1234)
        #expect(r[2] & 0x80 != 0)            // QR
        #expect(r[2] & 0x01 == 0x01)         // RD copied
        #expect(r[3] & 0x0F == 2)            // SERVFAIL
        #expect(r.count == exampleQuery.count)
        #expect(r.suffix(5) == exampleQuery.suffix(5))
    }

    @Test func servfailRejectsMalformed() {
        #expect(DNSMessage.servfail(for: Data([1, 2, 3])) == nil)
        #expect(DNSMessage.servfail(for: Data(repeating: 0xC0, count: 20)) == nil)
    }

    @Test func framerSplitsAcrossChunks() throws {
        var f = TCPFramer()
        let a = try #require(TCPFramer.frame(exampleQuery)), b = try #require(TCPFramer.frame(exampleQuery))
        let all = a + b
        #expect(f.append(all.prefix(1)).isEmpty)
        let mid = f.append(all.dropFirst(1).prefix(a.count + 3))
        #expect(mid.count == 1)
        let rest = f.append(all.dropFirst(1 + a.count + 3))
        #expect(rest.count == 1)
        #expect(rest[0] == exampleQuery)
    }

    @Test func configurationRoundTripsThroughProviderConfiguration() throws {
        let p = DNSProfile(name: "Cloudflare", endpoint: .dot("one.one.one.one", bootstrap: ["1.1.1.1"]))
        let c = try #require(DNSProxyConfiguration(profile: p))
        let back = try #require(DNSProxyConfiguration(providerConfiguration: c.legacyProviderConfiguration))
        #expect(back == c)
        let doh = try #require(DNSProxyConfiguration(profile: DNSProfile(name: "x", endpoint: .doh("https://x.example/dns-query", bootstrap: ["1.1.1.1"]))))
        #expect(doh.transport == .https && doh.serverName == "x.example" && doh.path == "/dns-query" && doh.port == 443)
        #expect(DNSProxyConfiguration(providerConfiguration: doh.legacyProviderConfiguration) == doh)
        let dot = try #require(DNSProxyConfiguration(profile: DNSProfile(name: "p", endpoint: .dot("dns.test.example", bootstrap: ["9.9.9.9"]))))
        #expect(dot.transport == .tls && dot.port == 853)
        #expect(DNSProxyConfiguration(profile: DNSProfile(name: "x", endpoint: .doh("https://x/dns-query"))) == nil)   // no bootstrap address
        #expect(DNSProxyConfiguration(profile: DNSProfile(name: "x", endpoint: .dot("h"))) == nil)
        #expect(DNSProxyConfiguration(providerConfiguration: [:]) == nil)
    }

    /// Real network: only with DNS_NET_TESTS=1.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_NET_TESTS"] == "1"))
    func dotClientResolvesThroughCloudflare() async throws {
        let c = DNSProxyConfiguration(displayName: "t", serverName: "one.one.one.one", addresses: ["1.1.1.1", "1.0.0.1"])
        let client = DoTClient(config: c)
        let reply = try await client.query(exampleQuery)
        #expect(DNSMessage.id(reply) == 0x1234)
        #expect(reply[3] & 0x0F == 0)
        let again = try await client.query(exampleQuery)   // reuses the pooled connection
        #expect(DNSMessage.id(again) == 0x1234)
        await client.close()
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_NET_TESTS"] == "1"))
    func dohClientResolvesWithoutSystemDNS() async throws {
        let doh = DoHClient(config: DNSProxyConfiguration(displayName: "t", serverName: "one.one.one.one", addresses: ["1.1.1.1", "1.0.0.1"], port: 443, transport: .https))
        let r1 = try await doh.query(exampleQuery)
        let r2 = try await doh.query(exampleQuery)            // keep-alive reuse
        #expect(DNSMessage.id(r1) == 0x1234 && DNSMessage.id(r2) == 0x1234 && r1[3] & 0x0F == 0)
        await doh.close()
        // Wrong DoH server name must fail certificate validation rather than connect.
        let bad = DoHClient(config: DNSProxyConfiguration(displayName: "t", serverName: "wrong.example", addresses: ["1.1.1.1"], port: 443, transport: .https))
        await #expect(throws: (any Error).self) { _ = try await bad.query(exampleQuery) }
    }
}

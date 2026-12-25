import CryptoKit
import Foundation
import Testing
@testable import DNSCore
@testable import DNSProxyCore
@testable import Persistence

@Suite("Audit regressions")
struct AuditRegressionTests {
    @Test func timeoutEndsWhenCallerIsCancelledEvenIfWorkIsBlocked() async {
        let started = ContinuousClock.now
        let task = Task { try await withTimeout(.seconds(30)) { () -> Int in try await withCheckedThrowingContinuation { (_: CheckedContinuation<Int, Error>) in } } }
        try? await Task.sleep(for: .milliseconds(100))
        task.cancel()
        _ = await task.result
        #expect(ContinuousClock.now - started < .seconds(5))
    }

    @Test func validationDropsFieldsATransportDoesNotUse() throws {
        var e = ResolverEndpoint.doh("https://dns.example.net/dns-query", bootstrap: ["192.0.2.1"])
        e.port = 8443; e.providerName = "x"; e.publicKey = String(repeating: "a", count: 64); e.relay = "192.0.2.9:443"; e.relayAddresses = ["192.0.2.2"]
        let v = try DNSValidator.validate(e)
        #expect(v.port == nil && v.providerName == nil && v.publicKey == nil && v.relay == nil && v.relayAddresses == nil)
    }

    @Test func oneUnreadableProfileDoesNotHideTheOthers() throws {
        let suite = UserDefaults(suiteName: TestPreferences.name("audit"))!
        let good = DNSProfile(name: "Good", endpoint: .dot("dns.example.net", bootstrap: ["192.0.2.1"]))
        let goodJSON = String(decoding: try JSONEncoder().encode(good), as: UTF8.self)
        let json = "{\"version\":1,\"profiles\":[\(goodJSON),{\"name\":\"Broken\",\"id\":\"x\",\"endpoint\":{\"transport\":\"future-protocol\"}}]}"
        suite.set(Data(json.utf8), forKey: "profiles.custom")
        let loaded = ProfileStore(defaults: suite).load()
        #expect(loaded.map(\.name) == ["Good"])
    }

    @Test func proxyStorePersistsTheUpstream() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = ProxyStore(directory: dir)
        #expect(store.loadUpstream() == nil)
        let c = DNSProxyConfiguration(displayName: "Quad9", serverName: "dns.quad9.net", addresses: ["9.9.9.9"], port: 853, transport: .doq)
        try store.saveUpstream(c)
        #expect(store.loadUpstream() == c)
    }

    /// Deterministic: the resolver is a local DNS-over-HTTPS server (HTTP/2 over TLS on 127.0.0.1, a throw-away certificate trusted
    /// only through the test's own anchor; production certificate checks are untouched). It proves that the runtime verifies and
    /// applies a new resolver, refuses garbage, and keeps and saves the applied one, with no public network involved.
    @Test func runtimeAppliesANewUpstreamAndRejectsGarbage() async throws {
        let fixture = try await H2Fixture(); fixture.run()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let anchor = fixture.certificate
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { c in
            DoHClient(config: c, pacer: AdaptivePacer(policy: PacerPolicy()), h2AnchorsForTesting: [anchor])
        })
        let c = DNSProxyConfiguration(displayName: "Local", serverName: "doh.test.local", addresses: ["127.0.0.1"],
                                      port: UInt16(fixture.port), transport: .https)
        let ok: String? = await withCheckedContinuation { cont in rt.applyUpstream(try! JSONEncoder().encode(c)) { cont.resume(returning: $0) } }
        #expect(ok == nil)
        #expect(!fixture.receivedMessages.isEmpty, "the verification query went to the local encrypted resolver")
        #expect(rt.pipeline.stats().upstream.contains("Local"))
        let bad: String? = await withCheckedContinuation { cont in rt.applyUpstream(Data("nope".utf8)) { cont.resume(returning: $0) } }
        #expect(bad != nil)
        #expect(rt.persistedUpstream()?.displayName == "Local")
    }

    /// Live integration (opt in with DNS_LIVE_DOT=1): the same switch against AdGuard DNS over DoT on the public network. It needs a
    /// network that reaches 94.140.14.14 on port 853, so it is run explicitly at verification and reported on its own.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_DOT"] == "1"))
    func liveRuntimeAppliesAdGuardOverDoT() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        let c = DNSProxyConfiguration(displayName: "AdGuard", serverName: "dns.adguard-dns.com", addresses: ["94.140.14.14"], port: 853, transport: .tls)
        let ok: String? = await withCheckedContinuation { cont in rt.applyUpstream(try! JSONEncoder().encode(c)) { cont.resume(returning: $0) } }
        #expect(ok == nil)
        #expect(rt.pipeline.stats().upstream.contains("AdGuard"))
        let bad: String? = await withCheckedContinuation { cont in rt.applyUpstream(Data("nope".utf8)) { cont.resume(returning: $0) } }
        #expect(bad != nil)
        #expect(rt.persistedUpstream()?.displayName == "AdGuard")
    }

    @Test func proxyConfigurationKeepsProfileIDAndQuery() {
        let p = DNSProfile(id: "cloudflare.standard.https", name: "CF", endpoint: .doh("https://dns.example.net/p/abc%20d?x=1", bootstrap: ["192.0.2.1"]))
        let c = DNSProxyConfiguration(profile: p)
        #expect(c?.profileID == "cloudflare.standard.https")
        #expect(c?.path == "/p/abc%20d?x=1")
    }

    @Test func h3StatusCodesBeyondTheFirstFive() {
        // Field section: required insert count 0, base 0, then indexed static entries 64 (204) and 67 (400).
        #expect(H3.status(from: [0x00, 0x00, 0xC0 | 0x3F, 0x01]) == 204)   // 63 + 1 = 64? index 63 is the prefix max; continuation byte 0x01 -> 64
    }

    @Test func oversizedOdohQueryIsRejected() {
        let t = ODoHClient.TargetConfig(publicKey: Curve25519.KeyAgreement.PrivateKey().publicKey, keyID: [1, 2], fetched: Date())
        #expect(throws: (any Error).self) { _ = try ODoHClient.encryptQuery([UInt8](repeating: 0, count: 65_000), target: t) }
    }

    @Test func dotOnACustomPortRunsInTheProxy() throws {
        var e = ResolverEndpoint.dot("dns.example.net", bootstrap: ["192.0.2.1"])
        #expect(e.needsProxy == false)
        e.port = 8853
        #expect(e.needsProxy)
        let v = try DNSValidator.validate(e)
        #expect(v.port == 8853)
        let cfg = DNSProxyConfiguration(profile: DNSProfile(name: "x", endpoint: v))
        #expect(cfg?.port == 8853 && cfg?.transport == .tls)
        e.port = 853
        #expect(try DNSValidator.validate(e).port == nil)   // the standard port is stored as the default
    }
}

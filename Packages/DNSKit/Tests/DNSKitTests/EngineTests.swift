import Foundation
import Testing
@testable import DNSCore

@Suite struct EngineTests {
    let dot = DNSProfile(name: "AdGuard", endpoint: .dot("dns.adguard-dns.com", bootstrap: ["94.140.14.14"]))
    let plain = DNSProfile(name: "Quad9", endpoint: .dot("dns.test.example", bootstrap: ["9.9.9.9"]))

    func make() -> (DNSCoordinator, MockDNSPlatform, MockDNSProxyPlatform, InMemoryProxyRecordStore) {
        let platform = MockDNSPlatform(), proxy = MockDNSProxyPlatform(), ps = InMemoryProxyRecordStore()
        return (DNSCoordinator(platform: platform, store: InMemoryAppliedStateStore(), proxy: proxy, proxyStore: ps), platform, proxy, ps)
    }

    @Test func proxyEngineReplacesNativeConfigurationWithoutOverlap() async throws {
        let (c, platform, proxy, ps) = make()
        try await c.apply(plain)
        #expect(try await platform.load() != nil)
        try await c.applyViaProxy(dot)
        #expect(try await platform.load() == nil)             // only one app-owned mechanism remains
        let on = await proxy.isEnabled(); let st = await c.state
        #expect(on && ps.load()?.transport == .tls)
        if case .protectedByProxy(let n) = st { #expect(n == "AdGuard") } else { Issue.record("state \(st)") }
    }

    @Test func onlyTheExtensionReconcilerAsksForUpgrades() async throws {
        let (c, _, proxy, _) = make()
        try await c.applyViaProxy(dot)
        #expect(proxy.activations == 1, "the first enable installs/approves the extension")
        await c.refresh(); await c.refresh(); await c.refresh()
        try await c.applyViaProxy(plain)                       // a normal switch while the proxy runs
        try await Task.sleep(for: .milliseconds(100))
        #expect(proxy.activations == 1, "refreshes and normal switches never submit another activation (the reconciler owns upgrades)")
        let st = await c.state
        if case .protectedByProxy = st {} else { Issue.record("state \(st)") }
    }

    @Test func nativeApplyRetiresTheProxy() async throws {
        let (c, platform, proxy, ps) = make()
        try await c.applyViaProxy(dot)
        try await c.apply(plain)
        let on = await proxy.isEnabled()
        #expect(!on && ps.load() == nil)
        #expect(try await platform.load() != nil)
    }

    @Test func restoreClearsEitherEngine() async throws {
        let (c, platform, proxy, ps) = make()
        try await c.applyViaProxy(dot)
        try await c.restore()
        let st = await c.state; let on = await proxy.isEnabled()
        #expect(st == .systemDefault && !on && ps.load() == nil)
        #expect(try await platform.load() == nil)
    }

    @Test func failedActivationKeepsTheWorkingConfiguration() async throws {
        let (c, platform, proxy, _) = make()
        try await c.apply(plain)
        proxy.failActivation = true
        await #expect(throws: DNSCoordinatorError.self) { try await c.applyViaProxy(dot) }
        #expect(try await platform.load() != nil)             // native DNS untouched
        let st = await c.state
        #expect(st != .systemDefault)
    }

    @Test func proxySupportsAllTransportsAndRetargets() async throws {
        let (c, _, proxy, _) = make()
        try await c.applyViaProxy(plain)
        #expect(proxy.current?.transport == .tls)
        try await c.applyViaProxy(DNSProfile(name: "CF", endpoint: .doh("https://one.one.one.one/dns-query", bootstrap: ["1.1.1.1"])))
        #expect(proxy.current?.transport == .https)
    }

    @Test func refreshDropsAProxyThatWasRemovedOutsideTheApp() async throws {
        let (c, _, proxy, ps) = make()
        try await c.applyViaProxy(dot)
        try await proxy.disable()
        await c.refresh()
        let st = await c.state
        #expect(st == .systemDefault && ps.load() == nil)
    }

    @Test func proxyCannotBeUsedWithoutAProxyPlatform() async {
        let c = DNSCoordinator(platform: MockDNSPlatform(), store: InMemoryAppliedStateStore())
        await #expect(throws: DNSCoordinatorError.self) { try await c.applyViaProxy(dot) }
    }
}

/// Audit R15: a proxy that cannot be switched off is never reported as gone.
extension EngineTests {
    @Test func restoreFailsHonestlyWhenTheProxyCannotBeSwitchedOff() async throws {
        let (c, _, proxy, ps) = make()
        try await c.applyViaProxy(dot)
        proxy.failDisable = true
        await #expect(throws: DNSCoordinatorError.self) { try await c.restore() }
        let st = await c.state
        #expect(st != .systemDefault, "system DNS must not be reported restored")
        if case .failed = st {} else { Issue.record("state \(st)") }
        #expect(ps.load() != nil, "the record of the running proxy is kept")
        #expect(await proxy.isEnabled())
        proxy.failDisable = false
        try await c.restore()
        #expect(await c.state == .systemDefault && ps.load() == nil)
    }

    @Test func aNativeApplyThatCannotRetireTheProxyReportsTheConflict() async throws {
        let (c, _, proxy, ps) = make()
        try await c.applyViaProxy(dot)
        proxy.failDisable = true
        try await c.apply(plain)
        if case .conflicting = await c.state {} else { Issue.record("state \(await c.state)") }
        #expect(ps.load() != nil)
    }
}

extension EngineTests {
    @Test func aResolverThatIsServingIsNotRevertedWhenOnlyItsSavedCopyFailed() async throws {
        let (c, _, proxy, ps) = make()
        proxy.persistenceIssue = "The system would not save the new preference."
        try await c.applyViaProxy(dot)
        let st = await c.state
        if case .protectedByProxy(let n) = st { #expect(n == "AdGuard") } else { Issue.record("state \(st)") }
        #expect(ps.load()?.displayName == "AdGuard", "the record names what is actually serving")
        #expect(await c.persistenceIssue?.contains("would not save") == true, "the owner is told it will not survive a restart")
        proxy.persistenceIssue = nil
        try await c.applyViaProxy(plain)
        #expect(await c.persistenceIssue == nil, "the notice clears once a change saves")
    }
}

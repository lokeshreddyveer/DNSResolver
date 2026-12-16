import Foundation
import Testing
@testable import DNSCore

/// B53-03: switching from the DNS proxy to the Native engine left DNS on the system default (unencrypted, unfiltered) until
/// the user approved the native settings, because the proxy was retired as soon as the settings were saved.
/// On macOS, a newly saved native configuration stays off until the user enables it in System Settings, and enabling it there
/// is what switches the app's DNS proxy off (one of the two per app; seen live 2026-12-13). These tests model that.
@Suite struct NativeHandoffTests {
    let proxied = DNSProfile(name: "AdGuard", endpoint: .dot("dns.adguard-dns.com", bootstrap: ["94.140.14.14"]))
    let native = DNSProfile(name: "Quad9", endpoint: .dot("dns.test.example", bootstrap: ["9.9.9.9"]))
    let other = DNSProfile(name: "Other", endpoint: .dot("dns.other.example", bootstrap: ["149.112.112.112"]))

    struct Rig {
        let c: DNSCoordinator; let platform: MockDNSPlatform; let proxy: MockDNSProxyPlatform
        let ps: InMemoryProxyRecordStore; let store: InMemoryAppliedStateStore
    }

    /// The proxy carries DNS and the platform behaves like macOS: new native settings need the user's approval.
    func proxyRunning() async throws -> Rig {
        let platform = MockDNSPlatform(), proxy = MockDNSProxyPlatform(), ps = InMemoryProxyRecordStore(), store = InMemoryAppliedStateStore()
        await platform.configure(requiresApproval: true)
        let c = DNSCoordinator(platform: platform, store: store, proxy: proxy, proxyStore: ps)
        try await c.applyViaProxy(proxied)
        return Rig(c: c, platform: platform, proxy: proxy, ps: ps, store: store)
    }

    /// What macOS does when the user enables the native settings: the proxy goes off and the settings come on.
    func userApproves(_ r: Rig) async throws {
        try await r.proxy.disable()
        await r.platform.simulateUserApproval()
        await r.c.refresh()
    }

    @Test func choosingNativeKeepsTheProxyCarryingDNSUntilApproval() async throws {
        let r = try await proxyRunning()
        try await r.c.apply(native)
        let st = await r.c.state, on = await r.proxy.isEnabled()
        #expect(st == .awaitingApproval(profileID: native.id))
        #expect(on, "the proxy keeps carrying DNS: nothing falls back to the system default while approval is pending")
        #expect(r.ps.load() != nil)
        #expect(r.store.load()?.profileID == native.id)
        #expect(try await r.platform.load()?.isEnabled == false)
    }

    @Test func approvalHandsOverToNative() async throws {
        let r = try await proxyRunning()
        try await r.c.apply(native)
        try await userApproves(r)
        let st = await r.c.state
        #expect(st == .activeVerified(profileID: native.id))
        #expect(r.ps.load() == nil, "the proxy record is retired once the native settings are on")
    }

    @Test func approvalIsDetectedEvenIfTheProxyWereStillOn() async throws {
        let r = try await proxyRunning()
        try await r.c.apply(native)
        await r.platform.simulateUserApproval()
        await r.c.refresh()
        let st = await r.c.state, on = await r.proxy.isEnabled()
        #expect(st == .activeVerified(profileID: native.id) && !on && r.ps.load() == nil)
    }

    @Test func relaunchWhileAwaitingStillReportsApprovalNeeded() async throws {
        let r = try await proxyRunning()
        try await r.c.apply(native)
        let relaunched = DNSCoordinator(platform: r.platform, store: r.store, proxy: r.proxy, proxyStore: r.ps)
        await relaunched.refresh()
        let st = await relaunched.state, on = await r.proxy.isEnabled()
        #expect(st == .awaitingApproval(profileID: native.id))
        #expect(on)
    }

    @Test func proxySwitchedOffFirstInSystemSettingsStaysAwaitingApproval() async throws {
        // System Settings asks the user to turn the proxy off before the native settings can be enabled.
        let r = try await proxyRunning()
        try await r.c.apply(native)
        try await r.proxy.disable()
        await r.c.refresh()
        var st = await r.c.state
        #expect(st == .awaitingApproval(profileID: native.id), "never claims protection that is not in place")
        await r.platform.simulateUserApproval()
        await r.c.refresh()
        st = await r.c.state
        #expect(st == .activeVerified(profileID: native.id))
    }

    @Test func choosingTheProxyAgainWhileAwaitingCancelsTheNativeChoice() async throws {
        let r = try await proxyRunning()
        try await r.c.apply(native)
        try await r.c.applyViaProxy(proxied)
        let st = await r.c.state, on = await r.proxy.isEnabled()
        if case .protectedByProxy = st {} else { Issue.record("state \(st)") }
        #expect(on && r.store.load() == nil)
        #expect(try await r.platform.load() == nil, "the unapproved native settings are removed")
        await r.c.refresh()
        let after = await r.c.state
        if case .protectedByProxy = after {} else { Issue.record("after refresh \(after)") }
    }

    @Test func anotherNativeResolverWhileAwaitingKeepsTheProxy() async throws {
        let r = try await proxyRunning()
        try await r.c.apply(native)
        try await r.c.apply(other)
        let st = await r.c.state, on = await r.proxy.isEnabled()
        #expect(st == .awaitingApproval(profileID: other.id) && on)
        try await userApproves(r)
        let after = await r.c.state
        #expect(after == .activeVerified(profileID: other.id))
    }

    @Test func failedNativeSaveLeavesTheProxyCarryingDNS() async throws {
        let r = try await proxyRunning()
        await r.platform.configure(saveError: .failed("configuration is invalid"))
        await #expect(throws: DNSCoordinatorError.self) { try await r.c.apply(native) }
        let st = await r.c.state, on = await r.proxy.isEnabled()
        if case .protectedByProxy = st {} else { Issue.record("state \(st)") }
        #expect(on && r.ps.load() != nil && r.store.load() == nil)
        #expect(try await r.platform.load() == nil)
    }

    @Test func approvedNativeKeepsApprovalAcrossResolverChanges() async throws {
        // Seen live: saving a different resolver over enabled native settings keeps them enabled, without a new approval.
        let r = try await proxyRunning()
        try await r.c.apply(native)
        try await userApproves(r)
        try await r.c.apply(other)
        let st = await r.c.state
        #expect(st == .activeVerified(profileID: other.id))
    }

    @Test func nativeToNativeWithoutProxyIsUnchanged() async throws {
        let platform = MockDNSPlatform(), store = InMemoryAppliedStateStore()
        let c = DNSCoordinator(platform: platform, store: store, proxy: MockDNSProxyPlatform(), proxyStore: InMemoryProxyRecordStore())
        await platform.configure(requiresApproval: true)
        try await c.apply(native)
        var st = await c.state
        #expect(st == .awaitingApproval(profileID: native.id))
        await platform.simulateUserApproval(); await c.refresh()
        st = await c.state
        #expect(st == .activeVerified(profileID: native.id))
    }

    @Test func leftoverNativeAfterFailedRemovalIsNotMistakenForAPendingApproval() async throws {
        let platform = MockDNSPlatform(), proxy = MockDNSProxyPlatform(), ps = InMemoryProxyRecordStore(), store = InMemoryAppliedStateStore()
        let c = DNSCoordinator(platform: platform, store: store, proxy: proxy, proxyStore: ps)
        try await c.apply(native)
        await platform.configure(removeError: .failed("remove refused"))
        try await c.applyViaProxy(proxied)
        let st = await c.state
        if case .conflicting = st {} else { Issue.record("state \(st)") }
        #expect(store.load() == nil)
        // On macOS enabling the proxy switches the leftover native settings off; the proxy is what carries DNS.
        await platform.simulateExternalChange(InstalledConfiguration(endpoint: native.endpoint, isEnabled: false, name: native.name))
        await c.refresh()
        let after = await c.state
        if case .protectedByProxy = after {} else { Issue.record("after refresh \(after)") }
    }
}

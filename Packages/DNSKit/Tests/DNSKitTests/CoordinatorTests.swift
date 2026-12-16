import Testing
import Foundation
@testable import DNSCore

private func profile(_ id: String = "p1", _ e: ResolverEndpoint = .dot("dns.test.example", bootstrap: ["1.1.1.1", "1.0.0.1"])) -> DNSProfile {
    DNSProfile(id: id, name: "Test \(id)", endpoint: e)
}

private func make(_ installed: InstalledConfiguration? = nil, record: AppliedRecord? = nil)
    -> (DNSCoordinator, MockDNSPlatform, InMemoryAppliedStateStore) {
    let platform = MockDNSPlatform(installed: installed)
    let store = InMemoryAppliedStateStore(record)
    return (DNSCoordinator(platform: platform, store: store), platform, store)
}

@Suite struct CoordinatorTests {
    @Test func startsAtSystemDefault() async {
        let (c, _, _) = make()
        #expect(await c.state == .systemDefault)
    }

    @Test func applyReachesActiveVerified() async throws {
        let (c, p, s) = make()
        try await c.apply(profile())
        #expect(await c.state == .activeVerified(profileID: "p1"))
        #expect(await p.installed?.endpoint.addresses == ["1.1.1.1", "1.0.0.1"])
        #expect(s.load()?.profileID == "p1")
    }

    @Test func vpnOwningDNSIsReportedAsOverriding() async throws {
        let (c, p, _) = make()
        await p.configure(override: DNSOverride(interface: "utun4", servers: ["162.252.172.57", "149.154.159.92"]))
        try await c.apply(profile())
        #expect(await c.state == .overriddenByVPN(profileID: "p1", interface: "utun4", servers: ["162.252.172.57", "149.154.159.92"]))
        // The VPN disconnects: a refresh (network change) recovers the normal state.
        await p.configure(override: .some(nil))
        await c.refresh()
        #expect(await c.state == .activeVerified(profileID: "p1"))
    }

    @Test func vpnUsingTheSameResolverIsNotAnOverride() async throws {
        let (c, p, _) = make()
        await p.configure(override: DNSOverride(interface: "utun4", servers: ["1.1.1.1"]))
        try await c.apply(profile())
        #expect(await c.state == .activeVerified(profileID: "p1"))
    }

    @Test func effectiveMismatchLeavesConfiguredUnverified() async throws {
        let (c, p, _) = make()
        await p.configure(reportsEffective: false)
        try await c.apply(profile())
        #expect(await c.state == .configuredUnverified(profileID: "p1"))
    }

    @Test func encryptedWithoutBootstrapIsRefused() async throws {
        let (c, _, _) = make()
        // A resolver without fixed IP addresses would need an unencrypted hostname lookup, so it cannot be applied.
        await #expect(throws: DNSCoordinatorError.validation(.noAddresses)) { try await c.apply(profile("e", .dot("dns.google"))) }
        #expect(await c.state == .systemDefault)
    }

    @Test func approvalFlow() async throws {
        let (c, p, _) = make()
        await p.configure(requiresApproval: true)
        try await c.apply(profile())
        #expect(await c.state == .awaitingApproval(profileID: "p1"))
        await p.simulateUserApproval()
        await c.refresh()
        #expect(await c.state == .activeVerified(profileID: "p1"))
    }

    @Test func approvalRequiredErrorMapsToAwaitingApproval() async throws {
        let (c, p, s) = make()
        await p.configure(saveError: .approvalRequired)
        try await c.apply(profile())
        #expect(await c.state == .awaitingApproval(profileID: "p1"))
        #expect(s.load() != nil)
    }

    @Test func invalidProfileIsRejectedBeforeTouchingSystem() async {
        let (c, p, _) = make()
        await #expect(throws: DNSCoordinatorError.self) { try await c.apply(profile("x", .dot("dns.test.example", bootstrap: ["nope"]))) }
        #expect(await p.saveCount == 0)
        #expect(await c.state == .systemDefault)
    }

    @Test func saveFailureRollsBackToSnapshot() async throws {
        let (c, p, s) = make()
        try await c.apply(profile("a"))
        await p.configure(saveError: .failed("boom"))
        await #expect(throws: DNSCoordinatorError.platform(.failed("boom"))) {
            try await c.apply(profile("b", .dot("dns.test.example", bootstrap: ["9.9.9.9"])))
        }
        #expect(await p.installed?.endpoint.addresses == ["1.1.1.1", "1.0.0.1"])
        #expect(await c.state == .activeVerified(profileID: "a"))
        #expect(s.load()?.profileID == "a")
    }

    @Test func partialSaveIsRolledBack() async throws {
        let (c, p, _) = make()
        try await c.apply(profile("a"))
        await p.configure(saveError: .failed("boom"), mutatesBeforeSaveError: true, failingSaves: 1)
        await #expect(throws: DNSCoordinatorError.platform(.failed("boom"))) { try await c.apply(profile("b", .dot("dns.test.example", bootstrap: ["8.8.8.8"]))) }
        #expect(await p.installed?.endpoint.addresses == ["1.1.1.1", "1.0.0.1"])
        #expect(await c.state == .activeVerified(profileID: "a"))
    }

    @Test func rollbackFailureSurfacesAsFailed() async throws {
        let (c, p, _) = make()
        try await c.apply(profile("a"))
        await p.configure(saveError: .failed("boom"), mutatesBeforeSaveError: true)
        await #expect(throws: DNSCoordinatorError.self) { try await c.apply(profile("b", .dot("dns.test.example", bootstrap: ["8.8.8.8"]))) }
        if case .failed = await c.state {} else { Issue.record("expected failed, got \(await c.state)") }
    }

    @Test func switchingProtocolsLeavesNoStaleFields() async throws {
        let (c, p, _) = make()
        try await c.apply(profile("a", .doh("https://dns.google/dns-query", bootstrap: ["8.8.8.8"])))
        try await c.apply(profile("b", .dot("one.one.one.one", bootstrap: ["1.1.1.1"])))
        let e = try #require(await p.installed?.endpoint)
        #expect(e.transport == .tls)
        #expect(e.dohURL == nil)
        #expect(e.dotHostname == "one.one.one.one")
        try await c.apply(profile("c", .doh("https://dns.test.example/dns-query", bootstrap: ["1.1.1.1"])))
        let e2 = try #require(await p.installed?.endpoint)
        #expect(e2.transport == .https && e2.dotHostname == nil && e2.dohURL == "https://dns.test.example/dns-query")
    }

    @Test func externalChangeBecomesConflict() async throws {
        let (c, p, _) = make()
        try await c.apply(profile())
        await p.simulateExternalChange(InstalledConfiguration(endpoint: .dot("dns.test.example", bootstrap: ["9.9.9.9"]), isEnabled: true, name: "other"))
        await c.refresh()
        if case .conflicting = await c.state {} else { Issue.record("expected conflicting") }
    }

    @Test func externalRemovalReturnsToSystemDefault() async throws {
        let (c, p, s) = make()
        try await c.apply(profile())
        await p.simulateExternalChange(nil)
        await c.refresh()
        #expect(await c.state == .systemDefault)
        #expect(s.load() == nil)
    }

    @Test func foreignConfigurationWithoutRecordIsConflict() async {
        let foreign = InstalledConfiguration(endpoint: .dot("dns.test.example", bootstrap: ["9.9.9.9"]), isEnabled: true, name: "mdm")
        let (c, _, _) = make(foreign)
        await c.refresh()
        if case .conflicting = await c.state {} else { Issue.record("expected conflicting") }
    }

    @Test func userDisablingBecomesInactive() async throws {
        let (c, p, _) = make()
        try await c.apply(profile())
        let cur = try #require(await p.installed)
        await p.simulateExternalChange(InstalledConfiguration(endpoint: cur.endpoint, isEnabled: false, name: cur.name))
        await c.refresh()
        #expect(await c.state == .inactive(profileID: "p1"))
    }

    @Test func restoreRemovesOnlyAndClearsRecord() async throws {
        let (c, p, s) = make()
        try await c.apply(profile())
        try await c.restore()
        #expect(await c.state == .systemDefault)
        #expect(await p.installed == nil)
        #expect(s.load() == nil)
    }

    @Test func restoreFailureReportsFailed() async throws {
        let (c, p, _) = make()
        try await c.apply(profile())
        await p.configure(removeError: .failed("denied"))
        await #expect(throws: DNSCoordinatorError.self) { try await c.restore() }
        if case .failed = await c.state {} else { Issue.record("expected failed") }
    }

    @Test func concurrentMutationIsRejectedNotInterleaved() async throws {
        let (c, p, _) = make()
        await p.configure(delay: .milliseconds(80))
        async let first: Void = c.apply(profile("a"))
        try await Task.sleep(for: .milliseconds(20))
        await #expect(throws: DNSCoordinatorError.busy) { try await c.apply(profile("b", .dot("dns.test.example", bootstrap: ["9.9.9.9"]))) }
        try await first
        #expect(await c.state == .activeVerified(profileID: "a"))
        #expect(await p.saveCount == 1)
    }

    @Test func restartRestoresStateFromStoreAndPlatform() async throws {
        let (c1, p, s) = make()
        try await c1.apply(profile())
        let c2 = DNSCoordinator(platform: p, store: s)
        await c2.refresh()
        #expect(await c2.state == .activeVerified(profileID: "p1"))
    }

    @Test func entitlementMissingKeepsSystemDefaultOnRefresh() async {
        let (c, p, _) = make()
        await p.configure(loadError: .entitlementMissing)
        await c.refresh()
        #expect(await c.state == .systemDefault)
    }

    @Test func applyWithoutEntitlementThrowsAndKeepsState() async {
        let (c, p, _) = make()
        await p.configure(loadError: .entitlementMissing)
        await #expect(throws: DNSCoordinatorError.platform(.entitlementMissing)) { try await c.apply(profile()) }
        #expect(await c.state == .systemDefault)
    }

    @Test func probeFailureDegradesAndRecovers() async throws {
        let (c, _, _) = make()
        try await c.apply(profile())
        await c.noteProbe(success: false, detail: "Timed out")
        #expect(await c.state == .degraded(profileID: "p1", reason: "Timed out"))
        await c.noteProbe(success: true, detail: "")
        try await Task.sleep(for: .milliseconds(50))
        #expect(await c.state == .activeVerified(profileID: "p1"))
    }

    @Test func stateStreamEmitsCurrentThenChanges() async throws {
        let (c, _, _) = make()
        let stream = await c.states()
        var it = stream.makeAsyncIterator()
        #expect(await it.next() == .systemDefault)
        try await c.apply(profile())
        var last: DNSState?
        while let s = await it.next() { last = s; if case .activeVerified = s { break } }
        #expect(last == .activeVerified(profileID: "p1"))
    }
}

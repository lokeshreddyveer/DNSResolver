import DNSCore
import DNSProviders
import Foundation
import Testing
@testable import DNSProxyCore

/// The incident: an upgraded extension was started with a saved DNSCrypt resolver the policy refuses, aborted its start, never
/// registered its control channel, and the app could not repair it. These pin the fix.
@Suite struct MigrationRecoveryTests {
    func legacyDNSCrypt() -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "Quad9", serverName: "2.dnscrypt-cert.quad9.net", addresses: ["9.9.9.9"], port: 8443, transport: .dnscrypt)
        c.profileID = "quad9.recommended.dnscrypt"
        return c
    }
    func good() -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "Quad9", serverName: "dns.quad9.net", addresses: ["9.9.9.9"], port: 853, transport: .tls)
        c.profileID = "quad9.recommended.tls"
        return c
    }
    func store() -> ProxyStore { ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("dnsmig-\(UUID().uuidString)")) }
    func runtime(_ st: ProxyStore? = nil) -> ProxyRuntime {
        ProxyRuntime(store: st ?? store(), makeUpstream: { _ in AtomicSwitchTests.Tagged(5) }, verificationTimeout: .seconds(1), extensionBuild: "test")
    }
    func rcode(_ rt: ProxyRuntime) async -> UInt8? {
        guard let r = await rt.pipeline.resolve(makeQuery("example.org")) else { return nil }
        return [UInt8](r)[3] & 0x0F
    }

    // MARK: startup

    @Test func startWithARejectedSavedResolverComesUpFailClosedInsteadOfAborting() async {
        let rt = runtime()
        let outcome = rt.start(options: legacyDNSCrypt().legacyProviderConfiguration)
        guard case .failClosed(let rejected, let reason) = outcome else { Issue.record("\(outcome)"); return }
        #expect(rejected?.transport == .dnscrypt && reason.contains("DNSCrypt"))
        #expect(await rcode(rt) == 2)                       // SERVFAIL: nothing is forwarded anywhere
        let report = await rt.statusReport()
        #expect(report.applied == nil && report.failClosedReason != nil)
    }

    @Test func startWithNoConfigurationAtAllIsAlsoFailClosed() async {
        let rt = runtime()
        guard case .failClosed(let rejected, _) = rt.start(options: nil) else { Issue.record("not fail-closed"); return }
        #expect(rejected == nil)
        #expect(await rcode(rt) == 2)
    }

    @Test func aRejectedSavedResolverIsNeverStartedEvenIfAlsoPersisted() async throws {
        let st = store()
        try st.saveUpstream(legacyDNSCrypt())              // e.g. written by an old build
        let rt = runtime(st)
        guard case .failClosed = rt.start(options: legacyDNSCrypt().legacyProviderConfiguration) else { Issue.record("started a refused resolver"); return }
    }

    @Test func aValidSavedResolverStillStartsNormally() {
        let rt = runtime()
        #expect(rt.start(options: good().legacyProviderConfiguration) == .resolver(good()))
    }

    @Test func aRejectedOptionFallsBackToTheLastVerifiedResolverNotToAnythingElse() throws {
        let st = store(); try st.saveUpstream(good())
        let rt = runtime(st)
        #expect(rt.start(options: legacyDNSCrypt().legacyProviderConfiguration) == .resolver(good()))
    }

    // MARK: recovery without XPC being needed first, and with it

    @Test func failClosedProxyAcceptsAMigrationOverTheControlChannel() async throws {
        let rt = runtime()
        _ = rt.start(options: legacyDNSCrypt().legacyProviderConfiguration)
        let ack = await rt.switchResolver(try JSONEncoder().encode(good()), generation: 42)
        #expect(ack.isApplied)
        #expect(await rcode(rt) == 0)
        let r = await rt.statusReport()
        #expect(r.failClosedReason == nil && r.applied?.displayName == "Quad9")
    }

    @Test func aFailedMigrationLeavesTheProxyFailClosedNotOpen() async throws {
        let rt = ProxyRuntime(store: store(), makeUpstream: { _ in AtomicSwitchTests.Tagged(1, works: false) }, verificationTimeout: .milliseconds(200), extensionBuild: "t")
        _ = rt.start(options: legacyDNSCrypt().legacyProviderConfiguration)
        let ack = await rt.switchResolver(try JSONEncoder().encode(good()), generation: 7)
        #expect(ack.outcome == .failedVerification)
        #expect(await rcode(rt) == 2)
        #expect(await rt.statusReport().failClosedReason != nil)
    }

    @Test func migrationCannotChooseARefusedResolver() async throws {
        let rt = runtime()
        _ = rt.start(options: nil)
        let ack = await rt.switchResolver(try JSONEncoder().encode(legacyDNSCrypt()), generation: 9)
        #expect(ack.outcome == .rejectedPolicy)
        #expect(await rcode(rt) == 2)
    }

    @Test func recoveryPlanTable() {
        typealias P = ProxyRecovery
        #expect(P.plan(running: false, controlReachable: false, savedConfigurationUsable: true) == .startFresh)
        #expect(P.plan(running: false, controlReachable: false, savedConfigurationUsable: false) == .startFresh)
        #expect(P.plan(running: true, controlReachable: true, savedConfigurationUsable: true) == .switchInPlace)
        #expect(P.plan(running: true, controlReachable: true, savedConfigurationUsable: false) == .switchInPlace)
        // XPC unreachable + a usable saved resolver: never restart on our own.
        #expect(P.plan(running: true, controlReachable: false, savedConfigurationUsable: true) == .refuseNeedsRepair)
        // XPC unreachable + unusable saved resolver: the proxy is not serving it anyway, so the replacement is saved and started.
        #expect(P.plan(running: true, controlReachable: false, savedConfigurationUsable: false) == .refuseNeedsRepair, "a running proxy with an unreachable control channel is never restarted without the user's choice")
    }

    // MARK: saved configuration inspection

    @Test func inspectTellsNothingValidAndRejectedApart() {
        #expect(DNSProxyConfiguration.inspect(providerConfiguration: nil) == .none)
        #expect(DNSProxyConfiguration.inspect(providerConfiguration: [:]) == .none)
        #expect(DNSProxyConfiguration.inspect(providerConfiguration: good().legacyProviderConfiguration) == .valid(good()))
        if case .rejected(let c) = DNSProxyConfiguration.inspect(providerConfiguration: legacyDNSCrypt().legacyProviderConfiguration) { #expect(c.transport == .dnscrypt) }
        else { Issue.record("legacy not reported as rejected") }
        var plain = DNSProxyConfiguration(displayName: "p", serverName: "", addresses: ["9.9.9.9"], port: 53, transport: .cleartext)
        plain.profileID = "x.y.cleartext"
        if case .rejected = DNSProxyConfiguration.inspect(providerConfiguration: plain.legacyProviderConfiguration) {} else { Issue.record("plain DNS not rejected") }
    }

    // MARK: migration choices (offered, never applied)

    @Test func migrationOffersOnlySupportedEncryptedProtocolsOfTheSameProvider() {
        let options = ResolverMigration.options(for: legacyDNSCrypt())
        #expect(!options.isEmpty)
        #expect(options.allSatisfy { $0.transport.isAllowed && $0.transport.isEncrypted && $0.transport != .dnscrypt })
        #expect(options.allSatisfy { $0.profile.id.hasPrefix("quad9.recommended.") })
        #expect(options.contains { $0.transport == .tls } && options.contains { $0.transport == .https })
    }

    @Test func migrationForAnUnknownOrCustomResolverOffersNothingAndPicksNothing() {
        var custom = legacyDNSCrypt(); custom.profileID = "custom-1234"
        #expect(ResolverMigration.options(for: custom).isEmpty)
        custom.profileID = nil
        #expect(ResolverMigration.options(for: custom).isEmpty)
    }

    @Test func coordinatorKeepsTheLegacyResolverUntilTheUserMigrates() async throws {
        let mock = MockDNSProxyPlatform(); let records = InMemoryProxyRecordStore(); records.save(legacyDNSCrypt())
        let c = DNSCoordinator(platform: MockDNSPlatform(), store: InMemoryAppliedStateStore(), proxy: mock, proxyStore: records)
        await c.refresh()
        if case .conflicting = await c.state {} else { Issue.record("not a conflict") }
        #expect(c.legacyProxyConfiguration?.transport == .dnscrypt)
        #expect(mock.current == nil && mock.activations == 0)          // refresh alone started nothing

        let choice = try #require(ResolverMigration.options(for: legacyDNSCrypt()).first { $0.transport == .tls })
        try await c.applyViaProxy(choice.profile)                       // the user's explicit choice
        #expect(mock.current?.transport == .tls && mock.current?.isPermitted == true)      // the proxy only ever saw the replacement
        #expect(c.legacyProxyConfiguration == nil && c.proxyRecord?.transport == .tls)
        if case .protectedByProxy = await c.state {} else { Issue.record("not protected after migration") }
    }

    @Test func applyingAPlainOrDNSCryptProfileIsRefusedBeforeTheProxySeesIt() async {
        let mock = MockDNSProxyPlatform()
        let c = DNSCoordinator(platform: MockDNSPlatform(), store: InMemoryAppliedStateStore(), proxy: mock, proxyStore: InMemoryProxyRecordStore())
        let plain = DNSProfile(id: "p", name: "p", endpoint: ResolverEndpoint(transport: .cleartext, addresses: ["9.9.9.9"]))
        await #expect(throws: (any Error).self) { try await c.applyViaProxy(plain) }
        #expect(mock.current == nil)
    }
}

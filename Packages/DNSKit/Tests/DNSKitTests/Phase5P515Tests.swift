import DNSCore
import DNSFilterCore
import Darwin
import Foundation
import NetworkExtension
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

// Phase 5, P5-15: the configuration the app gives macOS (kept in a file every local account can read) carries no resolver. The
// extension runs from its own root-only store and the app's verified switch; with nothing saved it waits, refusing lookups.

/// A custom resolver whose identifying values are distinctive, so their absence can be checked by value.
private func customResolver() -> DNSProxyConfiguration {
    var c = DNSProxyConfiguration(displayName: "Kai's resolver p5x", serverName: "dns.p515.test", addresses: ["192.0.2.53"], port: 443,
                                  transport: .https, path: "/dns-query/acct7Qz9p515")
    c.profileID = "PROFILE-p515-\(UUID().uuidString.prefix(8))"
    return c
}
private func secrets(_ c: DNSProxyConfiguration) -> [String] { ["acct7Qz9p515", c.profileID!, "Kai's resolver p5x", "/dns-query/acct7Qz9p515"] }
private func storeDir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("p515-\(UUID().uuidString)", isDirectory: true) }
private func runtime(_ dir: URL, works: Bool = true) -> ProxyRuntime {
    ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in AtomicSwitchTests.Tagged(5, works: works) },
                 verificationTimeout: .seconds(1), extensionBuild: "test")
}
private func rcode(_ rt: ProxyRuntime) async -> UInt8? {
    guard let r = await rt.pipeline.resolve(makeQuery("example.org")) else { return nil }
    return [UInt8](r)[3] & 0x0F
}
private func apply(_ rt: ProxyRuntime, _ c: DNSProxyConfiguration, gen: UInt64) async -> UpstreamSwitchAck {
    await rt.switchResolver(try! JSONEncoder().encode(c), generation: gen)
}
private func contains(_ data: Data, _ s: String) -> Bool { data.range(of: Data(s.utf8)) != nil }

@Suite("P5-15 · what macOS is given")
struct P515MinimizationTests {
    @Test func theSystemCopyHoldsOnlyAllowlistedValues() {
        let v = SystemProxyConfiguration.values
        #expect(Set(v.keys) == SystemProxyConfiguration.allowedKeys)
        #expect(v[SystemProxyConfiguration.formatKey] as? Int == 2)
        #expect(SystemProxyConfiguration.allowlisted(["format": 2, "proxyConfiguration": Data(), "path": "/x"]).keys.sorted() == ["format"])
    }

    @Test func theSavedProtocolCarriesNoResolverDetailEvenArchived() throws {
        let c = customResolver()
        let p = DNSProxyController.makeProtocol()
        #expect(p.providerBundleIdentifier == DNSProxyController.extensionBundleID)
        #expect(Set((p.providerConfiguration ?? [:]).keys).isSubset(of: SystemProxyConfiguration.allowedKeys))
        let archived = try NSKeyedArchiver.archivedData(withRootObject: p, requiringSecureCoding: true)
        for s in secrets(c) { #expect(!contains(archived, s)) }
        #expect(!contains(archived, "proxyConfiguration"))
        // Control: the form Build 74 saved does carry them, so the check above would see them.
        let legacy = NEDNSProxyProviderProtocol(); legacy.providerConfiguration = c.legacyProviderConfiguration
        let old = try NSKeyedArchiver.archivedData(withRootObject: legacy, requiringSecureCoding: true)
        #expect(contains(old, "acct7Qz9p515") && contains(old, c.profileID!))
    }

    @Test func anOlderSavedCopyIsRecognisedAndTheMinimalOneIsNot() {
        let c = customResolver()
        #expect(SystemProxyConfiguration.needsMinimizing(c.legacyProviderConfiguration, savedDescription: "DNS Resolver · \(c.displayName)"))
        #expect(SystemProxyConfiguration.needsMinimizing(c.legacyProviderConfiguration, savedDescription: SystemProxyConfiguration.description))
        #expect(SystemProxyConfiguration.needsMinimizing(SystemProxyConfiguration.values, savedDescription: "DNS Resolver · Quad9"))
        #expect(!SystemProxyConfiguration.needsMinimizing(SystemProxyConfiguration.values, savedDescription: SystemProxyConfiguration.description))
        #expect(!SystemProxyConfiguration.needsMinimizing(nil, savedDescription: nil))
    }

    @Test func theOlderCopyIsRemovedOnlyAfterTheExtensionConfirmsItsOwnSave() {
        func ack(_ o: UpstreamSwitchAck.Outcome, _ persisted: Bool?) -> UpstreamSwitchAck {
            var a = UpstreamSwitchAck(requestGeneration: 1, outcome: o, detail: "", current: nil); a.persisted = persisted; return a
        }
        #expect(MacOSDNSProxyPlatform.mayMinimizeSystemCopy(after: ack(.applied, true)))
        #expect(!MacOSDNSProxyPlatform.mayMinimizeSystemCopy(after: ack(.applied, false)))      // not saved: keep the old copy
        #expect(!MacOSDNSProxyPlatform.mayMinimizeSystemCopy(after: ack(.applied, nil)))        // a repeated reply says nothing
        #expect(!MacOSDNSProxyPlatform.mayMinimizeSystemCopy(after: ack(.failedVerification, true)))
    }

    @Test func build74ReadsTheMinimalCopyAsNoResolverAndFallsBackToItsStore() {
        // The same decoder Build 74's extension runs (unchanged since): the minimal copy is "nothing saved", so a rollback starts
        // from the store this build keeps (shown below), never from a half-read configuration.
        #expect(DNSProxyConfiguration.inspect(providerConfiguration: SystemProxyConfiguration.values) == .none)
        #expect(DNSProxyConfiguration(providerConfiguration: SystemProxyConfiguration.values) == nil)
    }
}

@Suite("P5-15 · startup and recovery without the app")
struct P515StartupTests {
    @Test func aFirstStartWithNothingSavedWaitsAndRefusesEveryLookup() async {
        let rt = runtime(storeDir())
        guard case .failClosed(rejected: .none, reason: let reason) = rt.start(options: SystemProxyConfiguration.values) else { Issue.record("did not wait"); return }
        #expect(reason == ProxyRuntime.awaitingConfigurationReason)
        #expect(await rcode(rt) == 2)                                                        // SERVFAIL: refused, nothing forwarded
        let r = await rt.statusReport()
        #expect(r.awaitingConfiguration == true && r.applied == nil)
    }

    @Test func theAppsVerifiedSwitchEndsTheWaitAndIsSavedInFull() async throws {
        let dir = storeDir(), c = customResolver()
        let rt = runtime(dir)
        _ = rt.start(options: SystemProxyConfiguration.values)
        let a = await apply(rt, c, gen: 10)
        #expect(a.isApplied && a.persisted == true)
        #expect(await rcode(rt) == 0)
        let r = await rt.statusReport()
        #expect(r.awaitingConfiguration == nil && r.failClosedReason == nil)
        let saved = try #require(ProxyStore(directory: dir).loadUpstream())
        #expect(saved == c && saved.path == c.path && saved.profileID == c.profileID)
    }

    @Test func aRebootBeforeTheAppOpensStartsTheSavedCustomResolver() async {
        let dir = storeDir(), c = customResolver()
        let first = runtime(dir); _ = first.start(options: SystemProxyConfiguration.values); _ = await apply(first, c, gen: 10); first.stop()
        let afterReboot = runtime(dir)                                                       // a new process; no app, minimal options
        #expect(afterReboot.start(options: SystemProxyConfiguration.values) == .resolver(c))
        #expect(await rcode(afterReboot) == 0)
        afterReboot.stop()
    }

    @Test func anExtensionRestartKeepsServingTheSavedResolver() async {
        let dir = storeDir(), c = customResolver()
        let rt = runtime(dir); _ = rt.start(options: SystemProxyConfiguration.values); _ = await apply(rt, c, gen: 10)
        rt.stop()
        #expect(rt.start(options: SystemProxyConfiguration.values) == .resolver(c))
        #expect(await rcode(rt) == 0)
        rt.stop()
    }

    @Test func aFailedVerificationLeavesTheProxyWaitingAndSavesNothing() async {
        let dir = storeDir()
        let rt = runtime(dir, works: false)
        _ = rt.start(options: SystemProxyConfiguration.values)
        let a = await apply(rt, customResolver(), gen: 10)
        #expect(!a.isApplied)
        #expect(await rt.statusReport().awaitingConfiguration == true)
        #expect(ProxyStore(directory: dir).loadUpstream() == nil)
        #expect(await rcode(rt) == 2)
    }

    @Test func aDamagedOrUnreadableSavedResolverWaitsInsteadOfGuessing() async throws {
        let damaged = storeDir(), c = customResolver()
        let w = runtime(damaged); _ = w.start(options: SystemProxyConfiguration.values); _ = await apply(w, c, gen: 10); w.stop()
        try Data("{not json".utf8).write(to: damaged.appendingPathComponent("upstream.json"))
        guard case .failClosed(rejected: .none, reason: let why) = runtime(damaged).start(options: SystemProxyConfiguration.values) else { Issue.record("used a damaged save"); return }
        #expect(why == ProxyRuntime.awaitingConfigurationReason)

        let locked = storeDir()
        let l = runtime(locked); _ = l.start(options: SystemProxyConfiguration.values); _ = await apply(l, c, gen: 10); l.stop()
        chmod(locked.path, 0o000); defer { chmod(locked.path, 0o700) }
        guard case .failClosed(rejected: .none, reason: _) = runtime(locked).start(options: SystemProxyConfiguration.values) else { Issue.record("not waiting"); return }
    }

    @Test func theSavedPolicyRoutesAndExceptionsLoadWithoutTheApp() async throws {
        let dir = storeDir(), c = customResolver()
        let store = ProxyStore(directory: dir)
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]
        try store.savePolicy(filter: FilterBlob.encode(compiled("||blocked.p515.test^\n")),
                             runtime: e.encode(FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)), version: 4)
        try store.saveUpstream(c)
        let rt = runtime(dir)
        #expect(rt.start(options: SystemProxyConfiguration.values) == .resolver(c))
        let r = await rt.statusReport()
        #expect(r.policyVersion == 4 && r.filteringEnabled && r.filterRules >= 1)
        rt.stop()
    }
}

@Suite("P5-15 · upgrade from Build 74 and rollback")
struct P515UpgradeTests {
    @Test func anUpgradeWithTheOlderCopyAndAStoreUsesTheStore() async throws {
        let dir = storeDir(), c = customResolver()
        var older = c; older.displayName = "older"
        try ProxyStore(directory: dir).saveUpstream(c)
        #expect(runtime(dir).start(options: older.legacyProviderConfiguration) == .resolver(c))
    }

    @Test func anUpgradeWithOnlyTheOlderCopyStillStartsItsResolver() {
        // Build 74 saved the whole resolver with macOS; until the app confirms the extension's own save, that copy keeps DNS working.
        let c = customResolver()
        #expect(runtime(storeDir()).start(options: c.legacyProviderConfiguration) == .resolver(c))
    }

    @Test func aRollbackToBuild74FindsTheResolverThisBuildSaved() async throws {
        // Build 74's start: inspect(options) → .none for the minimal copy → its saved upstream.json. The store format is unchanged,
        // so what this build saved is what Build 74 reads; re-upgrading reads it back the same way.
        let dir = storeDir(), c = customResolver()
        let rt = runtime(dir); _ = rt.start(options: SystemProxyConfiguration.values); _ = await apply(rt, c, gen: 10); rt.stop()
        let raw = try Data(contentsOf: dir.appendingPathComponent("upstream.json"))
        #expect(try JSONDecoder().decode(DNSProxyConfiguration.self, from: raw) == c)
        #expect(runtime(dir).start(options: SystemProxyConfiguration.values) == .resolver(c))
    }
}

import CryptoKit
import DNSCore
@testable import DNSFilterCore
import Foundation
@testable import Persistence
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

// Phase 7, Batch 7D: a change that keeps the filter (settings only, or the same filter sent again) is saved by cloning the latest
// generation and replacing its header, settings and checksum, so the filter is not written again. The file it leaves is the one a
// full save writes, byte for byte, so the format, the checks, the fallback and older builds' reading are unchanged; these pin that,
// and every way the new path can fail. Synthetic names and temporary stores only.

@Suite(.serialized) struct Phase7PersistenceTests {
    func dir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("p7d-\(UUID().uuidString)") }
    let rules = "||ads.example^\n||tracker.example^\n@@||ok.ads.example^\n||*.wild.example^\n"
    func settings(enabled: Bool = true, _ mode: BlockMode = .nxdomain, routing: RoutingPolicy? = nil) -> Data {
        var r = FilterSettings.Runtime(enabled: enabled, blockMode: mode, cacheEnabled: false)
        r.routing = routing
        return try! JSONEncoder.sorted.encode(r)
    }
    /// Settings that differ for every `v` (identical settings are acknowledged without a save).
    func distinct(_ v: Int) -> Data {
        var r = FilterSettings.Runtime(enabled: v % 2 == 0, blockMode: .nxdomain, cacheEnabled: false)
        r.rebindingExceptions = ["v\(v).example"]
        return try! JSONEncoder.sorted.encode(r)
    }
    func runtime(_ store: ProxyStore) -> ProxyRuntime { ProxyRuntime(store: store, makeUpstream: { _ in HeldUpstream(7, hold: false) }) }
    func apply(_ rt: ProxyRuntime, _ f: Data, _ s: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in rt.applyPolicy(filter: f, runtime: s, version: v) { c.resume(returning: $0) } }
    }
    func file(_ d: URL, _ name: String = "policy.bin") -> Data? { try? Data(contentsOf: d.appendingPathComponent(name)) }
    func saved(_ d: URL, _ name: String = "policy.bin") -> ProxyStore.PersistedPolicy? { file(d, name).flatMap { ProxyStore.decodePolicy($0) } }
    func inode(_ d: URL, _ name: String = "policy.bin") -> UInt64? {
        var s = stat(); return lstat(d.appendingPathComponent(name).path, &s) == 0 ? UInt64(s.st_ino) : nil
    }
    func mode(_ d: URL, _ name: String) -> mode_t? {
        var s = stat(); return lstat(d.appendingPathComponent(name).path, &s) == 0 ? s.st_mode & 0o777 : nil
    }
    func damage(_ d: URL, at offset: Int) throws {
        var bytes = try #require(file(d))
        bytes[offset] ^= 0x40
        try bytes.write(to: d.appendingPathComponent("policy.bin"))
    }
    /// The steps the in-place save reached, recorded through its test seam.
    final class Steps: @unchecked Sendable {
        private let lock = NSLock(); private var list: [String] = []
        var stopAt: String?
        func record(_ s: String) -> Bool { lock.withLock { list.append(s) }; return s != stopAt }
        var all: [String] { lock.withLock { list } }
    }
    func store(_ d: URL, _ steps: Steps) -> ProxyStore {
        let s = ProxyStore(directory: d)
        s.keepingFilterStep = { steps.record($0) }
        return s
    }
    /// A store at version 1 with a filter and settings, written by a full save.
    func seeded() throws -> (URL, Data) {
        let d = dir(), blob = FilterBlob.encode(compiled(rules))
        try ProxyStore(directory: d).savePolicy(filter: blob, runtime: settings(), version: 1)
        return (d, blob)
    }

    @Test func aSettingsOnlySaveLeavesExactlyTheFileAFullSaveWrites() throws {
        let (d, blob) = try seeded()
        let steps = Steps(), s = store(d, steps)
        try s.savePolicy(filter: nil, runtime: settings(enabled: false, .nullAddress), version: 2, expectedVersion: 1)
        #expect(steps.all == ["cloned", "checked", "written"], "the in-place path was taken")
        let expected = ProxyStore.encodePolicy(.init(version: 2, filter: blob, runtime: settings(enabled: false, .nullAddress)))
        #expect(file(d) == expected, "byte for byte what a full save writes: same format, readable by every earlier build")
        let p = try #require(saved(d))
        #expect(p.version == 2 && p.filter == blob)
        #expect(file(d, "policy.prev.bin") == ProxyStore.encodePolicy(.init(version: 1, filter: blob, runtime: settings())), "the previous generation is the fallback")
        #expect(!FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.next.tmp").path))
    }

    @Test func theSavedFileIsANewFileReplacedByOneRenameAndStaysOwnerOnly() throws {
        let (d, _) = try seeded()
        let before = inode(d)
        try store(d, Steps()).savePolicy(filter: nil, runtime: settings(enabled: false), version: 2, expectedVersion: 1)
        #expect(inode(d) != before, "a new file took the name; the old one was never written in place")
        #expect(mode(d, "policy.bin") == 0o600 && mode(d, "policy.prev.bin") == 0o600)
    }

    @Test func longerAndShorterSettingsAndKeptSettingsAllRoundTrip() throws {
        let (d, blob) = try seeded()
        let long = settings(routing: RoutingPolicy(routes: (0..<200).map { DomainRoute(domain: "r\($0).example", network: .publicInternet, target: "R") },
                                                   targets: ["R": DNSProxyConfiguration(displayName: "R", serverName: "r.resolver.example", addresses: ["192.0.2.30"], port: 853, transport: .tls)]))
        let s = store(d, Steps())
        try s.savePolicy(filter: nil, runtime: long, version: 2, expectedVersion: 1)
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 2, filter: blob, runtime: long)))
        try s.savePolicy(filter: nil, runtime: settings(), version: 3, expectedVersion: 2)
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 3, filter: blob, runtime: settings())), "shorter settings: the file is cut to size")
        try s.savePolicy(filter: nil, runtime: nil, version: 4, expectedVersion: 3)
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 4, filter: blob, runtime: settings())), "nothing given: only the version changes")
    }

    @Test(arguments: [30, 200, -40])     // inside the filter, deeper in the filter, inside the settings (from the end)
    func aDamagedLatestIsNeverKeptAndNothingChanges(offset: Int) async throws {
        let (d, _) = try seeded()
        let size = try #require(file(d)).count
        try damage(d, at: offset >= 0 ? offset : size + offset)
        let damaged = file(d), steps = Steps()
        let rt = runtime(store(d, steps))
        rt.loadPersisted()                                   // starts from the fallback generation
        #expect(await apply(rt, Data(), settings(enabled: false), 5) == ProxyControl.fullPolicyRequiredReply)
        #expect(file(d) == damaged, "nothing written")
        #expect(steps.all == ["cloned"], "verification failed before anything was written")
        #expect(!FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.next.tmp").path), "the unfinished clone is removed")
    }

    @Test func aLatestThatIsNotTheGenerationInForceIsRefusedAsBefore() throws {
        let (d, blob) = try seeded()
        let s = store(d, Steps())
        #expect(throws: ProxyStore.PolicyStoreError.baselineUnavailable) {
            try s.savePolicy(filter: nil, runtime: settings(enabled: false), version: 3, expectedVersion: 2)
        }
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 1, filter: blob, runtime: settings())))
    }

    @Test(arguments: ["cloned", "checked", "written"])
    func aFailureAtAnyStepFallsBackToTheFullSaveWithTheSameResult(step: String) throws {
        let (d, blob) = try seeded()
        let steps = Steps(); steps.stopAt = step
        try store(d, steps).savePolicy(filter: nil, runtime: settings(enabled: false), version: 2, expectedVersion: 1)
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 2, filter: blob, runtime: settings(enabled: false))))
        #expect(!FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.next.tmp").path))
    }

    @Test func anInterruptedSaveLeavesTheLatestAndItsLeftoverIsIgnoredThenReplaced() async throws {
        let (d, blob) = try seeded()
        // What a stop between the clone and the rename leaves: the latest untouched and a clone, written partly or not at all.
        try Data(repeating: 0xEE, count: 4096).write(to: d.appendingPathComponent("policy.next.tmp"))
        let rt = runtime(ProxyStore(directory: d))
        rt.loadPersisted()
        #expect(rt.currentPolicyVersion == 1)
        #expect(await rt.statusReport().policyDigest == PolicyFingerprint.blobDigest(blob))
        #expect(await apply(rt, Data(), settings(enabled: false), 2) == nil)
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 2, filter: blob, runtime: settings(enabled: false))))
        #expect(!FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.next.tmp").path), "the leftover is gone after the next save")
    }

    @Test func aSettingsChangeThroughTheRuntimeIsAppliedSavedAndRestored() async throws {
        let (d, blob) = try seeded()
        let steps = Steps()
        let rt = runtime(store(d, steps)); rt.loadPersisted()
        #expect(await apply(rt, Data(), settings(enabled: false, .nullAddress), 2) == nil)
        #expect(steps.all.contains("written"))
        #expect(await rt.statusReport().policyVersion == 2)
        let again = runtime(ProxyStore(directory: d)); again.loadPersisted()
        let r = await again.statusReport()
        #expect(r.policyVersion == 2 && r.policyDigest == PolicyFingerprint.blobDigest(blob) && r.filterRules == compiled(rules).totalRuleCount)
    }

    @Test func theSameFilterSentAgainIsKeptAndOnlyTheSettingsAreSaved() async throws {
        let (d, blob) = try seeded()
        let steps = Steps()
        let rt = runtime(store(d, steps)); rt.loadPersisted()
        #expect(await apply(rt, blob, settings(enabled: false), 2) == nil)
        #expect(steps.all == ["cloned", "checked", "written"], "the filter was not saved again")
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 2, filter: blob, runtime: settings(enabled: false))))
        let r = await rt.statusReport()
        #expect(r.policyVersion == 2 && r.policyDigest == PolicyFingerprint.blobDigest(blob) && r.filterRules == compiled(rules).totalRuleCount)
    }

    @Test func theSameFilterSentAgainOverADamagedLatestIsSavedWhole() async throws {
        let (d, blob) = try seeded()
        let rt = runtime(ProxyStore(directory: d)); rt.loadPersisted()
        try damage(d, at: 40)
        #expect(await apply(rt, blob, settings(enabled: false), 2) == nil, "the filter was sent whole, so nothing has to be kept")
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 2, filter: blob, runtime: settings(enabled: false))))
    }

    @Test func aDifferentFilterIsStillDecodedAndSavedWhole() async throws {
        let (d, _) = try seeded()
        let steps = Steps()
        let rt = runtime(store(d, steps)); rt.loadPersisted()
        let other = FilterBlob.encode(compiled("||other.example^\n"))
        #expect(await apply(rt, other, settings(), 2) == nil)
        #expect(steps.all.isEmpty, "a new filter takes the full save")
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 2, filter: other, runtime: settings())))
        #expect(await rt.statusReport().policyDigest == PolicyFingerprint.blobDigest(other))
        #expect(await apply(rt, Data("not a filter".utf8), settings(), 3) != nil, "a filter that is not the one in force is still validated")
        #expect(rt.currentPolicyVersion == 2)
    }

    @Test func settingsExactlyInForceAreAcknowledgedWithoutReadingOrWriting() async throws {
        let (d, blob) = try seeded()
        let steps = Steps()
        let rt = runtime(store(d, steps)); rt.loadPersisted()
        let before = (file(d), inode(d), file(d, "policy.prev.bin"))
        for v in 2...4 { #expect(await apply(rt, Data(), settings(), UInt64(v)) == nil, "acknowledged") }
        #expect(steps.all.isEmpty, "nothing cloned, read or written")
        #expect(file(d) == before.0 && inode(d) == before.1 && file(d, "policy.prev.bin") == before.2)
        #expect(await rt.statusReport().policyVersion == 1, "the version stays: memory and disk agree")
        #expect(await apply(rt, Data(), settings(), 1) == ProxyControl.stalePolicyReply, "versions still only go forward")
        // A real change after them is taken as usual, in place, and a restart finds it.
        #expect(await apply(rt, Data(), settings(enabled: false), 5) == nil)
        #expect(steps.all == ["cloned", "checked", "written"])
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 5, filter: blob, runtime: settings(enabled: false))))
        let again = runtime(ProxyStore(directory: d)); again.loadPersisted()
        #expect(again.currentPolicyVersion == 5)
        // The same settings as the restarted extension holds: nothing again.
        #expect(await apply(again, Data(), settings(enabled: false), 6) == nil && again.currentPolicyVersion == 5)
    }

    @Test func theSameFilterAndSettingsSentAgainAreStillSavedUnderTheirVersion() async throws {
        // The app records a full publication's version as its filter's; it must survive a restart, so this one is saved.
        let (d, blob) = try seeded()
        let steps = Steps()
        let rt = runtime(store(d, steps)); rt.loadPersisted()
        #expect(await apply(rt, blob, settings(), 2) == nil)
        #expect(steps.all == ["cloned", "checked", "written"], "kept filter, settings-sized save")
        let again = runtime(ProxyStore(directory: d)); again.loadPersisted()
        #expect(again.currentPolicyVersion == 2)
    }

    @Test func settingsWithoutRoutesKeepTheRoutesInForceAndChangeNothing() async throws {
        // What the app sends before its routes are reconciled: the extension keeps its routes, and with everything else the same
        // the settings it would save are the ones in force, so nothing is written.
        let (d, _) = try seeded()
        let clock = TestClock()
        let x = DomainException(id: "x", domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil,
                                expiry: ExceptionExpiry.starting(at: clock.now, for: 3600))
        let rt = ProxyRuntime(store: ProxyStore(directory: d), makeUpstream: { _ in HeldUpstream(7, hold: false) }, exceptionClock: { clock.now })
        rt.loadPersisted()
        var full = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false)
        full.routing = RoutingPolicy(exceptions: [x])
        full.temporaryExceptions = DomainException.legacyCopy([x], now: clock.now.wall)
        #expect(await apply(rt, Data(), try JSONEncoder.sorted.encode(full), 2) == nil)
        let held = file(d)
        var launch = full; launch.routing = nil
        #expect(await apply(rt, Data(), try JSONEncoder.sorted.encode(launch), 3) == nil)
        #expect(file(d) == held && rt.currentPolicyVersion == 2, "nothing written, version unchanged")
        #expect((await rt.statusReport().exceptionTerms?.left ?? [:])["x"] != nil, "the exception in force stays")
        var off = launch; off.enabled = false
        #expect(await apply(rt, Data(), try JSONEncoder.sorted.encode(off), 4) == nil)
        #expect(rt.currentPolicyVersion == 4 && saved(d)?.version == 4, "a real change still goes in and is saved")
        #expect((await rt.statusReport().exceptionTerms?.left ?? [:])["x"] != nil, "with the routes in force")
    }

    @Test func concurrentChangesLandInVersionOrderAndLeaveOneSoundGeneration() async throws {
        let (d, blob) = try seeded()
        let rt = runtime(ProxyStore(directory: d)); rt.loadPersisted()
        let replies = await withTaskGroup(of: (UInt64, String?).self) { g in
            for v in 2...21 { g.addTask { (UInt64(v), await self.apply(rt, Data(), self.distinct(v), UInt64(v))) } }
            return await g.reduce(into: [:]) { $0[$1.0] = $1.1 }
        }
        #expect(replies[21] == nil, "the newest is never refused")
        #expect(replies.values.allSatisfy { $0 == nil || $0 == ProxyControl.stalePolicyReply })
        let p = try #require(saved(d))
        #expect(p.version == 21 && p.filter == blob && p.runtime == distinct(21))
        #expect(saved(d, "policy.prev.bin") != nil)
        #expect(!FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.next.tmp").path))
    }

    @Test func theSplitFilesOfAnOlderBuildStillTakeTheFullPath() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let blob = FilterBlob.encode(compiled(rules))
        try blob.write(to: d.appendingPathComponent("filter.bin"))
        try settings().write(to: d.appendingPathComponent("runtime.json"))
        let steps = Steps()
        try store(d, steps).savePolicy(filter: nil, runtime: settings(enabled: false), version: 1)
        #expect(steps.all.isEmpty, "no envelope to clone")
        #expect(file(d) == ProxyStore.encodePolicy(.init(version: 1, filter: blob, runtime: settings(enabled: false))))
    }

    @Test func aGenerationWrittenWithUnsortedSettingsIsKeptAndRewrittenSorted() async throws {
        // Build 79 and 81 saved the settings as encoded then (keys in dictionary order); they are kept, then written sorted.
        let d = dir(), blob = FilterBlob.encode(compiled(rules))
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false)
        r.segmentActivation = ["a": .on, "b": .on, "c": .on]
        let unsorted = try JSONEncoder().encode(r)
        try ProxyStore(directory: d).savePolicy(filter: blob, runtime: unsorted, version: 7)
        let rt = runtime(ProxyStore(directory: d)); rt.loadPersisted()
        #expect(rt.currentPolicyVersion == 7)
        let sorted = try JSONEncoder.sorted.encode(r)
        #expect(await apply(rt, Data(), sorted, 8) == nil)
        #expect(saved(d)?.runtime == sorted)
    }

    @Test func sortedSettingsAreTheSameBytesWhateverTheDictionaryOrder() throws {
        var a = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false), b = a
        let keys = (0..<40).map { "seg\($0)" }
        for k in keys { a.segmentActivation[k] = .on }
        for k in keys.reversed() { b.segmentActivation[k] = .on }
        let c = DNSProxyConfiguration(displayName: "R", serverName: "r.resolver.example", addresses: ["192.0.2.30"], port: 853, transport: .tls)
        a.routing = RoutingPolicy(targets: Dictionary(uniqueKeysWithValues: keys.map { ($0, c) }))
        b.routing = RoutingPolicy(targets: Dictionary(uniqueKeysWithValues: keys.reversed().map { ($0, c) }))
        #expect(try JSONEncoder.sorted.encode(a) == JSONEncoder.sorted.encode(b))
    }

    @Test func unchangedPreferencesAreNotWrittenAgain() throws {
        let suite = TestPreferences.name("p7d")
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let filters = FilterSettingsStore(defaults: defaults)
        var s = FilterSettings(); s.listSchedules = ["a": "x", "b": "y", "c": "z"]
        filters.save(s)
        let first = defaults.data(forKey: "filter.settings.v1")
        filters.save(s)
        #expect(defaults.data(forKey: "filter.settings.v1") == first)
        #expect(filters.load() == s, "readable as before")
    }

    @Test func settingsThatOnlyLeaveTheRoutesToTheExtensionAreNoDifference() {
        var held = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false)
        held.routing = RoutingPolicy(exceptions: [])
        let record = AppliedPolicyRecord(fingerprint: "f", filterVersion: 1, rules: 1, rulesPerList: [:], unsupported: 0, runtime: held, filterDigest: "d")
        var launch = held; launch.routing = nil              // routes not reconciled yet at launch
        #expect(!record.settingsDiffer(from: launch))
        var off = launch; off.enabled = false
        #expect(record.settingsDiffer(from: off), "a real change still goes out")
        var routed = held; routed.routing = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R")])
        #expect(record.settingsDiffer(from: routed), "routes that differ, once named, still go out")
        #expect(!record.settingsDiffer(from: held))
    }

    @Test func temporaryExceptionsStillEndOnTimeAcrossSettingsOnlySaves() async throws {
        let (d, _) = try seeded()
        let clock = TestClock()
        let rt = ProxyRuntime(store: ProxyStore(directory: d), makeUpstream: { _ in HeldUpstream(7, hold: false) }, exceptionClock: { clock.now })
        rt.loadPersisted()
        let x = DomainException(id: "x", domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil,
                                expiry: ExceptionExpiry.starting(at: clock.now, for: 600))
        #expect(await apply(rt, Data(), settings(routing: RoutingPolicy(exceptions: [x])), 2) == nil)
        #expect(await apply(rt, Data(), settings(enabled: true, .nullAddress, routing: RoutingPolicy(exceptions: [x])), 3) == nil)
        #expect((await rt.statusReport().exceptionTerms?.left ?? [:])["x"] != nil, "in force before")
        clock.advance(601)
        let again = ProxyRuntime(store: ProxyStore(directory: d), makeUpstream: { _ in HeldUpstream(7, hold: false) }, exceptionClock: { clock.now })
        again.loadPersisted()
        #expect((await again.statusReport().exceptionTerms?.left ?? [:])["x"] == nil, "ended on time after a restart")
    }
}

/// Phase 7 Batch 7D: a filter rebuild that reuses the filter the extension holds (an automatic or manual list refresh, or the check when
/// the extension first reports at launch) compares the settings it would publish with the last acknowledged ones. Until this launch has
/// reconciled routes with the extension, or since the extension restarted, the app publishes no routes ("keep the extension's"). Build 81
/// compared those settings with acknowledged ones that name routes, found a difference and published settings that changed nothing; the
/// record then held no routes, so this happened once after every publication made with routes. Installed Build 81, 2026-12-22: version
/// 421 (the 11:01 list refresh) -> 422 at the next relaunch, then quiet. These run the app's own pieces: the route editor and the
/// settings composition it publishes, through the Phase 4 harness, and the comparison the rebuild makes.
@Suite(.serialized) @MainActor struct Phase7LaunchGuardTests {
    func base(_ h: ExceptionHarness) -> FilterSettings.Runtime {
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false)
        r.temporaryExceptions = h.legacyCopy          // the app keeps its settings' copy in step (mirrorLegacyExceptions)
        return r
    }
    func record(_ r: FilterSettings.Runtime) -> AppliedPolicyRecord {
        AppliedPolicyRecord(fingerprint: "f", filterVersion: 1, rules: 1, rulesPerList: [:], unsupported: 0, runtime: r, filterDigest: "d")
    }

    @Test(arguments: [false, true])        // no routes at all (the owner's case), or a temporary exception in the routes
    func aListRefreshBeforeRoutesAreReconciledPublishesNothingThatChangesNothing(withException: Bool) async {
        let h = ExceptionHarness(profiles: [:])
        if withException {
            await h.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 3600)
        } else {
            await h.editor.reconcile()
        }
        #expect(h.editor.reconciled)
        // A publication made with the routes reconciled (a list refresh, or any edit) is what the app records.
        let acknowledged = record(base(h).publishing(routing: h.editor.routingForPublication, now: Date()))
        #expect(acknowledged.runtime.routing != nil)
        // The app starts again; a rebuild runs before the routes are reconciled.
        h.relaunch()
        let atLaunch = base(h).publishing(routing: h.editor.routingForPublication, now: Date())
        #expect(h.editor.routingForPublication == nil && atLaunch.routing == nil)
        #expect(acknowledged.runtime != atLaunch, "Build 81's comparison: a difference, so it published")
        #expect(!acknowledged.settingsDiffer(from: atLaunch), "nothing but the routes it leaves to the extension: nothing to publish")
        // Real changes made before the routes are reconciled still go out.
        var off = base(h); off.enabled = false
        #expect(acknowledged.settingsDiffer(from: off.publishing(routing: h.editor.routingForPublication, now: Date())))
        var mode = base(h); mode.blockMode = .nullAddress
        #expect(acknowledged.settingsDiffer(from: mode.publishing(routing: h.editor.routingForPublication, now: Date())))
        var rebinding = base(h); rebinding.rebindingProtection = true
        #expect(acknowledged.settingsDiffer(from: rebinding.publishing(routing: h.editor.routingForPublication, now: Date())))
        // Once reconciled, the routes are named again: the same ones are no difference, changed ones are.
        await h.editor.reconcile()
        #expect(!acknowledged.settingsDiffer(from: base(h).publishing(routing: h.editor.routingForPublication, now: Date())))
        await h.editor.addException(domain: "more.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        #expect(acknowledged.settingsDiffer(from: base(h).publishing(routing: h.editor.routingForPublication, now: Date())),
                "a route or exception change still goes out")
    }

    @Test func afterTheExtensionRestartsTheSameHolds() async {
        let h = ExceptionHarness(profiles: [:])
        await h.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 3600)
        let acknowledged = record(base(h).publishing(routing: h.editor.routingForPublication, now: Date()))
        h.editor.extensionRestarted()
        let now = base(h).publishing(routing: h.editor.routingForPublication, now: Date())
        #expect(now.routing == nil && !acknowledged.settingsDiffer(from: now))
    }
}

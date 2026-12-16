import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

final class FailSwitch: @unchecked Sendable {
    private let lock = NSLock(); private var on = false
    var failing: Bool { get { lock.withLock { on } } set { lock.withLock { on = newValue } } }
}

/// Build 34 audit B34-02 / B34-05: what is live is what is durable, and persisted files are read within bounds.
@Suite struct DurableFirstTests {
    func dir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("durable34-\(UUID().uuidString)") }
    func blob(_ rules: String) -> Data { FilterBlob.encode(compiled(rules)) }
    func settings(_ on: Bool) -> Data {
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]
        return try! e.encode(FilterSettings.Runtime(enabled: on, blockMode: .nullAddress, cacheEnabled: true))
    }
    func apply(_ r: ProxyRuntime, _ f: Data, _ s: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in r.applyPolicy(filter: f, runtime: s, version: v) { c.resume(returning: $0) } }
    }

    @Test func aFailedWriteThenASettingsOnlyChangeNeverPairsNewSettingsWithAFilterThatIsNotLive() async throws {
        let d = dir(); let sw = FailSwitch()
        let store = ProxyStore(directory: d, writer: { data, url in if sw.failing { throw CocoaError(.fileWriteOutOfSpace) }; try data.write(to: url, options: .atomic) })
        let r = ProxyRuntime(store: store, extensionBuild: "t")
        let a = blob("||a.example^\n"), b = blob("||b.example^\n||c.example^\n")
        #expect(await apply(r, a, settings(true), 1) == nil)
        sw.failing = true
        let failed = await apply(r, b, settings(true), 2)
        #expect(failed != nil, "a change that could not be made durable is not acknowledged")
        #expect(r.pipeline.stats().filterRules == 1, "…and not put in force either: the previous filter A is still live")
        #expect(r.currentPolicyVersion == 1, "the version did not advance")
        sw.failing = false
        #expect(await apply(r, Data(), settings(false), 3) == nil)             // the settings-only toggle that used to pair B live with A on disk
        #expect(r.pipeline.stats().filterRules == 1 && !r.pipeline.stats().filteringEnabled)
        let again = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t"); again.loadPersisted()
        #expect(again.pipeline.stats().filterRules == 1, "restart restores exactly what was live: filter A")
        #expect(!again.pipeline.stats().filteringEnabled && again.currentPolicyVersion == 3)
        #expect(await apply(r, b, settings(true), 2) != nil, "v2 stays refused as stale once v3 is in force")
        #expect(await apply(r, b, settings(true), 4) == nil, "and the retry as a new version succeeds")
        #expect(r.pipeline.stats().filterRules == 2)
    }

    @Test func bothEnvelopesDamagedStartsEmptyHonestlyKeepsTheFilesAndRecoversOnTheNextPublication() async throws {
        let d = dir()
        let r = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        #expect(await apply(r, blob("||a.example^\n"), settings(true), 1) == nil)
        #expect(await apply(r, blob("||a.example^\n||b.example^\n"), settings(true), 2) == nil)
        for n in ["policy.bin", "policy.prev.bin"] { try Data("damaged".utf8).write(to: d.appendingPathComponent(n)) }
        let again = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t"); again.loadPersisted()
        #expect(again.pipeline.stats().filterRules == 0 && again.currentPolicyVersion == 0, "nothing complete exists: nothing is claimed to be in force")
        #expect(try Data(contentsOf: d.appendingPathComponent("policy.bin")) == Data("damaged".utf8), "the damaged files are not silently deleted or rewritten at load")
        // explicit recovery: the app publishes again (its own counter is floored by the extension's report, here 0)
        #expect(await apply(again, blob("||c.example^\n"), settings(true), 1) == nil)
        #expect(again.pipeline.stats().filterRules == 1)
        let third = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t"); third.loadPersisted()
        #expect(third.pipeline.stats().filterRules == 1 && third.currentPolicyVersion == 1)
    }

    @Test func legacyAndVersionedUpdatesRaceToAConsistentEndState() async throws {
        let d = dir()
        let r = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        #expect(await apply(r, blob("||seed.example^\n"), settings(true), 1) == nil)
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<12 {
                g.addTask { _ = await self.apply(r, self.blob("||v\(i).example^\n||w\(i).example^\n"), self.settings(i % 2 == 0), UInt64(10 + i)) }
                g.addTask { await withCheckedContinuation { c in r.applyFilter(self.blob("||legacy\(i).example^\n||x\(i).example^\n||y\(i).example^\n")) { _ in c.resume() } } }
            }
        }
        let live = (r.pipeline.stats().filterRules, r.pipeline.stats().filteringEnabled, r.currentPolicyVersion)
        let again = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t"); again.loadPersisted()
        #expect(again.pipeline.stats().filterRules == live.0 && again.pipeline.stats().filteringEnabled == live.1 && again.currentPolicyVersion == live.2,
                "what a restart loads is exactly what was live")
    }

    @Test func aFilterOnlyChangeKeepsTheSettingsInForce() async throws {
        let d = dir()
        let r = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        #expect(await apply(r, blob("||a.example^\n"), settings(true), 5) == nil)
        await withCheckedContinuation { c in r.applyFilter(blob("||a.example^\n||b.example^\n")) { _ in c.resume() } }
        #expect(r.pipeline.stats().filterRules == 2 && r.pipeline.stats().filteringEnabled, "the filter changed, the settings stayed")
        let p = try #require(ProxyStore(directory: d).loadPolicy())
        #expect(p.runtime == settings(true) && p.version == 6)
    }

    @Test func anImplausiblyLargeEnvelopeIsRefusedWithoutBeingRead() throws {
        let d = dir()
        let store = ProxyStore(directory: d)
        try store.savePolicy(filter: blob("||a.example^\n"), runtime: settings(true), version: 1)
        try store.savePolicy(filter: blob("||a.example^\n||b.example^\n"), runtime: settings(true), version: 2)
        let url = d.appendingPathComponent("policy.bin")
        let h = try FileHandle(forWritingTo: url); try h.truncate(atOffset: UInt64(ProxyStore.maxEnvelope) + 1); try h.close()     // sparse: costs no disk or memory
        let p = try #require(store.loadPolicy(), "the previous complete generation is used instead")
        #expect(p.version == 1)
        try? FileManager.default.removeItem(at: d.appendingPathComponent("policy.prev.bin"))
        #expect(ProxyStore(directory: d).loadPolicy() == nil, "no complete generation: nothing is loaded")
    }
}

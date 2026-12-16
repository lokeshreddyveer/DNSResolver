import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Build 33 audit B33-01/02/05: the filter and its settings are one persisted generation, written in one atomic step; every
/// publication, runtime-only ones included, is one ordered stream; a restart resumes from a complete snapshot only.
@Suite struct PolicyPersistenceTests {
    func dir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("policy34-\(UUID().uuidString)") }
    func blob(_ rules: String) -> Data { FilterBlob.encode(compiled(rules)) }
    func settings(_ on: Bool, mode: BlockMode = .nullAddress) -> Data {
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]        // the same bytes every time, so equality means equality
        return try! e.encode(FilterSettings.Runtime(enabled: on, blockMode: mode, cacheEnabled: true))
    }
    func apply(_ r: ProxyRuntime, _ f: Data, _ s: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in r.applyPolicy(filter: f, runtime: s, version: v) { c.resume(returning: $0) } }
    }

    @Test func aSavedPolicyComesBackAsOneGeneration() throws {
        let store = ProxyStore(directory: dir())
        let b = blob("||a.example^\n")
        try store.savePolicy(filter: b, runtime: settings(true), version: 7)
        let p = try #require(store.loadPolicy())
        #expect(p.version == 7 && p.filter == b && p.runtime == settings(true))
    }

    @Test func aFailedWriteLeavesTheWholePreviousGenerationNotAMix() throws {
        let d = dir()
        let store = ProxyStore(directory: d)
        let one = blob("||one.example^\n")
        try store.savePolicy(filter: one, runtime: settings(true), version: 1)
        // The next save fails at the disk: a failure between "the filter" and "the settings" is no longer possible, because there is
        // one file; whatever the failure, the reader sees generation 1 complete.
        let failing = ProxyStore(directory: d, writer: { _, _ in throw CocoaError(.fileWriteOutOfSpace) })
        #expect(throws: (any Error).self) { try failing.savePolicy(filter: blob("||two.example^\n||three.example^\n"), runtime: settings(false), version: 2) }
        let p = try #require(ProxyStore(directory: d).loadPolicy())
        #expect(p.version == 1 && p.filter == one && p.runtime == settings(true))
    }

    @Test func aTornOrDamagedLatestFallsBackToTheLastCompleteGeneration() throws {
        let d = dir()
        let store = ProxyStore(directory: d)
        let one = blob("||one.example^\n")
        try store.savePolicy(filter: one, runtime: settings(true), version: 1)
        try store.savePolicy(filter: blob("||two.example^\n||three.example^\n"), runtime: settings(false), version: 2)
        let latest = d.appendingPathComponent("policy.bin")
        var bytes = try Data(contentsOf: latest)
        bytes[bytes.count / 2] ^= 0xFF                                  // a flipped byte: the checksum must catch it
        try bytes.write(to: latest)
        let p = try #require(ProxyStore(directory: d).loadPolicy())
        #expect(p.version == 1 && p.filter == one, "the previous complete generation, never half of each")
        try Data(bytes.prefix(20)).write(to: latest)                    // truncated
        #expect(ProxyStore(directory: d).loadPolicy()?.version == 1)
        try Data().write(to: d.appendingPathComponent("policy.prev.bin"))
        #expect(ProxyStore(directory: d).loadPolicy() == nil, "nothing complete: nothing is loaded, and the old split files are not trusted")
    }

    @Test func theSplitFilesOfBuild33AreUsedOnlyWhenNoEnvelopeExists() throws {
        let d = dir()
        let store = ProxyStore(directory: d)
        let legacyBlob = blob("||legacy.example^\n")
        try store.saveFilter(legacyBlob)
        try store.saveRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true))
        let legacy = try #require(store.loadPolicy())
        #expect(legacy.version == 0 && legacy.filter == legacyBlob)
        try store.savePolicy(filter: blob("||new.example^\n"), runtime: settings(false), version: 3)
        #expect(store.loadPolicy()?.version == 3, "once an envelope exists the old files are ignored")
    }

    @Test func aRuntimeOnlyUpdateKeepsTheStoredFilterAndMovesTheVersion() throws {
        let store = ProxyStore(directory: dir())
        let keep = blob("||keep.example^\n")
        try store.savePolicy(filter: keep, runtime: settings(true), version: 4)
        try store.savePolicy(filter: nil, runtime: settings(false, mode: .nxdomain), version: 5)
        let p = try #require(store.loadPolicy())
        #expect(p.version == 5 && p.filter == keep && p.runtime == settings(false, mode: .nxdomain))
    }

    @Test func aRuntimeUpdateWithNoFilterEverStoredIsAllowedAndEmpty() throws {
        let store = ProxyStore(directory: dir())
        try store.savePolicy(filter: nil, runtime: settings(true), version: 1)
        let p = try #require(store.loadPolicy())
        #expect(p.filter.isEmpty && p.version == 1)
    }

    @Test func theRuntimeResumesFromOneGenerationAndRefusesOlderPublicationsAfterARestart() async throws {
        let d = dir()
        let a = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        #expect(await apply(a, blob("||a.example^\n||b.example^\n"), settings(true), 40) == nil)
        let b = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t"); b.loadPersisted()
        #expect(b.pipeline.stats().filterRules == 2 && b.pipeline.stats().filteringEnabled)
        #expect(b.currentPolicyVersion == 40)
        #expect(await apply(b, blob("||old.example^\n"), settings(true), 39) != nil, "an older app-side version cannot undo what was persisted")
        #expect(b.pipeline.stats().filterRules == 2)
    }

    @Test func aRuntimeOnlyPublicationThroughTheRuntimeKeepsTheFilterAndIsVersioned() async throws {
        let d = dir()
        let r = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        #expect(await apply(r, blob("||a.example^\n"), settings(true), 10) == nil)
        #expect(await apply(r, Data(), settings(false), 11) == nil, "an empty filter means: keep the current one")
        #expect(r.pipeline.stats().filterRules == 1 && !r.pipeline.stats().filteringEnabled)
        #expect(await apply(r, Data(), settings(true), 10) != nil, "runtime-only publications obey the same version order")
        let again = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t"); again.loadPersisted()
        #expect(again.pipeline.stats().filterRules == 1 && !again.pipeline.stats().filteringEnabled)
    }

    @Test func concurrentPublicationsEndWithTheNewestInMemoryAndOnDisk() async throws {
        let d = dir()
        let r = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        await withTaskGroup(of: Void.self) { g in
            for v in (1...40).reversed() { g.addTask { _ = await self.apply(r, self.blob("||v\(v).example^\n"), self.settings(v % 2 == 0), UInt64(v)) } }
        }
        #expect(r.currentPolicyVersion == 40)
        let p = try #require(ProxyStore(directory: d).loadPolicy())
        let rules = try FilterBlob.decode(p.filter).ruleCount
        #expect(p.version == 40 && rules == 1 && p.runtime == settings(true), "disk and memory agree on the newest")
        #expect(r.pipeline.stats().filteringEnabled)
    }

    @Test func theLegacyUnversionedCallsJoinTheSameOrderedStream() async throws {
        let d = dir()
        let r = ProxyRuntime(store: ProxyStore(directory: d), extensionBuild: "t")
        #expect(await apply(r, blob("||a.example^\n"), settings(true), 100) == nil)
        let before = r.currentPolicyVersion
        await withCheckedContinuation { c in r.applyFilter(blob("||x.example^\n||y.example^\n")) { #expect($0 == nil); c.resume() } }
        #expect(r.currentPolicyVersion > before, "an unversioned change takes the next version instead of bypassing the order")
        #expect(await apply(r, blob("||late.example^\n"), settings(true), 100) != nil, "and an older versioned bundle cannot overwrite it")
        let onDisk = try #require(ProxyStore(directory: d).loadPolicy())
        let diskRules = try FilterBlob.decode(onDisk.filter).ruleCount
        #expect(diskRules == 2)
    }
}

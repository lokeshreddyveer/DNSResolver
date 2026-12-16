import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

@Suite struct ProxyRuntimeTests {
    func tempStore() -> ProxyStore { ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-\(UUID().uuidString)")) }

    @Test func filterAndRuntimePersistAcrossRestart() async throws {
        let store = tempStore()
        let a = ProxyRuntime(store: store)
        let blob = FilterBlob.encode(compiled("||ads.example^\n"))
        await withCheckedContinuation { c in a.applyFilter(blob) { #expect($0 == nil); c.resume() } }
        let rt = try JSONEncoder().encode(FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true))
        await withCheckedContinuation { c in a.applyRuntime(rt) { #expect($0 == nil); c.resume() } }
        // "Reboot": a fresh runtime loads what was saved, with no app involved.
        let b = ProxyRuntime(store: store); b.loadPersisted()
        let s = b.pipeline.stats()
        #expect(s.filterRules == 1 && s.filteringEnabled)
        let r = await b.pipeline.resolve(makeQuery("a.ads.example"))
        #expect(DNSWire.parse([UInt8](r!))?.rcode == 3)
    }

    @Test func rejectedFilterKeepsThePreviousOne() async throws {
        let store = tempStore(); let rt = ProxyRuntime(store: store)
        let good = FilterBlob.encode(compiled("||ads.example^\n"))
        await withCheckedContinuation { c in rt.applyFilter(good) { _ in c.resume() } }
        var bad = good; bad[12] ^= 0xFF
        let err: String? = await withCheckedContinuation { c in rt.applyFilter(bad) { c.resume(returning: $0) } }
        #expect(err != nil && rt.pipeline.stats().filterRules == 1)
        let junk: String? = await withCheckedContinuation { c in rt.applyFilter(Data(repeating: 7, count: 100)) { c.resume(returning: $0) } }
        #expect(junk != nil)
        let badSettings: String? = await withCheckedContinuation { c in rt.applyRuntime(Data("{".utf8)) { c.resume(returning: $0) } }
        #expect(badSettings != nil)
    }

    @Test func damagedLatestFileFallsBackToPreviousGoodCopy() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-\(UUID().uuidString)")
        let store = ProxyStore(directory: dir)
        try store.saveFilter(FilterBlob.encode(compiled("||one.example^\n")))
        try store.saveFilter(FilterBlob.encode(compiled("||two.example^\n||three.example^\n")))
        #expect(store.loadFilter()?.ruleCount == 2)
        try Data("garbage".utf8).write(to: dir.appendingPathComponent("filter.bin"))
        #expect(store.loadFilter()?.ruleCount == 1)            // rolled back to the last good filter
    }
}

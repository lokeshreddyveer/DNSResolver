import Foundation
import Testing
@testable import DNSFilterCore

@Suite struct Gate5FilterStateTests {
    func tmp() -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("lg-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
        return u
    }
    @Test func lastGoodRoundTripsAndToleratesDamage() throws {
        let d = tmp()
        #expect(LastGoodFilter.load(from: d) == LastGoodFilter(), "nothing saved yet")
        try LastGoodFilter(rulesPerList: ["a": 10, "b": 20]).save(to: d)
        #expect(LastGoodFilter.load(from: d).rulesPerList == ["a": 10, "b": 20])
        try Data("not json".utf8).write(to: d.appendingPathComponent("last-good.json"))
        #expect(LastGoodFilter.load(from: d) == LastGoodFilter(), "a damaged record reads as empty, never crashes")
    }
    @Test func aBuildThatBeganBeforeASettingsChangeMayNotPublish() {
        let g = PublishGuard()
        let t = g.ticket()
        #expect(g.isCurrent(t))
        g.invalidate()
        #expect(!g.isCurrent(t), "a publish of old settings must not follow a newer change")
        #expect(g.isCurrent(g.ticket()))
    }
    @Test func aFileOverTheLimitIsNeverReadIntoMemory() throws {
        let d = tmp(); let f = d.appendingPathComponent("big.txt")
        try Data(repeating: 65, count: 5000).write(to: f)
        #expect(BoundedFile.read(f, limit: 4000) == nil)
        #expect(BoundedFile.read(f, limit: 5000)?.count == 5000)
        #expect(BoundedFile.read(d.appendingPathComponent("missing"), limit: 10) == nil)
    }
}

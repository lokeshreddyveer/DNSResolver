import DNSFilterCore
import Foundation
import Testing

/// Build 33 audit B33-04: the aggregate size is decided from file sizes alone, before any list is read into memory.
@Suite struct ListBudgetTests {
    @Test func aDownloadMayUseOnlyWhatTheOtherListsLeave() {
        let mb = 1 << 20
        #expect(ListBudget.downloadLimit(othersOnDisk: 0) == ListFetcher.sizeLimit, "alone, the per-list limit applies")
        #expect(ListBudget.downloadLimit(othersOnDisk: 150 * mb) == FilterAssembler.maxTotalBytes - 150 * mb)
        #expect(ListBudget.downloadLimit(othersOnDisk: 500 * mb) == 0, "never negative")
    }

    @Test func readingStopsAtTheBudgetNotAtTheEnd() throws {
        var b = ListBudget()
        let a1 = b.admit(100 * (1 << 20))
        let a2 = b.admit(90 * (1 << 20))
        let a3 = b.admit(10 * (1 << 20))   // 190 + 10 > 192: refused, and nothing is added for it
        let a4 = b.admit(2 * (1 << 20))
        #expect(a1 && a2 && !a3 && a4)
        #expect(b.used == 192 * (1 << 20))
    }
}

/// Build 34 audit B34-05: reads are bounded by the bytes actually read, not by a size looked at earlier.
@Suite struct BoundedReadTests {
    func file(_ n: Int) throws -> URL {
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("bounded-\(UUID().uuidString)")
        try Data(count: n).write(to: u); return u
    }
    @Test func aFileWithinTheLimitIsReadWhole() throws {
        let u = try file(1000); defer { try? FileManager.default.removeItem(at: u) }
        guard case .data(let d) = BoundedFile.readOutcome(u, limit: 1000) else { Issue.record("expected data"); return }
        #expect(d.count == 1000)
    }
    @Test func aLargerFileIsReportedTooLargeWithoutBeingHeldBeyondTheLimit() throws {
        let u = try file(5000); defer { try? FileManager.default.removeItem(at: u) }
        guard case .tooLarge = BoundedFile.readOutcome(u, limit: 1000) else { Issue.record("expected tooLarge"); return }
    }
    @Test func aFileThatGrewAfterItWasListedIsStillBounded() throws {
        let u = try file(100); defer { try? FileManager.default.removeItem(at: u) }
        let listedSize = 100
        let h = try FileHandle(forWritingTo: u); try h.seekToEnd(); try h.write(contentsOf: Data(count: 10_000)); try h.close()      // grows after the stat
        guard case .tooLarge = BoundedFile.readOutcome(u, limit: listedSize) else { Issue.record("a grown file must not be read whole"); return }
    }
    @Test func missingFilesAreUnreadableAndNegativeLimitsRefused() {
        let gone = URL(fileURLWithPath: "/nonexistent/\(UUID().uuidString)")
        guard case .unreadable = BoundedFile.readOutcome(gone, limit: 10) else { Issue.record("expected unreadable"); return }
        guard case .unreadable = BoundedFile.readOutcome(gone, limit: -1) else { Issue.record("expected unreadable"); return }
    }
    @Test func theBudgetLeavesWhatIsLeft() {
        var b = ListBudget()
        #expect(b.remaining == FilterAssembler.maxTotalBytes)
        _ = b.admit(100 * (1 << 20))
        #expect(b.remaining == FilterAssembler.maxTotalBytes - 100 * (1 << 20))
        _ = b.admit(FilterAssembler.maxTotalBytes)           // refused: nothing is taken
        #expect(b.remaining == FilterAssembler.maxTotalBytes - 100 * (1 << 20))
    }
}

/// Build 34 audit B34-07: what the app calls active is a version the extension acknowledged.
@Suite struct AppliedVersionTests {
    @Test func theLastAppliedVersionIsTheOneTheExtensionAcknowledged() async throws {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("pubv-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let g = PublishGuard()
        final class Box: @unchecked Sendable { let l = NSLock(); var fail = false; var sent: [UInt64] = []
            func record(_ v: UInt64) -> Bool { l.withLock { sent.append(v); return fail } } }
        let box = Box()
        let p = PolicyPublisher(directory: d, publishGuard: g, extensionVersion: { nil }, send: { _, _, v in box.record(v) ? "no" : nil })
        let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        #expect(p.lastApplied == 0)
        #expect(await p.publish(filter: Data([1]), runtime: rt, ticket: g.ticket()) == .applied)
        let first = p.lastApplied
        #expect(first == box.sent.last && first > 0)
        box.fail = true
        #expect(await p.publish(filter: Data([1]), runtime: rt, ticket: g.ticket()) == .failed("no"))
        #expect(p.lastApplied == first, "a refused publication is not recorded as applied")
    }
}

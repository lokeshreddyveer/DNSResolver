import DNSFilterCore
import Foundation
import Testing

/// Phase 2, batch D: list health, import previews, what the extension holds per list, and the empty-policy rules.
@Suite struct Phase2HealthTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func record(_ outcome: ListRecord.Outcome, attempt: TimeInterval, success: TimeInterval?, error: String? = nil) -> ListRecord {
        var r = ListRecord(url: "https://lists.example/a.txt")
        r.outcome = outcome; r.lastAttempt = now.addingTimeInterval(attempt); r.lastSuccess = success.map { now.addingTimeInterval($0) }
        r.lastChange = r.lastSuccess; r.error = error
        return r
    }

    @Test func offAndNotDownloadedAreStatesOfTheirOwn() {
        #expect(ListHealth.summarize(.init(on: false), now: now).state == .off)
        let fresh = ListHealth.summarize(.init(on: true), now: now)
        #expect(fresh.state == .notDownloaded)
        #expect(fresh.status == "Not downloaded yet")
        #expect(fresh.problem == nil)
        let failed = ListHealth.summarize(.init(on: true, record: record(.failedNoCopy, attempt: -60, success: nil, error: "The server refused.")), now: now)
        #expect(failed.state == .notDownloaded)
        #expect(failed.status.hasPrefix("Not downloaded yet · tried "))
        #expect(failed.problem == "The server refused.")
    }

    @Test func aFailedUpdateSaysTheSavedCopyIsStillUsed() {
        let r = record(.failedUsingCopy, attempt: -60, success: -86_400, error: "The download timed out.")
        let h = ListHealth.summarize(.init(on: true, rules: 1200, savedAt: now.addingTimeInterval(-86_400), record: r, savedDigest: "aa"), now: now)
        #expect(h.state == .usingSavedCopy)
        #expect(h.status.hasPrefix("1,200 rules · checked "))
        #expect(h.status.contains("last try "))
        #expect(h.problem?.hasPrefix("The download timed out. The copy saved ") == true)
    }

    @Test func aHeldUpdateAndADamagedCopyAreShown() {
        let held = ListHealth.summarize(.init(on: true, rules: 5, savedAt: now, record: record(.held, attempt: -10, success: -3600)), now: now)
        #expect(held.state == .held)
        #expect(held.status.contains("update held back"))
        let damaged = ListHealth.summarize(.init(on: true, savedAt: now, readable: false), now: now)
        #expect(damaged.state == .damaged)
        #expect(damaged.problem?.contains("filter in use was kept") == true)
    }

    @Test func downloadedAndAppliedCopiesAreCompared() {
        let ok = record(.updated, attempt: -100, success: -99)
        func h(_ applied: String??) -> ListHealth.Summary {
            ListHealth.summarize(.init(on: true, rules: 3, savedAt: now, record: ok, savedDigest: "new", appliedDigest: applied, unique: 2), now: now)
        }
        #expect(h("new").state == .ok)
        #expect(h("new").status.hasSuffix(" · in use · 2 only in this list"))
        #expect(h("old").state == .waiting)
        #expect(h("old").status.contains("not in use yet"))
        #expect(h(.some(nil)).state == .waiting)                 // the policy in force has no copy of it
        #expect(h(nil).state == .ok)                             // unknown: nothing is claimed
        #expect(!h(nil).status.contains("in use"))
    }

    @Test func appliedCopiesAreTrustedOnlyWhileTheExtensionReportsThatPolicyOrLater() throws {
        let c = AppliedListCopies(digests: ["a": "d1"], version: 7, at: now)
        #expect(c.held("a", extensionVersion: nil) == nil)
        #expect(c.held("a", extensionVersion: 6) == nil)         // a reset or reinstalled extension
        #expect(c.held("a", extensionVersion: 7) == .some("d1"))
        #expect(c.held("b", extensionVersion: 9) == .some(nil))
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p2health-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try c.save(to: dir)
        #expect(AppliedListCopies.load(from: dir) == c)
    }

    @Test func savedListDigestsMatchTheFingerprintInput() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p2health-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let a = FilterListSource(id: "a", name: "A", url: "https://lists.example/a.txt", category: nil)
        let b = FilterListSource(id: "b", name: "B", url: "https://lists.example/b.txt", category: nil)
        let bytes = Data("||ads.example^\n".utf8)
        try bytes.write(to: dir.appendingPathComponent("a.txt"))
        let r = try #require(PolicyFingerprint.ofSavedListsWithDigests([a, b], userRules: "", directory: dir))
        #expect(r.fingerprint == PolicyFingerprint.ofSavedLists([a, b], userRules: "", directory: dir))
        #expect(r.digests == ["a": PolicyFingerprint.digest(bytes)])
    }

    @Test func aPreviewCountsRulesFormatsAndOverlapAndShowsSafeSamples() {
        let text = "! title\n||ads.example^\n0.0.0.0 tracker.example\nplain.example\nexample.org/path\nDOMAIN-SUFFIX,rs.test\nbad\u{7}line/with?path\n"
        let inUse = ["||example^\n"]
        let p = ListPreview.analyze(text, bytes: text.utf8.count, inUse: inUse)
        #expect(p.rules == 4)
        #expect(p.unsupported == 2)
        #expect(p.formats[.adblock] == 1 && p.formats[.hosts] == 1 && p.formats[.ruleSet] == 1)
        #expect(p.samples.count == 2)
        #expect(p.samples.allSatisfy { !$0.text.unicodeScalars.contains { $0.properties.generalCategory == .control } })
        #expect(p.entries == 4)
        #expect(p.covered == 3)                                  // everything under ||example^ (rs.test is not)
        let long = String(repeating: "x/", count: 200)
        let q = ListPreview.analyze(long, bytes: long.utf8.count, inUse: [])
        #expect(q.samples.first.map { $0.text.count <= ListPreview.maxSampleLength } == true)
    }

    @Test func aCheckedListKeepsItsCheckedCopy() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p2health-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let text = "||ads.example^\n||b.example^\n"
        let content = ListContent.analyze(text)
        var v = ListValidators(); v.etag = "\"x\""
        let r = try ListRefresher.storeInitial("new", url: "https://lists.example/n.txt", text: text, content: content, validators: v, in: dir, now: now)
        #expect(try Data(contentsOf: ListRefresher.savedFile("new", in: dir)) == Data(text.utf8))
        #expect(r.rules == 2 && r.outcome == .updated && r.lastSuccess == now && r.validators == v)
        #expect(r.fileDigest == PolicyFingerprint.digest(Data(text.utf8)).map { String(format: "%02x", $0) }.joined())
    }

    // MARK: Empty policies

    @Test func anIntentionallyEmptyPolicyIsComplete() {
        let r = FilterAssembler.assemble([], userRules: "")
        #expect(r.isComplete)
        #expect(r.filter.ruleCount == 0)
    }

    @Test func whenEveryListIsDamagedNothingReplacesTheWorkingFilter() {
        let a = FilterListSource(id: "a", name: "A", url: "https://lists.example/a.txt", category: nil)
        let b = FilterListSource(id: "b", name: "B", url: "https://lists.example/b.txt", category: nil)
        let r = FilterAssembler.assemble([.init(source: a, text: nil, cacheFileExists: true, lastGoodRules: 10),
                                          .init(source: b, text: "! only a header\n", cacheFileExists: true, lastGoodRules: 5)], userRules: "")
        #expect(!r.isComplete)
        #expect(Set(r.damaged) == ["a", "b"])
    }
}

import Foundation
import Testing
@testable import DNSFilterCore
@testable import DNSProxyCore

/// Phase 2, batch E: weekly schedules, rule groups and scheduled lists. Schedule arithmetic runs in fixed time zones so results do
/// not depend on the machine running the tests; synthetic names only.

private func calendar(_ zone: String) -> Calendar {
    var c = Calendar(identifier: .gregorian); c.timeZone = TimeZone(identifier: zone)!; return c
}
/// A wall-clock moment in `zone` (nil `isDST` lets Foundation choose for a repeated hour: the first one).
private func at(_ zone: String, _ y: Int, _ mo: Int, _ d: Int, _ h: Int, _ mi: Int = 0) -> Date {
    calendar(zone).date(from: DateComponents(year: y, month: mo, day: d, hour: h, minute: mi))!
}
private func utc(_ y: Int, _ mo: Int, _ d: Int, _ h: Int, _ mi: Int = 0) -> Date { at("UTC", y, mo, d, h, mi) }

/// A time zone that a test can change, as the system's can.
private final class ZoneBox: @unchecked Sendable {
    private let lock = NSLock(); private var zone: TimeZone
    init(_ id: String) { zone = TimeZone(identifier: id)! }
    func set(_ id: String) { lock.withLock { zone = TimeZone(identifier: id)! } }
    func get() -> TimeZone { lock.withLock { zone } }
}

@Suite struct Phase2ScheduleMathTests {
    let cal = calendar("UTC")
    // 2026-12-14 is a Monday (weekday 2).
    var monday: Date { utc(2026, 12, 14, 0) }

    @Test func theTestWeekStartsOnMonday() { #expect(cal.component(.weekday, from: monday) == 2) }

    @Test func windowsAreValidatedAtTheirBounds() {
        #expect(ScheduleWindow(days: [2], start: 540, end: 1020).isValid)
        #expect(ScheduleWindow(days: [2], start: 0, end: 1440).isValid)
        #expect(ScheduleWindow(days: [6], start: 1320, end: 360).isValid)                 // overnight
        #expect(!ScheduleWindow(days: [], start: 540, end: 1020).isValid)
        #expect(!ScheduleWindow(days: [8], start: 540, end: 1020).isValid)
        #expect(!ScheduleWindow(days: [0], start: 540, end: 1020).isValid)
        #expect(!ScheduleWindow(days: [2], start: 600, end: 600).isValid)
        #expect(!ScheduleWindow(days: [2], start: 1440, end: 60).isValid)
        #expect(!ScheduleWindow(days: [2], start: 60, end: 0).isValid)
        #expect(!ScheduleWindow(days: [2], start: -1, end: 60).isValid)
        #expect(!WeeklySchedule(name: "x", windows: []).isValid)
        let many = Array(repeating: ScheduleWindow(days: [2], start: 0, end: 60), count: WeeklySchedule.maxWindows + 1)
        #expect(!WeeklySchedule(name: "x", windows: many).isValid)
    }

    @Test func aSameDayWindowAppliesOnItsDaysBetweenStartAndEnd() {
        let w = [ScheduleWindow(days: [2, 3, 4, 5, 6], start: 540, end: 1020)]
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 14, 8, 59), calendar: cal))
        #expect(ScheduleMath.isActive(w, at: utc(2026, 12, 14, 9, 0), calendar: cal))
        #expect(ScheduleMath.isActive(w, at: utc(2026, 12, 14, 16, 59), calendar: cal))
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 14, 17, 0), calendar: cal))     // the end is not included
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 19, 10, 0), calendar: cal))     // Saturday
        #expect(ScheduleMath.nextChange(w, after: utc(2026, 12, 14, 8), calendar: cal) == utc(2026, 12, 14, 9))
        #expect(ScheduleMath.nextChange(w, after: utc(2026, 12, 14, 9, 30), calendar: cal) == utc(2026, 12, 14, 17))
        #expect(ScheduleMath.nextChange(w, after: utc(2026, 12, 18, 17), calendar: cal) == utc(2026, 12, 21, 9))   // Friday end → Monday
    }

    @Test func anOvernightWindowRunsIntoTheNextDay() {
        let w = [ScheduleWindow(days: [6], start: 1320, end: 360)]       // Friday 22:00 to Saturday 06:00
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 18, 21, 59), calendar: cal))
        #expect(ScheduleMath.isActive(w, at: utc(2026, 12, 18, 23), calendar: cal))
        #expect(ScheduleMath.isActive(w, at: utc(2026, 12, 19, 3), calendar: cal))
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 19, 6), calendar: cal))
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 17, 23), calendar: cal))       // Thursday night is not in it
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 12, 18, 3), calendar: cal))        // nor Friday early morning
        #expect(ScheduleMath.nextChange(w, after: utc(2026, 12, 18, 23), calendar: cal) == utc(2026, 12, 19, 6))
        // Saturday to Sunday crosses the end of the week.
        let sat = [ScheduleWindow(days: [7], start: 1380, end: 60)]
        #expect(ScheduleMath.isActive(sat, at: utc(2026, 12, 20, 0, 30), calendar: cal))
        #expect(ScheduleMath.nextChange(sat, after: utc(2026, 12, 19, 23, 30), calendar: cal) == utc(2026, 12, 20, 1))
    }

    @Test func overlappingWindowsApplyAsTheirUnion() {
        let w = [ScheduleWindow(days: [2], start: 540, end: 720), ScheduleWindow(days: [2], start: 660, end: 900)]
        for (h, on) in [(8, false), (9, true), (11, true), (12, true), (14, true), (15, false)] {
            #expect(ScheduleMath.isActive(w, at: utc(2026, 12, 14, h), calendar: cal) == on, "hour \(h)")
        }
        // Every boundary is reported (some do not change the state); none is skipped.
        var t = utc(2026, 12, 14, 8), seen: [Date] = []
        while let n = ScheduleMath.nextChange(w, after: t, calendar: cal), n < utc(2026, 12, 14, 16) { seen.append(n); t = n }
        #expect(seen == [utc(2026, 12, 14, 9), utc(2026, 12, 14, 11), utc(2026, 12, 14, 12), utc(2026, 12, 14, 15)])
    }

    @Test func aWholeDayAndAnInvalidWindow() {
        let all = [ScheduleWindow(days: [2], start: 0, end: 1440)]
        #expect(ScheduleMath.isActive(all, at: utc(2026, 12, 14, 0), calendar: cal))
        #expect(ScheduleMath.isActive(all, at: utc(2026, 12, 14, 23, 59), calendar: cal))
        #expect(!ScheduleMath.isActive(all, at: utc(2026, 12, 15, 0), calendar: cal))
        #expect(ScheduleMath.nextChange(all, after: utc(2026, 12, 14, 12), calendar: cal) == utc(2026, 12, 15, 0))
        let bad = [ScheduleWindow(days: [], start: 0, end: 60)]
        #expect(!ScheduleMath.isActive(bad, at: utc(2026, 12, 14, 0, 30), calendar: cal))
        #expect(ScheduleMath.nextChange(bad, after: monday, calendar: cal) == nil)
    }

    @Test func daylightSavingStartSkipsAWallTimeWithoutLosingTheWindow() {
        // America/New_York moves from 02:00 EST to 03:00 EDT on Sunday 2026-03-08: 02:30 does not exist that day.
        let ny = calendar("America/New_York")
        let w = [ScheduleWindow(days: [1], start: 150, end: 240)]                       // Sunday 02:30 to 04:00
        let before = at("America/New_York", 2026, 3, 8, 1, 0)
        let start = ScheduleMath.nextChange(w, after: before, calendar: ny)
        #expect(start == utc(2026, 3, 8, 7, 0))                                           // 03:00 EDT, the next time that exists
        #expect(ScheduleMath.isActive(w, at: utc(2026, 3, 8, 7, 15), calendar: ny))       // 03:15 EDT
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 3, 8, 8, 0), calendar: ny))       // 04:00 EDT
        // A 09:00 to 17:00 window still means those wall times on the day of the change.
        let day = [ScheduleWindow(days: [1], start: 540, end: 1020)]
        #expect(ScheduleMath.nextChange(day, after: before, calendar: ny) == utc(2026, 3, 8, 13))      // 09:00 EDT
        #expect(ScheduleMath.nextChange(day, after: utc(2026, 3, 8, 13), calendar: ny) == utc(2026, 3, 8, 21))
    }

    @Test func daylightSavingEndRepeatsAnHourAndBothOccurrencesAreBoundaries() {
        // America/New_York goes back from 02:00 EDT to 01:00 EST on Sunday 2026-11-01: 01:00 to 02:00 happens twice.
        let ny = calendar("America/New_York")
        let w = [ScheduleWindow(days: [1], start: 90, end: 105)]                         // 01:30 to 01:45, wall clock
        let first = ScheduleMath.nextChange(w, after: utc(2026, 11, 1, 4), calendar: ny)   // 00:00 EDT
        #expect(first == utc(2026, 11, 1, 5, 30))                                         // 01:30 EDT
        #expect(ScheduleMath.nextChange(w, after: utc(2026, 11, 1, 5, 30), calendar: ny) == utc(2026, 11, 1, 5, 45))
        #expect(ScheduleMath.nextChange(w, after: utc(2026, 11, 1, 5, 45), calendar: ny) == utc(2026, 11, 1, 6, 30))   // 01:30 EST
        #expect(ScheduleMath.isActive(w, at: utc(2026, 11, 1, 6, 35), calendar: ny))
        #expect(!ScheduleMath.isActive(w, at: utc(2026, 11, 1, 6, 0), calendar: ny))      // 01:00 EST
    }
}

@Suite struct Phase2SegmentClockTests {
    let workday = [ScheduleWindow(days: [1, 2, 3, 4, 5, 6, 7], start: 540, end: 1020)]  // every day, 09:00 to 17:00

    @Test func anInertClockCostsNothingAndNeverApplies() {
        #expect(SegmentClock.none.isInert)
        #expect(SegmentClock.none.active(at: Date()).isEmpty)
        let c = SegmentClock(ids: ["group.a"], activation: [:], zone: { TimeZone(identifier: "UTC")! })
        #expect(c.isInert && c.active(at: Date()).isEmpty && c.recomputationCount == 0)
    }

    @Test func theActiveSetIsWorkedOutOnlyAtBoundaries() {
        let c = SegmentClock(ids: ["on", "sched", "never"], activation: ["on": .on, "sched": .windows(list: workday)],
                             zone: { TimeZone(identifier: "UTC")! })
        #expect(c.active(at: utc(2026, 12, 14, 8)) == [0])
        for m in stride(from: 0, to: 59, by: 1) { _ = c.active(at: utc(2026, 12, 14, 8, m)) }
        #expect(c.recomputationCount == 1)                                                 // cached until 09:00
        #expect(c.active(at: utc(2026, 12, 14, 9)) == [0, 1])
        #expect(c.recomputationCount == 2)
        #expect(c.active(at: utc(2026, 12, 14, 12)) == [0, 1] && c.recomputationCount == 2)
        #expect(c.active(at: utc(2026, 12, 14, 17)) == [0])
    }

    @Test func wakingFromSleepRecomputesOnceAndIsRight() {
        let c = SegmentClock(ids: ["s"], activation: ["s": .windows(list: workday)], zone: { TimeZone(identifier: "UTC")! })
        #expect(c.active(at: utc(2026, 12, 14, 10)) == [0])
        // Days later, at night: one recomputation, and the answer for the time it is now.
        #expect(c.active(at: utc(2026, 12, 18, 2)).isEmpty)
        #expect(c.recomputationCount == 2)
        // A long quiet day is still bounded: no window boundary is cached for more than a day.
        let on = SegmentClock(ids: ["x"], activation: ["x": .on], zone: { TimeZone(identifier: "UTC")! })
        _ = on.active(at: utc(2026, 12, 14, 0)); _ = on.active(at: utc(2026, 12, 14, 23)); _ = on.active(at: utc(2026, 12, 15, 0, 1))
        #expect(on.recomputationCount == 2)
    }

    @Test func untilStopsApplyingAtItsTime() {
        let end = utc(2026, 12, 14, 10, 30)
        let c = SegmentClock(ids: ["t"], activation: ["t": .until(date: end)], zone: { TimeZone(identifier: "UTC")! })
        #expect(c.active(at: utc(2026, 12, 14, 10)) == [0])
        #expect(c.active(at: end).isEmpty)
        let past = SegmentClock(ids: ["t"], activation: ["t": .until(date: utc(2026, 12, 13, 0))], zone: { TimeZone(identifier: "UTC")! })
        #expect(past.active(at: utc(2026, 12, 14, 0)).isEmpty)
    }

    @Test func aClockSetBackIsNoticed() {
        let c = SegmentClock(ids: ["s"], activation: ["s": .windows(list: workday)], zone: { TimeZone(identifier: "UTC")! })
        #expect(c.active(at: utc(2026, 12, 14, 10)) == [0])
        #expect(c.active(at: utc(2026, 12, 14, 8)).isEmpty)                              // set back two hours: out of the window
        #expect(c.recomputationCount == 2)
        #expect(c.active(at: utc(2026, 12, 14, 8, 0).addingTimeInterval(1)).isEmpty)       // small forward steps stay cached
        #expect(c.recomputationCount == 2)
    }

    @Test func aTimeZoneChangeIsPickedUpWithinAMinute() {
        let zone = ZoneBox("UTC")
        let c = SegmentClock(ids: ["s"], activation: ["s": .windows(list: workday)], zone: { zone.get() })
        let t = utc(2026, 12, 14, 10)                                                       // 10:00 UTC, 02:00 in Los Angeles
        #expect(c.active(at: t) == [0])
        zone.set("America/Los_Angeles")
        #expect(c.active(at: t.addingTimeInterval(30)) == [0])                             // looked at no more than once a minute
        #expect(c.active(at: t.addingTimeInterval(61)).isEmpty)
        zone.set("Asia/Kolkata")                                                            // 15:31 there
        #expect(c.active(at: t.addingTimeInterval(122)) == [0])
    }
}

@Suite struct Phase2SegmentFilterTests {
    func source(_ id: String) -> FilterListSource { FilterListSource(id: id, name: id.uppercased(), url: "https://lists.example/\(id).txt", category: nil) }
    func name(_ s: String) -> [UInt8] { Array(s.utf8) }

    @Test func aScheduledListAndAGroupAreCompiledIntoTheirOwnSegments() {
        let r = FilterAssembler.assemble(
            [.init(source: source("main"), text: "||main.example^\n", cacheFileExists: true),
             .init(source: source("night"), text: "||night.example^\n", cacheFileExists: true)],
            userRules: "||mine.example^\n",
            segments: [.init(id: "group.g1", rules: "||games.example^\n@@||main.example^\n"), .init(id: "list.night", listIDs: ["night"])])
        #expect(r.isComplete)
        let f = r.filter
        #expect(f.segments.map(\.id) == ["group.g1", "list.night"])
        #expect(f.ruleCount == 2 && f.totalRuleCount == 5)
        #expect(r.rulesPerList["night"] == 1)
        // Nothing segmented applies on its own.
        #expect(f.verdict(name: name("main.example"), qtype: 1) == .blocked)
        #expect(f.verdict(name: name("night.example"), qtype: 1) == .none)
        #expect(f.verdict(name: name("games.example"), qtype: 1, active: []) == .none)
        #expect(f.verdict(name: name("night.example"), qtype: 1, active: [1]) == .blocked)
        #expect(f.verdict(name: name("games.example"), qtype: 1, active: [0]) == .blocked)
        // Tiers meet across parts as within one filter: the group's allow beats the main block.
        #expect(f.verdict(name: name("main.example"), qtype: 1, active: [0]) == .allowed)
        #expect(f.isEmpty(active: []) == false)
        #expect(f.explain(name: name("games.example"), qtype: 1, active: [0]).matches.contains { $0.tier == .block })
    }

    @Test func importantAndRewritesCombineAcrossParts() {
        let r = FilterAssembler.assemble([], userRules: "@@||a.example^\n||b.example^$important\n",
                                         segments: [.init(id: "group.x", rules: "||a.example^$important\n@@||b.example^$important\n||c.example^$dnsrewrite=192.0.2.7\n")])
        let f = r.filter
        #expect(f.verdict(name: name("a.example"), qtype: 1) == .allowed)
        #expect(f.verdict(name: name("a.example"), qtype: 1, active: [0]) == .blocked)          // $important block beats a plain allow
        #expect(f.verdict(name: name("b.example"), qtype: 1, active: [0]) == .allowed)          // $important allow beats $important block
        #expect(f.verdict(name: name("c.example"), qtype: 1, active: [0]) == .rewrite([.a([192, 0, 2, 7])]))
        #expect(f.verdict(name: name("c.example"), qtype: 1) == .none)
    }

    @Test func addressRulesInASegmentApplyOnlyWhileItDoes() {
        let f = FilterAssembler.assemble([], userRules: "", segments: [.init(id: "group.ip", rules: "198.51.100.0/24\n")]).filter
        #expect(!f.hasAddressRules(active: []) && f.hasAddressRules(active: [0]))
        #expect(f.responseDecision(qtype: 1, aliasTargets: [], addresses: [[198, 51, 100, 4]], active: []) == .pass)
        if case .address = f.responseDecision(qtype: 1, aliasTargets: [], addresses: [[198, 51, 100, 4]], active: [0]) {} else { Issue.record("not blocked") }
    }

    @Test func badSegmentsMakeTheBuildIncompleteAndTheBudgetCoversGroups() {
        #expect(FilterAssembler.assemble([], userRules: "", segments: [.init(id: "bad id!", rules: "||x.example^")]).overLimit)
        #expect(FilterAssembler.assemble([], userRules: "", segments: [.init(id: "a"), .init(id: "a")]).overLimit)
        let many = (0...FilterSegment.maxSegments).map { FilterAssembler.SegmentInput(id: "g\($0)") }
        #expect(FilterAssembler.assemble([], userRules: "", segments: many).overLimit)
        let half = String(repeating: "||x.example^\n", count: FilterAssembler.maxUserRuleBytes / 26 + 1)
        #expect(!FilterAssembler.assemble([], userRules: half, segments: []).overLimit)
        #expect(FilterAssembler.assemble([], userRules: half, segments: [.init(id: "g", rules: half)]).overLimit)
        #expect(FilterSegment.isValidID("group.0F8A-9_x") && !FilterSegment.isValidID("") && !FilterSegment.isValidID(String(repeating: "a", count: 65)))
    }

    @Test func aPolicyWithoutSegmentsIsStillAVersion5BlobAndSegmentsRoundTrip() throws {
        let plain = compiled("||a.example^\n@@||b.example^\n")
        let b5 = FilterBlob.encode(plain)
        #expect(b5[4] == 5 && b5[5] == 0 && b5[6] == 0 && b5[7] == 0)
        #expect(try FilterBlob.decode(b5).segments.isEmpty)
        let seg = FilterAssembler.assemble([], userRules: "||a.example^\n",
                                           segments: [.init(id: "group.g", rules: "||g.example^\n10.0.0.0/8\n"), .init(id: "group.h", rules: "")]).filter
        let b6 = FilterBlob.encode(seg)
        #expect(b6[4] == 6)
        let back = try FilterBlob.decode(b6)
        #expect(back == seg)
        #expect(back.segments.map(\.id) == ["group.g", "group.h"] && back.totalRuleCount == seg.totalRuleCount)
        #expect(back.verdict(name: name("g.example"), qtype: 1, active: [0]) == .blocked)
        // Without its segments, the same filter encodes exactly as before.
        var stripped = seg; stripped.segments = []
        #expect(FilterBlob.encode(stripped)[4] == 5)
    }

    @Test func damagedOrNestedSegmentBlobsAreRefused() throws {
        let seg = FilterAssembler.assemble([], userRules: "||a.example^\n", segments: [.init(id: "group.g", rules: "||g.example^\n")]).filter
        let b6 = FilterBlob.encode(seg)
        // Any changed byte, and any truncation, is caught.
        for i in stride(from: 0, to: b6.count, by: max(1, b6.count / 97)) {
            var d = b6; d[d.startIndex + i] ^= 0x5A
            #expect(throws: (any Error).self) { try FilterBlob.decode(d) }
        }
        #expect(throws: (any Error).self) { try FilterBlob.decode(b6.prefix(b6.count - 1)) }
        // A segment may not carry segments of its own.
        #expect(throws: (any Error).self) { try FilterBlob.decode(b6, key: .random(), degenerate: false, allowSegments: false) }
    }

    @Test func theFingerprintChangesWithSegmentsButNotWithoutThem() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p2sched-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let s = source("a")
        try? Data("||a.example^\n".utf8).write(to: dir.appendingPathComponent("a.txt"))
        let base = PolicyFingerprint.ofSavedLists([s], userRules: "x", directory: dir)
        #expect(base != nil)
        #expect(PolicyFingerprint.ofSavedLists([s], userRules: "x", segments: [], directory: dir) == base)
        let g = PolicyFingerprint.ofSavedLists([s], userRules: "x", segments: [.init(id: "group.g", rules: "||g.example^")], directory: dir)
        #expect(g != base)
        #expect(PolicyFingerprint.ofSavedLists([s], userRules: "x", segments: [.init(id: "group.g", rules: "||h.example^")], directory: dir) != g)
        #expect(PolicyFingerprint.ofSavedLists([s], userRules: "x", segments: [.init(id: "list.a", listIDs: ["a"])], directory: dir) != base)
        // The app's build adds the same fields in the same order (lists, then segments), so a reuse check matches what was built.
        var built = PolicyFingerprint.Builder(userRules: "x")
        built.add(source: s, contentDigest: PolicyFingerprint.digest(Data("||a.example^\n".utf8)))
        built.add(segment: .init(id: "group.g", rules: "||g.example^"))
        #expect(built.finalize() == g)
    }
}

@Suite struct Phase2ScheduleSettingsTests {
    var settings: FilterSettings {
        var s = FilterSettings()
        s.catalogLists = []
        s.customLists = [FilterListSource(id: "night", name: "Night", url: "https://lists.example/night.txt", category: nil),
                         FilterListSource(id: "day", name: "Day", url: "https://lists.example/day.txt", category: nil)]
        let sched = WeeklySchedule(id: "S1", name: "Evenings", windows: [ScheduleWindow(days: [2], start: 1080, end: 1320)])
        s.schedules = [sched, WeeklySchedule(id: "EMPTY", name: "Empty", windows: [])]
        s.ruleGroups = [RuleGroup(id: "G1", name: "Games", rules: "||games.example^", state: .scheduled(id: "S1")),
                        RuleGroup(id: "G2", name: "Off", rules: "||off.example^", state: .off),
                        RuleGroup(id: "G3", name: "Hour", rules: "||hour.example^", state: .until(date: Date(timeIntervalSince1970: 2_000_000_000))),
                        RuleGroup(id: "G4", name: "Broken", rules: "", state: .scheduled(id: "EMPTY"))]
        s.listSchedules = ["night": "S1", "day": "MISSING"]
        return s
    }

    @Test func segmentsAndTheirActivationFollowTheSettings() {
        let s = settings
        #expect(s.segmentInputs.map(\.id) == ["group.G1", "group.G2", "group.G3", "group.G4", "list.night"])
        #expect(s.segmentInputs.last?.listIDs == ["night"])
        let a = s.segmentActivation
        #expect(a["group.G1"] == .windows(list: s.schedules[0].windows))
        #expect(a["group.G2"] == nil && a["group.G4"] == nil)                  // off, and a schedule with no valid time
        #expect(a["group.G3"] == .until(date: Date(timeIntervalSince1970: 2_000_000_000)))
        #expect(a["list.night"] == .windows(list: s.schedules[0].windows) && a["list.day"] == nil)
        #expect(s.runtime.segmentActivation == a)
        // Switching a group changes only the settings sent, never what is compiled.
        var t = s; t.ruleGroups[1].state = .on
        #expect(t.segmentInputs == s.segmentInputs && t.runtime != s.runtime)
        // A list that is off has no segment.
        var u = s; u.disabledCustomLists = ["night"]
        #expect(!u.segmentInputs.contains { $0.id == "list.night" })
    }

    @Test func settingsRoundTripAndOlderSettingsHaveNoGroups() throws {
        let s = settings
        let back = try JSONDecoder().decode(FilterSettings.self, from: JSONEncoder().encode(s))
        #expect(back == s)
        var old = try JSONSerialization.jsonObject(with: JSONEncoder().encode(FilterSettings())) as! [String: Any]
        old.removeValue(forKey: "ruleGroups"); old.removeValue(forKey: "schedules"); old.removeValue(forKey: "listSchedules")
        let fromOld = try JSONDecoder().decode(FilterSettings.self, from: JSONSerialization.data(withJSONObject: old))
        #expect(fromOld.ruleGroups.isEmpty && fromOld.schedules.isEmpty && fromOld.listSchedules.isEmpty && fromOld.segmentInputs.isEmpty)
        // More groups than allowed are cut to the bound.
        var big = FilterSettings()
        big.ruleGroups = (0..<(RuleGroup.maxGroups + 5)).map { RuleGroup(id: "g\($0)", name: "G\($0)") }
        #expect(try JSONDecoder().decode(FilterSettings.self, from: JSONEncoder().encode(big)).ruleGroups.count == RuleGroup.maxGroups)
        // An oversized name in a hand-edited file is cut to the editor's limit; ids and rules are untouched.
        var long = FilterSettings()
        long.ruleGroups = [RuleGroup(id: "g", name: String(repeating: "n", count: 5_000), rules: "||a.example^")]
        long.schedules = [WeeklySchedule(id: "s", name: String(repeating: "m", count: 5_000), windows: [ScheduleWindow(days: [1], start: 0, end: 60)])]
        let cut = try JSONDecoder().decode(FilterSettings.self, from: JSONEncoder().encode(long))
        #expect(cut.ruleGroups[0].name.count == RuleGroup.maxNameLength && cut.ruleGroups[0].id == "g" && cut.ruleGroups[0].rules == "||a.example^")
        #expect(cut.schedules[0].name.count == RuleGroup.maxNameLength && cut.schedules[0].windows == long.schedules[0].windows)
    }

    @Test func theLargestAllowedSettingsMessageFitsItsBound() throws {
        // Every bounded list at its limit, with the longest names: what either side must accept.
        let longName = (0..<4).map { _ in String(repeating: "a", count: 60) }.joined(separator: ".") + ".example"   // 251 characters
        var r = FilterSettings().runtime
        r.rebindingExceptions = (0..<FilterSettings.maxRebindingExceptions).map { "\($0)" + longName.dropFirst(String($0).count) }
        r.temporaryExceptions = (0..<FilterSettings.maxTemporaryExceptions).map { TemporaryException(domain: "\($0)" + longName.dropFirst(String($0).count), until: Date()) }
        let window = ScheduleWindow(days: Set(1...7), start: 1439, end: 1438)
        r.segmentActivation = Dictionary(uniqueKeysWithValues: (0..<FilterSegment.maxSegments).map {
            (String(repeating: "g", count: 60) + String(format: "%04d", $0), SegmentActivation.windows(list: Array(repeating: window, count: WeeklySchedule.maxWindows)))
        })
        r.definedSegments = Array(r.segmentActivation.keys)       // P2-A01: every segment named once more
        let json = try JSONEncoder().encode(r)
        #expect(json.count < FilterSettings.Runtime.maxEncodedBytes, "\(json.count) bytes")
        #expect(try JSONDecoder().decode(FilterSettings.Runtime.self, from: json) == r)
    }

    @Test func runtimeActivationIsBoundedWhenDecoded() throws {
        var r = FilterSettings().runtime
        r.segmentActivation = ["group.a": .on, "list.b": .windows(list: [ScheduleWindow(days: [2], start: 0, end: 60)])]
        let back = try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONEncoder().encode(r))
        #expect(back == r)
        var tooMany = r
        tooMany.segmentActivation = Dictionary(uniqueKeysWithValues: (0...FilterSegment.maxSegments).map { ("g\($0)", SegmentActivation.on) })
        #expect(throws: (any Error).self) { try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONEncoder().encode(tooMany)) }
        var badWindow = r; badWindow.segmentActivation = ["g": .windows(list: [ScheduleWindow(days: [9], start: 0, end: 60)])]
        #expect(throws: (any Error).self) { try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONEncoder().encode(badWindow)) }
        var badID = r; badID.segmentActivation = ["no spaces": .on]
        #expect(throws: (any Error).self) { try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONEncoder().encode(badID)) }
        // Older settings messages have no activation.
        var old = try JSONSerialization.jsonObject(with: JSONEncoder().encode(FilterSettings().runtime)) as! [String: Any]
        old.removeValue(forKey: "segmentActivation")
        #expect(try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONSerialization.data(withJSONObject: old)).segmentActivation.isEmpty)
    }
}

@Suite struct Phase2SegmentPipelineTests {
    func policy() -> CompiledFilter {
        FilterAssembler.assemble([], userRules: "||always.example^\n",
                                 segments: [.init(id: "group.g", rules: "||games.example^\n203.0.113.0/24\n")]).filter
    }
    func runtime(_ a: [String: SegmentActivation]) -> FilterSettings.Runtime {
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true); r.segmentActivation = a; return r
    }
    func upstream() -> MockUpstream {
        MockUpstream { q in
            let qb = [UInt8](q); let p = DNSWire.parse(qb)!
            var r = Array(qb[0..<p.questionEnd]); r[2] = 0x81; r[3] = 0x80; r[7] = 1
            let addr: [UInt8] = String(decoding: p.qname, as: UTF8.self) == "cdn.example" ? [203, 0, 113, 9] : [192, 0, 2, 1]
            r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4] + addr
            return Data(r)
        }
    }

    @Test func aGroupAppliesOnlyWhileItsActivationSaysAndAFlipNeedsNoCacheFlush() async {
        let p = DNSFilterPipeline(upstream: upstream(), upstreamName: "mock")
        p.setPolicy(filter: policy(), runtime: runtime([:]))
        _ = await p.resolve(makeQuery("games.example"))
        _ = await p.resolve(makeQuery("cdn.example"))
        #expect(p.stats().blocked == 0)
        _ = await p.resolve(makeQuery("always.example"))
        #expect(p.stats().blocked == 1)
        // Switched on: both the cached name and the cached answer address are now blocked.
        p.setRuntime(runtime(["group.g": .on]))
        _ = await p.resolve(makeQuery("games.example"))
        _ = await p.resolve(makeQuery("cdn.example"))
        #expect(p.stats().blocked == 3)
        // Ended: they resolve again.
        p.setRuntime(runtime(["group.g": .until(date: Date().addingTimeInterval(-1))]))
        _ = await p.resolve(makeQuery("games.example"))
        _ = await p.resolve(makeQuery("cdn.example"))
        #expect(p.stats().blocked == 3)
        #expect(p.stats().filterRules == policy().totalRuleCount)
    }

    @Test func aScheduledPolicyKeepsWorkingAfterARestartWithNoAppInvolved() async throws {
        let store = ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("p2sched-\(UUID().uuidString)"))
        let a = ProxyRuntime(store: store)
        let everyDay = [ScheduleWindow(days: Set(1...7), start: 0, end: 1440)]
        let rt = try JSONEncoder().encode(runtime(["group.g": .windows(list: everyDay)]))
        await withCheckedContinuation { c in a.applyPolicy(filter: FilterBlob.encode(policy()), runtime: rt, version: 1) { #expect($0 == nil); c.resume() } }
        // "Reboot": a fresh runtime loads the saved generation (a version 6 blob and its settings) and applies the schedule itself.
        let b = ProxyRuntime(store: store); b.loadPersisted()
        #expect(b.pipeline.stats().filterRules == policy().totalRuleCount)
        let r = await b.pipeline.resolve(makeQuery("games.example"))
        #expect(DNSWire.parse([UInt8](r!)).map { p in p.records.contains { $0.type == 1 } } == true)      // answered locally (null address)
        #expect(b.pipeline.stats().blocked == 1)
        // A settings-only change (the group switched off) is saved on top of that generation and survives the next restart too.
        let off = try JSONEncoder().encode(runtime([:]))
        await withCheckedContinuation { c in b.applyPolicy(filter: Data(), runtime: off, version: 2) { #expect($0 == nil); c.resume() } }
        let c = ProxyRuntime(store: store); c.loadPersisted()
        _ = await c.pipeline.resolve(makeQuery("games.example"))
        #expect(c.pipeline.stats().blocked == 0)
    }

    @Test func theTesterSeesWhatQueriesSee() {
        let p = DNSFilterPipeline(upstream: nil, upstreamName: "mock")
        p.setPolicy(filter: policy(), runtime: runtime(["group.g": .on]))
        #expect(p.inspect(RuleInspectionRequest(name: "games.example", qtype: 1, answers: [])).decision == .blocked)
        p.setRuntime(runtime([:]))
        #expect(p.inspect(RuleInspectionRequest(name: "games.example", qtype: 1, answers: [])).decision == .notMatched)
    }
}

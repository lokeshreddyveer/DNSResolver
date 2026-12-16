import Foundation
import Testing
@testable import DNSFilterCore
@testable import DNSProxyCore

/// Phase 2 stabilization: one regression test (or more) per finding of the independent source audit (P2-A01 … P2-A07), the
/// reliability items it listed, and the bounds of the 256 KB settings message. Each test fails against the code it was written for.
@Suite struct Phase2StabilizationTests {
    let everyDay = [ScheduleWindow(days: Set(1...7), start: 0, end: 1440)]
    func tempDir(_ tag: String) throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("p2s-\(tag)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    func source(_ id: String) -> FilterListSource { FilterListSource(id: id, name: id.uppercased(), url: "https://lists.example/\(id).txt", category: nil) }
    func decision(_ name: String, _ filter: CompiledFilter, active: ActiveSegments) -> RuleInspection.Decision {
        let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        return RuleInspector.inspect(RuleInspectionRequest(name: name, qtype: 1, answers: []), filter: filter, runtime: rt, exceptions: RuntimeExceptions(rt),
                                     source: .preview, active: active).decision
    }
    func apply(_ rt: ProxyRuntime, filter: Data, runtime: FilterSettings.Runtime, version: UInt64) async throws -> String? {
        let json = try JSONEncoder().encode(runtime)
        return await withCheckedContinuation { c in rt.applyPolicy(filter: filter, runtime: json, version: version) { c.resume(returning: $0) } }
    }
    func applyRaw(_ rt: ProxyRuntime, _ json: Data) async -> String? {
        await withCheckedContinuation { c in rt.applyRuntime(json) { c.resume(returning: $0) } }
    }

    // MARK: P2-A01 — settings without a filter never switch off part of the filter in force

    /// The owner's settings with list "x" on a schedule that covers every hour.
    func scheduledSettings() -> FilterSettings {
        var s = FilterSettings()
        s.enabled = true
        s.customLists = [source("x")]
        s.schedules = [WeeklySchedule(id: "s1", name: "Always", windows: everyDay)]
        s.listSchedules = ["x": "s1"]
        return s
    }

    @Test func aFailedRebuildAfterRemovingAScheduleKeepsTheScheduledListWorking() async throws {
        let dir = try tempDir("a01")
        defer { try? FileManager.default.removeItem(at: dir) }
        var s = scheduledSettings()
        #expect(s.segmentInputs.map(\.id) == ["list.x"] && s.runtime.definedSegments == ["list.x"])
        let inputs = s.activeSources.map { FilterAssembler.Input(source: $0, text: $0.id == "x" ? "||sched.example^\n" : "||base-\($0.id).example^\n", cacheFileExists: true) }
        let built = FilterAssembler.assemble(inputs, userRules: "", segments: s.segmentInputs)
        #expect(built.isComplete && built.filter.segments.map(\.id) == ["list.x"])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        #expect(try await apply(rt, filter: FilterBlob.encode(built.filter), runtime: s.runtime, version: 1) == nil)
        let probe = RuleInspectionRequest(name: "sched.example", qtype: 1, answers: [])
        #expect(rt.pipeline.inspect(probe).decision == .blocked)

        // The owner removes the schedule: list x should now apply all the time. The rebuild that would move it into the main
        // filter fails (a damaged list, a limit), so only the settings go out, exactly as FilterManager sends them.
        s.listSchedules = [:]
        #expect(s.runtime.segmentActivation["list.x"] == nil && s.runtime.definedSegments == [])
        #expect(try await apply(rt, filter: Data(), runtime: s.runtime, version: 2) == nil)
        #expect(rt.pipeline.inspect(probe).decision == .blocked, "the filter in force still holds list x only in its segment: it must keep applying")

        // The same holds after a restart, from the saved generation alone.
        let again = ProxyRuntime(store: ProxyStore(directory: dir)); again.loadPersisted()
        #expect(again.pipeline.inspect(probe).decision == .blocked)
    }

    @Test func aSettingsOnlyChangeStillAppliesToSegmentsTheSettingsDefine() async throws {
        let dir = try tempDir("a01b")
        defer { try? FileManager.default.removeItem(at: dir) }
        var s = FilterSettings()
        s.enabled = true
        s.ruleGroups = [RuleGroup(id: "g", name: "Games", rules: "||games.example^\n", state: .on)]
        let built = FilterAssembler.assemble([], userRules: "", segments: s.segmentInputs)
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        #expect(try await apply(rt, filter: FilterBlob.encode(built.filter), runtime: s.runtime, version: 1) == nil)
        let probe = RuleInspectionRequest(name: "games.example", qtype: 1, answers: [])
        #expect(rt.pipeline.inspect(probe).decision == .blocked)
        s.ruleGroups[0].state = .off                      // defined, now off: that is the owner's intent and it applies at once
        #expect(try await apply(rt, filter: Data(), runtime: s.runtime, version: 2) == nil)
        #expect(rt.pipeline.inspect(probe).decision == .notMatched)
    }

    @Test func bindingKeepsOnlyUndefinedHeldSegmentsAndLeavesOlderSettingsAlone() {
        var previous = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        previous.segmentActivation = ["list.x": .windows(list: everyDay), "group.g": .on, "group.gone": .on]
        var next = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        next.segmentActivation = ["group.new": .on]
        next.definedSegments = ["group.g", "group.new"]
        let b = next.bound(toHeld: ["list.x", "group.g", "group.gone"], previous: previous)
        #expect(b.segmentActivation == ["list.x": .windows(list: everyDay), "group.gone": .on],
                "undefined held segments keep their activation; group.g is defined and off; group.new is not in the filter in force")
        var legacy = next; legacy.definedSegments = nil
        #expect(legacy.bound(toHeld: ["list.x"], previous: previous) == legacy, "settings from an older app are unchanged")
    }

    // MARK: P2-A02 — the shrink guard compares the rules a list enforces

    func refresh(_ t: ConditionalFake, _ d: URL, _ r: ListRecord?) async -> (record: ListRecord, changed: Bool) {
        await ListRefresher.refresh(source("t"), in: d, record: r, limit: ListFetcher.sizeLimit, transport: t, permit: { true }, deadline: .now + .seconds(900),
                                    env: .init(now: { Date() }, sleep: { _ in }, jitter: { 1.0 }))
    }
    func list(_ n: Int) -> Data { Data(("! Title: t\n" + (0..<n).map { "||ads\($0).example^\n" }.joined()).utf8) }

    @Test func anUpdateWhoseLinesAreMostlyUnusableIsHeld() async throws {
        let d = try tempDir("a02")
        defer { try? FileManager.default.removeItem(at: d) }
        // The same number of lines, but only one of them is a rule the filter can enforce.
        let junk = Data(("! Title: t\n||ads0.example^\n" + (1..<1000).map { "example.org##.banner\($0)\n" }.joined()).utf8)
        #expect(ListContent.analyze(String(decoding: junk, as: UTF8.self)).rules == 1000, "line count unchanged: the old guard compared this")
        let t = ConditionalFake([.success(.body(list(1000), ListValidators())), .success(.body(junk, ListValidators()))])
        let first = await refresh(t, d, nil)
        #expect(first.record.effectiveRules == 1000)
        let (r, changed) = await refresh(t, d, first.record)
        #expect(!changed && r.outcome == .held && r.held?.rules == 1 && r.held?.previousRules == 1000)
        #expect(try Data(contentsOf: ListRefresher.savedFile("t", in: d)) == list(1000), "the accepted copy stays in use")
    }

    @Test func anUpdateWithOnlyRulesAListMayNotCarryIsNotAList() async throws {
        let d = try tempDir("a02b")
        defer { try? FileManager.default.removeItem(at: d) }
        let rewrites = Data((0..<500).map { "||r\($0).example^$dnsrewrite=203.0.113.\($0 % 250)\n" }.joined().utf8)
        #expect(ListContent.effectiveRules(String(decoding: rewrites, as: UTF8.self)) == 0, "a list can block, never redirect")
        let t = ConditionalFake([.success(.body(list(300), ListValidators())), .success(.body(rewrites, ListValidators()))])
        let first = await refresh(t, d, nil)
        let (r, changed) = await refresh(t, d, first.record)
        #expect(!changed && r.outcome == .failedUsingCopy)
        // The assembler agrees: a saved copy that enforces nothing is damage, not an update.
        let a = FilterAssembler.assemble([.init(source: source("t"), text: String(decoding: rewrites, as: UTF8.self), cacheFileExists: true, lastGoodRules: 300)], userRules: "")
        #expect(a.damaged == ["t"] && !a.isComplete)
    }

    @Test func aRecordFromAnOlderBuildIsMeasuredFromTheSavedCopy() async throws {
        let d = try tempDir("a02c")
        defer { try? FileManager.default.removeItem(at: d) }
        let t = ConditionalFake([.success(.body(list(1000), ListValidators())), .success(.body(list(50), ListValidators()))])
        var first = await refresh(t, d, nil).record
        first.effectiveRules = nil; first.contentDigest = "digest-of-an-older-schema"
        let (r, _) = await refresh(t, d, first)
        #expect(r.outcome == .held && r.held?.previousRules == 1000, "measured from the saved file, not trusted from the record")
    }

    @Test func unchangedContentIsStillRecognisedWithoutAParse() async throws {
        let d = try tempDir("a02d")
        defer { try? FileManager.default.removeItem(at: d) }
        let reheadered = Data(("! Title: t\n! Version: 2\n" + (0..<300).map { "||ads\($0).example^\n" }.joined()).utf8)
        let t = ConditionalFake([.success(.body(list(300), ListValidators())), .success(.body(reheadered, ListValidators()))])
        let first = await refresh(t, d, nil)
        let (r, changed) = await refresh(t, d, first.record)
        #expect(!changed && r.outcome == .unchanged && r.effectiveRules == 300)
        #expect(try Data(contentsOf: ListRefresher.savedFile("t", in: d)) == list(300))
    }

    // MARK: F3-01 (freeze 3 re-audit) — the shrink guard counts distinct rules in force

    func text(_ lines: [String]) -> Data { Data(lines.map { $0 + "\n" }.joined().utf8) }

    @Test func repeatedAndSwitchedOffRulesAreNotRulesInForce() async throws {
        let d = try tempDir("f301")
        defer { try? FileManager.default.removeItem(at: d) }
        // 1,000 valid lines, all the same rule: one rule in force.
        let repeated = text(Array(repeating: "||ads0.example^", count: 1000))
        #expect(ListContent.effectiveRules(String(decoding: repeated, as: UTF8.self)) == 1)
        // 1,000 rules and a $badfilter for each, or for all but five: none, or five, in force. A $badfilter rule enforces nothing.
        let off = (0..<1000).map { "||ads\($0).example^" } + (0..<1000).map { "||ads\($0).example^$badfilter" }
        let mostlyOff = (0..<1000).map { "||ads\($0).example^" } + (5..<1000).map { "||ads\($0).example^$badfilter" }
        #expect(ListContent.effectiveRules(String(decoding: text(off), as: UTF8.self)) == 0)
        #expect(ListContent.effectiveRules(String(decoding: text(mostlyOff), as: UTF8.self)) == 5)
        #expect(ListContent.effectiveRules(String(decoding: text((0..<300).map { "||x\($0).example^$badfilter" }), as: UTF8.self)) == 0)

        let t = ConditionalFake([.success(.body(list(1000), ListValidators())), .success(.body(repeated, ListValidators())),
                                 .success(.body(text(off), ListValidators())), .success(.body(text(mostlyOff), ListValidators()))])
        let first = await refresh(t, d, nil)
        #expect(first.record.effectiveRules == 1000)
        let (r1, c1) = await refresh(t, d, first.record)
        #expect(!c1 && r1.outcome == .held && r1.held?.rules == 1 && r1.held?.previousRules == 1000, "1,000 copies of one rule are held")
        let (r2, c2) = await refresh(t, d, r1)
        #expect(!c2 && r2.outcome == .failedUsingCopy, "a list whose every rule is switched off is not a list")
        let (r3, c3) = await refresh(t, d, r2)
        #expect(!c3 && r3.outcome == .held && r3.held?.rules == 5)
        #expect(try Data(contentsOf: ListRefresher.savedFile("t", in: d)) == list(1000), "the accepted copy stays in use throughout")
        // The assembler agrees that a saved copy whose every rule is switched off is damage, not an update.
        let a = FilterAssembler.assemble([.init(source: source("t"), text: String(decoding: text(off), as: UTF8.self), cacheFileExists: true, lastGoodRules: 1000)], userRules: "")
        #expect(a.damaged == ["t"] && !a.isComplete)
        // An ordinary list keeps its count, and the same rule written as a hosts line and as an adblock rule counts twice (two rules).
        #expect(ListContent.effectiveRules("0.0.0.0 a.example\n||a.example^\n||b.example^\n") == 3)
    }

    // MARK: P2-A03 — $badfilter across the parts of the policy

    @Test func aBadfilterInTheMainFilterSwitchesOffTheSameRuleInAScheduledList() {
        let base = FilterAssembler.Input(source: source("a"), text: "||x.example^$badfilter\n||y.example^\n", cacheFileExists: true)
        let sched = FilterAssembler.Input(source: source("b"), text: "||x.example^\n||z.example^\n", cacheFileExists: true)
        let r = FilterAssembler.assemble([base, sched], userRules: "", segments: [.init(id: "list.b", listIDs: ["b"])])
        #expect(decision("x.example", r.filter, active: [0]) == .notMatched, "as in one filter: the main filter's $badfilter applies everywhere")
        #expect(decision("z.example", r.filter, active: [0]) == .blocked && decision("y.example", r.filter, active: []) == .blocked)
        // The same lists, nothing scheduled: identical outcome (the Phase 1 behaviour).
        let flat = FilterAssembler.assemble([base, sched], userRules: "")
        #expect(decision("x.example", flat.filter, active: []) == .notMatched)
    }

    @Test func aBadfilterInAGroupAppliesWithinItAndIsReportedWhereItCannotReach() {
        let base = FilterAssembler.Input(source: source("a"), text: "||x.example^\n", cacheFileExists: true)
        let plain = FilterAssembler.assemble([base], userRules: "", segments: [.init(id: "group.g", rules: "||w.example^\n")])
        let r = FilterAssembler.assemble([base], userRules: "", segments: [.init(id: "group.g", rules: "||x.example^$badfilter\n||w.example^\n||w.example^$badfilter\n")])
        #expect(decision("w.example", r.filter, active: [0]) == .notMatched, "within its own group it works")
        #expect(decision("x.example", r.filter, active: [0]) == .blocked, "it cannot switch off a rule of the main filter only while the group applies")
        #expect(r.unsupported == plain.unsupported + 1, "so that rule is reported as not supported, never silently treated as working")
        #expect(FilterAssembler.crossSegmentBadfilters(base: [], segments: [[]]) == 0)
    }

    // MARK: P2-A04 — daylight saving

    @Test func aScheduleInTheRepeatedAutumnHourFollowsTheWallClock() throws {
        let ny = try #require(TimeZone(identifier: "America/New_York"))
        // Sunday 1 November 2026: at 06:00 UTC (02:00 EDT) the clocks go back to 01:00 EST. Window: Sundays 01:30-02:30.
        let windows = [ScheduleWindow(days: [1], start: 90, end: 150)]
        let clock = SegmentClock(ids: ["group.g"], activation: ["group.g": .windows(list: windows)], zone: { ny })
        let filter = FilterAssembler.assemble([], userRules: "", segments: [.init(id: "group.g", rules: "||games.example^\n")]).filter
        let iso = ISO8601DateFormatter()
        let steps: [(String, Bool)] = [
            ("2026-11-01T05:29:00Z", false),   // 01:29 EDT
            ("2026-11-01T05:30:00Z", true),    // 01:30 EDT
            ("2026-11-01T05:59:00Z", true),    // 01:59 EDT
            ("2026-11-01T06:00:00Z", false),   // 01:00 EST: wall time went back, out of the window
            ("2026-11-01T06:29:00Z", false),   // 01:29 EST
            ("2026-11-01T06:30:00Z", true),    // 01:30 EST, the repeated 01:30
            ("2026-11-01T07:29:00Z", true),    // 02:29 EST
            ("2026-11-01T07:30:00Z", false),   // 02:30 EST
        ]
        for (t, on) in steps {
            let at = try #require(iso.date(from: t))
            let active = clock.active(at: at)
            #expect(active.contains(0) == on, "\(t)")
            #expect(decision("games.example", filter, active: active) == (on ? .blocked : .notMatched), "\(t)")
        }
        #expect(clock.recomputationCount <= steps.count, "worked out at boundaries only, never per query")
    }

    @Test func theSpringChangeIsABoundaryToo() throws {
        let ny = try #require(TimeZone(identifier: "America/New_York"))
        // Sunday 8 March 2026: at 07:00 UTC (02:00 EST) the clocks go forward to 03:00 EDT. Window: Sundays 01:00-02:30, which
        // ends inside the skipped hour, so it ends at the change.
        let clock = SegmentClock(ids: ["g"], activation: ["g": .windows(list: [ScheduleWindow(days: [1], start: 60, end: 150)])], zone: { ny })
        let iso = ISO8601DateFormatter()
        #expect(clock.active(at: try #require(iso.date(from: "2026-03-08T06:59:00Z"))).contains(0))       // 01:59 EST
        #expect(!clock.active(at: try #require(iso.date(from: "2026-03-08T07:00:00Z"))).contains(0))      // 03:00 EDT
    }

    // MARK: P2-A05 — the content identity sees the lines the parser sees

    func ruleIDs(_ text: String) -> [String] {
        var r: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &r, report: &rep)
        return r.map(\.identity)
    }

    @Test func aRuleAfterAUnicodeLineSeparatorIsPartOfTheIdentity() {
        for sep in ["\u{2028}", "\u{2029}", "\u{0085}", "\u{000B}", "\u{000C}"] {
            let a = "! comment\(sep)||x.example^\n", b = "! comment\(sep)||y.example^\n"
            #expect(ruleIDs(a) != ruleIDs(b), "the parser reads a rule after \(sep.unicodeScalars.first!.value)")
            #expect(ListContent.analyze(a).digest != ListContent.analyze(b).digest, "U+\(String(sep.unicodeScalars.first!.value, radix: 16))")
            #expect(ListContent.analyze(a).rules == 1)
        }
    }

    @Test func equalIdentitiesAlwaysMeanEqualRules() {
        // Every pair of these texts: when the identities are equal, the parser reads the same rules from both.
        let texts = [
            "||a.example^\n0.0.0.0 b.example\n", "||a.example^\r\n0.0.0.0 b.example\r\n", "  ||a.example^  \n0.0.0.0 b.example\n",
            "||a.example^\n0.0.0.0\tb.example\n", "||a.example^\n0.0.0.0   b.example\n", "||a.example^\u{2028}0.0.0.0 b.example\n",
            "! x\u{2028}||a.example^\n0.0.0.0 b.example\n", "/^a b\\.example$/\n", "/^a  b\\.example$/\n", "/^a\tb\\.example$/\n",
            "||a.example^$dnstype=A\n", "||a.example^$dnstype=A \n", "[Adblock]\n||a.example^\n0.0.0.0 b.example\n",
        ]
        for x in texts { for y in texts where ListContent.analyze(x).digest == ListContent.analyze(y).digest {
            #expect(ruleIDs(x) == ruleIDs(y), "\(x.debugDescription) vs \(y.debugDescription)")
        } }
    }

    // MARK: P2-A06 — the tester knows which parts of the policy applied

    @Test func theInspectionNamesTheSegmentsThatApplied() {
        let f = FilterAssembler.assemble([], userRules: "||u.example^\n", segments: [.init(id: "group.a", rules: "||a.example^\n"), .init(id: "group.b", rules: "||b.example^\n")]).filter
        let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        let r = RuleInspector.inspect(RuleInspectionRequest(name: "u.example", qtype: 1, answers: []), filter: f, runtime: rt, exceptions: RuntimeExceptions(rt),
                                      source: .activePolicy, active: [1])
        #expect(r.activeSegments == ["group.b"])
        let back = try? JSONDecoder().decode(RuleInspection.self, from: JSONEncoder().encode(r))
        #expect(back?.activeSegments == ["group.b"])
        var old = r; old.activeSegments = nil
        #expect((try? JSONDecoder().decode(RuleInspection.self, from: JSONEncoder().encode(old)))?.activeSegments == nil, "an older extension's answer still decodes")
    }

    // MARK: P2-A07 — one pattern budget for the whole policy

    /// Distinct regex rules with `prefix`, enough that one set alone takes 60 % of the binding pattern bound.
    func patternRules(_ prefix: String) -> String {
        var lines: [String] = [], states = 0
        var i = 0
        while true {
            let line = "/^\(prefix)\(i)[a-z]*x\\.example$/"
            var r: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parseLine(line, into: &r, report: &rep)
            guard let s = r.first?.pattern?.stateCount else { Issue.record("not a pattern: \(line)"); return "" }
            if Double(states + s) > 0.6 * Double(FilterCompiler.maxPatternStates) || Double(lines.count + 1) > 0.6 * Double(PatternIndex.maxPatterns) { break }
            lines.append(line); states += s; i += 1
        }
        return lines.joined(separator: "\n") + "\n"
    }
    func patternTotals(_ f: CompiledFilter) -> (count: Int, states: Int) {
        let all = f.typed + f.segments.flatMap(\.filter.typed)
        return (all.filter { $0.pattern != nil }.count, all.compactMap(\.pattern).reduce(0) { $0 + $1.stateCount })
    }

    @Test func patternBoundsHoldAcrossEverySegment() throws {
        let a = patternRules("a"), b = patternRules("b")
        let r = FilterAssembler.assemble([], userRules: "", segments: [.init(id: "group.a", rules: a), .init(id: "group.b", rules: b)])
        let t = patternTotals(r.filter)
        #expect(t.states <= FilterCompiler.maxPatternStates && t.count <= PatternIndex.maxPatterns, "\(t)")
        #expect(r.unsupported > 0, "what does not fit is counted, as for one filter")
        #expect(r.filter.segments[0].filter.typed.count > 0 && r.filter.segments[1].filter.typed.count > 0)
        // The extension refuses a policy past the shared bound (one the compiler did not make: each segment with a full budget).
        var forged = FilterCompiler.compile([]).0
        let key = forged.key
        for (id, text) in [("group.a", a), ("group.b", b)] {
            var rules: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parse(text, into: &rules, report: &rep)
            let f = FilterCompiler.compile(rules, key: key).0
            #expect(try FilterBlob.decode(FilterBlob.encode(f)).typed.count == f.typed.count, "each part alone is within bounds")
            forged.segments.append(FilterSegment(id: id, filter: f))
        }
        #expect(patternTotals(forged).states > FilterCompiler.maxPatternStates || patternTotals(forged).count > PatternIndex.maxPatterns)
        #expect(throws: FilterBlobError.corrupt) { _ = try FilterBlob.decode(FilterBlob.encode(forged)) }
        #expect(try FilterBlob.decode(FilterBlob.encode(r.filter)).segments.count == 2, "the compiler's own policy is accepted")
    }

    // MARK: Downloads: deadline, Retry-After, redirects, removed lists

    /// Never answers within the test; it does not stop when cancelled either.
    final class Stuck: ListTransport, @unchecked Sendable {
        func get(_ url: URL, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> Data { throw ListFetchError.unreachable }
        func get(_ url: URL, validators: ListValidators?, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> ListFetchResult {
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in DispatchQueue.global().asyncAfter(deadline: .now() + 5) { c.resume() } }
            throw ListFetchError.unreachable
        }
    }

    @Test func anAttemptUnderWayEndsAtTheRoundsDeadline() async throws {
        let d = try tempDir("deadline")
        defer { try? FileManager.default.removeItem(at: d) }
        let started = ContinuousClock.now
        let r = await ListRefresher.refresh(source("t"), in: d, record: nil, limit: ListFetcher.sizeLimit, transport: Stuck(), permit: { true },
                                            deadline: .now + .milliseconds(300), env: .init(now: { Date() }, sleep: { _ in }, jitter: { 1.0 }))
        let took = ContinuousClock.now - started
        #expect(took < .seconds(2), "\(took): the attempt is not waited for past the deadline")
        #expect(r.record.outcome == .failedNoCopy && r.record.error == ListFetchError.timedOut.localizedDescription)
    }

    @Test func theLastAttemptsRetryAfterIsKept() async throws {
        let now = Date()
        let t = ConditionalFake([.failure(ListFetchError.busy(503, retryAfter: 20)), .failure(ListFetchError.busy(503, retryAfter: 20)),
                                 .failure(ListFetchError.busy(503, retryAfter: 20))])
        let r = await ListRefresher.refresh(source("t"), in: try tempDir("ra"), record: nil, limit: ListFetcher.sizeLimit, transport: t, permit: { true },
                                            deadline: .now + .seconds(900), env: .init(now: { now }, sleep: { _ in }, jitter: { 1.0 }))
        #expect(t.sent.count == 3 && r.record.outcome == .failedNoCopy)
        #expect(r.record.notBefore == now.addingTimeInterval(20), "the server asked for 20 s: the list is not tried again before then")
    }

    @Test func removingAListDeletesItsSavedAndHeldCopies() throws {
        let d = try tempDir("rm")
        defer { try? FileManager.default.removeItem(at: d) }
        try Data("||a.example^\n".utf8).write(to: ListRefresher.savedFile("x", in: d))
        try FileManager.default.createDirectory(at: ListRefresher.heldFile("x", in: d).deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("||b.example^\n".utf8).write(to: ListRefresher.heldFile("x", in: d))
        ListRefresher.removeFiles("x", in: d)
        #expect(!FileManager.default.fileExists(atPath: ListRefresher.savedFile("x", in: d).path))
        #expect(!FileManager.default.fileExists(atPath: ListRefresher.heldFile("x", in: d).path))
    }

    // MARK: The 256 KB settings message

    @Test func theSizeBoundIsExactOnBothEntryPoints() async throws {
        let dir = try tempDir("size")
        defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        let valid = try JSONEncoder().encode(FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        func padded(to n: Int) -> Data { valid + Data(repeating: 0x20, count: n - valid.count) }    // trailing spaces: still valid JSON
        let max = FilterSettings.Runtime.maxEncodedBytes
        #expect(await applyRaw(rt, padded(to: max - 1)) == nil, "one byte under the bound is accepted")
        #expect(await applyRaw(rt, padded(to: max)) == "Invalid settings.", "the bound itself is refused, before decoding")
        #expect(await applyRaw(rt, padded(to: max + 4096)) == "Invalid settings.")
        let viaPolicy = await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: padded(to: max), version: 99) { c.resume(returning: $0) } }
        #expect(viaPolicy == "Invalid settings.")
        // The saved envelope is bounded the same way: settings at the bound are never read back.
        let ok = ProxyStore.encodePolicy(.init(version: 1, filter: Data(), runtime: padded(to: max - 1)))
        let over = ProxyStore.encodePolicy(.init(version: 1, filter: Data(), runtime: padded(to: max)))
        #expect(ProxyStore.decodePolicy(ok) != nil && ProxyStore.decodePolicy(over) == nil)
    }

    @Test func malformedOrOversizedFieldsAreRefused() async throws {
        let dir = try tempDir("bad")
        defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        let base = "\"enabled\":true,\"blockMode\":\"nullAddress\",\"cacheEnabled\":true"
        let longest = String(repeating: "a", count: 62) + "." + String(repeating: "b", count: 62) + "." + String(repeating: "c", count: 62) + "." + String(repeating: "d", count: 61) + ".ex"
        #expect(longest.utf8.count == FilterSettings.maxNameBytes)
        let cases: [(String, Bool)] = [
            ("{", false), ("[]", false), ("{\"enabled\":\"yes\",\"cacheEnabled\":true}", false), ("{\(base)}", true),
            ("{\(base),\"rebindingExceptions\":[\"\(longest)\"]}", true),
            ("{\(base),\"rebindingExceptions\":[\"\(longest)x\"]}", false),
            ("{\(base),\"temporaryExceptions\":[{\"domain\":\"\(longest)x\",\"until\":0}]}", false),
            ("{\(base),\"rebindingExceptions\":[\(Array(repeating: "\"a.example\"", count: FilterSettings.maxRebindingExceptions + 1).joined(separator: ","))]}", false),
            ("{\(base),\"definedSegments\":[\"group.a\"]}", true),
            ("{\(base),\"definedSegments\":[\"bad id!\"]}", false),
            ("{\(base),\"definedSegments\":[\((0...FilterSegment.maxSegments).map { "\"g\($0)\"" }.joined(separator: ","))]}", false),
            ("{\(base),\"segmentActivation\":{\"g\":{\"windows\":{\"list\":[]}}}}", false),
        ]
        for (json, accepted) in cases {
            #expect((await applyRaw(rt, Data(json.utf8)) == nil) == accepted, "\(json.prefix(120))")
        }
    }

    @Test func savedSettingsFromOlderBuildsStillLoadAndAreCleaned() throws {
        // Build 61 runtime settings: no exception lists, segments or defined segments.
        let b61 = try JSONDecoder().decode(FilterSettings.Runtime.self, from: Data("{\"enabled\":true,\"blockMode\":\"nullAddress\",\"cacheEnabled\":true}".utf8))
        #expect(b61.enabled && b61.definedSegments == nil && b61.segmentActivation.isEmpty)
        // App settings edited by hand: an over-long name is dropped, not sent to be refused.
        let s = try JSONDecoder().decode(FilterSettings.self, from: Data("{\"enabled\":true,\"rebindingExceptions\":[\"ok.example\",\"\(String(repeating: "a", count: 300))\"]}".utf8))
        #expect(s.rebindingExceptions == ["ok.example"])
        #expect(try JSONDecoder().decode(FilterSettings.Runtime.self, from: JSONEncoder().encode(s.runtime)) == s.runtime)
    }
}

/// Redirects and validators against the real transport.
@Suite(.serialized) struct Phase2RedirectValidatorTests {
    @Test func validatorsGoOnlyToTheResourceTheyBelongTo() async throws {
        let f = try await HTTPSFixture()
        f.handler = { r in
            if r.line.contains(" /list.txt ") { return HTTPSFixture.redirect(to: "/files/list-v2.txt") }
            return r.headers["if-none-match"] == "\"e\"" ? Phase2ConditionalTransportTests.notModified("ETag: \"e\"\r\n")
                : HTTPSFixture.ok(Data("||a.example^\n".utf8), extra: "ETag: \"e\"\r\n")
        }
        let t = EncryptedHTTPSTransport(resolve: { _ in ["127.0.0.1"] }, limits: .init(), anchorsForTesting: [f.certificate])
        let url = URL(string: "https://doh.test.local:\(f.port)/list.txt")!
        guard case .body(_, let v) = try await t.get(url, validators: nil, limit: 1 << 20, permit: { true }) else { Issue.record("no body"); return }
        #expect(v.etag == "\"e\"" && v.scope == "doh.test.local:\(f.port)/files/list-v2.txt", "the validators name the resource that answered")
        let second = try await t.get(url, validators: v, limit: 1 << 20, permit: { true })
        guard case .notModified = second else { Issue.record("expected 304, got \(second)"); return }
        let hops = Array(f.requests.suffix(2))
        #expect(hops.count == 2 && hops[0].headers["if-none-match"] == nil, "the redirecting address is asked without them")
        #expect(hops[1].headers["if-none-match"] == "\"e\"", "the resource they belong to is asked with them")
        // Validators of an older build (no scope) belong to the list's own address: the redirect target is asked in full.
        var old = v; old.scope = nil
        guard case .body = try await t.get(url, validators: old, limit: 1 << 20, permit: { true }) else { Issue.record("expected a full answer"); return }
        #expect(f.requests.last?.headers["if-none-match"] == nil)
        f.stop()
    }

    // MARK: F3-05 (freeze 3 re-audit) — the query is part of the resource the validators belong to

    final class Target: @unchecked Sendable { let lock = NSLock(); var path = "/download?list=light&sig=SECRET1"
        var current: String { lock.withLock { path } }
        func set(_ p: String) { lock.withLock { path = p } }
    }

    @Test func aRedirectToAnotherQueryIsAnotherResource() async throws {
        let f = try await HTTPSFixture()
        let target = Target()
        let date = "Sun, 13 Dec 2026 10:00:00 GMT"
        f.handler = { r in
            if r.line.contains(" /list.txt ") { return HTTPSFixture.redirect(to: target.current) }
            // A server with dates only: anything asked If-Modified-Since the list's date is "not modified".
            if r.headers["if-modified-since"] == date { return Phase2ConditionalTransportTests.notModified("Last-Modified: \(date)\r\n") }
            let body = r.line.contains("list=strict") ? "||strict.example^\n" : "||light.example^\n"
            return HTTPSFixture.ok(Data(body.utf8), extra: "Last-Modified: \(date)\r\n")
        }
        let t = EncryptedHTTPSTransport(resolve: { _ in ["127.0.0.1"] }, limits: .init(), anchorsForTesting: [f.certificate])
        let url = URL(string: "https://doh.test.local:\(f.port)/list.txt")!
        guard case .body(_, let v) = try await t.get(url, validators: nil, limit: 1 << 20, permit: { true }) else { Issue.record("no body"); return }
        let scope = try #require(v.scope)
        #expect(scope.hasPrefix("doh.test.local:\(f.port)/download?") && !scope.contains("list=") && !scope.contains("SECRET"),
                "the query is kept only as a digest, never as text")
        // The same resource again: still asked conditionally, and a 304 is accepted.
        guard case .notModified = try await t.get(url, validators: v, limit: 1 << 20, permit: { true }) else { Issue.record("expected 304"); return }
        #expect(f.requests.last?.headers["if-modified-since"] == date)
        // The redirect now selects another list behind the same path: asked in full, and its own rules arrive.
        target.set("/download?list=strict&sig=SECRET1")
        guard case .body(let body, let v2) = try await t.get(url, validators: v, limit: 1 << 20, permit: { true }) else { Issue.record("the old copy was kept"); return }
        #expect(String(decoding: body, as: UTF8.self) == "||strict.example^\n" && f.requests.last?.headers["if-modified-since"] == nil)
        #expect(v2.scope != v.scope)
        // Addresses without a query keep the form older records hold, so they still match.
        #expect(ListValidators.scope(of: URL(string: "https://Lists.Example/a/b.txt")!) == "lists.example:443/a/b.txt")
        f.stop()
    }
}

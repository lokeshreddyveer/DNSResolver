import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 7, Batch 7C: temporary exceptions after a restart when the saved anchors cannot be read. An exception from an earlier boot
// whose end cannot be shown ends; it is never revived or lengthened. Exceptions of the current boot and permanent ones are unaffected.
// Temporary stores and synthetic names only.

private func exc(_ domain: String, for duration: TimeInterval?, at clock: TestClock) -> DomainException {
    DomainException(id: UUID().uuidString, domain: domain, match: .domainAndSubdomains, kind: .local, target: nil,
                    expiry: duration.map { ExceptionExpiry.starting(at: clock.now, for: $0) })
}

@Suite struct Phase7AnchorRecoveryTests {
    func dir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("p7c-anchor-\(UUID().uuidString)") }
    func anchorsURL(_ d: URL) -> URL { d.appendingPathComponent("exception-anchors.json") }
    func runtime(_ d: URL, _ c: TestClock, writer: (@Sendable (Data, URL) throws -> Void)? = nil) -> ProxyRuntime {
        ProxyRuntime(store: ProxyStore(directory: d, writer: writer), makeUpstream: { _ in HeldUpstream(7, hold: false) }, exceptionClock: { c.now })
    }
    func settings(_ routing: RoutingPolicy?, legacy: [TemporaryException] = []) -> Data {
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false, temporaryExceptions: legacy)
        r.routing = routing
        return try! JSONEncoder().encode(r)
    }
    func apply(_ rt: ProxyRuntime, _ routing: RoutingPolicy?, _ v: UInt64, legacy: [TemporaryException] = []) async -> String? {
        let s = settings(routing, legacy: legacy)
        return await withCheckedContinuation { k in rt.applyPolicy(filter: Data(), runtime: s, version: v) { k.resume(returning: $0) } }
    }
    func left(_ rt: ProxyRuntime, _ name: String, _ c: TestClock) -> TimeInterval? {
        rt.pipeline.routesInForce().localExceptions?.match(Array(name.utf8), at: c.now)?.remaining(at: c.now)
    }
    func applies(_ rt: ProxyRuntime, _ name: String, _ c: TestClock) -> Bool {
        rt.pipeline.routesInForce().localExceptions?.match(Array(name.utf8), at: c.now) != nil
    }

    // MARK: the rule itself

    @Test func whenTheAnchorsWereLostOnlyAnEarlierBootsTemporaryExceptionsEnd() {
        let c = TestClock()
        let earlier = exc("earlier.example", for: 3600, at: c), perm = exc("perm.example", for: nil, at: c)
        let created = earlier.expiry!.createdAt
        c.reboot(after: 1000); c.setWall(created.addingTimeInterval(100))          // set back while off
        let same = exc("same.example", for: 600, at: c)
        // First sight with nothing stored (a commit): the wall clock, as before. This is what a start must not do once its file is lost.
        #expect(ExceptionAnchors.anchor([earlier], stored: nil, clock: c.now).exceptions[0].expiry?.remaining(at: c.now) == 3500)
        let a = ExceptionAnchors.anchor([earlier, same, perm], stored: nil, lost: true, clock: c.now)
        #expect(a.exceptions[0].expiry?.remaining(at: c.now) == nil && a.anchors?.anchors[earlier.id]?.remaining == 0)
        #expect(a.exceptions[1] == same && a.exceptions[2] == perm, "this boot's and permanent ones are as they were")
        #expect(a.exceptions[1].expiry?.remaining(at: c.now) == 600)
        let legacy = ExceptionAnchors.anchor([], legacy: [TemporaryException(domain: "old.example", until: c.now.wall + 600)], stored: nil, lost: true, clock: c.now)
        #expect(legacy.exceptions[0].expiry?.remaining(at: c.now) == nil, "Build 66's entries carry no boot at all: ended too")
        // Ended stays ended: anchored again with the saved anchors, whatever the clock.
        c.setWall(created)
        #expect(ExceptionAnchors.anchor([earlier], stored: a.anchors, clock: c.now).exceptions[0].expiry?.remaining(at: c.now) == nil)
    }

    // MARK: missing, damaged, cut short

    @Test(arguments: ["missing", "corrupted", "truncated", "empty", "valid"])
    func anUnreadableAnchorsFileEndsEarlierBootExceptionsAtTheNextStart(_ state: String) async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let c = TestClock()
        let long = exc("long.example", for: 3600, at: c), short = exc("short.example", for: 600, at: c), perm = exc("perm.example", for: nil, at: c)
        let routing = RoutingPolicy(exceptions: [long, short, perm])
        #expect(await apply(runtime(d, c), routing, 1) == nil)
        let file = try Data(contentsOf: anchorsURL(d))
        c.reboot(after: 200)                                                         // an honest clock: 200 s passed while off
        switch state {
        case "missing": try FileManager.default.removeItem(at: anchorsURL(d))
        case "corrupted": try Data(#"{"bootSession":7,"anchors":"#.utf8).write(to: anchorsURL(d))
        case "truncated": try file.prefix(file.count / 2).write(to: anchorsURL(d))
        case "empty": try Data().write(to: anchorsURL(d))
        default: break
        }
        let rt = runtime(d, c); rt.loadPersisted()
        if state == "valid" {
            #expect(left(rt, "x.long.example", c) == 3400 && left(rt, "x.short.example", c) == 400, "with the file, the remaining time is known")
        } else {
            #expect(left(rt, "x.long.example", c) == nil, "\(state): ended")
            #expect(left(rt, "x.short.example", c) == nil, "\(state): ended")
        }
        #expect(applies(rt, "x.perm.example", c), "a permanent exception is unaffected")
        // What the app shows comes from this report: ended ones are reported ended (FilteringView hides them, RouteEditor drops them).
        let terms = try #require(await rt.statusReport().exceptionTerms)
        let ended: Date?? = .some(nil)
        if state == "valid" {
            #expect(terms.end(of: long.id, at: c.now) == .some(c.now.wall.addingTimeInterval(3400)))
        } else {
            #expect(terms.end(of: long.id, at: c.now) == ended && terms.end(of: short.id, at: c.now) == ended)
        }
        // A new exception made in this boot applies normally.
        let fresh = exc("fresh.example", for: 900, at: c)
        #expect(await apply(rt, RoutingPolicy(exceptions: [long, short, perm, fresh]), 2) == nil)
        #expect(left(rt, "x.fresh.example", c) == 900 && applies(rt, "x.perm.example", c))
        if state != "valid" { #expect(left(rt, "x.long.example", c) == nil, "publishing it again does not revive it") }
        #expect(ProxyStore(directory: d).loadExceptionAnchors()?.bootSession == "boot-B", "the file is sound again")
    }

    // MARK: clock changes with valid anchors; several durations

    @Test func withValidAnchorsAClockSetForwardShortensAndOneSetBackCannotLengthen() async throws {
        for forward in [true, false] {
            let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
            let c = TestClock()
            let list = [exc("e600.example", for: 600, at: c), exc("e1800.example", for: 1800, at: c), exc("e7200.example", for: 7200, at: c),
                        exc("perm.example", for: nil, at: c)]
            let created = list[0].expiry!.createdAt
            #expect(await apply(runtime(d, c), RoutingPolicy(exceptions: list), 1) == nil)
            c.advance(300); runtime(d, c).loadPersisted()                           // the extension saw created + 300
            c.reboot(after: 0)
            c.setWall(created.addingTimeInterval(forward ? 2000 : 50))
            let rt = runtime(d, c); rt.loadPersisted()
            let got = ["e600", "e1800", "e7200"].map { left(rt, "x.\($0).example", c) }
            if forward {
                #expect(got == [nil, nil, 5200], "counted from the later clock: shorter, never longer")
            } else {
                #expect(got == [300, 1500, 6900], "counted from the latest time seen, not from the earlier clock")
            }
            #expect(applies(rt, "x.perm.example", c))
            c.advance(400)
            #expect(["e600", "e1800", "e7200"].map { left(rt, "x.\($0).example", c) } == (forward ? [nil, nil, 4800] : [nil, 1100, 6500]))
        }
    }

    // MARK: interrupted persistence

    @Test func anAnchorsWriteThatFailedIsRecoveredFromInTheSameBootAndEndsAfterARestart() async throws {
        for reboot in [false, true] {
            let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
            let c = TestClock()
            let failing: @Sendable (Data, URL) throws -> Void = { data, url in
                if url.lastPathComponent == "exception-anchors.json" { throw CocoaError(.fileWriteOutOfSpace) }
                try data.write(to: url, options: .atomic)
            }
            let a = runtime(d, c, writer: failing)
            #expect(await apply(a, RoutingPolicy(exceptions: [exc("long.example", for: 3600, at: c)]), 1) == nil, "the commit itself succeeds")
            #expect(!FileManager.default.fileExists(atPath: anchorsURL(d).path))
            #expect(a.diagnostics.recent(20).contains { $0.message.contains("could not be saved") })
            #expect(left(a, "x.long.example", c) == 3600, "kept in memory")
            c.advance(100)
            if reboot { c.reboot(after: 0) }
            let b = runtime(d, c); b.loadPersisted()
            #expect(left(b, "x.long.example", c) == (reboot ? nil : 3500), reboot ? "an earlier boot's exception without anchors: ended" : "same boot: the continuous clock")
            #expect(ProxyStore(directory: d).loadExceptionAnchors() != nil, "written at this start")
        }
    }

    // MARK: older builds

    @Test func theAnchorsFileFormatIsUnchanged() throws {
        let c = TestClock()
        let x = exc("ads.example", for: 600, at: c)
        c.reboot(after: 10)
        let a = try #require(ExceptionAnchors.anchor([x], stored: nil, clock: c.now).anchors)
        let json = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(a)) as? [String: Any])
        #expect(Set(json.keys) == ["bootSession", "wallHighWater", "anchors"])
        let one = try #require((json["anchors"] as? [String: Any])?[x.id] as? [String: Any])
        #expect(Set(one.keys) == ["source", "wall", "continuous", "remaining"])
        #expect(try JSONDecoder().decode(ExceptionAnchors.self, from: JSONEncoder().encode(a)) == a)
    }

    @Test func build66ExceptionsWithoutAnchorsEndAtAStartAndTheAppsMigratedCopiesApply() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let c = TestClock()
        let legacy = [TemporaryException(domain: "ads.example", until: c.now.wall + 3600)]
        try ProxyStore(directory: d).savePolicy(filter: Data(), runtime: settings(nil, legacy: legacy), version: 1)      // as an upgrade finds it
        let rt = runtime(d, c); rt.loadPersisted()
        #expect(left(rt, "x.ads.example", c) == nil, "no anchors: its end cannot be shown")
        // The app migrates Build 66's list into exceptions of this boot (RouteStore.loadExceptions) and publishes them.
        let migrated = DomainException(domain: "ads.example", match: .domainAndSubdomains, kind: .local,
                                       expiry: ExceptionExpiry(createdAt: c.now.wall, until: legacy[0].until, bootSession: c.now.bootSession, continuousStart: c.now.continuous))
        #expect(await apply(rt, RoutingPolicy(exceptions: [migrated]), 2, legacy: legacy) == nil)
        #expect(left(rt, "x.ads.example", c) == 3600)
    }
}

import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

// Phase 7 Batch 7G: the end the exception list shows is the end the DNS proxy enforces. With the app's editor wired to a real
// ProxyRuntime (AuditRig), each shown end is compared with what the extension does with a query just before and just after it,
// within a boot, after an extension restart, and after a Mac restart with the clock as it was, set back, or with the saved end
// times lost. Synthetic names, temporary stores and mock resolvers only.

private func lastOctet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}

@Suite(.serialized) @MainActor struct Phase7ExceptionEndsTests {
    /// The rig's filter blocks ads.example (an important rule); an exception that applies lets it through to the main resolver.
    func allowed(_ rig: AuditRig) async -> Bool { lastOctet(await rig.resolve("x.ads.example")) == 1 }
    func shown(_ rig: AuditRig) -> ExceptionEnds.Shown? {
        let id = rig.editor.exceptions.first?.id ?? ""
        return ExceptionEnds.shown(rig.editor.exceptions, terms: rig.report?.exceptionTerms, at: rig.clock.now)[id]
    }
    /// Checks the extension at the shown end: in force a second before, ended a second after.
    func endsWhenShown(_ rig: AuditRig, _ end: Date, sourceLocation: SourceLocation = #_sourceLocation) async {
        let wait = end.timeIntervalSince(rig.clock.now.wall)
        rig.clock.advance(wait - 1)
        let before = await allowed(rig)
        #expect(before, "in force just before the shown end", sourceLocation: sourceLocation)
        rig.clock.advance(2)
        let after = await allowed(rig)
        #expect(!after, "ended just after it", sourceLocation: sourceLocation)
    }

    @Test func aPermanentExceptionShowsUntilRemoved() async {
        let rig = AuditRig()
        await rig.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: nil)
        #expect(shown(rig) == .init(end: .distantFuture, confirmed: true))
        await rig.refresh()
        let applies = await allowed(rig)
        #expect(shown(rig) == .init(end: .distantFuture, confirmed: true) && applies)
    }

    @Test func withinABootTheShownEndIsEnforcedWithOrWithoutAReport() async throws {
        let rig = AuditRig()
        await rig.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 600)
        let before = try #require(shown(rig))
        #expect(before.confirmed, "the continuous clock's count is exactly what the extension keeps")
        await rig.refresh()
        let after = try #require(shown(rig))
        #expect(after.confirmed && after.end == before.end)
        // The wall clock moved: neither the shown end nor enforcement moves with it (both follow the continuous clock).
        rig.clock.setWall(rig.clock.now.wall.addingTimeInterval(-3_600))
        let moved = try #require(shown(rig))
        #expect(moved.end == after.end.map { $0.addingTimeInterval(-3_600) }, "the same moment on the changed wall clock")
        await endsWhenShown(rig, try #require(moved.end))
    }

    @Test func afterAnExtensionRestartTheShownEndIsStillEnforced() async throws {
        let rig = AuditRig()
        await rig.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 900)
        rig.clock.advance(120)
        rig.restartExtension()
        await rig.refresh()
        let s = try #require(shown(rig))
        #expect(s.confirmed)
        await endsWhenShown(rig, try #require(s.end))
    }

    @Test(arguments: ["as it was", "set back"])
    func afterAMacRestartTheEstimateIsMarkedUntilTheReportGivesTheEnforcedEnd(_ clockAfter: String) async throws {
        let rig = AuditRig()
        await rig.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 3_600)
        rig.clock.advance(600)
        rig.restartExtension()                               // a start: the latest time the extension has seen is now 600 s in
        rig.clock.reboot(after: 300)
        if clockAfter == "set back" { rig.clock.setWall(rig.clock.now.wall.addingTimeInterval(-600)) }
        rig.restartExtension()
        rig.relaunch()
        rig.report = nil
        let estimate = try #require(shown(rig))
        #expect(!estimate.confirmed, "made before the restart and not reported yet: marked as not confirmed")
        await rig.refresh()
        let enforced = try #require(shown(rig))
        #expect(enforced.confirmed)
        if clockAfter == "set back" {
            #expect(try #require(enforced.end) < (try #require(estimate.end)), "the extension never counts from before its high-water mark")
        }
        await endsWhenShown(rig, try #require(enforced.end))
    }

    @Test func afterAMacRestartWithTheSavedEndTimesLostTheExceptionIsShownEnded() async throws {
        let rig = AuditRig()
        await rig.editor.addException(domain: "ads.example", match: .domainAndSubdomains, kind: .local, target: nil, duration: 3_600)
        await rig.refresh()
        rig.clock.reboot(after: 60)
        try? FileManager.default.removeItem(at: rig.store.appendingPathComponent("exception-anchors.json"))
        rig.restartExtension()
        rig.relaunch()
        rig.report = nil
        #expect(shown(rig)?.confirmed == false && shown(rig)?.end != nil, "the app's own estimate, marked")
        let applies = await allowed(rig)
        #expect(!applies, "the extension ended it at its start")
        await rig.refresh()
        #expect(shown(rig) == .init(end: nil, confirmed: true), "shown ended once the extension has reported it")
    }
}

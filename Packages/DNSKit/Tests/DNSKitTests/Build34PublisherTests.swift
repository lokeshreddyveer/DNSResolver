import DNSFilterCore
import Foundation
import Testing

/// Build 33 audit B33-02/05: one ordered publication stream. Versions come from a persisted counter and the extension's own report,
/// never from the wall clock; a result that belongs to a superseded publication is ignored, never acted on.
@Suite struct PolicyPublisherTests {
    func dir() -> URL { let d = FileManager.default.temporaryDirectory.appendingPathComponent("pub34-\(UUID().uuidString)"); try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true); return d }
    let rt = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)

    final class Sent: @unchecked Sendable {
        let lock = NSLock(); var versions: [UInt64] = []; var filters: [Bool] = []
        func note(_ f: Data?, _ v: UInt64) { lock.withLock { versions.append(v); filters.append(f != nil) } }
    }

    @Test func versionsGrowWithoutTheWallClock() async {
        let sent = Sent(); let g = PublishGuard()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { nil }, send: { f, _, v in sent.note(f, v); return nil })
        for _ in 0..<5 { _ = await p.publish(filter: Data([1]), runtime: rt, ticket: g.ticket()) }
        #expect(sent.versions == [1, 2, 3, 4, 5], "a counter, not a timestamp: nothing here depends on the date")
    }

    @Test func theExtensionsOwnVersionRaisesTheFloor() async {
        let sent = Sent(); let g = PublishGuard()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { 1000 }, send: { f, _, v in sent.note(f, v); return nil })
        _ = await p.publish(filter: nil, runtime: rt, ticket: g.ticket())
        #expect(sent.versions == [1001])
        #expect(sent.filters == [false], "a settings-only publication carries no filter")
    }

    @Test func theCounterSurvivesARelaunchAndNeverGoesBack() async {
        let d = dir(); let sent = Sent(); let g = PublishGuard()
        let first = PolicyPublisher(directory: d, publishGuard: g, extensionVersion: { nil }, send: { f, _, v in sent.note(f, v); return nil })
        for _ in 0..<3 { _ = await first.publish(filter: nil, runtime: rt, ticket: g.ticket()) }
        let second = PolicyPublisher(directory: d, publishGuard: PublishGuard(), extensionVersion: { 2 }, send: { f, _, v in sent.note(f, v); return nil })
        _ = await second.publish(filter: nil, runtime: rt, ticket: 0)
        #expect(sent.versions == [1, 2, 3, 4], "a lower extension version cannot pull the counter back")
    }

    @Test func aStaleReplyLearnsTheExtensionsVersionAndPublishesOnceMore() async {
        let sent = Sent(); let g = PublishGuard()
        let box = Box()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { box.value }, send: { f, _, v in
            sent.note(f, v)
            if v <= 500 { box.value = 500; return PolicyPublisher.staleReply }
            return nil
        })
        let o = await p.publish(filter: Data([1]), runtime: rt, ticket: g.ticket())
        #expect(o == .applied)
        #expect(sent.versions == [1, 501], "exactly one retry, above what the extension reported")
    }

    @Test func aStaleReplyWithNoNewInformationIsAFailureNotALoop() async {
        let sent = Sent(); let g = PublishGuard()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { nil }, send: { f, _, v in sent.note(f, v); return PolicyPublisher.staleReply })
        let o = await p.publish(filter: nil, runtime: rt, ticket: g.ticket())
        #expect(o == .failed(PolicyPublisher.staleReply))
        #expect(sent.versions.count == 1 || sent.versions.count == 2)
    }

    @Test func aResultForASupersededPublicationIsIgnored() async {
        let g = PublishGuard()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { nil }, send: { _, _, _ in g.invalidate(); return "the proxy said no" })
        let ticket = g.ticket()
        let o = await p.publish(filter: Data([1]), runtime: rt, ticket: ticket)
        #expect(o == .superseded, "the settings changed while this was in flight: its failure is not news and must not schedule a retry")
    }

    @Test func aSupersededPublicationIsNotEvenSent() async {
        let sent = Sent(); let g = PublishGuard()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { nil }, send: { f, _, v in sent.note(f, v); return nil })
        let ticket = g.ticket(); g.invalidate()
        #expect(await p.publish(filter: Data([1]), runtime: rt, ticket: ticket) == .superseded)
        #expect(sent.versions.isEmpty)
    }

    @Test func aPlainFailureIsReportedOnceForACurrentPublication() async {
        let sent = Sent(); let g = PublishGuard()
        let p = PolicyPublisher(directory: dir(), publishGuard: g, extensionVersion: { nil }, send: { f, _, v in sent.note(f, v); return "disk full" })
        #expect(await p.publish(filter: nil, runtime: rt, ticket: g.ticket()) == .failed("disk full"))
        #expect(sent.versions == [1])
    }

    final class Box: @unchecked Sendable { var value: UInt64? = nil }
}

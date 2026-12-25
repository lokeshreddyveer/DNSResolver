import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Build-30 follow-up gate 3: pending / committed / rejected are told apart, with process identity, and a failed preference save
/// is reported instead of swallowed.
extension AtomicSwitchTests {
    private func report(_ rt: ProxyRuntime) async -> ProxyStatusReport { await rt.statusReport() }

    @Test func aSwitchStillBeingVerifiedIsPendingNotRejected() async {
        let rt = runtime(["Slow": Tagged(1, delay: .milliseconds(700))], timeout: .seconds(3))
        let c = config("Slow")
        async let ack = switchTo(rt, c, gen: 9)
        var seen: ProxyStatusReport?
        for _ in 0..<100 {                                   // bounded poll, sleeping (the cooperative pool must not be starved)
            let r = await report(rt)
            if r.switching?.generation == 9 { seen = r; break }
            try? await Task.sleep(for: .milliseconds(10))
        }
        #expect(seen != nil, "the proxy reports the change it is working on")
        #expect(SwitchReconcile.decide(status: seen, generation: 9, configID: c.identity) == .pending)
        _ = await ack
        #expect(SwitchReconcile.decide(status: await report(rt), generation: 9, configID: c.identity) == .committed)
    }

    @Test func aRestartedProxyIsNeverReadAsCommittedOrPending() async {
        let rt = runtime(["A": Tagged(1)])
        let c = config("A")
        _ = await switchTo(rt, c, gen: 4)
        let r = await report(rt)
        let other = r.hello.processID &+ 1
        // The request was made to a different process than the one that answers the status question.
        if case .restarted = SwitchReconcile.decide(status: r, generation: 4, configID: c.identity, expectedProcess: other) {} else { Issue.record("a different process must be reported as restarted") }
        #expect(SwitchReconcile.decide(status: r, generation: 4, configID: c.identity, expectedProcess: r.hello.processID) == .committed)
    }

    @Test func aFailedPreferenceSaveAfterCommitIsReportedNotHidden() async {
        // The store directory is a regular file, so the save cannot succeed.
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("blocked-\(UUID().uuidString)")
        FileManager.default.createFile(atPath: file.path, contents: Data("x".utf8))
        let rt = runtime(["A": Tagged(1)], store: ProxyStore(directory: file))
        let ack = await switchTo(rt, config("A"), gen: 3)
        #expect(ack.isApplied, "the verified resolver is serving")
        #expect(ack.persisted == false, "but the proxy says it could not remember it across a restart")
        #expect(ack.detail.contains("Not saved"))
        let ok = await switchTo(runtime(["B": Tagged(2)]), config("B"), gen: 3)
        #expect(ok.persisted == true)
    }

    @Test func theLastVerifiedResolverWinsOverOlderStartOptions() async throws {
        let store = tempStore()
        let verified = config("Verified")
        try store.saveUpstream(verified)
        let rt = runtime(["Verified": Tagged(1), "Old": Tagged(2)], store: store)
        let outcome = rt.start(options: config("Old").legacyProviderConfiguration)
        guard case .resolver(let c) = outcome else { Issue.record("expected a resolver"); return }
        #expect(c.displayName == "Verified", "the saved start options may be older than what was last verified")
    }

    @Test func stoppingTheProxyAlsoRetiresTheControlListener() {
        let rt = runtime([:])
        rt.startListener(machServiceName: "test.invalid.\(UUID().uuidString)", clientRequirement: ProxyRuntime.appRequirement)
        #expect(rt.hasListenerForTesting)
        rt.stop()
        #expect(!rt.hasListenerForTesting, "a stopped proxy must not keep accepting control connections")
    }
}

extension AtomicSwitchTests {
    @Test func theExtensionNeverWritesAResolverNameIntoItsLog() async {
        let rt = runtime(["PrivateCorpResolver-7731": Tagged(1)])
        _ = await switchTo(rt, config("PrivateCorpResolver-7731"), gen: 21)
        let text = rt.diagnostics.export()
        #expect(!text.localizedCaseInsensitiveContains("PrivateCorpResolver"), "the extension cannot know a name is private, so it logs an identity")
        #expect(text.contains("Applied"))
    }
}

@Suite struct SensitiveRegistryTests {
    @Test func theNewestRegistrationsSurviveEvictionNotTheLexicographicallyLast() {
        for i in 0..<600 { DiagnosticLog.registerSensitive(["aaa-\(String(format: "%04d", i))-filler"]) }
        DiagnosticLog.registerSensitive(["zzz-the-newest-identifier"])
        #expect(DiagnosticLog.sanitize("see zzz-the-newest-identifier here").contains("‹private›"))
        #expect(!DiagnosticLog.sanitize("see aaa-0000-filler here").contains("‹private›"), "the oldest registration is the one evicted")
    }
}

@Suite struct HealthLatchTests {
    func report(pid: Int32, generation: Int, failedRecent: UInt64) -> ProxyStatusReport {
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: "t", processID: pid, generation: 1), applied: nil, lastUpstreamSuccess: nil,
                                 lastUpstreamFailure: nil, consecutiveFailures: 0, filteringEnabled: true, filterRules: 0, servingFromFallback: false)
        var o = QueryOutcomes(DNSProxyStats())
        o.generation = generation; o.recentTotal = 40; o.recentFailed = failedRecent
        r.outcomes = o
        return r
    }
    @Test func aRestartedProcessThatReusesAGenerationNumberStartsClean() {
        var l = HealthLatch()
        let first = l.update(report(pid: 10, generation: 1, failedRecent: 20))          // degraded, latched
        let held = l.update(report(pid: 10, generation: 1, failedRecent: 6))
        #expect(first)
        #expect(held, "between exit and enter rates the latch holds")
        // Same generation number, different process: the previous process's failures must not keep this one flagged.
        let fresh = l.update(report(pid: 11, generation: 1, failedRecent: 6))
        #expect(!fresh)
    }
}

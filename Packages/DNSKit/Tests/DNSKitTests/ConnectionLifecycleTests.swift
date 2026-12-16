import Foundation
import Testing
@testable import DNSCore

struct ConnectionLifecycleTests {
    @Test func aNormalSwitchGoesThroughTheStepsAndNeverShowsAFailure() {
        var l = ConnectionLifecycle(inUse: "Old", applied: 5)
        #expect(l.phase == .active)
        l.request(generation: 6, target: "New")
        #expect(l.phase == .switching && l.isTransitional && !l.isFailure && l.inUse == "Old")
        l.progress(generation: 6, .connecting); #expect(l.phase == .connecting)
        l.progress(generation: 6, .verifying); #expect(l.phase == .verifying)
        l.acknowledge(generation: 6, .applied)
        #expect(l.phase == .active && l.inUse == "New" && l.applied == 6 && l.target == nil)
    }

    @Test func progressNeverGoesBackwards() {
        var l = ConnectionLifecycle(inUse: "Old", applied: 1)
        l.request(generation: 2, target: "New")
        l.progress(generation: 2, .verifying)
        #expect(l.progress(generation: 2, .connecting) == .ignoredStale)       // a late report from an earlier step
        #expect(l.phase == .verifying)
    }

    @Test func aStaleAcknowledgementIsIgnoredAndNeverOverwritesTheNewerRequest() {
        var l = ConnectionLifecycle(inUse: "Old", applied: 1)
        l.request(generation: 2, target: "B")
        l.request(generation: 3, target: "C")                                   // the user switched again before B was answered
        #expect(l.acknowledge(generation: 2, .failedVerification("B is down")) == .ignoredStale)
        #expect(l.phase == .switching && !l.isFailure && l.target == "C")       // B's failure must not turn C's switch red
        #expect(l.acknowledge(generation: 2, .applied) == .ignoredStale)
        #expect(l.inUse == "Old")
        l.acknowledge(generation: 3, .applied)
        #expect(l.phase == .active && l.inUse == "C" && l.applied == 3)
    }

    @Test func aFailedSwitchIsTheOnlyRedStateAndKeepsThePreviousResolver() {
        var l = ConnectionLifecycle(inUse: "Old", applied: 1)
        l.request(generation: 2, target: "New")
        l.progress(generation: 2, .verifying)
        l.acknowledge(generation: 2, .failedVerification("could not be reached"))
        #expect(l.isFailure && l.inUse == "Old" && l.applied == 1)
        l.clearFailure()
        #expect(l.phase == .active)
    }

    @Test func overlappingRequestsAreNotErrors() {
        var l = ConnectionLifecycle(inUse: "Old", applied: 1)
        l.request(generation: 2, target: "New")
        l.acknowledge(generation: 2, .rejectedBusy)
        #expect(l.phase == .switching && !l.isFailure)
    }

    @Test func transientHealthReportsCannotInterruptASwitchOrRecoverAFailure() {
        var l = ConnectionLifecycle(inUse: "Old", applied: 1)
        l.request(generation: 2, target: "New")
        l.health(verified: false, trouble: "Requested New, but the proxy is using Old")      // normal mid-switch observation
        #expect(l.phase == .switching)
        l.acknowledge(generation: 2, .applied)
        l.health(verified: true, trouble: "5 of 20 failed"); #expect(l.phase == .degraded("5 of 20 failed"))
        l.health(verified: true, trouble: nil); #expect(l.phase == .active)
        l.request(generation: 3, target: "X"); l.acknowledge(generation: 3, .failedVerification("x"))
        l.health(verified: true, trouble: nil)
        #expect(l.isFailure)                                                                       // a failure is cleared by the user or a new request, not by a health poll
    }

    @Test func rapidSwitchesEndOnTheLastRequest() {
        var l = ConnectionLifecycle(inUse: "A", applied: 1)
        for g in 2...20 { l.request(generation: UInt64(g), target: "R\(g)") }
        for g in 2...19 { l.acknowledge(generation: UInt64(g), .applied) }     // every older acknowledgement arrives late
        #expect(l.phase == .switching && l.inUse == "A")
        l.acknowledge(generation: 20, .applied)
        #expect(l.phase == .active && l.inUse == "R20")
    }

    @Test func aRequestOlderThanTheNewestIsRefused() {
        var l = ConnectionLifecycle()
        l.request(generation: 10, target: "A")
        #expect(l.request(generation: 9, target: "B") == .ignoredStale)
        #expect(l.target == "A")
    }
}

struct DiagnosticLogTests {
    @Test func sanitizingRemovesPathsTokensEmailsAndIdentifierHostnames() {
        let s = DiagnosticLog.sanitize("Using https://dns.example.net/dns-query/abc123secret?token=zzz; user a.b@example.com; key 0123456789abcdef0123456789abcdef; host 1a2b3c4d5e.dns.example.net ok")
        #expect(!s.contains("dns-query") && !s.contains("abc123secret") && !s.contains("token=zzz"))
        #expect(!s.contains("a.b@example.com") && !s.contains("0123456789abcdef0123456789abcdef"))
        #expect(!s.contains("1a2b3c4d5e.dns"))
        #expect(s.contains("https://dns.example.net/…"))
    }

    @Test func ordinaryWordsAndProviderNamesSurvive() {
        let s = DiagnosticLog.sanitize("Control D over DNS over QUIC: verification failed after 120 ms: resolver timeout")
        #expect(s == "Control D over DNS over QUIC: verification failed after 120 ms: resolver timeout")
    }

    @Test func theLogIsBoundedFilterableAndExportsSanitizedText() {
        let log = DiagnosticLog(source: "app", capacity: 50)
        for i in 0..<80 { log.log(i % 10 == 0 ? .error : .info, i % 2 == 0 ? "switch" : "xpc", "event \(i)", operation: "op\(i % 3)", generation: UInt64(i)) }
        #expect(log.entries().count == 50)
        var f = DiagnosticFilter(); f.minimumSeverity = .error
        #expect(log.entries(f).allSatisfy { $0.severity == .error })
        f = DiagnosticFilter(); f.categories = ["xpc"]
        #expect(log.entries(f).allSatisfy { $0.category == "xpc" })
        f = DiagnosticFilter(); f.text = "event 79"
        #expect(log.entries(f).count == 1)
        log.log(.warning, "switch", "Using https://x.example/secret/path?k=v")
        let out = log.export()
        #expect(!out.contains("secret/path") && out.hasPrefix("DNS Resolver diagnostic log"))
    }

    @Test func recordsFromTheExtensionMergeOnceInTimeOrder() {
        let app = DiagnosticLog(source: "app"), ext = DiagnosticLog(source: "extension")
        app.log(.info, "switch", "requested", operation: "o1", generation: 7)
        ext.log(.info, "verify", "verifying", operation: "x1", generation: 7)
        let e = ext.recent(10)
        app.merge(e); app.merge(e)
        #expect(app.entries().count == 2)
        #expect(app.entries().last?.source == "extension")
    }
}

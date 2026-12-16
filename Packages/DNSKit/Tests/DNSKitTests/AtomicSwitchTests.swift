import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// The resolver replacement contract: verify first, swap atomically, acknowledge by generation, never fall back silently.
@Suite struct AtomicSwitchTests {
    func tempStore() -> ProxyStore { ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("dnsswitch-\(UUID().uuidString)")) }

    /// A resolver that answers every query with a tagged address, optionally slowly or not at all.
    final class Tagged: DNSUpstream, @unchecked Sendable {
        let tag: UInt8; let delay: Duration; let works: Bool
        private let lock = NSLock(); private var _closed = false
        var closed: Bool { lock.withLock { _closed } }
        init(_ tag: UInt8, delay: Duration = .zero, works: Bool = true) { self.tag = tag; self.delay = delay; self.works = works }
        func query(_ m: Data) async throws -> Data {
            if delay > .zero { try await Task.sleep(for: delay) }
            if closed { throw DNSProxyError.closed }
            guard works else { throw DNSProxyError.timeout }
            return makeResponse(for: m, a: [10, 0, 0, tag], ttl: 300)
        }
        func close() async { lock.withLock { _closed = true } }
    }

    func config(_ name: String, _ transport: DNSTransport = .tls) -> DNSProxyConfiguration {
        DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).test.example", addresses: ["192.0.2.1"], transport: transport)
    }
    func runtime(_ upstreams: [String: Tagged], store: ProxyStore? = nil, timeout: Duration = .seconds(2)) -> ProxyRuntime {
        ProxyRuntime(store: store ?? tempStore(), makeUpstream: { upstreams[$0.displayName] ?? Tagged(0, works: false) }, verificationTimeout: timeout, extensionBuild: "test")
    }
    func switchTo(_ rt: ProxyRuntime, _ c: DNSProxyConfiguration, gen: UInt64) async -> UpstreamSwitchAck {
        await rt.switchResolver(try! JSONEncoder().encode(c), generation: gen)
    }
    func answerTag(_ rt: ProxyRuntime, _ name: String = "www.example.org") async -> UInt8? {
        guard let r = await rt.pipeline.resolve(makeQuery(name)), let p = DNSWire.parse([UInt8](r)), p.rcode == 0 else { return nil }
        return [UInt8](r).last
    }

    @Test func appliesVerifiedResolverAndReportsWhatItProved() async {
        let rt = runtime(["A": Tagged(1), "B": Tagged(2)])
        let a = await switchTo(rt, config("A"), gen: 100)
        #expect(a.outcome == .applied && a.requestGeneration == 100 && a.current?.generation == 100)
        #expect(a.current?.negotiated.contains("TLS") == true && a.current?.displayName == "A")
        #expect(await answerTag(rt) == 1)
        let b = await switchTo(rt, config("B", .https), gen: 101)
        #expect(b.isApplied && b.current?.negotiated.contains("HTTPS") == true)
        #expect(await answerTag(rt) == 2)
    }

    @Test func protocolsReportWhatTheyProve() async {
        let rt = runtime(["H3": Tagged(1), "Q": Tagged(2), "O": Tagged(3)])
        var gen: UInt64 = 1
        for (name, t, expect) in [("H3", DNSTransport.doh3, "HTTP/3"), ("Q", .doq, "QUIC"), ("O", .odoh, "Oblivious")] {
            var c = config(name, t)
            if t == .odoh { c.relay = "https://relay.test.example/proxy"; c.relayAddresses = ["192.0.2.9"] }
            gen += 1
            let ack = await switchTo(rt, c, gen: gen)
            #expect(ack.isApplied, "\(name): \(ack.detail)")
            #expect(ack.current?.negotiated.contains(expect) == true)
            if t == .odoh { #expect(ack.current?.relay == "https://relay.test.example/proxy" && ack.current?.target == "odoh.test.example".replacingOccurrences(of: "odoh", with: "o")) }
        }
    }

    @Test func cacheFromTheOldResolverNeverOutlivesTheSwitch() async {
        let rt = runtime(["A": Tagged(1), "B": Tagged(2)])
        _ = await switchTo(rt, config("A"), gen: 10)
        #expect(await answerTag(rt) == 1)
        #expect(await answerTag(rt) == 1)          // now cached
        _ = await switchTo(rt, config("B"), gen: 11)
        #expect(await answerTag(rt) == 2)          // not the cached answer from A
    }

    @Test func failedVerificationChangesNothingAndNamesThePreviousResolver() async {
        let store = tempStore()
        let rt = runtime(["A": Tagged(1), "Bad": Tagged(9, works: false)], store: store)
        _ = await switchTo(rt, config("A"), gen: 10)
        let bad = await switchTo(rt, config("Bad"), gen: 11)
        #expect(bad.outcome == .failedVerification && bad.requestGeneration == 11)
        #expect(bad.current?.displayName == "A" && bad.current?.generation == 10)        // the previous resolver, named
        #expect(bad.detail.contains("previous resolver was not changed"))
        #expect(await answerTag(rt) == 1)                                                // still serving through A
        #expect(store.loadUpstream()?.displayName == "A")                               // and A is what a restart would use
    }

    @Test func nothingIsServedBySilentFallbackWhenTheFirstSwitchFails() async {
        let rt = runtime(["Bad": Tagged(9, works: false)])
        let bad = await switchTo(rt, config("Bad"), gen: 5)
        #expect(bad.outcome == .failedVerification && bad.current == nil)
        #expect(await answerTag(rt) == nil)         // SERVFAIL, not an answer from some other resolver
    }

    @Test func staleGenerationIsRejected() async {
        let rt = runtime(["A": Tagged(1), "B": Tagged(2)])
        _ = await switchTo(rt, config("A"), gen: 200)
        let late = await switchTo(rt, config("B"), gen: 150)
        #expect(late.outcome == .rejectedStale && late.requestGeneration == 150 && late.current?.displayName == "A")
        let same = await switchTo(rt, config("B"), gen: 200)
        #expect(same.outcome == .rejectedStale)
        #expect(await answerTag(rt) == 1)
    }

    @Test func overlappingSwitchIsRejectedWhileOneIsBeingVerified() async {
        let rt = runtime(["Slow": Tagged(1, delay: .milliseconds(400)), "B": Tagged(2)])
        async let first = switchTo(rt, config("Slow"), gen: 1)
        try? await Task.sleep(for: .milliseconds(100))
        let second = await switchTo(rt, config("B"), gen: 2)
        #expect(second.outcome == .rejectedBusy)
        #expect((await first).isApplied)
        #expect(await answerTag(rt) == 1)
    }

    @Test func slowVerificationTimesOutWithoutChangingAnything() async {
        let rt = runtime(["A": Tagged(1), "Hang": Tagged(5, delay: .seconds(30))], timeout: .milliseconds(150))
        _ = await switchTo(rt, config("A"), gen: 1)
        let t0 = ContinuousClock.now
        let r = await switchTo(rt, config("Hang"), gen: 2)
        #expect(r.outcome == .failedVerification && ContinuousClock.now - t0 < .seconds(3))
        #expect(await answerTag(rt) == 1)
    }

    @Test func plainDNSAndUnverifiedDNSCryptAreRejectedByPolicyBeforeAnyNetworkUse() async {
        let touched = Tagged(7)
        let rt = ProxyRuntime(store: tempStore(), makeUpstream: { _ in touched }, verificationTimeout: .seconds(1), extensionBuild: "test")
        let plain = await switchTo(rt, config("P", .cleartext), gen: 1)
        #expect(plain.outcome == .rejectedPolicy)
        let dnsc = await switchTo(rt, config("D", .dnscrypt), gen: 2)
        #expect(dnsc.outcome == .rejectedPolicy)
        let junk = await rt.switchResolver(Data("not json".utf8), generation: 3)
        #expect(junk.outcome == .rejectedPolicy)
        #expect(!touched.closed)             // never even constructed a client for them
    }

    @Test func queriesDuringAnInPlaceSwitchAreNeverDropped() async {
        let rt = runtime(["A": Tagged(1), "B": Tagged(2, delay: .milliseconds(150))])
        _ = await switchTo(rt, config("A"), gen: 1)
        let switching = Task { await switchTo(rt, config("B"), gen: 2) }
        var failures = 0
        for i in 0..<40 {
            if await answerTag(rt, "n\(i).example.org") == nil { failures += 1 }
            try? await Task.sleep(for: .milliseconds(5))
        }
        #expect((await switching.value).isApplied)
        #expect(failures == 0)                   // old resolver kept answering until the new one was verified and swapped in
    }

    @Test func repeatedAndConcurrentSwitchesEndInAConsistentState() async {
        let names = (0..<6).map { "R\($0)" }
        let rt = runtime(Dictionary(uniqueKeysWithValues: names.enumerated().map { ($1, Tagged(UInt8($0 + 1), delay: .milliseconds(20))) }))
        var acks: [UpstreamSwitchAck] = []
        await withTaskGroup(of: UpstreamSwitchAck.self) { g in
            for (i, n) in names.enumerated() { g.addTask { await self.switchTo(rt, self.config(n), gen: UInt64(i + 1)) } }
            for await a in g { acks.append(a) }
        }
        let applied = acks.filter(\.isApplied)
        #expect(applied.count >= 1)
        let report = await rt.statusReport()
        // What the extension reports is exactly what answers queries, and equals the highest applied generation.
        #expect(report.applied?.generation == applied.map(\.requestGeneration).max())
        let tag = await answerTag(rt)
        #expect(tag == UInt8((names.firstIndex(of: report.applied!.displayName)!) + 1))
        for a in acks where !a.isApplied { #expect(a.outcome == .rejectedBusy || a.outcome == .rejectedStale) }
    }

    @Test func statusReportsRealObservationsNotRequests() async {
        let rt = runtime(["A": Tagged(1)])
        var r = await rt.statusReport()
        #expect(r.applied == nil && r.lastUpstreamSuccess == nil)            // nothing verified yet
        _ = await switchTo(rt, config("A"), gen: 1)
        _ = await answerTag(rt)
        r = await rt.statusReport()
        #expect(r.applied?.displayName == "A" && r.lastUpstreamSuccess != nil && r.consecutiveFailures == 0 && r.hello.protocolVersion == ProxyControl.protocolVersion)
    }

    @Test func aStartWithASavedResolverIsReportedAsUnverified() async {
        let rt = runtime(["A": Tagged(1)])
        rt.configure(config("A"))
        let r = await rt.statusReport()
        #expect(r.applied == nil)          // started from saved settings, not yet proven
        #expect(await answerTag(rt) == 1)
        #expect(await rt.statusReport().lastUpstreamSuccess != nil)
    }

    @Test func handshakeReportsTheProtocolVersion() async {
        let rt = runtime([:])
        let d: Data? = await withCheckedContinuation { c in rt.hello(clientVersion: 2) { c.resume(returning: $0) } }
        let h = try? JSONDecoder.iso.decode(ProxyHello.self, from: d ?? Data())
        #expect(h?.protocolVersion == ProxyControl.protocolVersion && h?.extensionBuild == "test")
    }

    @Test func oldResolverIsClosedAfterReplacement() async {
        let a = Tagged(1), b = Tagged(2)
        let rt = runtime(["A": a, "B": b])
        _ = await switchTo(rt, config("A"), gen: 1)
        rt.pipeline.drainGrace = .milliseconds(100)
        _ = await switchTo(rt, config("B"), gen: 2)
        try? await Task.sleep(for: .milliseconds(400))
        #expect(a.closed && !b.closed)
    }

    @Test func aQueryInFlightDuringTheSwitchStillCompletesOnTheOldResolver() async {
        let rt = runtime(["A": Tagged(1, delay: .milliseconds(300)), "B": Tagged(2)])
        rt.pipeline.drainGrace = .seconds(2)
        _ = await switchTo(rt, config("A"), gen: 1)
        let inFlight = Task { await answerTag(rt, "slow.example.org") }
        try? await Task.sleep(for: .milliseconds(80))
        let ack = await switchTo(rt, config("B"), gen: 2)       // swapped while the query is waiting on A
        #expect(ack.isApplied)
        #expect(await inFlight.value == 1)                       // finished on A, not SERVFAIL
        #expect(await answerTag(rt, "fresh.example.org") == 2)  // anything new goes to B
    }

    @Test func lateReplyFromTheOldResolverNeverPopulatesTheNewCache() async {
        let rt = runtime(["A": Tagged(1, delay: .milliseconds(300)), "B": Tagged(2)])
        _ = await switchTo(rt, config("A"), gen: 1)
        let late = Task { await answerTag(rt, "late.example.org") }      // goes to A, answers after the switch
        try? await Task.sleep(for: .milliseconds(80))
        _ = await switchTo(rt, config("B"), gen: 2)
        #expect(await late.value == 1)                                    // caller still gets its answer
        #expect(await answerTag(rt, "late.example.org") == 2)             // but the cache holds nothing from A
    }
}

/// Audit R05: stop and switch share one lifecycle; a stop that arrives while a candidate is being verified wins.
extension AtomicSwitchTests {
    @Test func stopDuringVerificationPreventsTheCommitAndClosesTheCandidate() async {
        let slow = Tagged(7, delay: .milliseconds(400))
        let dir = tempStore()
        let rt = runtime(["Slow": slow], store: dir, timeout: .seconds(3))
        _ = rt.start(options: nil)
        let pending = Task { await switchTo(rt, config("Slow"), gen: 5) }
        try? await Task.sleep(for: .milliseconds(100))
        rt.stop()
        let ack = await pending.value
        #expect(!ack.isApplied, "a stopped proxy must not accept the result: \(ack.detail)")
        // Not a failed verification: the resolver was never tried and found wanting, the proxy was stopped under it. The app must be
        // able to tell the two apart, or it shows "Unverified" for a resolver that was fine.
        #expect(ack.outcome == .interrupted, "outcome was \(ack.outcome)")
        #expect(rt.pipeline.currentUpstream() == nil, "the stopped proxy must hold no resolver")
        #expect(slow.closed, "the abandoned candidate must be closed")
        #expect(dir.loadUpstream() == nil, "nothing may be persisted for an abandoned change")
        let late = await switchTo(rt, config("Slow"), gen: 6)
        #expect(!late.isApplied, "requests after stop are refused until the next start")
    }

    @Test func aRestartedProxyServesAgainAfterStop() async {
        let rt = runtime(["A": Tagged(1)])
        _ = await switchTo(rt, config("A"), gen: 1)
        #expect(await answerTag(rt) == 1)
        rt.stop()
        _ = rt.start(options: nil)
        _ = await switchTo(rt, config("A"), gen: 2)
        let upstream = rt.pipeline.currentUpstream()
        #expect(upstream != nil)
    }

    @Test func aStartAfterStopAcceptsNewChanges() async {
        let rt = runtime(["A": Tagged(1)])
        rt.stop()
        _ = rt.start(options: nil)
        let a = await switchTo(rt, config("A"), gen: 1)
        #expect(a.isApplied, Comment(rawValue: a.detail))
    }
}

/// Audit R14: the same switch request repeated after a lost reply is idempotent.
extension AtomicSwitchTests {
    final class CountingMaker: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        var made: Int { lock.withLock { n } }
        func make() -> Tagged { lock.withLock { n += 1 }; return Tagged(1) }
    }
    @Test func aRepeatedRequestIsAcknowledgedAppliedWithoutAnotherVerification() async {
        let maker = CountingMaker()
        let rt = ProxyRuntime(store: tempStore(), makeUpstream: { _ in maker.make() }, verificationTimeout: .seconds(2), extensionBuild: "t")
        let c = config("A")
        let first = await switchTo(rt, c, gen: 9)
        let again = await switchTo(rt, c, gen: 9)
        #expect(first.isApplied && again.isApplied, Comment(rawValue: again.detail))
        #expect(maker.made == 1, "no second connection or verification for a repeated request")
        #expect(again.current?.generation == 9)
    }
    @Test func theSameGenerationWithADifferentResolverIsStillRefused() async {
        let rt = runtime(["A": Tagged(1), "B": Tagged(2)])
        _ = await switchTo(rt, config("A"), gen: 9)
        let other = await switchTo(rt, config("B"), gen: 9)
        #expect(other.outcome == .rejectedStale)
        #expect(await answerTag(rt) == 1, "the applied resolver is unchanged")
    }
}

extension AtomicSwitchTests {
    @Test func aLostReplyIsReconciledAgainstWhatTheProxyReports() async {
        let rt = runtime(["A": Tagged(1)])
        let c = config("A")
        _ = await switchTo(rt, c, gen: 4)
        let report = await rt.statusReport()
        #expect(SwitchReconcile.decide(status: report, generation: 4, configID: c.identity) == .committed)
        if case .notCommitted(let using) = SwitchReconcile.decide(status: report, generation: 5, configID: c.identity) { #expect(using?.contains("A") == true) } else { Issue.record("a newer generation was not applied") }
        var other = c; other.addresses = ["192.0.2.77"]
        #expect(SwitchReconcile.decide(status: report, generation: 4, configID: other.identity) != .committed)
        #expect(SwitchReconcile.decide(status: nil, generation: 4, configID: c.identity) == .unknown)
    }
}

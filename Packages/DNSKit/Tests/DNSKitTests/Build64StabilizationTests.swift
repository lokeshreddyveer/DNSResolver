import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// Build 64 post-completion stabilization (findings P3-A01 to P3-A07 of the independent source audit, P3-A08 of its re-audit). Each test holds the exchange
/// it is about at a known point (a parked query, a held route check, a hook between two steps) instead of sleeping and hoping, and
/// fails on the Build 64 source.
@Suite(.serialized) struct Build64StabilizationTests {
    typealias Server = Phase3StreamRecoveryTests.LoopbackDoQServer
    typealias RC = Phase3RouteCheckTests

    /// Opens once; everything waiting, and everything that waits afterwards, goes on.
    final class Gate: @unchecked Sendable {
        private let lock = NSLock(); private var isOpen = false; private var waiters: [CheckedContinuation<Void, Never>] = []
        func wait() async {
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                let go: Bool = lock.withLock { if isOpen { return true }; waiters.append(c); return false }
                if go { c.resume() }
            }
        }
        func open() {
            let w: [CheckedContinuation<Void, Never>] = lock.withLock { isOpen = true; let w = waiters; waiters = []; return w }
            w.forEach { $0.resume() }
        }
    }

    final class Count: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        @discardableResult func next() -> Int { lock.withLock { n += 1; return n } }
        var value: Int { lock.withLock { n } }
    }

    /// A resolver that answers at once, except names starting with `held`: those wait until `release()`, then fail with a timeout (or
    /// return SERVFAIL for `held-servfail`, REFUSED for `held-refused`, an answer for `held-answer`). After the release they are no
    /// longer held. Names starting with `fail` fail at once.
    final class Gated: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock()
        private var holding = true, parked: [CheckedContinuation<Void, Never>] = [], arrivals: [(Int, CheckedContinuation<Void, Never>)] = []
        private var heldSoFar = 0, names: [String] = [], _rcode: UInt8 = 0
        private let holds: Bool
        init(holds: Bool = true) { self.holds = holds }
        var asked: [String] { lock.withLock { names } }
        var rcode: UInt8 { get { lock.withLock { _rcode } } set { lock.withLock { _rcode = newValue } } }
        func query(_ m: Data) async throws -> Data {
            let name = DNSWire.parse([UInt8](m)).map { String(decoding: $0.qname, as: UTF8.self) } ?? "?"
            let held = holds && name.hasPrefix("held")
            let rcode: UInt8 = lock.withLock { names.append(name); return _rcode }
            if name.hasPrefix("fail") { throw DNSProxyError.timeout }
            if held {
                await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                    let (park, ready): (Bool, [CheckedContinuation<Void, Never>]) = lock.withLock {
                        heldSoFar += 1
                        let n = heldSoFar, ready = arrivals.filter { $0.0 <= n }.map(\.1)
                        arrivals.removeAll { $0.0 <= n }
                        if holding { parked.append(c); return (true, ready) }
                        return (false, ready)
                    }
                    ready.forEach { $0.resume() }
                    if !park { c.resume() }
                }
                if name.hasPrefix("held-servfail") { return makeResponse(for: m, a: nil, ttl: 60, rcode: 2) }
                if name.hasPrefix("held-refused") { return makeResponse(for: m, a: nil, ttl: 60, rcode: 5) }
                if name.hasPrefix("held-answer") { return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60, rcode: 0) }
                throw DNSProxyError.timeout
            }
            return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60, rcode: rcode)
        }
        /// Returns once `n` held queries have arrived.
        func heldArrived(_ n: Int) async {
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                let now: Bool = lock.withLock { if heldSoFar >= n { return true }; arrivals.append((n, c)); return false }
                if now { c.resume() }
            }
        }
        func release() {
            let w: [CheckedContinuation<Void, Never>] = lock.withLock { holding = false; let w = parked; parked = []; return w }
            w.forEach { $0.resume() }
        }
        func close() async { release() }
    }

    static func rcode(_ d: Data?) -> Int { d.map { Int($0[$0.startIndex + 3] & 0x0F) } ?? -1 }
    static func until(_ limit: Duration = .seconds(3), _ condition: () async -> Bool) async {
        let end = ContinuousClock.now + limit
        while !(await condition()), ContinuousClock.now < end { try? await Task.sleep(for: .milliseconds(5)) }
    }

    // MARK: P3-A01 failure cache and the network generation

    @Test func aFailureFromThePreviousNetworkDoesNotRefuseTheSameLookupOnTheNewOne() async {
        let up = Gated(), p = DNSFilterPipeline(upstream: up)
        let name = "held-a01.example.org"
        async let old = p.resolve(makeQuery(name))
        await up.heldArrived(1)
        await p.networkPathChanged()                                    // clears the failure cache before the old query fails
        up.release()
        #expect(Self.rcode(await old) == 2, "the old query itself still fails")
        _ = await p.resolve(makeQuery(name))
        #expect(up.asked.filter { $0 == name }.count == 2, "the lookup on the new network reaches the resolver")
        _ = await p.resolve(makeQuery(name))
        #expect(up.asked.filter { $0 == name }.count == 2, "a failure on the current network is still remembered (RFC 9520)")
    }

    // MARK: P3-A02 the recovery streak

    @Test func aResolverErrorOnTheCurrentNetworkRestartsTheStreak() async {
        let up = Gated(), p = DNSFilterPipeline(upstream: up)
        for i in 0..<3 { _ = await p.resolve(makeQuery("ok\(i).a02.example.org")) }
        #expect(p.upstreamHealth().consecutiveAnswers == 3)
        up.rcode = 2
        _ = await p.resolve(makeQuery("servfail.a02.example.org"))
        let h = p.upstreamHealth()
        #expect(h.consecutiveAnswers == 0, "SERVFAIL is not a sound reply")
        #expect(h.consecutiveResolverErrors == 1 && h.consecutiveFailures == 0, "resolution and transport statistics stay separate")
    }

    @Test func nothingObservedOnThePreviousNetworkMovesTheStreak() async {
        let up = Gated(), p = DNSFilterPipeline(upstream: up)
        async let failed = p.resolve(makeQuery("held-fail.a02.example.org"))
        async let servfail = p.resolve(makeQuery("held-servfail.a02.example.org"))
        await up.heldArrived(2)
        await p.networkPathChanged()
        for i in 0..<2 { _ = await p.resolve(makeQuery("new\(i).a02.example.org")) }
        #expect(p.upstreamHealth().consecutiveAnswers == 2)
        up.release()
        _ = await failed; _ = await servfail
        let h = p.upstreamHealth()
        #expect(h.consecutiveAnswers == 2, "a failure or resolver error from the previous network neither restarts nor extends it")
        // P3-A08: nor do they move the other consecutive counters; the history still records both.
        #expect(h.consecutiveFailures == 0 && h.consecutiveResolverErrors == 0, "they describe the previous network, not this one")
        #expect(h.lastFailure != nil && h.lastResolverError != nil, "both are still recorded as what they are")
    }

    // MARK: P3-A08 the other consecutive counters that decide the status

    /// The current network has recovered (ten answers in a row); late failures, SERVFAILs and REFUSEDs from queries sent on the
    /// previous network then arrive. Enough of them to cross both Degraded thresholds (five in a row) in Build 65's first source.
    @Test func aRecoveredNetworkStaysRecoveredWhenLateResultsFromThePreviousOneArrive() async {
        let up = Gated(), p = DNSFilterPipeline(upstream: up)
        let names = (0..<5).map { "held-fail\($0).a08.example.org" } + (0..<3).map { "held-servfail\($0).a08.example.org" }
            + (0..<2).map { "held-refused\($0).a08.example.org" }
        let old = names.map { n in Task { await p.resolve(makeQuery(n)) } }
        await up.heldArrived(names.count)
        await p.networkPathChanged()
        for i in 0..<HealthLatch.recoveryStreak { _ = await p.resolve(makeQuery("new\(i).a08.example.org")) }
        let before = p.upstreamHealth()
        #expect(before.consecutiveAnswers == HealthLatch.recoveryStreak && before.consecutiveFailures == 0 && before.consecutiveResolverErrors == 0)
        up.release()
        for t in old { _ = await t.value }
        let h = p.upstreamHealth()
        #expect(h.consecutiveAnswers == HealthLatch.recoveryStreak)
        #expect(h.consecutiveFailures == 0, "late transport failures from the previous network do not end the recovery")
        #expect(h.consecutiveResolverErrors == 0, "late SERVFAIL and REFUSED replies from the previous network do not count here")
        #expect(h.lastFailure != nil && h.lastResolverError != nil, "the history still records them")
        var r = Phase3BatchCTests.report(failed: 5, total: 20, answers: h.consecutiveAnswers, failures: h.consecutiveFailures)
        r.consecutiveResolverErrors = h.consecutiveResolverErrors
        #expect(HealthLatch.recovered(r), "the recovery latch still sees a recovered resolver")
    }

    /// The current network is failing (five transport failures and five resolver errors in a row: both Degraded thresholds); a late
    /// answer to a query sent on the previous network then arrives. It must not hide the current failures.
    @Test func aLateAnswerFromThePreviousNetworkDoesNotHideTheCurrentNetworksFailures() async {
        let up = Gated(), p = DNSFilterPipeline(upstream: up)
        async let old = p.resolve(makeQuery("held-answer.a08.example.org"))
        await up.heldArrived(1)
        await p.networkPathChanged()
        for i in 0..<5 { _ = await p.resolve(makeQuery("fail\(i).a08.example.org")) }
        up.rcode = 2
        for i in 0..<5 { _ = await p.resolve(makeQuery("error\(i).a08.example.org")) }
        let before = p.upstreamHealth()
        #expect(before.consecutiveFailures == 5 && before.consecutiveResolverErrors == 5)
        up.release()
        #expect(Self.rcode(await old) == 0, "the old lookup itself is still answered")
        let h = p.upstreamHealth()
        #expect(h.consecutiveFailures == 5, "the current network's failures in a row stand")
        #expect(h.consecutiveResolverErrors == 5, "the current network's resolver errors in a row stand")
        #expect(h.consecutiveAnswers == 0)
        #expect(h.lastSuccess != nil, "the history still records the answer")
    }

    /// P3-A02 with P3-A07: the chosen resolver fails a query sent on the previous network and the fallback answers it.
    @Test func anOldNetworksFallbackAnswerMovesNeitherTheStreakNorTheChain() async {
        let primary = Gated(), secondary = Gated(holds: false)
        let chain = FallbackUpstream(primary: primary, secondary: secondary)
        let p = DNSFilterPipeline(upstream: chain)
        async let old = p.resolve(makeQuery("held-old.a07.example.org"))
        await primary.heldArrived(1)
        await p.networkPathChanged()
        for i in 0..<2 { _ = await p.resolve(makeQuery("new\(i).a07.example.org")) }
        #expect(p.upstreamHealth().consecutiveAnswers == 2)
        primary.release()
        #expect(Self.rcode(await old) == 0, "the old query is still answered, by the fallback")
        #expect(p.upstreamHealth().consecutiveAnswers == 2)
        #expect(await chain.servingFromFallback() == false, "no cool-down from the previous network")
        _ = await p.resolve(makeQuery("next.a07.example.org"))
        #expect(primary.asked.last == "next.a07.example.org", "the chosen resolver is asked")
        #expect(p.upstreamHealth().consecutiveAnswers == 3)
    }

    // MARK: P3-A07 the fallback chain

    @Test func aChainKeepsOnlyTheCurrentNetworksCoolDownAndObservations() async throws {
        let primary = Gated(), secondary = Gated(holds: false)
        let chain = FallbackUpstream(primary: primary, secondary: secondary)
        async let old = chain.queryReportingSource(makeQuery("held-a07.example.org"))
        await primary.heldArrived(1)
        await chain.networkPathChanged()
        primary.release()
        #expect((try await old).fromPrimary == false, "the old query falls back as before")
        #expect(await chain.servingFromFallback() == false)
        #expect(await chain.chainObservation() == [ChainMemberObservation(), ChainMemberObservation()], "the new network has seen nothing yet")
        #expect(try await chain.queryReportingSource(makeQuery("fresh-a07.example.org")).fromPrimary)
        // On the current network a failure still starts the cool-down.
        #expect(try await chain.queryReportingSource(makeQuery("held-now-a07.example.org")).fromPrimary == false)
        #expect(await chain.servingFromFallback())
        let o = try #require(await chain.chainObservation())
        #expect(o[0].answers == 1 && o[0].failures == 1 && o[1].answers == 1)
    }

    // MARK: P3-A03 QUIC connection identity

    @Test func anAnswerOnARetiredConnectionIsNoEvidenceForItsReplacement() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let c = RC.client(s, path: RC.dual)
        let session = c.sessionForTesting
        _ = try await c.query(makeQuery("a03-old.example.org"))
        let g1 = try await session.connection()
        await c.networkPathChanged()
        let g2 = try await session.connection()
        #expect(g2 !== g1)
        await session.noteSuccess(on: g1)                                // a late answer on the retired connection
        #expect(await session.hasAnswered(on: g2) == false)
        await session.invalidate(g2, after: DNSProxyError.timeout)      // the new connection's first stream went silent
        let g3 = try await session.connection()
        #expect(g3 !== g2, "a connection that never answered is dropped after a timeout, whatever another connection did")
        // Unchanged: a timeout on a connection that has just answered keeps it.
        _ = try await c.query(makeQuery("a03-new.example.org"))
        await session.invalidate(g3, after: DNSProxyError.timeout)
        #expect(try await session.connection() === g3, "one silent stream does not drop a connection that just answered")
        await c.close()
    }

    @Test func retiredConnectionsAreNotRememberedForever() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let c = RC.client(s, path: RC.dual)
        let session = c.sessionForTesting
        for i in 0..<12 {
            _ = try await c.query(makeQuery("r\(i).a03.example.org"))
            await c.networkPathChanged()
        }
        await Self.until { await session.retiredForTesting.alive == 0 }
        _ = try await c.query(makeQuery("last.a03.example.org"))
        await c.networkPathChanged()                                     // prunes on insert
        let r = await session.retiredForTesting
        #expect(r.stored <= 2, "only connections still alive are remembered: \(r)")
        await c.close()
    }

    // MARK: P3-A04 waiters on a shared connection attempt

    /// A client on an IPv6-only path to an IPv4 literal, so each connection attempt runs the route check first. The first check
    /// waits for `firstCheck`; every later one waits 30 s unless cancelled, and counts its cancellation.
    static func heldClient(_ s: Server, firstCheck: Gate, checks: Count, cancelled: Count) -> DoQClient {
        RC.client(s, path: RC.v6Only, check: { _, _ in
            if checks.next() == 1 { await firstCheck.wait(); return .unknown }
            do { try await Task.sleep(for: .seconds(30)) } catch { cancelled.next() }
            return .unknown
        })
    }

    /// After a shared attempt, a new one: its last waiter leaving still cancels it.
    static func expectLastWaiterCancels(_ c: DoQClient, checks: Count, cancelled: Count) async {
        await c.networkPathChanged()                                     // the next lookup needs a new connection
        let before = checks.value, gone = cancelled.value
        let q = Task { try await c.query(makeQuery("last-waiter.a04.example.org")) }
        await RC.waitUntil { checks.value == before + 1 }
        q.cancel()
        _ = try? await q.value
        await RC.waitUntil { cancelled.value == gone + 1 }
        #expect(cancelled.value == gone + 1, "the last waiter to leave cancels the attempt (its route check stops)")
        #expect(await c.sessionForTesting.connectWaitersForTesting == 0)
    }

    @Test func waitersOfACompletedAttemptLeaveTheCountAtZero() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let gate = Gate(), checks = Count(), cancelled = Count()
        let c = Self.heldClient(s, firstCheck: gate, checks: checks, cancelled: cancelled)
        let session = c.sessionForTesting
        let a = Task { try await c.query(makeQuery("a.a04.example.org")) }
        let b = Task { try await c.query(makeQuery("b.a04.example.org")) }
        await Self.until { await session.connectWaitersForTesting == 2 }
        #expect(await session.connectWaitersForTesting == 2)
        gate.open()
        _ = try await a.value; _ = try await b.value
        #expect(await session.connectWaitersForTesting == 0, "never below zero")
        await Self.expectLastWaiterCancels(c, checks: checks, cancelled: cancelled)
        await c.close()
    }

    @Test func aWaiterCancelledBeforeCompletionLeavesTheCountRight() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let gate = Gate(), checks = Count(), cancelled = Count()
        let c = Self.heldClient(s, firstCheck: gate, checks: checks, cancelled: cancelled)
        let session = c.sessionForTesting
        let a = Task { try await c.query(makeQuery("a.a04c.example.org")) }
        let b = Task { try await c.query(makeQuery("b.a04c.example.org")) }
        await Self.until { await session.connectWaitersForTesting == 2 }
        a.cancel()
        await #expect(throws: CancellationError.self) { _ = try await a.value }
        #expect(await session.connectWaitersForTesting == 1)
        #expect(cancelled.value == 0, "the attempt goes on for the other waiter")
        gate.open()
        #expect(try await b.value.count >= 12)
        #expect(await session.connectWaitersForTesting == 0)
        await Self.expectLastWaiterCancels(c, checks: checks, cancelled: cancelled)
        await c.close()
    }

    /// Waiters cancelled as the attempt completes, and waiters of an attempt the network change made useless finishing while the
    /// next attempt runs: the count ends at zero whatever the interleaving, and the last waiter still cancels.
    @Test func waitersRacingCompletionOrANewAttemptLeaveTheCountRight() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let gate = Gate(), checks = Count()
        let c = RC.client(s, path: RC.v6Only, check: { _, _ in
            if checks.next() == 1 { await gate.wait() }
            return .unknown
        })
        let session = c.sessionForTesting
        let lookups = (0..<6).map { i in Task { try await c.query(makeQuery("w\(i).a04r.example.org")) } }
        await Self.until { await session.connectWaitersForTesting == 6 }
        await c.networkPathChanged()                     // the held attempt now belongs to the old route: it will not be installed
        gate.open()
        for t in lookups.prefix(3) { t.cancel() }        // as the attempt completes
        for t in lookups { _ = try? await t.value }
        #expect(await session.connectWaitersForTesting == 0)
        await c.close()
        // And the rule still holds afterwards, on a new client whose first attempt was shared.
        let gate2 = Gate(), checks2 = Count(), cancelled2 = Count()
        let d = Self.heldClient(s, firstCheck: gate2, checks: checks2, cancelled: cancelled2)
        let x = Task { try await d.query(makeQuery("x.a04r.example.org")) }
        let y = Task { try await d.query(makeQuery("y.a04r.example.org")) }
        await Self.until { await d.sessionForTesting.connectWaitersForTesting == 2 }
        gate2.open()
        for t in [x, y] { _ = try? await t.value }
        await Self.expectLastWaiterCancels(d, checks: checks2, cancelled: cancelled2)
        await d.close()
    }

    // MARK: P3-A05 which DoQ queries a second stream may repeat

    static func withEDNS(_ q: Data, options: [UInt8] = []) -> Data {
        var b = [UInt8](q); b[11] = 1
        b += [0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, UInt8(options.count >> 8), UInt8(options.count & 0xFF)] + options
        return Data(b)
    }
    /// A TSIG (250, class ANY) or SIG(0) (24) record in the additional section; its data is opaque here.
    static func signed(_ q: Data, type: UInt16) -> Data {
        var b = [UInt8](q); b[11] = 1
        b += [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 255, 0, 0, 0, 0, 0, 0]
        return Data(b)
    }

    @Test func onlyAnOrdinaryLookupIsEligibleForASecondStream() {
        let q = makeQuery("plain.a05.example.org")
        #expect(StreamRecovery.eligible(q))
        #expect(StreamRecovery.eligible(Self.withEDNS(q)))
        #expect(StreamRecovery.eligible(Self.withEDNS(q, options: [0, 12, 0, 4, 0, 0, 0, 0])), "padding keeps a lookup ordinary")
        #expect(StreamRecovery.eligible(Self.withEDNS(q, options: [0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8])), "so does a cookie")
        for t: UInt16 in [249, 250, 251, 252] {
            #expect(!StreamRecovery.eligible(makeQuery("x.a05.example.org", type: t)), "type \(t): TKEY, TSIG, IXFR, AXFR")
        }
        #expect(!StreamRecovery.eligible(Self.signed(q, type: 250)), "TSIG-signed")
        #expect(!StreamRecovery.eligible(Self.signed(q, type: 24)), "SIG(0)-signed")
        #expect(!StreamRecovery.eligible(Self.withEDNS(q, options: [0, 3, 0, 0])), "an option whose meaning is not known (NSID)")
        var notify = [UInt8](q); notify[2] = 0x20
        #expect(!StreamRecovery.eligible(Data(notify)), "not a standard query")
        var response = [UInt8](q); response[2] |= 0x80
        #expect(!StreamRecovery.eligible(Data(response)), "QR set")
        #expect(!StreamRecovery.eligible(Data(q.prefix(11))))
        #expect(!StreamRecovery.eligible(Data(q.dropLast(2))), "truncated question")
    }

    /// End to end: a signed query on a fresh connection is not counted as recoverable; an ordinary one still is (the sequential
    /// recovery stays on for ordinary DoQ lookups).
    @Test func aSignedDoQQueryIsNeverPreparedForASecondStream() async throws {
        let s = try Server(.answer); try await s.start(); defer { s.stop() }
        let signedClient = RC.client(s, path: RC.dual)
        _ = try await signedClient.query(Self.signed(makeQuery("signed.a05.example.org"), type: 250))
        #expect(await signedClient.recoveryStats().eligible == 0)
        await signedClient.close()
        let plainClient = RC.client(s, path: RC.dual)
        _ = try await plainClient.query(makeQuery("plain.a05.example.org"))
        #expect(await plainClient.recoveryStats().eligible == 1)
        await plainClient.close()
    }

    // MARK: P3-A06 address race registration

    /// The race is won between the creation of the next address's attempt and its registration: that attempt is cancelled at once
    /// instead of running on to its own limit.
    @Test func anAttemptLaunchedAsTheRaceIsWonIsCancelled() async throws {
        let first = Gate(), won = DispatchSemaphore(value: 0), stopped = Count()
        let hook: @Sendable (Int) -> Void = { pos in
            guard pos == 1 else { return }
            first.open()                                   // address 0 now connects and wins...
            _ = won.wait(timeout: .now() + 2)              // ...before address 1's tasks are registered
        }
        let r = try await AddressRace.$beforeRegisteringForTesting.withValue(hook) {
            try await AddressRace.first(order: [0, 1], stagger: .milliseconds(20), attempt: { i in
                if i == 0 { await first.wait(); return 0 }
                do { try await Task.sleep(for: .seconds(30)) } catch { stopped.next(); throw error }
                return 1
            }, discard: { _ in }, outcomes: { _ in won.signal() })
        }
        #expect(r.index == 0)
        await RC.waitUntil { stopped.value == 1 }
        #expect(stopped.value == 1, "the late attempt is cancelled")
    }

    /// The same when the lookup is cancelled in that window.
    @Test func anAttemptLaunchedAsTheRaceIsCancelledIsCancelled() async throws {
        let stopped = Count(), inHook = Gate(), proceed = DispatchSemaphore(value: 0)
        let hook: @Sendable (Int) -> Void = { pos in
            guard pos == 1 else { return }
            inHook.open()
            _ = proceed.wait(timeout: .now() + 2)
        }
        let race = Task {
            try await AddressRace.$beforeRegisteringForTesting.withValue(hook) {
                try await AddressRace.first(order: [0, 1], stagger: .milliseconds(20), attempt: { i in
                    do { try await Task.sleep(for: .seconds(30)) } catch { stopped.next(); throw error }
                    return i
                }, discard: { _ in })
            }
        }
        await inHook.wait()
        race.cancel()                                       // settles the race while address 1's tasks are unregistered
        await #expect(throws: CancellationError.self) { _ = try await race.value }
        proceed.signal()
        await RC.waitUntil { stopped.value == 2 }
        #expect(stopped.value == 2, "both attempts stop, including the one launched in the window")
    }
}

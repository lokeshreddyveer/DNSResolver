import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore

private let corpName = "wiki.corp.example"
private let publicName = "www.example.org"

/// An HTTP/1.1 DoH answer for `query`, as the scripted connection's socket would deliver it.
private func http11Answer(_ query: Data) -> Data {
    let body = makeResponse(for: query)
    return Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: \(body.count)\r\n\r\n".utf8) + body
}

/// Changes the route once, from inside the scheduled exchange (after its timeout task has started, before the write).
private final class RouteFlip: @unchecked Sendable {
    let allowed = Toggle(true)
    private let armed = Toggle(true)
    let checkedAt = LockedList<ContinuousClock.Instant>()
    var permit: @Sendable () -> Bool { { [allowed, checkedAt] in checkedAt.append(.now); return allowed.value } }
    func fire() { if armed.value { armed.set(false); allowed.set(false) } }
}

// MARK: B47-01: the route check runs inside the scheduled operation, at the write, for DoH/1.1, DoT and ODoH

@Suite(.serialized) struct Build48WriteBoundaryTests {
    /// A pacer whose next turn is about half a second away, so the check can be shown to come after the pacing wait.
    static func heldPacer() async throws -> AdaptivePacer {
        var policy = PacerPolicy(); policy.initialRate = 2; policy.burst = 1; policy.maxWait = .seconds(5)
        let pacer = AdaptivePacer(policy: policy)
        try await pacer.acquire()
        return pacer
    }

    @Test func http11RouteChangedInsideTheScheduledRequestWritesNothingAndReusesTheConnection() async throws {
        let opens = LockedCounter(), sent = LockedList<Data>(), flip = RouteFlip()
        let pacer = try await Self.heldPacer()
        let client = DoHClient(config: Build47SendBoundaryTests.dohConfig(), pacer: pacer) { @Sendable in
            opens.increment()
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            c.testWillSend = { flip.fire() }
            c.testSent = { sent.append($0) }
            c.testSource = { guard let last = sent.items.last, let r = last.range(of: Data("\r\n\r\n".utf8)) else { throw DNSProxyError.badResponse }
                             return http11Answer(Data(last[r.upperBound...])) }
            return c
        }
        let started = ContinuousClock.now
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue(flip.permit) { try await client.query(makeQuery(corpName)) }
        }
        #expect(sent.items.isEmpty, "nothing was written after the route changed")
        #expect(flip.checkedAt.items.count == 1 && flip.checkedAt.items.allSatisfy { $0 - started >= .milliseconds(350) },
                "one check, after the pacing wait, inside the scheduled request: \(flip.checkedAt.items.map { $0 - started })")
        let s = await client.poolStateForTesting()
        #expect(s.inUse == 0 && s.idle == 1 && s.idleCancelled == 0, "permit released; the untouched connection is pooled: \(s)")
        let t = await client.transportSnapshot()
        #expect(t?.attemptFailures == 0 && t?.finalFailures == 0, "a withdrawn send is not a failed attempt: \(String(describing: t))")
        flip.allowed.set(true)
        let r = try await SendPermit.$current.withValue(flip.permit) { try await client.query(makeQuery(publicName)) }
        #expect(ReplyView(r)?.rcode == 0 && opens.value == 1 && sent.items.count == 1, "the same connection carries the next permitted query")
        await client.close()
    }

    @Test func dotRouteChangedInsideTheScheduledExchangeWritesNothingAndReusesTheConnection() async throws {
        let opens = LockedCounter(), sent = LockedList<Data>(), flip = RouteFlip()
        let pacer = try await Self.heldPacer()
        let client = DoTClient(config: Build47SendBoundaryTests.dotConfig(), pacer: pacer) { @Sendable in
            opens.increment()
            let c = DoTConnection(address: "127.0.0.1", port: 1, serverName: "dot.fixture.test")
            c.testWillSend = { flip.fire() }
            c.testSent = { sent.append($0) }
            c.testSource = { guard let last = sent.items.last else { throw DNSProxyError.badResponse }
                             return makeResponse(for: Data(last.dropFirst(2))) }        // drops the TCP length prefix
            return c
        }
        let started = ContinuousClock.now
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue(flip.permit) { try await client.query(makeQuery(corpName)) }
        }
        #expect(sent.items.isEmpty)
        #expect(flip.checkedAt.items.count == 1 && flip.checkedAt.items.allSatisfy { $0 - started >= .milliseconds(350) })
        let s = await client.poolStateForTesting()
        #expect(s.inUse == 0 && s.idle == 1 && s.idleCancelled == 0, "\(s)")
        let t = await client.transportSnapshot()
        #expect(t?.attemptFailures == 0 && t?.finalFailures == 0, "\(String(describing: t))")
        flip.allowed.set(true)
        let r = try await SendPermit.$current.withValue(flip.permit) { try await client.query(makeQuery(publicName)) }
        #expect(ReplyView(r)?.rcode == 0 && opens.value == 1 && sent.items.count == 1)
        await client.close()
    }

    @Test func odohRouteChangedInsideTheScheduledRelayRequestWritesNothingAndReusesTheConnection() async throws {
        let f = ODoHFixture(), opens = LockedCounter(), writes = LockedCounter(), flip = RouteFlip()
        let client = ODoHClient(config: ODoHOwnershipTests.config(), pacer: AdaptivePacer(policy: PacerPolicy()), target: f.target,
                                open: { @Sendable in
                                    opens.increment()
                                    let c = f.relayConnection(); let record = c.testSent
                                    c.testWillSend = { flip.fire() }
                                    c.testSent = { writes.increment(); record?($0) }
                                    return c
                                }, fetchTarget: nil)
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue(flip.permit) { try await client.query(makeQuery(corpName)) }
        }
        let s = await client.poolStateForTesting()
        #expect(writes.value == 0 && flip.checkedAt.items.count == 1)
        #expect(s.idle == 1 && s.idleCancelled == 0, "\(s)")
        flip.allowed.set(true)
        let r = try await SendPermit.$current.withValue(flip.permit) { try await client.query(makeQuery(publicName)) }
        #expect(ReplyView(r)?.rcode == 0 && opens.value == 1 && writes.value == 1)
        await client.close()
    }

    /// The target-configuration fetch carries no query name and is shared by every query waiting for it: a query whose route is
    /// withdrawn while the fetch runs must not fail it for the others.
    @Test func aSharedODoHConfigurationFetchIsNotFailedByOneWithdrawnQuery() async throws {
        let f = ODoHFixture(), a = Toggle(true), fetches = LockedCounter()
        let client = ODoHClient(config: ODoHOwnershipTests.config(), pacer: AdaptivePacer(policy: PacerPolicy()), target: nil,
                                open: { @Sendable in f.relayConnection() },
                                fetchTarget: { @Sendable in
                                    fetches.increment()
                                    a.set(false)                                           // query A's route changes during the fetch
                                    try await Task.sleep(for: .milliseconds(200))
                                    try SendPermit.check()                                 // where the fetch's own write would be checked
                                    return f.target
                                })
        let first = Task { try await SendPermit.$current.withValue({ a.value }) { try await client.query(makeQuery(corpName)) } }
        try await Task.sleep(for: .milliseconds(40))
        let second = Task { try await SendPermit.$current.withValue({ true }) { try await client.query(makeQuery(publicName)) } }
        await #expect(throws: SendPermit.Withdrawn.self) { _ = try await first.value }
        let r = try await second.value
        #expect(ReplyView(r)?.rcode == 0 && fetches.value == 1, "the waiting query is answered from the one shared fetch")
        await client.close()
    }

    @Test func cancellationInsideTheScheduledRequestIsStillACancellation() async throws {
        let sent = LockedList<Data>()
        let client = DoHClient(config: Build47SendBoundaryTests.dohConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            c.testSent = { sent.append($0) }
            c.testSource = { try await Task.sleep(for: .seconds(30)); throw DNSProxyError.closed }      // the resolver never answers
            return c
        }
        let t = Task { try await SendPermit.$current.withValue({ true }) { try await client.query(makeQuery(publicName)) } }
        try await Task.sleep(for: .milliseconds(100))
        t.cancel()
        await #expect(throws: CancellationError.self) { _ = try await t.value }
        let s = await client.poolStateForTesting()
        #expect(sent.items.count == 1 && s.inUse == 0 && s.idle == 0, "written once; the half-used connection is discarded: \(s)")
        await client.close()
    }
}

// MARK: B47-02: a routing change during an ordinary primary failure leaves the fallback chain untouched

@Suite(.serialized) struct Build48FallbackTests {
    final class FailsAs: DNSUpstream, @unchecked Sendable {
        let onFailure: @Sendable () -> Void
        let calls = LockedCounter()
        init(_ onFailure: @escaping @Sendable () -> Void = {}) { self.onFailure = onFailure }
        func query(_ message: Data) async throws -> Data { calls.increment(); onFailure(); throw DNSProxyError.closed }
        func close() async {}
    }

    @Test func anOrdinaryPrimaryFailureDuringARoutingChangeNeitherStartsTheCoolDownNorAsksTheFallback() async {
        let allowed = Toggle(true)
        let primary = FailsAs { allowed.set(false) }                     // the route changes while the primary's attempt fails
        let next = HeldUpstream(2, hold: false)
        let chain = FallbackUpstream(primary: primary, secondary: next)
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) { try await chain.query(makeQuery(corpName)) }
        }
        let onFallback = await chain.servingFromFallback()
        #expect(next.asked.isEmpty && !onFallback, "no cool-down and no second resolver")
        allowed.set(true)
        _ = try? await SendPermit.$current.withValue({ allowed.value }) { try await chain.query(makeQuery(publicName)) }
        #expect(primary.calls.value == 2, "the primary is still tried first for the next query")
    }

    @Test func anOrdinaryPrimaryFailureOnACurrentRouteStillUsesTheFallback() async throws {
        let primary = FailsAs(), next = HeldUpstream(2, hold: false)
        let chain = FallbackUpstream(primary: primary, secondary: next)
        let r = try await SendPermit.$current.withValue({ true }) { try await chain.query(makeQuery(publicName)) }
        let onFallback = await chain.servingFromFallback()
        #expect(ReplyView(r)?.rcode == 0 && next.asked.count == 1 && onFallback)
    }
}

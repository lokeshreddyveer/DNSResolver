import Foundation
import Testing
import DNSCore
@testable import DNSProxyCore

/// Phase 3 Batch F: the configured encrypted chain, demand-driven recovery of the chosen resolver, and suggestions drawn only from
/// what the chain did on this network.
@Suite(.serialized) struct Phase3BatchFTests {
    /// A resolver that answers or fails on command and counts what it was asked.
    actor Spy: DNSUpstream {
        var failing: Bool
        var cancelling = false
        private(set) var asked = 0
        init(failing: Bool) { self.failing = failing }
        func set(failing f: Bool) { failing = f }
        func set(cancelling c: Bool) { cancelling = c }
        func query(_ message: Data) async throws -> Data {
            asked += 1
            if cancelling { throw CancellationError() }
            if failing { throw DNSProxyError.timeout }
            return makeResponse(for: message)
        }
        func queryReportingSource(_ message: Data) async throws -> (reply: Data, fromPrimary: Bool) { (try await query(message), true) }
        nonisolated func transportSnapshot() async -> TransportTelemetry.Snapshot? { nil }
        func close() async {}
        func servingFromFallback() async -> Bool { false }
        func negotiatedDetail() async -> String? { nil }
        func networkPathChanged() async {}
    }

    // MARK: The chain

    /// Whatever fails, only the chain's own resolvers are asked, in order; a resolver outside it never is.
    @Test func noQueryLeavesTheConfiguredChain() async throws {
        let a = Spy(failing: true), b = Spy(failing: true), c = Spy(failing: false), outside = Spy(failing: false)
        let chain = UpstreamFactory.chain([a, b, c])
        for i in 0..<5 { _ = try await chain.query(makeQuery("n\(i).example.org")) }
        await a.set(failing: false); await b.set(failing: false)
        await chain.networkPathChanged()
        for i in 0..<5 { _ = try await chain.query(makeQuery("m\(i).example.org")) }
        await c.set(failing: true); await a.set(failing: true); await b.set(failing: true)
        await chain.networkPathChanged()
        for i in 0..<3 { _ = try? await chain.query(makeQuery("x\(i).example.org")) }
        #expect(await outside.asked == 0)
        let (na, nb, nc) = (await a.asked, await b.asked, await c.asked)
        #expect(na > 0 && nb > 0 && nc > 0)
        #expect(await chain.chainObservation()?.count == 3, "exactly the three configured resolvers")
    }

    @Test func theProductChainIsTheConfigurationAndItsFallbacksOnly() async {
        var primary = DNSProxyConfiguration(displayName: "P", serverName: "p.example", addresses: ["192.0.2.1"], transport: .tls)
        primary.fallback = [DNSProxyConfiguration(displayName: "F1", serverName: "f1.example", addresses: ["192.0.2.2"], transport: .https),
                            DNSProxyConfiguration(displayName: "F2", serverName: "f2.example", addresses: ["192.0.2.3"], transport: .tls)]
        let up = UpstreamFactory.make(primary)
        #expect(await up.chainObservation()?.count == 3)
        await up.close()
        #expect(await UpstreamFactory.make(DNSProxyConfiguration(displayName: "P", serverName: "p.example", addresses: ["192.0.2.1"], transport: .tls)).chainObservation() == nil)
    }

    /// Recovery stays demand-driven: once the chosen resolver works again, the first lookup after the cool-down goes back to it.
    @Test func theChosenResolverReturnsWithinOneCoolDown() async throws {
        let p = Spy(failing: true), f = Spy(failing: false)
        let coolDown = Duration.milliseconds(300)
        let chain = FallbackUpstream(primary: p, secondary: f, coolDown: coolDown)
        _ = try await chain.query(makeQuery("a.example.org"))              // the primary fails: cool-down starts
        await p.set(failing: false)
        let recovered = ContinuousClock.now
        var back: Duration?
        for i in 0..<40 {
            let (_, fromPrimary) = try await chain.queryReportingSource(makeQuery("q\(i).example.org"))
            if fromPrimary { back = ContinuousClock.now - recovered; break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let b = try #require(back)
        #expect(b <= coolDown + .milliseconds(100), "back on the chosen resolver after \(b)")
        #expect(await chain.servingFromFallback() == false)
    }

    // MARK: Observations

    @Test func theChainCountsWhatEachResolverDidOnThisNetworkOnly() async throws {
        let p = Spy(failing: true), f = Spy(failing: false)
        let chain = FallbackUpstream(primary: p, secondary: f, coolDown: .zero)
        for i in 0..<3 { _ = try await chain.query(makeQuery("q\(i).example.org")) }
        var o = try #require(await chain.chainObservation())
        #expect(o[0].failures == 3 && o[0].failuresInARow == 3 && o[0].answers == 0 && o[0].lastCause == "resolver timeout")
        #expect(o[1].answers == 3 && o[1].failures == 0)
        try await Task.sleep(for: .milliseconds(200))                     // idle: nothing changes
        #expect(await chain.chainObservation() == o)
        await p.set(failing: false)
        _ = try await chain.query(makeQuery("r.example.org"))
        o = try #require(await chain.chainObservation())
        #expect(o[0].answers == 1 && o[0].failuresInARow == 0 && o[0].failures == 3, "an answer ends the run; history stays")
        await chain.networkPathChanged()
        #expect(await chain.chainObservation() == [ChainMemberObservation(), ChainMemberObservation()], "another network starts afresh")
    }

    /// A lookup the client gave up is nobody's failure, and the fallback is not asked for it.
    @Test func aCancelledLookupIsNotAFailure() async throws {
        let p = Spy(failing: false), f = Spy(failing: false)
        let chain = FallbackUpstream(primary: p, secondary: f)
        await p.set(cancelling: true)
        await #expect(throws: CancellationError.self) { _ = try await chain.query(makeQuery("a.example.org")) }
        let o = try #require(await chain.chainObservation())
        #expect(o[0].failures == 0 && o[0].failuresInARow == 0 && o[1].answers == 0)
        #expect(await f.asked == 0)
    }

    // MARK: Advice

    static let members = [ChainAdvice.Member(name: "Resolver A", protocolName: "DoT"), ChainAdvice.Member(name: "Resolver B", protocolName: "DoH")]
    static func obs(_ fails: Int, inARow: Int, fallbackAnswers: Int) -> [ChainMemberObservation] {
        var p = ChainMemberObservation(); p.failures = fails; p.failuresInARow = inARow; p.lastCause = "connection closed"
        var f = ChainMemberObservation(); f.answers = fallbackAnswers
        return [p, f]
    }

    @Test func adviceNeedsRecordedFailuresAndAnAnswerFromTheChain() throws {
        #expect(ChainAdvice.text(nil, members: Self.members) == nil, "no chain, nothing to say")
        #expect(ChainAdvice.text([ChainMemberObservation(), ChainMemberObservation()], members: Self.members) == nil, "idle")
        #expect(ChainAdvice.text(Self.obs(2, inARow: 2, fallbackAnswers: 9), members: Self.members) == nil, "two failures are not a pattern")
        #expect(ChainAdvice.text(Self.obs(3, inARow: 3, fallbackAnswers: 0), members: Self.members) == nil, "nothing else worked here")
        #expect(ChainAdvice.text(Self.obs(9, inARow: 0, fallbackAnswers: 9), members: Self.members) == nil, "the chosen resolver answers again")
        let t = try #require(ChainAdvice.text(Self.obs(3, inARow: 3, fallbackAnswers: 4), members: Self.members))
        #expect(t == "On this network, Resolver A over DoT failed its last 3 tries (connection closed); your fallback Resolver B over DoH answered 4 lookups here. If this keeps happening on this network, DoH may suit it better than DoT. Nothing was changed: Resolver A is still tried first.")
        let same = [ChainAdvice.Member(name: "A", protocolName: "DoT"), ChainAdvice.Member(name: "B", protocolName: "DoT")]
        #expect(ChainAdvice.text(Self.obs(3, inARow: 3, fallbackAnswers: 1), members: same)?.contains("may suit") == false, "no protocol advice between equals")
        #expect(ChainAdvice.text(Self.obs(3, inARow: 3, fallbackAnswers: 1), members: [Self.members[0]]) == nil, "members must match the chain")
    }

    /// Even with advice showing, nothing is switched: after the cool-down the chosen resolver is asked first again.
    @Test func adviceNeverSwitchesTheResolver() async throws {
        let p = Spy(failing: true), f = Spy(failing: false)
        let chain = FallbackUpstream(primary: p, secondary: f, coolDown: .milliseconds(50))
        for i in 0..<3 { _ = try await chain.query(makeQuery("q\(i).example.org")); try await Task.sleep(for: .milliseconds(60)) }
        #expect(ChainAdvice.text(await chain.chainObservation(), members: Self.members) != nil)
        let before = await p.asked
        try await Task.sleep(for: .milliseconds(60))
        _ = try await chain.query(makeQuery("next.example.org"))
        #expect(await p.asked == before + 1, "the chosen resolver was tried first")
    }

    // MARK: Control protocol

    /// The status report gains an optional field; the protocol version stays 5. A Build 62 app ignores it and this app reads a
    /// Build 62 report without it.
    @Test func theChainFieldIsCompatibleBothWays() throws {
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: "61", processID: 1, generation: 1), applied: nil, lastUpstreamSuccess: nil,
                                  lastUpstreamFailure: nil, consecutiveFailures: 0, filteringEnabled: false, filterRules: 0, servingFromFallback: true)
        r.chain = Self.obs(3, inARow: 3, fallbackAnswers: 2)
        let data = try JSONEncoder.iso.encode(r)
        struct B62Report: Decodable { let consecutiveFailures: Int; let servingFromFallback: Bool }
        let old = try JSONDecoder.iso.decode(B62Report.self, from: data)
        #expect(old.servingFromFallback && old.consecutiveFailures == 0)
        #expect(try JSONDecoder.iso.decode(ProxyStatusReport.self, from: data).chain == r.chain)
        var json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        json["chain"] = nil
        let fromOld = try JSONDecoder.iso.decode(ProxyStatusReport.self, from: try JSONSerialization.data(withJSONObject: json))
        #expect(fromOld.chain == nil)
        #expect(ProxyControl.protocolVersion == 7, "7 since Phase 6 (the lookup tool); the chain field is unchanged")
    }
}

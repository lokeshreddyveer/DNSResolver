import Foundation
import Testing
import DNSCore
@testable import DNSProxyCore

/// P3-11 end to end: the pipeline with a real DoQ client (sequential stream recovery) against the loopback DoQ server.
///
/// - The 7 s query deadline counts from arrival and bounds everything inside the transport: connection set-up, the stream limit, the
///   recovery stream, pacing and the retries. None of them can restart it.
/// - A routing change while a stream is silent: the recovery stream is never sent on the old route. An answer that arrives after the
///   change is neither delivered nor cached.
@Suite(.serialized) struct Phase3DoQPipelineTests {
    typealias Server = Phase3StreamRecoveryTests.LoopbackDoQServer

    static func rcode(_ d: Data?) -> Int { d.map { Int($0[$0.startIndex + 3] & 0x0F) } ?? -1 }

    /// A resolver that acknowledges and never answers. The transport alone would take three tries of 5 s; the pipeline ends the query
    /// at its 7 s deadline with SERVFAIL. (A Phase 3 bench measured 10.7 s for Build 62 by calling the DoQ client directly, outside
    /// any pipeline.)
    @Test func theSevenSecondDeadlineBoundsEveryDoQQuery() async throws {
        let s = try Server(.silentAll); try await s.start(); defer { s.stop() }
        let c = Phase3StreamRecoveryTests.client(s, .sequential)
        let p = DNSFilterPipeline(upstream: c)
        let t0 = ContinuousClock.now
        let results = await withTaskGroup(of: (Int, Duration).self) { g -> [(Int, Duration)] in
            for i in 0..<12 {
                g.addTask {
                    let a = ContinuousClock.now
                    let r = await p.resolve(makeQuery("deadline-\(i).example.org"))
                    return (Self.rcode(r), ContinuousClock.now - a)
                }
            }
            var out: [(Int, Duration)] = []; for await r in g { out.append(r) }; return out
        }
        #expect(results.allSatisfy { $0.0 == 2 }, "SERVFAIL for every query: \(results.map(\.0))")
        let longest = results.map(\.1).max()!
        #expect(longest >= .milliseconds(6_800) && longest < .milliseconds(7_600), "ends at the 7 s deadline: \(longest)")
        #expect(ContinuousClock.now - t0 < .milliseconds(7_800))
        #expect(p.stats().failed == 12)
        await c.close()
    }

    /// The name becomes private (no forwarder) while its first stream is silent: no recovery stream is sent to the public resolver,
    /// the query fails as a routing change, and the next query for it never leaves the machine.
    @Test func aNameThatBecomesPrivateDuringASilentStreamGetsNoRecoveryStream() async throws {
        let s = try Server(.silentFirstQuery); try await s.start(); defer { s.stop() }
        let c = Phase3StreamRecoveryTests.client(s, .sequential)
        let p = DNSFilterPipeline(upstream: c)
        async let r = p.resolve(makeQuery("host.corp.example"))
        try await Task.sleep(for: .milliseconds(300))
        p.setDiscoveredPrivateDomains(["corp.example"])
        #expect(Self.rcode(await r) == 2, "SERVFAIL: the route changed under the query")
        #expect(s.queries == 1, "the recovery stream was never sent on the old route")
        #expect(await c.recoveryStats().extraStreams == 0)
        #expect(p.stats().failedBy[FailureCause.routingChanged] == 1)
        #expect(Self.rcode(await p.resolve(makeQuery("host.corp.example"))) == 5, "REFUSED: a private name with no encrypted resolver")
        #expect(s.queries == 1, "nothing more reached the public resolver")
        await c.close()
    }

    /// The name becomes private after its recovery stream was sent: the answer that arrives afterwards is not delivered, and the name
    /// stays private (the hold-down keeps a just-removed private domain private for a while).
    @Test func anAnswerArrivingAfterTheNameBecamePrivateIsNotDelivered() async throws {
        let s = try Server(.delay(.milliseconds(1_500))); try await s.start(); defer { s.stop() }
        let c = Phase3StreamRecoveryTests.client(s, .sequential)
        let p = DNSFilterPipeline(upstream: c)
        async let r = p.resolve(makeQuery("late.corp.example"))
        try await Task.sleep(for: .milliseconds(1_500))              // the first stream was cancelled at 1 s; the second is in flight
        p.setDiscoveredPrivateDomains(["corp.example"])
        #expect(Self.rcode(await r) == 2, "the answer from the old route is not delivered")
        #expect(await c.recoveryStats().extraStreams == 1 && s.queries == 2)
        #expect(p.stats().failedBy[FailureCause.routingChanged] == 1)
        #expect(Self.rcode(await p.resolve(makeQuery("late.corp.example"))) == 5 && s.queries == 2)
        await c.close()
    }

    /// An unrelated routing change while the recovery stream is in flight: the name keeps its public route, so the answer is
    /// delivered, but it is not cached (it was fetched under an older routing generation) and the next query asks again.
    @Test func anAnswerFetchedAcrossAnUnrelatedRoutingChangeIsDeliveredButNotCached() async throws {
        let s = try Server(.delay(.milliseconds(1_500))); try await s.start(); defer { s.stop() }
        let c = Phase3StreamRecoveryTests.client(s, .sequential)
        let p = DNSFilterPipeline(upstream: c)
        async let r = p.resolve(makeQuery("late.public.example"))
        try await Task.sleep(for: .milliseconds(1_500))
        p.setDiscoveredPrivateDomains(["corp.example"])
        #expect(Self.rcode(await r) == 0, "same route: delivered")
        #expect(await c.recoveryStats().extraStreams == 1 && s.queries == 2)
        #expect(Self.rcode(await p.resolve(makeQuery("late.public.example"))) == 0)
        #expect(s.queries == 3, "not served from the cache: \(s.queries)")
        await c.close()
    }
}

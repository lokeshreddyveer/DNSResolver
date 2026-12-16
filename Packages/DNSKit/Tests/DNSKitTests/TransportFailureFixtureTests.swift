import DNSCore
import Foundation
import Network
import Testing
@testable import DNSProxyCore

/// DoH (HTTP/2 first), DoQ and DoH3 against loopback fixtures that fail on purpose. Nothing leaves the machine and the system network
/// is untouched. Every failure must be bounded in time, correctly classified, leave no queued work behind, and never fall back to
/// another resolver or protocol.
@Suite(.serialized) struct TransportFailureFixtureTests {
    static let ceiling = Duration.seconds(25)

    static func doh(port: UInt16) -> DoHClient {
        var c = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        c.port = port; c.path = "/dns-query"
        return DoHClient(config: c)
    }
    static func timed(_ body: () async throws -> Data) async -> (cause: String, took: Duration) {
        let t0 = ContinuousClock.now
        do { _ = try await body(); return ("unexpected success", ContinuousClock.now - t0) }
        catch { return (FailureCause.classify(error), ContinuousClock.now - t0) }
    }
    static let acceptable: Set<String> = ["connection refused", "connection closed", "connection reset", "resolver timeout", "TLS/QUIC security error", "malformed response", "other error", "paced (resolver rate limit backlog)"]

    @Test func dohToAClosedPortFailsPromptlyAndIsClassified() async throws {
        let c = Self.doh(port: 1); defer { Task { await c.close() } }
        let r = await Self.timed { try await c.query(makeQuery("a.example.org")) }
        #expect(Self.acceptable.contains(r.cause) && r.cause != "unexpected success", "\(r.cause)")
        #expect(r.took < Self.ceiling, "took \(r.took)")
    }

    @Test func dohToAServerThatNeverAnswersIsBounded() async throws {
        let f = try await OutageFixtureTests.Fixture(.silent); defer { f.stop() }
        let c = Self.doh(port: f.port); defer { Task { await c.close() } }
        let r = await Self.timed { try await c.query(makeQuery("a.example.org")) }
        #expect(Self.acceptable.contains(r.cause) && r.cause != "unexpected success", "\(r.cause)")
        #expect(r.took < Self.ceiling, "took \(r.took)")
    }

    @Test func dohToAServerThatResetsOrSpeaksPlainTextNeverSendsDNSInTheClear() async throws {
        for b in [OutageFixtureTests.Fixture.Behaviour.reset, .garbage] {
            let f = try await OutageFixtureTests.Fixture(b); defer { f.stop() }
            let c = Self.doh(port: f.port)
            let r = await Self.timed { try await c.query(makeQuery("a.example.org")) }
            #expect(Self.acceptable.contains(r.cause) && r.cause != "unexpected success", "\(b): \(r.cause)")
            #expect(r.took < Self.ceiling)
            // The only thing the fixture may ever see first is a TLS handshake record (0x16), never HTTP or DNS.
            try await Task.sleep(for: .milliseconds(200))
            #expect(f.firstBytes.allSatisfy { $0 == 0x16 }, "first bytes \(f.firstBytes)")
            await c.close()
        }
    }

    @Test func manyConcurrentQueriesToADeadServerAllEndAndLeaveNothingQueued() async throws {
        let f = try await OutageFixtureTests.Fixture(.silent); defer { f.stop() }
        let c = Self.doh(port: f.port)
        let t0 = ContinuousClock.now
        let causes = await withTaskGroup(of: String.self) { g -> [String] in
            for i in 0..<64 { g.addTask { await Self.timed { try await c.query(makeQuery("c\(i).example.org")) }.cause } }
            var out: [String] = []; for await r in g { out.append(r) }; return out
        }
        #expect(causes.count == 64 && !causes.contains("unexpected success"))
        #expect(ContinuousClock.now - t0 < .seconds(60), "64 concurrent failures took \(ContinuousClock.now - t0)")
        // Nothing is stuck: a fresh query still ends (it would hang if a gate slot had leaked).
        let again = await Self.timed { try await c.query(makeQuery("after.example.org")) }
        #expect(again.cause != "unexpected success" && again.took < Self.ceiling, "\(again)")
        await c.close()
    }

    @Test func cancellingQueriesFreesTheirSlots() async throws {
        let f = try await OutageFixtureTests.Fixture(.silent); defer { f.stop() }
        let c = Self.doh(port: f.port)
        let tasks = (0..<40).map { i in Task { try await c.query(makeQuery("x\(i).example.org")) } }
        try await Task.sleep(for: .milliseconds(300))
        let t0 = ContinuousClock.now
        tasks.forEach { $0.cancel() }
        for t in tasks { _ = try? await t.value }
        #expect(ContinuousClock.now - t0 < .seconds(10), "cancelled queries took \(ContinuousClock.now - t0) to end")
        let again = await Self.timed { try await c.query(makeQuery("after.example.org")) }
        #expect(again.cause != "unexpected success" && again.took < Self.ceiling, "\(again)")
        await c.close()
    }

    @Test func doqAndDoH3ToAClosedUDPPortFailBoundedAndClassified() async throws {
        var q = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .doq)
        q.port = 9
        let doq = DoQClient(config: q)
        let r = await Self.timed { try await doq.query(makeQuery("a.example.org")) }
        #expect(r.cause != "unexpected success" && r.took < .seconds(40), "DoQ \(r)")
        await doq.close()
        var h = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .doh3)
        h.port = 9; h.path = "/dns-query"
        let doh3 = DoH3Client(config: h)
        let r3 = await Self.timed { try await doh3.query(makeQuery("a.example.org")) }
        #expect(r3.cause != "unexpected success" && r3.took < .seconds(40), "DoH3 \(r3)")
        await doh3.close()
    }

    @Test func aRefusedConfigurationNeverOpensASocket() async {
        var c = DNSProxyConfiguration(displayName: "Bad", serverName: "dns.example.org", addresses: ["dns.example.org"], transport: .https)
        c.path = "/dns-query"
        let u = UpstreamFactory.makeSingle(c)
        let r = await Self.timed { try await u.query(makeQuery("a.example.org")) }
        #expect(r.cause == "refused by policy", "\(r.cause)")
        #expect(r.took < .seconds(1))
    }
}

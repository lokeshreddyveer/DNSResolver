import Foundation
import Testing
import DNSCore
@testable import DNSProxyCore

/// The control protocol version stayed 5 through Phase 3 (owner approval, conditional on this): what the extension sends must decode
/// in a Build 62 app, and what a Build 62 extension sends must decode in this app. Phase 4 Batch A raised it to 6 on purpose (domain
/// routes: `verifyRoute`, `fetchRouting`); the handshake, refusal and upgrade checks for that are `Phase4ControlProtocolTests`. Reports travel as JSON (`ProxyEngine`); the only
/// changed type is the transport snapshot inside `DNSProxyStats` and `QueryOutcomes`. `B62Snapshot` is Build 62's declaration,
/// copied verbatim from `build/p3a/src-b62-snapshot` (synthesized Codable, as there).
@Suite struct Phase3ControlCompatibilityTests {
    struct B62Snapshot: Sendable, Equatable, Codable {
        public var connectionsOpened: UInt64 = 0
        public var attemptFailures: UInt64 = 0
        public var recovered: UInt64 = 0
        public var finalFailures: UInt64 = 0
        public var pacedRatePerSecond: Double? = nil
        public var overloadEvents: UInt64 = 0
        public var queriesDelayed: UInt64 = 0
        public var maxQueueDelayMs: Int = 0
        public init() {}
    }
    /// How a Build 62 app reads the stats reply: `DNSProxyStats` is unchanged since Build 62 except for the snapshot type it nests.
    struct B62StatsView: Decodable { let total: UInt64; let failed: UInt64; let failedBy: [String: UInt64]?; let transport: B62Snapshot? }
    struct B62OutcomesView: Decodable { let total: UInt64; let transport: B62Snapshot? }

    static func newSnapshot() -> TransportTelemetry.Snapshot {
        var t = TransportTelemetry.Snapshot()
        t.connectionsOpened = 3; t.attemptFailures = 2; t.recovered = 1; t.pacedRatePerSecond = 40; t.maxQueueDelayMs = 12
        t.secondStreamsSent = 4; t.answeredBySecondStream = 3
        t.lastConnection = [AddressAttempt(family: "IPv6", position: 1, outcome: FailureCause.noIPv6Route, elapsedMs: 250),
                            AddressAttempt(family: "IPv4", position: 1, outcome: "connected", elapsedMs: 31)]
        return t
    }

    /// Phase 3 added no control method: everything it changed travels inside existing replies (checked below). Since Build 62's 5 there
    /// are exactly two raises, each for the methods named here: Phase 4's (routing) and Phase 6's (the lookup tool, Batch C, and query inspection, Batch D, in one raise). Another
    /// raise must update this list and `Phase4ControlProtocolTests`.
    @Test func theOnlyRaisesSincePhase3AreForRoutingAndTheLookupTool() {
        let phase4Methods = [#selector(DNSProxyControlProtocol.verifyRoute(_:reply:)), #selector(DNSProxyControlProtocol.fetchRouting(reply:))]
        let phase6Methods = [#selector(DNSProxyControlProtocol.lookup(_:reply:)), #selector(DNSProxyControlProtocol.cancelLookup(_:reply:)),
                             #selector(DNSProxyControlProtocol.inspection(_:reply:))]
        #expect(ProxyControl.protocolVersion == 5 + 2)
        #expect((phase4Methods + phase6Methods).allSatisfy { ProxyRuntime.instancesRespond(to: $0) })
    }

    @Test func aBuild62AppReadsThisExtensionsStats() throws {
        var s = DNSProxyStats(); s.total = 10; s.failed = 2; s.failedBy = [FailureCause.noIPv6Route: 2]; s.transport = Self.newSnapshot()
        let json = try JSONEncoder().encode(s)
        let old = try JSONDecoder().decode(B62StatsView.self, from: json)
        #expect(old.total == 10 && old.failed == 2)
        #expect(old.failedBy?[FailureCause.noIPv6Route] == 2, "a new cause is an ordinary label to an older app")
        let t = try #require(old.transport)
        #expect(t.connectionsOpened == 3 && t.attemptFailures == 2 && t.recovered == 1 && t.pacedRatePerSecond == 40 && t.maxQueueDelayMs == 12)
        // The same through the diagnostics report.
        let o = try JSONEncoder().encode(QueryOutcomes(s, transport: s.transport))
        #expect(try JSONDecoder().decode(B62OutcomesView.self, from: o).transport?.connectionsOpened == 3)
    }

    @Test func thisAppReadsABuild62ExtensionsStats() throws {
        var old = B62Snapshot(); old.connectionsOpened = 5; old.recovered = 2; old.pacedRatePerSecond = 20
        var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(DNSProxyStats())) as! [String: Any]
        obj["total"] = 7
        obj["transport"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(old))
        let s = try JSONDecoder().decode(DNSProxyStats.self, from: JSONSerialization.data(withJSONObject: obj))
        #expect(s.total == 7)
        let t = try #require(s.transport)
        #expect(t.connectionsOpened == 5 && t.recovered == 2 && t.pacedRatePerSecond == 20)
        #expect(t.secondStreamsSent == nil && t.answeredBySecondStream == nil && t.lastConnection == nil)
        #expect(QueryOutcomes(s, transport: t).transportSummary?.contains("last connection") != true)
    }

    @Test func theNewFieldsRoundTrip() throws {
        let t = Self.newSnapshot()
        #expect(try JSONDecoder().decode(TransportTelemetry.Snapshot.self, from: JSONEncoder().encode(t)) == t)
    }
}

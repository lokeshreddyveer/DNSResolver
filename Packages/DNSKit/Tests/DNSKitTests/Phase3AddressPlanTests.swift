import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// Phase 3 Batch B: the order in which a resolver's address literals are tried (P3-03), what a path that cannot route a family does
/// to it (P3-10), and the per-address results Diagnostics shows (P3-06). The path is passed in explicitly, so nothing here depends
/// on this Mac's network.
@Suite struct Phase3AddressPlanTests {
    // Documentation addresses only (RFC 5737, RFC 3849): never contacted by these tests.
    static let v4a = "192.0.2.1", v4b = "192.0.2.2", v6a = "2001:db8::1", v6b = "2001:db8::2"
    static let dual = NetworkPathState(generation: 1, supportsIPv4: true, supportsIPv6: true)
    static let v4Only = NetworkPathState(generation: 1, supportsIPv4: true, supportsIPv6: false)
    static let v6Only = NetworkPathState(generation: 1, supportsIPv4: false, supportsIPv6: true)

    /// Records which addresses were started and which were cancelled.
    final class Log: @unchecked Sendable {
        private let lock = NSLock()
        private var started: [Int] = [], cancelled: [Int] = []
        func start(_ i: Int) { lock.withLock { started.append(i) } }
        func cancel(_ i: Int) { lock.withLock { cancelled.append(i) } }
        var order: [Int] { lock.withLock { started } }
        var wasCancelled: [Int] { lock.withLock { cancelled } }
    }

    /// An attempt that connects after `delay`, fails with `error`, or (neither) hangs until cancelled.
    static func attempt(_ log: Log, _ plan: [Int: (delay: Duration?, error: Error?)]) -> @Sendable (AddressPlanner.Attempt) async throws -> Int {
        { a in
            log.start(a.index)
            let p = plan[a.index] ?? (nil, nil)
            do {
                if let d = p.delay { try await Task.sleep(for: d) } else if p.error == nil { while true { try await Task.sleep(for: .seconds(60)) } }
            } catch { log.cancel(a.index); throw error }
            if let e = p.error { throw e }
            return a.index
        }
    }

    static func waitUntil(_ limit: Duration = .seconds(2), _ condition: () -> Bool) async {
        let end = ContinuousClock.now + limit
        while !condition(), ContinuousClock.now < end { try? await Task.sleep(for: .milliseconds(5)) }
    }

    // MARK: Ordering (P3-03)

    @Test func bothFamiliesRoutableInterleavesStartingWithIPv6() {
        let p = AddressPlanner([Self.v4a, Self.v4b, Self.v6a, Self.v6b])
        #expect(p.order(for: Self.dual) == [2, 0, 3, 1], "RFC 8305 §4: one address of each family in turn, IPv6 first")
    }

    @Test func aFamilyThePathCannotRouteGoesLastButIsStillTried() {
        let addrs = [Self.v4a, Self.v4b, Self.v6a, Self.v6b]
        #expect(AddressPlanner(addrs).order(for: Self.v4Only) == [0, 1, 2, 3], "IPv4 first behind a VPN without IPv6; IPv6 kept, last")
        #expect(AddressPlanner(addrs).order(for: Self.v6Only) == [2, 3, 0, 1], "IPv6 first on an IPv6-only network; IPv4 kept for NAT64")
    }

    @Test func aSingleFamilyKeepsTheProfileOrder() {
        #expect(AddressPlanner([Self.v4b, Self.v4a]).order(for: Self.dual) == [0, 1])
        #expect(AddressPlanner([Self.v6b, Self.v6a]).order(for: Self.v4Only) == [0, 1], "nothing is dropped when no address is routable")
        let none = NetworkPathState(generation: 1, supportsIPv4: false, supportsIPv6: false)
        #expect(AddressPlanner([Self.v4a, Self.v4b, Self.v6a, Self.v6b]).order(for: none) == [2, 0, 3, 1], "still interleaved when neither family is routable")
    }

    @Test func theAddressThatConnectedGoesFirstAndOneThatFailedGoesLast() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a, Self.v4b])        // dual order: v6a, v4a, v4b
        let log = Log()
        // IPv6 fails at once; the first IPv4 address connects.
        let r = try await p.race(path: Self.dual, attempt: Self.attempt(log, [1: (nil, NWError.posix(.ECONNREFUSED)), 0: (.milliseconds(5), nil)]), discard: { _ in })
        #expect(r.index == 0)
        #expect(p.memoryForTesting().winner == 0 && p.memoryForTesting().failed == [1])
        #expect(p.order(for: Self.dual) == [0, 2, 1], "winner first, the failed IPv6 address last")
    }

    @Test func theMemoryIsForgottenWhenThePathChanges() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a])
        _ = try await p.race(path: Self.dual, attempt: Self.attempt(Log(), [1: (nil, NWError.posix(.ECONNREFUSED)), 0: (.milliseconds(1), nil)]), discard: { _ in })
        #expect(p.order(for: Self.dual) == [0, 1])
        var next = Self.dual; next.generation = 2
        #expect(p.order(for: next) == [1, 0], "a new path starts from its capabilities again")
        _ = try await p.race(path: next, attempt: Self.attempt(Log(), [1: (nil, NWError.posix(.ECONNREFUSED)), 0: (.milliseconds(1), nil)]), discard: { _ in })
        p.forget()                                                     // the client heard of the change first
        #expect(p.order(for: next) == [1, 0])
    }

    @Test func aRaceThatEndsAfterThePathChangedTeachesNothing() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a])
        let gate = Log()
        let race = Task {
            try await p.race(path: Self.dual, attempt: { a in
                gate.start(a.index)
                if a.index == 1 { throw NWError.posix(.ECONNREFUSED) }
                while gate.wasCancelled.isEmpty { try await Task.sleep(for: .milliseconds(2)) }   // held until the path changes
                return a.index
            }, discard: { _ in })
        }
        await Self.waitUntil { gate.order.count == 2 }
        p.forget()
        gate.cancel(-1)
        _ = try await race.value
        #expect(p.memoryForTesting().winner == nil && p.memoryForTesting().failed.isEmpty, "learned on the old path, not used on the new one")
    }

    // MARK: Cancellation and timing

    @Test func aHangingFirstFamilyCostsOneStaggerAndIsCancelled() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a]), log = Log()
        let t0 = ContinuousClock.now
        let r = try await p.race(path: Self.dual, attempt: Self.attempt(log, [0: (.milliseconds(5), nil)]), discard: { _ in })   // IPv6 hangs
        let took = ContinuousClock.now - t0
        #expect(r.index == 0 && took >= .milliseconds(240) && took < .seconds(2), "\(took)")
        await Self.waitUntil { log.wasCancelled == [1] }
        #expect(log.wasCancelled == [1], "the losing IPv6 attempt is cancelled at once")
        // The next connection on this path starts with the address that worked, and does not try the hanging one at all.
        let log2 = Log()
        _ = try await p.race(path: Self.dual, attempt: Self.attempt(log2, [0: (.milliseconds(5), nil)]), discard: { _ in })
        #expect(log2.order == [0])
    }

    @Test func cancellingTheCallerStopsEveryAttemptAndRecordsThem() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a]), log = Log()
        let task = Task { try await p.race(path: Self.dual, stagger: .milliseconds(20), attempt: Self.attempt(log, [:]), discard: { _ in }) }
        await Self.waitUntil { log.order.count == 2 }
        task.cancel()
        await #expect(throws: CancellationError.self) { _ = try await task.value }
        await Self.waitUntil { log.wasCancelled.count == 2 }
        #expect(Set(log.wasCancelled) == [0, 1])
        #expect(p.lastAttempts?.map(\.outcome) == ["cancelled", "cancelled"])
        #expect(p.memoryForTesting().failed.isEmpty, "a cancelled lookup says nothing about the addresses")
    }

    // MARK: An honest cause (P3-10)

    @Test func anUnroutableFamilyFailsWithThatCause() async {
        let p = AddressPlanner([Self.v4a, Self.v4b])
        await #expect(throws: DNSProxyError.familyUnroutable(ipv6: false)) {
            _ = try await p.race(path: Self.v6Only, attempt: Self.attempt(Log(), [0: (nil, NWError.posix(.ENETUNREACH)), 1: (nil, NWError.posix(.ENETDOWN))]), discard: { _ in })
        }
        #expect(FailureCause.classify(DNSProxyError.familyUnroutable(ipv6: false)) == FailureCause.noIPv4Route)
        #expect(FailureCause.reason(FailureCause.noIPv6Route, serverName: "x").contains("no IPv6"))
    }

    @Test func aRoutableAddressFailureIsReportedOverTheMissingFamily() async {
        // IPv4-only path: the IPv4 address is refused, then the IPv6 one has no route. The refusal says more, and is retryable.
        let p = AddressPlanner([Self.v4a, Self.v6a])
        await #expect(throws: NWError.posix(.ECONNREFUSED)) {
            _ = try await p.race(path: Self.v4Only, attempt: Self.attempt(Log(), [0: (nil, NWError.posix(.ECONNREFUSED)), 1: (nil, NWError.posix(.ENETDOWN))]), discard: { _ in })
        }
    }

    /// A resolver none of whose addresses has a route is not tried again within the same lookup: each try would fail the same way.
    @Test func noRouteForAnyAddressIsNotRetried() async {
        final class Conn: Sendable {}
        let tries = Log()
        let pacer = AdaptivePacer()
        let t0 = ContinuousClock.now
        await #expect(throws: DNSProxyError.familyUnroutable(ipv6: true)) {
            _ = try await AttemptLoop.run(attempts: 3, pacer: pacer, telemetry: TransportTelemetry(),
                connect: { () async throws -> Conn in tries.start(0); throw DNSProxyError.familyUnroutable(ipv6: true) },
                use: { (_: Conn) async throws -> Data in Data() }, discard: { _, _ in })
        }
        #expect(tries.order.count == 1 && ContinuousClock.now - t0 < .milliseconds(80), "one try, no retry pause")
        // Other connect failures keep their retries.
        let other = Log()
        await #expect(throws: NWError.posix(.ECONNREFUSED)) {
            _ = try await AttemptLoop.run(attempts: 3, pacer: pacer, telemetry: TransportTelemetry(),
                connect: { () async throws -> Conn in other.start(0); throw NWError.posix(.ECONNREFUSED) },
                use: { (_: Conn) async throws -> Data in Data() }, discard: { _, _ in })
        }
        #expect(other.order.count == 3)
    }

    @Test func otherFailuresKeepTheirOwnCause() {
        // On a routable family, and for a timeout on an unroutable one (the system's NAT64 handling may have been tried), nothing is relabelled.
        #expect(AddressPlanner.explain(NWError.posix(.ENETUNREACH), family: .ipv4, pathLacksFamily: false) as? NWError == NWError.posix(.ENETUNREACH))
        #expect(AddressPlanner.explain(DNSProxyError.timeout, family: .ipv4, pathLacksFamily: true) as? DNSProxyError == .timeout)
        #expect(AddressPlanner.explain(NWError.posix(.ECONNREFUSED), family: .ipv6, pathLacksFamily: true) as? NWError == NWError.posix(.ECONNREFUSED))
    }

    // MARK: Diagnostics (P3-06)

    @Test func outcomesNameTheFamilyAndPositionNeverTheAddress() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a, Self.v6b])
        _ = try await p.race(path: Self.dual, attempt: Self.attempt(Log(), [1: (nil, NWError.posix(.EHOSTUNREACH)), 0: (.milliseconds(5), nil), 2: (.milliseconds(900), nil)]), discard: { _ in })
        let a = try #require(p.lastAttempts)
        #expect(a.map(\.family) == ["IPv6", "IPv4", "IPv6"] && a.map(\.position) == [1, 1, 2])
        #expect(a.map(\.outcome) == ["network unreachable", "connected", "not tried"])
        var t = TransportTelemetry.Snapshot(); t.lastConnection = a
        let line = try #require(QueryOutcomes(DNSProxyStats(), transport: t).transportSummary)
        #expect(line.contains("last connection: IPv6 #1 failed: network unreachable") && line.contains("IPv4 #1 connected"), "\(line)")
        for s in [Self.v4a, Self.v6a, Self.v6b, "2001:db8", "192.0.2"] { #expect(!line.contains(s), "no address in Diagnostics") }
        // Snapshots cross the XPC boundary: an older payload without the field still decodes.
        let old = try JSONDecoder().decode(TransportTelemetry.Snapshot.self, from: Data(#"{"connectionsOpened":1,"attemptFailures":0,"recovered":0,"finalFailures":0,"overloadEvents":0,"queriesDelayed":0,"maxQueueDelayMs":0}"#.utf8))
        #expect(old.lastConnection == nil)
    }

    @Test func aCleanConnectionAddsNothingToDiagnostics() async throws {
        let p = AddressPlanner([Self.v4a, Self.v6a])
        _ = try await p.race(path: Self.dual, attempt: Self.attempt(Log(), [1: (.milliseconds(1), nil)]), discard: { _ in })
        var t = TransportTelemetry.Snapshot(); t.lastConnection = p.lastAttempts
        #expect(QueryOutcomes(DNSProxyStats(), transport: t).transportSummary == nil)
    }
}

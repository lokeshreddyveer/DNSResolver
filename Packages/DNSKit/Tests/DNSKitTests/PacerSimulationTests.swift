import Foundation
import Testing
@testable import DNSProxyCore

/// A simulated resolver that sheds load the way the measured one does: when one client sends more than `limit` queries within
/// a second it ends the connection, failing every query in flight on it; a new connection is accepted at once. The simulated
/// client follows the same loop as QUICSession.perform (pace, send, three tries with jittered backoff, report closures to the pacer).
/// Used to check the pacer's constants against a resolver whose limit is known, instead of only against live ones.
enum SimBehavior: Sendable {
    case fixed(Int)                                   // sheds load above N queries within any second (0: never)
    case changing([(at: Double, limit: Int)])         // the limit changes over time (seconds since the start)
    case tokenBucket(burst: Int, refill: Int)         // burst-based: a bucket of `burst`, refilled at `refill` per second
    case outages(up: Double, down: Double)            // answers for `up` s, then drops everything for `down` s, repeatedly
    case slowRecovery(limit: Int, until: Double, down: Double)   // limit, then an outage of `down` s after `until`
}

actor SimResolver {
    let behavior: SimBehavior
    private let start = ContinuousClock.now
    private var arrivals: [ContinuousClock.Instant] = []
    private var bucket: Double
    private var lastRefill = ContinuousClock.now
    private var generation = 0
    private(set) var closures = 0
    init(behavior: SimBehavior) {
        self.behavior = behavior
        if case .tokenBucket(let b, _) = behavior { bucket = Double(b) } else { bucket = 0 }
    }
    private func limitNow(_ t: Double) -> Int {
        switch behavior {
        case .fixed(let n): return n
        case .changing(let steps): return steps.last(where: { $0.at <= t })?.limit ?? steps.first?.limit ?? 0
        case .slowRecovery(let n, _, _): return n
        default: return 0
        }
    }
    private func isDown(_ t: Double) -> Bool {
        switch behavior {
        case .outages(let up, let down): return t.truncatingRemainder(dividingBy: up + down) >= up
        case .slowRecovery(_, let until, let down): return t >= until && t < until + down
        default: return false
        }
    }
    func arrive() -> Int {
        let now = ContinuousClock.now
        let t = (now - start) / .seconds(1)
        if isDown(t) { generation += 1; closures += 1; return generation }       // the connection is dropped, a new one is dropped too
        if case .tokenBucket(let b, let r) = behavior {
            bucket = min(Double(b), bucket + (now - lastRefill) / .seconds(1) * Double(r)); lastRefill = now
            bucket -= 1
            if bucket < 0 { generation += 1; closures += 1; bucket = 0 }
            return generation
        }
        arrivals.append(now); arrivals.removeAll { now - $0 > .seconds(1) }
        let limit = limitNow(t)
        if limit > 0, arrivals.count > limit { generation += 1; closures += 1; arrivals.removeAll() }
        return generation
    }
    func current() -> Int { generation }
}

struct SimResult { var ok = 0, failed = 0, closures = 0, seconds = 0.0, p95ms = 0, finalRate: Double? = nil, overloads: UInt64 = 0 }

func simulate(_ behavior: SimBehavior, policy: PacerPolicy, queries: Int = 300, width: Int = 64) async -> SimResult {
    let server = SimResolver(behavior: behavior)
    let pacer = AdaptivePacer(policy: policy)
    let t0 = ContinuousClock.now
    var lat: [Int] = []; var ok = 0, failed = 0
    await withTaskGroup(of: (Bool, Int).self) { g in
        var next = 0, running = 0
        func add() {
            next += 1; running += 1
            g.addTask {
                let start = ContinuousClock.now
                for attempt in 0..<3 {
                    if attempt > 0 { try? await Task.sleep(for: .milliseconds(80 * attempt + Int.random(in: 0..<40))) }
                    do { try await pacer.acquire() } catch { break }
                    let gen = await server.arrive()
                    try? await Task.sleep(for: .milliseconds(25))
                    if await server.current() == gen {
                        await pacer.noteSuccess()
                        return (true, Int((ContinuousClock.now - start) / .milliseconds(1)))
                    }
                    await pacer.noteOverload(connection: ObjectIdentifier(DummyBox.connection(gen)))
                }
                return (false, Int((ContinuousClock.now - start) / .milliseconds(1)))
            }
        }
        while next < queries && running < width { add() }
        for await (r, ms) in g { running -= 1; if r { ok += 1; lat.append(ms) } else { failed += 1 }; if next < queries { add() } }
    }
    lat.sort()
    let snap = await pacer.snapshot()
    return SimResult(ok: ok, failed: failed, closures: await server.closures, seconds: (ContinuousClock.now - t0) / .seconds(1),
                     p95ms: lat.isEmpty ? 0 : lat[min(lat.count - 1, lat.count * 95 / 100)], finalRate: snap.ratePerSecond, overloads: snap.overloadEvents)
}

/// One distinct, live object per simulated connection generation, as real connections are. (A fixed set of 64 made the pacer's
/// one-penalty-per-connection rule swallow every closure after the 64th, which the simulation then mistook for pacer failures.)
enum DummyBox {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var made: [Int: DummyConnection] = [:]
    static func connection(_ gen: Int) -> DummyConnection {
        lock.lock(); defer { lock.unlock() }
        if let c = made[gen] { return c }
        let c = DummyConnection(); made[gen] = c; return c
    }
}

let simScenarios: [(String, SimBehavior, Int)] = [
    ("limit 60", .fixed(60), 300), ("limit 100", .fixed(100), 300), ("limit 200", .fixed(200), 300), ("no limit", .fixed(0), 300),
    ("limit 10 (below the floor)", .fixed(10), 60),
    ("limit 200 -> 40 -> 200", .changing([(0, 200), (2, 40), (5, 200)]), 400),
    ("bucket burst 40 refill 50", .tokenBucket(burst: 40, refill: 50), 300),
    ("outage 0.3 s every 0.7 s", .outages(up: 0.4, down: 0.3), 250),
    ("limit 100 then 3 s outage", .slowRecovery(limit: 100, until: 1.5, down: 3), 400),
]

struct PacerSimulationTests {
    @Test func aResolverThatShedsLoadIsServedWithoutFinalFailures() async {
        for limit in [60, 100] {
            let r = await simulate(.fixed(limit), policy: PacerPolicy())
            #expect(r.failed <= r.ok / 50, "limit \(limit): \(r)")
        }
    }

    @Test func aResolverWithoutALimitIsNotHeldBack() async {
        let r = await simulate(.fixed(0), policy: PacerPolicy())
        #expect(r.failed == 0 && r.overloads == 0 && r.seconds < 3, "\(r)")
    }

    @Test func anEndpointAllowingFewerQueriesThanTheFloorIsStillServed() async {
        let r = await simulate(.fixed(10), policy: PacerPolicy(), queries: 60)
        #expect(r.failed <= 6, "\(r)")
    }

    @Test func aChangingLimitIsFollowedDownAndBackUp() async {
        let r = await simulate(.changing([(0, 200), (2, 40), (5, 200)]), policy: PacerPolicy(), queries: 400)
        #expect(r.failed <= 8, "\(r)")
    }

    @Test func aBurstBasedLimitIsServed() async {
        let r = await simulate(.tokenBucket(burst: 40, refill: 50), policy: PacerPolicy())
        #expect(r.failed <= 6, "\(r)")
    }

    /// Opt-in sweep that prints the table used to choose the constants: DNS_SIM=1 swift test --filter sweep
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_SIM"] == "1")) func sweep() async {
        var rows: [String] = []
        for (name, behavior, n) in simScenarios {
            for (label, mod) in [("default", { (_: inout PacerPolicy) in }),
                                 ("initial 100 burst 32", { $0.initialRate = 100; $0.burst = 32 }),
                                 ("decrease 0.85", { $0.decrease = 0.85 })] {
                var p = PacerPolicy(); mod(&p)
                let r = await simulate(behavior, policy: p, queries: n)
                rows.append("\(name) | \(label) | ok \(r.ok) failed \(r.failed) closures \(r.closures) | \(String(format: "%.1f", r.seconds)) s | p95 \(r.p95ms) ms | final rate \(r.finalRate.map { String(Int($0)) } ?? "unlimited")")
            }
        }
        print("SIM-TABLE\n" + rows.joined(separator: "\n"))
    }
}

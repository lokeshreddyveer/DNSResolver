import Foundation

/// Concurrent identical queries share one upstream exchange (R5, 2026-12-13).
///
/// Why: N clients asking the same question at the same moment (every app re-resolving after a network change, a page load)
/// otherwise cost N encrypted exchanges, N pacing turns and N chances for a resolver rate limit; several identical outstanding
/// queries also raise the odds of a spoofed answer being accepted (RFC 5452 §5). Unbound (`mesh_new_client`), dnsproxy
/// (`pending.go`) and Go's `singleflight` do the same.
///
/// Safety rules (owner's acceptance criteria and GHSA-4qjf-2hgm-92q6, where dnsproxy shared a *repaired* reply across waiters):
/// - Only equivalent requests share an exchange: the exact question bytes (so letter case too), the header flags that change an
///   answer (opcode, RD, CD, AD), the whole OPT record except padding, the route (main resolver or which forwarder, and the object
///   that serves it), and the resolver, network-path and policy generations. A switch of any of these starts a new exchange, so
///   an in-flight reply never crosses a switch.
/// - The leader's reply is checked with the shared validator (`DNSWire.validateReply`, strict question binding, no repair)
///   before anyone receives it; an invalid reply is a failure for every waiter and is never cached.
/// - Each waiter gets its own copy with its own transaction ID, keeps its own deadline and cancellation, and does its own
///   filtering, caching and accounting afterwards.
/// - Bounded: at most `maxFlights` questions in flight and `maxWaitersPerFlight` waiters each. Past either bound the query is
///   simply not coalesced and takes the normal admission gate, which has its own bound, so behaviour is never worse than before.
/// - When every waiter has gone (cancelled or timed out), the exchange itself is cancelled.
final class QueryCoalescer: @unchecked Sendable {
    struct Key: Hashable, Sendable {
        let question: [UInt8]
        let flags: UInt16
        let edns: [UInt8]
        let route: String
        let target: ObjectIdentifier
        let resolverGeneration: Int
        let networkGeneration: Int
        let policyGeneration: Int
    }

    enum Outcome: Sendable {
        /// Phase 6: with the resolver's EDE codes (including those the transport removed with an OPT record it added).
        case reply([UInt8], DNSWire.Parsed, ResolverSignals)
        case failure(String)
    }

    /// Mutated only under `lock`.
    private final class Flight: @unchecked Sendable {
        var waiters: [Int: CheckedContinuation<Outcome?, Never>] = [:]
        var task: Task<Void, Never>?
        var shared = 0
    }

    private let lock = NSLock()
    private var flights: [Key: Flight] = [:]
    private var nextID = 0
    private var joinedTotal = 0
    let maxFlights: Int
    let maxWaitersPerFlight: Int

    init(maxFlights: Int = 1024, maxWaitersPerFlight: Int = 256) {
        self.maxFlights = maxFlights; self.maxWaitersPerFlight = maxWaitersPerFlight
    }

    /// Questions in flight now, and how many queries so far were answered by another query's exchange (for tests and diagnostics).
    var inFlight: Int { lock.withLock { flights.count } }
    var joined: Int { lock.withLock { joinedTotal } }

    /// The key for one well-formed query on one route, or nil when it must not be shared: anything but an ordinary query
    /// (`DNSCache.isCacheable`, A45-02), such as a signed one, takes its own exchange.
    static func key(query b: [UInt8], _ p: DNSWire.Parsed, route: String, target: AnyObject, resolverGeneration: Int, networkGeneration: Int,
                    policyGeneration: Int) -> Key? {
        guard DNSCache.isCacheable(p), p.questionEnd <= b.count else { return nil }
        var edns: [UInt8] = []
        if let o = p.records.first(where: { $0.type == 41 }) {
            // Payload size, extended RCODE, version and flags (the OPT class and TTL), then every option except padding (12),
            // which only pads this one message and says nothing about the question.
            edns = Array(b[(o.ttlOffset - 2)..<(o.ttlOffset + 4)])
            var i = o.rdataOffset; let end = o.rdataOffset + o.rdataLength
            while i + 4 <= end, let code = DNSWire.u16(b, i), let len = DNSWire.u16(b, i + 2), i + 4 + len <= end {
                if code != 12 { edns += b[i..<(i + 4 + len)] }
                i += 4 + len
            }
        }
        let flags = (UInt16(b[2]) << 8 | UInt16(b[3])) & 0x7930           // opcode, RD, AD, CD
        return Key(question: Array(b[12..<p.questionEnd]), flags: flags, edns: edns, route: route, target: ObjectIdentifier(target),
                   resolverGeneration: resolverGeneration, networkGeneration: networkGeneration, policyGeneration: policyGeneration)
    }

    /// Waits for the exchange for `key`, starting it with `exchange` if this is the first such query. Returns nil when the query
    /// was not admitted (a bound was reached); the caller then makes its own exchange. A cancelled waiter gets
    /// `.failure("cancelled")` at once and does not cancel the exchange unless it was the last one waiting.
    /// `joined` runs (outside the lock) when this query waits on an exchange already in flight instead of starting one.
    /// `joinOnly` (Phase 6 Batch C, a diagnostic lookup): join an exchange already in flight, but never start one others would join;
    /// with none in flight it returns nil and the caller makes its own exchange.
    func run(_ key: Key, joinOnly: Bool = false, joined: () -> Void = {}, exchange: @escaping @Sendable () async -> Outcome) async -> Outcome? {
        let id: Int = lock.withLock { nextID += 1; return nextID }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<Outcome?, Never>) in
                lock.lock()
                if Task.isCancelled { lock.unlock(); c.resume(returning: .failure(FailureCause.cancelled)); return }
                if let f = flights[key] {
                    guard f.waiters.count < maxWaitersPerFlight else { lock.unlock(); c.resume(returning: nil); return }
                    f.waiters[id] = c; f.shared += 1; joinedTotal += 1
                    lock.unlock()
                    joined()
                    return
                }
                guard !joinOnly, flights.count < maxFlights else { lock.unlock(); c.resume(returning: nil); return }
                let f = Flight()
                f.waiters[id] = c
                flights[key] = f
                f.task = Task { [weak self] in
                    let outcome = await exchange()
                    self?.finish(key, f, outcome)
                }
                lock.unlock()
            }
        } onCancel: {
            self.leave(key, id)
        }
    }

    private func finish(_ key: Key, _ f: Flight, _ outcome: Outcome) {
        lock.lock()
        if flights[key] === f { flights[key] = nil }
        let waiting = f.waiters; f.waiters = [:]
        lock.unlock()
        for (_, c) in waiting { c.resume(returning: outcome) }
    }

    private func leave(_ key: Key, _ id: Int) {
        lock.lock()
        guard let f = flights[key], let c = f.waiters.removeValue(forKey: id) else { lock.unlock(); return }
        var abandoned: Task<Void, Never>?
        if f.waiters.isEmpty { flights[key] = nil; abandoned = f.task }
        lock.unlock()
        c.resume(returning: .failure(FailureCause.cancelled))
        abandoned?.cancel()
    }
}

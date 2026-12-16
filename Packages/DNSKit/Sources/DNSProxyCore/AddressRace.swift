import Foundation

/// Connection racing over a resolver's fixed addresses, in the manner of Happy Eyeballs (RFC 8305 §5): the first address is tried at
/// once, the next one after `stagger` if no attempt has connected yet (or at once when the current attempt fails), and the first
/// attempt to connect wins; every other attempt is cancelled, or discarded if it completes anyway.
///
/// Network.framework races addresses only when it resolves a host name itself. The proxy never lets the system resolve a resolver's
/// name (addresses are literals from the profile), so without this a blackholed first address cost its full connect timeout before
/// the next one was tried: seen live as a 3 s IPv6 stall at boot, and a verification that ran out of time on a resolver whose first
/// addresses did not answer. No address is invented and no protocol changes: only the order and timing of attempts.
enum AddressRace {
    /// RFC 8305 recommends 250 ms between connection attempts (with a 100 ms minimum).
    static let stagger: Duration = .milliseconds(250)
    #if DEBUG
    /// Tests only: runs after a launch's tasks are created and before they are registered with the race (stabilization P3-A06).
    @TaskLocal static var beforeRegisteringForTesting: (@Sendable (Int) -> Void)?
    #endif

    /// What became of one address in a race (P3-06), for diagnostics. `elapsed` is from its start to its result; nil when it was never
    /// started (an earlier address won first).
    struct Outcome: Sendable {
        enum Result: Sendable { case connected, failed(Error), cancelled, notTried }
        let index: Int
        let result: Result
        let elapsed: Duration?
    }

    /// Races `count` attempts starting at index `start` (wrapping). `attempt(i)` connects to address `i`; it should stop promptly when
    /// its task is cancelled. Returns the winner and its index as soon as it connects; losers finish on their own and are discarded.
    static func first<C: Sendable>(count: Int, startAt start: Int, stagger: Duration = stagger,
                                   attempt: @escaping @Sendable (Int) async throws -> C,
                                   discard: @escaping @Sendable (C) -> Void) async throws -> (value: C, index: Int) {
        guard count > 0 else { throw DNSProxyError.noAddresses }
        return try await first(order: (0..<count).map { (start + $0) % count }, stagger: stagger, attempt: attempt, discard: discard)
    }

    /// Races the addresses in `order` (indices, each at most once): the order is the caller's (P3-03: `AddressPlanner`). `outcomes`
    /// is called once, when the race is decided (won, all failed, or cancelled), with one entry per address in `order`.
    static func first<C: Sendable>(order: [Int], stagger: Duration = stagger,
                                   attempt: @escaping @Sendable (Int) async throws -> C,
                                   discard: @escaping @Sendable (C) -> Void,
                                   outcomes: (@Sendable ([Outcome]) -> Void)? = nil) async throws -> (value: C, index: Int) {
        guard !order.isEmpty else { throw DNSProxyError.noAddresses }
        let race = Race<C>(order: order, stagger: stagger, attempt: attempt, discard: discard, outcomes: outcomes)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<(value: C, index: Int), Error>) in race.begin(c) }
        } onCancel: { race.cancel() }
    }

    private final class Race<C: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private let order: [Int], stagger: Duration
        private var count: Int { order.count }
        private let attempt: @Sendable (Int) async throws -> C
        private let discard: @Sendable (C) -> Void
        private let outcomes: (@Sendable ([Outcome]) -> Void)?
        /// Per position in `order`: when it started, and its result once known.
        private var startedAt: [ContinuousClock.Instant?]
        private var results: [(Outcome.Result, Duration)?]
        private var cont: CheckedContinuation<(value: C, index: Int), Error>?
        private var launched = 0, finished = 0, tickGeneration = 0
        private var tasks: [Task<Void, Never>] = []
        private var last: Error = DNSProxyError.noAddresses
        private var settled = false

        init(order: [Int], stagger: Duration, attempt: @escaping @Sendable (Int) async throws -> C, discard: @escaping @Sendable (C) -> Void,
             outcomes: (@Sendable ([Outcome]) -> Void)?) {
            self.order = order; self.stagger = stagger; self.attempt = attempt; self.discard = discard; self.outcomes = outcomes
            startedAt = Array(repeating: nil, count: order.count); results = Array(repeating: nil, count: order.count)
        }

        /// The outcome list, built under the lock when the race is decided: anything still running counts as cancelled.
        private func decidedOutcomes(_ now: ContinuousClock.Instant) -> [Outcome] {
            order.indices.map { k in
                if let (r, d) = results[k] { return Outcome(index: order[k], result: r, elapsed: d) }
                if let s = startedAt[k] { return Outcome(index: order[k], result: .cancelled, elapsed: now - s) }
                return Outcome(index: order[k], result: .notTried, elapsed: nil)
            }
        }

        func begin(_ c: CheckedContinuation<(value: C, index: Int), Error>) {
            let alreadyCancelled: Bool = lock.withLock { if settled { return true }; cont = c; return false }
            if alreadyCancelled { c.resume(throwing: CancellationError()); return }      // cancelled before it began
            launchNext()
        }

        /// Starts the next address (if any) and arms the stagger timer for the one after it.
        private func launchNext() {
            let (pos, gen): (Int?, Int) = lock.withLock {
                guard !settled, launched < count else { return (nil, tickGeneration) }
                let k = launched
                startedAt[k] = .now
                launched += 1; tickGeneration += 1
                return (k, tickGeneration)
            }
            guard let pos else { return }
            let idx = order[pos]
            let t = Task { [self] in
                do { let v = try await attempt(idx); report(pos, .success(v)) } catch { report(pos, .failure(error)) }
            }
            let timer = Task { [self] in
                try? await Task.sleep(for: stagger)
                if !Task.isCancelled { tick(gen) }
            }
            #if DEBUG
            AddressRace.beforeRegisteringForTesting?(pos)
            #endif
            // Stabilization P3-A06: the race may have been won or cancelled while these tasks were being created. Registration and
            // settlement take the same lock, so a task is either in the list the settlement cancels or cancelled here.
            let late: Bool = lock.withLock {
                if settled { return true }
                tasks += [t, timer]; return false
            }
            if late { t.cancel(); timer.cancel() }
        }

        /// The stagger expired with no connection yet: start the next address too (the earlier attempt keeps running).
        private func tick(_ gen: Int) {
            let go = lock.withLock { !settled && gen == tickGeneration }
            if go { launchNext() }
        }

        private enum Then { case won(CheckedContinuation<(value: C, index: Int), Error>?, [Task<Void, Never>], [Outcome]), discard, next, failAll(CheckedContinuation<(value: C, index: Int), Error>?, Error, [Outcome]), nothing }

        private func report(_ pos: Int, _ r: Result<C, Error>) {
            let now = ContinuousClock.now
            let then: Then = lock.withLock {
                finished += 1
                switch r {
                case .success:
                    if settled { return .discard }
                    settled = true
                    results[pos] = (.connected, now - (startedAt[pos] ?? now))
                    let c = cont; cont = nil
                    return .won(c, tasks, decidedOutcomes(now))
                case .failure(let e):
                    if settled { return .nothing }
                    last = e
                    results[pos] = (.failed(e), now - (startedAt[pos] ?? now))
                    if launched < count { return .next }
                    if finished >= launched { settled = true; let c = cont; cont = nil; return .failAll(c, last, decidedOutcomes(now)) }
                    return .nothing
                }
            }
            switch then {
            case .won(let c, let all, let list):
                outcomes?(list)                                   // before the caller resumes, so its memory is current when it returns
                if case .success(let v) = r { c?.resume(returning: (v, order[pos])) }
                for t in all { t.cancel() }                       // losers stop (or complete and are discarded below)
            case .discard: if case .success(let v) = r { discard(v) }
            case .next: launchNext()
            case .failAll(let c, let e, let list): outcomes?(list); c?.resume(throwing: e)
            case .nothing: break
            }
        }

        func cancel() {
            let now = ContinuousClock.now
            let (c, all, list): (CheckedContinuation<(value: C, index: Int), Error>?, [Task<Void, Never>], [Outcome]?) = lock.withLock {
                guard !settled else { return (nil, tasks, nil) }
                settled = true; let c = cont; cont = nil; return (c, tasks, decidedOutcomes(now))
            }
            for t in all { t.cancel() }
            if let list { outcomes?(list) }
            c?.resume(throwing: CancellationError())
        }
    }
}

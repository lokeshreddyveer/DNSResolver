import Foundation

/// A pooled, reusable connection (DoT, DoH/1.1 and the ODoH relay all use this one ownership rule).
protocol PooledConnection: AnyObject {
    var lastUsed: Date { get set }
    /// False once the connection is out of step with its requests (unread bytes, `Connection: close`, cancelled).
    var reusable: Bool { get }
    var isCancelled: Bool { get }
    /// When the connection was created, on the monotonic clock (one from before a network change is never used again).
    var openedAt: ContinuousClock.Instant { get }
    func cancel()
}

/// The single owner of idle connections. A connection is either checked out (the caller owns it and must hand it back or
/// cancel it) or in here. Handing back never keeps anything that is cancelled, unusable, over the cap, or arrives after `close()`;
/// each of those is cancelled instead, so a socket cannot be both pooled and cancelled and nothing outlives the client.
/// Every idle connection is also listed in `IdleConnections`, which may close it for another pool's sake (Phase 7 Batch 7H).
struct ConnectionPool<C: PooledConnection> {
    let capacity: Int
    let maxAge: TimeInterval
    private(set) var isClosed = false
    /// Connections created at or before this moment were created on a route that has since changed (D36-08).
    private(set) var retiredBefore: ContinuousClock.Instant?
    /// True for a connection created on a route that has since been retired.
    func isRetired(_ c: C) -> Bool { retiredBefore.map { c.openedAt <= $0 } ?? false }
    private var idle: [C] = []
    private let owner: UInt64
    private let registry: IdleConnections
    init(capacity: Int, maxAge: TimeInterval, registry: IdleConnections = .shared) {
        self.capacity = capacity; self.maxAge = maxAge; self.registry = registry; owner = registry.newOwner()
    }

    var count: Int { idle.count }
    var idleConnections: [C] { idle }

    /// The most recently used connection that has not gone stale; stale or unusable ones are cancelled on the way. One that another
    /// pool's need closed is skipped. With nothing to give, the caller is about to open a connection: idle ones that can no longer be
    /// used anywhere are closed first, so that opening never waits on descriptors that only stale sockets hold.
    mutating func take(now: Date = Date()) -> C? {
        prune(now: now)
        while let c = idle.popLast() {
            if registry.checkOut(c) { return c }
        }
        registry.reclaimStale(now: now)
        return nil
    }

    mutating func giveBack(_ c: C, now: Date = Date()) {
        guard !isClosed, !c.isCancelled, c.reusable, !isRetired(c), idle.count < capacity else { c.cancel(); return }
        c.lastUsed = now
        idle.append(c)
        registry.register(c, owner: owner, at: now, maxAge: maxAge)
    }

    mutating func prune(now: Date = Date()) {
        let cutoff = now.addingTimeInterval(-maxAge)
        let keep = idle.filter { $0.lastUsed >= cutoff && $0.reusable && !$0.isCancelled }
        for c in idle where !(c.lastUsed >= cutoff && c.reusable && !c.isCancelled) { registry.forget(c); c.cancel() }
        idle = keep
    }

    /// The network path changed: every idle connection is cancelled, and a connection opened before now that is handed back later
    /// (it was in use) is cancelled instead of pooled. Not terminal: new connections are pooled as usual.
    mutating func retireAll(now: ContinuousClock.Instant = .now) {
        retiredBefore = now
        idle.forEach { registry.forget($0); $0.cancel() }
        idle.removeAll()
    }

    /// Terminal: everything idle is cancelled and nothing is ever accepted again.
    mutating func close() {
        isClosed = true
        idle.forEach { registry.forget($0); $0.cancel() }
        idle.removeAll()
    }
}

/// Phase 7 Batch 7H: the idle connections of every pool in the process, in one list, so that one resolver's need for a socket can
/// reclaim idle sockets another resolver holds. Nothing runs on its own: the list is looked at only when a pool hands a connection
/// back or is about to open one. A connection a query has checked out is not in the list and is never closed from here.
///
/// Two rules:
/// - An idle connection past its pool's age limit (and a second more) is closed when any pool is about to open a connection. It can
///   never be used again (its own pool would discard it), so this costs no handshake; it only stops the socket from waiting for its
///   own resolver's next query, which an ended exception or a rarely used route may never send.
/// - Beyond each pool's most recently returned connection, at most `spareBudget` idle connections are kept in all; above that the
///   least recently used spare one is closed. Pools of the main resolver and the eight resolvers the app lets the owner add hold at
///   most 9 × 7 = 63 spare connections, so only a larger (migrated) configuration ever reaches it.
final class IdleConnections: @unchecked Sendable {
    static let shared = IdleConnections()
    static let spareBudget = 64
    /// Margin past a pool's own age limit, so a pool deciding about a connection at its limit and this list never disagree.
    static let staleMargin: TimeInterval = 1

    private struct Entry {
        weak var connection: (any PooledConnection)?
        let owner: UInt64
        let idleSince: Date
        let staleAt: Date
    }
    private let lock = NSLock()
    private var entries: [ObjectIdentifier: Entry] = [:]
    private var perOwner: [UInt64: Int] = [:]
    private var nextOwner: UInt64 = 0
    private var earliestStale = Date.distantFuture
    let spareBudget: Int

    init(spareBudget: Int = IdleConnections.spareBudget) { self.spareBudget = spareBudget }

    func newOwner() -> UInt64 { lock.withLock { nextOwner &+= 1; return nextOwner } }

    func register(_ c: any PooledConnection, owner: UInt64, at now: Date, maxAge: TimeInterval) {
        let staleAt = now.addingTimeInterval(maxAge + Self.staleMargin)
        let evicted: [any PooledConnection] = lock.withLock {
            if let old = entries.updateValue(Entry(connection: c, owner: owner, idleSince: now, staleAt: staleAt), forKey: ObjectIdentifier(c)) {
                decrement(old.owner)
            }
            perOwner[owner, default: 0] += 1
            earliestStale = min(earliestStale, staleAt)
            return overBudget()
        }
        evicted.forEach { $0.cancel() }
    }

    /// The pool is giving `c` to a query. False when this list already closed it for another pool (the pool then skips it).
    func checkOut(_ c: any PooledConnection) -> Bool {
        lock.withLock {
            guard let e = entries.removeValue(forKey: ObjectIdentifier(c)) else { return false }
            decrement(e.owner)
            return true
        }
    }

    /// The pool cancels `c` itself (pruned, retired or closed).
    func forget(_ c: any PooledConnection) {
        lock.withLock { if let e = entries.removeValue(forKey: ObjectIdentifier(c)) { decrement(e.owner) } }
    }

    /// Closes every idle connection past its pool's age limit. One comparison when none is.
    func reclaimStale(now: Date = Date()) {
        let stale: [any PooledConnection] = lock.withLock {
            guard now >= earliestStale else { return [] }
            var out: [any PooledConnection] = [], next = Date.distantFuture
            for (k, e) in entries {
                if e.staleAt <= now || e.connection == nil {
                    entries.removeValue(forKey: k); decrement(e.owner)
                    if let c = e.connection { out.append(c) }
                } else { next = min(next, e.staleAt) }
            }
            earliestStale = next
            return out
        }
        stale.forEach { $0.cancel() }
    }

    /// The least recently used spare connections over the budget, taken off the list; the caller cancels them outside the lock.
    private func overBudget() -> [any PooledConnection] {
        var spare = entries.count - perOwner.count
        guard spare > spareBudget else { return [] }
        var newest: [UInt64: (key: ObjectIdentifier, at: Date)] = [:]
        for (k, e) in entries where newest[e.owner].map({ e.idleSince > $0.at }) ?? true { newest[e.owner] = (k, e.idleSince) }
        let keep = Set(newest.values.map(\.key))
        var out: [any PooledConnection] = []
        for (k, e) in entries.filter({ !keep.contains($0.key) }).sorted(by: { $0.value.idleSince < $1.value.idleSince }) {
            guard spare > spareBudget else { break }
            entries.removeValue(forKey: k); decrement(e.owner); spare -= 1
            if let c = e.connection { out.append(c) }
        }
        return out
    }
    private func decrement(_ owner: UInt64) {
        let n = (perOwner[owner] ?? 1) - 1
        perOwner[owner] = n > 0 ? n : nil
    }

    /// (idle connections listed, pools holding any) for tests.
    func countsForTesting() -> (idle: Int, owners: Int) { lock.withLock { (entries.count, perOwner.count) } }
}

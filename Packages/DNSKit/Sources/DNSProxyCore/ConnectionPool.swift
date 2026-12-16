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
struct ConnectionPool<C: PooledConnection> {
    let capacity: Int
    let maxAge: TimeInterval
    private(set) var isClosed = false
    /// Connections created at or before this moment were created on a route that has since changed (D36-08).
    private(set) var retiredBefore: ContinuousClock.Instant?
    /// True for a connection created on a route that has since been retired.
    func isRetired(_ c: C) -> Bool { retiredBefore.map { c.openedAt <= $0 } ?? false }
    private var idle: [C] = []
    init(capacity: Int, maxAge: TimeInterval) { self.capacity = capacity; self.maxAge = maxAge }

    var count: Int { idle.count }
    var idleConnections: [C] { idle }

    /// The most recently used connection that has not gone stale; stale or unusable ones are cancelled on the way.
    mutating func take(now: Date = Date()) -> C? {
        prune(now: now)
        return idle.popLast()
    }

    mutating func giveBack(_ c: C, now: Date = Date()) {
        guard !isClosed, !c.isCancelled, c.reusable, !isRetired(c), idle.count < capacity else { c.cancel(); return }
        c.lastUsed = now
        idle.append(c)
    }

    mutating func prune(now: Date = Date()) {
        let cutoff = now.addingTimeInterval(-maxAge)
        let keep = idle.filter { $0.lastUsed >= cutoff && $0.reusable && !$0.isCancelled }
        for c in idle where !(c.lastUsed >= cutoff && c.reusable && !c.isCancelled) { c.cancel() }
        idle = keep
    }

    /// The network path changed: every idle connection is cancelled, and a connection opened before now that is handed back later
    /// (it was in use) is cancelled instead of pooled. Not terminal: new connections are pooled as usual.
    mutating func retireAll(now: ContinuousClock.Instant = .now) {
        retiredBefore = now
        idle.forEach { $0.cancel() }
        idle.removeAll()
    }

    /// Terminal: everything idle is cancelled and nothing is ever accepted again.
    mutating func close() {
        isClosed = true
        idle.forEach { $0.cancel() }
        idle.removeAll()
    }
}

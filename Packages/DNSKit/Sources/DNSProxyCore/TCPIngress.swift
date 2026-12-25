import Foundation

/// A local DNS-over-TCP connection as the proxy sees it (RFC 7766). The extension implements it over `NEAppProxyTCPFlow`; tests use
/// fakes. `close()` must end a read or write that is waiting, so nothing stays parked after a connection is closed.
public protocol DNSStreamFlow: AnyObject, Sendable {
    /// The next bytes the client sent, or nil or empty once it closed its side. Throws when the flow failed or was closed.
    func readChunk() async throws -> Data?
    func write(_ data: Data) async throws
    /// Closes both directions. Safe to call more than once.
    func close()
}

/// Phase 5 (P5-04): bounds the local DNS-over-TCP connections the extension holds, and closes the ones that stop making progress.
///
/// - At most `total` connections at once, and at most `perClient` from one client (the flow's source application: its signing
///   identifier and unique identifier, as macOS reports them on each DNS flow). One app cannot take every slot.
/// - When every slot is taken, a new connection replaces the connection that has waited longest for a query (RFC 7766 §6.2.2);
///   a connection with a query in progress is never replaced. If none is waiting, the new connection is closed.
/// - A connection waiting for a query is closed after `idle`. Only an answered query renews that deadline: partial frames,
///   unanswerable messages and bytes trickled in do not (RFC 7766 §6.2.3, slow-read). A reply the client does not take within
///   `write` closes the connection. While a query is being resolved no deadline runs here (the pipeline has its own).
/// - A refused or closed connection is only closed: no query on it is sent anywhere else, so a limit can never cause plaintext DNS
///   or a different resolver to be used.
///
/// Deadlines: one sleeping watchdog task per connection, woken only at that connection's deadline (it sleeps again if the deadline
/// moved later meanwhile). No polling, no cleanup thread, and no task per query. Each connection's per-query state has its own lock;
/// the shared lock is taken only to admit, replace or release a connection, so connections do not contend per query (measured:
/// one shared lock taken per query cost 5 µs of CPU per query at 16 busy connections). Client identities stay in memory, never logged.
public final class TCPIngress: @unchecked Sendable {
    public struct Limits: Sendable, Equatable {
        public var total: Int
        public var perClient: Int
        public var idle: Duration
        public var write: Duration
        public init(total: Int, perClient: Int, idle: Duration, write: Duration) {
            self.total = max(1, total); self.perClient = max(1, min(perClient, total)); self.idle = idle; self.write = write
        }
        /// Provisional values (owner decision D8): 64 connections, a quarter of them per client, 10 s idle, 10 s to take a reply.
        public static let standard = Limits(total: 64, perClient: 16, idle: .seconds(10), write: .seconds(10))
    }

    public struct Counters: Sendable, Equatable {
        public var admitted: UInt64 = 0
        public var refusedClientShare: UInt64 = 0
        public var refusedFull: UInt64 = 0
        public var replacedWaiting: UInt64 = 0
        public var closedIdle: UInt64 = 0
        public var closedWriteTimeout: UInt64 = 0
        public var closedByClient: UInt64 = 0
        public var closedByStop: UInt64 = 0
        public var answered: UInt64 = 0
        /// Connections held now.
        public var open: Int = 0
        public init() {}
    }

    enum End { case client, idle, writeTimeout, replaced, stopped }
    enum Phase { case waiting, resolving, writing }

    /// One connection. Its fields below `lock` are read and written under that lock; when both locks are needed, `TCPIngress.lock`
    /// is taken first.
    private final class Session: @unchecked Sendable {
        let id: UInt64
        let client: String
        let flow: any DNSStreamFlow
        let lock = NSLock()
        var phase = Phase.waiting
        /// When the connection must have made progress; nil while a query is being resolved.
        var deadline: ContinuousClock.Instant?
        /// Since when it has waited for a query (for replacement at the limit); nil unless waiting.
        var waitingSince: ContinuousClock.Instant?
        var end: End?
        var answered: UInt64 = 0
        /// Set when the slot is freed; answers counted after that go straight to the shared total.
        var released = false
        var watchdog: Task<Void, Never>?
        var watchID: UInt64 = 0
        var watchTarget: ContinuousClock.Instant?
        init(id: UInt64, client: String, flow: any DNSStreamFlow) { self.id = id; self.client = client; self.flow = flow }
    }

    public let limits: Limits
    private let lock = NSLock()
    private var sessions: [UInt64: Session] = [:]
    private var perClient: [String: Int] = [:]
    private var nextID: UInt64 = 0
    private var counts = Counters()

    public init(limits: Limits = .standard) { self.limits = limits }

    public var counters: Counters {
        lock.withLock {
            var c = counts; c.open = sessions.count
            for s in sessions.values { c.answered &+= s.lock.withLock { s.answered } }
            return c
        }
    }
    /// Connections held now for `client` (tests).
    public func open(for client: String) -> Int { lock.withLock { perClient[client] ?? 0 } }

    /// The key a flow's source application is counted under; empty when macOS reported neither identifier (those share one share).
    public static func clientKey(signingIdentifier: String, uniqueIdentifier: Data) -> String {
        if signingIdentifier.isEmpty && uniqueIdentifier.isEmpty { return "" }
        return signingIdentifier + "|" + uniqueIdentifier.map { String(format: "%02x", $0) }.joined()
    }

    /// Serves one connection until it ends. `resolve` is the pipeline: a query in, the reply out (nil: nothing to send).
    public func serve(_ flow: any DNSStreamFlow, client: String, resolve: @escaping @Sendable (Data) async -> Data?) async {
        guard let s = admit(flow, client: client) else { flow.close(); return }
        var framer = TCPFramer()
        var pending: [Data] = []
        var next = 0
        var idleDeadline = ContinuousClock.now + limits.idle
        while true {
            if next >= pending.count {
                pending.removeAll(keepingCapacity: true); next = 0
                guard enter(s, .waiting, deadline: idleDeadline) else { return finish(s, .replaced) }
                let chunk: Data?
                do { chunk = try await flow.readChunk() } catch { return finish(s, .client) }      // the watchdog's close lands here too
                guard let chunk, !chunk.isEmpty else { return finish(s, .client) }
                pending = framer.append(chunk)
                if pending.isEmpty { continue }                       // a partial frame renews nothing
            }
            guard enter(s, .resolving, deadline: nil) else { return finish(s, .replaced) }
            let query = pending[next]; next += 1
            // A reply too long for the 2-byte length is never written: the client gets SERVFAIL instead (P1-A01).
            guard let reply = await resolve(query),
                  let framed = TCPFramer.frame(reply) ?? DNSWire.servfail(query: [UInt8](query)).flatMap({ TCPFramer.frame(Data($0)) })
            else { continue }                                         // nothing answered: no progress, the old deadline stands
            guard enter(s, .writing, deadline: ContinuousClock.now + limits.write) else { return finish(s, .replaced) }
            do { try await flow.write(framed) } catch { return finish(s, .client) }
            idleDeadline = ContinuousClock.now + limits.idle          // progress: a query was answered
            let late: Bool = s.lock.withLock { s.answered &+= 1; return s.released }
            if late { lock.withLock { counts.answered &+= 1 } }      // the slot was freed meanwhile (the proxy stopping)
        }
    }

    /// Closes every connection (the proxy is stopping). New connections are still admitted afterwards.
    public func closeAll() {
        let all: [Session] = lock.withLock {
            let all = Array(sessions.values)
            for s in all {
                let first: Bool = s.lock.withLock {
                    guard s.end == nil else { return false }
                    s.end = .stopped; s.watchdog?.cancel(); s.watchdog = nil; return true
                }
                if first { counts.closedByStop &+= 1 }
                release(s)
            }
            return all
        }
        for s in all { s.flow.close() }
    }

    // MARK: Accounting

    private func admit(_ flow: any DNSStreamFlow, client: String) -> Session? {
        var replaced: Session?
        let s: Session? = lock.withLock {
            if (perClient[client] ?? 0) >= limits.perClient { counts.refusedClientShare &+= 1; return nil }
            if sessions.count >= limits.total {
                var victim: Session?, oldest: ContinuousClock.Instant?
                for c in sessions.values {
                    let since: ContinuousClock.Instant? = c.lock.withLock { c.end == nil ? c.waitingSince : nil }
                    if let since, oldest.map({ since < $0 }) ?? true { victim = c; oldest = since }
                }
                // Claimed only if it is still waiting: a connection that has just received a query is not replaced.
                guard let v = victim, v.lock.withLock({ () -> Bool in
                    guard v.end == nil, v.waitingSince != nil else { return false }
                    v.end = .replaced; v.watchdog?.cancel(); v.watchdog = nil; return true
                }) else { counts.refusedFull &+= 1; return nil }
                counts.replacedWaiting &+= 1
                release(v)
                replaced = v
            }
            nextID &+= 1
            let s = Session(id: nextID, client: client, flow: flow)
            s.waitingSince = ContinuousClock.now                       // waiting for its first query from the moment it is admitted
            sessions[s.id] = s; perClient[client, default: 0] += 1; counts.admitted &+= 1
            return s
        }
        replaced?.flow.close()
        return s
    }

    /// Moves the connection to `phase` with `deadline` (nil: none while resolving). False when it has already been chosen to end.
    /// Takes only the connection's own lock.
    private func enter(_ s: Session, _ phase: Phase, deadline: ContinuousClock.Instant?) -> Bool {
        s.lock.withLock {
            guard s.end == nil else { return false }
            s.phase = phase
            s.waitingSince = phase == .waiting ? (s.waitingSince ?? ContinuousClock.now) : nil
            s.deadline = deadline
            // A watchdog sleeping until this deadline or earlier already covers it; otherwise one is started.
            if let deadline, s.watchdog == nil || (s.watchTarget.map { deadline < $0 } ?? true) { startWatchdog(s, until: deadline) }
            return true
        }
    }

    /// Caller holds `s.lock`. Replaces any earlier watchdog of `s`.
    private func startWatchdog(_ s: Session, until target: ContinuousClock.Instant) {
        s.watchdog?.cancel()
        s.watchID &+= 1
        let id = s.watchID
        s.watchTarget = target
        s.watchdog = Task { [weak self] in
            var wake = target
            while true {
                do { try await Task.sleep(until: wake, clock: .continuous) } catch { return }
                guard let self else { return }
                if let d = self.expire(s, watch: id) { wake = d } else { return }
            }
        }
    }

    /// The watchdog woke: closes the connection if its deadline has passed. Returns when to wake again, or nil to stop.
    private func expire(_ s: Session, watch id: UInt64) -> ContinuousClock.Instant? {
        enum Next { case stop, close(End), sleep(ContinuousClock.Instant) }
        let next: Next = lock.withLock {
            let n: Next = s.lock.withLock {
                guard s.end == nil, s.watchID == id else { return .stop }
                guard let d = s.deadline else { s.watchdog = nil; s.watchTarget = nil; return .stop }    // resolving: re-armed later
                guard d <= ContinuousClock.now else { s.watchTarget = d; return .sleep(d) }
                let why: End = s.phase == .writing ? .writeTimeout : .idle
                s.end = why; s.watchdog = nil
                return .close(why)
            }
            if case .close(let why) = n {
                if why == .writeTimeout { counts.closedWriteTimeout &+= 1 } else { counts.closedIdle &+= 1 }
                release(s)
            }
            return n
        }
        switch next {
        case .stop: return nil
        case .close: s.flow.close(); return nil
        case .sleep(let d): return d
        }
    }

    private func finish(_ s: Session, _ why: End) {
        lock.withLock {
            let first: Bool = s.lock.withLock {
                s.watchdog?.cancel(); s.watchdog = nil
                guard s.end == nil else { return false }               // replaced, stopped or timed out: already released and counted
                s.end = why; return true
            }
            guard first else { return }
            switch why {
            case .client: counts.closedByClient &+= 1
            case .idle: counts.closedIdle &+= 1
            case .writeTimeout: counts.closedWriteTimeout &+= 1
            case .replaced: counts.replacedWaiting &+= 1
            case .stopped: counts.closedByStop &+= 1
            }
            release(s)
        }
        s.flow.close()
    }

    /// Frees the slot and keeps its answer count. Caller holds `lock`, not `s.lock`.
    private func release(_ s: Session) {
        guard sessions.removeValue(forKey: s.id) != nil else { return }
        counts.answered &+= s.lock.withLock { s.released = true; return s.answered }
        let n = (perClient[s.client] ?? 1) - 1
        perClient[s.client] = n > 0 ? n : nil
    }
}

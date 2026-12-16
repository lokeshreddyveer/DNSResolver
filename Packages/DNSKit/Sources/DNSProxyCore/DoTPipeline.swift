import DNSCore
import Foundation
import Network

/// P3-07 prototype: DNS over TLS with several queries outstanding on one connection (RFC 7858 §3.3, RFC 7766 §6.2.1.1).
///
/// Off by default: one query per connection stays the default model and is the fallback. Only ordinary lookups are pipelined
/// (`DNSCache.isCacheable`: standard opcode, no zone transfer or transaction type, no signature, only shareable options); anything
/// else is sent over a connection of its own, as before. Message IDs are not rewritten, so a signature stays intact and the reply is
/// the resolver's own bytes. An ID already outstanding on a connection, or one whose cancelled query may still be answered there,
/// sends the query to another connection or the serial path. Replies are matched by ID and, when they carry a question, by the
/// question (name compared without case, type, class), as RFC 7858 §3.3 requires.
struct DoTPipelining: Sendable, Equatable {
    /// Queries outstanding on one connection, cancelled ones whose replies may still arrive included.
    var maxInFlight = 8
    /// Pipelined connections to one resolver at once.
    var maxConnections = 2
    /// After evidence that the resolver does not pipeline reliably, the serial model is used for this long.
    var serialAfterEvidence: Duration = .seconds(600)

    /// The ID and the question key, or nil when `m` must not share a connection with other queries.
    static func key(_ m: Data) -> (id: UInt16, question: [UInt8])? {
        guard let p = DNSWire.parse([UInt8](m)), DNSCache.isCacheable(p), let q = DoTPipe.questionKey(m) else { return nil }
        return (p.id, q)
    }
}

/// One TLS connection carrying up to `limit` queries at once. A reader runs for the life of the connection; writes are whole
/// frames, in order. Any reply that cannot belong to an outstanding query (an unknown or repeated ID, another question, a frame too
/// short to be a message) puts the connection out of step: it is closed, its queries fail and are retried by the client, and the
/// resolver counts as not pipelining reliably.
///
/// Losing queries is evidence against pipelining only on a connection whose resolver has answered something but never a query sent
/// behind another one: a resolver that pipelines but is slow on one name answers the others, and an idle connection the resolver
/// closed just as a query was written has answered nothing since that query was sent.
final class DoTPipe: @unchecked Sendable {
    let openedAt = ContinuousClock.now
    let limit: Int
    private let conn: NWConnection
    private let queue = DispatchQueue(label: "dnsresolver.dot.pipe")
    private let lock = NSLock()
    private struct Entry {
        let question: [UInt8]
        var once: Once<Data>?
        var sentAt: ContinuousClock.Instant?
        /// Sent while another query on this connection was outstanding.
        var pipelined = false
    }
    private var entries: [UInt16: Entry] = [:]
    /// Queries cancelled after they were written: their replies may still arrive, so their IDs are not reused here.
    private var late: [UInt16: (sentAt: ContinuousClock.Instant, pipelined: Bool)] = [:]
    private var framer = TCPFramer()
    private var endError: Error?
    private var draining = false
    private var lastReply: ContinuousClock.Instant?
    private var lastActive = ContinuousClock.now
    private var answered = 0
    /// Answers to queries that were sent behind another one: the resolver has shown it pipelines.
    private var answeredPipelined = 0
    private var _unreliable = false

    init(address: String, port: UInt16, serverName: String, connectTimeout: Duration, limit: Int, anchorsForTesting: [SecCertificate]? = nil) {
        self.limit = limit
        conn = NWConnection(host: NWEndpoint.Host(address), port: NWEndpoint.Port(rawValue: port) ?? 853,
                            using: DoTConnection.parameters(serverName: serverName, connectTimeout: connectTimeout, anchorsForTesting: anchorsForTesting))
    }
    deinit { conn.cancel() }

    /// Evidence that the resolver does not pipeline reliably was seen on this connection.
    var unreliable: Bool { lock.withLock { _unreliable } }
    var isEnded: Bool { lock.withLock { endError != nil } }
    /// Outstanding queries, cancelled ones still owed a reply included.
    var load: Int { lock.withLock { entries.count + late.count } }
    /// How long it has had nothing outstanding, or nil while it has.
    func idleFor(_ now: ContinuousClock.Instant) -> Duration? { lock.withLock { entries.isEmpty ? now - lastActive : nil } }

    func start() async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            let once = Once(c)
            conn.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready: once.resume(()); self?.readMore()
                case .failed(let e): once.fail(e); self?.end(e, byPeer: true)
                case .waiting(let e): once.fail(e)       // before ready the attempt failed; after it, the reader reports the loss
                case .cancelled: once.fail(DNSProxyError.closed); self?.end(DNSProxyError.closed, byPeer: false)
                default: break
                }
            }
            conn.start(queue: queue)
        }
    }

    /// Takes `id` for one query if this connection can carry it now.
    func reserve(_ id: UInt16, question: [UInt8]) -> Bool {
        lock.withLock {
            guard endError == nil, !draining, entries.count + late.count < limit, entries[id] == nil, late[id] == nil else { return false }
            entries[id] = Entry(question: question)
            return true
        }
    }

    /// Gives back a reservation that was never sent (a refused pacing turn).
    func release(_ id: UInt16) {
        lock.withLock { if entries[id]?.sentAt == nil { entries[id] = nil } }
        finishIfDrained()
    }

    /// Sends the framed query reserved under `id` and waits for its reply. Cancelling the caller ends the wait at once; the ID then
    /// stays reserved until the late reply arrives or the connection ends.
    func exchange(_ framed: Data, id: UInt16) async throws -> Data {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
                let once = Once(c)
                // The route check, the bookkeeping and the write happen under one lock, with nothing between the check and the
                // write (B47-01), and a cancellation sees either an unsent query (forgotten) or a sent one (owed a reply).
                let refused: Error? = lock.withLock {
                    if let e = endError { entries[id] = nil; return e }
                    guard var e = entries[id], e.once == nil else { return CancellationError() }      // cancelled before sending
                    do { try SendPermit.check() } catch { entries[id] = nil; return error }
                    let now = ContinuousClock.now
                    e.once = once; e.sentAt = now
                    e.pipelined = !late.isEmpty || entries.contains { $0.key != id && $0.value.sentAt != nil }
                    entries[id] = e; lastActive = now
                    conn.send(content: framed, completion: .contentProcessed { [weak self] err in if let err { self?.end(err, byPeer: true) } })
                    return nil
                }
                if let refused { once.fail(refused); finishIfDrained() }
            }
        } onCancel: { abandon(id) }
    }

    /// A query given up by its own timeout. True when that is evidence the resolver does not pipeline: the query was sent behind
    /// another, and the connection has answered queries but never one sent behind another. The connection takes no new queries
    /// either way (as a serial connection is discarded after a failed exchange).
    func noteTimedOut(_ id: UInt16) -> Bool {
        lock.withLock {
            draining = true
            let pipelined = late[id]?.pipelined ?? entries[id]?.pipelined ?? false
            guard pipelined, answered > 0, answeredPipelined == 0 else { return false }
            _unreliable = true
            return true
        }
    }

    /// No new queries; the connection closes once the outstanding ones are answered or have failed.
    func drain() { lock.withLock { draining = true }; finishIfDrained() }
    /// The network path changed: everything outstanding fails at once and is retried on the new route.
    func retire() { end(DNSProxyError.routeChanged, byPeer: false) }
    func cancel() { end(CancellationError(), byPeer: false) }

    private func abandon(_ id: UInt16) {
        let once: Once<Data>? = lock.withLock {
            guard let e = entries.removeValue(forKey: id) else { return nil }
            if let s = e.sentAt { late[id] = (s, e.pipelined) }
            return e.once
        }
        once?.fail(CancellationError())
        finishIfDrained()
    }

    private func finishIfDrained() {
        if lock.withLock({ draining && entries.isEmpty && endError == nil }) { end(DNSProxyError.closed, byPeer: false) }
    }

    private func readMore() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_537) { [weak self] data, _, complete, e in
            guard let self else { return }
            if let data, !data.isEmpty { self.deliver(data) }
            if let e { self.end(e, byPeer: true); return }
            if complete { self.end(DNSProxyError.closed, byPeer: true); return }
            if !self.isEnded { self.readMore() }
        }
    }

    private func deliver(_ chunk: Data) {
        var done: [(Once<Data>, Data)] = []
        let outOfStep: Bool = lock.withLock {
            guard endError == nil else { return false }
            for m in framer.append(chunk) {
                guard m.count >= 12, let id = DNSMessage.id(m) else { return true }
                let now = ContinuousClock.now
                var pipelined = false
                if let e = entries[id], e.sentAt != nil, let once = e.once {
                    if let q = Self.questionKey(m), q != e.question { return true }
                    entries[id] = nil; done.append((once, m)); pipelined = e.pipelined
                } else if let l = late.removeValue(forKey: id) {
                    pipelined = l.pipelined
                } else {
                    return true                                   // never asked here, or answered twice
                }
                answered += 1; lastReply = now; lastActive = now
                if pipelined { answeredPipelined += 1 }
            }
            return false
        }
        for (o, m) in done { o.resume(m) }
        if outOfStep {
            lock.withLock { _unreliable = true }
            end(DNSProxyError.badResponse, byPeer: true)
        } else {
            finishIfDrained()
        }
    }

    /// Ends the connection once: every outstanding query fails with `error`. Closed by the peer while a query sent behind another
    /// was outstanding and had been passed over (the resolver answered something after it was sent), on a connection that never
    /// had a query sent behind another answered, is evidence it does not pipeline.
    private func end(_ error: Error, byPeer: Bool) {
        let waiting: [Once<Data>] = lock.withLock {
            guard endError == nil else { return [] }
            endError = error
            if byPeer, answeredPipelined == 0, answered > 0, let lr = lastReply, entries.values.contains(where: { $0.pipelined && ($0.sentAt.map { $0 < lr } ?? false) }) {
                _unreliable = true
            }
            let w = entries.values.compactMap(\.once)
            entries = [:]; late = [:]
            return w
        }
        conn.cancel()
        for o in waiting { o.fail(error) }
    }

    /// The question (name in lower case, type, class), or nil when the message carries none (RFC 7858 §3.3 matches it only when present).
    static func questionKey(_ m: Data) -> [UInt8]? {
        guard m.count >= 12, m[m.startIndex + 4] == 0, m[m.startIndex + 5] == 1, let end = DNSMessage.questionEnd(m) else { return nil }
        var q = [UInt8](m[(m.startIndex + 12)..<(m.startIndex + end)])
        // Only the name is folded: length bytes are at most 63, below "A", and the type and class (the last four bytes) are kept.
        for i in 0..<(q.count - 4) where q[i] >= 0x41 && q[i] <= 0x5A { q[i] |= 0x20 }
        return q
    }
}

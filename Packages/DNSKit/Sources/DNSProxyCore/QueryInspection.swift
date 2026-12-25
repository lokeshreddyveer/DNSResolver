import DNSFilterCore
import Foundation

// Phase 6 Batch D: temporary query inspection. Off by default; started only by the user; at most `capacity` entries, in memory, in this
// extension process; ends by itself `duration` after it started (monotonic time, which keeps running while the Mac sleeps), on Stop,
// when the DNS proxy stops, and with the process. Nothing here is written to disk, logged, put in the status report or exported: the
// entries leave the extension only in the reply to the app's own `inspection` request over the authenticated control channel.

/// One observed lookup: only what the pipeline recorded for it (its trace) and the reply's response code. Bounded in size.
public struct QueryInspectionEntry: Codable, Sendable, Equatable, Identifiable {
    /// Increases by one for each entry of this extension process; never reused, so the app can merge and order entries by it.
    public var seq: UInt64
    public var id: UInt64 { seq }
    public var time: Date
    /// Presentation form of the name asked (lowercased as asked; bytes that are not printable escaped), at most 255 bytes of input.
    public var name: String
    public var qtype: UInt16
    /// Asked with the Diagnostics lookup tool, not by an app.
    public var fromLookupTool = false
    /// Asked with Fresh answer (the lookup tool only).
    public var fresh = false
    public var decision: DiagnosticLookupResult.Decision?
    public var source: DiagnosticLookupResult.Source?
    public var cache: DiagnosticLookupResult.CacheUse?
    /// The class of the resolver's reply (nil when no resolver reply was involved).
    public var answer: DiagnosticLookupResult.Answer?
    public var resolverRcode: Int?
    /// RCODE of the reply the asker received (nil when it received none).
    public var rcode: Int?
    /// Extended DNS Error codes the resolver sent (numbers only).
    public var resolverEDE: [UInt16] = []
    /// The resolver asked, with its protocol, as the Traffic card names it (nil for an answer made here).
    public var resolverName: String?
    public var route: RouteExplanation.Kind?
    public var exception: DiagnosticLookupResult.ExceptionUse?
    /// `FailureCause` text when there was no answer.
    public var failure: String?
    public var micros: UInt64 = 0

    public init(seq: UInt64, time: Date, name: String, qtype: UInt16) { self.seq = seq; self.time = time; self.name = name; self.qtype = qtype }

    static let maxResolverName = 120
    static let maxEDE = 8
}

/// The app's request. `fetch` returns the entries after `after` when `session` and `generation` are the current ones, otherwise all of
/// them (`complete`). The other commands return the state after they ran.
public struct QueryInspectionRequest: Codable, Sendable, Equatable {
    public enum Command: String, Codable, Sendable { case start, stop, clear, fetch }
    public var command: Command
    public var session: UInt64?
    public var generation: UInt64?
    public var after: UInt64 = 0
    public init(command: Command, session: UInt64? = nil, generation: UInt64? = nil, after: UInt64 = 0) {
        self.command = command; self.session = session; self.generation = generation; self.after = after
    }
    public static let maxEncodedBytes = 512
    public static func validated(_ data: Data) -> QueryInspectionRequest? {
        guard data.count <= maxEncodedBytes else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }
}

/// The inspection's state, and entries. Without `session` it is off and carries no entries.
public struct QueryInspectionSnapshot: Codable, Sendable, Equatable {
    public var session: UInt64?
    /// Changes with every start, stop, clear and expiry: entries of an earlier generation are never shown again.
    public var generation: UInt64
    public var remainingSeconds: Int = 0
    public var startedAt: Date?
    /// Entries held now (at most `capacity`).
    public var held = 0
    /// Entries dropped because the buffer was full, in this session.
    public var rolledOver = 0
    /// The oldest entry still held (entries before it were rolled over or cleared).
    public var oldestSeq: UInt64?
    public var latestSeq: UInt64 = 0
    /// `entries` is everything held, not only what came after the request's `after`.
    public var complete = true
    public var entries: [QueryInspectionEntry] = []
    public var capacity = QueryInspector.capacity
    public var durationSeconds = Int(QueryInspector.duration.components.seconds)
    public init(session: UInt64?, generation: UInt64) { self.session = session; self.generation = generation }
}

/// For the status report: whether capture is on, without any entry.
public struct QueryInspectionStatus: Codable, Sendable, Equatable {
    public var session: UInt64
    public var generation: UInt64
    public var remainingSeconds: Int
    public var held: Int
    public init(session: UInt64, generation: UInt64, remainingSeconds: Int, held: Int) {
        self.session = session; self.generation = generation; self.remainingSeconds = remainingSeconds; self.held = held
    }
}

/// The capture: a bounded ring of entries under one lock. Expiry is enforced at every use (a record, a fetch, the status) and by one
/// timer task that sleeps until the end and then clears; there is no polling. `onSession` tells the pipeline whether to observe
/// queries (it keeps a copy of the session in the snapshot it already reads per query, so a query costs nothing extra while off);
/// `record` checks the session again here, so a query that started under an ended or replaced session never adds an entry.
public final class QueryInspector: @unchecked Sendable {
    public static let capacity = 200
    public static let duration: Duration = .seconds(15 * 60)

    private let lock = NSLock()
    private let capacityLimit: Int
    private let length: Duration
    private let now: @Sendable () -> ContinuousClock.Instant
    private var onSession: (@Sendable (UInt64?) -> Void)?

    private var session: UInt64?
    private var deadline: ContinuousClock.Instant = .now
    private var startedAt: Date?
    private var generation: UInt64 = 0
    private var ring: [QueryInspectionEntry] = []
    private var head = 0                       // index of the oldest entry once the ring is full
    private var nextSeq: UInt64 = 1
    private var rolledOver = 0
    private var timer: Task<Void, Never>?

    /// `capacity`, `duration` and `now` are test seams; production uses the defaults.
    public init(capacity: Int = QueryInspector.capacity, duration: Duration = QueryInspector.duration,
                now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.capacityLimit = max(1, capacity); self.length = duration; self.now = now
    }

    func attach(_ f: @escaping @Sendable (UInt64?) -> Void) { lock.withLock { onSession = f } }

    /// Starts a capture (a new session, empty) unless one is running; returns the state.
    @discardableResult public func start(wall: Date = Date()) -> QueryInspectionSnapshot {
        lock.lock()
        expireIfDueLocked()
        if session == nil {
            var id: UInt64 = 0
            while id == 0 { id = UInt64.random(in: 1...UInt64.max) }
            session = id
            deadline = now() + length
            startedAt = wall
            generation &+= 1
            ring.removeAll(keepingCapacity: false); head = 0; rolledOver = 0
            ring.reserveCapacity(min(capacityLimit, 64))
            let length = self.length
            timer?.cancel()
            timer = Task { [weak self] in
                try? await Task.sleep(for: length)          // ContinuousClock: time asleep counts
                guard !Task.isCancelled else { return }
                self?.expireIfDue(session: id)
            }
            onSession?(id)
        }
        let out = snapshotLocked(session: nil, generation: nil, after: 0)
        lock.unlock()
        return out
    }

    /// Ends the capture and discards every entry.
    @discardableResult public func stop() -> QueryInspectionSnapshot {
        lock.lock()
        if session != nil { endLocked() }
        let out = snapshotLocked(session: nil, generation: nil, after: 0)
        lock.unlock()
        return out
    }

    /// Ends capture `s` and discards its entries; a later capture (another session) is left alone.
    public func stop(session s: UInt64) {
        lock.withLock { if session == s { endLocked() } }
    }

    /// Discards the entries; the capture goes on (with its original end).
    @discardableResult public func clear() -> QueryInspectionSnapshot {
        lock.lock()
        expireIfDueLocked()
        if session != nil {
            ring.removeAll(keepingCapacity: false); head = 0; rolledOver = 0
            generation &+= 1
        }
        let out = snapshotLocked(session: nil, generation: nil, after: 0)
        lock.unlock()
        return out
    }

    public func snapshot(session s: UInt64? = nil, generation g: UInt64? = nil, after: UInt64 = 0) -> QueryInspectionSnapshot {
        lock.lock(); defer { lock.unlock() }
        expireIfDueLocked()
        return snapshotLocked(session: s, generation: g, after: after)
    }

    public func status() -> QueryInspectionStatus? {
        lock.lock(); defer { lock.unlock() }
        expireIfDueLocked()
        guard let session else { return nil }
        return QueryInspectionStatus(session: session, generation: generation, remainingSeconds: remainingLocked(), held: ring.count)
    }

    public var isActive: Bool { lock.withLock { expireIfDueLocked(); return session != nil } }

    /// Adds an entry for a query observed under `session`; dropped when that session has ended or been replaced.
    func record(session s: UInt64, _ entry: QueryInspectionEntry) {
        lock.lock(); defer { lock.unlock() }
        expireIfDueLocked()
        guard session == s else { return }
        var e = entry
        e.seq = nextSeq; nextSeq &+= 1
        if ring.count < capacityLimit { ring.append(e) }
        else { ring[head] = e; head = (head + 1) % capacityLimit; rolledOver &+= 1 }
    }

    #if DEBUG
    /// The app's UI-test fixture (Debug builds only) feeds synthetic entries through the same path.
    public func recordForFixture(session s: UInt64, _ entry: QueryInspectionEntry) { record(session: s, entry) }
    #endif

    // MARK: Locked helpers

    private func expireIfDue(session s: UInt64) {
        lock.lock(); defer { lock.unlock() }
        guard session == s else { return }
        expireIfDueLocked()
    }
    private func expireIfDueLocked() {
        if session != nil, now() >= deadline { endLocked() }
    }
    private func endLocked() {
        session = nil; startedAt = nil
        ring.removeAll(keepingCapacity: false); head = 0; rolledOver = 0
        generation &+= 1
        timer?.cancel(); timer = nil
        onSession?(nil)
    }
    private func remainingLocked() -> Int {
        let left = deadline - now()
        guard left > .zero else { return 0 }
        let c = left.components
        return Int(c.seconds) + (c.attoseconds > 0 ? 1 : 0)
    }
    /// Entries oldest first.
    private func orderedLocked() -> [QueryInspectionEntry] {
        guard ring.count == capacityLimit, head > 0 else { return ring }
        return Array(ring[head...] + ring[..<head])
    }
    private func snapshotLocked(session s: UInt64?, generation g: UInt64?, after: UInt64) -> QueryInspectionSnapshot {
        var out = QueryInspectionSnapshot(session: session, generation: generation)
        guard let current = session else { return out }
        out.remainingSeconds = remainingLocked()
        out.startedAt = startedAt
        out.held = ring.count
        out.rolledOver = rolledOver
        let all = orderedLocked()
        out.oldestSeq = all.first?.seq
        out.latestSeq = all.last?.seq ?? 0
        let incremental = s == current && g == generation
        out.complete = !incremental
        out.entries = incremental ? all.filter { $0.seq > after } : all
        return out
    }
}

extension QueryInspectionEntry {
    /// The entry for one query: the name and type asked, the trace's observations and the reply's RCODE. Nothing is inferred.
    static func observed(_ p: DNSWire.Parsed, reply: Data?, trace t: LookupTrace.State, micros: UInt64, fromLookupTool: Bool, fresh: Bool) -> QueryInspectionEntry {
        var e = QueryInspectionEntry(seq: 0, time: Date(), name: RecordText.display(p.qname), qtype: p.qtype)
        e.fromLookupTool = fromLookupTool
        e.fresh = fresh
        e.micros = micros
        e.source = t.source; e.cache = t.cache; e.exception = t.exception; e.route = t.route
        e.resolverName = t.resolverName.map { String($0.prefix(Self.maxResolverName)) }
        e.failure = t.failure
        if let a = t.answer {
            e.answer = DiagnosticLookup.answer(a)
            e.resolverRcode = t.resolverRcode
            e.resolverEDE = Array(DiagnosticLookup.codes(t.signals).prefix(Self.maxEDE))
        }
        e.decision = t.decision ?? (t.failure != nil ? .failed : t.answer != nil ? .resolverAnswer : nil)
        if let reply, let rp = DNSWire.parse([UInt8](reply)) { e.rcode = rp.fullRcode }
        else if let reply, reply.count >= 4 { e.rcode = Int(reply[reply.startIndex + 3] & 0x0F) }
        else if reply == nil, e.decision == nil { e.decision = .failed }
        return e
    }
}

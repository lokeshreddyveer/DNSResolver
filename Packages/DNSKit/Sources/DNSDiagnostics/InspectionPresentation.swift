import DNSProxyCore
import Foundation

/// Phase 6 Batch D: the text query inspection shows. Pure and per entry, so a new entry adds one row and leaves the others as they were.
/// Each row says only what the pipeline observed for that lookup (the same outcome wording as the lookup tool); an unknown is left out.
public struct InspectionRow: Equatable, Sendable, Identifiable {
    public enum Category: String, CaseIterable, Sendable { case answered, blockedHere, blockedByResolver, failed, answeredHere }
    public var id: UInt64
    public var time: String
    public var name: String
    public var type: String
    public var outcome: String
    public var tone: LookupPresentation.Tone
    public var category: Category
    /// "From the cache · Example Resolver · DNS over HTTPS · 12 ms"
    public var detail: String
    /// "Lookup tool", "Fresh answer", "Temporary exception", "Private network route: corp.example"…
    public var marks: [String]
    public var spoken: String
    /// Lowercased name, for search.
    let searchKey: String

    public init(_ e: QueryInspectionEntry, timeFormat: Date.FormatStyle = .dateTime.hour().minute().second()) {
        id = e.seq
        time = e.time.formatted(timeFormat)
        name = e.name
        type = DiagnosticRecordTypes.name(e.qtype)
        var r = DiagnosticLookupResult(id: 0, status: .completed, qtype: e.qtype)
        r.decision = e.decision; r.source = e.source; r.answer = e.answer; r.rcode = e.rcode; r.resolverRcode = e.resolverRcode
        r.resolverEDE = e.resolverEDE; r.failure = e.failure; r.failureIsTransport = e.failure.map(FailureCause.isTransport)
        (outcome, _, tone) = LookupPresentation.outcome(r, type: type)
        category = Self.category(e)
        var parts: [String] = []
        switch e.source {
        case .cache?: parts.append("From the cache")
        case .exchange?: parts.append("Asked the resolver")
        case .sharedExchange?: parts.append("Shared a request in flight")
        case .rememberedFailure?: parts.append("Remembered failure, nothing sent")
        case .local?: parts.append("Answered on this Mac, nothing sent")
        case nil: break
        }
        if let n = e.resolverName, e.source != .local { parts.append(n) }
        parts.append(TrafficPresentation.millis(e.micros))
        detail = parts.joined(separator: " · ")
        var m: [String] = []
        if e.fromLookupTool { m.append("Lookup tool") }
        if e.fresh { m.append(LookupPresentation.freshLabel(decision: e.decision, source: e.source)) }
        if let x = e.exception { m.append(x == .temporary ? "Temporary exception" : "Permanent exception") }
        switch e.route {
        case .publicRoute?: m.append("Domain route")
        case .privateNetwork?: m.append("Private network route")
        default: break
        }
        if !e.resolverEDE.isEmpty, e.decision == .resolverAnswer {
            m.append("EDE " + e.resolverEDE.map { String($0) }.joined(separator: ", "))
        }
        marks = m
        spoken = "\(time), \(name), \(type): \(outcome). \(detail)" + (m.isEmpty ? "" : ". " + m.joined(separator: ", "))
        searchKey = e.name.lowercased()
    }

    static func category(_ e: QueryInspectionEntry) -> Category {
        switch e.decision {
        case .blockedByRule?, .blockedByAnswerRule?, .blockedByRebindingProtection?: return .blockedHere
        case .failed?, .routeUnavailable?, nil: return .failed
        case .rewritten?, .protocolGuard?, .localZone?, .privateWithoutResolver?, .aliasIntoPrivate?, .refusedLocally?: return .answeredHere
        case .resolverAnswer?:
            switch e.answer {
            case .providerFiltered?, .prohibited?, .suspectedBlocked?: return .blockedByResolver
            case .other?: return e.resolverRcode == 2 || e.resolverRcode == 5 ? .failed : .answered
            default: return .answered
            }
        }
    }
}

/// Search and the outcome filter, over at most `QueryInspector.capacity` rows; both run only when the list or the query changes.
public enum InspectionFilter: String, CaseIterable, Sendable, Identifiable {
    case all, blocked, failed, fromCache, answeredHere
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .all: "All"
        case .blocked: "Blocked"
        case .failed: "Failed"
        case .fromCache: "From the cache"
        case .answeredHere: "Answered on this Mac"
        }
    }
    public static let maxSearch = 253

    public func matches(_ r: InspectionRow, cached: Bool) -> Bool {
        switch self {
        case .all: true
        case .blocked: r.category == .blockedHere || r.category == .blockedByResolver
        case .failed: r.category == .failed
        case .fromCache: cached
        case .answeredHere: r.category == .answeredHere || r.category == .blockedHere
        }
    }

    /// Rows (newest first) that match the filter and contain `search` in their name.
    public static func apply(_ rows: [InspectionRow], cachedIDs: Set<UInt64>, filter: InspectionFilter, search: String) -> [InspectionRow] {
        let q = String(search.trimmingCharacters(in: .whitespaces).lowercased().prefix(maxSearch))
        if filter == .all, q.isEmpty { return rows }
        return rows.filter { (q.isEmpty || $0.searchKey.contains(q)) && filter.matches($0, cached: cachedIDs.contains($0.id)) }
    }
}

public enum InspectionText {
    public static let privacy = "Lists every name apps on this Mac look up, which can reveal what you browse. Kept only in this Mac's memory for at most 15 minutes and 200 names; never saved, logged or exported. Stop, or quitting DNS Resolver, erases it at once."

    public static func remaining(_ seconds: Int) -> String {
        if seconds <= 0 { return "Ending" }
        if seconds < 60 { return "Less than a minute left" }
        let m = (seconds + 59) / 60
        return "\(m) min left"
    }

    public static func held(_ n: Int, capacity: Int, rolledOver: Int) -> String {
        let names = "\(n) \(n == 1 ? "lookup" : "lookups")"
        guard rolledOver > 0 else { return names }
        return "\(names), the newest \(capacity) (\(rolledOver) older removed)"
    }
}

/// The app's copy of a capture, and the rules for keeping it current. Pure, so the stale-reply rules are unit-tested:
/// - every request takes a token (`begin`); a reply to a request begun before the latest Start, Stop, Clear or erase is ignored;
/// - a reply naming an older generation of the same capture is ignored;
/// - a new session or generation, or a `complete` reply, replaces the list; otherwise only entries after `latestSeq` are added, at the top;
/// - entries the capture rolled over are removed; a capture that ended leaves nothing here.
public struct InspectionState: Equatable, Sendable {
    public private(set) var session: UInt64?
    public private(set) var generation: UInt64 = 0
    public private(set) var latestSeq: UInt64 = 0
    /// Newest first.
    public private(set) var rows: [InspectionRow] = []
    public private(set) var cachedIDs: Set<UInt64> = []
    public private(set) var held = 0
    public private(set) var rolledOver = 0
    public private(set) var capacity = QueryInspector.capacity
    public private(set) var remainingSeconds = 0
    private var epoch = 0

    public init() {}

    public var isActive: Bool { session != nil }

    /// Starts a request; its reply is applied only if no other request or erase began after it.
    public mutating func begin() -> Int { epoch += 1; return epoch }
    /// The token of the latest request (a failure of an older one is not reported).
    public var currentToken: Int { epoch }

    public func request(_ command: QueryInspectionRequest.Command) -> QueryInspectionRequest {
        QueryInspectionRequest(command: command, session: session, generation: generation, after: command == .fetch ? latestSeq : 0)
    }

    /// Erases everything here; replies to earlier requests are then ignored.
    public mutating func erase() { let e = epoch + 1; self = InspectionState(); epoch = e }

    /// Erases the rows only (Clear, before the DNS proxy confirms it).
    public mutating func eraseRows() { rows = []; cachedIDs = []; held = 0; rolledOver = 0 }

    /// Applies the reply to request `token`. False when it was stale and ignored.
    @discardableResult
    public mutating func apply(_ s: QueryInspectionSnapshot, token: Int) -> Bool {
        guard token == epoch else { return false }
        guard let id = s.session else { erase(); return true }
        if id == session, s.generation < generation { return false }
        let replace = s.complete || id != session || s.generation != generation
        let incoming = replace ? s.entries : s.entries.filter { $0.seq > latestSeq }
        let new = incoming.reversed().map { InspectionRow($0) }
        if replace {
            rows = new
            cachedIDs = Set(incoming.lazy.filter { $0.source == .cache }.map(\.seq))
        } else if !new.isEmpty {
            rows.insert(contentsOf: new, at: 0)
            for e in incoming where e.source == .cache { cachedIDs.insert(e.seq) }
        }
        if let oldest = s.oldestSeq {
            if let last = rows.last, last.id < oldest {
                rows.removeAll { $0.id < oldest }
                cachedIDs = cachedIDs.filter { $0 >= oldest }
            }
        } else if !rows.isEmpty {
            rows = []; cachedIDs = []
        }
        session = id; generation = s.generation
        latestSeq = replace ? s.latestSeq : max(latestSeq, s.latestSeq)
        held = s.held; rolledOver = s.rolledOver; capacity = s.capacity; remainingSeconds = s.remainingSeconds
        return true
    }
}

/// What the app does with the capture the DNS proxy reports, given the capture whose channel it holds (owner, 2026-12-19: a capture
/// ends when the app quits, and is never resumed by a later run). Decided only on a report asked for after the channel last changed.
public enum InspectionOwnership: Equatable, Sendable {
    case keep
    /// The DNS proxy reports a capture this app does not hold (left by an earlier run): stop it, never adopt it.
    case stopUnowned
    /// This app holds a channel for a capture that has ended: close it.
    case closeChannel
    case stopUnownedAndCloseChannel

    /// `settled` is false while a Start is in flight, or when the report was asked for before the channel last changed.
    public static func decide(reported: UInt64?, held: UInt64?, settled: Bool) -> InspectionOwnership {
        guard settled else { return .keep }
        switch (reported, held) {
        case (nil, nil): return .keep
        case (nil, _?): return .closeChannel
        case (_?, nil): return .stopUnowned
        case (let r?, let h?): return r == h ? .keep : .stopUnownedAndCloseChannel
        }
    }
}

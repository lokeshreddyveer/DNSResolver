import Foundation

/// P3-11: what a DoQ query does when its stream stays silent on a new connection that is otherwise healthy.
///
/// Measured in Phase 3: a resolver can acknowledge a query at the QUIC level and never answer that one stream, while a second
/// stream on the same connection is answered within milliseconds. Every such stall was a stream sent before the connection had
/// answered anything. One known cause is a server-side DoQ defect (dnsdist ignored a query whose FIN arrived in a separate, empty
/// STREAM frame; PowerDNS issue 18438). Waiting out the 5 s exchange limit costs the whole query budget, and a new connection costs
/// a handshake and can meet the same stall again.
///
/// - `off`: the 5 s exchange limit decides, as in Build 62.
/// - `sequential`: a stream sent before its connection has answered anything gets an adaptive limit. Past it, the stream is
///   cancelled (DOQ_REQUEST_CANCELLED) and the query is sent once more on a fresh stream of the same connection, with the rest of
///   the 5 s. Chosen over a parallel variant (keep the first stream and race a second one) after an A/B measurement showed no
///   measurable advantage for the parallel one (Phase 3 report §1.11).
///
/// Bounded: one extra stream per query at most, only for an ordinary QUERY (RFC 9250 §4.5 calls QUERY replayable), only on the
/// connection the query is already using, only while that connection has not answered anything yet (a slow answer on a connection
/// that has answered is recursion, never duplicated), within the existing pacing, stream slot, retry budget and the caller's
/// overall deadline. Nothing here knows any resolver by name.
public enum StreamRecoveryMode: String, Sendable, CaseIterable {
    case off, sequential
}

actor StreamRecovery {
    nonisolated let mode: StreamRecoveryMode

    /// The adaptive limit: three times the 95th percentile of this client's recent stream answer times, never below
    /// `floor` (so ordinary recursion on a slow day is not duplicated) and never above `ceiling` (so a stalled stream is recovered
    /// well inside the query budget). Before `minSamples` answers have been seen, `initial` is used.
    static let floor: Duration = .milliseconds(250)
    static let ceiling: Duration = .milliseconds(1_500)
    static let initial: Duration = .milliseconds(1_000)
    static let minSamples = 8
    static let window = 64

    struct Stats: Sendable, Equatable {
        var eligible: UInt64 = 0          // queries that could use recovery
        var extraStreams: UInt64 = 0      // extra streams actually sent
        var extraWon: UInt64 = 0          // the extra stream's answer was used
        var skipped: UInt64 = 0           // recovery was due but no pacing turn was free
    }
    private(set) var stats = Stats()
    private var samples: [Double] = []
    private var next = 0

    init(mode: StreamRecoveryMode) { self.mode = mode }

    /// RFC 9250 §4.5: only QUERY (and NOTIFY) are replayable; recovery sends nothing else twice. One question, QR clear.
    /// Stabilization P3-A05: and only an ordinary lookup, by the same rule that lets a query share the cache, the failure cache or
    /// another query's exchange (`DNSCache.isCacheable`): a signed query (TSIG, SIG(0)), a transaction or zone transfer type (TKEY,
    /// TSIG, IXFR, AXFR) or one with an EDNS option of unknown meaning is sent once, never on a second stream.
    static func eligible(_ q: Data) -> Bool {
        guard q.count >= 12 else { return false }
        let s = q.startIndex
        let flags = q[s + 2]
        guard flags & 0x80 == 0, (flags >> 3) & 0x0F == 0, (Int(q[s + 4]) << 8 | Int(q[s + 5])) == 1 else { return false }
        guard let p = DNSWire.parse([UInt8](q)) else { return false }
        return DNSCache.isCacheable(p)
    }

    func stallAfter() -> Duration {
        guard samples.count >= Self.minSamples else { return Self.initial }
        let sorted = samples.sorted()
        let p95 = sorted[min(sorted.count - 1, Int((Double(sorted.count - 1) * 0.95).rounded()))]
        let d = Duration.milliseconds(Int((p95 * 3).rounded()))
        return min(max(d, Self.floor), Self.ceiling)
    }

    func noteAnswer(after d: Duration) {
        let ms = Double(d.components.seconds) * 1_000 + Double(d.components.attoseconds) / 1e15
        if samples.count < Self.window { samples.append(ms) } else { samples[next] = ms; next = (next + 1) % Self.window }
    }

    func noteEligible() { stats.eligible += 1 }
    func noteExtraSent() { stats.extraStreams += 1 }
    func noteSkipped() { stats.skipped += 1 }
    func noteRecovered() { stats.extraWon += 1 }
}

/// One extra stream per query, across all of the query's tries.
final class RecoveryBudget: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false
    func take() -> Bool { lock.lock(); defer { lock.unlock() }; if used { return false }; used = true; return true }
    var available: Bool { lock.lock(); defer { lock.unlock() }; return !used }
}

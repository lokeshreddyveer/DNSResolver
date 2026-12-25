import Foundation
import Network

// MARK: Policy

/// The constants behind the adaptive pacer. They are starting points chosen from measurements (see
/// Documentation/Testing/transport-reliability.md), and they are tuned here in one place and covered by simulation tests rather than
/// scattered through the transports. Nothing in it names a provider.
public struct PacerPolicy: Sendable, Equatable {
    /// Queries per second allowed before anything has been learned about an endpoint, and how many may go at once. Measured on a
    /// resolver that sheds load: no closures at 30 and 60 queries/s over ~700 queries, closures after 20-60 queries at 100-200/s.
    public var initialRate = 100.0
    public var burst = 32.0
    /// Slow start: while no overload has been seen the rate doubles every `stepSuccesses` answers, up to `ceiling`, where the limit is
    /// dropped. After the first overload the rate grows by `additiveFactor` per step instead (congestion avoidance).
    public var stepSuccesses = 24
    public var slowStartFactor = 2.0
    public var additiveFactor = 1.15
    public var ceiling = 480.0
    /// An overload sets the rate to this share of what was actually being sent, never below `floor`.
    public var decrease = 0.7
    public var floor = 15.0
    /// The first reductions stop at `floor`; if closures continue while already at it (an endpoint that allows fewer queries per
    /// second than that), the rate may keep falling, but never below this.
    public var hardFloor = 2.0
    /// A closure while sending less than this (or less than 60 % of the current limit, if that is lower) is not load shedding
    /// (an idle connection expiring, a roaming interface) and does not slow anything.
    public var minEvidenceRate = 15.0
    /// The sending rate at which an overload happened is remembered for this long; the rate then stays under `badRateMargin` of it
    /// instead of climbing back into the same limit every few seconds.
    public var badRateMemory: Duration = .seconds(600)
    public var badRateMargin = 0.85
    /// A query that would have to wait longer than this for its turn is refused (counted as overloaded) instead of queued.
    public var maxWait: Duration = .seconds(3)
    /// The longest peer-requested pause that is remembered (RFC 9110 §10.2.3 sets no upper bound; an hour is more than any
    /// resolver means by it). A query that would have to wait longer than `maxWait` is refused at once, never retried early.
    public var maxRetryAfter: Duration = .seconds(3600)
    public init() {}
}

/// When an endpoint's pacer last did anything. The registry forgets an endpoint only after it has been unused (not merely not
/// looked up), so a long-lived client never ends up with a pacer the registry has already dropped.
public final class ActivityStamp: @unchecked Sendable {
    private let lock = NSLock()
    private var at: ContinuousClock.Instant = .now
    public init() {}
    public func touch(_ now: ContinuousClock.Instant = .now) { lock.withLock { at = max(at, now) } }
    public var last: ContinuousClock.Instant { lock.withLock { at } }
}

// MARK: Pacer

/// Bounded, self-tuning pacing of the queries sent to one endpoint (token bucket; slow start, then additive increase and
/// multiplicative decrease on evidence of load shedding). RFC 9250 §4.3.2 lets a server limit the rate of requests and close the
/// connection when a client exceeds it, and RFC 9520 §3 asks clients to back off rather than retry at once; a resolver that
/// never sheds load is never slowed past the short ramp-up.
public actor AdaptivePacer {
    public struct Snapshot: Sendable, Equatable {
        public var ratePerSecond: Double?      // nil: not limited
        public var overloadEvents: UInt64
        public var queriesDelayed: UInt64
        public var totalDelay: Duration
        public var maxDelay: Duration
        /// Times sustained REFUSED was shown to depend on the sending rate (it stopped when the rate was lowered).
        public var refusedRateLimited: UInt64 = 0
    }
    private let policy: PacerPolicy
    public nonisolated let activity = ActivityStamp()
    /// How long a query may wait for its turn; callers that wrap the send in a deadline add it so the wait is not counted against the exchange.
    public nonisolated var maxWait: Duration { policy.maxWait }
    private var tokens: Double
    private var lastRefill: ContinuousClock.Instant = .now
    private var rate: Double
    private var unlimited = false
    private var slowStart = true
    private var recentStarts: [ContinuousClock.Instant] = []
    private var successes = 0
    private var successSinceDecrease = true
    private var lastDecrease: ContinuousClock.Instant = .now - .seconds(3600)
    private var knownBad: (rate: Double, at: ContinuousClock.Instant)?
    private var counted: [ObjectIdentifier: ContinuousClock.Instant] = [:]
    private var lastAnonymous: ContinuousClock.Instant = .now - .seconds(3600)
    private var blockedUntil: ContinuousClock.Instant?
    private var overloads: UInt64 = 0, delayed: UInt64 = 0
    private var totalDelay: Duration = .zero, maxDelay: Duration = .zero

    public init(policy: PacerPolicy = PacerPolicy()) { self.policy = policy; rate = policy.initialRate; tokens = policy.burst }

    private func refill(_ now: ContinuousClock.Instant) {
        let dt = (now - lastRefill) / .seconds(1)
        lastRefill = now
        tokens = min(policy.burst, tokens + dt * rate)
    }

    // MARK: Turn scheduling
    //
    // Queries that cannot go at once wait in one FIFO. A single scheduler releases the head when the limit allows it, and looks at the
    // current rate and any Retry-After again each time it wakes, so a rate that falls (or a peer's Retry-After that arrives) while
    // queries wait takes effect for all of them, not only for those that arrive afterwards. A query is released at the moment it is
    // actually sent, so `recentStarts` (the evidence for load shedding) counts sends, not arrivals; a refused or cancelled query
    // leaves nothing behind that could be mistaken for another query's entry.

    /// `limit` is how long this query may wait in the queue: `maxWait`, or less when the caller's own pre-send budget ends sooner.
    private struct Waiter { let id: Int; let began: ContinuousClock.Instant; let limit: Duration; let cont: CheckedContinuation<Void, Error> }
    private var queue: [Waiter] = []
    private var nextWaiterID = 0
    private var scheduling = false
    var queuedForTesting: Int { queue.count }

    private func blockedRemaining(_ now: ContinuousClock.Instant) -> Duration {
        if let until = blockedUntil, until > now { return until - now }
        blockedUntil = nil
        return .zero
    }

    func recordSend(_ now: ContinuousClock.Instant, waited: Duration) {
        recentStarts.append(now)
        if recentStarts.count > 2048 { recentStarts.removeFirst(1024) }
        if waited > .zero { delayed += 1; totalDelay += waited; maxDelay = max(maxDelay, waited) }
    }

    /// How long a query joining the queue now would wait at the current rate (queries ahead of it, and any peer-imposed pause).
    private func estimatedWait(position: Int, now: ContinuousClock.Instant) -> Duration {
        let blocked = blockedRemaining(now)
        if unlimited { return blocked }
        refill(now)
        let need = Double(position + 1) - max(tokens, 0)
        return blocked + (need > 0 ? .seconds(need / rate) : .zero)
    }

    /// Waits for this query's turn. Throws `DNSProxyError.overloaded` rather than wait longer than `maxWait`, and
    /// `CancellationError` if the task is cancelled; in both cases nothing stays reserved.
    /// `notAfter` is the end of the caller's pre-send budget (D36-05): time already spent waiting for a connection or a stream slot
    /// counts against the same `maxWait`, so the whole wait before a send never exceeds it.
    public func acquire(notAfter: ContinuousClock.Instant? = nil) async throws {
        let began = ContinuousClock.now
        activity.touch(began)
        expireProbe(now: began)
        try Task.checkCancellation()
        let limit = min(policy.maxWait, notAfter.map { $0 - began } ?? policy.maxWait)
        if queue.isEmpty, blockedRemaining(began) == .zero {
            if unlimited { recordSend(began, waited: .zero); return }
            refill(began)
            if tokens >= 1 { tokens -= 1; recordSend(began, waited: .zero); return }
        }
        if limit <= .zero || estimatedWait(position: queue.count, now: began) > limit { throw DNSProxyError.overloaded }
        let id = nextWaiterID; nextWaiterID += 1
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                queue.append(Waiter(id: id, began: began, limit: limit, cont: c))
                if !scheduling { scheduling = true; Task { await self.runScheduler() } }
            }
        } onCancel: { Task { await self.cancelWaiter(id) } }
    }

    private func cancelWaiter(_ id: Int) {
        guard let i = queue.firstIndex(where: { $0.id == id }) else { return }
        queue.remove(at: i).cont.resume(throwing: CancellationError())
    }

    enum Verdict: Equatable { case release, refuse, sleep }
    /// What to do with the head of the queue. Expiry is judged FIRST: a query that has already waited past `maxWait` is refused even
    /// if a token has just become available (it is the caller's deadline that matters, not the order the checks happen to run in);
    /// one whose turn is still further away than it may wait is refused now rather than sent late; otherwise it goes at its turn.
    static func verdict(waited: Duration, remaining: Duration, maxWait: Duration) -> Verdict {
        if waited > maxWait { return .refuse }
        if remaining == .zero { return .release }
        return waited + remaining > maxWait ? .refuse : .sleep
    }

    func blockedRemainingForTesting() -> Duration { blockedRemaining(.now) }

    private func release(_ w: Waiter, _ now: ContinuousClock.Instant) {
        recordSend(now, waited: now - w.began)
        w.cont.resume()
    }

    private func runScheduler() async {
        while let head = queue.first {
            let now = ContinuousClock.now
            let blocked = blockedRemaining(now)
            if !unlimited && blocked == .zero { refill(now) }
            let wait: Duration = blocked > .zero ? blocked : (unlimited || tokens >= 1 ? .zero : .seconds((1 - tokens) / rate))
            switch Self.verdict(waited: now - head.began, remaining: wait, maxWait: head.limit) {
            case .release:
                if !unlimited && blocked == .zero { tokens -= 1 }
                queue.removeFirst(); release(head, now)
            case .refuse:
                queue.removeFirst().cont.resume(throwing: DNSProxyError.overloaded)
            case .sleep:
                try? await Task.sleep(for: wait)
            }
        }
        scheduling = false
    }

    /// A connection-level failure that looks like load shedding. Every query in flight on the same connection reports the same
    /// closure; they count once (by `connection`). A closure while little was being sent is not evidence of load and is ignored.
    public func noteOverload(connection: ObjectIdentifier? = nil, retryAfter: Double? = nil) {
        let now = ContinuousClock.now
        activity.touch(now)
        if let r = retryAfter, r > 0 { blockedUntil = max(blockedUntil ?? now, now + min(.seconds(r), policy.maxRetryAfter)) }
        if let c = connection {
            counted = counted.filter { now - $0.value < .seconds(60) }
            if counted[c] != nil { return }
            counted[c] = now
        } else {
            guard now - lastAnonymous > .milliseconds(500) else { return }
            lastAnonymous = now
        }
        let sent = Double(recentStarts.filter { now - $0 <= .seconds(1) }.count)
        let evidence = min(policy.minEvidenceRate, rate * 0.6)
        guard sent >= evidence || retryAfter != nil else { return }
        overloads += 1
        // Slow down at most once per half second (every query in flight on every connection that dies reports a closure, and a
        // reconnect that is closed again at once is the same event), and only if something was answered since the last
        // reduction: closures with no answer in between are an outage, not load, and cutting the rate further would only
        // make the recovery slower.
        guard now - lastDecrease > .milliseconds(500), successSinceDecrease else { return }
        lastDecrease = now; successSinceDecrease = false
        lowerRate(observedSending: sent, now: now)
    }

    /// Cuts the rate to a share of what was actually being sent and remembers that sending rate as one that was too much.
    private func lowerRate(observedSending sent: Double, now: ContinuousClock.Instant) {
        lastDecrease = now; successSinceDecrease = false
        let observed = max(sent, 1)
        knownBad = (min(knownBad.map { now - $0.at < policy.badRateMemory ? $0.rate : .infinity } ?? .infinity, observed), now)
        let reduced = min(rate, observed) * policy.decrease
        rate = rate > policy.floor * 1.05 ? max(policy.floor, reduced) : max(policy.hardFloor, reduced)
        unlimited = false; slowStart = false; successes = 0
        tokens = min(tokens, 0)
    }

    // MARK: REFUSED
    //
    // REFUSED is usually policy (a name the resolver will not answer) and says nothing about load. It is treated as load shedding
    // only when it is sustained AND demonstrably depends on the sending rate: a sustained run at a real sending rate cuts the
    // rate once, as an experiment; if the refusals then stop, they were rate dependent (the lower rate is kept, remembered like any
    // other overload); if they continue at the lower rate, they were not, the rate is restored, and REFUSED is ignored for ten
    // minutes. Nothing is retried, re-sent elsewhere or downgraded either way.

    private struct Reply { let at: ContinuousClock.Instant; let refused: Bool }
    private struct Probe {
        let at: ContinuousClock.Instant          // when the experiment began (the rate to restore is from before this)
        var stepAt: ContinuousClock.Instant      // when the current, lower rate was set; measurements start here
        var step = 1
        let rateBefore: Double; let unlimitedBefore: Bool; let slowStartBefore: Bool
        let knownBadBefore: (rate: Double, at: ContinuousClock.Instant)?
        let sentBefore: Double; let overloadsBefore: UInt64
        /// What the resolver was still answering per second before the cut (sent × answered share): evidence of its capacity.
        var answeredBefore: Double = 0
    }
    private var replies: [Reply] = []
    private var probe: Probe?
    private var refusedPolicyUntil: ContinuousClock.Instant?
    private var refusedConfirmed: UInt64 = 0
    static let refusedWindow: Duration = .seconds(5)
    static let refusedMinCount = 8
    /// The share of recent replies that must be REFUSED to start an experiment. 20 %: a resolver that answers up to its limit and
    /// refuses only the excess (seen live: about 27 % at 1.4× the limit) is examined too, while a few refused names (policy) are not.
    static let refusedShare = 0.2
    static let probeSettle: Duration = .seconds(1)
    static let probeMinReplies = 10
    static let probeMinDuration: Duration = .seconds(3)
    static let probeGiveUp: Duration = .seconds(20)
    static let policyMemory: Duration = .seconds(600)
    static let inconclusiveMemory: Duration = .seconds(60)

    /// What a transport's reply says to the pacer. Only a structurally plausible DNS response (at least a header, the QR bit set, and the
    /// query's own ID when the caller knows it) counts; anything else is neither an answer nor a refusal.
    public enum ReplyClass: Equatable, Sendable {
        case answer          // NOERROR or NXDOMAIN: the resolver resolved
        case refused         // REFUSED
        case other           // SERVFAIL, FORMERR, BADVERS...: the resolver is reachable but this says nothing about load or success
        case invalid         // not a DNS response
    }
    public static func classify(reply v: Any, queryID: UInt16? = nil) -> ReplyClass {
        let bytes: [UInt8]
        if let d = v as? Data { bytes = Array(d.prefix(12)) } else if let b = v as? [UInt8] { bytes = Array(b.prefix(12)) } else { return .invalid }
        guard bytes.count >= 12, bytes[2] & 0x80 != 0 else { return .invalid }
        if let id = queryID, UInt16(bytes[0]) << 8 | UInt16(bytes[1]) != id { return .invalid }
        switch bytes[3] & 0x0F { case 0, 3: return .answer; case 5: return .refused; default: return .other }
    }

    /// Records one transport reply. Only an answer is a success (it may raise the rate); REFUSED feeds the experiment below; anything
    /// else (SERVFAIL, a malformed or mismatched message) is ignored by the pacer, never mistaken for either.
    public func noteReply(_ v: Any, queryID: UInt16? = nil) { noteReply(Self.classify(reply: v, queryID: queryID), now: .now) }

    /// Records one reply only if it is a complete answer to `query` (the shared validator: ID, QR, opcode, the same single question);
    /// a mismatched or malformed reply teaches the pacer nothing, as the forwarding pipeline would also reject it.
    public func noteReply(_ v: Any, query: Data) { noteReply(Self.classify(reply: v, query: query), now: .now) }

    public static func classify(reply v: Any, query: Data) -> ReplyClass {
        let bytes: [UInt8]
        if let d = v as? Data { bytes = [UInt8](d) } else if let b = v as? [UInt8] { bytes = b } else { return .invalid }
        guard let q = DNSWire.parse([UInt8](query)), DNSWire.validateReply(query: q, reply: bytes) != nil else { return .invalid }
        return classify(reply: bytes)
    }

    /// An answer that is a success for the transport (see `noteSuccess()`), with no reply to classify (a fake in a test, a protocol
    /// that does not expose the message).
    func noteReply(_ c: ReplyClass, now: ContinuousClock.Instant) {
        activity.touch(now)
        guard c == .answer || c == .refused else { return }
        let refused = c == .refused
        replies.append(Reply(at: now, refused: refused))
        if replies.count > 512 || (replies.first.map { now - $0.at > .seconds(30) } ?? false) {
            replies = replies.filter { now - $0.at <= .seconds(30) }
            if replies.count > 512 { replies.removeFirst(replies.count - 512) }
        }
        if !refused { successSinceDecrease = true }
        if probe != nil { evaluateProbe(now: now) }
        else if refused { considerProbe(now: now) }
        if !refused { noteSuccess() }
    }

    private func sendRate(over d: Duration = .seconds(1), upTo now: ContinuousClock.Instant) -> Double {
        Double(recentStarts.filter { now - $0 <= d && now >= $0 }.count) / (d / .seconds(1))
    }

    private func considerProbe(now: ContinuousClock.Instant) {
        if let u = refusedPolicyUntil { if now < u { return }; refusedPolicyUntil = nil }
        let w = replies.filter { now - $0.at <= Self.refusedWindow }
        let r = w.filter(\.refused).count
        guard r >= Self.refusedMinCount, Double(r) >= Self.refusedShare * Double(w.count) else { return }
        let sent = sendRate(upTo: now)
        // A resolver refusing a slow trickle is not rationing: there is no rate to blame.
        guard sent >= min(policy.minEvidenceRate, rate * 0.6) else { return }
        // The cut must be able to lower what is sent by a measurable amount; at or near the floor it cannot, and nothing could be concluded.
        guard max(policy.floor, sent * policy.decrease) <= sent * 0.8 else { return }
        probe = Probe(at: now, stepAt: now, rateBefore: rate, unlimitedBefore: unlimited, slowStartBefore: slowStart, knownBadBefore: knownBad,
                      sentBefore: sent, overloadsBefore: overloads, answeredBefore: sent * (1 - Double(r) / Double(w.count)))
        lowerRate(observedSending: sent, now: now)
    }

    /// Ends an experiment that can no longer conclude (too little traffic for too long) without any verdict: the rate it cut is given back.
    private func expireProbe(now: ContinuousClock.Instant) {
        guard let p = probe, now - p.at > Self.probeGiveUp else { return }
        revert(p, now: now, remember: Self.inconclusiveMemory)
    }

    private func revert(_ p: Probe, now: ContinuousClock.Instant, remember: Duration) {
        // A real overload signal (a closure at a rate that was evidence, a Retry-After, a 429) that arrived during the experiment owns
        // the rate now: giving the old values back would undo a legitimate adaptation.
        if overloads == p.overloadsBefore {
            rate = p.rateBefore; unlimited = p.unlimitedBefore; slowStart = p.slowStartBefore; knownBad = p.knownBadBefore
            tokens = min(policy.burst, max(tokens, 0)); successes = 0
        }
        refusedPolicyUntil = now + remember
        probe = nil
    }

    /// Whether the experiment can be judged. It needs enough replies after the cut, the send rate must actually have fallen, and the
    /// refusals must have stopped (then they depended on the rate) or not changed at all (then they were policy). Anything in between
    /// is not concluded. This is a heuristic, not proof: a run of refused names followed by ordinary ones looks the same.
    private func evaluateProbe(now: ContinuousClock.Instant) {
        guard var p = probe else { return }
        let elapsed = now - p.stepAt
        let post = replies.filter { $0.at >= p.stepAt + Self.probeSettle }
        guard post.count >= Self.probeMinReplies, elapsed >= Self.probeMinDuration else { expireProbe(now: now); return }
        let span = max(elapsed - Self.probeSettle, .milliseconds(500))
        let after = Double(recentStarts.filter { $0 >= p.stepAt + Self.probeSettle && $0 <= now }.count) / (span / .seconds(1))
        guard after <= p.sentBefore * (p.step == 1 ? 0.8 : 0.5) else { expireProbe(now: now); return }     // the rate did not really fall
        let fraction = Double(post.filter(\.refused).count) / Double(post.count)
        if fraction <= 0.1 {                                                         // stopped when the rate was lowered: rate dependent
            refusedConfirmed += 1
            // Recover only up to what was shown to work: the rate the resolver kept answering before the cut, or the refusal-free
            // rate since, whichever is higher. Recovering towards the sending rate instead (85 % of it) settled above a resolver
            // that answers up to its limit and refuses the excess, refusing a steady share below the trigger.
            let proven = max(p.answeredBefore, after, policy.floor)
            let current = knownBad.map { now - $0.at < policy.badRateMemory ? $0.rate : .infinity } ?? .infinity
            knownBad = (min(current, proven / policy.badRateMargin), now)
            probe = nil; return
        }
        guard fraction >= 0.5 else { expireProbe(now: now); return }
        // Still refused at the lower rate. A limit may simply be lower than one cut: halve it again, up to three cuts (to a quarter of
        // what was being sent, never below the floor), before concluding the refusals do not depend on the rate.
        if p.step < 3, rate > policy.floor * 1.05 {
            p.step += 1; p.stepAt = now; probe = p
            rate = max(policy.floor, min(rate, after) * 0.5); tokens = min(tokens, 0)
            return
        }
        revert(p, now: now, remember: Self.policyMemory)                             // unchanged by lower rates: policy, not load
    }

    /// An answer arrived: every `stepSuccesses` of them raise the rate (doubling at first, +15 % after an overload), capped just
    /// under a remembered bad rate, and lifted entirely past the ceiling.
    public func noteSuccess() {
        activity.touch()
        successSinceDecrease = true
        guard probe == nil else { return }          // the rate is held still while an experiment on it is being measured
        guard !unlimited else { return }
        successes += 1
        // At low rates a step is about one second of answers rather than 24 of them, and below the floor it is a bigger step.
        guard successes >= min(policy.stepSuccesses, max(4, Int(rate))) else { return }
        successes = 0
        let up = rate * (slowStart ? policy.slowStartFactor : (rate < policy.floor ? 1.5 : policy.additiveFactor))
        if let bad = knownBad, ContinuousClock.now - bad.at < policy.badRateMemory {
            rate = Self.recovered(up: up, knownBad: bad.rate, policy: policy)
        } else {
            knownBad = nil
            if up >= policy.ceiling { unlimited = true; rate = policy.ceiling } else { rate = up }
        }
    }

    /// The rate to step up to: never past the remembered bad rate's margin. The floor protects the first reductions only; an endpoint
    /// that really allows 3 queries/s must not be sent 15, so the cap stops at `hardFloor` (never below it), not at `floor`.
    static func recovered(up: Double, knownBad: Double, policy: PacerPolicy) -> Double {
        min(up, max(policy.hardFloor, knownBad * policy.badRateMargin))
    }

    public func snapshot() -> Snapshot {
        Snapshot(ratePerSecond: unlimited ? nil : rate, overloadEvents: overloads, queriesDelayed: delayed, totalDelay: totalDelay, maxDelay: maxDelay, refusedRateLimited: refusedConfirmed)
    }
}

/// Pacers are per endpoint (transport, server name and port), not per connection or per resolver generation: switching away
/// from a resolver that sheds load and back again keeps what was learned, a different endpoint never inherits it, and the
/// several addresses of one server name share one pacer so they cannot multiply its allowance. Bounded, and forgotten after
/// half an hour without use.
public final class PacerRegistry: @unchecked Sendable {
    public static let shared = PacerRegistry()
    private let lock = NSLock()
    private var entries: [String: AdaptivePacer] = [:]
    private let capacity = 32
    /// Forgotten after this long without any query, answer or overload on it (activity, not lookups).
    static let idleLimit: Duration = .seconds(1800)
    public func pacer(transport: String, serverName: String, port: UInt16, now: ContinuousClock.Instant = .now) -> AdaptivePacer {
        let key = "\(transport)|\(serverName.lowercased())|\(port)"
        lock.lock(); defer { lock.unlock() }
        entries = entries.filter { now - $0.value.activity.last < Self.idleLimit }
        if let p = entries[key] { p.activity.touch(now); return p }
        if entries.count >= capacity, let oldest = entries.min(by: { $0.value.activity.last < $1.value.activity.last })?.key { entries[oldest] = nil }
        let p = AdaptivePacer()
        p.activity.touch(now)
        entries[key] = p
        return p
    }
    public func removeAll() { lock.lock(); entries.removeAll(); lock.unlock() }
}

// MARK: Classification

/// What a failure says about the resolver, so only the right ones slow the sender down.
public enum LoadShedding {
    public enum Signal: Equatable { case none, closedByPeer, rateLimited(retryAfter: Double?) }

    public static func signal(_ e: Error) -> Signal {
        if let p = e as? DNSProxyError {
            switch p {
            case .closed: return .closedByPeer
            case .rateLimited(let r): return .rateLimited(retryAfter: r)
            case .httpStatus(let s): return s == 429 || s == 503 ? .rateLimited(retryAfter: nil) : .none
            case .http2(let code): return code == 0xb ? .closedByPeer : .none      // only ENHANCE_YOUR_CALM says anything about load
            // P3-09: DoQ's own load-shedding code. A closed connection is counted like any closure by a peer (once per connection);
            // a refused stream leaves the connection open, so it is a rate-limit signal (counted at most every half second).
            case .doqExcessiveLoad(let connection): return connection ? .closedByPeer : .rateLimited(retryAfter: nil)
            default: return .none      // timeouts, bad responses, refusals by policy, local overload say nothing about a peer's limits
            }
        }
        // ENOTCONN, ECONNRESET, ECONNABORTED, EPIPE: how Network.framework reports a peer that ended the connection.
        let codes: Set<Int32> = [57, 54, 53, 32]
        if let n = e as? NWError, case .posix(let c) = n { return codes.contains(c.rawValue) ? .closedByPeer : .none }
        if let p = e as? POSIXError { return codes.contains(p.code.rawValue) ? .closedByPeer : .none }
        return .none       // TLS and certificate failures, refusals, unreachable networks, cancellations
    }
    public static func looksLikeShedding(_ e: Error) -> Bool { signal(e) != .none }
}

/// Starts failing fast after repeated failures to establish a connection, with a growing pause (capped), so a dead or
/// refusing endpoint is not hit by a storm of handshakes; one success resets it.
public struct ConnectBackoff: Sendable {
    /// Real failed attempts since the last success (rejections by the pause itself are not counted).
    public private(set) var failures = 0
    private var until: ContinuousClock.Instant?
    private var last: String = ""
    public init() {}
    public mutating func check() throws {
        if let u = until, ContinuousClock.now < u { throw DNSProxyError.reconnectPaused }
    }
    public mutating func failed() {
        failures += 1
        guard failures >= 2 else { return }
        let ms = min(5000, 100 << min(failures - 2, 6))
        until = .now + .milliseconds(ms)
    }
    public mutating func succeeded() { failures = 0; until = nil }
    /// Counts a connection attempt that really failed. A cancelled attempt (the query's deadline passed, the app moved on) says
    /// nothing about the server, and a query turned away by the backoff itself (`check()`) never made an attempt: neither counts.
    public mutating func failed(for error: Error) { if !(error is CancellationError), (error as? DNSProxyError) != .reconnectPaused { failed() } }
}

/// Bounds the datagrams the extension holds at once (waiting for or inside the resolver pipeline). UDP is lossy and clients retry,
/// so a datagram beyond the bound is dropped at once instead of becoming one more task, which keeps memory flat under a flood.
public final class IngressLimiter: @unchecked Sendable {
    private let lock = NSLock()
    private var inFlight = 0
    public let limit: Int
    public private(set) var dropped: UInt64 = 0
    public init(limit: Int) { self.limit = max(1, limit) }
    public func tryEnter() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard inFlight < limit else { dropped &+= 1; return false }
        inFlight += 1; return true
    }
    public func leave() { lock.lock(); inFlight = max(0, inFlight - 1); lock.unlock() }
    public var current: Int { lock.lock(); defer { lock.unlock() }; return inFlight }
}

// MARK: Telemetry

/// Counters for how the transport behaved, separate from the final query outcomes in `DNSProxyStats`.
public final class TransportTelemetry: @unchecked Sendable {
    public struct Snapshot: Sendable, Equatable, Codable {
        public var connectionsOpened: UInt64 = 0
        public var attemptFailures: UInt64 = 0       // a try failed (the query may still have been answered by a later try)
        public var recovered: UInt64 = 0             // answered after at least one failed try
        public var finalFailures: UInt64 = 0         // no try succeeded
        /// P3-11 (DoQ): second streams sent for a query whose first stream stayed silent on a new connection, and how many of those
        /// queries the second stream answered (not counted in `recovered`: no try failed). Optional so snapshots from a build without
        /// them still decode; nil means none.
        public var secondStreamsSent: UInt64? = nil
        public var answeredBySecondStream: UInt64? = nil
        /// P3-06: what each address did in the most recent connection race (family and position only, never the address).
        /// Optional so snapshots from a build without it still decode.
        public var lastConnection: [AddressAttempt]? = nil
        public var pacedRatePerSecond: Double? = nil
        public var overloadEvents: UInt64 = 0
        public var queriesDelayed: UInt64 = 0
        public var maxQueueDelayMs: Int = 0
        public init() {}
    }
    private let lock = NSLock()
    private var s = Snapshot()
    public init() {}
    public func opened() { lock.lock(); s.connectionsOpened += 1; lock.unlock() }
    public func attemptFailed() { lock.lock(); s.attemptFailures += 1; lock.unlock() }
    public func answered(afterFailures n: Int) { if n > 0 { lock.lock(); s.recovered += 1; lock.unlock() } }
    public func failedFinally() { lock.lock(); s.finalFailures += 1; lock.unlock() }
    public func secondStreamSent() { lock.lock(); s.secondStreamsSent = (s.secondStreamsSent ?? 0) + 1; lock.unlock() }
    public func answeredBySecondStream() { lock.lock(); s.answeredBySecondStream = (s.answeredBySecondStream ?? 0) + 1; lock.unlock() }
    public func snapshot(pacer: AdaptivePacer.Snapshot? = nil) -> Snapshot {
        lock.lock(); var c = s; lock.unlock()
        if let p = pacer {
            c.pacedRatePerSecond = p.ratePerSecond; c.overloadEvents = p.overloadEvents; c.queriesDelayed = p.queriesDelayed
            c.maxQueueDelayMs = Int(p.maxDelay / .milliseconds(1))
        }
        return c
    }
}

// MARK: Failure caching (RFC 9520)

/// What a failure is remembered for: the name, type and class, and whether the query asked for DNSSEC validation. A lookup that fails
/// validation (DO set, CD clear) can succeed with Checking Disabled, so the two must never share a failure.
/// The route (the main resolver, or which encrypted forwarder) is part of the key: a failure through one says nothing about another.
struct FailureKey: Hashable {
    let name: [UInt8]; let type: UInt16; let cls: UInt16; let dnssecOK: Bool; let checkingDisabled: Bool; let route: String
    /// The routing generation the query was routed under (A45-01): a failure through a replaced or removed forwarder, recorded after
    /// the change, never answers for the route that replaced it.
    let generation: Int
    /// The network generation the query was sent on (stabilization P3-A01): a failure that arrives after a network change, from a query
    /// sent on the previous network, is recorded after the cache was cleared and must not refuse the same lookup on the new network.
    let network: Int
    init(_ p: DNSWire.Parsed, route: String = "resolver", generation: Int = 0, network: Int = 0) {
        name = p.qname; type = p.qtype; cls = p.qclass; dnssecOK = p.dnssecOK; checkingDisabled = p.flags & 0x0010 != 0; self.route = route
        self.generation = generation; self.network = network
    }
}

/// Remembers, briefly, which lookups just failed and why. RFC 9520 §3.2 requires resolution failures to be cached for at least
/// one second (and §3.3 asks that retries be bounded). Entries expire after 2 s, are dropped when the resolver changes (a new
/// generation is a new chance), and there are at most 512.
final class FailureCache: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [FailureKey: (cause: String, until: ContinuousClock.Instant, epoch: Int)] = [:]
    static let ttl: Duration = .seconds(2)
    func recent(_ k: FailureKey, epoch: Int) -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries[k] else { return nil }
        if e.epoch != epoch || ContinuousClock.now >= e.until { entries[k] = nil; return nil }
        return e.cause
    }
    func record(_ k: FailureKey, cause: String, epoch: Int) {
        // A cancellation or a locally refused query says nothing about the resolver.
        guard cause != FailureCause.cancelled, cause != FailureCause.overloaded, cause != FailureCause.paced, cause != FailureCause.routeChanged, cause != FailureCause.noResolver else { return }
        lock.lock(); defer { lock.unlock() }
        if entries.count >= 512 { let now = ContinuousClock.now; entries = entries.filter { $0.value.until > now }; if entries.count >= 512 { entries.removeAll() } }
        entries[k] = (cause, .now + Self.ttl, epoch)
    }
    /// The network path changed: failures seen on the old route say nothing about the new one.
    func clear() { lock.lock(); entries.removeAll(); lock.unlock() }
}

// MARK: Attempt loop

/// One query's life on a multiplexed transport (QUIC streams today), kept free of Network.framework so the retry, backoff,
/// pacing and accounting rules can be tested with fakes and reused by any transport. Per try: wait for the pacing turn, get a
/// connection, use it. A failure that is the peer ending the connection reports it once per connection to the pacer and
/// discards the connection; the next try waits a growing, jittered pause and uses a fresh one. Tries are bounded.
/// B46-01: whether the query being sent may still go out on this route. The pipeline binds it (task-local) around one upstream
/// exchange; every transport checks it at the moment it writes the query (once its connection slot, connection, stream and pacing turn
/// are in hand) and before each retry or reconnect. A query whose name was routed elsewhere while it waited is not written, and that
/// is not counted against the connection, the backoff or the resolver. Outside a pipeline exchange (verification, downloads) there is
/// no permit and nothing is checked.
///
/// Order: a routing change takes effect when the pipeline raises its route generation under its lock; the check reads it under the same
/// lock. A write whose check ran before the change was already committed and may go out; no write whose check runs after it does.
enum SendPermit {
    @TaskLocal static var current: (@Sendable () -> Bool)?
    struct Withdrawn: Error, Equatable {}
    static func check() throws { if let c = current, !c() { throw Withdrawn() } }
}

/// P3-08: the time one lookup has left, end to end (the pipeline's 7 s deadline), visible to the transport it calls. Set only by
/// the pipeline around the upstream exchange; nil for calls outside a lookup (verification, benchmarks), which keep their own bounds.
enum QueryBudget {
    /// The lookup's deadline and, for an exchange the pipeline counts, where the transport notes what it removes from the reply (Phase 6:
    /// the EDE codes of an OPT record it added itself). One binding per exchange, as before; the notes ride in the same value.
    struct Context: Sendable {
        let deadline: ContinuousClock.Instant
        let notes: ExchangeNotes?
    }
    @TaskLocal static var context: Context?
    static var deadline: ContinuousClock.Instant? { context?.deadline }
}

/// P3-08: how long one connection attempt to a resolver may take, adapted to its route and always inside the lookup's deadline.
///
/// Build 62 gave every handshake a fixed 4 s. On long routes (Proton Secure Core, Build 51: 0.6–4.2 s per new connection, 2 of 13
/// past 4 s) that failed connections that were about to succeed. The limit is now twice the 90th percentile of the client's recent
/// connection times, where an attempt that hit its limit counts as having taken that long (slow and timed-out attempts feed the
/// estimate, not only fast successes). It never goes below the old fixed value (`floor`: a healthy route detects failure exactly as
/// before), never above `ceiling` (servers were seen dropping unfinished handshakes at 5–6 s), and never past what the lookup has
/// left minus `reserve` for the exchange itself: the 7 s deadline stays the only end-to-end bound, and nothing adds to it. The
/// memory is per client, the last 16 attempts, and is dropped when the network path changes.
final class ConnectLimit: @unchecked Sendable {
    let floor: Duration, ceiling: Duration
    static let reserve: Duration = .milliseconds(500)
    /// Below this, a connection attempt is not worth starting; the lookup's deadline is about to end it anyway.
    static let minimum: Duration = .milliseconds(250)
    static let window = 16, minSamples = 3
    private let lock = NSLock()
    private var samples: [Duration] = []

    init(floor: Duration = .seconds(4), ceiling: Duration = .seconds(6)) { self.floor = floor; self.ceiling = max(floor, ceiling) }

    /// The adaptive part alone (no deadline applied).
    var adaptive: Duration {
        lock.withLock {
            guard samples.count >= Self.minSamples else { return floor }
            let s = samples.sorted()
            let p90 = s[min(s.count - 1, Int((Double(s.count - 1) * 0.9).rounded()))]
            return min(ceiling, max(floor, p90 * 2))
        }
    }

    /// The limit for an attempt starting now, inside the current lookup's remaining time (if it runs inside one).
    func limit(now: ContinuousClock.Instant = .now, deadline: ContinuousClock.Instant? = QueryBudget.deadline) -> Duration {
        let a = adaptive
        guard let deadline else { return a }
        return max(Self.minimum, min(a, deadline - now - Self.reserve))
    }

    /// Runs one connection attempt under `limit`, recording how long it took, or that it reached the limit. A cancelled attempt (it
    /// lost a race, or the lookup ended) records nothing.
    func run<T: Sendable>(_ limit: Duration, _ op: @escaping @Sendable () async throws -> T) async throws -> T {
        let t0 = ContinuousClock.now
        do { let v = try await withTimeout(limit, op); noteConnected(after: ContinuousClock.now - t0); return v }
        catch { if (error as? DNSProxyError) == .timeout { noteTimedOut(after: limit) }; throw error }
    }
    /// Whole seconds, rounded up, for Network.framework's TCP connect timeout (which takes an Int).
    static func seconds(_ d: Duration) -> Int { max(1, Int((Double(d.components.seconds) + Double(d.components.attoseconds) / 1e18).rounded(.up))) }

    func noteConnected(after d: Duration) { add(d) }
    /// The attempt reached its limit without connecting: it took at least that long.
    func noteTimedOut(after limit: Duration) { add(limit) }
    func forget() { lock.withLock { samples.removeAll() } }
    private func add(_ d: Duration) { lock.withLock { samples.append(d); if samples.count > Self.window { samples.removeFirst(samples.count - Self.window) } } }
}

enum AttemptLoop {
    static func run<C: AnyObject & Sendable, T: Sendable>(
        attempts: Int, pacer: AdaptivePacer, telemetry: TransportTelemetry, query: Data? = nil,
        retiredForRoute: @Sendable (C) async -> Bool = { _ in false },
        connect: @Sendable () async throws -> C,
        use: @Sendable (C) async throws -> T,
        discard: @Sendable (C, Error) async -> Void
    ) async throws -> T {
        var last: Error = DNSProxyError.noAddresses
        var failures = 0
        for attempt in 0..<attempts {
            if attempt > 0 {
                try await Task.sleep(for: .milliseconds(80 * attempt + Int.random(in: 0..<40)))
                try SendPermit.check()                     // B46-01: no retry or reconnect on a route the query no longer has
            }
            var used: C?
            do {
                let c = try await connect()
                used = c
                let v = try await use(c)
                if let query, v is Data || v is [UInt8] { await pacer.noteReply(v, query: query) }
                else if v is Data || v is [UInt8] { await pacer.noteReply(v) } else { await pacer.noteReply(.answer, now: .now) }     // an opaque result is a transport success
                telemetry.answered(afterFailures: failures)
                return v
            } catch {
                last = error
                if error is CancellationError || error is SendPermit.Withdrawn { throw error }
                if let e = error as? DNSProxyError, e == .overloaded { telemetry.failedFinally(); throw error }
                // P3-10: no address of this resolver has a route on the current path; another try now would fail the same way. A path
                // change retires connections and the next query plans again.
                if AddressPlanner.isUnroutable(error) { telemetry.attemptFailed(); telemetry.failedFinally(); throw error }
                failures += 1; telemetry.attemptFailed()
                // D36-08: dropped on purpose because the network path changed (or it was set up on the old route): retry on the current
                // route; this says nothing about the resolver's load.
                if (error as? DNSProxyError) == .routeChanged { last = error; continue }
                if let used, await retiredForRoute(used) { last = DNSProxyError.routeChanged; continue }
                switch LoadShedding.signal(error) {
                case .none: break
                case .closedByPeer: await pacer.noteOverload(connection: used.map { ObjectIdentifier($0) })
                case .rateLimited(let r): await pacer.noteOverload(retryAfter: r)
                }
                if let used { await discard(used, error) }
            }
        }
        telemetry.failedFinally()
        throw last
    }
}

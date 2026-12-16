import Foundation

/// What the user sees while a resolver is being changed, as one deterministic state machine instead of whatever the last
/// asynchronous event happened to say. Switching, connecting and verifying are normal steps (never presented as errors);
/// only `failed` is a failure, and a failed switch never costs the previous resolver: it stays the one in use.
///
/// Generations make it safe against overlap: every request carries a generation, and an acknowledgement, progress report or
/// error for any generation but the newest request is ignored (it belongs to a request the user has already replaced).
public struct ConnectionLifecycle: Equatable, Sendable {
    public enum Phase: Equatable, Sendable {
        case idle                          // nothing applied through the proxy yet, or between operations with nothing to say
        case switching                     // request made, not yet seen by the proxy
        case connecting                    // the proxy is opening the transport to the new resolver
        case verifying                     // the proxy is proving the new resolver with a real encrypted query
        case active                        // the newest request is applied and verified
        case degraded(String)              // applied, but reports of trouble (the resolver is failing; a fallback is answering)
        case failed(String)                // the newest request could not be applied; the previous resolver is unchanged
    }
    public enum Ack: Equatable, Sendable { case applied, failedVerification(String), rejectedPolicy(String), rejectedBusy, rejectedStale }
    public enum Outcome: Equatable, Sendable { case accepted, ignoredStale }

    public private(set) var phase: Phase = .idle
    /// The newest generation requested, and the newest one applied (verified by the proxy).
    public private(set) var requested: UInt64 = 0
    public private(set) var applied: UInt64 = 0
    /// Display names: what is being switched to, and what stays in use until it is verified.
    public private(set) var target: String?
    public private(set) var inUse: String?
    public init(inUse: String? = nil, applied: UInt64 = 0) { self.inUse = inUse; self.applied = applied; requested = applied; if inUse != nil { phase = .active } }

    public var isTransitional: Bool { switch phase { case .switching, .connecting, .verifying: true; default: false } }
    /// Shown in red only for this.
    public var isFailure: Bool { if case .failed = phase { true } else { false } }

    @discardableResult
    public mutating func request(generation: UInt64, target: String) -> Outcome {
        guard generation >= requested else { return .ignoredStale }
        requested = generation; self.target = target; phase = .switching
        return .accepted
    }

    /// Progress reported by the proxy for `generation` (connecting, then verifying). Out-of-order or stale reports are dropped.
    @discardableResult
    public mutating func progress(generation: UInt64, _ p: Phase) -> Outcome {
        guard generation == requested, isTransitional else { return .ignoredStale }
        switch (phase, p) {
        case (.switching, .connecting), (.switching, .verifying), (.connecting, .verifying), (.connecting, .connecting), (.verifying, .verifying): phase = p
        default: return .ignoredStale          // never go backwards (a late "connecting" after "verifying")
        }
        return .accepted
    }

    @discardableResult
    public mutating func acknowledge(generation: UInt64, _ ack: Ack) -> Outcome {
        guard generation == requested else { return .ignoredStale }   // answered a request that was replaced meanwhile
        switch ack {
        case .applied:
            applied = generation; inUse = target ?? inUse; target = nil; phase = .active
        case .failedVerification(let why), .rejectedPolicy(let why):
            target = nil; phase = .failed(why)
        case .rejectedBusy:
            // Another change is still being verified by the proxy: not an error, the newest request will be retried by the caller.
            phase = .switching
        case .rejectedStale:
            // The proxy already applied a newer generation than this one.
            target = nil; phase = inUse == nil ? .idle : .active
        }
        return .accepted
    }

    /// Health observed while nothing is being switched: only then may it mark the resolver degraded or healthy again.
    public mutating func health(verified: Bool, trouble: String?) {
        guard !isTransitional, !isFailure else { return }
        if let t = trouble { phase = .degraded(t) } else if verified { phase = .active }
    }

    /// The user dismissed the failure, or started something new.
    public mutating func clearFailure() { if isFailure { phase = inUse == nil ? .idle : .active } }
}

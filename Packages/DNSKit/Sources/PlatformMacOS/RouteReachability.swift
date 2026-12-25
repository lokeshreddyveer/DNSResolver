import DNSFilterCore
import DNSProxyCore
import Foundation

/// P4-R09, P4-R11: what the queries already sent through a route's resolver show about it, kept apart from whether the route's
/// configuration is applied. A missing resolver (its names refused) is a configuration fault and is said by "What applies now"; a
/// configured resolver whose exchanges fail is said here. The evidence is the running extension's record of queries it handled
/// (`RouteResolverHealth`): nothing is probed, polled or monitored to produce it.
///
/// Only exchanges sent on the network in use now confirm anything about it (reachable, failing). What an earlier network showed is
/// said as such, never as the state now. How old the evidence is comes from the continuous clock, which the app and the extension read
/// alike and which a change of the wall clock does not move; evidence older than `recent` is said as the last one seen.
public enum RouteReachability: Equatable, Sendable {
    /// No report from the running DNS proxy covers this resolver (it is not running, cannot be asked, has not applied it yet, or is an
    /// older extension): nothing is claimed.
    case unknown
    /// Applied, and no query has used it since.
    case notTested
    /// On the current network, the latest encrypted exchange through it succeeded (a reply arrived, whatever its answer).
    case reachable(age: TimeInterval?)
    /// On the current network, the latest encrypted exchanges through it failed (connection, transport, timeout or an invalid reply),
    /// `count` in a row.
    case failing(count: Int, age: TimeInterval?)
    /// Nothing sent on the current network yet; the latest exchange seen was sent on an earlier network.
    case earlierNetwork(answered: Bool, age: TimeInterval?)

    /// Older evidence than this is said as the last one seen, not as the resolver's state now.
    public static let recent: TimeInterval = 15 * 60

    /// `health`: the report's entry for the resolver's key; nil when the report has none (see `unknown`). `clock`: the app's reading
    /// now; an age is given only when it is of the same boot as the report's readings.
    public init(_ health: RouteResolverHealth?, at clock: ExceptionClock) {
        guard let h = health else { self = .unknown; return }
        func age(_ o: RouteResolverHealth.Observation) -> TimeInterval? {
            guard let b = h.bootSession, b == clock.bootSession, clock.continuous >= o.continuous else { return nil }
            return Double(clock.continuous - o.continuous) / 1e9
        }
        if let c = h.current {
            self = c.answered ? .reachable(age: age(c)) : .failing(count: max(1, h.consecutiveFailures), age: age(c))
        } else if let l = h.lastObserved {
            self = .earlierNetwork(answered: l.answered, age: age(l))
        } else {
            self = .notTested
        }
    }

    /// A failure on the current network seen recently: shown as a warning.
    public var isFailing: Bool {
        if case .failing(_, let age) = self { return Self.isRecent(age) }
        return false
    }

    /// The resolver's line, or nil when nothing can be said (`unknown`).
    public var summary: String? {
        switch self {
        case .unknown:
            return nil
        case .notTested:
            return "Not yet tested: no query has used this resolver since it was applied."
        case .reachable(let age):
            return Self.isRecent(age)
                ? "Resolver reachable on the current network: an encrypted exchange succeeded \(Self.ago(age))."
                : "No recent queries. On the current network, the last encrypted exchange succeeded\(Self.when(age))."
        case .failing(let n, let age):
            let what = n == 1 ? "1 encrypted exchange" : "\(n) encrypted exchanges in a row"
            return Self.isRecent(age)
                ? "Resolver failing on the current network: \(what) failed, the last \(Self.ago(age)). Its names fail; nothing is sent to another resolver."
                : "No recent queries. On the current network, the last \(what) failed\(Self.when(age))."
        case .earlierNetwork(let answered, let age):
            return "Not yet tested on the current network. On an earlier network, the last encrypted exchange \(answered ? "succeeded" : "failed")\(Self.when(age))."
        }
    }

    /// Recent only when its age is known and within `recent`.
    static func isRecent(_ age: TimeInterval?) -> Bool { age.map { $0 <= recent } ?? false }
    static func when(_ age: TimeInterval?) -> String { age.map { " " + ago($0) } ?? "" }
    static func ago(_ age: TimeInterval?) -> String {
        guard let s = age else { return "at an unknown time" }
        if s < 60 { return "less than a minute ago" }
        if s < 3600 { return "\(Int(s / 60)) min ago" }
        if s < 86400 { return "\(Int(s / 3600)) h ago" }
        return "\(Int(s / 86400)) d ago"
    }
}

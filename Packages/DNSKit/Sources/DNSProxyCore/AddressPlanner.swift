import Foundation
import Network

/// The address families the current network path can route, and which path that is (P3-03, P3-10).
///
/// Set by the proxy's own `NWPathMonitor` (`ProxyRuntime.startPathMonitor`, public API only: `NWPath.supportsIPv4`/`supportsIPv6`);
/// `generation` changes whenever the path does, so anything remembered about a path is forgotten when it goes. Until the monitor has
/// reported, both families count as routable and nothing is reordered for capability.
public struct NetworkPathState: Sendable, Equatable {
    public var generation: UInt64
    public var supportsIPv4: Bool
    public var supportsIPv6: Bool
    public init(generation: UInt64 = 0, supportsIPv4: Bool = true, supportsIPv6: Bool = true) {
        self.generation = generation; self.supportsIPv4 = supportsIPv4; self.supportsIPv6 = supportsIPv6
    }
    func supports(_ f: AddressFamily) -> Bool {
        switch f {
        case .ipv4: return supportsIPv4
        case .ipv6: return supportsIPv6
        case .other: return true
        }
    }
}

/// Process-wide current path, written by the path monitor's queue and read when a connection is opened.
public final class NetworkPath: @unchecked Sendable {
    public static let shared = NetworkPath()
    private let lock = NSLock()
    private var state = NetworkPathState()
    public var current: NetworkPathState { lock.withLock { state } }
    /// Records the path's families; `changed` starts a new generation (the monitor saw a different path).
    public func update(supportsIPv4: Bool, supportsIPv6: Bool, changed: Bool) {
        lock.withLock {
            state.supportsIPv4 = supportsIPv4; state.supportsIPv6 = supportsIPv6
            if changed { state.generation &+= 1 }
        }
    }
}

enum AddressFamily: Sendable, Equatable {
    case ipv4, ipv6, other
    /// Addresses in a profile are literals; anything that is neither (never expected) is left in place and never judged unroutable.
    init(literal s: String) {
        if IPv6Address(s) != nil { self = .ipv6 } else if IPv4Address(s) != nil { self = .ipv4 } else { self = .other }
    }
    var label: String {
        switch self {
        case .ipv4: return "IPv4"
        case .ipv6: return "IPv6"
        case .other: return "address"
        }
    }
}

/// The order in which one resolver's address literals are tried (P3-03) and what each try did (P3-06).
///
/// RFC 8305 §4: the families are interleaved, one address at a time (First Address Family Count 1), so a family that hangs (a broken
/// CLAT or NAT64, a VPN without IPv6) costs one 250 ms stagger, not one per address. It is not a blind IPv6-first order:
/// - the first family is one the path can route (`NWPath`); with both routable, IPv6 first (RFC 8305 §4, RFC 6724);
/// - a family the path cannot route is tried after every routable address rather than skipped, because an IPv4 literal may still be
///   reachable through the system's own NAT64 handling on an IPv6-only network (unverified: the hotspot session checks it);
/// - within the current path generation only, the address that last connected goes first and addresses that failed go last. That
///   memory belongs to this client and is dropped when the path changes, so nothing learned on one network or interface is used on
///   another.
/// Only the order and timing change: the same literals, ports, certificates, routing permits and deadlines are used.
final class AddressPlanner: @unchecked Sendable {
    let addresses: [String]
    let families: [AddressFamily]
    private let lock = NSLock()
    private var generation: UInt64?
    private var winner: Int?
    private var failed: Set<Int> = []
    /// Raised by `forget()`: a race that began before it teaches nothing to the memory after it.
    private var epoch = 0
    private var last: [AddressAttempt]?

    init(_ addresses: [String]) {
        self.addresses = addresses
        families = addresses.map(AddressFamily.init(literal:))
    }

    /// One attempt as the race sees it.
    struct Attempt: Sendable {
        let index: Int
        let address: String
        /// The path cannot route this address's family: a transport that would otherwise wait (QUIC treats `.waiting` as transient)
        /// gives up at once instead (P3-10).
        let pathLacksFamily: Bool
    }

    /// Try order for `path`. Memory from another generation is discarded first.
    func order(for path: NetworkPathState) -> [Int] { plan(for: path).order }

    private func plan(for path: NetworkPathState) -> (order: [Int], epoch: Int) {
        lock.withLock {
            if generation != path.generation { generation = path.generation; winner = nil; failed = [] }
            return (Self.order(families: families, path: path, winner: winner, failed: failed), epoch)
        }
    }

    /// The client's connections were retired for a path change (D36-08): nothing it learned applies to the new path. The path
    /// monitor's new generation does this too; this covers a change the client hears of first.
    func forget() { lock.withLock { winner = nil; failed = []; epoch += 1 } }

    static func order(families: [AddressFamily], path: NetworkPathState, winner: Int?, failed: Set<Int>) -> [Int] {
        let v6 = families.indices.filter { families[$0] == .ipv6 }
        let v4 = families.indices.filter { families[$0] == .ipv4 }
        let other = families.indices.filter { families[$0] == .other }
        // The family the path prefers, then the other; RFC 8305 §4 default (IPv6) only when the path routes both or neither.
        let v6First = path.supportsIPv6 || !path.supportsIPv4
        let (a, b) = v6First ? (v6, v4) : (v4, v6)
        let routable = { (i: Int) in path.supports(families[i]) }
        func interleave(_ x: [Int], _ y: [Int]) -> [Int] {
            (0..<max(x.count, y.count)).flatMap { k in (k < x.count ? [x[k]] : []) + (k < y.count ? [y[k]] : []) }
        }
        var all = interleave(a.filter(routable), b.filter(routable)) + other
            + interleave(a.filter { !routable($0) }, b.filter { !routable($0) })
        if !failed.isEmpty { all = all.filter { !failed.contains($0) } + all.filter { failed.contains($0) } }
        if let w = winner, let at = all.firstIndex(of: w), !failed.contains(w) { all.remove(at: at); all.insert(w, at: 0) }
        return all
    }

    /// Races the addresses in the planned order. Every attempt's error is first given its honest cause (`explain`); the outcome of
    /// every address is remembered for this generation and kept for Diagnostics.
    func race<C: Sendable>(stagger: Duration = AddressRace.stagger,
                           attempt: @escaping @Sendable (Attempt) async throws -> C,
                           discard: @escaping @Sendable (C) -> Void) async throws -> (value: C, index: Int) {
        let path = NetworkPath.shared.current
        return try await race(path: path, stagger: stagger, attempt: attempt, discard: discard)
    }

    func race<C: Sendable>(path: NetworkPathState, stagger: Duration = AddressRace.stagger,
                           attempt: @escaping @Sendable (Attempt) async throws -> C,
                           discard: @escaping @Sendable (C) -> Void) async throws -> (value: C, index: Int) {
        let (order, epoch) = plan(for: path)
        let addresses = self.addresses, families = self.families
        let verdict = RaceVerdict()
        do {
            return try await AddressRace.first(order: order, stagger: stagger, attempt: { i in
                let lacks = !path.supports(families[i])
                do { return try await attempt(Attempt(index: i, address: addresses[i], pathLacksFamily: lacks)) }
                catch { throw Self.explain(error, family: families[i], pathLacksFamily: lacks) }
            }, discard: discard, outcomes: { [weak self] list in
                verdict.error = Self.overallError(list)
                self?.record(list, generation: path.generation, epoch: epoch)
            })
        } catch {
            if error is CancellationError { throw error }
            throw verdict.error ?? error
        }
    }

    /// When every address failed: "no route for this family" only if that is true of all of them (then retrying cannot help on this
    /// path); otherwise the last failure on an address the path can route, which says more about the resolver.
    static func overallError(_ list: [AddressRace.Outcome]) -> Error? {
        let failures: [Error] = list.compactMap { if case .failed(let e) = $0.result { return e }; return nil }
        guard !failures.isEmpty, !list.contains(where: { if case .connected = $0.result { return true }; return false }) else { return nil }
        return failures.last { !Self.isUnroutable($0) } ?? failures.last
    }

    static func isUnroutable(_ e: Error) -> Bool { if case .familyUnroutable = e as? DNSProxyError { return true }; return false }

    private final class RaceVerdict: @unchecked Sendable {
        private let lock = NSLock(); private var e: Error?
        var error: Error? { get { lock.withLock { e } } set { lock.withLock { e = newValue } } }
    }

    /// A failure on an address whose family the path cannot route is reported as that, not as a generic network error or a QUIC
    /// handshake that never completed (P3-10: an honest cause).
    static func explain(_ error: Error, family: AddressFamily, pathLacksFamily: Bool) -> Error {
        guard pathLacksFamily, family != .other else { return error }
        // A timeout or an unfinished handshake is left as it is: with the system's NAT64 handling the address may have been reached.
        if let n = error as? NWError, case .posix(let c) = n, [.ENETUNREACH, .EHOSTUNREACH, .ENETDOWN, .EHOSTDOWN, .EADDRNOTAVAIL].contains(c) {
            return DNSProxyError.familyUnroutable(ipv6: family == .ipv6)
        }
        return error
    }

    private func record(_ list: [AddressRace.Outcome], generation g: UInt64, epoch e: Int) {
        let attempts = list.map { o in AddressAttempt(o, family: families[o.index], position: position(of: o.index)) }
        lock.withLock {
            last = attempts
            guard generation == g, epoch == e else { return }       // the path changed while this ran: nothing is learned for the new one
            for o in list {
                switch o.result {
                case .connected: winner = o.index; failed.remove(o.index)
                case .failed(let e):
                    if e is CancellationError || (e as? DNSProxyError) == .routeChanged || (e as? DNSProxyError) == .closed { continue }
                    failed.insert(o.index)
                    if winner == o.index { winner = nil }
                case .cancelled, .notTried: break
                }
            }
        }
    }

    /// 1-based position of an address within its family, as the profile lists them ("IPv6 #2"): never the literal itself.
    private func position(of i: Int) -> Int { families[..<i].filter { $0 == families[i] }.count + 1 }

    /// The most recent race's outcomes, for Diagnostics.
    var lastAttempts: [AddressAttempt]? { lock.withLock { last } }
    /// For tests: the remembered winner and failures of the current generation.
    func memoryForTesting() -> (winner: Int?, failed: Set<Int>) { lock.withLock { (winner, failed) } }
}

/// One address's result in the most recent connection race (P3-06). Carries the family and its position in the profile, never the
/// address: Diagnostics may be shared, and forwarders for private domains use the same clients.
public struct AddressAttempt: Sendable, Equatable, Codable {
    public var family: String
    public var position: Int
    /// "connected", "cancelled" (another address won first), "not tried", or the failure cause (`FailureCause.classify`).
    public var outcome: String
    public var elapsedMs: Int?
    public init(family: String, position: Int, outcome: String, elapsedMs: Int?) {
        self.family = family; self.position = position; self.outcome = outcome; self.elapsedMs = elapsedMs
    }
    init(_ o: AddressRace.Outcome, family: AddressFamily, position: Int) {
        self.family = family.label; self.position = position
        switch o.result {
        case .connected: outcome = "connected"
        case .failed(let e): outcome = FailureCause.classify(e)
        case .cancelled: outcome = "cancelled"
        case .notTried: outcome = "not tried"
        }
        elapsedMs = o.elapsed.map { Int($0 / .milliseconds(1)) }
    }
    /// "IPv6 #1 connected in 41 ms".
    public var summary: String {
        let what = "\(family) #\(position)"
        switch outcome {
        case "connected": return "\(what) connected" + (elapsedMs.map { " in \($0) ms" } ?? "")
        case "cancelled": return "\(what) stopped (another address connected first)"
        case "not tried": return "\(what) not needed"
        default: return "\(what) failed: \(outcome)" + (elapsedMs.map { " after \($0) ms" } ?? "")
        }
    }
}

/// Whether the system has a route to an address literal right now, without sending anything (P3-10).
///
/// A connected UDP `NWConnection` becomes ready as soon as a route exists, including routes that macOS provides itself (its CLAT
/// interface, or its own handling of IPv4 literals on NAT64 networks, if that applies), and reports `.waiting` when none does;
/// connecting a UDP socket sends no packet. Measured on macOS 27.2: ready in about 1.5 ms with a route; `.waiting` with ENETDOWN and
/// an unsatisfied path within 1 ms without one. Used only for QUIC, whose connection group reports no state before it is ready, and
/// only for an address whose family the path says it cannot route.
///
/// Only explicit evidence rejects an address (see `Evidence`): a check that merely runs out of time, an unusual error, or a state that
/// changes during the check lets the QUIC handshake go ahead exactly as it did before this check existed.
enum RouteProbe {
    enum Result: Sendable, Equatable { case routable, unroutable, unknown }

    /// The no-route errors: the system has no interface or route for this destination.
    static let noRouteErrors: Set<POSIXErrorCode> = [.ENETUNREACH, .EHOSTUNREACH, .ENETDOWN, .EADDRNOTAVAIL]

    /// What one check has seen so far. `.unroutable` needs a no-route error together with the connection's own path unsatisfied,
    /// still standing when the bound ends (or a failure with a no-route error); a later `.preparing` or a satisfied path clears it.
    struct Evidence: Sendable, Equatable {
        enum Event: Sendable, Equatable {
            case ready
            case failed(POSIXErrorCode?)
            case waiting(POSIXErrorCode?, pathSatisfied: Bool)
            case other                                       // setup, preparing
        }
        private(set) var noRoute = false
        /// A decision before the bound, or nil to keep watching.
        mutating func observe(_ e: Event) -> Result? {
            switch e {
            case .ready: return .routable
            case .failed(let c): return c.map { RouteProbe.noRouteErrors.contains($0) } == true ? .unroutable : .unknown
            case .waiting(let c, let satisfied): noRoute = !satisfied && c.map { RouteProbe.noRouteErrors.contains($0) } == true; return nil
            case .other: noRoute = false; return nil
            }
        }
        /// The decision when the bound ends: a timeout alone is never evidence.
        var atBound: Result { noRoute ? .unroutable : .unknown }
    }

    /// Checks running now (each holds one `NWConnection` until it reports `.cancelled`), for tests of cleanup.
    static var liveForTesting: Int { live.withLock { $0 } }
    private static let live = LockedCounter()

    static func udp(to host: String, port: UInt16, within: Duration, parameters: NWParameters = .udp) async -> Result {
        let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port) ?? 853, using: parameters)
        let q = DispatchQueue(label: "dnsresolver.routeprobe")
        let box = ProbeBox()
        live.add(1)
        let r: Result = await withTaskCancellationHandler {
            await withCheckedContinuation { (k: CheckedContinuation<Result, Never>) in
                box.set(k)
                c.stateUpdateHandler = { s in      // on `q`: the evidence is only touched there
                    let event: Evidence.Event
                    switch s {
                    case .ready: event = .ready
                    case .failed(let e): event = .failed(Self.posix(e))
                    case .waiting(let e): event = .waiting(Self.posix(e), pathSatisfied: c.currentPath?.status == .satisfied)
                    case .cancelled: live.add(-1); box.finish(.unknown); return
                    default: event = .other
                    }
                    if let d = box.evidence.observe(event) { box.finish(d) }
                }
                c.start(queue: q)
                q.asyncAfter(deadline: .now() + .nanoseconds(Int(within / .nanoseconds(1)))) { box.finish(box.evidence.atBound) }
            }
        } onCancel: { box.finish(.unknown) }
        c.cancel()
        return r
    }

    private static func posix(_ e: NWError) -> POSIXErrorCode? { if case .posix(let c) = e { return c }; return nil }

    private final class ProbeBox: @unchecked Sendable {
        private let lock = NSLock()
        private var k: CheckedContinuation<Result, Never>?
        private var done: Result?
        var evidence = Evidence()                    // touched only on the check's queue
        func set(_ c: CheckedContinuation<Result, Never>) {
            let early: Result? = lock.withLock { if let d = done { return d }; k = c; return nil }
            if let early { c.resume(returning: early) }
        }
        func finish(_ r: Result) {
            let c: CheckedContinuation<Result, Never>? = lock.withLock { guard done == nil else { return nil }; done = r; let c = k; k = nil; return c }
            c?.resume(returning: r)
        }
    }

    final class LockedCounter: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        func add(_ d: Int) { lock.withLock { n += d } }
        func withLock<T>(_ f: (Int) -> T) -> T { lock.withLock { f(n) } }
    }
}

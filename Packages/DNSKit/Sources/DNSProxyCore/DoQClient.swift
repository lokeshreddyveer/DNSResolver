import DNSCore
import Foundation
import Network

/// One long-lived QUIC connection to a resolver, shared by many streams, closed after a period of silence.
/// Used by DoQ and DoH3: the connection is the expensive part, a stream per query is nearly free.
/// Carries a ready QUIC connection group out of an address race, with when its handshake began.
/// One lookup's wait for a shared connection attempt: whichever comes first, the attempt's result or the lookup's cancellation.
final class JoinWait: @unchecked Sendable {
    private let lock = NSLock()
    private var k: CheckedContinuation<NWConnectionGroup, Error>?
    private var done: Result<NWConnectionGroup, Error>?
    func set(_ c: CheckedContinuation<NWConnectionGroup, Error>) {
        let early: Result<NWConnectionGroup, Error>? = lock.withLock { if let d = done { return d }; k = c; return nil }
        if let early { c.resume(with: early) }
    }
    func finish(_ r: Result<NWConnectionGroup, Error>) {
        let c: CheckedContinuation<NWConnectionGroup, Error>? = lock.withLock { guard done == nil else { return nil }; done = r; let c = k; k = nil; return c }
        c?.resume(with: r)
    }
}

struct GroupBox: @unchecked Sendable { let group: NWConnectionGroup; let started: ContinuousClock.Instant }

actor QUICSession {
    private let alpn: String
    private let addresses: [String]
    private let port: UInt16
    private let serverName: String
    private let onReady: (@Sendable (NWConnectionGroup) async throws -> Void)?
    /// Test builds only (see `makeGroup`): production callers never pass anchors.
    private let anchorsForTesting: [SecCertificate]?
    /// Tests only: a fixed network path, and a route check in place of `RouteProbe.udp` (nil: the real ones).
    private let pathForTesting: NetworkPathState?
    private let routeCheckForTesting: (@Sendable (String, UInt16) async -> RouteProbe.Result)?
    private var group: NWConnectionGroup?
    /// P3-03: address order (families interleaved by what the path routes; the last winner of this path first).
    let planner: AddressPlanner
    /// P3-08: how long a handshake may take on this resolver's route, inside the lookup's deadline.
    let connectLimit = ConnectLimit()
    private var lastUse = ContinuousClock.now
    private var idleTask: Task<Void, Never>?
    private let idleClose: Duration

    init(alpn: String, addresses: [String], port: UInt16, serverName: String, idleClose: Duration = .seconds(30),
         maxConcurrentStreams: Int = QUICSession.defaultMaxConcurrentStreams,
         onReady: (@Sendable (NWConnectionGroup) async throws -> Void)? = nil, anchorsForTesting: [SecCertificate]? = nil,
         pathForTesting: NetworkPathState? = nil, routeCheckForTesting: (@Sendable (String, UInt16) async -> RouteProbe.Result)? = nil) {
        self.pathForTesting = pathForTesting; self.routeCheckForTesting = routeCheckForTesting
        self.alpn = alpn; self.addresses = addresses; self.port = port; self.serverName = serverName
        planner = AddressPlanner(addresses)
        self.idleClose = idleClose; self.onReady = onReady; self.anchorsForTesting = anchorsForTesting
        pacer = PacerRegistry.shared.pacer(transport: alpn, serverName: serverName, port: port)
        streamGate = AsyncGate(limit: max(1, maxConcurrentStreams), maxWaiting: 1024)
    }

    /// Terminal: once closed, a session never opens another connection, and a handshake that was still running when it closed is
    /// cancelled and its group discarded rather than installed.
    private var closed = false
    func close() {
        closed = true
        idleTask?.cancel(); idleTask = nil
        connecting?.cancel(); connecting = nil
        group?.cancel(); group = nil
    }
    var isClosed: Bool { closed }
    /// Connection attempts started over this session's life (for tests of close-during-handshake).
    private(set) var groupsCreated = 0

    /// D36-08: the network path changed; the current connection was opened on the old route. New queries open a fresh one, queries in
    /// flight finish (the old one is closed shortly afterwards), and earlier connect failures do not delay the reconnect.
    func networkPathChanged() {
        routeRetiredAt = .now
        planner.forget(); connectLimit.forget()
        if let g = group {
            retiredGroups.removeAll { $0.group == nil }; retiredGroups.append(WeakGroup(group: g))
            invalidate(g)                                  // in-flight streams stop now and retry on the current route
        }
        backoff.succeeded()
    }
    /// D36-08: when the network path last changed, and connections dropped for that reason (their failures are not the resolver's).
    private var routeRetiredAt: ContinuousClock.Instant?
    /// Stabilization P3-A03: held weakly and pruned on each insert, so the list stays as short as the retired connections still
    /// alive (their in-flight streams), and a new connection can never match a released one's reused address.
    private struct WeakGroup { weak var group: NWConnectionGroup? }
    private var retiredGroups: [WeakGroup] = []
    func wasRetiredForRoute(_ g: NWConnectionGroup) -> Bool { retiredGroups.contains { $0.group === g } }
    /// Retired connections remembered, and how many of them are still alive (for tests).
    var retiredForTesting: (stored: Int, alive: Int) { (retiredGroups.count, retiredGroups.filter { $0.group != nil }.count) }

    /// Drops a connection so the next call reconnects. With `endingStreams` (the route changed, or the connection broke the
    /// protocol) its in-flight DoQ streams end now, cancelled with DOQ_REQUEST_CANCELLED, so their queries retry at once on the
    /// current connection instead of waiting out their time limit: cancelling the group alone does not end a stream that is
    /// waiting for data (P3-11 testing). Without it (one query failed) the other streams are left to finish or fail on their own.
    func invalidate(_ g: NWConnectionGroup, endingStreams: Bool = true) {
        guard group === g else { return }
        g.cancel(); group = nil
        if endingStreams { QUICStreams.shared.cancelAll(on: g) }
    }

    /// The peer asked to stop receiving new requests on this connection (HTTP/3 GOAWAY): new queries open a fresh one, queries
    /// already in flight finish, and the old connection is closed shortly afterwards.
    func retire(_ g: NWConnectionGroup) {
        guard group === g else { return }
        group = nil
        Task { try? await Task.sleep(for: .seconds(10)); g.cancel() }
    }

    /// When `answered` last answered. Both describe the current connection only (stabilization P3-A03): an answer that arrives on a
    /// retired or replaced connection changes neither, so it cannot keep a new connection after a timeout or turn off its recovery.
    private var lastSuccess: ContinuousClock.Instant = .now - .seconds(3600)
    /// The connection that has answered at least one query (P3-11: only streams sent before a connection's first answer are eligible
    /// for stream recovery). Held weakly: a replaced connection never matches, nor does a new one at a released one's address.
    private weak var answered: NWConnectionGroup?
    func noteSuccess(on g: NWConnectionGroup) {
        guard group === g else { return }
        lastSuccess = .now; answered = g
    }
    func hasAnswered(on g: NWConnectionGroup) -> Bool { answered === g }

    /// One silent stream must not tear down a connection that is serving other queries: after a timeout the connection is kept
    /// while it is ready and an answer has proved it alive in the last 8 s (with stream recovery on, that answer is often the
    /// recovery stream's own, on this connection: P3-11). Without that evidence a silent stream may mean a connection that is gone
    /// without a CONNECTION_CLOSE, so it is dropped and the retry opens a fresh one. Any other failure drops it too. A completed
    /// handshake is not counted as evidence: P3-11 testing showed that it kept a vanished connection for a second 5 s stream limit.
    /// The other streams in flight are not ended here: one query's failure must not cut short the others.
    func invalidate(_ g: NWConnectionGroup, after error: Error) {
        if (error as? DNSProxyError) == .timeout, group === g, answered === g, case .ready = g.state,
           ContinuousClock.now - lastSuccess < .seconds(8) { return }
        if case .doqExcessiveLoad(let connection)? = error as? DNSProxyError {
            // P3-09: a stream refused for load leaves a working connection (reconnecting would add load); a connection closed for
            // load makes the next one wait (the existing reconnect backoff). The pacer has already been told (AttemptLoop).
            if !connection, group === g, case .ready = g.state { return }
            if connection { backoff.failed() }
        }
        invalidate(g, endingStreams: false)
    }

    private var connecting: Task<NWConnectionGroup, Error>?
    /// Which connection attempt `connecting` is, and how many lookups wait on it. When every waiting lookup has been cancelled the
    /// attempt is cancelled too (its route check, handshake and sockets stop), instead of running on to its connect limit.
    private var connectGeneration = 0
    private var connectWaiters = 0
    /// Lookups waiting on the current connection attempt (for tests: never below zero, zero once none waits).
    var connectWaitersForTesting: Int { connectWaiters }

    /// RFC 9000 §4.6: a client must stay within the peer's MAX_STREAMS. Resolvers advertise different limits (Control D's DoQ
    /// endpoint fails streams beyond roughly 64 at once, Quad9's accepts more than 120), so concurrent streams per connection
    /// are capped here and the rest wait their turn. Without the cap one refused stream used to tear down the shared connection
    /// and fail every query in flight on it.
    /// A conservative default, not a provider limit: the pacer (not this cap) is what adapts to a resolver that sheds load.
    static let defaultMaxConcurrentStreams = 32
    let streamGate: AsyncGate

    /// Runs `body` (one query's stream) once a stream slot is free; the slot is always released.
    nonisolated func withStream<T: Sendable>(_ body: @Sendable () async throws -> T) async throws -> T {
        let budget = ContinuousClock.now + pacer.maxWait          // D36-05: stream slot and pacing turn share one pre-send budget
        try await streamGate.admit(by: budget)
        do {
            try await pacer.acquire(notAfter: budget)      // paced at the actual send: after the stream slot is held, not while queueing for it
            try SendPermit.check()                         // B46-01; checked again right before the bytes are written, once the stream is ready
            let v = try await body(); await streamGate.leave(); return v
        } catch { await streamGate.leave(); throw error }
    }

    let pacer: AdaptivePacer
    let telemetry = TransportTelemetry()
    private var backoff = ConnectBackoff()

    /// One query's whole life on this session, shared by DoQ and DoH3: wait for its pacing turn, use the shared connection and a
    /// stream slot, and on a connection-level failure retry on a fresh connection after a growing, jittered pause. A closure that
    /// looks like load shedding also slows the pacer, so the retries (and everything queued behind them) do not meet the same
    /// limit again. Tries are bounded; there is no protocol fallback.
    func perform<T: Sendable>(attempts: Int, query: Data? = nil, _ body: @escaping @Sendable (NWConnectionGroup) async throws -> T) async throws -> T {
        try await AttemptLoop.run(attempts: attempts, pacer: pacer, telemetry: telemetry, query: query,
            retiredForRoute: { g in await self.wasRetiredForRoute(g) },
            connect: { try await self.connection() },
            use: { g in
                let v = try await self.withStream { try await body(g) }
                await self.noteSuccess(on: g)
                return v
            },
            discard: { g, error in await self.invalidate(g, after: error) })    // stale or broken connection: the next try opens a fresh one
    }

    func transportSnapshot() async -> TransportTelemetry.Snapshot {
        var s = telemetry.snapshot(pacer: await pacer.snapshot()); s.lastConnection = planner.lastAttempts; return s
    }

    func connection() async throws -> NWConnectionGroup {
        guard !closed else { throw DNSProxyError.closed }
        lastUse = .now
        armIdle()
        if let g = group, case .ready = g.state { return g }
        // Concurrent callers on a cold start share one handshake instead of each opening (and leaking) a connection.
        if let t = connecting { return try await join(t, generation: connectGeneration) }
        guard !closed else { throw DNSProxyError.closed }
        try backoff.check()                        // repeated handshake failures: fail fast for a growing, capped pause
        // Stabilization P3-A04: the count starts at zero with each attempt and only that attempt's waiters change it (a waiter of an
        // earlier attempt leaves without touching it), so it never goes below zero and the last waiter to leave cancels the attempt.
        connectGeneration += 1; connectWaiters = 0
        let gen = connectGeneration
        // The attempt's own bookkeeping runs in the attempt (isolated to this session), so it does not depend on which waiter stays.
        let t = Task { () async throws -> NWConnectionGroup in
            defer { if self.connectGeneration == gen { self.connecting = nil } }
            do { let g = try await self.openGroup(); self.backoff.succeeded(); return g } catch {
                // A route change, or an attempt abandoned by every lookup, is not a failed connect.
                if !self.closed, (error as? DNSProxyError) != .routeChanged, !(error is CancellationError) { self.backoff.failed(for: error) }
                throw error
            }
        }
        connecting = t
        return try await join(t, generation: gen)
    }

    /// Waits for a shared connection attempt, but returns at once if this lookup is cancelled; the last waiter to leave that way
    /// cancels the attempt.
    private func join(_ t: Task<NWConnectionGroup, Error>, generation gen: Int) async throws -> NWConnectionGroup {
        connectWaiters += 1
        let wait = JoinWait()
        do {
            let g = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (k: CheckedContinuation<NWConnectionGroup, Error>) in
                    wait.set(k)
                    Task { do { wait.finish(.success(try await t.value)) } catch { wait.finish(.failure(error)) } }
                }
            } onCancel: { wait.finish(.failure(CancellationError())) }
            if connectGeneration == gen { connectWaiters -= 1 }
            return g
        } catch {
            if connectGeneration == gen {
                connectWaiters -= 1
                if error is CancellationError, connectWaiters == 0, connecting != nil { connecting?.cancel() }
            }
            throw error
        }
    }

    private func noteGroupCreated() { groupsCreated += 1 }

    private func openGroup() async throws -> NWConnectionGroup {
        group?.cancel(); group = nil
        guard !addresses.isEmpty else { throw DNSProxyError.noAddresses }
        guard !closed else { throw DNSProxyError.closed }
        let alpn = self.alpn, port = self.port, serverName = self.serverName, onReady = self.onReady
        let anchors = self.anchorsForTesting, routeCheck = self.routeCheckForTesting
        let limit = connectLimit.limit()
        let isH3 = alpn == "h3"
        let won: (value: GroupBox, index: Int)
        do {
            // Raced across the addresses (RFC 8305 style); each handshake records when it began, for the path-change check below.
            won = try await planner.race(path: pathForTesting ?? NetworkPath.shared.current, attempt: { [weak self] a in
                guard let self else { throw DNSProxyError.closed }
                let started = ContinuousClock.now
                // P3-10: a QUIC connection group reports no state until it is ready, so an address whose family the path cannot route
                // would wait out the 4 s limit. Only for such an address, a route check first (no packet is sent) gives it up at once.
                if a.pathLacksFamily {
                    let route: RouteProbe.Result
                    if let routeCheck { route = await routeCheck(a.address, port) }
                    else { route = await RouteProbe.udp(to: a.address, port: port, within: AddressRace.stagger) }
                    if route == .unroutable { throw DNSProxyError.familyUnroutable(ipv6: a.address.contains(":")) }
                }
                let g = Self.makeGroup(alpn: alpn, address: a.address, port: port, serverName: serverName, anchorsForTesting: anchors)
                await self.noteGroupCreated()
                do {
                    try await withTaskCancellationHandler {
                        try await withTimeout(limit) { try await Self.waitReady(g, h3: isH3,
                            onGoaway: { [weak self] in Task { await self?.retire(g) } },
                            onFault: { [weak self] _ in Task { await self?.invalidate(g) } }) }
                        if let onReady { try await withTimeout(.seconds(3)) { try await onReady(g) } }
                    } onCancel: { g.cancel() }
                    return GroupBox(group: g, started: started)
                } catch {
                    g.cancel()
                    throw (error as? DNSProxyError) == .timeout ? DNSProxyError.handshakeIncomplete : error
                }
            }, discard: { $0.group.cancel() })
        } catch {
            if closed { throw DNSProxyError.closed }                        // never report anything else once closed
            if (error as? DNSProxyError) == .handshakeIncomplete { connectLimit.noteTimedOut(after: limit) }
            throw error
        }
        connectLimit.noteConnected(after: ContinuousClock.now - won.value.started)
        let g = won.value.group
        guard !closed else { g.cancel(); throw DNSProxyError.closed }      // closed while the handshake ran: do not install it
        // The network path changed while the handshake ran: it belongs to the old route and is not installed (D36-08).
        if let r = routeRetiredAt, won.value.started <= r { g.cancel(); throw DNSProxyError.routeChanged }
        group = g; telemetry.opened()
        return g
    }

    private func armIdle() {
        guard idleTask == nil else { return }
        let wait = idleClose
        idleTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: wait)
                guard let self else { return }
                if await self.expireIfIdle() { return }
            }
        }
    }

    private func expireIfIdle() -> Bool {
        if ContinuousClock.now - lastUse >= idleClose { group?.cancel(); group = nil; idleTask = nil; return true }
        return false
    }

    static func makeGroup(alpn: String, address: String, port: UInt16, serverName: String,
                          anchorsForTesting: [SecCertificate]? = nil) -> NWConnectionGroup {
        let quic = NWProtocolQUIC.Options(alpn: [alpn])
        quic.direction = .bidirectional
        quic.idleTimeout = 60_000
        quic.initialMaxStreamsBidirectional = 100
        quic.initialMaxStreamsUnidirectional = 8
        sec_protocol_options_set_tls_server_name(quic.securityProtocolOptions, serverName)
        TLSPolicy.applyQUIC(quic.securityProtocolOptions)
        #if DEBUG
        // Test builds only: validate against the given anchors instead of the system's, still as a full TLS server check for
        // `serverName` (chain, validity, name). Not compiled into a release build; production callers never pass anchors.
        if let anchors = anchorsForTesting {
            sec_protocol_options_set_verify_block(quic.securityProtocolOptions, { _, trustRef, complete in
                let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
                SecTrustSetAnchorCertificates(trust, anchors as CFArray)
                SecTrustSetAnchorCertificatesOnly(trust, true)
                SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
                var err: CFError?
                complete(SecTrustEvaluateWithError(trust, &err))
            }, DispatchQueue(label: "quic.test.verify"))
        }
        #endif
        let endpoint = NWEndpoint.hostPort(host: NetIO.endpointHost(address), port: NWEndpoint.Port(rawValue: port) ?? 853)
        return NWConnectionGroup(with: NWMultiplexGroup(to: endpoint), using: NWParameters(quic: quic))
    }

    static func waitReady(_ g: NWConnectionGroup, h3: Bool = false, onGoaway: @escaping @Sendable () -> Void = {},
                          onFault: @escaping @Sendable (H3.PeerStream.Fault) -> Void = { _ in }) async throws {
        // The continuation must also end when the surrounding timeout cancels this task, otherwise a resolver that never
        // answers would hang the caller forever.
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                let once = Once(c)
                g.newConnectionHandler = { conn in   // peer-initiated streams
                    conn.start(queue: DispatchQueue(label: "dnsresolver.quic.peer"))
                    // HTTP/3: the control and QPACK streams are checked (RFC 9114 §6.2); DoQ servers open no streams, so those drain.
                    if h3 { H3.monitor(conn, onGoaway: onGoaway, onFault: onFault) } else { Self.drain(conn) }
                }
                g.stateUpdateHandler = { state in
                    switch state {
                    case .ready: once.resume(())
                    case .failed(let e): once.fail(e)
                    case .cancelled: once.fail(DNSProxyError.closed)
                    default: break   // .waiting is transient for QUIC (a 10 ms "Network is down" precedes .ready); the caller's timeout bounds it
                    }
                }
                g.start(queue: DispatchQueue(label: "dnsresolver.quic"))
            }
        } onCancel: { g.cancel() }
    }

    private static func drain(_ c: NWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, complete, e in
            if e != nil || complete { c.cancel() } else { drain(c) }
        }
    }
}

/// DNS over QUIC (RFC 9250). One QUIC connection, one bidirectional stream per query.
/// The DNS Message ID is zero on the wire (RFC 9250 §4.2.1) and restored on the reply.
public actor DoQClient: DNSUpstream {
    private let session: QUICSession
    private let recovery: StreamRecovery
    /// RFC 9250 §4.2.1: the message ID on the wire MUST be 0.
    public nonisolated var zeroesMessageID: Bool { true }
    /// RFC 9250 §4.3, §4.3.1: the error code a DoQ client uses when it cancels a request (STOP_SENDING, RESET_STREAM).
    static let requestCancelled: UInt64 = 0x3
    /// P3-11: the stream recovery every DoQ client uses unless a test or bench chooses another (`StreamRecoveryMode`).
    static let defaultRecovery: StreamRecoveryMode = .sequential

    public init(config: DNSProxyConfiguration, idleClose: Duration = .seconds(30)) {
        self.init(config: config, idleClose: idleClose, recovery: Self.defaultRecovery, anchorsForTesting: nil)
    }

    init(config: DNSProxyConfiguration, idleClose: Duration = .seconds(30), recovery: StreamRecoveryMode,
         anchorsForTesting: [SecCertificate]? = nil, pathForTesting: NetworkPathState? = nil,
         routeCheckForTesting: (@Sendable (String, UInt16) async -> RouteProbe.Result)? = nil) {
        session = QUICSession(alpn: "doq", addresses: config.addresses, port: config.port, serverName: config.serverName, idleClose: idleClose,
                              anchorsForTesting: anchorsForTesting, pathForTesting: pathForTesting, routeCheckForTesting: routeCheckForTesting)
        self.recovery = StreamRecovery(mode: recovery)
    }

    /// P3-03: the session's address planner, for tests.
    nonisolated var plannerForTesting: AddressPlanner { session.planner }
    /// P3-08: the session's connect limit, for tests.
    nonisolated var connectLimitForTesting: ConnectLimit { session.connectLimit }
    /// Stabilization P3-A03, P3-A04: the session, for tests of its connection bookkeeping.
    nonisolated var sessionForTesting: QUICSession { session }

    /// P3-11 counters, for tests and benchmarks.
    func recoveryStats() async -> StreamRecovery.Stats { await recovery.stats }

    public func close() async { await session.close() }
    public func networkPathChanged() async { await session.networkPathChanged() }

    public func query(_ message: Data) async throws -> Data {
        guard message.count >= 12, message.count <= 65_535 else { throw DNSProxyError.badResponse }
        // Phase 5 Batch D: RFC 9250 §5.4 requires padding on DoQ; every ordinary query is padded (RFC 8467 §4.1) before it is sent.
        let (padded, plan) = QueryPadding.pad(message)
        return try QueryPadding.restore(try await exchangeQuery(padded), plan)
    }

    private func exchangeQuery(_ message: Data) async throws -> Data {
        // Up to three tries: the first on the shared connection, then reconnects with a short, growing pause so a server that just
        // dropped the connection is not hit by every in-flight query reconnecting at the same instant (RFC 9520 §3.2 backoff).
        let session = self.session, recovery = self.recovery, budget = RecoveryBudget()
        return try await session.perform(attempts: 3, query: message) { g in
            try await Self.exchangeRecovering(g, message, session: session, recovery: recovery, budget: budget)
        }
    }

    /// One try of a query on connection `g`, with the P3-11 stream recovery when it applies (see `StreamRecoveryMode`). Only this
    /// connection is used: a connection-level failure still ends the try, and the session's retry decides what happens next.
    static func exchangeRecovering(_ g: NWConnectionGroup, _ message: Data, session: QUICSession, recovery: StreamRecovery,
                                   budget: RecoveryBudget) async throws -> Data {
        let limit: Duration = .seconds(5)
        guard recovery.mode != .off else { return try await exchange(g, message, limit: limit) }
        let start = ContinuousClock.now
        // Decided when the stream is sent: only a stream sent before this connection has answered anything can be recovered, and
        // only while the query still has its one extra stream (a later try gets the full limit, as without recovery).
        // Stabilization P3-A05: the full eligibility check parses the message, so it runs last, only for a stream that could be recovered.
        guard budget.available, !(await session.hasAnswered(on: g)), StreamRecovery.eligible(message) else {
            let r = try await exchange(g, message, limit: limit)
            await recovery.noteAnswer(after: ContinuousClock.now - start)
            return r
        }
        await recovery.noteEligible()
        do {
            let r = try await exchange(g, message, limit: await recovery.stallAfter())
            await recovery.noteAnswer(after: ContinuousClock.now - start)
            return r
        } catch let e as DNSProxyError where e == .timeout {
            // The silent stream has been cancelled with DOQ_REQUEST_CANCELLED. Once per query, on the same connection while it is
            // still ready, and only with a pacing turn free now; otherwise the timeout stands and the session's retry decides. The
            // query's stream slot is reused: the cancelled stream no longer holds it.
            guard case .ready = g.state, budget.take() else { throw e }
            // B46-01: the query's route is checked before anything is spent on a second stream; a withdrawn route ends the query here
            // (the exchange checks again right before its write).
            try SendPermit.check()
            do { try await session.pacer.acquire(notAfter: .now) } catch { await recovery.noteSkipped(); throw e }
            await recovery.noteExtraSent(); session.telemetry.secondStreamSent()
            let again = ContinuousClock.now
            let r = try await exchange(g, message, limit: max(limit - (again - start), .milliseconds(1)))
            await recovery.noteAnswer(after: ContinuousClock.now - again)
            await recovery.noteRecovered(); session.telemetry.answeredBySecondStream()
            return r
        }
    }

    public func transportSnapshot() async -> TransportTelemetry.Snapshot? { await session.transportSnapshot() }

    /// The one response on a DoQ stream (RFC 9250 §4.2, §4.2.1, §4.3.3), or nil while it is still incomplete. A length below a DNS
    /// header, data after the single response, or a non-zero message ID is a protocol error. The caller's own ID is put back.
    static func decodeResponse(_ buf: Data, originalID: Data) throws -> Data? {
        guard buf.count >= 2 else { return nil }
        let n = Int(buf[buf.startIndex]) << 8 | Int(buf[buf.startIndex + 1])
        guard n >= 12 else { throw DNSProxyError.badResponse }
        guard buf.count >= 2 + n else { return nil }
        guard buf.count == 2 + n else { throw DNSProxyError.badResponse }
        guard buf[buf.startIndex + 2] == 0, buf[buf.startIndex + 3] == 0 else { throw DNSProxyError.badResponse }
        var reply = Data(buf[(buf.startIndex + 2)...])
        reply[reply.startIndex] = originalID[originalID.startIndex]; reply[reply.startIndex + 1] = originalID[originalID.startIndex + 1]
        return reply
    }

    /// One response on one DoQ stream, accepted only once the stream has ended with its FIN (RFC 9250 §4.2, §4.3.3). A second
    /// response, extra bytes, a length below a DNS header or a non-zero message ID is a protocol error, and so is the stream ending
    /// before a complete response. An error or reset before the FIN never reaches here: the caller treats it as a failure.
    struct ResponseReader {
        let originalID: Data
        private var buf = Data()
        private var answer: Data?
        init(originalID: Data) { self.originalID = originalID }
        mutating func receive(_ chunk: Data, finished: Bool) throws -> Data? {
            if answer != nil {
                if !chunk.isEmpty { throw DNSProxyError.badResponse }     // RFC 9250 §4.3.3: a second response is a protocol error
                return finished ? answer : nil
            }
            buf.append(chunk)
            if let reply = try DoQClient.decodeResponse(buf, originalID: originalID) {
                if finished { return reply }
                answer = reply; return nil                                // complete, but wait for the FIN
            }
            if finished || buf.count > 65_537 { throw DNSProxyError.badResponse }
            return nil
        }
    }

    /// Marks a stream that is closed before its answer as a cancelled request (RFC 9250 §4.3.1: STOP_SENDING, and RESET_STREAM for
    /// the request side if still open, with DOQ_REQUEST_CANCELLED). A stream that has ended normally is closed without a code.
    static func markCancelled(_ stream: NWConnection) {
        (stream.metadata(definition: NWProtocolQUIC.definition) as? NWProtocolQUIC.Metadata)?.streamApplicationErrorCode = requestCancelled
    }

    /// RFC 9250 §4.3 application error DOQ_EXCESSIVE_LOAD.
    static let excessiveLoad: UInt64 = 0x4

    /// P3-09: the peer's DoQ application error codes, as the stream's QUIC metadata reports them after a failure (checked against an
    /// independent QUIC server: RESET_STREAM sets the stream code, APPLICATION_CLOSE the connection's; a transport CONNECTION_CLOSE
    /// with the same number sets neither, and an unset code reads as UInt64.max).
    static func excessiveLoad(streamCode: UInt64, connectionCode: UInt64) -> DNSProxyError? {
        if connectionCode == excessiveLoad { return .doqExcessiveLoad(connection: true) }
        if streamCode == excessiveLoad { return .doqExcessiveLoad(connection: false) }
        return nil
    }

    private static func streamError(_ e: NWError, _ stream: NWConnection) -> Error {
        guard let m = stream.metadata(definition: NWProtocolQUIC.definition) as? NWProtocolQUIC.Metadata else { return e }
        return excessiveLoad(streamCode: m.streamApplicationErrorCode, connectionCode: m.applicationError.code) ?? e
    }

    static func exchange(_ g: NWConnectionGroup, _ message: Data, limit: Duration = .seconds(5)) async throws -> Data {
        // NWConnection(from:) returns nil when no stream can be opened right now (the peer's stream credit is used up until its
        // MAX_STREAMS arrives, or the group is going away). Credit returns within milliseconds, so wait for it, bounded, before
        // concluding the connection is unusable. Dropping the whole connection here used to fail every query in flight on it.
        var opened: NWConnection?
        for _ in 0..<50 {
            if let s = NWConnection(from: g) { opened = s; break }
            if case .ready = g.state {} else { break }                 // not ready any more: no point waiting
            try await Task.sleep(for: .milliseconds(20))
        }
        guard let stream = opened else { throw DNSProxyError.closed }
        QUICStreams.shared.add(stream, to: g)
        defer { QUICStreams.shared.remove(stream, from: g) }
        let originalID = Data(message.prefix(2))
        let wire: Data = {
            var w = message
            w[w.startIndex] = 0; w[w.startIndex + 1] = 0
            return w
        }()
        let answered = OnceFlag()
        return try await withTimeout(limit) {
            try await withTaskCancellationHandler {
                defer { if !answered.isSet { markCancelled(stream) }; stream.cancel() }
                try await NWReady.ready(stream, failOnWaiting: false)
                try SendPermit.check()                     // B46-01: the stream open may have waited for credit; nothing is written if withdrawn
                try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                    let once = Once(c)
                    stream.send(content: TCPFramer.frame(wire) ?? Data(), contentContext: .finalMessage, isComplete: true,
                                completion: .contentProcessed { e in if let e { once.fail(streamError(e, stream)) } else { once.resume(()) } })
                }
                var reader = ResponseReader(originalID: originalID)
                while true {
                    // RFC 9250 §4.2/§4.3: the server ends the stream with a FIN after its response. Reading to that FIN closes the
                    // stream cleanly; cancelling it first would send STOP_SENDING for every query, which some servers count against
                    // the connection. A reset or error BEFORE the FIN is an abnormal end, however complete the bytes look: it is
                    // never accepted as an answer.
                    let (chunk, done): (Data, Bool) = try await withCheckedThrowingContinuation { c in
                        let once = Once(c)
                        stream.receive(minimumIncompleteLength: 1, maximumLength: 65_537) { d, _, complete, e in
                            if let e { once.fail(streamError(e, stream)) } else { once.resume((d ?? Data(), complete)) }
                        }
                    }
                    if let reply = try reader.receive(chunk, finished: done) { answered.set(); return reply }
                }
            } onCancel: { if !answered.isSet { markCancelled(stream) }; stream.cancel() }
        }
    }
}

/// A one-way flag shared across tasks (a stream delivered its complete answer and FIN, so closing it is not a cancellation).
final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
    func set() { lock.lock(); value = true; lock.unlock() }
}


/// The DoQ streams open on each QUIC connection, so retiring a connection can end them (`QUICSession.invalidate`).
final class QUICStreams: @unchecked Sendable {
    static let shared = QUICStreams()
    private let lock = NSLock()
    private var open: [ObjectIdentifier: [ObjectIdentifier: NWConnection]] = [:]
    func add(_ s: NWConnection, to g: NWConnectionGroup) {
        lock.lock(); open[ObjectIdentifier(g), default: [:]][ObjectIdentifier(s)] = s; lock.unlock()
    }
    func remove(_ s: NWConnection, from g: NWConnectionGroup) {
        lock.lock(); defer { lock.unlock() }
        let k = ObjectIdentifier(g)
        open[k]?[ObjectIdentifier(s)] = nil
        if open[k]?.isEmpty == true { open[k] = nil }
    }
    func cancelAll(on g: NWConnectionGroup) {
        lock.lock(); let streams = open.removeValue(forKey: ObjectIdentifier(g)).map { Array($0.values) } ?? []; lock.unlock()
        for s in streams { DoQClient.markCancelled(s); s.cancel() }
    }
    var openCount: Int { lock.lock(); defer { lock.unlock() }; return open.values.reduce(0) { $0 + $1.count } }
}

import DNSCore
import Foundation
import Network

public enum DNSProxyError: Error, Equatable, Sendable {
    case noAddresses, timeout, closed, badResponse, overloaded
    /// The network path changed while this was in flight, so the connection was retired on purpose (D36-08). Not a resolver
    /// failure and not load shedding; the query is retried on the current route.
    case routeChanged
    /// A QUIC handshake that never completed. Network.framework reports no state while QUIC certificate validation fails, so this is
    /// either a server that did not answer or one whose certificate was refused; nothing was sent to it either way.
    case handshakeIncomplete
    /// No attempt was made: repeated connection failures put the client in a short pause, and this query was turned away by it.
    case reconnectPaused
    /// HTTP 429, or 503, with the resolver's Retry-After (seconds) when it gave one.
    case rateLimited(retryAfter: Double?)
    /// The server answered the HTTP request with a status other than 200 (for example 505: HTTP/1.1 not accepted).
    case httpStatus(Int)
    /// HTTP/2 GOAWAY or RST_STREAM with this RFC 9113 §7 error code (11 = ENHANCE_YOUR_CALM: the peer is shedding load).
    case http2(code: UInt32)
    /// The encrypted-only policy refuses this resolver or transport; nothing was sent.
    case notPermitted(String)
    /// P3-10: the current network path cannot route this address's family (IPv6 when `ipv6`, else IPv4), so the attempt was given up
    /// at once instead of waiting for a deadline.
    case familyUnroutable(ipv6: Bool)
    /// P3-09: a DoQ resolver ended the stream (RESET_STREAM) or the connection (APPLICATION_CLOSE) with DOQ_EXCESSIVE_LOAD (RFC 9250
    /// §4.3, application error 0x4). Read only from the DoQ stream's QUIC application error codes, never from any other error.
    case doqExcessiveLoad(connection: Bool)
}

final class Once<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<T, Error>?
    init(_ c: CheckedContinuation<T, Error>) { cont = c }
    func resume(_ v: T) { take()?.resume(returning: v) }
    func fail(_ e: Error) { take()?.resume(throwing: e) }
    private func take() -> CheckedContinuation<T, Error>? { lock.lock(); defer { lock.unlock() }; let c = cont; cont = nil; return c }
}

/// One TLS connection to a DoT resolver, used for one query at a time.
final class DoTConnection: @unchecked Sendable, PooledConnection {
    var lastUsed = Date()
    let openedAt = ContinuousClock.now
    private let state = NSLock()
    private var cancelledFlag = false
    var isCancelled: Bool { state.withLock { cancelledFlag } }
    /// True while the socket is in step with its requests (a cancel ends it). Read under the lock: an idle connection may be cancelled
    /// from another pool's thread (`IdleConnections`).
    var reusable: Bool { state.withLock { !cancelledFlag } }
    /// Test seam: reply bytes come from here instead of the socket.
    var testSource: (@Sendable () async throws -> Data)?
    /// Test seams: run inside the scheduled exchange just before the route check, and see what would have been written.
    var testWillSend: (@Sendable () -> Void)?
    var testSent: (@Sendable (Data) -> Void)?
    private let conn: NWConnection
    private let queue = DispatchQueue(label: "dnsresolver.dot")

    init(address: String, port: UInt16, serverName: String, connectTimeout: Duration = .seconds(4), anchorsForTesting: [SecCertificate]? = nil) {
        conn = NWConnection(host: NWEndpoint.Host(address), port: NWEndpoint.Port(rawValue: port) ?? 853,
                            using: Self.parameters(serverName: serverName, connectTimeout: connectTimeout, anchorsForTesting: anchorsForTesting))
    }

    /// TLS over TCP to `serverName`, validated against the system's trust; shared by the serial and the pipelined connection.
    static func parameters(serverName: String, connectTimeout: Duration, anchorsForTesting: [SecCertificate]? = nil) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, serverName)
        TLSPolicy.applyTCP(tls.securityProtocolOptions)
        #if DEBUG
        // Test builds only: validate against the given anchors instead of the system's, still as a full TLS server check for
        // `serverName` (chain, validity, name). Not compiled into a release build; production callers never pass anchors.
        if let anchors = anchorsForTesting {
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trustRef, complete in
                let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
                SecTrustSetAnchorCertificates(trust, anchors as CFArray)
                SecTrustSetAnchorCertificatesOnly(trust, true)
                SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
                var err: CFError?
                complete(SecTrustEvaluateWithError(trust, &err))
            }, DispatchQueue(label: "dot.test.verify"))
        }
        #endif
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = ConnectLimit.seconds(connectTimeout)
        return NWParameters(tls: tls, tcp: tcp)
    }

    func start() async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            let once = Once(c)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: once.resume(())
                case .failed(let e), .waiting(let e): once.fail(e)
                case .cancelled: once.fail(DNSProxyError.closed)
                default: break
                }
            }
            conn.start(queue: queue)
        }
    }

    func exchange(_ query: Data) async throws -> Data {
        guard let framed = TCPFramer.frame(query) else { throw DNSProxyError.badResponse }
        try await send(framed)
        if let source = testSource {
            let body = try await source()
            guard body.count >= 12, DNSMessage.id(body) == DNSMessage.id(query) else { throw DNSProxyError.badResponse }
            return body
        }
        let head = try await receive(2)
        let n = Int(head[head.startIndex]) << 8 | Int(head[head.startIndex + 1])
        guard n >= 12 else { throw DNSProxyError.badResponse }
        let body = try await receive(n)
        guard DNSMessage.id(body) == DNSMessage.id(query) else { throw DNSProxyError.badResponse }
        return body
    }

    func cancel() { state.withLock { cancelledFlag = true }; conn.cancel() }

    private func send(_ data: Data) async throws {
        testWillSend?()
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            // B47-01: the route is checked here, inside the scheduled exchange, with nothing between the check and the write. A
            // withdrawn send writes nothing, so the connection stays in step and may be handed back.
            do { try SendPermit.check() } catch { c.resume(throwing: error); return }
            if testSource != nil { testSent?(data); c.resume(); return }       // test seam: nothing is written to a socket
            let once = Once(c)
            conn.send(content: data, completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
        }
    }

    private func receive(_ n: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            let once = Once(c)
            conn.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, _, e in
                if let e { once.fail(e) } else if let data, data.count == n { once.resume(data) } else { once.fail(DNSProxyError.closed) }
            }
        }
    }
}

/// Runs `op` and gives up after `d`. Unlike a task-group race, this returns at the deadline even when `op` is blocked in a
/// system callback that never fires (a resolver that accepts nothing and answers nothing); the abandoned work is cancelled
/// and ends when its connection is cancelled by the caller.
func withTimeout<T: Sendable>(_ d: Duration, _ op: @escaping @Sendable () async throws -> T) async throws -> T {
    let state = TimeoutState()
    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<T, Error>) in
            let once = Once(c)
            let work = Task { do { once.resume(try await op()) } catch { once.fail(error) } }
            let timer = Task {
                do { try await Task.sleep(for: d) } catch { return }
                once.fail(DNSProxyError.timeout); work.cancel()
            }
            state.set(work: work, timer: timer, abort: { once.fail(CancellationError()) })
            Task { _ = await work.result; timer.cancel() }
        }
    } onCancel: { state.cancel() }
}

final class TimeoutState: @unchecked Sendable {
    private let lock = NSLock()
    private var work: Task<Void, Never>?, timer: Task<Void, Never>?
    private var abort: (@Sendable () -> Void)?
    private var cancelled = false
    func set(work: Task<Void, Never>, timer: Task<Void, Never>, abort: @escaping @Sendable () -> Void) {
        lock.lock(); self.work = work; self.timer = timer; self.abort = abort; let c = cancelled; lock.unlock()
        if c { cancel() }
    }
    /// Cancels the work and ends the caller's wait at once, even if the work is parked in a callback that never fires.
    func cancel() {
        lock.lock(); cancelled = true; let w = work, t = timer, a = abort; lock.unlock()
        w?.cancel(); t?.cancel(); a?()
    }
}

/// Forwards DNS queries to a DoT resolver over a small pool of reusable connections.
public actor DoTClient {
    private let config: DNSProxyConfiguration
    private var pool = ConnectionPool<DoTConnection>(capacity: DoTClient.maxIdle, maxAge: DoTClient.maxIdleAge)
    /// P3-03: address order (families interleaved by what the path routes; the last winner of this path first).
    let planner: AddressPlanner
    /// P3-08: how long a connection attempt may take on this resolver's route, inside the lookup's deadline.
    let connectLimit = ConnectLimit()
    private static let maxIdle = 8
    /// At most this many connections are in use at once (one query each); the rest wait their turn, so a burst of 64 queries opens
    /// 8 TLS connections instead of 64 and cannot look like a flood to the resolver.
    static let maxConnections = 8
    private let gate = AsyncGate(limit: DoTClient.maxConnections, maxWaiting: 1024)
    let pacer: AdaptivePacer
    let telemetry = TransportTelemetry()
    private var backoff = ConnectBackoff()
    /// Connections lent to a query right now (D36-08): cancelled when the network path changes, so no exchange continues on the old route.
    private var inUse: [ObjectIdentifier: DoTConnection] = [:]
    public func transportSnapshot() async -> TransportTelemetry.Snapshot? {
        var s = telemetry.snapshot(pacer: await pacer.snapshot()); s.lastConnection = planner.lastAttempts; return s
    }
    /// Resolvers close idle TLS connections after a few seconds; a pooled one older than this is discarded instead of reused.
    private static let maxIdleAge: TimeInterval = 6
    private var closed: Bool { pool.isClosed }
    private var openOverride: (@Sendable () async throws -> DoTConnection)?
    /// Test builds only: trust anchors for a loopback resolver (see `DoTConnection.parameters`).
    private let anchorsForTesting: [SecCertificate]?

    /// P3-07: pipelining is a prototype, off unless set here; the serial model stays the default (crosswalk §5 row D).
    static let defaultPipelining: DoTPipelining? = nil
    let pipelining: DoTPipelining?
    private var pipes: [DoTPipe] = []
    private var pipeOpening: Task<DoTPipe, Error>?
    /// Pipelined connections opened before this were set up on an old route (D36-08).
    private var pipesRetiredAt: ContinuousClock.Instant?
    /// Evidence that this resolver does not pipeline reliably: the serial model until then.
    private var serialUntil: ContinuousClock.Instant?
    private var pipelinedAnswers = 0, pipelineFallbacks = 0

    public init(config: DNSProxyConfiguration) {
        self.config = config
        planner = AddressPlanner(config.addresses)
        pacer = PacerRegistry.shared.pacer(transport: "dot", serverName: config.serverName, port: config.port)
        anchorsForTesting = nil; pipelining = Self.defaultPipelining
    }

    /// Test seam: a private pacer and scripted connections in place of sockets, or a loopback resolver trusted through `anchors`.
    init(config: DNSProxyConfiguration, pacer: AdaptivePacer, open: (@Sendable () async throws -> DoTConnection)?,
         pipelining: DoTPipelining? = nil, anchorsForTesting: [SecCertificate]? = nil, idleConnections: IdleConnections = .shared) {
        self.config = config; self.pacer = pacer; openOverride = open
        pool = ConnectionPool(capacity: DoTClient.maxIdle, maxAge: DoTClient.maxIdleAge, registry: idleConnections)
        planner = AddressPlanner(config.addresses)
        self.pipelining = pipelining; self.anchorsForTesting = anchorsForTesting
    }
    /// (answers that came over a pipelined connection, times the client fell back to serial, pipelined connections open, serial now)
    func pipelineStateForTesting() -> (answered: Int, fallbacks: Int, open: Int, serial: Bool) {
        (pipelinedAnswers, pipelineFallbacks, pipes.filter { !$0.isEnded }.count, serialUntil.map { ContinuousClock.now < $0 } ?? false)
    }
    /// (permits held, idle connections, idle connections already cancelled) for tests of connection ownership.
    func routeRetiredForTesting() -> Bool { pool.retiredBefore != nil }
    func poolStateForTesting() async -> (inUse: Int, idle: Int, idleCancelled: Int) {
        (await gate.activeCount, pool.count, pool.idleConnections.filter(\.isCancelled).count)
    }

    /// Phase 5 Batch D: every ordinary query is padded (RFC 7830, RFC 8467 §4.1) at the moment it is handed to the transport.
    public func query(_ message: Data, timeout: Duration = .seconds(5)) async throws -> Data {
        let (padded, plan) = QueryPadding.pad(message)
        return try QueryPadding.restore(try await exchangeQuery(padded, timeout: timeout), plan)
    }

    private func exchangeQuery(_ message: Data, timeout: Duration) async throws -> Data {
        var last: Error = DNSProxyError.noAddresses
        if closed { throw CancellationError() }
        // D36-05: the wait for a connection slot and the first pacing turn share one budget (the pacer's maxWait); a backlog is
        // shed at once as overloaded instead of holding the query until the outer timeout.
        let budget = ContinuousClock.now + pacer.maxWait
        try await gate.admit(by: budget)
        defer { Task { await gate.leave() } }
        var failures = 0
        let pipeKey = pipelining == nil ? nil : DoTPipelining.key(message)
        attempts: for attempt in 0..<2 {
            if closed { throw CancellationError() }
            if attempt > 0 { try SendPermit.check() }     // B46-01: no retry or reconnect on a route the query no longer has
            if let pl = pipelining, let pipeKey, serialUntil.map({ ContinuousClock.now >= $0 }) ?? true {
                switch try await pipelined(message, key: pipeKey, pl, timeout: timeout, notAfter: attempt == 0 ? budget : nil,
                                           failures: &failures, last: &last) {
                case .answered(let reply): return reply
                case .failed: continue attempts
                case .paceRefused(let e): if failures > 0 { break attempts }; throw e
                case .unavailable: break             // no pipelined connection can carry it now: this try is serial
                }
            }
            let conn: DoTConnection
            if attempt == 0, let c = pool.take() { conn = c } else {
                do { try backoff.check() } catch { last = error; failures += 1; telemetry.attemptFailed(); continue }      // turned away by the backoff: no attempt was made
                do {
                    conn = try await open()
                    // close() may have run while this was connecting: the new socket is not used, not pooled and not left open.
                    if closed { conn.cancel(); throw CancellationError() }
                    // The network path changed while this was connecting: it was set up on the old route and is not used (D36-08).
                    if pool.isRetired(conn) { conn.cancel(); last = DNSProxyError.routeChanged; failures += 1; telemetry.attemptFailed(); continue }
                    backoff.succeeded(); telemetry.opened()
                } catch {
                    if error is CancellationError { throw error }
                    backoff.failed(); last = error; failures += 1; telemetry.attemptFailed(); continue
                }
            }
            // Paced at the actual send, after the connection gate. A refused or cancelled wait hands the untouched connection back
            // (the pool decides whether it may stay) and never reaches the failure handler below that discards the connection.
            var pacingError: Error?
            do { try await pacer.acquire(notAfter: attempt == 0 ? budget : nil) } catch { pacingError = error }
            if let pacingError {
                pool.giveBack(conn)
                if failures > 0 { break attempts }
                throw pacingError
            }
            let key = ObjectIdentifier(conn)
            inUse[key] = conn
            do {
                let reply = try await withTimeout(timeout) { try await conn.exchange(message) }
                inUse[key] = nil
                pool.giveBack(conn)      // after close(), a path change (D36-08), or when unusable or over the cap, this cancels instead of pooling
                await pacer.noteReply(reply, query: message); telemetry.answered(afterFailures: failures)
                return reply
            } catch {
                inUse[key] = nil
                // B47-01: withdrawn at the write (the route check inside the exchange): nothing was written, the connection is
                // untouched and goes back to the pool, and it is not a failed attempt.
                if error is SendPermit.Withdrawn { pool.giveBack(conn); throw error }
                conn.cancel()
                if error is CancellationError { throw error }
                if pool.isRetired(conn) { last = DNSProxyError.routeChanged; failures += 1; telemetry.attemptFailed(); continue }   // retired on purpose: not the resolver
                last = error; failures += 1; telemetry.attemptFailed()
                switch LoadShedding.signal(error) {
                case .none: break
                case .closedByPeer: await pacer.noteOverload(connection: ObjectIdentifier(conn))
                case .rateLimited(let r): await pacer.noteOverload(retryAfter: r)
                }
            }
        }
        telemetry.failedFinally()
        throw last
    }

    public func close() {
        pool.close()
        for p in pipes { p.drain() }     // queries already sent finish; nothing new is sent
        pipes.removeAll()
    }

    private enum PipeOutcome { case answered(Data), failed, paceRefused(Error), unavailable }

    /// One try over a pipelined connection (P3-07). Opens one when none can take the query and fewer than the limit are open.
    private func pipelined(_ message: Data, key: (id: UInt16, question: [UInt8]), _ pl: DoTPipelining, timeout: Duration,
                           notAfter: ContinuousClock.Instant?, failures: inout Int, last: inout Error) async throws -> PipeOutcome {
        var pipe = choosePipe(key)
        if pipe == nil {
            guard pipeOpening != nil || pipes.count < pl.maxConnections else { return .unavailable }
            let t = openingPipe(pl)
            // The open is bounded by the connect limit; this outer bound only lets a cancelled lookup stop waiting at once.
            do { _ = try await withTimeout(.seconds(8)) { try await t.value } } catch {
                if error is CancellationError { throw error }
                last = error; failures += 1; telemetry.attemptFailed()
                return .failed
            }
            if closed { throw CancellationError() }
            pipe = choosePipe(key)
        }
        guard let p = pipe else { return .unavailable }
        do { try await pacer.acquire(notAfter: notAfter) } catch { p.release(key.id); return .paceRefused(error) }
        guard let framed = TCPFramer.frame(message) else { p.release(key.id); throw DNSProxyError.badResponse }
        do {
            let reply = try await withTimeout(timeout) { try await p.exchange(framed, id: key.id) }
            await pacer.noteReply(reply, query: message); telemetry.answered(afterFailures: failures)
            pipelinedAnswers += 1
            return .answered(reply)
        } catch {
            if error is SendPermit.Withdrawn || error is CancellationError { throw error }      // nothing more to learn; the pipe forgot the query
            if (error as? DNSProxyError) == .timeout { _ = p.noteTimedOut(key.id) }
            if p.unreliable { fallBackToSerial(pl) }
            last = error; failures += 1; telemetry.attemptFailed()
            if (error as? DNSProxyError) == .routeChanged { return .failed }                       // retired on purpose: not the resolver
            switch LoadShedding.signal(error) {
            case .none: break
            case .closedByPeer: await pacer.noteOverload(connection: ObjectIdentifier(p))      // every query on it reports the closure; it counts once
            case .rateLimited(let r): await pacer.noteOverload(retryAfter: r)
            }
            return .failed
        }
    }

    /// The least loaded open connection that can take this ID now, with the ID reserved on it. A connection idle for longer than
    /// resolvers keep idle connections is closed instead of used (the serial pool's `maxIdleAge`).
    private func choosePipe(_ key: (id: UInt16, question: [UInt8])) -> DoTPipe? {
        let now = ContinuousClock.now
        pipes.removeAll { p in
            if p.isEnded { return true }
            if let idle = p.idleFor(now), idle > .seconds(Self.maxIdleAge) { p.drain(); return true }
            return false
        }
        return pipes.sorted { $0.load < $1.load }.first { $0.reserve(key.id, question: key.question) }
    }

    /// One open at a time, shared by every query that needs it. The task adopts the connection itself, so a lookup that stops
    /// waiting does not leave it unowned; a path change or close() while it connects discards it.
    private func openingPipe(_ pl: DoTPipelining) -> Task<DoTPipe, Error> {
        if let t = pipeOpening { return t }
        let t = Task<DoTPipe, Error> { [self] in
            defer { pipeOpening = nil }
            try backoff.check()
            let started = ContinuousClock.now
            do {
                let p = try await openPipe(pl)
                if closed { p.cancel(); throw CancellationError() }
                if let r = pipesRetiredAt, r >= started { p.retire(); throw DNSProxyError.routeChanged }
                backoff.succeeded(); telemetry.opened()
                pipes.append(p)
                return p
            } catch {
                if !(error is CancellationError), (error as? DNSProxyError) != .routeChanged { backoff.failed() }
                throw error
            }
        }
        pipeOpening = t
        return t
    }

    private func openPipe(_ pl: DoTPipelining) async throws -> DoTPipe {
        guard !config.addresses.isEmpty else { throw DNSProxyError.noAddresses }
        let port = config.port, name = config.serverName, limiter = connectLimit, limit = connectLimit.limit(), anchors = anchorsForTesting
        return try await planner.race(attempt: { a in
            let p = DoTPipe(address: a.address, port: port, serverName: name, connectTimeout: limit, limit: pl.maxInFlight, anchorsForTesting: anchors)
            do {
                try await withTaskCancellationHandler { try await limiter.run(limit) { try await p.start() } } onCancel: { p.cancel() }
                return p
            } catch { p.cancel(); throw error }
        }, discard: { $0.cancel() }).value
    }

    /// The resolver closed or ignored queries sent behind others, or answered out of step: serial for a while (P3-07 fallback).
    private func fallBackToSerial(_ pl: DoTPipelining) {
        let now = ContinuousClock.now
        if let u = serialUntil, now < u { return }        // every query on the connection reports it; it is one event
        serialUntil = now + pl.serialAfterEvidence
        pipelineFallbacks += 1
        for p in pipes { p.drain() }
        pipes.removeAll()
    }

    /// D36-08: connections opened on the old route are not reused, and failures on that route do not delay the first new connection.
    public func networkPathChanged() async {      // async: it must be the protocol's witness, not the default no-op
        pool.retireAll(); backoff.succeeded(); planner.forget(); connectLimit.forget()
        for c in inUse.values { c.cancel() }       // in-flight exchanges on the old route stop now; their queries retry on the new one
        inUse.removeAll()
        pipesRetiredAt = .now
        for p in pipes { p.retire() }               // the same for pipelined connections: their queries fail with routeChanged and retry
        pipes.removeAll()
    }

    private func open() async throws -> DoTConnection {
        if let openOverride { return try await openOverride() }
        guard !config.addresses.isEmpty else { throw DNSProxyError.noAddresses }
        let port = config.port, name = config.serverName, limiter = connectLimit, limit = connectLimit.limit(), anchors = anchorsForTesting
        // Raced across the addresses (RFC 8305 style, in the planner's order): a blackholed address no longer costs its full timeout first.
        return try await planner.race(attempt: { a in
            let c = DoTConnection(address: a.address, port: port, serverName: name, connectTimeout: limit, anchorsForTesting: anchors)
            do {
                try await withTaskCancellationHandler { try await limiter.run(limit) { try await c.start() } } onCancel: { c.cancel() }
                return c
            } catch { c.cancel(); throw error }
        }, discard: { $0.cancel() }).value
    }
}

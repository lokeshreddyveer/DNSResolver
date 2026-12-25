import DNSCore
import Foundation
import Network
import Security

/// One upstream resolver. Implementations never fall back to a less secure transport on their own.
public protocol DNSUpstream: Sendable {
    /// How the transport behaved (connections opened, recovered attempts, pacing). nil for upstreams that do not track it.
    func transportSnapshot() async -> TransportTelemetry.Snapshot?
    func query(_ message: Data) async throws -> Data
    /// P3-01: the reply, and whether the chosen resolver gave it (false: a fallback answered). Only a fallback chain says false.
    func queryReportingSource(_ message: Data) async throws -> (reply: Data, fromPrimary: Bool)
    func close() async
    /// True while an opt-in fallback resolver, not the chosen one, is the one answering.
    func servingFromFallback() async -> Bool
    /// What the last successful exchange actually negotiated, when the transport can tell (for DoH, the HTTP version chosen by ALPN).
    func negotiatedDetail() async -> String?
    /// The network path changed (D36-08: a VPN came up or went down, Wi-Fi changed). Established and pooled connections were opened
    /// on the old route: they are no longer reused, so the next query connects on the current one. In-flight exchanges may finish.
    func networkPathChanged() async
    /// True when this transport (or any resolver in its fallback chain) must put message ID 0 on the wire (DNS over QUIC, RFC 9250
    /// §4.2.1). A SIG(0) signature covers the ID (RFC 2931), so such a query cannot go through it unchanged.
    var zeroesMessageID: Bool { get }
    /// Phase 3 Batch F: what each member of the configured chain did on the current network, the chosen resolver first. nil for a
    /// single resolver (there is no chain to report on).
    func chainObservation() async -> [ChainMemberObservation]?
}

/// Phase 3 Batch F: counts for one resolver of the configured chain on the current network (reset when the network changes).
/// Counts only, no names; they change only when a lookup is sent, so nothing is measured while idle.
public struct ChainMemberObservation: Codable, Equatable, Sendable {
    public var answers = 0
    public var failures = 0
    /// Failures since this resolver last answered.
    public var failuresInARow = 0
    /// The latest failure's cause in plain language (`FailureCause`).
    public var lastCause: String?
    public init() {}
    mutating func answered() { answers += 1; failuresInARow = 0 }
    mutating func failed(_ e: Error) { failures += 1; failuresInARow += 1; lastCause = FailureCause.classify(e) }
}

extension DNSUpstream {
    public var zeroesMessageID: Bool { false }
    public func chainObservation() async -> [ChainMemberObservation]? { nil }
    public func servingFromFallback() async -> Bool { false }
    public func negotiatedDetail() async -> String? { nil }
    public func transportSnapshot() async -> TransportTelemetry.Snapshot? { nil }
    public func networkPathChanged() async {}
    public func queryReportingSource(_ message: Data) async throws -> (reply: Data, fromPrimary: Bool) { (try await query(message), true) }
}

extension DoTClient: DNSUpstream {
    public func query(_ message: Data) async throws -> Data { try await query(message, timeout: .seconds(5)) }
}

public enum UpstreamFactory {
    public static func make(_ c: DNSProxyConfiguration) -> any DNSUpstream { compose(primary: makeSingle(c), config: c) }

    /// Adds the configured encrypted fallback behind an already built (and, by the caller, verified) primary.
    public static func compose(primary: any DNSUpstream, config c: DNSProxyConfiguration) -> any DNSUpstream {
        // Every allowed fallback entry is used, in order: primary → first fallback → second fallback.
        chain([primary] + c.fallback.map { makeSingle($0) })
    }

    /// `[a, b, c]` becomes a → (b → c): each one is tried only when everything before it failed.
    public static func chain(_ upstreams: [any DNSUpstream]) -> any DNSUpstream {
        guard var tail = upstreams.last else { return RefusedUpstream(reason: "No resolver.") }
        for u in upstreams.dropLast().reversed() { tail = FallbackUpstream(primary: u, secondary: tail) }
        return tail
    }

    /// The resolver itself, with no fallback behind it.
    public static func makeSingle(_ c: DNSProxyConfiguration) -> any DNSUpstream {
        // The last line of defence, whatever built the configuration (XPC, persisted state, a test): no sockets for anything that is
        // not an IP literal, because Network.framework would resolve a name through the system resolver.
        if let why = c.validationIssue { return RefusedUpstream(reason: why) }      // the same rule set as the UI, persistence and XPC
        switch c.transport {
        case .tls: return DoTClient(config: c)
        case .https: return DoHClient(config: c)
        case .cleartext: return RefusedUpstream(reason: StrictPolicy.refusal(for: .cleartext) ?? "Plain DNS is not supported.")
        case .doq: return DoQClient(config: c)
        case .doh3: return DoH3Client(config: c)
        case .dnscrypt:
            return StrictPolicy.allows(.dnscrypt) ? DNSCryptClient(config: c)
                : RefusedUpstream(reason: StrictPolicy.refusal(for: .dnscrypt) ?? "DNSCrypt is unavailable.")
        case .odoh: return ODoHClient(config: c)
        }
    }
}

/// Tries the chosen resolver first; if it fails, uses the configured encrypted fallback. After a failure the primary is skipped
/// for a short cool-down so a dead resolver does not slow every query, then it is tried again.
public actor FallbackUpstream: DNSUpstream {
    private let primary: any DNSUpstream
    private let secondary: any DNSUpstream
    private var primaryDownUntil: ContinuousClock.Instant?
    private let coolDown: Duration
    /// Batch F: what the primary, and the secondary when it is a single resolver, did on the current network.
    private var primaryObserved = ChainMemberObservation(), secondaryObserved = ChainMemberObservation()
    /// Stabilization P3-A07: which network the chain's state belongs to, raised by `networkPathChanged`. An exchange started before
    /// the change still returns its answer (or tries the next resolver), but its outcome no longer moves the cool-down or the
    /// observations, which now describe the current network only.
    private var network = 0

    public init(primary: any DNSUpstream, secondary: any DNSUpstream, coolDown: Duration = .seconds(20)) {
        self.primary = primary; self.secondary = secondary; self.coolDown = coolDown
    }

    public func query(_ message: Data) async throws -> Data { try await queryReportingSource(message).reply }

    public func queryReportingSource(_ message: Data) async throws -> (reply: Data, fromPrimary: Bool) {
        let sent = network
        if let until = primaryDownUntil, ContinuousClock.now < until { return (try await askSecondary(message, sent: sent), false) }
        do {
            let r = try await primary.query(message)
            if sent == network { primaryDownUntil = nil; primaryObserved.answered() }
            return (r, true)
        } catch {
            // Cancelled, or withdrawn because the name's route changed (B46-01): not the primary's failure, and nothing else is tried.
            if error is CancellationError || error is SendPermit.Withdrawn { throw error }
            // B47-02: an ordinary failure that coincides with a routing change says nothing reliable about the primary for this
            // name, and the query is no longer this chain's to answer: no cool-down is started and the next resolver is not asked.
            try SendPermit.check()
            if sent == network { primaryDownUntil = .now + coolDown; primaryObserved.failed(error) }
            return (try await askSecondary(message, sent: sent), false)
        }
    }

    private func askSecondary(_ message: Data, sent: Int) async throws -> Data {
        do {
            let r = try await secondary.query(message)
            if sent == network { secondaryObserved.answered() }
            return r
        } catch {
            if sent == network, !(error is CancellationError || error is SendPermit.Withdrawn) { secondaryObserved.failed(error) }
            throw error
        }
    }

    /// The primary first, then the rest of the chain (a nested chain reports its own members).
    public func chainObservation() async -> [ChainMemberObservation]? {
        if let rest = await secondary.chainObservation() { return [primaryObserved] + rest }
        return [primaryObserved, secondaryObserved]
    }

    public func transportSnapshot() async -> TransportTelemetry.Snapshot? { await primary.transportSnapshot() }
    public func networkPathChanged() async {
        network &+= 1
        primaryDownUntil = nil; primaryObserved = ChainMemberObservation(); secondaryObserved = ChainMemberObservation()
        await primary.networkPathChanged(); await secondary.networkPathChanged()
    }

    public nonisolated var zeroesMessageID: Bool { primary.zeroesMessageID || secondary.zeroesMessageID }

    public func servingFromFallback() async -> Bool {
        if let until = primaryDownUntil { return ContinuousClock.now < until }
        return false
    }

    public func close() async { await primary.close(); await secondary.close() }
}

// MARK: DoH (RFC 8484) over HTTP/1.1 with keep-alive, connecting to bootstrap IPs with the server name as SNI

final class DoHConnection: @unchecked Sendable, PooledConnection {
    var lastUsed = Date()
    let openedAt = ContinuousClock.now
    /// False once the server said `Connection: close`, or a response was not fully consumed: the socket must not go back to the pool.
    private(set) var reusable = true
    private let conn: NWConnection
    private let queue = DispatchQueue(label: "dnsresolver.doh")
    private var buffer = Data()
    private let host: String, path: String

    init(address: String, port: UInt16, serverName: String, path: String, connectTimeout: Duration = .seconds(4)) {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, serverName)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        TLSPolicy.applyTCP(tls.securityProtocolOptions)
        let tcp = NWProtocolTCP.Options(); tcp.noDelay = true; tcp.connectionTimeout = ConnectLimit.seconds(connectTimeout)
        conn = NWConnection(host: NWEndpoint.Host(address), port: NWEndpoint.Port(rawValue: port) ?? 443, using: NWParameters(tls: tls, tcp: tcp))
        host = serverName; self.path = path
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

    /// Under a lock: an idle connection may be cancelled from another pool's thread (`IdleConnections`, Phase 7 Batch 7H).
    private let cancelLock = NSLock()
    private var cancelledFlag = false
    var wasCancelled: Bool { cancelLock.withLock { cancelledFlag } }
    var isCancelled: Bool { wasCancelled }
    func cancel() { cancelLock.withLock { cancelledFlag = true }; conn.cancel() }

    func exchange(_ query: Data) async throws -> Data {
        let body = try await request(method: "POST", path: path, contentType: "application/dns-message", body: query)
        guard body.count >= 12, DNSMessage.id(body) == DNSMessage.id(query) else { throw DNSProxyError.badResponse }
        return body
    }

    /// One HTTP/1.1 request on this keep-alive connection. Returns the body of a 200 response.
    func request(method: String, path: String, contentType: String, body: Data?, checkReplyType: Bool = true) async throws -> Data {
        var head = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\nAccept: \(contentType)\r\n"
        if let body { head += "Content-Type: \(contentType)\r\nContent-Length: \(body.count)\r\n" }
        head += "Connection: keep-alive\r\n\r\n"
        var req = Data(head.utf8)
        if let body { req.append(body) }
        try await send(req)
        // The reply must carry the media type the request asked for (application/dns-message for DoH, the oblivious type for ODoH).
        return try await readResponseRetiringOnFailure(expecting: checkReplyType ? contentType : nil)
    }

    /// Any failure while reading leaves the socket in an unknown state, so it is never reused.
    private func readResponseRetiringOnFailure(expecting expected: String?) async throws -> Data {
        do { return try await readResponse(expecting: expected) } catch { reusable = false; throw error }
    }

    private func readResponse(expecting expected: String? = "application/dns-message") async throws -> Data {
        let sep = Data("\r\n\r\n".utf8)
        while buffer.range(of: sep) == nil {
            guard buffer.count < 16_384 else { throw DNSProxyError.badResponse }
            buffer.append(try await receiveSome())
        }
        let r = buffer.range(of: sep)!
        let head = String(decoding: buffer[..<r.lowerBound], as: UTF8.self)
        buffer = Data(buffer[r.upperBound...])
        let lines = head.components(separatedBy: "\r\n")
        guard let status = lines.first, status.split(separator: " ").count >= 2 else { throw DNSProxyError.badResponse }
        var retryAfter: Double?
        for l in lines.dropFirst() where l.lowercased().hasPrefix("retry-after:") {
            retryAfter = RetryAfter.seconds(String(l.dropFirst(12)))      // delay-seconds or an HTTP-date (RFC 9110 §10.2.3)
        }
        let code = Int(status.split(separator: " ")[1]) ?? 0
        // An error response's body is never read, so what is left on the socket would be mistaken for the next response.
        if code == 429 || code == 503 { reusable = false; throw DNSProxyError.rateLimited(retryAfter: retryAfter) }
        guard code == 200 else { reusable = false; throw DNSProxyError.httpStatus(code) }
        var length: Int?; var chunked = false
        var contentType: String?
        for l in lines.dropFirst() {
            let low = l.lowercased()
            if low.hasPrefix("content-length:") {
                let v = Int(low.dropFirst(15).trimmingCharacters(in: .whitespaces))
                if let prior = length, prior != v { throw DNSProxyError.badResponse }       // conflicting lengths: request smuggling shape
                length = v
            }
            if low.hasPrefix("transfer-encoding:") && low.contains("chunked") { chunked = true }
            if low.hasPrefix("content-type:") { contentType = low.dropFirst(13).split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces) } }
            if low.hasPrefix("connection:") && low.contains("close") { reusable = false }
        }
        // RFC 8484 §4.2.1: a DoH answer is application/dns-message; anything else (an HTML error page, a captive portal) is not DNS.
        if let expected, !MediaType.matches(contentType, expected: expected) { reusable = false; throw DNSProxyError.badResponse }
        if chunked && length != nil { reusable = false; throw DNSProxyError.badResponse }     // RFC 9112 §6.1: both present is malformed
        if chunked {
            var out = Data()
            while true {
                while buffer.range(of: Data("\r\n".utf8)) == nil {
                    guard buffer.count < 1024 else { throw DNSProxyError.badResponse }   // a chunk-size line is a few bytes
                    buffer.append(try await receiveSome())
                }
                let lr = buffer.range(of: Data("\r\n".utf8))!
                let sizeLine = String(decoding: buffer[..<lr.lowerBound], as: UTF8.self).split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
                // Compared as `n <= limit - accumulated` so a hostile size such as 7FFFFFFFFFFFFFFF cannot overflow the addition (a trap).
                let sizeText = sizeLine.trimmingCharacters(in: .whitespaces)
                // RFC 9112 §7.1: chunk-size is 1*HEXDIG. Int(radix:) would also take a sign, so the digits are checked first.
                guard !sizeText.isEmpty, sizeText.utf8.count <= 16, sizeText.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102) }),
                      let n = Int(sizeText, radix: 16), n <= 65_535 - out.count else { throw DNSProxyError.badResponse }
                buffer = Data(buffer[lr.upperBound...])
                if n == 0 {
                    // The last chunk is followed by optional trailer fields and a blank line (RFC 9112 §7.1.2). They are consumed here,
                    // otherwise they would be read as the start of the next response on this keep-alive connection.
                    var trailerBytes = 0
                    while true {
                        while buffer.range(of: Data("\r\n".utf8)) == nil {
                            guard buffer.count < 4096 else { throw DNSProxyError.badResponse }
                            buffer.append(try await receiveSome())
                        }
                        let tr = buffer.range(of: Data("\r\n".utf8))!
                        let blank = tr.lowerBound == buffer.startIndex
                        trailerBytes += buffer.distance(from: buffer.startIndex, to: tr.upperBound)
                        buffer = Data(buffer[tr.upperBound...])
                        if blank { break }
                        guard trailerBytes <= 8192 else { throw DNSProxyError.badResponse }
                    }
                    if !buffer.isEmpty { reusable = false }     // bytes nobody asked for: this socket is out of step with its requests
                    return out
                }
                while buffer.count < n + 2 {
                    guard buffer.count < 65_600 else { throw DNSProxyError.badResponse }
                    buffer.append(try await receiveSome())
                }
                guard buffer.dropFirst(n).prefix(2) == Data("\r\n".utf8) else { throw DNSProxyError.badResponse }   // each chunk ends with CRLF
                out.append(buffer.prefix(n)); buffer = Data(buffer.dropFirst(n + 2))
            }
        }
        guard let n = length, n >= 0, n <= 65_535 else { throw DNSProxyError.badResponse }
        while buffer.count < n { buffer.append(try await receiveSome()) }
        let body = Data(buffer.prefix(n)); buffer = Data(buffer.dropFirst(n))
        if !buffer.isEmpty { reusable = false }         // bytes nobody asked for: this socket is out of step with its requests
        return body
    }

    private func send(_ data: Data) async throws {
        testWillSend?()
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            // B47-01: the route is checked here, inside the scheduled request, with nothing between the check and the write. A
            // withdrawn send writes nothing, so the keep-alive connection stays in step and may be handed back.
            do { try SendPermit.check() } catch { c.resume(throwing: error); return }
            if testSource != nil { testSent?(data); c.resume(); return }      // test seam: responses are scripted, nothing is written to a socket
            let once = Once(c)
            conn.send(content: data, completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
        }
    }

    /// Test seam: when set, response bytes come from here instead of the socket, so framing is tested without a trusted TLS server.
    var testSource: (@Sendable () async throws -> Data)?
    /// Test seam: sees what would have been written to the socket.
    var testSent: (@Sendable (Data) -> Void)?
    /// Test seam: runs inside the scheduled request just before the route check and the write.
    var testWillSend: (@Sendable () -> Void)?
    func readResponseForTesting(expecting: String? = "application/dns-message") async throws -> Data { try await readResponseRetiringOnFailure(expecting: expecting) }

    private func receiveSome() async throws -> Data {
        if let source = testSource { return try await source() }
        return try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
            let once = Once(c)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, e in
                if let e { once.fail(e) } else if let data, !data.isEmpty { once.resume(data) } else { once.fail(DNSProxyError.closed) }
            }
        }
    }
}

/// Remembers that the pacer (not the connection) ended an HTTP/2 attempt, so the failure handler does not count it against the connection.
/// Carries the optional HTTP/2 session out of an address race (nil: the server chose HTTP/1.1 by ALPN).
struct SessionBox: @unchecked Sendable { let session: DoH2Session?; init(_ s: DoH2Session?) { session = s } }

final class PacingRefusal: @unchecked Sendable {
    private let lock = NSLock(); private var e: Error?
    func set(_ error: Error) { lock.withLock { e = error } }
    var error: Error? { lock.withLock { e } }
}

public actor DoHClient: DNSUpstream {
    private let config: DNSProxyConfiguration
    private var pool = ConnectionPool<DoHConnection>(capacity: DoHClient.maxIdle, maxAge: DoHClient.maxIdleAge)
    private var h2: [DoH2Session] = []
    /// P3-03: address order for both HTTP/2 and HTTP/1.1 (families interleaved by what the path routes; the last winner of this path first).
    let planner: AddressPlanner
    /// P3-08: connection-attempt limits for this resolver's route, inside the lookup's deadline. HTTP/2 kept its 5 s (TCP, TLS and the
    /// HTTP/2 preface together) as its floor; HTTP/1.1 its 4 s.
    let connectLimit = ConnectLimit(), h2ConnectLimit = ConnectLimit(floor: .seconds(5))
    private static let maxIdle = 8
    /// HTTP/1.1 fallback: at most this many connections are in use at once (one query each); the rest wait their turn.
    static let maxConnections = 8
    /// HTTP/2: one multiplexed connection carries the traffic; a replacement may overlap while a draining one finishes.
    static let maxH2Connections = 2
    private let gate = AsyncGate(limit: DoHClient.maxConnections, maxWaiting: 1024)
    /// Serialises opening while the protocol is unknown or h2, so a burst opens one connection, not eight.
    private let openGate = AsyncGate(limit: 1, maxWaiting: 1024)
    let pacer: AdaptivePacer
    let telemetry = TransportTelemetry()
    private var backoff = ConnectBackoff()
    /// D36-08: when the network path last changed, and the HTTP/1.1 connections lent to queries right now (cancelled on a change).
    private var routeRetiredAt: ContinuousClock.Instant?
    private var inUse: [ObjectIdentifier: DoHConnection] = [:]
    public func transportSnapshot() async -> TransportTelemetry.Snapshot? {
        var s = telemetry.snapshot(pacer: await pacer.snapshot()); s.lastConnection = planner.lastAttempts; return s
    }
    func connectFailuresForTesting() -> Int { backoff.failures }
    func routeRetiredForTesting() -> Bool { routeRetiredAt != nil && pool.retiredBefore != nil }
    /// Resolvers close idle HTTP/1.1 connections after a few seconds; an older pooled one is discarded instead of reused.
    private static let maxIdleAge: TimeInterval = 6
    /// HTTP/2 connections are kept longer; one idle this long is replaced rather than trusted.
    private static let maxH2IdleAge: TimeInterval = 30
    private var closed = false
    private var lastProtocol: String?
    public func negotiatedDetail() async -> String? { lastProtocol }
    private var hintKey: String { "\(config.serverName):\(config.port)" }

    public init(config: DNSProxyConfiguration) {
        self.config = config
        planner = AddressPlanner(config.addresses)
        pacer = PacerRegistry.shared.pacer(transport: "doh", serverName: config.serverName, port: config.port)
    }

    /// Test seams: a private pacer, and a source of scripted connections in place of sockets.
    init(config: DNSProxyConfiguration, pacer: AdaptivePacer, open: (@Sendable () async throws -> DoHConnection)?) {
        self.config = config; self.pacer = pacer; openOverride = open
        planner = AddressPlanner(config.addresses)
    }
    private var openOverride: (@Sendable () async throws -> DoHConnection)?
    #if DEBUG
    /// Test seam, test builds only: HTTP/2 connections validate the server against these anchors instead of the system's, still as a
    /// full TLS check for the server name (DoH2Session.connect). Lets a test drive the real HTTP/2 path against a local fixture.
    init(config: DNSProxyConfiguration, pacer: AdaptivePacer, h2AnchorsForTesting anchors: [SecCertificate]) {
        self.config = config; self.pacer = pacer; h2Anchors = anchors
        planner = AddressPlanner(config.addresses)
    }
    #endif
    /// Always nil outside tests (only the test seam above sets it; DoH2Session.connect ignores anchors in a release build).
    private var h2Anchors: [SecCertificate]?
    /// (permits held, idle connections, idle connections already cancelled) for tests of connection ownership.
    func poolStateForTesting() async -> (inUse: Int, idle: Int, idleCancelled: Int) {
        (await gate.activeCount, pool.count, pool.idleConnections.filter(\.wasCancelled).count)
    }

    private enum Route { case h1(DoHConnection, gated: Bool), h2(DoH2Session) }

    /// Phase 5 Batch D: every ordinary query is padded (RFC 7830, RFC 8467 §4.1) at the moment it is handed to the transport.
    public func query(_ message: Data) async throws -> Data {
        let (padded, plan) = QueryPadding.pad(message)
        return try QueryPadding.restore(try await exchangeQuery(padded), plan)
    }

    private func exchangeQuery(_ message: Data) async throws -> Data {
        var last: Error = DNSProxyError.noAddresses
        if closed { throw CancellationError() }
        var failures = 0
        for attempt in 0..<2 {
            if attempt > 0 { try SendPermit.check() }     // B46-01: no retry or reconnect on a route the query no longer has
            // One pre-send budget per attempt (D36-05): waiting for a connection slot, a stream slot and the pacing turn together
            // never exceeds the pacer's maxWait; past it the query fails at once as overloaded instead of queueing to the timeout.
            let budget = ContinuousClock.now + pacer.maxWait
            let route: Route
            do { route = try await self.route(attempt: attempt, by: budget) } catch {
                if error is CancellationError { throw error }
                if (error as? DNSProxyError) == .overloaded { if failures > 0 { break }; throw error }     // shed, not a failed attempt
                if (error as? DNSProxyError) == .routeChanged { last = error; failures += 1; telemetry.attemptFailed(); continue }   // D36-08: try the current route
                // Connection failures were counted by the backoff where they happened (`route`); a query turned away by the backoff
                // or by a full queue made no attempt and must not push the pause up.
                last = error; failures += 1; telemetry.attemptFailed(); continue
            }
            // Pacing happens at the moment of the actual send, for every attempt including the retry, so waiting in a queue never
            // banks an allowance that is then spent in a burst. HTTP/2 paces inside the session, after its stream gate and stream
            // open and immediately before the request is written; HTTP/1.1 has the connection in hand, so it paces here.
            // A refused or cancelled pacing wait hands the untouched connection back and releases its permit exactly once, and
            // must never reach the failure handler that discards the connection.
            let refusal = PacingRefusal()
            if case .h1 = route {
                var pacingError: Error?
                do { try await pacer.acquire(notAfter: budget) } catch { pacingError = error }
                if let pacingError {
                    if case .h1(let c, _) = route { pool.giveBack(c) }
                    await release(route)
                    if failures > 0 { break }
                    throw pacingError
                }
            }
            let pace = Self.beforeWrite(pacer: pacer, budget: budget, refusal: refusal)
            let attemptStarted = Date()
            do {
                let reply: Data
                switch route {
                case .h2(let s): reply = try await withTimeout(.seconds(DoH2Session.exchangeLimit) + pacer.maxWait) { try await s.exchange(message, notAfter: budget, beforeWrite: pace) }
                case .h1(let c, _):
                    inUse[ObjectIdentifier(c)] = c
                    defer { inUse[ObjectIdentifier(c)] = nil }
                    reply = try await withTimeout(.seconds(5)) { try await c.exchange(message) }
                    pool.giveBack(c)      // after close(), a path change (D36-08), or when unusable or over the cap, this cancels instead of pooling
                }
                await release(route)
                switch route { case .h2: lastProtocol = "HTTP/2 (ALPN h2)"; case .h1: lastProtocol = "HTTP/1.1 (ALPN http/1.1)" }
                await pacer.noteReply(reply, query: message); telemetry.answered(afterFailures: failures)
                return reply
            } catch {
                await release(route)
                // B47-01: HTTP/1.1 withdrawn at the write (the route check inside the request): nothing was written, the connection
                // is untouched and goes back to the pool, and it is not a failed attempt.
                if case .h1(let c, _) = route, error is SendPermit.Withdrawn { pool.giveBack(c); throw error }
                if let refused = refusal.error {          // the pacer (or the route check) turned the send away before anything was written
                    if failures > 0, !(refused is SendPermit.Withdrawn) { break }
                    throw refused
                }
                if (error as? DNSProxyError) == .overloaded {   // no stream slot within the budget: nothing was written, the session is fine
                    if failures > 0 { break }
                    throw error
                }
                // B49-02: also when the query's deadline cancelled the attempt (see DoH2Session.shouldRetire), so a silent connection is replaced.
                switch route { case .h1(let c, _): c.cancel(); case .h2(let s): s.noteFailure(error, waited: Date().timeIntervalSince(attemptStarted)) }
                if error is CancellationError { throw error }
                let retired: Bool
                switch route { case .h1(let c, _): retired = pool.isRetired(c); case .h2(let s): retired = s.isRetired }
                if retired { last = DNSProxyError.routeChanged; failures += 1; telemetry.attemptFailed(); continue }   // cancelled on purpose (D36-08): retry on the current route
                last = error; failures += 1; telemetry.attemptFailed()
                let id: ObjectIdentifier
                switch route { case .h1(let c, _): id = ObjectIdentifier(c); case .h2(let s): id = ObjectIdentifier(s) }
                switch LoadShedding.signal(error) {
                case .none: break
                case .closedByPeer: await pacer.noteOverload(connection: id)
                case .rateLimited(let r): await pacer.noteOverload(retryAfter: r)
                }
                // A definite HTTP refusal (for example 505) is not retried. A rate limit is retried once, but only after the pacer
                // (now slower, or holding the Retry-After) has admitted it again; a wait longer than the pacer allows ends the query.
                if case .httpStatus? = error as? DNSProxyError { break }
            }
        }
        telemetry.failedFinally()
        throw last
    }

    private func release(_ r: Route) async { if case .h1(_, true) = r { await gate.leave() } }

    /// What HTTP/2 runs immediately before it writes the request (stream slot and stream already held): the pacing turn, then the
    /// route check (B46-01). Either refusal is recorded, so the attempt ends as "nothing written" and the session is not blamed.
    static func beforeWrite(pacer: AdaptivePacer, budget: ContinuousClock.Instant, refusal: PacingRefusal) -> @Sendable () async throws -> Void {
        { do { try await pacer.acquire(notAfter: budget); try SendPermit.check() } catch { refusal.set(error); throw error } }
    }

    private func liveH2() -> DoH2Session? {
        let cutoff = Date().addingTimeInterval(-Self.maxH2IdleAge)
        let (keep, drop) = (h2.filter { $0.isUsable && $0.lastUsed >= cutoff }, h2.filter { !($0.isUsable && $0.lastUsed >= cutoff) })
        drop.forEach { $0.close() }
        h2 = keep
        return h2.first
    }

    /// Picks the connection for one attempt: an open HTTP/2 connection; else a pooled or new HTTP/1.1 one for resolvers known to
    /// speak only that; else a fresh connection offering h2, falling back to HTTP/1.1 only if ALPN selected it.
    private func route(attempt: Int, by budget: ContinuousClock.Instant) async throws -> Route {
        if let s = liveH2() { return .h2(s) }
        if openOverride == nil, !ALPNHints.shared.isHTTP1Only(hintKey) {
            guard try await openGate.enter(deadline: nil) else { throw DNSProxyError.overloaded }
            defer { Task { await openGate.leave() } }
            if let s = liveH2() { return .h2(s) }
            try backoff.check()
            let started = ContinuousClock.now
            do {
                if let s = try await openH2() {
                    // The path changed while this session was being set up: it belongs to the old route and is not used (D36-08).
                    if let r = routeRetiredAt, started <= r { h2.removeAll { $0 === s }; s.retire(); throw DNSProxyError.routeChanged }
                    backoff.succeeded(); telemetry.opened(); return .h2(s)
                }
            } catch DNSProxyError.routeChanged { throw DNSProxyError.routeChanged }
            catch { backoff.failed(for: error); throw error }
            ALPNHints.shared.setHTTP1Only(hintKey, true)
        }
        try await gate.admit(by: budget)
        if closed { await gate.leave(); throw CancellationError() }
        if attempt == 0, let c = pool.take() { return .h1(c, gated: true) }
        do { try backoff.check() } catch { await gate.leave(); throw error }          // turned away by the backoff: not a failed attempt
        do {
            let c = try await open()
            // close() may have run while the connection was being opened: it is not pooled, not used, and not left open.
            if closed { c.cancel(); await gate.leave(); throw CancellationError() }
            if pool.isRetired(c) { c.cancel(); await gate.leave(); throw DNSProxyError.routeChanged }     // opened across a path change (D36-08)
            backoff.succeeded(); telemetry.opened()
            return .h1(c, gated: true)
        } catch DNSProxyError.routeChanged { throw DNSProxyError.routeChanged }
        catch { if !(error is CancellationError) { backoff.failed(for: error) }; await gate.leave(); throw error }
    }

    private func openH2() async throws -> DoH2Session? {
        guard !config.addresses.isEmpty else { throw DNSProxyError.noAddresses }
        let host = config.serverName, port = config.port, anchors = h2Anchors, limiter = h2ConnectLimit, limit = h2ConnectLimit.limit()
        // Raced like the other transports. A session whose ALPN chose HTTP/1.1 comes back as nil and still ends the race.
        let won = try await planner.race(attempt: { a in
            SessionBox(try await limiter.run(limit) { try await DoH2Session.connect(address: a.address, port: port, serverName: host, limit: limit, anchorsForTesting: anchors) })
        }, discard: { $0.session?.close() })
        guard let s = won.value.session else { return nil }
        if closed { s.close(); throw CancellationError() }     // closed while connecting: never installed, never left open
        s.pathBase = config.path
        if h2.count >= Self.maxH2Connections { h2.removeFirst().close() }
        h2.append(s)
        return s
    }

    public func close() { closed = true; pool.close(); h2.forEach { $0.close() }; h2.removeAll() }

    /// D36-08: everything opened on the old route stops at once: HTTP/2 sessions are closed (their in-flight requests fail and are
    /// retried on the current route), HTTP/1.1 connections in use are cancelled, idle ones are discarded, and a connection still being
    /// set up is discarded when it completes. The next query connects on the current route; nothing is forced around or into a VPN.
    public func networkPathChanged() async {      // async: it must be the protocol's witness, not the default no-op
        routeRetiredAt = .now
        pool.retireAll(); backoff.succeeded(); planner.forget(); connectLimit.forget(); h2ConnectLimit.forget()
        let old = h2; h2.removeAll()
        old.forEach { $0.retire() }
        for c in inUse.values { c.cancel() }
        inUse.removeAll()
    }

    private func open() async throws -> DoHConnection {
        if let openOverride { return try await openOverride() }
        guard !config.addresses.isEmpty else { throw DNSProxyError.noAddresses }
        let port = config.port, name = config.serverName, path = config.path, limiter = connectLimit, limit = connectLimit.limit()
        return try await planner.race(attempt: { a in
            let c = DoHConnection(address: a.address, port: port, serverName: name, path: path, connectTimeout: limit)
            do {
                try await withTaskCancellationHandler { try await limiter.run(limit) { try await c.start() } } onCancel: { c.cancel() }
                return c
            } catch { c.cancel(); throw error }
        }, discard: { $0.cancel() }).value
    }
}

// MARK: Refused transports

/// Stands in for a transport the encrypted-only policy forbids. It never opens a socket: every query fails, which the pipeline
/// answers with SERVFAIL, so nothing is sent in the clear and no other resolver is used instead.
public struct RefusedUpstream: DNSUpstream {
    public let reason: String
    public init(reason: String) { self.reason = reason }
    public func query(_ message: Data) async throws -> Data { throw DNSProxyError.notPermitted(reason) }
    public func close() async {}
}

/// Waits for a network connection to become ready (shared by the QUIC and TCP clients).
enum NWReady {
    static func ready(_ conn: NWConnection, failOnWaiting: Bool = true) async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                let once = Once(c)
                conn.stateUpdateHandler = { s in
                    switch s {
                    case .ready: once.resume(())
                    case .failed(let e): once.fail(e)
                    case .waiting(let e): if failOnWaiting { once.fail(e) }
                    case .cancelled: once.fail(DNSProxyError.closed)
                    default: break
                    }
                }
                conn.start(queue: DispatchQueue(label: "dnsresolver.ready"))
            }
        } onCancel: { conn.cancel() }
    }
}

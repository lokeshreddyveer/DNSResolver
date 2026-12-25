import DNSCore
import Foundation
import Network
import Security
import NIOCore
import NIOHPACK
import NIOHTTP2
import NIOTLS
import NIOTransportServices

/// One event-loop thread shared by every HTTP/2 connection in the process.
enum H2Loop {
    static let group = NIOTSEventLoopGroup(loopCount: 1)
}

/// Remembers, per endpoint, what ALPN last selected, so a resolver that only speaks HTTP/1.1 costs one extra handshake per hour
/// rather than one per resolver activation. A hint only chooses which protocol to offer first; TLS still authenticates the server.
final class ALPNHints: @unchecked Sendable {
    static let shared = ALPNHints()
    private let lock = NSLock()
    private var h1Only: [String: Date] = [:]
    func isHTTP1Only(_ key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if let d = h1Only[key], Date().timeIntervalSince(d) < 3600 { return true }
        h1Only[key] = nil; return false
    }
    func setHTTP1Only(_ key: String, _ v: Bool) { lock.lock(); h1Only[key] = v ? Date() : nil; lock.unlock() }
}

/// One TLS connection speaking HTTP/2 (RFC 9113) to a DoH/ODoH server, carrying many concurrent requests. Framing, HPACK (RFC 7541),
/// flow control, SETTINGS, GOAWAY and RST_STREAM are SwiftNIO HTTP/2; this type adds connection by address with a verification name,
/// ALPN confirmation, a bounded number of concurrent streams, and the mapping of failures to DNSProxyError.
final class DoH2Session: @unchecked Sendable {
    typealias StreamChannel = NIOAsyncChannel<HTTP2Frame.FramePayload, HTTP2Frame.FramePayload>
    private enum Negotiated: Sendable { case h2(Channel, NIOHTTP2Handler.AsyncStreamMultiplexer<StreamChannel>), other(Channel) }

    /// Per-connection cap on in-flight requests, below what resolvers advertise; the peer's own MAX_CONCURRENT_STREAMS also applies
    /// (NIO holds requests beyond it until a stream frees up).
    static let defaultStreamCap = 32
    static let maxBody = 65_535

    private let channel: Channel
    private let mux: NIOHTTP2Handler.AsyncStreamMultiplexer<StreamChannel>
    private let gate: AsyncGate
    private let lock = NSLock()
    private var _usable = true
    private var _lastUsed = Date()
    let authority: String

    var isUsable: Bool { lock.lock(); defer { lock.unlock() }; return _usable && channel.isActive }
    var lastUsed: Date { lock.lock(); defer { lock.unlock() }; return _lastUsed }
    private func markUnusable() { lock.lock(); _usable = false; lock.unlock() }
    private func touch() { lock.lock(); _lastUsed = Date(); lock.unlock() }

    private init(channel: Channel, mux: NIOHTTP2Handler.AsyncStreamMultiplexer<StreamChannel>, authority: String, streamCap: Int) {
        self.channel = channel; self.mux = mux; self.authority = authority
        gate = AsyncGate(limit: max(1, streamCap), maxWaiting: 1024)
    }

    func close() { markUnusable(); channel.close(promise: nil) }
    /// D36-08: closed because the network path changed, not because the peer or the transport failed; its in-flight requests are
    /// retried on the current route and nothing about the resolver is learned from their failure.
    private var _retired = false
    var isRetired: Bool { lock.lock(); defer { lock.unlock() }; return _retired }
    func retire() { lock.lock(); _retired = true; lock.unlock(); close() }

    /// How long a connection may go without an answer before one timeout is taken as proof that it is dead (after a NAT timeout,
    /// sleep or network change the socket can look open while nothing comes back). One slow answer on a busy connection is not.
    static let silenceLimit: TimeInterval = 8
    /// How long one exchange may take once it is on the wire (DoHClient's attempt timer is this plus the pacer's wait).
    static let exchangeLimit: TimeInterval = 5
    /// `waited`: how long the failed request had been outstanding.
    /// B49-02: the query's own deadline (7 s) ends an attempt before the attempt's timer (exchangeLimit plus the pacer's wait, 8 s)
    /// can, so a stall on a black-holed connection arrives here as a cancellation, never as a timeout (found in the Build 48 live
    /// check L-2: a VPN kill switch, switched on, left the connection open and silent). A request abandoned after waiting as long as an
    /// exchange may take is the same evidence as a timeout; a quick cancellation (the client went away) says nothing about the socket.
    static func shouldRetire(after error: Error, lastAnswer: Date, waited: TimeInterval = 0, now: Date = Date()) -> Bool {
        if error is CancellationError { return waited >= exchangeLimit && now.timeIntervalSince(lastAnswer) > silenceLimit }
        guard let e = error as? DNSProxyError else { return false }
        switch e {
        case .timeout: return now.timeIntervalSince(lastAnswer) > silenceLimit
        case .closed: return true
        default: return false
        }
    }
    /// Called by the pool after a failed request: retires this connection when the failure says it can no longer be trusted.
    func noteFailure(_ error: Error, waited: TimeInterval = 0) { if Self.shouldRetire(after: error, lastAnswer: lastUsed, waited: waited) { close() } }

    /// Connects to `address` and verifies the server as `serverName` (SNI and certificate name), offering h2 first and http/1.1 second.
    /// Returns nil, with the connection closed, if the server chose anything other than h2: the caller then uses HTTP/1.1.
    /// http/1.1 is offered too because a server that supports none of the offered protocols must abort the handshake (RFC 7301 §3.2;
    /// nginx 1.21.4+, Go and Network.framework servers do): offering h2 alone made an HTTP/1.1-only resolver unreachable instead of
    /// falling back (found in the Build 48 live check L-11).
    /// P3-08: the connect timeout as a `Duration` (the adaptive limit).
    static func connect(address: String, port: UInt16, serverName: String, limit: Duration,
                        anchorsForTesting: [SecCertificate]? = nil) async throws -> DoH2Session? {
        try await connect(address: address, port: port, serverName: serverName, timeout: .milliseconds(Int64(limit / .milliseconds(1))),
                          anchorsForTesting: anchorsForTesting)
    }

    static func connect(address: String, port: UInt16, serverName: String, streamCap: Int = defaultStreamCap,
                        timeout: TimeAmount = .seconds(4), anchorsForTesting: [SecCertificate]? = nil) async throws -> DoH2Session? {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, serverName)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "h2")
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        TLSPolicy.applyTCP(tls.securityProtocolOptions)
        #if DEBUG
        // Test builds only: validate against the given anchors instead of the system's, but still as a full TLS server check for
        // `serverName` (chain, validity, name). Not compiled into a release build, and production callers never pass anchors.
        if let anchors = anchorsForTesting {
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trustRef, complete in
                let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
                SecTrustSetAnchorCertificates(trust, anchors as CFArray)
                SecTrustSetAnchorCertificatesOnly(trust, true)
                SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
                var err: CFError?
                complete(SecTrustEvaluateWithError(trust, &err))
            }, DispatchQueue(label: "doh2.test.verify"))
        }
        #endif
        // The initializer's future gates the connect itself, so it returns the (not yet resolved) ALPN result; that is awaited after.
        let pending: EventLoopFuture<Negotiated> = try await NIOTSConnectionBootstrap(group: H2Loop.group)
            .tlsOptions(tls).connectTimeout(timeout)
            .channelOption(NIOTSChannelOptions.waitForActivity, value: false)    // a TLS or reachability failure ends the attempt at once, with its real error, instead of waiting out the connect timeout
            .connect(host: address, port: Int(port)) { channel in
                let alpn = NIOTypedApplicationProtocolNegotiationHandler<Negotiated> { result, channel in
                    guard case .negotiated("h2") = result else { return channel.eventLoop.makeSucceededFuture(.other(channel)) }
                    var config = NIOHTTP2Handler.Configuration()
                    config.connection.maximumBufferedControlFrames = 1000
                    return channel.configureAsyncHTTP2Pipeline(mode: .client, configuration: config) { stream in
                        stream.eventLoop.makeCompletedFuture {
                            try StreamChannel(wrappingChannelSynchronously: stream)
                        }
                    }.map { .h2(channel, $0) }
                }
                return channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(alpn)
                    return alpn.protocolNegotiationResult
                }
            }
        let negotiated = try await pending.get()
        switch negotiated {
        case .other(let c): c.close(promise: nil); return nil
        case .h2(let c, let m):
            let authorityValue = port == 443 ? serverName : "\(serverName):\(port)"
            return DoH2Session(channel: c, mux: m, authority: authorityValue, streamCap: streamCap)
        }
    }

    /// One request; returns the body of a 200 response. 429 and 503 become `.rateLimited` with Retry-After; other statuses `.httpStatus`.
    /// `notAfter`: the caller's pre-send budget (D36-05). Waiting for a stream slot past it fails with `overloaded` at once, so a
    /// backlog in front of the pacer cannot hold queries until the outer timeout.
    func request(method: String, path: String, contentType: String? = nil, accept: String, body: Data? = nil,
                 notAfter: ContinuousClock.Instant? = nil, beforeWrite: (@Sendable () async throws -> Void)? = nil) async throws -> Data {
        guard isUsable else { throw DNSProxyError.closed }
        if let notAfter { try await gate.admit(by: notAfter) } else { guard try await gate.enter(deadline: nil) else { throw DNSProxyError.overloaded } }
        defer { Task { await gate.leave() } }
        var headers = HPACKHeaders()
        headers.add(name: ":method", value: method)
        headers.add(name: ":scheme", value: "https")
        headers.add(name: ":authority", value: authority)
        headers.add(name: ":path", value: path)
        headers.add(name: "accept", value: accept)
        if let contentType { headers.add(name: "content-type", value: contentType) }
        if let body { headers.add(name: "content-length", value: String(body.count)) }
        let stream: StreamChannel
        do {
            stream = try await mux.openStream { ch in
                ch.eventLoop.makeCompletedFuture { try StreamChannel(wrappingChannelSynchronously: ch) }
            }
        } catch { throw failure(error) }
        do {
            let reply: Data = try await stream.executeThenClose { inbound, outbound in
                // Pacing happens here, with the stream open and the request ready: the moment of the actual send, not before the
                // stream gate or the stream open (a wait there would bank an allowance that is then spent in a burst).
                try await beforeWrite?()
                try await outbound.write(.headers(.init(headers: headers, endStream: body == nil)))
                if let body { try await outbound.write(.data(.init(data: .byteBuffer(ByteBuffer(bytes: body)), endStream: true))) }
                var status: Int?
                var retryAfter: Double?
                var contentType: String?
                var out = Data()
                var ended = false
                for try await part in inbound {
                    switch part {
                    case .headers(let h):
                        if status == nil {
                            let code = Int(h.headers.first(name: ":status") ?? "") ?? 0
                            if (100..<200).contains(code) { continue }      // interim response
                            status = code
                            retryAfter = h.headers.first(name: "retry-after").flatMap { RetryAfter.seconds($0) }
                            contentType = h.headers.first(name: "content-type")
                        }
                        if h.endStream { ended = true }
                    case .data(let d):
                        if case .byteBuffer(let bb) = d.data {
                            guard out.count + bb.readableBytes <= Self.maxBody else { throw DNSProxyError.badResponse }
                            out.append(contentsOf: bb.readableBytesView)
                        }
                        if d.endStream { ended = true }
                    case .rstStream(let code): throw DNSProxyError.http2(code: UInt32(truncatingIfNeeded: code.networkCode))
                    default: break
                    }
                    if ended { break }
                }
                guard ended, let status else { throw DNSProxyError.closed }
                if status == 429 || status == 503 { throw DNSProxyError.rateLimited(retryAfter: retryAfter) }
                guard status == 200 else { throw DNSProxyError.httpStatus(status) }
                // RFC 8484 §4.2.1 / RFC 9230: the reply must be the media type that was asked for (not an HTML error page or portal).
                guard MediaType.matches(contentType, expected: accept) else { throw DNSProxyError.badResponse }
                return out
            }
            touch()
            return reply
        } catch { throw failure(error) }
    }

    /// DoH query (RFC 8484 GET): ID zero on the wire for cacheability (§4.1, a SHOULD), the caller's ID restored on the answer.
    /// B46-02: a SIG(0)-signed query keeps its own ID, because the signature covers it; its answer must then carry that ID.
    func exchange(_ query: Data, notAfter: ContinuousClock.Instant? = nil, beforeWrite: (@Sendable () async throws -> Void)? = nil) async throws -> Data {
        guard query.count >= 12 else { throw DNSProxyError.badResponse }
        var q = [UInt8](query)
        let id = (q[0], q[1])
        if !DNSWire.isSIG0Signed(q) { q[0] = 0; q[1] = 0 }
        let wireID = (q[0], q[1])
        let b64 = Data(q).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return try await finishDNS(try await request(method: "GET", path: Self.path(base: pathBase, dns: b64), accept: "application/dns-message", notAfter: notAfter, beforeWrite: beforeWrite), wireID: wireID, id: id)
    }
    var pathBase = "/dns-query"
    static func path(base: String, dns: String) -> String { base + (base.contains("?") ? "&" : "?") + "dns=" + dns }

    private func finishDNS(_ body: Data, wireID: (UInt8, UInt8), id: (UInt8, UInt8)) throws -> Data {
        var r = [UInt8](body)
        guard r.count >= 12, r[0] == wireID.0, r[1] == wireID.1 else { throw DNSProxyError.badResponse }
        r[0] = id.0; r[1] = id.1
        return Data(r)
    }

    /// Maps NIO errors; a dead connection is marked so the pool opens a new one.
    private func failure(_ error: Error) -> Error {
        if error is CancellationError || error is DNSProxyError { return error }
        if let e = error as? NIOHTTP2Errors.StreamError { return failure(e.baseError) }
        if let e = error as? NIOHTTP2Errors.StreamClosed { return DNSProxyError.http2(code: UInt32(truncatingIfNeeded: e.errorCode.networkCode)) }
        if error is NIOHTTP2Errors.CreatedStreamAfterGoaway { markUnusable(); return DNSProxyError.http2(code: 0) }
        if error is ChannelError || error is IOError { markUnusable(); return DNSProxyError.closed }
        if error is any NIOHTTP2Error { markUnusable(); return DNSProxyError.badResponse }   // any other protocol-level fault: do not reuse the connection
        return error
    }
}

enum MediaType {
    /// True when `header` names exactly `expected`, ignoring parameters and case. A missing header does not match.
    static func matches(_ header: String?, expected: String) -> Bool {
        guard let header else { return false }
        let base = header.split(separator: ";", maxSplits: 1).first.map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
        return base == expected.lowercased()
    }
}

enum RetryAfter {
    /// Retry-After (RFC 9110 §10.2.3): delay-seconds, or an HTTP-date relative to now. Capped by the caller.
    static func seconds(_ value: String, now: Date = Date()) -> Double? {
        let v = value.trimmingCharacters(in: .whitespaces)
        if let n = Double(v), n >= 0, n.isFinite { return n }
        for fmt in ["EEE, dd MMM yyyy HH:mm:ss zzz", "EEEE, dd-MMM-yy HH:mm:ss zzz", "EEE MMM d HH:mm:ss yyyy"] {
            let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "GMT"); f.dateFormat = fmt
            if let d = f.date(from: v) { return max(0, d.timeIntervalSince(now)) }
        }
        return nil
    }
}

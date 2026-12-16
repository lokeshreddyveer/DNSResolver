import DNSFilterCore
import Foundation
import Network
import Security

// MARK: HTTP/1.1 response parser

/// An incremental, strictly bounded HTTP/1.1 response reader for list downloads. It accepts what a list server legitimately sends
/// (Content-Length, chunked, or close-delimited bodies with identity encoding) and rejects everything ambiguous: a request-smuggling
/// shape (Content-Length with chunking, or conflicting lengths), any content coding, folded headers, oversized heads and bodies.
public struct HTTP1ResponseParser: Sendable {
    public struct Head: Equatable, Sendable {
        public var status: Int
        public var location: String?
        public var contentLength: Int?
        public var chunked: Bool
        /// The validators the response carried (one value each; header-safe or absent).
        public var validators = ListValidators()
        /// Retry-After in seconds, for a busy server.
        public var retryAfter: Int?
    }
    public enum Event: Equatable, Sendable { case head(Head), body(Data), done }

    public static let maxHead = 16 * 1024
    static let maxTrailers = 8 * 1024
    private enum State { case head, fixed(Int), chunkSize, chunk(Int), chunkEnd, trailers, untilClose, done }
    private var state = State.head
    private var buf = Data()
    private var total = 0
    private var trailerBytes = 0
    public let limit: Int
    public init(limit: Int) { self.limit = max(0, limit) }

    public mutating func feed(_ data: Data) throws -> [Event] {
        buf.append(data)
        var out: [Event] = []
        let crlf = Data([13, 10])
        loop: while true {
            switch state {
            case .head:
                guard let r = buf.range(of: Data([13, 10, 13, 10])) else {
                    if buf.count > Self.maxHead { throw ListFetchError.badResponse }
                    break loop
                }
                guard r.upperBound - buf.startIndex <= Self.maxHead else { throw ListFetchError.badResponse }
                let head = try Self.parseHead(buf[buf.startIndex..<r.lowerBound], limit: limit)
                buf = Data(buf[r.upperBound...])
                out.append(.head(head))
                if (300..<400).contains(head.status) || head.status == 204 { state = .done; out.append(.done); break loop }     // no body is read
                if head.chunked { state = .chunkSize }
                else if let n = head.contentLength { if n == 0 { state = .done; out.append(.done); break loop } else { state = .fixed(n) } }
                else { state = .untilClose }
            case .fixed(let n):
                guard !buf.isEmpty else { break loop }
                let take = min(n, buf.count)
                out.append(.body(Data(buf.prefix(take)))); buf = Data(buf.dropFirst(take)); total += take
                if take == n { state = .done; out.append(.done); break loop } else { state = .fixed(n - take) }
            case .chunkSize:
                guard let r = buf.range(of: crlf) else { if buf.count > 1024 { throw ListFetchError.badResponse }; break loop }
                let line = String(decoding: buf[buf.startIndex..<r.lowerBound], as: UTF8.self)
                buf = Data(buf[r.upperBound...])
                let hex = line.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)[0].trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
                guard !hex.isEmpty, hex.count <= 12, hex.allSatisfy(\.isHexDigit), let size = Int(hex, radix: 16) else { throw ListFetchError.badResponse }
                if size == 0 { state = .trailers } else {
                    guard total + size <= limit else { throw ListFetchError.tooLarge }
                    state = .chunk(size)
                }
            case .chunk(let n):
                guard !buf.isEmpty else { break loop }
                let take = min(n, buf.count)
                out.append(.body(Data(buf.prefix(take)))); buf = Data(buf.dropFirst(take)); total += take
                state = take == n ? .chunkEnd : .chunk(n - take)
            case .chunkEnd:
                guard buf.count >= 2 else { break loop }
                guard buf.prefix(2) == crlf else { throw ListFetchError.badResponse }
                buf = Data(buf.dropFirst(2)); state = .chunkSize
            case .trailers:
                guard let r = buf.range(of: crlf) else { if buf.count > Self.maxTrailers { throw ListFetchError.badResponse }; break loop }
                let n = r.lowerBound - buf.startIndex
                buf = Data(buf[r.upperBound...])
                if n == 0 { state = .done; out.append(.done); break loop }
                trailerBytes += n + 2
                guard trailerBytes <= Self.maxTrailers else { throw ListFetchError.badResponse }
            case .untilClose:
                if !buf.isEmpty { out.append(.body(buf)); total += buf.count; buf = Data() }
                break loop
            case .done:
                buf = Data(); break loop         // anything after the end of the response is ignored and never kept
            }
            if total > limit { throw ListFetchError.tooLarge }
        }
        if total > limit { throw ListFetchError.tooLarge }
        return out
    }

    /// The connection ended. Complete only for a close-delimited body, or when the response had already ended.
    public mutating func finishEOF() throws -> [Event] {
        switch state {
        case .untilClose: state = .done; return [.done]
        case .done: return []
        default: throw ListFetchError.badResponse          // cut short: a truncated list must never look like a whole one
        }
    }

    static func parseHead(_ raw: Data, limit: Int) throws -> Head {
        let text = String(decoding: raw, as: UTF8.self)
        var lines = text.components(separatedBy: "\r\n")
        let status = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: true)
        guard status.count >= 2, status[0].hasPrefix("HTTP/1."), status[0].count == 8, let code = Int(status[1]), (200..<600).contains(code) else { throw ListFetchError.badResponse }
        var headers: [String: [String]] = [:]
        for l in lines {
            guard let first = l.unicodeScalars.first, first != " ", first != "\t", let colon = l.firstIndex(of: ":"), colon != l.startIndex else { throw ListFetchError.badResponse }
            let name = String(l[l.startIndex..<colon]).lowercased()
            guard !name.contains(" "), !name.contains("\t") else { throw ListFetchError.badResponse }
            headers[name, default: []].append(String(l[l.index(after: colon)...]).trimmingCharacters(in: CharacterSet(charactersIn: " \t")))
        }
        var length: Int?
        if let values = headers["content-length"] {
            let distinct = Set(values)
            guard distinct.count == 1, let v = distinct.first, !v.isEmpty, v.count <= 15, v.allSatisfy(\.isASCII), v.allSatisfy(\.isNumber), let n = Int(v) else { throw ListFetchError.badResponse }
            guard n <= limit else { throw ListFetchError.tooLarge }
            length = n
        }
        var chunked = false
        if let te = headers["transfer-encoding"] {
            guard te.count == 1, te[0].lowercased() == "chunked", length == nil else { throw ListFetchError.badResponse }
            chunked = true
        }
        if let ce = headers["content-encoding"], !ce.allSatisfy({ $0.lowercased() == "identity" }) { throw ListFetchError.badResponse }
        var location: String?
        if let l = headers["location"] { guard l.count == 1 else { throw ListFetchError.badResponse }; location = l[0] }
        var head = Head(status: code, location: location, contentLength: length, chunked: chunked)
        // One value each; a repeated header is not trusted.
        func single(_ name: String) -> String? {
            guard let v = headers[name], v.count == 1 else { return nil }
            return v[0]
        }
        head.validators = ListValidators(etag: single("etag"), lastModified: single("last-modified"))
        if let r = single("retry-after"), let secs = RetryAfter.seconds(r) { head.retryAfter = Int(min(secs, 86_400 * 365).rounded(.up)) }
        return head
    }
}

// MARK: Name resolution through the encrypted resolver

/// Resolves a host name by asking the resolver the owner chose, over its own encrypted transport, with the bootstrap addresses it
/// already carries. It never touches the system resolver and never falls back to anything else: a failure is a failure.
public struct EncryptedNameResolver: Sendable {
    private let upstream: any DNSUpstream
    public static let maxAddresses = 8
    public init(upstream: any DNSUpstream) { self.upstream = upstream }

    static func makeQuery(_ host: String, type: UInt16, id: UInt16 = UInt16.random(in: 1...UInt16.max)) -> Data? {
        let labels = host.lowercased().split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty, host.utf8.count <= 253 else { return nil }
        var m: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for l in labels {
            guard (1...63).contains(l.utf8.count), l.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D || $0 == 0x5F }) else { return nil }
            m.append(UInt8(l.utf8.count)); m.append(contentsOf: l.utf8)
        }
        m.append(0); m.append(UInt8(type >> 8)); m.append(UInt8(type & 0xFF)); m.append(0); m.append(1)
        return Data(m)
    }

    /// Global-looking unicast addresses only: a resolver that answers a list host with 0.0.0.0 (it blocks the name) or a loopback or
    /// link-local address is not offering a server to download from.
    static func usable(_ a: String) -> Bool {
        if let v4 = IPv4Address(a) { return !(v4.isLoopback || v4.isMulticast || v4.isLinkLocal || v4.rawValue.allSatisfy { $0 == 0 }) }
        if let v6 = IPv6Address(a) { return !(v6.isLoopback || v6.isMulticast || v6.isLinkLocal || v6.rawValue.allSatisfy { $0 == 0 }) }
        return false
    }

    /// The addresses in a verified reply that belong to the question's name or to a CNAME chain that starts at it.
    static func addresses(in reply: [UInt8], for p: DNSWire.Parsed) -> [String] {
        var names: Set<[UInt8]> = [p.qname]
        for _ in 0..<8 {                                                            // a chain is followed a few hops, never unboundedly
            var grew = false
            for r in p.records where r.section == 0 && r.type == 5 {
                guard let o = DNSWire.name(reply, at: r.nameOffset)?.name, names.contains(o), let t = DNSWire.name(reply, at: r.rdataOffset)?.name else { continue }
                if names.insert(t).inserted { grew = true }
            }
            if !grew { break }
        }
        var out: [String] = []
        for r in p.records where r.section == 0 && (r.type == 1 || r.type == 28) {
            guard let o = DNSWire.name(reply, at: r.nameOffset)?.name, names.contains(o) else { continue }
            let bytes = Data(reply[r.rdataOffset..<(r.rdataOffset + r.rdataLength)])
            let text = r.type == 1 ? IPv4Address(bytes).map { "\($0)" } : IPv6Address(bytes).map { "\($0)" }
            if let text, usable(text), !out.contains(text) { out.append(text) }
        }
        return out
    }

    private func ask(_ host: String, type: UInt16) async throws -> [String] {
        guard let q = Self.makeQuery(host, type: type), let pq = DNSWire.parse(Array(q)) else { throw ListFetchError.resolution("invalid name") }
        let reply = Array(try await withTimeout(.seconds(8)) { try await upstream.query(q) })
        switch DNSWire.verify(query: pq, reply: reply) {
        case .answer(let rp): return Self.addresses(in: reply, for: rp)
        case .resolverError: throw ListFetchError.resolution("the resolver refused or failed")
        case .invalid: throw ListFetchError.resolution("unusable reply")
        }
    }

    /// IPv6 and IPv4 addresses, interleaved (so a network without one family tries the other quickly), at most `maxAddresses`.
    public func addresses(for host: String) async throws -> [String] {
        async let v6: [String]? = try? ask(host, type: 28)
        async let v4: [String]? = try? ask(host, type: 1)
        let (six, four) = (await v6 ?? [], await v4 ?? [])
        var out: [String] = []
        for i in 0..<max(six.count, four.count) {
            if i < six.count { out.append(six[i]) }
            if i < four.count { out.append(four[i]) }
        }
        guard !out.isEmpty else { throw ListFetchError.resolution("no usable address") }
        return Array(out.prefix(Self.maxAddresses))
    }
}

// MARK: HTTPS GET to a resolved address

/// Downloads over HTTPS without the system resolver: the host is resolved through the encrypted resolver, the connection goes to the
/// returned address, TLS carries the host name for SNI, and the certificate is validated explicitly as an SSL server for that host.
/// One connection at a time, a handful of addresses, five redirects, bounded time and bytes. Nothing is logged.
public final class EncryptedHTTPSTransport: ListTransport, @unchecked Sendable {
    public typealias Resolve = @Sendable (String) async throws -> [String]
    public struct Limits: Sendable {
        public var connect: Duration = .seconds(6)
        public var head: Duration = .seconds(20)
        public var idle: Duration = .seconds(30)
        public var total: Duration = .seconds(300)
        public var addressAttempts = 4
        public init() {}
    }
    private let resolve: Resolve
    private let limits: Limits
    private let anchors: [SecCertificate]?

    public convenience init(upstream: any DNSUpstream) {
        let r = EncryptedNameResolver(upstream: upstream)
        self.init(resolve: { try await r.addresses(for: $0) }, limits: Limits(), anchorsForTesting: nil)
    }
    init(resolve: @escaping Resolve, limits: Limits = Limits(), anchorsForTesting: [SecCertificate]?) {
        self.resolve = resolve; self.limits = limits; self.anchors = anchorsForTesting
    }

    private enum Step { case body(Data, ListValidators), redirect(String), notModified(ListValidators) }

    /// Globally routable unicast only. Private (RFC 1918), shared/CGNAT (RFC 6598), loopback, link-local, unique-local IPv6, unspecified,
    /// multicast, reserved, benchmarking and documentation ranges are not public; IPv4-mapped and NAT64 (64:ff9b::/96) addresses are
    /// judged by the IPv4 address they carry.
    /// Which of a hop's addresses may be contacted, and whether the hop is public. A hop with any public address is public and only its
    /// public addresses are used; a hop with none is local, which a public source may not redirect to.
    static func destinations(_ addresses: [String], requirePublic: Bool) throws -> (targets: [String], isPublic: Bool) {
        let publicOnes = addresses.filter(isPublic)
        if requirePublic, publicOnes.isEmpty { throw ListFetchError.redirectRefused }
        return publicOnes.isEmpty ? (addresses, false) : (publicOnes, true)
    }

    static func isPublic(_ a: String) -> Bool {
        func v4Public(_ b: [UInt8]) -> Bool {
            guard b.count == 4 else { return false }
            switch (b[0], b[1]) {
            case (0, _), (10, _), (127, _): return false
            case (100, 64...127), (169, 254), (172, 16...31), (192, 168), (198, 18...19): return false
            case (192, 0) where b[2] == 0 || b[2] == 2: return false       // IETF protocol assignments, TEST-NET-1
            case (198, 51) where b[2] == 100, (203, 0) where b[2] == 113: return false     // TEST-NET-2, TEST-NET-3
            default: return b[0] < 224                                       // multicast and reserved above
            }
        }
        if let v4 = IPv4Address(a) { return v4Public([UInt8](v4.rawValue)) }
        guard let v6 = IPv6Address(a) else { return false }
        let b = [UInt8](v6.rawValue)
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xff && b[11] == 0xff { return v4Public(Array(b[12..<16])) }     // ::ffff:a.b.c.d
        if b[0..<12] == [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] { return v4Public(Array(b[12..<16])) }           // 64:ff9b::/96
        if b.allSatisfy({ $0 == 0 }) || v6.isLoopback || v6.isMulticast || v6.isLinkLocal { return false }
        if b[0] & 0xfe == 0xfc { return false }                                                                              // fc00::/7
        if b[0] == 0x20, b[1] == 0x01, b[2] == 0x0d, b[3] == 0xb8 { return false }                                           // 2001:db8::/32
        return b[0] & 0xe0 == 0x20                                                                                           // 2000::/3 global unicast
    }
    private struct ConnectFailure: Error { let reason: ListFetchError }

    public func get(_ url: URL, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> Data {
        guard case .body(let d, _) = try await get(url, validators: nil, limit: limit, permit: permit) else { throw ListFetchError.badResponse }
        return d
    }

    /// With `validators`, the request for the resource they belong to (`ListValidators.scope`, else `url` itself) is conditional
    /// (If-None-Match, or If-Modified-Since without an entity tag), and a 304 from it is `.notModified` with the validators it
    /// carried. Other hops of a redirect chain are asked without them, and a 304 from such a hop is not a valid reply. The
    /// validators returned name the resource that answered.
    public func get(_ url: URL, validators: ListValidators?, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> ListFetchResult {
        let conditional = validators?.requestHeaders ?? []
        let deadline = ContinuousClock.now + limits.total
        var current = url
        var hops = 0
        // Redirect policy: a list whose first server has a public address is a public source. Its redirects may only lead to public
        // addresses, and private answers are never contacted (no public-to-private redirect, no rebinding to an internal host).
        // A deliberately configured local HTTPS source (a private literal, or a name whose every address is private) is allowed, with
        // the same certificate validation.
        var publicSource: Bool?
        while true {
            guard await permit() else { throw ListFetchError.notProtected }
            let here = ListValidators.scope(of: current)
            let ask = (validators?.scope ?? ListValidators.scope(of: url)) == here ? conditional : []
            let (step, hopIsPublic) = try await once(current, conditional: ask, limit: limit, deadline: deadline, permit: permit, requirePublic: publicSource == true)
            if publicSource == nil { publicSource = hopIsPublic }
            switch step {
            case .body(let d, var v): v.scope = here; return .body(d, v)
            case .notModified(var v): v.scope = here; return .notModified(v)
            case .redirect(let loc):
                hops += 1
                guard hops <= ListFetcher.maxRedirects, let next = URL(string: loc, relativeTo: current)?.absoluteURL, next.scheme == "https" else { throw ListFetchError.redirectRefused }
                current = next
            }
        }
    }

    private func remaining(_ deadline: ContinuousClock.Instant) throws -> Duration {
        let r = deadline - ContinuousClock.now
        guard r > .zero else { throw ListFetchError.timedOut }
        return r
    }
    private func timed<T: Sendable>(_ d: Duration, _ deadline: ContinuousClock.Instant, _ op: @escaping @Sendable () async throws -> T) async throws -> T {
        do { return try await withTimeout(min(d, try remaining(deadline)), op) }
        catch DNSProxyError.timeout { throw ListFetchError.timedOut }
    }

    private func once(_ url: URL, conditional: [(String, String)], limit: Int, deadline: ContinuousClock.Instant, permit: @escaping ListFetcher.Permit, requirePublic: Bool) async throws -> (Step, Bool) {
        guard url.scheme == "https", url.user == nil, url.password == nil, let rawHost = url.host(percentEncoded: false), !rawHost.isEmpty else { throw ListFetchError.insecure }
        let host = rawHost.lowercased()
        let port = url.port ?? 443
        guard (1...65535).contains(port) else { throw ListFetchError.insecure }
        let literal = IPv4Address(host) != nil || IPv6Address(host) != nil
        let addresses: [String]
        if literal { addresses = [host] }
        else {
            do { addresses = try await timed(.seconds(20), deadline) { try await self.resolve(host) } }
            catch let e as ListFetchError { throw e }
            catch is CancellationError { throw CancellationError() }
            catch { throw ListFetchError.resolution("lookup failed") }
        }
        guard !addresses.isEmpty else { throw ListFetchError.resolution("no usable address") }
        let (targets, hopIsPublic) = try Self.destinations(addresses, requirePublic: requirePublic)
        var comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let path = (comps?.percentEncodedPath.isEmpty ?? true) ? "/" : comps!.percentEncodedPath
        comps = nil
        let query = url.query(percentEncoded: true).map { "?\($0)" } ?? ""
        let hostHeader = port == 443 ? (host.contains(":") ? "[\(host)]" : host) : "\(host.contains(":") ? "[\(host)]" : host):\(port)"
        // Validator values are visible ASCII only (`ListValidators`), so they cannot add a header line.
        let extra = conditional.map { "\($0.0): \($0.1)\r\n" }.joined()
        let request = Data("GET \(path)\(query) HTTP/1.1\r\nHost: \(hostHeader)\r\nUser-Agent: DNS Resolver\r\nAccept: text/plain, */*;q=0.1\r\nAccept-Encoding: identity\r\n\(extra)Connection: close\r\n\r\n".utf8)
        var last: ListFetchError = .unreachable
        for address in targets.prefix(limits.addressAttempts) {
            guard await permit() else { throw ListFetchError.notProtected }
            do { return (try await attempt(address: address, port: port, host: host, literal: literal, request: request, conditional: !conditional.isEmpty,
                                           limit: limit, deadline: deadline, permit: permit), hopIsPublic) }
            catch let f as ConnectFailure { last = f.reason; if f.reason == .certificate { throw f.reason } }     // another address, same validation
        }
        throw last
    }

    /// The trust policy for one list server (D36-01): a TLS server certificate for exactly `host`, evaluated against the system's
    /// roots with chain, date and name checks, and with network fetching of missing certificates switched off. A server that does
    /// not send its intermediates then fails securely instead of the system trust service fetching them (AIA) outside the
    /// encrypted-resolution path. Returns false, and the connection is refused, if the setting cannot be applied. This does not
    /// claim to suppress every networking action the OS trust service might take (revocation is the system's own policy).
    static func configureTrust(_ trust: SecTrust, host: String) -> Bool {
        guard SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString)) == errSecSuccess else { return false }
        return SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess
    }

    private func attempt(address: String, port: Int, host: String, literal: Bool, request: Data, conditional: Bool, limit: Int,
                         deadline: ContinuousClock.Instant, permit: @escaping ListFetcher.Permit) async throws -> Step {
        let tls = NWProtocolTLS.Options()
        if !literal { sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host) }
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        #if DEBUG
        let anchors = self.anchors
        #endif
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trustRef, complete in
            let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
            #if DEBUG
            if let anchors { SecTrustSetAnchorCertificates(trust, anchors as CFArray); SecTrustSetAnchorCertificatesOnly(trust, true) }
            #endif
            guard EncryptedHTTPSTransport.configureTrust(trust, host: host) else { complete(false); return }
            var err: CFError?
            complete(SecTrustEvaluateWithError(trust, &err))
        }, DispatchQueue(label: "dnsresolver.list.verify"))
        let tcp = NWProtocolTCP.Options(); tcp.noDelay = true; tcp.connectionTimeout = max(1, Int(limits.connect / .seconds(1)))
        // Only an address may be connected to: a name here would be resolved by the system, the one thing this path must never do.
        guard IPv4Address(address) != nil || IPv6Address(address) != nil else { throw ListFetchError.resolution("not an address") }
        let conn = NWConnection(host: NetIO.endpointHost(address), port: NWEndpoint.Port(rawValue: UInt16(port)) ?? 443, using: NWParameters(tls: tls, tcp: tcp))
        return try await withTaskCancellationHandler {
            defer { conn.cancel() }
            do { try await timed(limits.connect + .seconds(2), deadline) { try await NWReady.ready(conn) } }
            catch let e as NWError { if case .tls = e { throw ConnectFailure(reason: .certificate) }; throw ConnectFailure(reason: .unreachable) }
            catch is CancellationError { throw CancellationError() }
            catch { throw ConnectFailure(reason: .unreachable) }
            try await timed(.seconds(10), deadline) {
                try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                    let once = Once(c)
                    conn.send(content: request, completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
                }
            }
            var parser = HTTP1ResponseParser(limit: limit)
            var body = Data(), sinceCheck = 0
            var head: HTTP1ResponseParser.Head?
            let began = ContinuousClock.now
            while true {
                let wait = head == nil ? min(limits.head - (ContinuousClock.now - began), limits.idle) : limits.idle
                guard wait > .zero else { throw ListFetchError.timedOut }
                let (chunk, complete): (Data, Bool) = try await timed(wait, deadline) {
                    try await withCheckedThrowingContinuation { (c: CheckedContinuation<(Data, Bool), Error>) in
                        let once = Once(c)
                        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { d, _, done, e in
                            if let e { once.fail(e) } else { once.resume((d ?? Data(), done)) }
                        }
                    }
                }
                var events = try parser.feed(chunk)
                if complete { events += try parser.finishEOF() }
                for ev in events {
                    switch ev {
                    case .head(let h):
                        head = h
                        if h.status == 304 {
                            guard conditional else { throw ListFetchError.badResponse }
                            return .notModified(h.validators)
                        }
                        if (300..<400).contains(h.status) {
                            guard [301, 302, 303, 307, 308].contains(h.status), let l = h.location else { throw ListFetchError.redirectRefused }
                            return .redirect(l)
                        }
                        if h.status == 429 || h.status == 503 { throw ListFetchError.busy(h.status, retryAfter: h.retryAfter) }
                        guard h.status == 200 else { throw ListFetchError.status(h.status) }
                    case .body(let d):
                        body.append(d); sinceCheck += d.count
                        if sinceCheck >= 256 * 1024 { sinceCheck = 0; guard await permit() else { throw ListFetchError.notProtected } }
                    case .done:
                        return .body(body, head?.validators ?? ListValidators())
                    }
                }
                if complete { throw ListFetchError.badResponse }
            }
        } onCancel: { conn.cancel() }
    }
}

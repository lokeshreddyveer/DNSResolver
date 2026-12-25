import DNSCore
import Foundation
import Network

/// DNS over HTTP/3 (RFC 9114 over QUIC) with a deliberately tiny HTTP/3 and QPACK subset:
/// requests use only the static QPACK table (dynamic table capacity 0), responses are parsed for status and body.
/// Network.framework has no HTTP/3 client for raw connections, so this sits on `NWProtocolQUIC` directly.
public actor DoH3Client: DNSUpstream {
    private let config: DNSProxyConfiguration
    private let session: QUICSession

    public init(config: DNSProxyConfiguration, idleClose: Duration = .seconds(30)) {
        self.config = config
        session = QUICSession(alpn: "h3", addresses: config.addresses, port: config.port, serverName: config.serverName, idleClose: idleClose) { g in
            try await H3.openControlStream(g)
        }
    }

    public func close() async { await session.close() }
    public func networkPathChanged() async { await session.networkPathChanged() }

    public func query(_ message: Data) async throws -> Data {
        guard message.count >= 12, message.count <= 65_535 else { throw DNSProxyError.badResponse }
        // Phase 5 Batch D: every ordinary query is padded (RFC 7830, RFC 8467 §4.1) before it is handed to the session.
        let (padded, plan) = QueryPadding.pad(message)
        return try QueryPadding.restore(try await exchangeQuery(padded), plan)
    }

    private func exchangeQuery(_ message: Data) async throws -> Data {
        let (authority, path) = (self.authority, config.path)
        return try await session.perform(attempts: 3, query: message) { g in
            let body: Data
            do { body = try await H3.post(g, authority: authority, path: path, body: message) }
            catch H3.Failure.limited(let r) { throw DNSProxyError.rateLimited(retryAfter: r) }
            guard body.count >= 12, DNSMessage.id(body) == DNSMessage.id(message) else { throw DNSProxyError.badResponse }
            return body
        }
    }

    public func transportSnapshot() async -> TransportTelemetry.Snapshot? { await session.transportSnapshot() }

    private var authority: String { config.port == 443 ? config.serverName : "\(config.serverName):\(config.port)" }
}

enum H3 {
    enum Failure: Error, Equatable, Sendable { case protocolError, status(Int), limited(retryAfter: Double?) }

    // MARK: Variable-length integers (RFC 9000 §16)

    static func varint(_ v: Int) -> [UInt8] {
        switch v {
        case 0..<64: [UInt8(v)]
        case 64..<16_384: [UInt8(0x40 | (v >> 8)), UInt8(v & 0xff)]
        default: [UInt8(0x80 | (v >> 24)), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
        }
    }

    static func readVarint(_ b: [UInt8], _ i: inout Int) -> Int? {
        guard i < b.count else { return nil }
        let n = 1 << Int(b[i] >> 6)
        guard i + n <= b.count else { return nil }
        var v = Int(b[i] & 0x3f)
        for k in 1..<n { v = v << 8 | Int(b[i + k]) }
        i += n
        return v
    }

    // MARK: QPACK (static table only)

    /// QPACK prefixed integer (RFC 9204 §4.1.1 / RFC 7541 §5.1).
    static func prefixed(_ v: Int, bits: Int, flags: UInt8) -> [UInt8] {
        let max = (1 << bits) - 1
        if v < max { return [flags | UInt8(v)] }
        var out = [flags | UInt8(max)]
        var r = v - max
        while r >= 128 { out.append(UInt8(r & 0x7f) | 0x80); r >>= 7 }
        out.append(UInt8(r))
        return out
    }

    static func readPrefixed(_ b: [UInt8], _ i: inout Int, bits: Int) -> Int? {
        guard i < b.count else { return nil }
        let max = (1 << bits) - 1
        var v = Int(b[i]) & max; i += 1
        guard v == max else { return v }
        var shift = 0
        while i < b.count, shift < 28 {
            let x = Int(b[i]); i += 1
            v += (x & 0x7f) << shift
            if x & 0x80 == 0 { return v }
            shift += 7
        }
        return nil
    }

    static func requestHeaders(authority: String, path: String, bodyLength: Int) -> [UInt8] {
        var out: [UInt8] = [0x00, 0x00]                    // required insert count 0, base 0
        out.append(0xD4)                                   // :method POST (static 20)
        out.append(0xD7)                                   // :scheme https (static 23)
        out += prefixed(0, bits: 4, flags: 0x50)           // :authority, name ref static 0
        out += prefixed(authority.utf8.count, bits: 7, flags: 0) + Array(authority.utf8)
        out += prefixed(1, bits: 4, flags: 0x50)           // :path, name ref static 1
        out += prefixed(path.utf8.count, bits: 7, flags: 0) + Array(path.utf8)
        func literal(_ name: String, _ value: String) {
            out += prefixed(name.utf8.count, bits: 3, flags: 0x20) + Array(name.utf8)
            out += prefixed(value.utf8.count, bits: 7, flags: 0) + Array(value.utf8)
        }
        literal("accept", "application/dns-message")
        literal("content-type", "application/dns-message")
        literal("content-length", String(bodyLength))
        return out
    }

    /// Extracts the `:status` code from an encoded field section, or nil if it uses features we never advertise.
    static func status(from block: [UInt8]) -> Int? { fields(from: block)?.status }

    /// `:status` and `retry-after` (RFC 9110 §10.2.3, seconds or an HTTP date) from a field section. Retry-After is not in the QPACK
    /// static table, so it arrives as a literal-name field, with the name and value Huffman coded or not. Nil if the section needs
    /// the dynamic table, which this client never enables (RFC 9204 §3.2).
    static func fields(from block: [UInt8]) -> (status: Int?, retryAfter: Double?, contentType: String?)? {
        var i = 0
        guard readPrefixed(block, &i, bits: 8) == 0 else { return nil }          // required insert count must be 0
        guard readPrefixed(block, &i, bits: 7) != nil else { return nil }        // delta base
        var status: Int?
        var retryAfter: Double?
        var contentType: String?
        while i < block.count {
            let b = block[i]
            if b & 0x80 != 0 {                                                   // indexed
                guard b & 0x40 != 0, let idx = readPrefixed(block, &i, bits: 6) else { return nil }
                // QPACK static table (RFC 9204 Appendix A): 24-28 and 63-71 are the :status entries.
                if idx == 44 { contentType = "application/dns-message" }                  // static entry 44: content-type: application/dns-message
                else if (45...54).contains(idx) { contentType = "other" }                // the other static content-type values
                else if (24...28).contains(idx) { status = [103, 200, 304, 404, 503][idx - 24] }
                else if (63...71).contains(idx) { status = [100, 204, 206, 302, 400, 403, 421, 425, 500][idx - 63] }
            } else if b & 0xC0 == 0x40 {                                         // literal, name reference
                let isStatus: Bool
                guard b & 0x10 != 0 else { return nil }                          // dynamic reference
                guard let idx = readPrefixed(block, &i, bits: 4) else { return nil }
                isStatus = (24...28).contains(idx) || (63...71).contains(idx)
                guard let (value, huffman) = readString(block, &i) else { return nil }
                if isStatus { status = huffman ? huffmanDigits(value) : Int(String(decoding: value, as: UTF8.self)) }
                else if (44...54).contains(idx), let v = huffman ? HPACKHuffman.decode(value) : value { contentType = String(decoding: v, as: UTF8.self) }
            } else if b & 0xE0 == 0x20 {                                         // literal, literal name
                let nameHuffman = b & 0x08 != 0
                guard let n = readPrefixed(block, &i, bits: 3), i + n <= block.count else { return nil }
                let rawName = Array(block[i..<(i + n)]); i += n
                guard let (value, valueHuffman) = readString(block, &i) else { return nil }
                let name = nameHuffman ? HPACKHuffman.decode(rawName) : rawName
                if let name, let v = valueHuffman ? HPACKHuffman.decode(value) : value {
                    switch String(decoding: name, as: UTF8.self).lowercased() {
                    case "retry-after": retryAfter = RetryAfter.seconds(String(decoding: v, as: UTF8.self))
                    case "content-type": contentType = String(decoding: v, as: UTF8.self)
                    default: break
                    }
                }
            } else { return nil }                                                // post-base forms need a dynamic table
        }
        return (status, retryAfter, contentType)
    }

    private static func readString(_ b: [UInt8], _ i: inout Int) -> (value: [UInt8], huffman: Bool)? {
        guard i < b.count else { return nil }
        let huffman = b[i] & 0x80 != 0
        guard let n = readPrefixed(b, &i, bits: 7), i + n <= b.count else { return nil }
        defer { i += n }
        return (Array(b[i..<i + n]), huffman)
    }

    /// Decodes a Huffman string made only of digits (all a status code needs).
    static func huffmanDigits(_ data: [UInt8]) -> Int? {
        var bits: [UInt8] = []
        for byte in data { for k in stride(from: 7, through: 0, by: -1) { bits.append((byte >> UInt8(k)) & 1) } }
        var out = ""
        var i = 0
        while i + 5 <= bits.count {
            func take(_ n: Int) -> Int? { i + n <= bits.count ? bits[i..<i + n].reduce(0) { $0 << 1 | Int($1) } : nil }
            if let v = take(5), v <= 2 { out.append(Character(UnicodeScalar(UInt8(48 + v)))); i += 5; continue }
            if let v = take(6), (0b011001...0b011111).contains(v) { out.append(Character(UnicodeScalar(UInt8(48 + 3 + v - 0b011001)))); i += 6; continue }
            break
        }
        let rest = bits[i...]
        guard rest.count < 8, rest.allSatisfy({ $0 == 1 }) else { return nil }   // EOS padding only
        return Int(out)
    }

    // MARK: Frames

    static func frame(_ type: Int, _ payload: [UInt8]) -> [UInt8] { varint(type) + varint(payload.count) + payload }

    /// Sends the client control stream with an empty SETTINGS frame (all defaults: QPACK dynamic table off).
    static func openControlStream(_ g: NWConnectionGroup) async throws {
        let q = NWProtocolQUIC.Options(alpn: ["h3"])
        q.direction = .unidirectional
        guard let s = NWConnection(from: g, using: q) else { throw DNSProxyError.closed }
        try await NWReady.ready(s, failOnWaiting: false)
        let data = Data(varint(0x00) + frame(0x04, []))
        // Left open on purpose: closing a control stream is a connection error. It is released with the connection.
        controlStreams.add(s)
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            let once = Once(c)
            s.send(content: data, contentContext: .defaultMessage, isComplete: false, completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
        }
    }

    static func post(_ g: NWConnectionGroup, authority: String, path: String, body: Data) async throws -> Data {
        guard let s = NWConnection(from: g) else { throw DNSProxyError.closed }
        return try await withTimeout(.seconds(5)) {
            try await withTaskCancellationHandler {
                defer { s.cancel() }
                try await NWReady.ready(s, failOnWaiting: false)
                try SendPermit.check()                     // B46-01: the stream open may have waited; nothing is written if withdrawn
                let req = Data(frame(0x01, requestHeaders(authority: authority, path: path, bodyLength: body.count)) + frame(0x00, [UInt8](body)))
                try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                    let once = Once(c)
                    s.send(content: req, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
                }
                var buf = [UInt8]()
                while true {
                    let (chunk, done): (Data, Bool) = try await withCheckedThrowingContinuation { c in
                        let once = Once(c)
                        s.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { d, _, complete, e in
                            if let e { once.fail(e) } else { once.resume((d ?? Data(), complete)) }
                        }
                    }
                    buf += chunk
                    if buf.count > 140_000 { throw DNSProxyError.badResponse }
                    if done { break }
                }
                return try parseResponse(buf)
            } onCancel: { s.cancel() }
        }
    }

    /// Reads HEADERS then DATA frames (RFC 9114 §4.1): the final HEADERS must come first, DATA never before it, frames that HTTP/2
    /// had and HTTP/3 does not are errors (§7.2.8), unknown types are ignored (§9), and a 200 must say it carries a DNS message.
    static func parseResponse(_ b: [UInt8]) throws -> Data {
        // RFC 9114 §4.1: zero or more interim (1xx) HEADERS, one final HEADERS, then DATA frames, then optionally trailing HEADERS.
        enum Phase { case interim, body, trailers }
        var phase = Phase.interim
        var i = 0
        var status: Int?
        var retryAfter: Double?
        var contentType: String?
        var body = [UInt8]()
        while i < b.count {
            guard let type = readVarint(b, &i), let len = readVarint(b, &i), len <= b.count - i else { throw DNSProxyError.badResponse }
            let payload = Array(b[i..<i + len]); i += len
            switch type {
            case 0x01:
                guard let f = Self.fields(from: payload) else { throw DNSProxyError.badResponse }
                switch phase {
                case .interim:
                    status = f.status
                    guard let s = f.status else { throw DNSProxyError.badResponse }       // a response needs :status
                    if s >= 200 { phase = .body; contentType = f.contentType; if let r = f.retryAfter { retryAfter = r } }
                case .body: phase = .trailers                                                // trailing fields: parsed, never acted on
                case .trailers: throw DNSProxyError.badResponse                              // nothing may follow the trailers
                }
            case 0x00:
                guard phase == .body else { throw DNSProxyError.badResponse }                // DATA before the final HEADERS, or after trailers
                body += payload
            // Frames that exist only on a control stream, and HTTP/2 frame types HTTP/3 does not have, are H3_FRAME_UNEXPECTED here
            // (§7.2.8): CANCEL_PUSH 0x03, SETTINGS 0x04, PUSH_PROMISE 0x05 (this client never allows push), GOAWAY 0x07, MAX_PUSH_ID 0x0d.
            case 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d: throw DNSProxyError.badResponse
            default: break                                                                   // unknown types are ignored (§9)
            }
        }
        if status == 429 || status == 503 { throw Failure.limited(retryAfter: retryAfter) }
        guard status == 200 else { throw Failure.status(status ?? 0) }
        guard phase != .interim else { throw DNSProxyError.badResponse }
        guard MediaType.matches(contentType, expected: "application/dns-message") else { throw DNSProxyError.badResponse }
        return Data(body)
    }

    /// Keeps the control streams alive for as long as the process runs; streams die with their connection group.
    final class StreamBag: @unchecked Sendable {
        private let lock = NSLock(); private var items: [NWConnection] = []
        func add(_ c: NWConnection) {
            lock.lock(); defer { lock.unlock() }
            items.removeAll { if case .cancelled = $0.state { return true }; if case .failed = $0.state { return true }; return false }
            items.append(c)
        }
    }
    static let controlStreams = StreamBag()
}

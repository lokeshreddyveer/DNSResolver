import Foundation

/// A parsed `sdns://` DNS stamp (https://dnscrypt.info/stamps-specifications).
/// Parsing is strict and bounded: any malformed input throws, nothing crashes, nothing is guessed.
public struct DNSStamp: Equatable, Sendable {
    public enum Kind: UInt8, Sendable {
        case plain = 0x00, dnscrypt = 0x01, doh = 0x02, dot = 0x03, doq = 0x04, odohTarget = 0x05
        case dnscryptRelay = 0x81, odohRelay = 0x85
    }

    public struct Properties: OptionSet, Equatable, Sendable {
        public let rawValue: UInt64
        public init(rawValue: UInt64) { self.rawValue = rawValue }
        public static let dnssec = Properties(rawValue: 1)
        public static let noLogs = Properties(rawValue: 2)
        public static let noFilter = Properties(rawValue: 4)
    }

    public var kind: Kind
    public var properties: Properties = []
    public var address = ""          // "ip", "ip:port", "[v6]:port" or empty
    public var publicKey = Data()    // DNSCrypt: 32-byte Ed25519 key
    public var hashes: [Data] = []   // DoH/DoT/DoQ: SHA-256 SPKI/certificate hashes (informational pins)
    public var hostname = ""         // DoH/DoT/DoQ/ODoH target/relay host (may carry ":port")
    public var path = ""             // DoH / ODoH path
    public var providerName = ""     // DNSCrypt
    public var bootstrap: [String] = []

    public enum ParseError: Error, Equatable, LocalizedError, Sendable {
        case notAStamp, tooLong, badBase64, truncated, unknownKind(UInt8), invalid(String), trailingBytes

        public var errorDescription: String? {
            switch self {
            case .notAStamp: "Not a DNS stamp. It must start with sdns://"
            case .tooLong: "This stamp is too long."
            case .badBase64: "The stamp is not valid base64."
            case .truncated: "The stamp is cut short."
            case .unknownKind(let b): "Unsupported stamp type 0x" + String(b, radix: 16)
            case .invalid(let s): s
            case .trailingBytes: "The stamp has extra data at the end."
            }
        }
    }

    public static let maxLength = 4096

    public init(kind: Kind) { self.kind = kind }

    public static func parse(_ text: String) throws -> DNSStamp {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.lowercased().hasPrefix("sdns://") else { throw ParseError.notAStamp }
        guard t.utf8.count <= maxLength else { throw ParseError.tooLong }
        var b64 = String(t.dropFirst(7)).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        b64 = b64.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        guard b64.unicodeScalars.allSatisfy({ ($0.value < 128) && (CharacterSet.alphanumerics.contains($0) || $0 == "+" || $0 == "/") }) else { throw ParseError.badBase64 }
        while b64.count % 4 != 0 { b64 += "=" }
        guard let raw = Data(base64Encoded: b64), !raw.isEmpty else { throw ParseError.badBase64 }
        var r = Reader(raw)
        let kb = try r.byte()
        guard let kind = Kind(rawValue: kb) else { throw ParseError.unknownKind(kb) }
        var s = DNSStamp(kind: kind)
        switch kind {
        case .plain:
            s.properties = Properties(rawValue: try r.u64())
            s.address = try r.lp()
        case .dnscrypt:
            s.properties = Properties(rawValue: try r.u64())
            s.address = try r.lp()
            s.publicKey = try r.lpData()
            s.providerName = try r.lp()
            guard s.publicKey.count == 32 else { throw ParseError.invalid("The provider key must be 32 bytes.") }
            guard !s.providerName.isEmpty else { throw ParseError.invalid("Missing provider name.") }
        case .doh:
            s.properties = Properties(rawValue: try r.u64())
            s.address = try r.lp(); s.hashes = try r.vlp(); s.hostname = try r.lp(); s.path = try r.lp()
            if !r.done { s.bootstrap = try r.vlp().map { String(decoding: $0, as: UTF8.self) } }
        case .dot, .doq:
            s.properties = Properties(rawValue: try r.u64())
            s.address = try r.lp(); s.hashes = try r.vlp(); s.hostname = try r.lp()
            if !r.done { s.bootstrap = try r.vlp().map { String(decoding: $0, as: UTF8.self) } }
        case .odohTarget:
            s.properties = Properties(rawValue: try r.u64())
            s.hostname = try r.lp(); s.path = try r.lp()
        case .dnscryptRelay:
            s.address = try r.lp()
        case .odohRelay:
            s.properties = Properties(rawValue: try r.u64())
            s.address = try r.lp(); s.hashes = try r.vlp(); s.hostname = try r.lp(); s.path = try r.lp()
            if !r.done { s.bootstrap = try r.vlp().map { String(decoding: $0, as: UTF8.self) } }
        }
        guard r.done else { throw ParseError.trailingBytes }
        if kind != .plain, kind != .dnscrypt, kind != .dnscryptRelay, s.hostname.isEmpty, s.address.isEmpty {
            throw ParseError.invalid("The stamp has no host.")
        }
        return s
    }

    /// Serialises back to `sdns://`.
    public func encoded() -> String {
        var d = Data([kind.rawValue])
        func u64(_ v: UInt64) { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        func lp(_ s: String) { let b = Array(s.utf8); d.append(UInt8(min(b.count, 255))); d.append(contentsOf: b.prefix(255)) }
        func lpd(_ b: Data) { d.append(UInt8(min(b.count, 255))); d.append(b.prefix(255)) }
        func vlp(_ items: [Data]) {
            if items.isEmpty { d.append(0); return }
            for (i, it) in items.enumerated() { d.append(UInt8(min(it.count, 127)) | (i < items.count - 1 ? 0x80 : 0)); d.append(it.prefix(127)) }
        }
        switch kind {
        case .plain: u64(properties.rawValue); lp(address)
        case .dnscrypt: u64(properties.rawValue); lp(address); lpd(publicKey); lp(providerName)
        case .doh: u64(properties.rawValue); lp(address); vlp(hashes); lp(hostname); lp(path); if !bootstrap.isEmpty { vlp(bootstrap.map { Data($0.utf8) }) }
        case .dot, .doq: u64(properties.rawValue); lp(address); vlp(hashes); lp(hostname); if !bootstrap.isEmpty { vlp(bootstrap.map { Data($0.utf8) }) }
        case .odohTarget: u64(properties.rawValue); lp(hostname); lp(path)
        case .dnscryptRelay: lp(address)
        case .odohRelay: u64(properties.rawValue); lp(address); vlp(hashes); lp(hostname); lp(path); if !bootstrap.isEmpty { vlp(bootstrap.map { Data($0.utf8) }) }
        }
        let b64 = d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").trimmingCharacters(in: CharacterSet(charactersIn: "="))
        return "sdns://" + b64
    }

    // MARK: Host/port helpers

    /// Splits "host", "host:port", "ip:port" or "[v6]:port" into (host, port).
    public static func splitHostPort(_ s: String) -> (host: String, port: UInt16?) {
        if s.hasPrefix("["), let close = s.firstIndex(of: "]") {
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            if rest.hasPrefix(":"), let p = UInt16(rest.dropFirst()) { return (host, p) }
            return (host, nil)
        }
        if s.filter({ $0 == ":" }).count == 1, let i = s.firstIndex(of: ":"), let p = UInt16(s[s.index(after: i)...]) {
            return (String(s[..<i]), p)
        }
        return (s, nil)
    }

    private static func isIP(_ s: String) -> Bool { DNSValidator.canonicalAddress(s) != nil }

    /// The resolver endpoint this stamp describes. Relay stamps and plain stamps without an address return nil.
    public func endpoint() -> ResolverEndpoint? {
        let addrHost = Self.splitHostPort(address)
        let boot = ([addrHost.host].filter { !$0.isEmpty && Self.isIP($0) } + bootstrap.map { Self.splitHostPort($0).host }.filter(Self.isIP)).removingDuplicates()
        let hostPort = Self.splitHostPort(hostname)
        switch kind {
        case .plain:
            guard Self.isIP(addrHost.host) else { return nil }
            return .cleartext([addrHost.host])
        case .dnscrypt:
            guard !addrHost.host.isEmpty else { return nil }
            return .dnscrypt(addresses: [addrHost.host], providerName: providerName, publicKey: publicKey.map { String(format: "%02x", $0) }.joined(), port: addrHost.port)
        case .doh:
            let h = hostPort.host.contains(":") ? "[\(hostPort.host)]" : hostPort.host
            let port = hostPort.port.map { ":\($0)" } ?? ""
            let p = path.hasPrefix("/") ? path : "/" + path
            return .doh("https://\(h)\(port)\(p)", bootstrap: boot)
        case .dot:
            var e = ResolverEndpoint.dot(hostPort.host, bootstrap: boot)
            if let p = hostPort.port, p != 853 { e.port = p }   // a custom port runs in the DNS proxy
            return e
        case .doq:
            return .doq(hostPort.host, bootstrap: boot, port: hostPort.port ?? addrHost.port)
        case .odohTarget, .odohRelay, .dnscryptRelay:
            return nil
        }
    }
}

private extension Array where Element: Hashable {
    func removingDuplicates() -> [Element] { var seen = Set<Element>(); return filter { seen.insert($0).inserted } }
}

private struct Reader {
    let d: Data; var i: Int
    init(_ d: Data) { self.d = d; i = d.startIndex }
    var done: Bool { i >= d.endIndex }
    mutating func byte() throws -> UInt8 {
        guard i < d.endIndex else { throw DNSStamp.ParseError.truncated }
        defer { i += 1 }; return d[i]
    }
    mutating func u64() throws -> UInt64 {
        guard d.endIndex - i >= 8 else { throw DNSStamp.ParseError.truncated }
        var v: UInt64 = 0
        for k in 0..<8 { v |= UInt64(d[i + k]) << (8 * UInt64(k)) }
        i += 8; return v
    }
    mutating func lpData() throws -> Data {
        let n = Int(try byte())
        guard d.endIndex - i >= n else { throw DNSStamp.ParseError.truncated }
        defer { i += n }; return Data(d[i..<i + n])
    }
    mutating func lp() throws -> String {
        let b = try lpData()
        guard let s = String(data: b, encoding: .utf8), !s.unicodeScalars.contains(where: { $0.value < 0x20 }) else { throw DNSStamp.ParseError.invalid("The stamp contains an invalid text field.") }
        return s
    }
    /// Variable-length set: each length byte's top bit means "another item follows". An empty set is a single 0 byte.
    mutating func vlp() throws -> [Data] {
        var out: [Data] = []
        var more = true
        while more {
            let l = try byte()
            more = l & 0x80 != 0
            let n = Int(l & 0x7f)
            guard d.endIndex - i >= n else { throw DNSStamp.ParseError.truncated }
            if n > 0 { out.append(Data(d[i..<i + n])) }
            i += n
            guard out.count <= 16 else { throw DNSStamp.ParseError.invalid("Too many entries in the stamp.") }
        }
        return out
    }
}

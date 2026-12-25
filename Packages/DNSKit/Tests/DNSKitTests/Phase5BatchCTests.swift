import Foundation
import Network
import Security
import Testing
@testable import DNSFilterCore
@testable import DNSProxyCore

/// Phase 5 Batch C: TLS version and cipher policy, certificate validation and missing-intermediate fetching.
/// Loopback fixtures only: certificates are generated per run with the system's openssl, trusted only through the test-only anchors of
/// the clients (never installed, never added to a keychain), and every server listens on 127.0.0.1.

// MARK: ClientHello capture

/// What a TLS client offered, read from its first flight by a plain TCP listener that never answers.
struct ClientHello: Sendable {
    var legacyVersion: UInt16 = 0
    var cipherSuites: [UInt16] = []
    var supportedVersions: [UInt16] = []
    var serverName: String?
    var alpn: [String] = []
    var groups: [UInt16] = []

    /// Parses one TLS record carrying a ClientHello (RFC 8446 §4.1.2). nil when the bytes are not one.
    static func parse(_ b: [UInt8]) -> ClientHello? {
        func u16(_ i: Int) -> Int? { i + 2 <= b.count ? Int(b[i]) << 8 | Int(b[i + 1]) : nil }
        guard b.count > 9, b[0] == 22, b[5] == 1 else { return nil }
        var h = ClientHello()
        var i = 9
        guard let lv = u16(i) else { return nil }
        h.legacyVersion = UInt16(lv); i += 2 + 32
        guard i < b.count else { return nil }
        i += 1 + Int(b[i])                                                   // session id
        guard let cl = u16(i) else { return nil }
        i += 2
        for k in stride(from: i, to: i + cl, by: 2) { if let s = u16(k) { h.cipherSuites.append(UInt16(s)) } }
        i += cl
        guard i < b.count else { return nil }
        i += 1 + Int(b[i])                                                   // compression methods
        guard let el = u16(i) else { return h }
        i += 2
        let end = min(b.count, i + el)
        while i + 4 <= end, let t = u16(i), let l = u16(i + 2) {
            let v = i + 4
            switch t {
            case 0:  if let n = u16(v + 3), v + 5 + n <= b.count { h.serverName = String(decoding: b[(v + 5)..<(v + 5 + n)], as: UTF8.self) }
            case 10: if let n = u16(v) { for k in stride(from: v + 2, to: v + 2 + n, by: 2) { if let g = u16(k) { h.groups.append(UInt16(g)) } } }
            case 16:
                var k = v + 2
                while k < v + l, k < b.count { let n = Int(b[k]); if k + 1 + n <= b.count { h.alpn.append(String(decoding: b[(k + 1)..<(k + 1 + n)], as: UTF8.self)) }; k += 1 + n }
            case 43:
                if v < b.count { let n = Int(b[v]); for k in stride(from: v + 1, to: v + 1 + n, by: 2) { if let s = u16(k) { h.supportedVersions.append(UInt16(s)) } } }
            default: break
            }
            i = v + l
        }
        return h
    }
    /// The versions the client is willing to use: supported_versions when present (TLS 1.3 clients), else the legacy field.
    var offeredVersions: [UInt16] { supportedVersions.isEmpty ? [legacyVersion] : supportedVersions.filter { $0 & 0x0F0F != 0x0A0A } }
}

/// A plain TCP listener on 127.0.0.1 that records the first bytes each connection sends and never replies.
final class HelloCatcher: @unchecked Sendable {
    let listener: NWListener
    private let hellos: Mailbox<[UInt8]>
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init() async throws {
        let p = NWParameters.tcp
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        let box = Mailbox<[UInt8]>()
        hellos = box
        listener = try NWListener(using: p)
        listener.newConnectionHandler = { c in
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 5, maximumLength: 16_384) { d, _, _, _ in
                if let d { box.put([UInt8](d)) }
                DispatchQueue.global().asyncAfter(deadline: .now() + 2) { c.cancel() }
            }
        }
        try await startListener(listener)
    }
    /// The next first flight, or an empty array when nothing arrives within `timeout` (a client that refuses to start sends nothing).
    func next(timeout: TimeInterval = 4) async -> [UInt8] { await hellos.take(timeout: timeout) ?? [] }
    func stop() { listener.cancel() }

    /// Starts a connection with `parameters` to this listener and returns what it offered.
    func capture(_ parameters: NWParameters) async throws -> ClientHello {
        let h = await tryCapture(parameters)
        return try #require(h, "no ClientHello arrived")
    }
    /// As `capture`, but nil when the client sends nothing.
    func tryCapture(_ parameters: NWParameters) async -> ClientHello? {
        let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: parameters)
        c.start(queue: .global())
        defer { c.cancel() }
        let bytes = await next()
        return bytes.isEmpty ? nil : ClientHello.parse(bytes)
    }
}

// MARK: Waiting without polling

/// A queue of values with timed waits: each `put` satisfies the oldest waiter, and `take` returns nil when nothing arrives in time.
final class Mailbox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [T] = []
    private var waiters: [(id: Int, k: CheckedContinuation<T?, Never>)] = []
    private var nextID = 0

    func put(_ value: T) {
        let w: CheckedContinuation<T?, Never>? = lock.withLock {
            if waiters.isEmpty { items.append(value); return nil }
            return waiters.removeFirst().k
        }
        w?.resume(returning: value)
    }

    func take(timeout: TimeInterval = 6) async -> T? {
        await withCheckedContinuation { c in
            let (ready, id): (T?, Int) = lock.withLock {
                if items.isEmpty { nextID += 1; waiters.append((nextID, c)); return (nil, nextID) }
                return (items.removeFirst(), 0)
            }
            if let ready { c.resume(returning: ready); return }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [self] in
                let expired: CheckedContinuation<T?, Never>? = lock.withLock {
                    guard let i = waiters.firstIndex(where: { $0.id == id }) else { return nil }
                    return waiters.remove(at: i).k
                }
                expired?.resume(returning: nil)
            }
        }
    }
}

func startListener(_ listener: NWListener) async throws {
    try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
        let once = Once(k)
        listener.stateUpdateHandler = { s in if case .ready = s { once.resume(()) } else if case .failed(let e) = s { once.fail(e) } }
        listener.start(queue: .global())
    }
}

// MARK: Fixture PKI

/// A throw-away CA hierarchy generated per instance with /usr/bin/openssl in a temporary directory, removed when the instance goes.
/// Fresh keys and a fresh tag in every issuer URL each time, so the system trust service has never seen these certificates or URLs
/// (a cold trust state). Nothing is installed or added to a keychain: the root is trusted only as an in-memory test anchor.
final class FixturePKI: @unchecked Sendable {
    struct Issuer { let file: String; let certificate: SecCertificate; let der: Data }
    struct Leaf { let identity: SecIdentity; let certificate: SecCertificate; let der: Data }

    let dir: URL
    let tag = String(UUID().uuidString.prefix(8)).lowercased()
    private(set) var root: Issuer!
    private(set) var intermediate: Issuer!
    private var count = 0

    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("p5c-pki-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("new"), withIntermediateDirectories: true)
        try Data().write(to: dir.appendingPathComponent("index.txt"))
        try Data("01\n".utf8).write(to: dir.appendingPathComponent("serial"))
        try openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "root.key"])
        try config("root", cn: "P5C Root \(tag)")
        try openssl(["req", "-new", "-x509", "-sha256", "-key", "root.key", "-days", "3", "-config", "root.cnf", "-extensions", "root", "-out", "root.pem"])
        root = try issuer("root")
        intermediate = try makeIntermediate()
    }
    deinit { try? FileManager.default.removeItem(at: dir) }

    /// Another intermediate under the same root (a CA-side rotation).
    func makeIntermediate() throws -> Issuer {
        count += 1
        let f = "int\(count)"
        try openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "\(f).key"])
        try config(f, cn: "P5C Intermediate \(tag) \(count)")
        try openssl(["req", "-new", "-key", "\(f).key", "-config", "\(f).cnf", "-out", "\(f).csr"])
        try sign(f, by: root, extensions: "inter", from: Date() - 86_400, to: Date() + 3 * 86_400)
        return try issuer(f)
    }

    /// A server certificate. `san` is the subjectAltName value; `caIssuers`/`ocsp` add Authority Information Access URLs.
    func leaf(san: String = "DNS:dns.p5c.test", issuer: Issuer? = nil, notBefore: Date = Date() - 86_400, notAfter: Date = Date() + 2 * 86_400,
              caIssuers: String? = nil, ocsp: String? = nil) throws -> Leaf {
        var last: Error = NSError(domain: "fixture", code: -2)
        for _ in 0..<8 {              // LibreSSL occasionally writes a short EC key the PKCS#12 import refuses: make a fresh one
            do { return try leafOnce(san: san, issuer: issuer ?? intermediate, notBefore: notBefore, notAfter: notAfter, caIssuers: caIssuers, ocsp: ocsp) }
            catch let e as NSError where e.domain == "pkcs12" { last = e }
        }
        throw last
    }

    /// The same certificate with one bit of its signature changed.
    static func tampered(_ der: Data) -> SecCertificate? {
        var d = der
        d[d.count - 1] ^= 0x01
        return SecCertificateCreateWithData(nil, d as CFData)
    }

    private func leafOnce(san: String, issuer: Issuer, notBefore: Date, notAfter: Date, caIssuers: String?, ocsp: String?) throws -> Leaf {
        count += 1
        let f = "leaf\(count)"
        let aia = [caIssuers.map { "caIssuers;URI:\($0)" }, ocsp.map { "OCSP;URI:\($0)" }].compactMap { $0 }.joined(separator: ",")
        try openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "\(f).key"])
        try config(f, cn: "dns.p5c.test", san: san, aia: aia)
        try openssl(["req", "-new", "-key", "\(f).key", "-config", "\(f).cnf", "-out", "\(f).csr"])
        try sign(f, by: issuer, extensions: "leaf", from: notBefore, to: notAfter)
        let cert = try self.issuer(f)
        try openssl(["pkcs12", "-export", "-inkey", "\(f).key", "-in", "\(f).pem", "-out", "\(f).p12", "-passout", "pass:t"])
        guard #available(macOS 15, *) else { throw NSError(domain: "fixture", code: -1) }
        let opts: [String: Any] = [kSecImportExportPassphrase as String: "t", kSecImportToMemoryOnly as String: true]
        var items: CFArray?
        let st = SecPKCS12Import(try Data(contentsOf: dir.appendingPathComponent("\(f).p12")) as CFData, opts as CFDictionary, &items)
        guard st == errSecSuccess, let arr = items as? [[String: Any]], let ref = arr.first?[kSecImportItemIdentity as String] else {
            throw NSError(domain: "pkcs12", code: Int(st))
        }
        return Leaf(identity: ref as! SecIdentity, certificate: cert.certificate, der: cert.der)
    }

    private func sign(_ f: String, by issuer: Issuer, extensions: String, from: Date, to: Date) throws {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX"); fmt.timeZone = TimeZone(identifier: "UTC"); fmt.dateFormat = "yyMMddHHmmss'Z'"
        try openssl(["ca", "-batch", "-config", "\(f).cnf", "-cert", "\(issuer.file).pem", "-keyfile", "\(issuer.file).key",
                     "-extensions", extensions, "-startdate", fmt.string(from: from), "-enddate", fmt.string(from: to),
                     "-in", "\(f).csr", "-out", "\(f).pem", "-notext"])
    }

    private func issuer(_ f: String) throws -> Issuer {
        try openssl(["x509", "-in", "\(f).pem", "-outform", "der", "-out", "\(f).der"])
        let der = try Data(contentsOf: dir.appendingPathComponent("\(f).der"))
        guard let c = SecCertificateCreateWithData(nil, der as CFData) else { throw NSError(domain: "fixture", code: -3) }
        return Issuer(file: f, certificate: c, der: der)
    }

    private func config(_ f: String, cn: String, san: String = "DNS:dns.p5c.test", aia: String = "") throws {
        try """
        [ca]
        default_ca=c
        [c]
        dir=.
        database=./index.txt
        new_certs_dir=./new
        serial=./serial
        default_md=sha256
        policy=p
        unique_subject=no
        copy_extensions=none
        [p]
        commonName=supplied
        [req]
        distinguished_name=dn
        prompt=no
        [dn]
        CN=\(cn)
        [root]
        basicConstraints=critical,CA:TRUE
        keyUsage=critical,keyCertSign,cRLSign
        subjectKeyIdentifier=hash
        [inter]
        basicConstraints=critical,CA:TRUE,pathlen:0
        keyUsage=critical,keyCertSign,cRLSign
        subjectKeyIdentifier=hash
        authorityKeyIdentifier=keyid
        [leaf]
        basicConstraints=critical,CA:FALSE
        keyUsage=critical,digitalSignature
        extendedKeyUsage=serverAuth
        subjectAltName=\(san)
        authorityKeyIdentifier=keyid
        \(aia.isEmpty ? "" : "authorityInfoAccess=\(aia)")
        """.write(to: dir.appendingPathComponent("\(f).cnf"), atomically: true, encoding: .utf8)
    }

    private func openssl(_ args: [String]) throws {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl"); p.arguments = args; p.currentDirectoryURL = dir
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw NSError(domain: "openssl \(args.first ?? "")", code: Int(p.terminationStatus)) }
    }
}

// MARK: Loopback servers

/// A plain-HTTP server on 127.0.0.1 standing in for a CA's issuer (AIA) and OCSP URLs: it answers the files it was given (404 otherwise)
/// and counts every request by path, which is how a fetch by the system trust service is observed.
final class IssuerURLServer: @unchecked Sendable {
    final class State: @unchecked Sendable {
        let lock = NSLock()
        var files: [String: Data] = [:]
        var seen: [String] = []
    }
    let listener: NWListener
    private let state: State
    var base: String { "http://127.0.0.1:\(listener.port?.rawValue ?? 0)" }

    init() async throws {
        let p = NWParameters.tcp
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        let state = State()
        self.state = state
        listener = try NWListener(using: p)
        listener.newConnectionHandler = { c in
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { d, _, _, _ in
                guard let d, let line = String(decoding: d, as: UTF8.self).split(separator: "\r\n").first else { c.cancel(); return }
                let parts = line.split(separator: " ")
                let path = parts.count > 1 ? String(parts[1].split(separator: "?").first ?? "") : ""
                let body: Data? = state.lock.withLock { state.seen.append(path); return state.files[path] }
                let head = body.map { "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: \($0.count)\r\nConnection: close\r\n\r\n" }
                    ?? "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                c.send(content: Data(head.utf8) + (body ?? Data()), completion: .contentProcessed { _ in c.cancel() })
            }
        }
        try await startListener(listener)
    }
    func serve(_ path: String, _ data: Data) { state.lock.withLock { state.files[path] = data } }
    func requests(_ path: String) -> Int { state.lock.withLock { state.seen.filter { $0 == path }.count } }
    func stop() { listener.cancel() }
}

/// A TLS server on 127.0.0.1 presenting `identity` with `chain` (the leaf only when empty). It answers any request with a minimal
/// HTTP 200, enough for the list-download client; the DNS transports only need the handshake.
final class ChainServer: @unchecked Sendable {
    let listener: NWListener
    private let lock = NSLock()
    private var connections: [NWConnection] = []
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init(identity: SecIdentity, chain: [SecCertificate] = [], maxVersion: tls_protocol_version_t? = nil, suites: [tls_ciphersuite_t] = []) async throws {
        let tls = NWProtocolTLS.Options()
        let id = chain.isEmpty ? sec_identity_create(identity) : sec_identity_create_with_certificates(identity, chain as CFArray)
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, id!)
        if let maxVersion { sec_protocol_options_set_max_tls_protocol_version(tls.securityProtocolOptions, maxVersion) }
        for s in suites { sec_protocol_options_append_tls_ciphersuite(tls.securityProtocolOptions, s) }
        let p = NWParameters(tls: tls, tcp: .init())
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        listener = try NWListener(using: p)
        listener.newConnectionHandler = { [weak self] c in
            self?.lock.withLock { self?.connections.append(c) }
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { d, _, _, _ in
                guard d != nil else { return }
                c.send(content: Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n".utf8),
                       completion: .contentProcessed { _ in })
            }
        }
        try await startListener(listener)
    }
    func stop() { listener.cancel(); lock.withLock { connections }.forEach { $0.cancel() } }
}

/// A TCP server on 127.0.0.1 that answers a client's first flight with fixed bytes and records the client's reply: a hand-written
/// ServerHello reaches the client exactly as an old or misconfigured server would send it.
final class ScriptedTLSServer: @unchecked Sendable {
    let listener: NWListener
    let replies: Mailbox<[UInt8]>
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init(answer: [UInt8]) async throws {
        let p = NWParameters.tcp
        p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        let replies = Mailbox<[UInt8]>()
        self.replies = replies
        listener = try NWListener(using: p)
        listener.newConnectionHandler = { c in
            c.start(queue: .global())
            c.receive(minimumIncompleteLength: 5, maximumLength: 16_384) { d, _, _, _ in
                guard d != nil else { c.cancel(); return }
                c.send(content: Data(answer), completion: .contentProcessed { _ in })
                c.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { r, _, _, _ in
                    replies.put(r.map { [UInt8]($0) } ?? [])
                    c.cancel()
                }
            }
        }
        try await startListener(listener)
    }
    func stop() { listener.cancel() }

    /// A TLS 1.2-style ServerHello (no extensions) with the given version and cipher suite.
    static func serverHello(version: UInt16, suite: UInt16) -> [UInt8] {
        var body: [UInt8] = [UInt8(version >> 8), UInt8(version & 0xFF)]
        body += (0..<32).map { UInt8(0x40 + $0) }                            // random, not a downgrade sentinel
        body += [0, UInt8(suite >> 8), UInt8(suite & 0xFF), 0]                // empty session id, suite, null compression
        let hs: [UInt8] = [2, 0, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
        return [22, UInt8(version >> 8), UInt8(version & 0xFF), UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)] + hs
    }
    /// The alert description in a client's reply, when the reply is a plaintext alert record.
    static func alert(_ r: [UInt8]) -> UInt8? { r.count >= 7 && r[0] == 21 ? r[6] : nil }
}

// MARK: Client trials

/// How one client connection to a loopback server ended.
struct TLSTrial: Sendable {
    var ready = false
    var error: String?
    var version: tls_protocol_version_t?
    var suite: tls_ciphersuite_t?
    var presented = 0                 // certificates the server sent (probe clients only)

    /// Starts a connection with `parameters` to 127.0.0.1:`port` and waits until it is ready or has failed.
    static func run(_ parameters: NWParameters, port: UInt16, probe: TrustProbe? = nil) async -> TLSTrial {
        let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: parameters)
        let done = Mailbox<TLSTrial>()
        c.stateUpdateHandler = { s in
            switch s {
            case .ready:
                var t = TLSTrial(ready: true)
                if let m = c.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
                    t.version = sec_protocol_metadata_get_negotiated_tls_protocol_version(m.securityProtocolMetadata)
                    t.suite = sec_protocol_metadata_get_negotiated_tls_ciphersuite(m.securityProtocolMetadata)
                }
                done.put(t)
            case .failed(let e), .waiting(let e): done.put(TLSTrial(error: "\(e)"))
            default: break
            }
        }
        c.start(queue: .global())
        var t = await done.take(timeout: 10) ?? TLSTrial(error: "timed out")
        c.cancel()
        t.presented = probe?.presented ?? 0
        return t
    }
}

/// Records what a probe client's verify block saw.
final class TrustProbe: @unchecked Sendable {
    private let lock = NSLock()
    private var _presented = 0
    var presented: Int { lock.withLock { _presented } }
    func record(_ n: Int) { lock.withLock { _presented = n } }

    /// TLS with the shared policy, validated against `anchors` only, for `serverName`, with network fetching as given (the system
    /// default when nil). Counts the certificates the server presented.
    func parameters(serverName: String, anchors: [SecCertificate], fetch: Bool?) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, serverName)
        TLSPolicy.applyTCP(tls.securityProtocolOptions)
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { [self] metadata, trustRef, complete in
            var n = 0
            sec_protocol_metadata_access_peer_certificate_chain(metadata) { _ in n += 1 }
            record(n)
            let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
            if let fetch { SecTrustSetNetworkFetchAllowed(trust, fetch) }
            var err: CFError?
            complete(SecTrustEvaluateWithError(trust, &err))
        }, DispatchQueue(label: "p5c.probe.verify"))
        return NWParameters(tls: tls, tcp: .init())
    }
}

/// Evaluates `certificates` (leaf first) for `serverName` against `anchors`, off the cooperative pool.
func evaluate(_ certificates: [SecCertificate], anchors: [SecCertificate], serverName: String = "dns.p5c.test",
              fetch: Bool?, revocation: Bool = false) async -> Bool {
    var policies = [SecPolicyCreateSSL(true, serverName as CFString)]
    if revocation, let r = SecPolicyCreateRevocation(kSecRevocationOCSPMethod) { policies.append(r) }
    var trust: SecTrust?
    guard SecTrustCreateWithCertificates(certificates as CFArray, policies as CFArray, &trust) == errSecSuccess, let trust else { return false }
    SecTrustSetAnchorCertificates(trust, anchors as CFArray)
    SecTrustSetAnchorCertificatesOnly(trust, true)
    if let fetch { SecTrustSetNetworkFetchAllowed(trust, fetch) }
    let queue = DispatchQueue(label: "p5c.evaluate")          // the evaluation must be started on the queue it reports on
    nonisolated(unsafe) let t = trust
    return await withCheckedContinuation { c in
        queue.async { _ = SecTrustEvaluateAsyncWithError(t, queue) { _, ok, _ in c.resume(returning: ok) } }
    }
}

let dnsServerName = "dns.p5c.test"

/// The DNS transports' own TLS parameters (DoT; DoH uses the same policy and system evaluation), trusting only `anchors`.
func transportParameters(_ anchors: [SecCertificate], serverName: String = dnsServerName) -> NWParameters {
    DoTConnection.parameters(serverName: serverName, connectTimeout: .seconds(4), anchorsForTesting: anchors)
}

// MARK: TLS versions and cipher suites

@Suite(.serialized) struct Phase5TLSPolicyTests {
    static let tls13: Set<UInt16> = [0x1301, 0x1302, 0x1303]
    static let tls12: Set<UInt16> = [0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9]
    static let forbidden: Set<UInt16> = [0x002F, 0x0035, 0x009C, 0x009D,                 // static RSA key transport
                                         0x000A, 0xC008, 0xC012,                         // 3DES
                                         0xC009, 0xC00A, 0xC013, 0xC014]                 // ECDHE with CBC
    static func real(_ suites: [UInt16]) -> Set<UInt16> { Set(suites.filter { $0 & 0x0F0F != 0x0A0A }) }

    /// One offer, checked against the policy: TLS 1.3 and 1.2 only; the three TLS 1.3 suites; exactly the six ECDHE-AEAD TLS 1.2 suites.
    static func expectPolicy(_ h: ClientHello?, _ path: String, sni: String?, sourceLocation: SourceLocation = #_sourceLocation) {
        guard let h else { Issue.record("\(path): no ClientHello", sourceLocation: sourceLocation); return }
        #expect(h.offeredVersions == [0x0304, 0x0303], "\(path) offers TLS 1.3 and 1.2 only", sourceLocation: sourceLocation)
        let s = real(h.cipherSuites)
        #expect(s.intersection(forbidden).isEmpty, "\(path) offers no static-RSA, 3DES or CBC suite", sourceLocation: sourceLocation)
        #expect(s == tls13.union(tls12), "\(path) suites \(s.sorted().map { String(format: "%04x", $0) })", sourceLocation: sourceLocation)
        #expect(h.serverName == sni, "\(path) names the configured server, not the address it connects to", sourceLocation: sourceLocation)
    }

    @Test func dotOffersOnlyTLS13AndForwardSecretAEADTLS12() async throws {
        let catcher = try await HelloCatcher(); defer { catcher.stop() }
        let h = await catcher.tryCapture(DoTConnection.parameters(serverName: "dns.p5c.test", connectTimeout: .seconds(2)))
        Self.expectPolicy(h, "DoT", sni: "dns.p5c.test")
        #expect(h?.groups.contains(0x001D) == true, "X25519 stays offered")
    }

    @Test func everyTCPPathOffersTheSamePolicy() async throws {
        let catcher = try await HelloCatcher(); defer { catcher.stop() }
        let port = catcher.port
        func offer(_ start: @escaping @Sendable () async -> Void) async -> ClientHello? {
            let t = Task { await start() }
            defer { t.cancel() }
            let b = await catcher.next()
            return b.isEmpty ? nil : ClientHello.parse(b)
        }
        // DoH over HTTP/1.1, which is also the connection of the ODoH relay and of the ODoH target-configuration fetch.
        let h1 = DoHConnection(address: "127.0.0.1", port: port, serverName: "doh.p5c.test", path: "/dns-query", connectTimeout: .seconds(2))
        let a = await offer { try? await h1.start() }
        h1.cancel()
        Self.expectPolicy(a, "DoH h1", sni: "doh.p5c.test")
        #expect(a?.alpn == ["http/1.1"])
        // DoH over HTTP/2 (SwiftNIO on Network.framework).
        let b = await offer { _ = try? await DoH2Session.connect(address: "127.0.0.1", port: port, serverName: "doh.p5c.test", limit: .seconds(2)) }
        Self.expectPolicy(b, "DoH h2", sni: "doh.p5c.test")
        #expect(b?.alpn == ["h2", "http/1.1"])
        // Encrypted filter-list downloads.
        let list = EncryptedHTTPSTransport(resolve: { _ in ["127.0.0.1"] }, limits: .init(), anchorsForTesting: nil)
        let c = await offer { _ = try? await list.get(URL(string: "https://lists.p5c.test:\(port)/l.txt")!, validators: nil, limit: 1 << 16, permit: { true }) }
        Self.expectPolicy(c, "list download", sni: "lists.p5c.test")
        #expect(c?.alpn == ["http/1.1"])
    }

    /// A server that answers with TLS 1.0 or 1.1 is refused with a protocol_version alert; nothing older than 1.2 is ever accepted.
    @Test func tls10And11ServersAreRefused() async throws {
        for version: UInt16 in [0x0301, 0x0302] {
            let s = try await ScriptedTLSServer(answer: ScriptedTLSServer.serverHello(version: version, suite: 0xC013)); defer { s.stop() }
            let t = await TLSTrial.run(DoTConnection.parameters(serverName: dnsServerName, connectTimeout: .seconds(2)), port: s.port)
            #expect(!t.ready, "TLS \(String(version, radix: 16)) was accepted")
            let reply = await s.replies.take() ?? []
            #expect(ScriptedTLSServer.alert(reply) == 70, "protocol_version alert for \(String(version, radix: 16)), got \(reply.prefix(8))")
        }
    }

    /// A TLS 1.2 server cannot select a suite that is no longer offered (static RSA, 3DES, ECDHE-CBC): the client aborts the handshake.
    @Test func aServerCannotChooseARemovedSuite() async throws {
        for suite: UInt16 in [0x002F, 0x009C, 0x000A, 0xC013] {
            let s = try await ScriptedTLSServer(answer: ScriptedTLSServer.serverHello(version: 0x0303, suite: suite)); defer { s.stop() }
            let t = await TLSTrial.run(DoTConnection.parameters(serverName: dnsServerName, connectTimeout: .seconds(2)), port: s.port)
            #expect(!t.ready, "suite \(String(format: "%04x", suite)) was accepted")
            let reply = await s.replies.take() ?? []
            #expect(ScriptedTLSServer.alert(reply) == 47, "illegal_parameter for \(String(format: "%04x", suite)), got \(reply.prefix(8))")
        }
    }

    /// TLS 1.3 is used when the server has it; a TLS 1.2-only server still connects with a forward-secret AEAD suite.
    @Test func tls13AndTls12ServersBothConnect() async throws {
        let pki = try FixturePKI()
        let leaf = try pki.leaf()
        let chain = [leaf.certificate, pki.intermediate.certificate]
        let modern = try await ChainServer(identity: leaf.identity, chain: chain); defer { modern.stop() }
        let a = await TLSTrial.run(transportParameters([pki.root.certificate]), port: modern.port)
        #expect(a.ready && a.version == .TLSv13, "\(a)")
        let older = try await ChainServer(identity: leaf.identity, chain: chain, maxVersion: .TLSv12); defer { older.stop() }
        let b = await TLSTrial.run(transportParameters([pki.root.certificate]), port: older.port)
        #expect(b.ready && b.version == .TLSv12, "\(b)")
        #expect(b.suite.map { Self.tls12.contains($0.rawValue) } == true, "negotiated \(String(describing: b.suite))")
        let gcmOnly = try await ChainServer(identity: leaf.identity, chain: chain, maxVersion: .TLSv12,
                                            suites: [.ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]); defer { gcmOnly.stop() }
        let c = await TLSTrial.run(transportParameters([pki.root.certificate]), port: gcmOnly.port)
        #expect(c.ready && c.suite == .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "\(c)")
        // The deliberate compatibility change: a TLS 1.2 server offering only CBC suites no longer connects (no weaker retry).
        let cbcOnly = try await ChainServer(identity: leaf.identity, chain: chain, maxVersion: .TLSv12,
                                            suites: [.ECDHE_ECDSA_WITH_AES_128_CBC_SHA]); defer { cbcOnly.stop() }
        let d = await TLSTrial.run(transportParameters([pki.root.certificate]), port: cbcOnly.port)
        #expect(!d.ready, "\(d)")
    }
}

// MARK: Certificate validation (loopback fixtures, test anchors only)

/// Every case uses the DNS transports' own TLS parameters. The fixture root is trusted only as an in-memory anchor of the test-only
/// verify block, which performs the same full TLS server evaluation for the configured name as the system does for production.
@Suite(.serialized) struct Phase5CertificateValidationTests {
    @Test func aCompleteChainIsAcceptedWithoutFetchingAnything() async throws {
        let urls = try await IssuerURLServer(); defer { urls.stop() }
        let pki = try FixturePKI()
        let path = "/\(pki.tag)/int.der"
        urls.serve(path, pki.intermediate.der)
        let leaf = try pki.leaf(caIssuers: urls.base + path)
        let s = try await ChainServer(identity: leaf.identity, chain: [leaf.certificate, pki.intermediate.certificate]); defer { s.stop() }
        let t = await TLSTrial.run(transportParameters([pki.root.certificate]), port: s.port)
        #expect(t.ready, "\(t)")
        #expect(urls.requests(path) == 0, "a complete chain needs no issuer fetch")
        let probe = TrustProbe()
        let p = await TLSTrial.run(probe.parameters(serverName: dnsServerName, anchors: [pki.root.certificate], fetch: false), port: s.port, probe: probe)
        #expect(p.ready && p.presented >= 2, "the server presents its intermediate: \(p)")
    }

    @Test func expiredAndNotYetValidCertificatesAreRejected() async throws {
        let pki = try FixturePKI()
        let day: TimeInterval = 86_400
        for (label, from, to) in [("expired", Date() - 400 * day, Date() - 30 * day), ("not yet valid", Date() + 30 * day, Date() + 400 * day)] {
            let leaf = try pki.leaf(notBefore: from, notAfter: to)
            let s = try await ChainServer(identity: leaf.identity, chain: [leaf.certificate, pki.intermediate.certificate]); defer { s.stop() }
            let t = await TLSTrial.run(transportParameters([pki.root.certificate]), port: s.port)
            #expect(!t.ready, "\(label) certificate accepted")
        }
    }

    @Test func aCertificateForAnotherNameIsRejected() async throws {
        let pki = try FixturePKI()
        let leaf = try pki.leaf(san: "DNS:other.p5c.test")
        let s = try await ChainServer(identity: leaf.identity, chain: [leaf.certificate, pki.intermediate.certificate]); defer { s.stop() }
        #expect(!(await TLSTrial.run(transportParameters([pki.root.certificate]), port: s.port)).ready)
    }

    /// Connecting by a fixed address checks the configured server name, never the address: a certificate valid only for 127.0.0.1
    /// is refused when the profile names dns.p5c.test, and one for dns.p5c.test is accepted at 127.0.0.1.
    @Test func aFixedAddressIsValidatedAgainstTheConfiguredName() async throws {
        let pki = try FixturePKI()
        let byAddress = try pki.leaf(san: "IP:127.0.0.1")
        let s = try await ChainServer(identity: byAddress.identity, chain: [byAddress.certificate, pki.intermediate.certificate]); defer { s.stop() }
        #expect(!(await TLSTrial.run(transportParameters([pki.root.certificate]), port: s.port)).ready, "an address-only certificate was accepted for the name")
        let byName = try pki.leaf()
        let n = try await ChainServer(identity: byName.identity, chain: [byName.certificate, pki.intermediate.certificate]); defer { n.stop() }
        #expect(await TLSTrial.run(transportParameters([pki.root.certificate]), port: n.port).ready)
    }

    @Test func anUntrustedAuthorityIsRejected() async throws {
        let trusted = try FixturePKI(), stranger = try FixturePKI()
        let leaf = try stranger.leaf()
        let s = try await ChainServer(identity: leaf.identity, chain: [leaf.certificate, stranger.intermediate.certificate]); defer { s.stop() }
        #expect(!(await TLSTrial.run(transportParameters([trusted.root.certificate]), port: s.port)).ready)
    }

    @Test func anInvalidSignatureIsRejected() async throws {
        let pki = try FixturePKI()
        let leaf = try pki.leaf()
        let bad = try #require(FixturePKI.tampered(leaf.der), "the tampered certificate still parses")
        #expect(await evaluate([leaf.certificate, pki.intermediate.certificate], anchors: [pki.root.certificate], fetch: false), "control")
        #expect(!(await evaluate([bad, pki.intermediate.certificate], anchors: [pki.root.certificate], fetch: false)))
    }

    /// A server that rotates its key, or moves to a new intermediate of the same authority, keeps working on the next connection;
    /// a certificate from another authority does not.
    @Test func certificateRotationIsFollowedAndValidatedAfresh() async throws {
        let pki = try FixturePKI(), other = try FixturePKI()
        let anchors = [pki.root.certificate]
        let first = try pki.leaf()
        let a = try await ChainServer(identity: first.identity, chain: [first.certificate, pki.intermediate.certificate]); defer { a.stop() }
        #expect(await TLSTrial.run(transportParameters(anchors), port: a.port).ready, "before rotation")
        let rekeyed = try pki.leaf()
        let b = try await ChainServer(identity: rekeyed.identity, chain: [rekeyed.certificate, pki.intermediate.certificate]); defer { b.stop() }
        #expect(await TLSTrial.run(transportParameters(anchors), port: b.port).ready, "new key, same intermediate")
        let int2 = try pki.makeIntermediate()
        let moved = try pki.leaf(issuer: int2)
        let c = try await ChainServer(identity: moved.identity, chain: [moved.certificate, int2.certificate]); defer { c.stop() }
        #expect(await TLSTrial.run(transportParameters(anchors), port: c.port).ready, "new intermediate, same root")
        let foreign = try other.leaf()
        let d = try await ChainServer(identity: foreign.identity, chain: [foreign.certificate, other.intermediate.certificate]); defer { d.stop() }
        #expect(!(await TLSTrial.run(transportParameters(anchors), port: d.port).ready), "another authority")
    }
}

// MARK: Missing intermediates (AIA fetching) and revocation fetching

/// What local fixtures can establish (the D36-01 trust settings themselves are covered by CertificateChainFetchTests). On this macOS the trust service refuses issuer and OCSP URLs that point at loopback or private
/// destinations (its log: "skipping SSRF-denied destination for CAIssuerDelegate / OCSPFetchDelegate"), so a successful issuer fetch
/// cannot be produced locally; that, and the DNS lookup of a real issuer host, belong to the public-resolver checks of Batch G.
@Suite(.serialized) struct Phase5MissingIntermediateTests {
    /// Cold and warm: a server that omits its intermediate is not completed from an earlier full-chain handshake with the same
    /// intermediate (nothing is learned from handshakes), whether fetching is allowed or not.
    @Test func aMissingIntermediateIsNotFilledInFromEarlierHandshakes() async throws {
        let pki = try FixturePKI()
        let leaf = try pki.leaf()
        let anchors = [pki.root.certificate]
        let full = try await ChainServer(identity: leaf.identity, chain: [leaf.certificate, pki.intermediate.certificate]); defer { full.stop() }
        let leafOnly = try await ChainServer(identity: leaf.identity); defer { leafOnly.stop() }
        let probe = TrustProbe()
        let cold = await TLSTrial.run(probe.parameters(serverName: dnsServerName, anchors: anchors, fetch: nil), port: leafOnly.port, probe: probe)
        #expect(!cold.ready && probe.presented == 1, "cold: \(cold)")
        #expect(await TLSTrial.run(transportParameters(anchors), port: full.port).ready, "the complete chain validates")
        #expect(!(await TLSTrial.run(transportParameters(anchors), port: leafOnly.port)).ready, "warm, system default")
        let off = TrustProbe()
        #expect(!(await TLSTrial.run(off.parameters(serverName: dnsServerName, anchors: anchors, fetch: false), port: leafOnly.port, probe: off)).ready,
                "warm, fetching disabled")
    }

    /// Issuer URLs on loopback are never requested, whatever the fetch setting: the trust service refuses the destination.
    @Test func loopbackIssuerURLsAreNotFetched() async throws {
        let urls = try await IssuerURLServer(); defer { urls.stop() }
        let pki = try FixturePKI()
        let path = "/\(pki.tag)/int.der"
        urls.serve(path, pki.intermediate.der)
        let leaf = try pki.leaf(caIssuers: urls.base + path)
        let anchors = [pki.root.certificate]
        let s = try await ChainServer(identity: leaf.identity); defer { s.stop() }
        #expect(!(await TLSTrial.run(transportParameters(anchors), port: s.port)).ready, "DNS transport, system default")
        #expect(!(await evaluate([leaf.certificate], anchors: anchors, fetch: true)), "fetching allowed")
        #expect(!(await evaluate([leaf.certificate], anchors: anchors, fetch: false)), "fetching disabled")
        #expect(urls.requests(path) == 0)
        #expect(await evaluate([leaf.certificate, pki.intermediate.certificate], anchors: anchors, fetch: false), "the complete chain needs no fetch")
    }

    /// List downloads (D36-01): a server without its intermediate is refused before any request is sent; one with its chain works.
    @Test func listDownloadsRefuseAnIncompleteChain() async throws {
        let urls = try await IssuerURLServer(); defer { urls.stop() }
        let pki = try FixturePKI()
        let path = "/\(pki.tag)/int.der"
        urls.serve(path, pki.intermediate.der)
        let leaf = try pki.leaf(caIssuers: urls.base + path)
        let list = EncryptedHTTPSTransport(resolve: { _ in ["127.0.0.1"] }, limits: .init(), anchorsForTesting: [pki.root.certificate])
        let leafOnly = try await ChainServer(identity: leaf.identity); defer { leafOnly.stop() }
        await #expect(throws: ListFetchError.certificate) {
            _ = try await list.get(URL(string: "https://dns.p5c.test:\(leafOnly.port)/l.txt")!, validators: nil, limit: 1 << 16, permit: { true })
        }
        #expect(urls.requests(path) == 0)
        let full = try await ChainServer(identity: leaf.identity, chain: [leaf.certificate, pki.intermediate.certificate]); defer { full.stop() }
        let ok = try await list.get(URL(string: "https://dns.p5c.test:\(full.port)/l.txt")!, validators: nil, limit: 1 << 16, permit: { true })
        guard case .body = ok else { Issue.record("no body: \(ok)"); return }
    }

    /// Revocation: under the default TLS server policy an ordinary certificate with an OCSP URL validates without any OCSP request,
    /// and with fetching disabled even an explicit OCSP policy makes none (the trust service does not separate the two).
    @Test func revocationMakesNoRequestUnderTheDefaultPolicyOrWithFetchingOff() async throws {
        let urls = try await IssuerURLServer(); defer { urls.stop() }
        let pki = try FixturePKI()
        let ocsp = "/\(pki.tag)/ocsp"
        let leaf = try pki.leaf(ocsp: urls.base + ocsp)
        let chain = [leaf.certificate, pki.intermediate.certificate]
        let anchors = [pki.root.certificate]
        #expect(await evaluate(chain, anchors: anchors, fetch: nil), "default policy")
        #expect(await evaluate(chain, anchors: anchors, fetch: false, revocation: true), "explicit OCSP, fetching off: soft failure, still valid")
        #expect(urls.requests(ocsp) == 0)
    }
}

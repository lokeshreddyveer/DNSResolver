import CryptoKit
import Foundation
import Testing
@testable import DNSCore
@testable import DNSProxyCore

/// A UDP socket on 127.0.0.1 with a receive thread, used as a stand-in resolver or relay.
final class LoopbackUDP: @unchecked Sendable {
    private let fd: Int32
    let port: UInt16
    private let stateLock = NSLock()
    private var _running = true
    private var running: Bool { get { stateLock.lock(); defer { stateLock.unlock() }; return _running } set { stateLock.lock(); _running = newValue; stateLock.unlock() } }
    private let exited = DispatchSemaphore(value: 0)
    private let handler: @Sendable (Data, @escaping @Sendable (Data) -> Void) -> Void

    init(_ handler: @escaping @Sendable (Data, @escaping @Sendable (Data) -> Void) -> Void) {
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = 0
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &len) } }
        var tv = timeval(tv_sec: 0, tv_usec: 100_000)
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        self.handler = handler
        self.fd = s
        self.port = UInt16(bigEndian: addr.sin_port)
        let fd = s
        Thread.detachNewThread { [weak self] in
            var buf = [UInt8](repeating: 0, count: 65_535)
            defer { self?.exited.signal() }
            while self?.running == true {
                var from = sockaddr_in(); var flen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &flen) } }
                guard n > 0, let me = self else { continue }
                let data = Data(buf[0..<n]); let src = from
                me.handler(data) { reply in
                    var dst = src
                    _ = reply.withUnsafeBytes { r in withUnsafePointer(to: &dst) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, r.baseAddress, reply.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } }
                }
            }
        }
    }

    /// Stops the receive thread first, then closes the descriptor, so a reused fd number is never read by a stale thread.
    func stop() { running = false; _ = exited.wait(timeout: .now() + 2); close(fd) }
}

/// A minimal DNSCrypt v2 resolver: serves a signed certificate and answers encrypted queries.
final class MockDNSCryptServer: @unchecked Sendable {
    let signing = Curve25519.Signing.PrivateKey()
    let resolverKey = Curve25519.KeyAgreement.PrivateKey()
    let magic = Array("MOCKMAGC".utf8)
    var udp: LoopbackUDP!
    var queriesAnswered = 0
    private var keys: Set<[UInt8]> = []
    private var certRequests = 0
    private let lock = NSLock()
    let variantVersion: UInt8

    init(version: UInt8 = 2) {
        variantVersion = version
        udp = LoopbackUDP { [weak self] data, reply in self?.handle(data, reply) }
    }

    var providerKeyHex: String { signing.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined() }
    var answered: Int { lock.lock(); defer { lock.unlock() }; return queriesAnswered }
    /// Distinct client public keys seen in encrypted queries, and how many certificate (TXT) requests arrived.
    var clientKeys: Set<[UInt8]> { lock.withLock { keys } }
    var certificateRequests: Int { lock.withLock { certRequests } }

    private func certBlob() -> [UInt8] {
        let now = UInt32(Date().timeIntervalSince1970)
        var signed = Array(resolverKey.publicKey.rawRepresentation) + magic
        for v in [UInt32(7), now - 60, now + 86_400] { signed += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
        let sig = [UInt8](try! signing.signature(for: Data(signed)))
        return Array("DNSC".utf8) + [0, variantVersion, 0, 0] + sig + signed
    }

    private func handle(_ data: Data, _ reply: @escaping @Sendable (Data) -> Void) {
        let b = [UInt8](data)
        if b.count > 12, b.count < 200, let p = DNSWire.parse(b), p.qtype == 16 {       // certificate request
            lock.withLock { certRequests += 1 }
            let cert = certBlob()
            var r: [UInt8] = Array(b[0..<2]) + [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] + Array(b[12..<p.questionEnd])
            r += [0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, UInt8(cert.count + 1), UInt8(cert.count)] + cert
            reply(Data(r)); return
        }
        guard b.count > 8 + 32 + 12 + 16, Array(b[0..<8]) == magic,
              let clientPK = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(b[8..<40])),
              let shared = try? resolverKey.sharedSecretFromKeyAgreement(with: clientPK).withUnsafeBytes({ Array($0) }) else { return }
        let variant: XSecretBox.Variant = variantVersion == 2 ? .xchacha20 : .xsalsa20
        let zeros = [UInt8](repeating: 0, count: 16)
        let key = variant == .xchacha20 ? XSecretBox.hChaCha20(key: shared, nonce16: zeros) : XSecretBox.hSalsa20(key: shared, nonce16: zeros)
        let cn = Array(b[40..<52])
        guard var plain = try? XSecretBox.open(box: Array(b[52...]), nonce: cn + [UInt8](repeating: 0, count: 12), key: key, variant: variant) else { return }
        while plain.last == 0 { plain.removeLast() }
        guard plain.last == 0x80 else { return }
        plain.removeLast()
        var answer = plain; answer[2] = 0x81; answer[3] = 0x80
        let sn = (0..<12).map { _ in UInt8.random(in: 0...255) }
        guard let box = try? XSecretBox.seal(message: answer + [0x80] + [UInt8](repeating: 0, count: 63), nonce: cn + sn, key: key, variant: variant) else { return }
        lock.lock(); queriesAnswered += 1; keys.insert(Array(b[8..<40])); lock.unlock()
        reply(Data(Array("r6fnvWj8".utf8) + cn + sn + box))
    }

    func stop() { udp.stop() }
}

@Suite("DNSCrypt end to end on loopback")
struct LoopbackDNSCryptTests {
    func config(_ server: MockDNSCryptServer, relay: String = "") -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "mock", serverName: "2.dnscrypt-cert.mock.example", addresses: ["127.0.0.1"], port: server.udp.port, transport: .dnscrypt)
        c.publicKey = server.providerKeyHex
        c.relay = relay
        return c
    }

    @Test(arguments: [UInt8(2), UInt8(1)])
    func directQueryRoundTrip(version: UInt8) async throws {
        let server = MockDNSCryptServer(version: version)
        defer { server.stop() }
        let client = DNSCryptClient(config: config(server))
        let q = DNSWireHelper.query("example.com")
        let r = try await client.query(q)
        #expect(r.count == q.count && r[0] == q[0] && r[1] == q[1] && r[2] == 0x81)
        _ = try await client.query(DNSWireHelper.query("example.org"))     // reuses the cached certificate
        #expect(server.answered == 2)
    }

    @Test func relayedQueryCarriesTheRoutingHeaderAndNothingIsLeaked() async throws {
        let server = MockDNSCryptServer()
        let seen = Seen()
        let serverPort = server.udp.port
        let relay = LoopbackUDP { data, reply in
            let b = [UInt8](data)
            // Anonymized DNSCrypt: 8 x 0xff, 2 zero bytes, 16-byte (v4-mapped) address, 2-byte port, then the payload.
            guard b.count > 28, b[0..<8].allSatisfy({ $0 == 0xff }), b[8] == 0, b[9] == 0 else { seen.bad(); return }
            guard Array(b[10..<26]) == [UInt8](repeating: 0, count: 10) + [0xff, 0xff, 127, 0, 0, 1],
                  Int(b[26]) << 8 | Int(b[27]) == Int(serverPort) else { seen.bad(); return }
            seen.good()
            let upstream = LoopbackClient(port: serverPort)
            if let r = upstream.exchange(Data(b[28...])) { reply(r) }
        }
        defer { relay.stop(); server.stop() }
        let client = DNSCryptClient(config: config(server, relay: "127.0.0.1:\(relay.port)"))
        let r = try await client.query(DNSWireHelper.query("example.com"))
        #expect(r.count > 12)
        #expect(seen.goodCount >= 2 && seen.badCount == 0)      // certificate fetch and the query both went through the relay
    }

    @Test func wrongProviderKeyIsRejected() async {
        let server = MockDNSCryptServer()
        defer { server.stop() }
        var c = config(server)
        c.publicKey = String(repeating: "11", count: 32)
        let client = DNSCryptClient(config: c)
        await #expect(throws: (any Error).self) { _ = try await client.query(DNSWireHelper.query("example.com")) }
        #expect(server.answered == 0)
    }

    final class Seen: @unchecked Sendable {
        private let lock = NSLock(); private var g = 0, b = 0
        func good() { lock.lock(); g += 1; lock.unlock() }
        func bad() { lock.lock(); b += 1; lock.unlock() }
        var goodCount: Int { lock.lock(); defer { lock.unlock() }; return g }
        var badCount: Int { lock.lock(); defer { lock.unlock() }; return b }
    }
}

/// Blocking one-shot UDP exchange with a loopback port (used by the mock relay).
struct LoopbackClient {
    let port: UInt16
    func exchange(_ d: Data) -> Data? {
        let fd = socket(AF_INET, SOCK_DGRAM, 0); defer { close(fd) }
        var tv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_addr.s_addr = inet_addr("127.0.0.1"); addr.sin_port = port.bigEndian
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        let sent = d.withUnsafeBytes { r in withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, r.baseAddress, d.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } }
        guard sent == d.count else { return nil }
        var buf = [UInt8](repeating: 0, count: 65_535)
        let n = recv(fd, &buf, buf.count, 0)
        return n > 0 ? Data(buf[0..<n]) : nil
    }
}

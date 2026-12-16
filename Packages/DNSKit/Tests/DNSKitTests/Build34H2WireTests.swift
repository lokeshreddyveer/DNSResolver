import Foundation
import Network
import NIOCore
import NIOHPACK
import NIOHTTP2
import NIOTransportServices
import Security
import Testing
@testable import DNSProxyCore

/// An isolated HTTP/2-over-TLS server on 127.0.0.1 with a throw-away certificate, used to look at what the client really puts on
/// the wire. The certificate is generated per run (never checked in), imported into memory only (no keychain item, no trusted
/// root, nothing system-wide), and trusted only by the test's own client through an explicit anchor in a debug-only seam.
/// Production certificate validation is untouched: the last two tests show that an untrusted or wrong-name certificate is refused.
final class H2Fixture: @unchecked Sendable {
    let port: Int
    let certificate: SecCertificate
    private let group = NIOTSEventLoopGroup(loopCount: 1)
    private let lock = NSLock()
    private var arrivals: [ContinuousClock.Instant] = []
    private var open = 0, peak = 0
    private var serverTask: Task<Void, Never>?
    typealias Stream = NIOAsyncChannel<HTTP2Frame.FramePayload, HTTP2Frame.FramePayload>
    private let listenerChannel: NIOAsyncChannel<NIOHTTP2Handler.AsyncStreamMultiplexer<Stream>, Never>

    var requestArrivals: [ContinuousClock.Instant] { lock.withLock { arrivals } }
    /// The DNS message of every request, exactly as it arrived (a POST body, or the `dns` parameter of an RFC 8484 GET).
    private var messages: [Data] = []
    var receivedMessages: [Data] { lock.withLock { messages } }
    static func dnsParameter(_ path: String) -> Data? {
        guard let r = path.range(of: "dns=") else { return nil }
        var b = String(path[r.upperBound...].prefix { $0 != "&" }).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }
    var peakConcurrentStreams: Int { lock.withLock { peak } }

    /// The system openssl (LibreSSL) writes an EC private value without its leading zero byte for about one key in 256; Security.framework
    /// then reports success but imports no identity. That is a fixture-generation artefact (confirmed: 5 of 400 keys, all 31-byte), so a
    /// fresh key is generated instead of failing the test.
    static func makeIdentity(name: String) throws -> (SecIdentity, SecCertificate) {
        var last: Error = NSError(domain: "fixture", code: -2)
        for _ in 0..<8 {
            do { return try makeIdentityOnce(name: name) } catch let e as NSError where e.domain == "pkcs12" { last = e }
        }
        throw last
    }

    private static func makeIdentityOnce(name: String) throws -> (SecIdentity, SecCertificate) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("h2fixture-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        func openssl(_ args: [String]) throws {
            let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl"); p.arguments = args; p.currentDirectoryURL = dir
            p.standardOutput = Pipe(); p.standardError = Pipe()
            try p.run(); p.waitUntilExit()
            guard p.terminationStatus == 0 else { throw NSError(domain: "openssl", code: Int(p.terminationStatus)) }
        }
        try """
        [req]
        distinguished_name=dn
        x509_extensions=v3
        prompt=no
        [dn]
        CN=\(name)
        [v3]
        subjectAltName=DNS:\(name),IP:127.0.0.1,IP:::1
        basicConstraints=critical,CA:TRUE
        keyUsage=critical,digitalSignature,keyCertSign
        extendedKeyUsage=serverAuth
        """.write(to: dir.appendingPathComponent("c.cnf"), atomically: true, encoding: .utf8)
        try openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "k.pem"])
        try openssl(["req", "-new", "-x509", "-key", "k.pem", "-out", "c.pem", "-days", "2", "-config", "c.cnf"])
        try openssl(["x509", "-in", "c.pem", "-outform", "der", "-out", "c.der"])
        try openssl(["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "id.p12", "-passout", "pass:t"])
        guard #available(macOS 15, *) else { throw NSError(domain: "fixture", code: -1) }
        let opts: [String: Any] = [kSecImportExportPassphrase as String: "t", kSecImportToMemoryOnly as String: true]
        var items: CFArray?
        let st = SecPKCS12Import(try Data(contentsOf: dir.appendingPathComponent("id.p12")) as CFData, opts as CFDictionary, &items)
        guard st == errSecSuccess, let arr = items as? [[String: Any]], let ref = arr.first?[kSecImportItemIdentity as String],
              let cert = SecCertificateCreateWithData(nil, try Data(contentsOf: dir.appendingPathComponent("c.der")) as CFData)
        else { throw NSError(domain: "pkcs12", code: Int(st)) }
        return (ref as! SecIdentity, cert)
    }

    init(name: String = "doh.test.local") async throws {
        let (identity, cert) = try Self.makeIdentity(name: name)
        certificate = cert
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(identity)!)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "h2")
        listenerChannel = try await NIOTSListenerBootstrap(group: group).tlsOptions(tls)
            .bind(host: "127.0.0.1", port: 0) { channel in
                channel.configureAsyncHTTP2Pipeline(mode: .server) { stream in
                    stream.eventLoop.makeCompletedFuture { try NIOAsyncChannel<HTTP2Frame.FramePayload, HTTP2Frame.FramePayload>(wrappingChannelSynchronously: stream) }
                }
            }
        port = listenerChannel.channel.localAddress?.port ?? 0
    }

    func run() {
        serverTask = Task { [self] in
            do {
                try await listenerChannel.executeThenClose { connections in
                    await withTaskGroup(of: Void.self) { g in
                        do {
                            for try await conn in connections {
                                g.addTask { await self.serveConnection(conn) }
                            }
                        } catch {}
                    }
                }
            } catch {}
        }
    }

    private func serveConnection(_ mux: NIOHTTP2Handler.AsyncStreamMultiplexer<Stream>) async {
        do {
            try await withThrowingTaskGroup(of: Void.self) { g in
                for try await stream in mux.inbound { g.addTask { await self.serveStream(stream) } }
            }
        } catch {}
    }

    private func serveStream(_ stream: NIOAsyncChannel<HTTP2Frame.FramePayload, HTTP2Frame.FramePayload>) async {
        lock.withLock { open += 1; peak = max(peak, open) }
        defer { lock.withLock { open -= 1 } }
        do {
            try await stream.executeThenClose { inbound, outbound in
                var body = Data()
                var arrived = false
                var path: String?
                for try await part in inbound {
                    switch part {
                    case .headers(let h):
                        if !arrived { arrived = true; lock.withLock { arrivals.append(.now) } }
                        if path == nil { path = h.headers.first(name: ":path") }
                    case .data(let d): if case .byteBuffer(let bb) = d.data { body.append(contentsOf: bb.readableBytesView) }
                    default: break
                    }
                    if case .data(let d) = part, d.endStream { break }
                    if case .headers(let h) = part, h.endStream { break }
                }
                if body.isEmpty, let path, let dns = Self.dnsParameter(path) { body = dns }
                lock.withLock { messages.append(body) }
                var reply = body
                if reply.count >= 4 { reply[reply.startIndex + 2] |= 0x80 }          // QR: a response to the same question
                try await outbound.write(.headers(.init(headers: [":status": "200", "content-type": "application/dns-message", "content-length": String(reply.count)])))
                try await outbound.write(.data(.init(data: .byteBuffer(ByteBuffer(bytes: reply)), endStream: true)))
            }
        } catch {}
    }

    func stop() async {
        serverTask?.cancel()
        try? await group.shutdownGracefully()
    }
}

@Suite(.serialized) struct HTTP2WirePacingTests {
    static func query(_ i: Int) -> Data {
        var m = Data([UInt8(i >> 8 & 0xFF), UInt8(i & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        m.append(contentsOf: [1, 0x61, 0, 0, 1, 0, 1])
        return m
    }

    @Test func aFixtureAnswersOverHTTP2WithAnExplicitAnchor() async throws {
        let f = try await H2Fixture(); f.run()
        let s = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", anchorsForTesting: [f.certificate])
        let session = try #require(s, "the fixture offers h2, so ALPN must select it")
        let r = try await session.request(method: "POST", path: "/dns-query", contentType: "application/dns-message", accept: "application/dns-message", body: Self.query(7))
        #expect(r.count == Self.query(7).count)
        #expect(r[2] & 0x80 != 0)
        session.close()
        await f.stop()
    }

    @Test func theAdaptivePacerHoldsTheWireRateToItsLimit() async throws {
        let f = try await H2Fixture(); f.run()
        let s = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", anchorsForTesting: [f.certificate])
        let session = try #require(s)
        var policy = PacerPolicy(); policy.initialRate = 20; policy.burst = 4; policy.maxWait = .seconds(10)
        let pacer = AdaptivePacer(policy: policy)
        let n = 44
        try await withThrowingTaskGroup(of: Void.self) { g in
            for i in 0..<n {
                g.addTask {
                    _ = try await session.request(method: "POST", path: "/dns-query", contentType: "application/dns-message", accept: "application/dns-message",
                                                  body: Self.query(i), beforeWrite: { try await pacer.acquire() })
                }
            }
            try await g.waitForAll()
        }
        let t = f.requestArrivals.sorted()
        #expect(t.count == n, "every request reached the server exactly once")
        // On the wire (as the server saw it): at most `burst` in the first instant, then no faster than the rate. Over any
        // window of one second, allowance is burst + rate.
        var worst = 0
        for (i, a) in t.enumerated() {
            let inWindow = t[i...].prefix { $0 - a <= .seconds(1) }.count
            worst = max(worst, inWindow)
        }
        #expect(worst <= 4 + 20 + 2, "no one-second window carried more than burst + rate (+2 for scheduling jitter), saw \(worst)")
        let span = (t.last! - t.first!) / .seconds(1)
        #expect(span >= Double(n - 4) / 20 * 0.85, "40 queries beyond the burst cannot arrive faster than 20 per second, took \(span) s")
        session.close()
        await f.stop()
    }

    @Test func streamsInFlightNeverExceedTheClientCap() async throws {
        let f = try await H2Fixture(); f.run()
        let s = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", streamCap: 6, anchorsForTesting: [f.certificate])
        let session = try #require(s)
        try await withThrowingTaskGroup(of: Void.self) { g in
            for i in 0..<60 {
                g.addTask { _ = try await session.request(method: "POST", path: "/dns-query", contentType: "application/dns-message", accept: "application/dns-message", body: Self.query(i)) }
            }
            try await g.waitForAll()
        }
        #expect(f.peakConcurrentStreams <= 6, "the server never saw more than the cap of 6 streams open at once, saw \(f.peakConcurrentStreams)")
        session.close()
        await f.stop()
    }

    @Test func aCertificateTheSystemDoesNotTrustIsRefused() async throws {
        let f = try await H2Fixture(); f.run()
        // No anchor given: production validation, which must not accept a throw-away certificate.
        await #expect(throws: (any Error).self) {
            _ = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local")
        }
        await f.stop()
    }

    @Test func aTrustedCertificateForTheWrongNameIsRefused() async throws {
        let f = try await H2Fixture(); f.run()
        await #expect(throws: (any Error).self) {
            _ = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "other.test.local", anchorsForTesting: [f.certificate])
        }
        await f.stop()
    }
}

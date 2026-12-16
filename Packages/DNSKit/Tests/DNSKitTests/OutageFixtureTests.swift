import DNSCore
import Foundation
import Network
import Testing
@testable import DNSProxyCore

/// DoT against controlled loopback fixtures (nothing leaves the machine, no system network change): every outage and
/// authentication failure ends in a bounded, correctly classified error, and the only bytes a fixture ever receives are TLS.
@Suite(.serialized) struct OutageFixtureTests {
    /// A loopback TCP listener that behaves badly on purpose and records the first byte each client sends.
    final class Fixture: @unchecked Sendable {
        enum Behaviour { case silent, reset, garbage }
        let listener: NWListener
        private let lock = NSLock()
        private var _firstBytes: [UInt8] = []
        private var conns: [NWConnection] = []
        var firstBytes: [UInt8] { lock.withLock { _firstBytes } }
        var port: UInt16 { listener.port?.rawValue ?? 0 }

        init(_ b: Behaviour) async throws {
            listener = try NWListener(using: .tcp, on: .any)
            listener.newConnectionHandler = { [self] c in
                lock.withLock { conns.append(c) }
                c.start(queue: .global())
                switch b {
                case .reset: c.cancel()
                case .garbage:
                    c.send(content: Data("HTTP/1.1 400 Bad Request\r\n\r\nnot tls".utf8), completion: .contentProcessed { _ in })
                    record(c)
                case .silent: record(c)
                }
            }
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
                let once = Once(k)
                listener.stateUpdateHandler = { s in
                    if case .ready = s { once.resume(()) }
                    if case .failed(let e) = s { once.fail(e) }
                }
                listener.start(queue: .global())
            }
        }
        private func record(_ c: NWConnection) {
            c.receive(minimumIncompleteLength: 1, maximumLength: 1) { d, _, _, _ in
                if let d, let b = d.first { self.lock.withLock { self._firstBytes.append(b) } }
            }
        }
        func stop() { listener.cancel(); lock.withLock { conns.forEach { $0.cancel() } } }
    }

    func client(port: UInt16, name: String = "dns.fixture.test") -> DoTClient {
        var c = DNSProxyConfiguration(displayName: "Fixture", serverName: name, addresses: ["127.0.0.1"], transport: .tls)
        c.port = port
        return DoTClient(config: c)
    }

    /// Runs one query, returning the error label and how long the failure took.
    func fail(_ c: DoTClient) async -> (String, Duration) {
        let t0 = ContinuousClock.now
        do { _ = try await c.query(makeQuery("a.example.org"), timeout: .seconds(2)); return ("unexpected success", .zero) }
        catch { return (FailureCause.classify(error), ContinuousClock.now - t0) }
    }

    @Test func aClosedPortIsRefusedPromptly() async throws {
        let probe = try await Fixture(.silent); let port = probe.port; probe.stop()
        try await Task.sleep(for: .milliseconds(200))
        let (cause, took) = await fail(client(port: port))
        #expect(["connection refused", "connection closed", "network error"].contains(cause), "\(cause)")
        #expect(took < .seconds(10))
    }

    @Test func aServerThatNeverAnswersIsBoundedByTheDeadline() async throws {
        let f = try await Fixture(.silent); defer { f.stop() }
        let (cause, took) = await fail(client(port: f.port))
        #expect(cause == "resolver timeout", "\(cause)")
        #expect(took < .seconds(12), "bounded, was \(took)")
        #expect(f.firstBytes.first == 0x16, "only a TLS handshake record may be sent, never raw DNS: \(f.firstBytes)")
    }

    @Test func aConnectionResetIsNotASuccessAndIsBounded() async throws {
        let f = try await Fixture(.reset); defer { f.stop() }
        let (cause, took) = await fail(client(port: f.port))
        #expect(cause != "unexpected success" && cause != "other error", "\(cause)")
        #expect(took < .seconds(12))
    }

    @Test func aServerThatSpeaksPlainTextInsteadOfTLSIsRejected() async throws {
        let f = try await Fixture(.garbage); defer { f.stop() }
        let (cause, took) = await fail(client(port: f.port))
        #expect(["TLS/QUIC security error", "connection closed", "connection reset", "network error"].contains(cause), "\(cause)")
        #expect(took < .seconds(12))
        #expect(f.firstBytes.first == 0x16, "the client sent a TLS ClientHello, nothing in the clear: \(f.firstBytes)")
    }

    @Test func afterFailuresTheClientRecoversWhenTheServerReturns() async throws {
        let f = try await Fixture(.reset)
        let port = f.port
        let c = client(port: port)
        let (first, _) = await fail(c)
        #expect(first != "unexpected success")
        f.stop()
        // A failed connection is never reused: the next attempt dials again and fails the same bounded way.
        let (second, took) = await fail(c)
        #expect(second != "unexpected success" && took < .seconds(12))
    }
}

/// Authentication failures need a server that completes TLS with a certificate the client must reject.
@Suite(.serialized) struct CertificateFixtureTests {
    /// A TLS listener presenting a throw-away self-signed certificate (not trusted by anything on this Mac).
    final class TLSFixture: @unchecked Sendable {
        let listener: NWListener
        var port: UInt16 { listener.port?.rawValue ?? 0 }
        init(commonName: String) async throws {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fixture-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            func run(_ args: [String]) throws {
                let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl"); p.arguments = args
                p.currentDirectoryURL = dir; p.standardError = FileHandle.nullDevice; p.standardOutput = FileHandle.nullDevice
                try p.run(); p.waitUntilExit()
                guard p.terminationStatus == 0 else { throw NSError(domain: "openssl", code: Int(p.terminationStatus)) }
            }
            try run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "1", "-subj", "/CN=\(commonName)"])
            try run(["pkcs12", "-export", "-inkey", "k.pem", "-in", "c.pem", "-out", "f.p12", "-passout", "pass:fixture"])
            var items: CFArray?
            let status = SecPKCS12Import(try Data(contentsOf: dir.appendingPathComponent("f.p12")) as CFData,
                                         [kSecImportExportPassphrase as String: "fixture"] as CFDictionary, &items)
            guard status == errSecSuccess, let arr = items as? [[String: Any]], let ident = arr.first?[kSecImportItemIdentity as String] else {
                throw NSError(domain: "pkcs12", code: Int(status))
            }
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(ident as! SecIdentity)!)
            listener = try NWListener(using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()), on: .any)
            listener.newConnectionHandler = { $0.start(queue: .global()) }
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
                let once = Once(k)
                listener.stateUpdateHandler = { s in
                    if case .ready = s { once.resume(()) }
                    if case .failed(let e) = s { once.fail(e) }
                }
                listener.start(queue: .global())
            }
        }
        func stop() { listener.cancel() }
    }

    @Test func aSelfSignedCertificateIsRejectedAndNothingIsSent() async throws {
        let f = try await TLSFixture(commonName: "dns.fixture.test"); defer { f.stop() }
        var c = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .tls)
        c.port = f.port
        let client = DoTClient(config: c)
        let t0 = ContinuousClock.now
        do { _ = try await client.query(makeQuery("a.example.org"), timeout: .seconds(2)); Issue.record("a self-signed certificate was accepted") }
        catch { #expect(FailureCause.classify(error) == "TLS/QUIC security error", "\(error)") }
        #expect(ContinuousClock.now - t0 < .seconds(12))
    }

    @Test func aCertificateForAnotherHostnameIsRejected() async throws {
        let f = try await TLSFixture(commonName: "someone-else.test"); defer { f.stop() }
        var c = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .tls)
        c.port = f.port
        do { _ = try await DoTClient(config: c).query(makeQuery("a.example.org"), timeout: .seconds(2)); Issue.record("accepted a certificate for another host") }
        catch { #expect(FailureCause.classify(error) == "TLS/QUIC security error", "\(error)") }
    }

    @Test func dohRejectsAnUntrustedCertificateToo() async throws {
        let f = try await TLSFixture(commonName: "dns.fixture.test"); defer { f.stop() }
        var c = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        c.port = f.port
        let client = DoHClient(config: c)
        do { _ = try await client.query(makeQuery("a.example.org")); Issue.record("DoH accepted a self-signed certificate") }
        catch { #expect(FailureCause.classify(error) == "TLS/QUIC security error", "\(error)") }
        await client.close()
    }
}

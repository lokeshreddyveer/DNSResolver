import Foundation
import Network
import Security
import Testing
@testable import DNSProxyCore

/// Build 48 live check L-11: a DoH server that speaks only HTTP/1.1 must abort a handshake whose ALPN offers h2 alone (RFC 7301 §3.2;
/// Network.framework, nginx 1.21.4+ and Go servers do). The HTTP/2 attempt therefore has to offer http/1.1 as well and report
/// "use HTTP/1.1" (nil), so the caller falls back, instead of failing the handshake and leaving the resolver unreachable.
@Suite(.serialized) struct HTTP1OnlyServerALPNTests {
    /// A TLS server on 127.0.0.1 that offers only http/1.1 and records what each connection negotiated. In-memory identity, trusted
    /// only through the test's explicit anchor.
    final class H1OnlyTLSServer: @unchecked Sendable {
        let listener: NWListener
        let certificate: SecCertificate
        let port: UInt16
        private let log = NegotiatedLog()
        var negotiated: [String] { log.all }

        init() async throws {
            let (identity, cert) = try H2Fixture.makeIdentity(name: "doh.test.local")
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(identity)!)
            sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
            let l = try NWListener(using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()), on: .any)
            let log = self.log
            l.newConnectionHandler = { conn in
                conn.stateUpdateHandler = { st in
                    guard case .ready = st,
                          let meta = conn.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
                          let p = sec_protocol_metadata_get_negotiated_protocol(meta.securityProtocolMetadata) else { return }
                    log.add(String(cString: p))
                }
                conn.start(queue: .global())
            }
            listener = l; certificate = cert
            port = try await withCheckedThrowingContinuation { (c: CheckedContinuation<UInt16, Error>) in
                let once = ResumeOnce()
                l.stateUpdateHandler = { s in
                    switch s {
                    case .ready: if once.claim() { c.resume(returning: l.port?.rawValue ?? 0) }
                    case .failed(let e): if once.claim() { c.resume(throwing: e) }
                    default: break
                    }
                }
                l.start(queue: .global())
            }
        }
    }

    final class NegotiatedLog: @unchecked Sendable {
        private let lock = NSLock(); private var seen: [String] = []
        func add(_ p: String) { lock.withLock { seen.append(p) } }
        var all: [String] { lock.withLock { seen } }
    }

    /// True for the first caller only, so a continuation is resumed exactly once.
    final class ResumeOnce: @unchecked Sendable {
        private let lock = NSLock(); private var done = false
        func claim() -> Bool { lock.withLock { if done { return false }; done = true; return true } }
    }

    @Test func anHTTP1OnlyServerIsReportedAsHTTP1NotAsAFailedHandshake() async throws {
        let server = try await H1OnlyTLSServer()
        defer { server.listener.cancel() }
        let session = try await DoH2Session.connect(address: "127.0.0.1", port: server.port, serverName: "doh.test.local",
                                                    anchorsForTesting: [server.certificate])
        #expect(session == nil, "the server chose HTTP/1.1, so the caller must fall back to it rather than fail")
        session?.close()
        for _ in 0..<20 where server.negotiated.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
        #expect(server.negotiated == ["http/1.1"], "the handshake completed with http/1.1, it was not aborted")
    }

    @Test func anHTTP2ServerIsStillUsedOverHTTP2() async throws {
        let f = try await H2Fixture(); f.run()
        let s = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", anchorsForTesting: [f.certificate])
        let session = try #require(s, "offering http/1.1 second must not stop h2 from being chosen when the server supports it")
        session.close()
        await f.stop()
    }
}

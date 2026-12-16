import DNSCore
import Foundation
import Network
import NIOCore
import NIOHTTP2
import NIOTransportServices
import Security
import Testing
@testable import DNSProxyCore

/// Build 48 live check L-2 (VPN kill switch): Surfshark's kill switch, switched on, silently black-holed the established HTTP/2
/// connection inside the tunnel. The socket stayed open, nothing came back, and macOS reported no path change. The connection was
/// meant to be replaced once it had been silent for `DoH2Session.silenceLimit`, but each query's own deadline (7 s) always ended the
/// attempt before the attempt's timer (5 s plus the pacer's wait) could, so the transport saw a cancellation, never a timeout, and
/// kept sending every query into the dead connection until something else closed it.
@Suite(.serialized) struct StalledHTTP2ConnectionTests {
    /// An HTTP/2-over-TLS server on 127.0.0.1 whose first connection answers one request and then goes silent (it reads requests
    /// and never replies, the socket stays open), as a black-holed path looks from the client. Later connections answer normally.
    final class StallingH2Server: @unchecked Sendable {
        let port: Int
        let certificate: SecCertificate
        private let group = NIOTSEventLoopGroup(loopCount: 1)
        private let lock = NSLock()
        private var connections = 0, firstAnswered = false
        private var serverTask: Task<Void, Never>?
        typealias Stream = NIOAsyncChannel<HTTP2Frame.FramePayload, HTTP2Frame.FramePayload>
        private let listenerChannel: NIOAsyncChannel<NIOHTTP2Handler.AsyncStreamMultiplexer<Stream>, Never>
        var connectionCount: Int { lock.withLock { connections } }

        init() async throws {
            let (identity, cert) = try H2Fixture.makeIdentity(name: "doh.test.local")
            certificate = cert
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(identity)!)
            sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "h2")
            listenerChannel = try await NIOTSListenerBootstrap(group: group).tlsOptions(tls)
                .bind(host: "127.0.0.1", port: 0) { channel in
                    channel.configureAsyncHTTP2Pipeline(mode: .server) { stream in
                        stream.eventLoop.makeCompletedFuture { try Stream(wrappingChannelSynchronously: stream) }
                    }
                }
            port = listenerChannel.channel.localAddress?.port ?? 0
        }

        func run() {
            serverTask = Task { [self] in
                do {
                    try await listenerChannel.executeThenClose { inbound in
                        await withTaskGroup(of: Void.self) { g in
                            do {
                                for try await mux in inbound {
                                    let n = lock.withLock { connections += 1; return connections }
                                    g.addTask { await self.serve(mux, connection: n) }
                                }
                            } catch {}
                        }
                    }
                } catch {}
            }
        }

        private func serve(_ mux: NIOHTTP2Handler.AsyncStreamMultiplexer<Stream>, connection n: Int) async {
            do {
                try await withThrowingTaskGroup(of: Void.self) { g in
                    for try await stream in mux.inbound {
                        // Connection 1 answers its first request only; every later request on it is read and never answered.
                        let answer = n > 1 || lock.withLock { () -> Bool in if firstAnswered { return false }; firstAnswered = true; return true }
                        g.addTask { await self.serveStream(stream, answer: answer) }
                    }
                }
            } catch {}
        }

        private func serveStream(_ stream: Stream, answer: Bool) async {
            do {
                try await stream.executeThenClose { inbound, outbound in
                    var body = Data(), path: String?
                    for try await part in inbound {
                        if case .headers(let h) = part, path == nil { path = h.headers.first(name: ":path") }
                        if case .data(let d) = part, case .byteBuffer(let bb) = d.data { body.append(contentsOf: bb.readableBytesView) }
                        if case .data(let d) = part, d.endStream { break }
                        if case .headers(let h) = part, h.endStream { break }
                    }
                    guard answer else { try await Task.sleep(for: .seconds(120)); return }    // silent: no reply, stream left open
                    if body.isEmpty, let path, let dns = H2Fixture.dnsParameter(path) { body = dns }
                    var reply = body
                    if reply.count >= 4 { reply[reply.startIndex + 2] |= 0x80 }     // QR: a NODATA response to the same question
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

    final class Answers: @unchecked Sendable {
        private let lock = NSLock()
        private var times: [Duration] = []
        func add(_ d: Duration) { lock.withLock { times.append(d) } }
        var first: Duration? { lock.withLock { times.min() } }
        var count: Int { lock.withLock { times.count } }
    }

    static func rcode(_ d: Data?) -> Int? { guard let d, d.count >= 4 else { return nil }; return Int(d[d.startIndex + 3] & 0x0F) }

    /// Lookups keep arriving (one every 0.5 s, each a different name, as applications make them) while the connection is silent. The
    /// connection must be replaced once it has been silent for the limit (8 s), so answers resume within about that time, and not only
    /// when the connection ages out of the pool (30 s).
    @Test func aConnectionThatStopsAnsweringIsReplacedAfterTheSilenceLimit() async throws {
        let server = try await StallingH2Server(); server.run()
        let config = DNSProxyConfiguration(displayName: "F", serverName: "doh.test.local", addresses: ["127.0.0.1"],
                                           port: UInt16(server.port), transport: .https)
        let client = DoHClient(config: config, pacer: AdaptivePacer(policy: PacerPolicy()), h2AnchorsForTesting: [server.certificate])
        let pipeline = DNSFilterPipeline(upstream: client)
        #expect(Self.rcode(await pipeline.resolve(makeQuery("first.stall.example"))) == 0, "the first lookup is answered on connection 1")
        let silentFrom = ContinuousClock.now, answers = Answers()
        await withTaskGroup(of: Void.self) { g in
            for i in 1...28 {
                g.addTask {
                    try? await Task.sleep(for: .milliseconds(500 * i))
                    if Self.rcode(await pipeline.resolve(makeQuery("s\(i).stall.example"))) == 0 { answers.add(ContinuousClock.now - silentFrom) }
                }
            }
        }
        let first = try #require(answers.first, "no lookup was answered within \(ContinuousClock.now - silentFrom) of the connection going silent")
        #expect(first < .seconds(11), "answers resume once the silent connection is replaced (silence limit 8 s), got \(first)")
        #expect(server.connectionCount == 2, "exactly one replacement connection")
        await client.close()
        await server.stop()
    }

    /// The rule itself: a request abandoned by its caller counts against the connection only when it had waited as long as an exchange
    /// may take and the connection has answered nothing for longer than the silence limit; a quick cancellation never does.
    @Test func anAbandonedRequestCountsOnlyAfterALongWaitOnASilentConnection() {
        let now = Date()
        #expect(DoH2Session.shouldRetire(after: CancellationError(), lastAnswer: now.addingTimeInterval(-9), waited: 7, now: now))
        #expect(!DoH2Session.shouldRetire(after: CancellationError(), lastAnswer: now.addingTimeInterval(-9), waited: 0.2, now: now), "the client went away quickly")
        #expect(!DoH2Session.shouldRetire(after: CancellationError(), lastAnswer: now.addingTimeInterval(-3), waited: 7, now: now), "answered recently: one slow answer")
        #expect(!DoH2Session.shouldRetire(after: CancellationError(), lastAnswer: now.addingTimeInterval(-60), waited: 0, now: now), "idle, then a quick cancellation")
    }
}

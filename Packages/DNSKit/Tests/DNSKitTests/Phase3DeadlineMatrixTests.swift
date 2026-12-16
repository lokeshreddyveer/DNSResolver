import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// The seven-second end-to-end deadline, across every transport, through the real pipeline and the real clients (not fakes):
/// connection establishment, pacing, queued requests, retries, recovery and fallback all draw on it, and nothing extends it.
/// Every resolver here is a black hole on 127.0.0.1: TCP accepted and never answered, or QUIC's UDP datagrams taken and never
/// answered. A lookup must come back (SERVFAIL) within the deadline; the 7.6 s bound is the one the existing deadline tests use
/// for scheduling slack on a loaded machine.
@Suite(.serialized) struct Phase3DeadlineMatrixTests {
    /// Accepts and holds connections without ever sending a byte.
    final class BlackHole: @unchecked Sendable {
        let listener: NWListener
        private let lock = NSLock(); private var held: [NWConnection] = []
        private(set) var port: UInt16 = 0
        init(udp: Bool) throws {
            let p: NWParameters = udp ? .udp : .tcp
            p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
            listener = try NWListener(using: p)
            listener.newConnectionHandler = { [weak self] c in
                c.start(queue: .global())
                self?.lock.withLock { self?.held.append(c) }
                @Sendable func swallow() { c.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { _, _, done, e in if e == nil && !done { swallow() } } }
                swallow()
            }
        }
        func start() async throws {
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
                let once = Once(k)
                listener.stateUpdateHandler = { s in if case .ready = s { once.resume(()) } else if case .failed(let e) = s { once.fail(e) } }
                listener.start(queue: .global())
            }
            port = listener.port?.rawValue ?? 0
        }
        func stop() { listener.cancel(); lock.withLock { held.forEach { $0.cancel() } } }
    }

    static let bound = Duration.milliseconds(7_600)

    static func config(_ t: DNSTransport, port: UInt16, tag: String) -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: tag, serverName: "\(tag).deadline.test", addresses: ["127.0.0.1"], transport: t)
        c.port = port
        if t == .odoh { c.relay = "https://relay-\(tag).deadline.test:\(port)/proxy"; c.relayAddresses = ["127.0.0.1"]; c.path = "/dns-query" }
        return c
    }

    /// Sends `n` lookups at once through a pipeline in front of `upstream`; returns the slowest time to an answer, and whether every
    /// answer was SERVFAIL.
    static func run(_ upstream: any DNSUpstream, n: Int, label: String) async -> (slowest: Duration, allServfail: Bool) {
        let p = DNSFilterPipeline(upstream: upstream)
        let results = await withTaskGroup(of: (Duration, Int).self) { g in
            for i in 0..<n {
                g.addTask {
                    let t0 = ContinuousClock.now
                    let r = await p.resolve(makeQuery("d\(i)-\(label).example.org", id: UInt16(i)))
                    return (ContinuousClock.now - t0, r.map { Int($0[$0.startIndex + 3] & 0x0F) } ?? -1)
                }
            }
            var out: [(Duration, Int)] = []; for await r in g { out.append(r) }; return out
        }
        await upstream.close()
        return (results.map(\.0).max() ?? .zero, results.allSatisfy { $0.1 == 2 })
    }

    static func odoh(port: UInt16) -> ODoHClient {
        var c = DNSProxyConfiguration(displayName: "odoh", serverName: "odoh.deadline.test", addresses: ["127.0.0.1"], transport: .odoh)
        c.relay = "https://relay.deadline.test/proxy"; c.relayAddresses = ["127.0.0.1"]; c.path = "/dns-query"
        c.port = port            // the target's key-configuration fetch goes to the black hole too (nothing ever answers)
        let limiter = ConnectLimit()
        return ODoHClient(config: c, pacer: nil, target: nil, open: { @Sendable in
            let limit = limiter.limit()
            let conn = DoHConnection(address: "127.0.0.1", port: port, serverName: "relay.deadline.test", path: "/proxy", connectTimeout: limit)
            do {
                try await withTaskCancellationHandler { try await limiter.run(limit) { try await conn.start() } } onCancel: { conn.cancel() }
                return conn
            } catch { conn.cancel(); throw error }
        })
    }

    @Test func everyTransportEndsAtTheDeadline() async throws {
        let tcp = try BlackHole(udp: false), udp = try BlackHole(udp: true)
        try await tcp.start(); try await udp.start()
        defer { tcp.stop(); udp.stop() }
        let cases: [(String, any DNSUpstream)] = [
            ("dot", UpstreamFactory.makeSingle(Self.config(.tls, port: tcp.port, tag: "dot"))),
            ("doh", UpstreamFactory.makeSingle(Self.config(.https, port: tcp.port, tag: "doh"))),
            // ODoH relays are https on port 443 by rule, which a test cannot bind: the same client is given relay connections to
            // the black hole through its test seam, opened and bounded as its own `openRelay` does (the production connect limit).
            ("odoh", Self.odoh(port: tcp.port)),
            ("doq", UpstreamFactory.makeSingle(Self.config(.doq, port: udp.port, tag: "doq"))),
            ("doh3", UpstreamFactory.makeSingle(Self.config(.doh3, port: udp.port, tag: "doh3"))),
            // Fallback: both members dead, so the chain's retries and its hand-over all have to fit in the one deadline.
            ("dot→doh", UpstreamFactory.chain([UpstreamFactory.makeSingle(Self.config(.tls, port: tcp.port, tag: "fb-dot")),
                                                UpstreamFactory.makeSingle(Self.config(.https, port: tcp.port, tag: "fb-doh"))])),
            ("doq→dot", UpstreamFactory.chain([UpstreamFactory.makeSingle(Self.config(.doq, port: udp.port, tag: "fb-doq")),
                                                UpstreamFactory.makeSingle(Self.config(.tls, port: tcp.port, tag: "fb-dot2"))])),
        ]
        for (label, up) in cases { #expect(!(up is RefusedUpstream), "\(label) must be the real client, not a refusal") }
        // One lookup per transport, all at once (independent clients).
        let single = await withTaskGroup(of: (String, Duration, Bool).self) { g in
            for (label, up) in cases { g.addTask { let r = await Self.run(up, n: 1, label: label); return (label, r.slowest, r.allServfail) } }
            var out: [(String, Duration, Bool)] = []; for await r in g { out.append(r) }; return out
        }
        for (label, took, servfail) in single.sorted(by: { $0.0 < $1.0 }) {
            print("P3 deadline \(label): \(took)")
            #expect(took <= Self.bound, "\(label): \(took)")
            #expect(servfail, "\(label): a lookup that ran out of time is answered SERVFAIL")
        }
    }

    /// 64 lookups at once to one dead DoT resolver: 8 connection slots, the rest queued or turned away by pacing. Queueing and
    /// pacing draw on the same deadline: no lookup waits past it.
    @Test func queuedAndPacedLookupsEndAtTheDeadline() async throws {
        let tcp = try BlackHole(udp: false); try await tcp.start(); defer { tcp.stop() }
        let r = await Self.run(UpstreamFactory.makeSingle(Self.config(.tls, port: tcp.port, tag: "burst")), n: 64, label: "burst")
        print("P3 deadline DoT burst of 64: slowest \(r.slowest)")
        #expect(r.slowest <= Self.bound, "\(r.slowest)")
        #expect(r.allServfail)
    }
}

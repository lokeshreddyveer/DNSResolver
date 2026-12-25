import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// Phase 3 Batch D (P3-07): the DNS-over-TLS pipelining prototype against a real encrypted loopback resolver (TLS 1.3, a throw-away
/// certificate trusted only through the test-build anchor seam). The serial model stays the default; these tests cover the scenarios
/// the crosswalk lists for the prototype.
@Suite(.serialized) struct Phase3DoTPipelineTests {
    /// A DoT resolver on 127.0.0.1. A first label "d<ms>" delays that answer; `behavior` scripts the ways a server can get it wrong.
    final class LoopbackDoTServer: @unchecked Sendable {
        enum Behavior: Sendable {
            case answer
            case reverse(Int)              // the first n queries on a connection are answered together, last first
            case closeAfterFirst           // answers the first query on a connection, then closes it (gracefully, after the answer)
            case dropWhileBusy             // a query that arrives while another is outstanding on the connection is ignored
            case duplicate                 // every answer is sent twice
            case unsolicited               // an answer to an ID nobody asked comes before each real one
            case wrongQuestion             // the answer has the query's ID and another name
            case fragmented                // every answer is written one byte at a time
            case coalesce(Int)             // n answers in one write
            case closeAfterReceiving(Int)  // the connection is closed, unanswered, once n queries have arrived
        }
        final class Conn: @unchecked Sendable { let c: NWConnection;   // touched only on the server queue
             let index: Int; var framer = TCPFramer(); var received = 0, outstanding = 0; var held: [Data] = []
            var gone = false
            init(_ c: NWConnection, _ i: Int) { self.c = c; index = i } }
        let listener: NWListener
        let certificate: SecCertificate
        private(set) var port: UInt16 = 0
        private let behavior: Behavior, firstConnectionOnly: Bool
        private let lock = NSLock()
        private var _connections = 0, _open = 0, _queries = 0, _maxOutstanding = 0, _ids: [UInt16] = []
        private var _received: [Data] = []
        private let queue = DispatchQueue(label: "loopback.dot")
        var connections: Int { lock.withLock { _connections } }
        var openConnections: Int { lock.withLock { _open } }
        var queries: Int { lock.withLock { _queries } }
        var maxOutstanding: Int { lock.withLock { _maxOutstanding } }
        var ids: [UInt16] { lock.withLock { _ids } }
        /// Every query exactly as it arrived (Phase 5 Batch D: what the resolver sees on the wire).
        var received: [Data] { lock.withLock { _received } }

        init(_ behavior: Behavior, firstConnectionOnly: Bool = false) throws {
            self.behavior = behavior; self.firstConnectionOnly = firstConnectionOnly
            let (identity, cert) = try H2Fixture.makeIdentity(name: "dot.test.local")
            certificate = cert
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(identity)!)
            let p = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
            p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
            listener = try NWListener(using: p)
            listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        }
        func start() async throws {
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
                let once = Once(k)
                listener.stateUpdateHandler = { s in if case .ready = s { once.resume(()) } else if case .failed(let e) = s { once.fail(e) } }
                listener.start(queue: queue)
            }
            port = listener.port?.rawValue ?? 0
        }
        func stop() { listener.cancel() }

        private func accept(_ c: NWConnection) {
            let n = lock.withLock { _connections += 1; _open += 1; return _connections }
            let s = Conn(c, n)
            c.stateUpdateHandler = { [weak self] st in       // on the server queue; failed is followed by cancelled: count once
                switch st { case .cancelled, .failed: if !s.gone { s.gone = true; self?.lock.withLock { self?._open -= 1 } }; default: break }
            }
            c.start(queue: queue)
            read(s)
        }
        private func read(_ s: Conn) {
            s.c.receive(minimumIncompleteLength: 1, maximumLength: 65_537) { [weak self] d, _, complete, e in
                guard let self else { return }
                if let d { for q in s.framer.append(d) { self.handle(q, s) } }
                if e != nil || complete { s.c.cancel(); return }
                self.read(s)
            }
        }
        private func handle(_ q: Data, _ s: Conn) {
            s.received += 1; s.outstanding += 1
            lock.withLock { _queries += 1; _ids.append(DNSMessage.id(q) ?? 0); _received.append(q); _maxOutstanding = max(_maxOutstanding, s.outstanding) }
            let b = firstConnectionOnly && s.index > 1 ? .answer : behavior
            let delay = Self.delay(q)
            switch b {
            case .answer: send([Self.reply(q)], s, after: delay)
            case .reverse(let n):
                guard s.received <= n else { send([Self.reply(q)], s, after: delay); return }
                s.held.append(q)
                if s.held.count == n { let all = s.held.reversed().map { Self.reply($0) }; s.held = []; for r in all { send([r], s, after: .zero) } }
            case .closeAfterFirst:
                guard s.received == 1 else { return }
                queue.asyncAfter(deadline: .now() + .milliseconds(50)) {
                    s.c.send(content: TCPFramer.frame(Self.reply(q))!, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
                }
            case .dropWhileBusy:
                if s.outstanding == 1 { send([Self.reply(q)], s, after: .milliseconds(50)) } else { s.outstanding -= 1 }
            case .duplicate: send([Self.reply(q), Self.reply(q)], s, after: delay)
            case .unsolicited:
                var stray = Self.reply(q); let id = (DNSMessage.id(q) ?? 0) ^ 0x5A5A
                stray[0] = UInt8(id >> 8); stray[1] = UInt8(id & 0xFF)
                send([stray, Self.reply(q)], s, after: delay)
            case .wrongQuestion: send([Self.reply(makeQuery("someone-else.example.org", id: DNSMessage.id(q) ?? 0))], s, after: delay)
            case .fragmented:
                let bytes = TCPFramer.frame(Self.reply(q))!
                for b in bytes { s.c.send(content: Data([b]), completion: .contentProcessed { _ in }) }
                s.outstanding -= 1
            case .coalesce(let n):
                s.held.append(q)
                if s.held.count == n {
                    var all = Data(); for x in s.held { all.append(TCPFramer.frame(Self.reply(x))!) }
                    s.outstanding -= n; s.held = []
                    s.c.send(content: all, completion: .contentProcessed { _ in })
                }
            case .closeAfterReceiving(let n): if s.received == n { s.c.cancel() }
            }
        }
        private func send(_ replies: [Data], _ s: Conn, after d: Duration) {
            let ms = Int(d.components.seconds * 1000 + d.components.attoseconds / 1_000_000_000_000_000)
            queue.asyncAfter(deadline: .now() + .milliseconds(ms)) {
                s.outstanding -= 1
                for r in replies { s.c.send(content: TCPFramer.frame(r)!, completion: .contentProcessed { _ in }) }
            }
        }
        /// The query's question with QR, RA and NOERROR set and nothing else.
        static func reply(_ q: Data) -> Data {
            var r = Data(q.prefix(DNSMessage.questionEnd(q)!))
            r[2] = 0x81; r[3] = 0x80
            for k in 6...11 { r[k] = 0 }
            return r
        }
        static func delay(_ q: Data) -> Duration {
            let len = Int(q[12]); guard len > 1, q[13] == UInt8(ascii: "d") else { return .zero }
            let digits = String(decoding: q[14..<(13 + len)], as: UTF8.self).prefix { $0.isNumber }
            return .milliseconds(Int(digits) ?? 0)
        }
    }

    static func client(_ s: LoopbackDoTServer, pipelining: DoTPipelining? = DoTPipelining()) -> DoTClient {
        var c = DNSProxyConfiguration(displayName: "Loopback DoT", serverName: "dot.test.local", addresses: ["127.0.0.1"], transport: .tls)
        c.port = s.port
        return DoTClient(config: c, pacer: AdaptivePacer(), open: nil, pipelining: pipelining, anchorsForTesting: [s.certificate])
    }

    /// Runs the queries at once; each result is the reply, or the error's description.
    static func burst(_ c: DoTClient, _ queries: [Data], timeout: Duration = .seconds(5)) async -> [Result<Data, Error>] {
        await withTaskGroup(of: (Int, Result<Data, Error>).self) { g in
            for (i, q) in queries.enumerated() {
                g.addTask { do { return (i, .success(try await c.query(q, timeout: timeout))) } catch { return (i, .failure(error)) } }
            }
            var out = [Result<Data, Error>?](repeating: nil, count: queries.count)
            for await (i, r) in g { out[i] = r }
            return out.map { $0! }
        }
    }
    /// The reply belongs to the query: same ID, same question.
    static func matches(_ reply: Data, _ query: Data) -> Bool {
        DNSMessage.id(reply) == DNSMessage.id(query) && DoTPipe.questionKey(reply) == DoTPipe.questionKey(query)
    }
    static func names(_ n: Int, _ prefix: String = "") -> [Data] {
        (0..<n).map { makeQuery("\(prefix)q\($0).example.org", id: UInt16(0x1000 + $0)) }
    }

    // MARK: Default and eligibility

    @Test func theSerialModelStaysTheDefault() {
        #expect(DoTClient.defaultPipelining == nil)
    }

    /// Signed, transaction and zone-transfer queries keep a connection of their own, as the cache and the coalescer treat them.
    @Test func onlyOrdinaryLookupsArePipelined() {
        #expect(DoTPipelining.key(makeQuery("a.example.org")) != nil)
        #expect(DoTPipelining.key(makeQuery("a.example.org", type: 252)) == nil, "AXFR")
        #expect(DoTPipelining.key(makeQuery("a.example.org", type: 251)) == nil, "IXFR")
        var tsig = makeQuery("a.example.org"); tsig[11] = 1
        tsig.append(contentsOf: [0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0])          // root name, TSIG, ANY, TTL 0, empty data
        #expect(DoTPipelining.key(tsig) == nil, "TSIG")
        var sig0 = makeQuery("a.example.org"); sig0[11] = 1
        sig0.append(contentsOf: [0, 0, 24, 0, 255, 0, 0, 0, 0, 0, 0])            // SIG(0)
        #expect(DoTPipelining.key(sig0) == nil, "SIG(0)")
        var notify = makeQuery("a.example.org"); notify[2] = 4 << 3            // opcode NOTIFY
        #expect(DoTPipelining.key(notify) == nil, "NOTIFY")
    }

    @Test func anUnusualQueryGoesOverItsOwnConnection() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let ordinary = makeQuery("a.example.org"), axfr = makeQuery("zone.example.org", type: 252, id: 0x2222)
        #expect(Self.matches(try await c.query(ordinary), ordinary))
        #expect(Self.matches(try await c.query(axfr), axfr))
        let st = await c.pipelineStateForTesting()
        #expect(st.answered == 1, "only the ordinary lookup was pipelined")
        #expect(s.connections == 2, "the zone transfer had a connection of its own")
        await c.close()
    }

    // MARK: Pipelining itself

    /// A burst of 64 over one connection, several outstanding at once, every reply matched; the serial model opens up to eight.
    @Test func aBurstSharesOneConnection() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let qs = (0..<64).map { makeQuery("d20-\($0).example.org", id: UInt16(0x3000 + $0)) }
        let t0 = ContinuousClock.now
        let rs = await Self.burst(c, qs)
        let pipelinedTime = ContinuousClock.now - t0
        for (r, q) in zip(rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(r)") }
        #expect(s.connections == 1)
        #expect(s.maxOutstanding > 1, "queries were outstanding together")
        #expect(s.ids.count == 64 && Set(s.ids) == Set(qs.compactMap(DNSMessage.id)), "IDs were not rewritten")
        await c.close()

        let s2 = try LoopbackDoTServer(.answer); try await s2.start(); defer { s2.stop() }
        let serial = Self.client(s2, pipelining: nil)
        let t1 = ContinuousClock.now
        let rs2 = await Self.burst(serial, qs)
        let serialTime = ContinuousClock.now - t1
        #expect(rs2.allSatisfy { (try? $0.get()) != nil })
        #expect(s2.connections > 1 && s2.connections <= DoTClient.maxConnections)
        #expect(s2.maxOutstanding == 1)
        print("P3-07 loopback burst of 64 (20 ms server delay): pipelined \(pipelinedTime) on \(s.connections) connection; serial \(serialTime) on \(s2.connections)")
        await serial.close()
    }

    @Test func outOfOrderRepliesReachTheirQueries() async throws {
        let s = try LoopbackDoTServer(.reverse(8)); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let qs = Self.names(8)
        let rs = await Self.burst(c, qs)
        for (r, q) in zip(rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(r)") }
        #expect(s.connections == 1)
        #expect(await c.pipelineStateForTesting().fallbacks == 0)
        await c.close()
    }

    @Test func partialAndCoalescedFramesAreReassembled() async throws {
        for b: LoopbackDoTServer.Behavior in [.fragmented, .coalesce(4)] {
            let s = try LoopbackDoTServer(b); try await s.start(); defer { s.stop() }
            let c = Self.client(s)
            let qs = Self.names(8)
            let rs = await Self.burst(c, qs)
            for (r, q) in zip(rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(b): \(r)") }
            #expect(await c.pipelineStateForTesting().fallbacks == 0, "\(b)")
            await c.close()
        }
    }

    // MARK: Transaction IDs

    /// Two clients of the proxy can pick the same ID. Only one of them may be outstanding on a connection; the others use another
    /// connection or the serial path, and every reply still reaches its own query.
    @Test func duplicateIDsNeverShareAConnection() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let qs = (0..<8).map { makeQuery("d150-same-\($0).example.org", id: 0x7777) }
        let rs = await Self.burst(c, qs)
        for (r, q) in zip(rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(r)") }
        #expect(s.ids.allSatisfy { $0 == 0x7777 }, "the ID is the client's own")
        #expect(s.maxOutstanding == 1, "never two with one ID on one connection")
        #expect(s.connections <= DoTClient.maxConnections)
        await c.close()
    }

    /// A query cancelled after it was written may still be answered. Its ID is not used again on that connection until then, and
    /// the late answer is dropped without disturbing the connection.
    @Test func aLateReplyAfterCancellationIsDropped() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let warm = makeQuery("warm.example.org", id: 1)
        #expect(Self.matches(try await c.query(warm), warm))
        let slow = makeQuery("d600-slow.example.org", id: 0x0A0A)
        let t = Task { try await c.query(slow) }
        try await Task.sleep(for: .milliseconds(150))
        let t0 = ContinuousClock.now
        t.cancel()
        let r = await t.result
        #expect(ContinuousClock.now - t0 < .milliseconds(200), "the cancelled lookup ended at once")
        #expect(throws: CancellationError.self) { try r.get() }
        let sameID = makeQuery("other.example.org", id: 0x0A0A)
        #expect(Self.matches(try await c.query(sameID), sameID), "the same ID, on another connection")
        #expect(s.connections == 2)
        try await Task.sleep(for: .milliseconds(700))                  // the late answer arrives and is dropped
        let st = await c.pipelineStateForTesting()
        #expect(st.fallbacks == 0 && st.open == 2, "\(st)")
        let again = makeQuery("again.example.org", id: 0x0A0A)
        #expect(Self.matches(try await c.query(again), again))
        #expect(s.connections == 2)
        await c.close()
    }

    // MARK: Servers that get it wrong

    /// One reply per connection (a resolver that does not pipeline): the queries sent behind the first fail, the client falls back
    /// to the serial model, and every query is still answered.
    @Test func aResolverThatClosesAfterOneAnswerSendsTheClientBackToSerial() async throws {
        let s = try LoopbackDoTServer(.closeAfterFirst); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let rs = await Self.burst(c, Self.names(6))
        #expect(rs.allSatisfy { (try? $0.get()) != nil }, "\(rs)")
        let st = await c.pipelineStateForTesting()
        #expect(st.fallbacks == 1 && st.serial, "\(st)")
        await c.close()
    }

    @Test func aResolverThatIgnoresQueriesBehindTheFirstSendsTheClientBackToSerial() async throws {
        let s = try LoopbackDoTServer(.dropWhileBusy); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let rs = await Self.burst(c, Self.names(4), timeout: .seconds(1))
        #expect(rs.allSatisfy { (try? $0.get()) != nil }, "\(rs)")
        let st = await c.pipelineStateForTesting()
        #expect(st.fallbacks == 1 && st.serial, "\(st)")
        await c.close()
    }

    /// A repeated answer, an answer to an ID nobody asked, an answer with another question: the connection is out of step. Its
    /// queries are retried, no wrong answer is delivered, and the client stops pipelining to that resolver.
    @Test func anAnswerOutOfStepEndsPipeliningWithoutAWrongAnswer() async throws {
        for b: LoopbackDoTServer.Behavior in [.duplicate, .unsolicited, .wrongQuestion] {
            let s = try LoopbackDoTServer(b, firstConnectionOnly: true); try await s.start(); defer { s.stop() }
            let c = Self.client(s)
            let qs = (0..<6).map { makeQuery("d50-\($0).example.org", id: UInt16(0x4000 + $0)) }
            let rs = await Self.burst(c, qs)
            for (r, q) in zip(rs, qs) {
                if case .success(let reply) = r { #expect(Self.matches(reply, q), "\(b): a reply reached the wrong query") }
            }
            #expect(rs.filter { (try? $0.get()) != nil }.count >= 5, "\(b): \(rs)")
            let st = await c.pipelineStateForTesting()
            #expect(st.fallbacks == 1 && st.serial, "\(b): \(st)")
            await c.close()
        }
    }

    /// The connection closes with several queries outstanding and nothing answered on it: they are retried on a new connection.
    /// That is not evidence against pipelining (no answer was seen), so the client keeps pipelining.
    @Test func aClosureWithSeveralOutstandingIsRetried() async throws {
        let s = try LoopbackDoTServer(.closeAfterReceiving(4), firstConnectionOnly: true); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let qs = Self.names(4)
        let rs = await Self.burst(c, qs)
        for (r, q) in zip(rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(r)") }
        let st = await c.pipelineStateForTesting()
        #expect(st.fallbacks == 0 && !st.serial, "\(st)")
        #expect(st.answered == 4)
        await c.close()
    }

    // MARK: Route changes, resolver switches, permits

    /// A path change while queries are outstanding: they fail as `routeChanged` and are retried on a connection made on the new route.
    @Test func aRouteChangeMidFlightRetriesOnANewConnection() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let qs = (0..<6).map { makeQuery("d400-\($0).example.org", id: UInt16(0x5000 + $0)) }
        async let rs = Self.burst(c, qs)
        try await Task.sleep(for: .milliseconds(150))
        await c.networkPathChanged()
        for (r, q) in zip(await rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(r)") }
        #expect(s.connections == 2)
        #expect(await c.pipelineStateForTesting().fallbacks == 0)
        await c.close()
    }

    /// The route check inside the write (B47-01) withdraws the query: nothing is written and the reservation is given back.
    @Test func aWithdrawnSendWritesNothingAndFreesItsPlace() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let warm = makeQuery("warm.example.org", id: 1)
        _ = try await c.query(warm)
        let before = s.queries
        await #expect(throws: SendPermit.Withdrawn.self) {
            try await SendPermit.$current.withValue({ false }) { _ = try await c.query(makeQuery("withdrawn.example.org", id: 2)) }
        }
        try await Task.sleep(for: .milliseconds(100))
        #expect(s.queries == before, "nothing written")
        let qs = (0..<8).map { makeQuery("d50-\($0).example.org", id: UInt16(0x6000 + $0)) }
        #expect(await Self.burst(c, qs).allSatisfy { (try? $0.get()) != nil })
        #expect(s.connections == 1, "the withdrawn query left no place taken")
        await c.close()
    }

    /// The pipeline switches resolvers while queries are outstanding (the old client is closed): the sent queries are answered,
    /// nothing new is sent, and the connection closes once they are done.
    @Test func closingMidFlightLetsSentQueriesFinish() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        let qs = (0..<6).map { makeQuery("d300-\($0).example.org", id: UInt16(0x7000 + $0)) }
        async let rs = Self.burst(c, qs)
        try await Task.sleep(for: .milliseconds(100))
        await c.close()
        for (r, q) in zip(await rs, qs) { #expect((try? r.get()).map { Self.matches($0, q) } == true, "\(r)") }
        await #expect(throws: CancellationError.self) { _ = try await c.query(makeQuery("after.example.org")) }
        let deadline = ContinuousClock.now + .seconds(2)
        while s.openConnections > 0, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(20)) }
        #expect(s.openConnections == 0, "the connection was closed")
    }

    /// 1,000 lookups cancelled at random points (before admission, while connecting, while pacing, after the write): every permit
    /// is given back, connections stay bounded, the client still answers, and close() leaves nothing open.
    @Test func aThousandCancelledQueriesLeakNothing() async throws {
        let s = try LoopbackDoTServer(.answer); try await s.start(); defer { s.stop() }
        let c = Self.client(s)
        for round in 0..<50 {
            await withTaskGroup(of: Void.self) { g in
                for i in 0..<20 {
                    let q = makeQuery("d\(Int.random(in: 0...80))-\(round)-\(i).example.org", id: UInt16.random(in: 0...UInt16.max))
                    let t = Task { _ = try? await c.query(q) }
                    g.addTask {
                        try? await Task.sleep(for: .milliseconds(Int.random(in: 0...40)))
                        t.cancel(); _ = await t.result
                    }
                }
            }
        }
        let deadline = ContinuousClock.now + .seconds(2)
        while await c.poolStateForTesting().inUse > 0, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(20)) }
        #expect(await c.poolStateForTesting().inUse == 0, "every admission permit was given back")
        let st = await c.pipelineStateForTesting()
        #expect(st.open <= DoTPipelining().maxConnections && st.fallbacks == 0, "\(st)")
        print("P3-07 1,000 cancelled lookups: \(s.connections) connections opened, \(s.queries) queries reached the server")
        let ok = makeQuery("after.example.org", id: 9)
        #expect(Self.matches(try await c.query(ok), ok))
        await c.close()
        let closeBy = ContinuousClock.now + .seconds(2)
        while s.openConnections > 0, ContinuousClock.now < closeBy { try await Task.sleep(for: .milliseconds(20)) }
        #expect(s.openConnections == 0, "nothing left open")
    }
}

import Foundation
import Network
import Testing
import DNSCore
@testable import DNSProxyCore

/// P3-11 (Phase 3): DoQ stream recovery and stream lifecycle, against a loopback DoQ server on Network.framework's QUIC listener.
/// The server's certificate is trusted only through the test's explicit anchor (test builds only). Each behaviour is one a real
/// resolver showed or could show: a first stream that is acknowledged and never answered, slow answers, REFUSED, a connection close.
/// Deterministic and independent of any public resolver: the silent first stream is what a resolver with the dnsdist empty-FIN
/// defect (PowerDNS issue 18438) shows the client, whatever the client's packetization; the defect itself was reproduced against
/// the live resolver with an independent QUIC client (scratch tooling, Phase 3 report §1.11), never from this suite.
@Suite(.serialized) struct Phase3StreamRecoveryTests {

    final class LoopbackDoQServer: @unchecked Sendable {
        enum Behavior: Sendable {
            case answer
            case silentFirstQuery                 // the first query on each connection gets no answer within any client limit (one
                                                  // comes `tooLate`, to show whether the client cancelled the stream); later ones do
            case silentAll                        // no query is ever answered (the application is stuck, the connection is not)
            case delay(Duration)                  // every answer after a delay
            case delayAfterFirst(Duration)        // the first query on each connection at once, every later one after a delay
            case refused                          // every answer is REFUSED
            case resetStream(UInt64)              // every query's stream is reset with this application error code (RFC 9250 §4.3).
                                                  // (A connection close with an application code cannot be produced here: this
                                                  // listener's group cancel sends none; that case was checked against aioquic.)
            case closeFirstConnection             // the first connection is cancelled on its first query. Network.framework's listener
                                                  // sends no CONNECTION_CLOSE the client sees, so to the client this is a connection
                                                  // that vanished (a real close was checked against aioquic: 116 ms to a new one)
        }
        let listener: NWListener
        let certificate: SecCertificate
        private(set) var port: UInt16 = 0
        private let lock = NSLock()
        private let behavior: Behavior
        private var _queries = 0, _groups = 0, _aborted = 0, _ends: [String] = []
        private var held: [NWConnection] = []
        private var perGroup: [ObjectIdentifier: Int] = [:]
        private var groups: [NWConnectionGroup] = []
        private let queue = DispatchQueue(label: "loopback.doq")
        static let tooLate: DispatchTimeInterval = .seconds(6)              // past the 5 s stream limit
        /// Waits (bounded) until the late answers to `n` streams have been sent or have failed.
        func lateAnswersSettled(_ n: Int, by deadline: ContinuousClock.Instant) async {
            while lock.withLock({ _ends.filter { $0.hasPrefix("send=") }.count }) < n, ContinuousClock.now < deadline {
                try? await Task.sleep(for: .milliseconds(20))
            }
        }

        var queries: Int { lock.withLock { _queries } }
        var connections: Int { lock.withLock { _groups } }
        /// Streams the client had already ended (STOP_SENDING) when the server's answer was sent: the send fails. A read cannot show
        /// this on Network.framework's listener (a second read after the client's FIN fails at once, abort or not), and neither can
        /// the error code: the listener reads UINT64_MAX. The code itself, DOQ_REQUEST_CANCELLED, was checked on the wire against
        /// an independent QUIC server (P3-11 report, §1.11).
        var abortedStreams: Int { lock.withLock { _aborted } }
        /// How each held stream ended, as the server saw it (for diagnosing the cancellation tests).
        var ends: [String] { lock.withLock { _ends } }

        init(_ behavior: Behavior) throws {
            self.behavior = behavior
            let (identity, cert) = try H2Fixture.makeIdentity(name: "doq.test.local")
            certificate = cert
            let quic = NWProtocolQUIC.Options(alpn: ["doq"])
            quic.direction = .bidirectional
            quic.initialMaxStreamsBidirectional = 200
            sec_protocol_options_set_local_identity(quic.securityProtocolOptions, sec_identity_create(identity)!)
            let p = NWParameters(quic: quic)
            p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
            listener = try NWListener(using: p)
            listener.newConnectionGroupHandler = { [weak self] g in self?.accept(g) }
        }

        func start() async throws {
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
                let once = Once(k)
                listener.stateUpdateHandler = { s in
                    if case .ready = s { once.resume(()) } else if case .failed(let e) = s { once.fail(e) }
                }
                listener.start(queue: queue)
            }
            port = listener.port?.rawValue ?? 0
        }

        func stop() { listener.cancel(); lock.withLock { groups.forEach { $0.cancel() }; held.forEach { $0.cancel() } } }

        private func accept(_ g: NWConnectionGroup) {
            lock.withLock { _groups += 1; groups.append(g) }
            g.newConnectionHandler = { [weak self] s in self?.serve(s, in: g) }
            g.start(queue: queue)
        }

        private func serve(_ s: NWConnection, in g: NWConnectionGroup) {
            s.start(queue: queue)
            read(s, Data(), in: g)
        }

        private func read(_ s: NWConnection, _ buf: Data, in g: NWConnectionGroup) {
            s.receive(minimumIncompleteLength: 1, maximumLength: 65_537) { [weak self] d, _, complete, e in
                guard let self else { return }
                if let e { self.noteCancel(s, e); return }
                let b = buf + (d ?? Data())
                if !complete { self.read(s, b, in: g); return }
                guard b.count >= 14 else { return }                       // an empty stream (Network.framework opens one) is ignored
                self.respond(s, query: Data(b.dropFirst(2)), in: g)
            }
        }

        private func noteCancel(_ s: NWConnection, _ e: NWError? = nil) {
            lock.withLock { _ends.append("read=\(e.map { "\($0)" } ?? "-") state=\(s.state)") }
        }

        private func respond(_ s: NWConnection, query: Data, in g: NWConnectionGroup) {
            let (nth, total): (Int, Int) = lock.withLock {
                _queries += 1
                let k = ObjectIdentifier(g); let n = (perGroup[k] ?? 0) + 1; perGroup[k] = n; return (n, _queries)
            }
            @Sendable func send(rcode: UInt8 = 0) {
                var r = query
                r[r.startIndex + 2] |= 0x80                               // QR
                r[r.startIndex + 3] = (r[r.startIndex + 3] & 0xF0) | rcode
                var framed = Data([UInt8(r.count >> 8), UInt8(r.count & 0xFF)]); framed.append(r)
                s.send(content: framed, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] e in
                    guard let self else { return }
                    self.lock.withLock { self._ends.append("send=\(e.map { "\($0)" } ?? "ok") state=\(s.state)"); if e != nil { self._aborted += 1 } }
                })
            }
            func hold() {
                lock.withLock { held.append(s) }
                s.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] _, _, complete, e in
                    if let e { self?.noteCancel(s, e) } else if complete { self?.noteCancel(s) }
                }
            }
            switch behavior {
            case .answer: send()
            case .silentFirstQuery:
                if nth == 1 { hold(); queue.asyncAfter(deadline: .now() + Self.tooLate) { send() } } else { send() }
            case .silentAll: hold()
            case .delay(let d):
                let ms = Int(d.components.seconds * 1000 + d.components.attoseconds / 1_000_000_000_000_000)
                hold(); queue.asyncAfter(deadline: .now() + .milliseconds(ms)) { send() }
            case .delayAfterFirst(let d):
                if nth == 1 { send() } else {
                    let ms = Int(d.components.seconds * 1000 + d.components.attoseconds / 1_000_000_000_000_000)
                    hold(); queue.asyncAfter(deadline: .now() + .milliseconds(ms)) { send() }
                }
            case .refused: send(rcode: 5)
            case .closeFirstConnection: if total == 1 { g.cancel() } else { send() }
            case .resetStream(let code):
                (s.metadata(definition: NWProtocolQUIC.definition) as? NWProtocolQUIC.Metadata)?.streamApplicationErrorCode = code
                s.cancel()

            }
        }
    }

    static func client(_ server: LoopbackDoQServer, _ mode: StreamRecoveryMode) -> DoQClient {
        var c = DNSProxyConfiguration(displayName: "Loopback", serverName: "doq.test.local", addresses: ["127.0.0.1"], transport: .doq)
        c.port = server.port
        return DoQClient(config: c, recovery: mode, anchorsForTesting: [server.certificate])
    }

    static func timed(_ body: () async throws -> Data) async -> (ok: Bool, took: Duration, reply: Data?) {
        let t0 = ContinuousClock.now
        do { let r = try await body(); return (true, ContinuousClock.now - t0, r) } catch { return (false, ContinuousClock.now - t0, nil) }
    }

    static func uncached() -> Data { makeQuery("p311-\(UInt32.random(in: 0...UInt32.max)).example.org") }

    // MARK: - Policy units

    @Test func onlyOrdinaryQueriesAreEligible() {
        #expect(StreamRecovery.eligible(makeQuery("a.example.org")))
        var update = makeQuery("a.example.org"); update[update.startIndex + 2] = 0x28      // opcode UPDATE
        #expect(!StreamRecovery.eligible(update))
        var notify = makeQuery("a.example.org"); notify[notify.startIndex + 2] = 0x20      // opcode NOTIFY: not re-sent here either
        #expect(!StreamRecovery.eligible(notify))
        var response = makeQuery("a.example.org"); response[response.startIndex + 2] |= 0x80
        #expect(!StreamRecovery.eligible(response))
        var two = makeQuery("a.example.org"); two[two.startIndex + 5] = 2
        #expect(!StreamRecovery.eligible(two))
        #expect(!StreamRecovery.eligible(Data(count: 11)))
    }

    @Test func stallLimitAdaptsWithinBounds() async {
        let r = StreamRecovery(mode: .sequential)
        #expect(await r.stallAfter() == StreamRecovery.initial)                  // no history yet
        for _ in 0..<StreamRecovery.minSamples { await r.noteAnswer(after: .milliseconds(10)) }
        #expect(await r.stallAfter() == StreamRecovery.floor)                    // 3 x 10 ms is below the floor
        for _ in 0..<StreamRecovery.window { await r.noteAnswer(after: .milliseconds(200)) }
        #expect(await r.stallAfter() == .milliseconds(600))                      // 3 x p95
        for _ in 0..<StreamRecovery.window { await r.noteAnswer(after: .seconds(2)) }
        #expect(await r.stallAfter() == StreamRecovery.ceiling)                  // capped well inside the query budget
    }

    @Test func budgetAllowsOneExtraStreamPerQuery() {
        let b = RecoveryBudget()
        #expect(b.take()); #expect(!b.take()); #expect(!b.take())
    }

    // MARK: - Stream lifecycle (all modes)

    /// A silent stream on a connection that is answering other streams: the stream is abandoned (cancelled), the connection is
    /// kept, and the retry goes to it.
    @Test func silentStreamKeepsTheHealthyConnection() async throws {
        let s = try LoopbackDoQServer(.silentFirstQuery); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .off)
        let t0 = ContinuousClock.now
        async let silent = Self.timed { try await c.query(Self.uncached()) }
        try await Task.sleep(for: .milliseconds(300))
        let other = await Self.timed { try await c.query(Self.uncached()) }
        #expect(other.ok && other.took < .seconds(1), "the same connection answers another stream")
        let r = await silent
        #expect(r.ok, "answered by the retry")
        #expect(r.took >= .seconds(5) && r.took < .seconds(6), "off: the 5 s limit decides, \(r.took)")
        #expect(await c.transportSnapshot()?.connectionsOpened == 1, "the retry used the same connection")
        #expect(s.connections == 1)
        await s.lateAnswersSettled(3, by: t0 + .seconds(8))                   // two answers in time, one too late
        #expect(s.abortedStreams == 1, "the abandoned stream was cancelled, not left open; server saw \(s.ends)")
        await c.close()
    }

    /// With nothing to show the connection is alive, a silent stream retires it and the retry opens a new one (Build 62 too).
    @Test func silentStreamWithNoEvidenceOfLifeMovesToANewConnection() async throws {
        let s = try LoopbackDoQServer(.closeFirstConnection); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        let r = await Self.timed { try await c.query(Self.uncached()) }
        #expect(r.ok, "answered on a new connection")
        #expect(r.took >= .seconds(5) && r.took < .seconds(6), "one 5 s stream limit, not two: \(r.took)")
        #expect(await c.transportSnapshot()?.connectionsOpened == 2)
        #expect(await c.recoveryStats().extraStreams <= 1, "the client cannot tell a vanished connection from a silent stream")
        await c.close()
    }

    @Test func cancellingOneQueryLeavesTheOthersRunning() async throws {
        let s = try LoopbackDoQServer(.delay(.milliseconds(400))); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        _ = try await c.query(Self.uncached())                                   // open the connection
        let victim = Task { try await c.query(Self.uncached()) }
        let others = (0..<4).map { _ in Task { try await c.query(Self.uncached()) } }
        try await Task.sleep(for: .milliseconds(100))
        victim.cancel()
        let v = await victim.result
        #expect((try? v.get()) == nil, "the cancelled query returns no answer")
        for o in others { #expect((try? await o.value) != nil, "the other queries are answered") }
        #expect(await c.transportSnapshot()?.connectionsOpened == 1, "one cancelled query did not close the connection")
        try await Task.sleep(for: .milliseconds(200))
        #expect(s.abortedStreams == 1, "the cancelled query's stream was cancelled; server saw \(s.ends)")
        await c.close()
    }

    // MARK: - Recovery

    @Test func silentFirstStreamIsRecoveredOnTheSameConnection() async throws {
        let mode = StreamRecoveryMode.sequential
        let s = try LoopbackDoQServer(.silentFirstQuery); try await s.start(); defer { s.stop() }
        let c = Self.client(s, mode)
        let t0 = ContinuousClock.now
        let r = await Self.timed { try await c.query(Self.uncached()) }
        #expect(r.ok)
        #expect(r.took >= StreamRecovery.initial && r.took < StreamRecovery.initial + .milliseconds(800), "\(mode): \(r.took)")
        let st = await c.recoveryStats()
        #expect(st.extraStreams == 1 && st.extraWon == 1, "\(st)")
        let t = await c.transportSnapshot()
        #expect(t?.connectionsOpened == 1)
        #expect(t?.answeredBySecondStream == 1 && t?.secondStreamsSent == 1, "the diagnostics count it as a second-stream recovery")
        #expect(t?.recovered == 0 && t?.attemptFailures == 0, "and not as a failed try")
        #expect(s.queries == 2, "exactly one extra query reached the server")
        await s.lateAnswersSettled(2, by: t0 + .seconds(8))                   // one answer in time, one too late
        #expect(s.abortedStreams == 1, "the silent stream was cancelled; server saw \(s.ends)")
        await c.close()
    }

    @Test func promptAnswersSendNothingExtra() async throws {
        let s = try LoopbackDoQServer(.delay(.milliseconds(150))); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        for _ in 0..<12 { _ = try await c.query(Self.uncached()) }
        let st = await c.recoveryStats()
        #expect(st.eligible == 1 && st.extraStreams == 0, "only the connection's first stream is eligible, and it was answered: \(st)")
        #expect(s.queries == 12)
        await c.close()
    }

    /// A slow first answer on a new connection, past the adaptive limit: the first stream is cancelled, the query goes once more on
    /// a second stream, exactly one answer is returned.
    @Test func slowAnswerYieldsOneAnswerAndOneCancelledStream() async throws {
        let s = try LoopbackDoQServer(.delay(.milliseconds(1_300))); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        let q = Self.uncached()
        let r = await Self.timed { try await c.query(q) }
        #expect(r.ok)
        #expect(r.reply.map { $0.prefix(2) } == q.prefix(2), "the caller's own message ID is restored")
        let st = await c.recoveryStats()
        #expect(st.extraStreams == 1 && st.extraWon == 1, "\(st)")
        #expect(s.queries == 2)
        try await Task.sleep(for: .milliseconds(1_500))
        #expect(s.abortedStreams == 1, "the losing stream was cancelled; server saw \(s.ends)")
        await c.close()
    }

    /// Once a connection has answered, a slow answer is recursion, not a silent stream: never cancelled, never sent twice.
    @Test func slowAnswerOnAConnectionThatHasAnsweredIsNotDuplicated() async throws {
        let s = try LoopbackDoQServer(.delayAfterFirst(.milliseconds(1_400))); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        _ = try await c.query(Self.uncached())                                   // the connection's first answer
        let r = await Self.timed { try await c.query(Self.uncached()) }
        #expect(r.ok && r.took >= .milliseconds(1_400), "\(r.took)")
        let st = await c.recoveryStats()
        #expect(st.eligible == 1 && st.extraStreams == 0, "only the connection's first stream was eligible: \(st)")
        #expect(s.queries == 2)
        await c.close()
    }

    @Test func refusedAnswersAreNotRetried() async throws {
        let s = try LoopbackDoQServer(.refused); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        for _ in 0..<5 { _ = try? await c.query(Self.uncached()) }
        #expect(await c.recoveryStats().extraStreams == 0)
        await c.close()
    }

    /// Many queries at once against a server that answers none: at most one extra stream per query, never more streams than the
    /// stream limit allows, and every query ends within its budget.
    @Test func stuckServerUnderLoadGetsAtMostOneExtraPerQuery() async throws {
        let s = try LoopbackDoQServer(.silentAll); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        let n = 24
        let t0 = ContinuousClock.now
        let results = await withTaskGroup(of: Bool.self) { g -> [Bool] in
            for _ in 0..<n { g.addTask { (try? await c.query(Self.uncached())) != nil } }
            var out: [Bool] = []; for await r in g { out.append(r) }; return out
        }
        #expect(results.allSatisfy { !$0 })
        let took = ContinuousClock.now - t0
        #expect(took >= .seconds(14) && took < .seconds(17), "three full tries of 5 s (the extra stream shortens none of them), plus pauses: \(took)")
        let st = await c.recoveryStats()
        #expect(st.extraStreams <= UInt64(n), "\(st)")
        #expect(s.queries <= n * 3 + n, "each query: up to three tries plus one extra stream; got \(s.queries)")
        await c.close()
    }

    /// An answer slower than the recovery limit: an ordinary query would get an extra stream; a NOTIFY does not.
    @Test func nonQueryOpcodesAreNeverSentTwice() async throws {
        let s = try LoopbackDoQServer(.delay(.milliseconds(1_300))); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        var notify = Self.uncached(); notify[notify.startIndex + 2] = 0x20
        let r = await Self.timed { try await c.query(notify) }
        #expect(r.ok && r.took >= .milliseconds(1_300), "\(r.took)")
        #expect(await c.recoveryStats().extraStreams == 0)
        #expect(s.queries == 1)
        await c.close()
    }

    /// A network change while a stream is silent: the connection belongs to the old route and is retired at once; the query is
    /// retried on a new connection, and nothing is sent on the retired one. (This server is silent on every connection's first
    /// query, so the one extra stream is spent on the new connection.)
    @Test func networkChangeDuringASilentStreamRetriesOnANewConnection() async throws {
        let s = try LoopbackDoQServer(.silentFirstQuery); try await s.start(); defer { s.stop() }
        let c = Self.client(s, .sequential)
        async let r = Self.timed { try await c.query(Self.uncached()) }
        try await Task.sleep(for: .milliseconds(200))
        await c.networkPathChanged()
        let res = await r
        #expect(res.ok && res.took < .seconds(2), "\(res.took)")
        #expect(await c.transportSnapshot()?.connectionsOpened == 2)
        #expect(s.connections == 2)
        #expect(await c.recoveryStats().extraStreams == 1, "spent on the new connection, never on the retired one")
        #expect(s.queries == 3, "first connection: one query; new connection: the retry and its one extra stream")
        await c.close()
    }
}

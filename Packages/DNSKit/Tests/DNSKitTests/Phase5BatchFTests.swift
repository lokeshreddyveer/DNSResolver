import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 5, Batch F: control-message bounds (P5-05) and local DNS-over-TCP limits (P5-04). Every test uses fakes and temporary
// stores; nothing reaches the network or the owner's data.

/// A local TCP DNS client as the governor sees it. The test plays the client: `send` delivers bytes, `hangUp` closes the client's
/// side, `stallWrites` makes the client stop reading replies (slow-read).
final class FakeStream: DNSStreamFlow, @unchecked Sendable {
    private let lock = NSLock()
    private var inbox: [Data] = []
    private var reader: CheckedContinuation<Data?, Error>?
    private var writer: CheckedContinuation<Void, Error>?
    private var hungUp = false, closedByProxy = false, stalled: Bool
    private var replies: [Data] = []
    init(stallWrites: Bool = false) { stalled = stallWrites }

    var isClosed: Bool { lock.withLock { closedByProxy } }
    var written: [Data] { lock.withLock { replies } }

    func send(_ d: Data) {
        let r: CheckedContinuation<Data?, Error>? = lock.withLock {
            if let r = reader { reader = nil; return r }
            inbox.append(d); return nil
        }
        r?.resume(returning: d)
    }
    func hangUp() {
        let r: CheckedContinuation<Data?, Error>? = lock.withLock { hungUp = true; defer { reader = nil }; return reader }
        r?.resume(returning: nil)
    }

    func readChunk() async throws -> Data? {
        try await withCheckedThrowingContinuation { c in
            enum Next { case value(Data?), fail, park }
            let n: Next = lock.withLock {
                if closedByProxy { return .fail }
                if !inbox.isEmpty { return .value(inbox.removeFirst()) }
                if hungUp { return .value(nil) }
                reader = c; return .park
            }
            switch n {
            case .value(let d): c.resume(returning: d)
            case .fail: c.resume(throwing: DNSProxyError.closed)
            case .park: break
            }
        }
    }
    func write(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            enum Next { case done, fail, park }
            let n: Next = lock.withLock {
                if closedByProxy { return .fail }
                if stalled { writer = c; return .park }
                replies.append(data); return .done
            }
            switch n { case .done: c.resume(); case .fail: c.resume(throwing: DNSProxyError.closed); case .park: break }
        }
    }
    func close() {
        let (r, w): (CheckedContinuation<Data?, Error>?, CheckedContinuation<Void, Error>?) = lock.withLock {
            closedByProxy = true; defer { reader = nil; writer = nil }; return (reader, writer)
        }
        r?.resume(throwing: DNSProxyError.closed); w?.resume(throwing: DNSProxyError.closed)
    }
}

private func framed(_ q: Data) -> Data { TCPFramer.frame(q)! }
/// Replies: the query with QR set. A query for "silent.example" gets nothing (an unanswerable message).
private func answer(_ q: Data) -> Data? {
    if let p = DNSWire.parse([UInt8](q)), String(decoding: p.qname, as: UTF8.self).hasPrefix("silent") { return nil }
    guard q.count >= 12 else { return nil }
    var r = q; r[r.startIndex + 2] |= 0x80; return r
}
/// Waits for `condition` (checked every 5 ms) up to `limit`; true when it held.
private func eventually(_ limit: Duration = .seconds(5), _ condition: () -> Bool) async -> Bool {
    let end = ContinuousClock.now + limit
    while ContinuousClock.now < end { if condition() { return true }; try? await Task.sleep(for: .milliseconds(5)) }
    return condition()
}
private func fast(total: Int = 8, perClient: Int = 4, idle: Duration = .milliseconds(300), write: Duration = .milliseconds(300)) -> TCPIngress {
    TCPIngress(limits: .init(total: total, perClient: perClient, idle: idle, write: write))
}

// MARK: Framing

@Suite struct Phase5FramerTests {
    /// The Build 74 algorithm, kept here as the reference the new one must match byte for byte.
    struct ReferenceFramer {
        var buffer = Data()
        mutating func append(_ chunk: Data) -> [Data] {
            buffer.append(chunk)
            var out: [Data] = []
            while buffer.count >= 2 {
                let n = Int(buffer[buffer.startIndex]) << 8 | Int(buffer[buffer.startIndex + 1])
                guard buffer.count >= 2 + n else { break }
                out.append(Data(buffer.dropFirst(2).prefix(n)))
                buffer = Data(buffer.dropFirst(2 + n))
            }
            return out
        }
    }

    @Test func splitsExactlyAsBeforeForAnyChunking() {
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            var stream = Data()
            for _ in 0..<Int.random(in: 0...40, using: &rng) {
                let n = [0, 1, 12, 100, 511, 4_000].randomElement(using: &rng)!
                stream.append(framed(Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) })))
            }
            if Bool.random(using: &rng) { stream.append(contentsOf: [0x01, 0x00, 0x07]) }     // a trailing partial frame
            var a = TCPFramer(), b = ReferenceFramer()
            var i = 0, outA: [Data] = [], outB: [Data] = []
            while i < stream.count {
                let k = min(stream.count - i, Int.random(in: 1...3_000, using: &rng))
                let chunk = stream.subdata(in: i..<(i + k)); i += k
                outA += a.append(chunk); outB += b.append(chunk)
            }
            #expect(outA == outB)
            #expect(a.buffered == b.buffer.count)
        }
    }

    @Test func aPartialFrameIsBufferedAndNeverMoreThanOneMessage() {
        var f = TCPFramer()
        #expect(f.append(Data([0xFF])).isEmpty && f.buffered == 1)
        #expect(f.append(Data([0xFF]) + Data(repeating: 7, count: 65_534)).isEmpty)
        #expect(f.buffered == 65_536)
        let done = f.append(Data([7]))
        #expect(done.count == 1 && done[0].count == 65_535 && f.buffered == 0)
    }

    /// The cost Build 74 paid for a chunk of many small pipelined messages grew with the square of its length.
    @Test func manySmallMessagesInOneChunkCostLinearTime() {
        var chunk = Data()
        for i in 0..<6_000 { chunk.append(framed(makeQuery("q\(i).example"))) }
        let clock = ContinuousClock()
        var a = TCPFramer(), b = ReferenceFramer()
        var n1 = 0, n2 = 0
        let new = clock.measure { n1 = a.append(chunk).count }
        let old = clock.measure { n2 = b.append(chunk).count }
        #expect(n1 == 6_000 && n2 == 6_000)
        print("P5F framer, 6,000 messages in one \(chunk.count)-byte chunk: new \(new), Build 74 \(old)")
        #expect(new * 5 < old, "new \(new), Build 74 \(old)")
    }
}

// MARK: Deadlines and progress

@Suite struct Phase5TCPDeadlineTests {
    @Test func answersPipelinedQueriesInOrder() async {
        let g = fast(), s = FakeStream()
        let qs = (0..<5).map { makeQuery("n\($0).example", id: UInt16($0)) }
        s.send(qs.map(framed).reduce(Data(), +))
        let t = Task { await g.serve(s, client: "a") { answer($0) } }
        #expect(await eventually { s.written.count == 5 })
        #expect(s.written == qs.map { framed(answer($0)!) })
        s.hangUp(); await t.value
        #expect(g.counters.answered == 5 && g.counters.closedByClient == 1 && g.counters.open == 0)
    }

    @Test func aConnectionThatNeverSendsAQueryIsClosedAtTheIdleDeadline() async {
        let g = fast(), s = FakeStream(), t0 = ContinuousClock.now
        await g.serve(s, client: "a") { answer($0) }
        let took = ContinuousClock.now - t0
        #expect(s.isClosed && g.counters.closedIdle == 1 && g.counters.open == 0)
        #expect(took >= .milliseconds(290) && took < .seconds(3), "\(took)")
    }

    /// Slow-read (RFC 7766 §6.2.3): bytes trickled in that never complete a message do not keep the connection.
    @Test func trickledPartialFramesDoNotRenewTheDeadline() async {
        let g = fast(idle: .milliseconds(400)), s = FakeStream()
        let q = framed(makeQuery("slow.example"))
        let trickle = Task { for b in q.prefix(q.count - 1) { s.send(Data([b])); try? await Task.sleep(for: .milliseconds(60)) } }
        let t0 = ContinuousClock.now
        await g.serve(s, client: "a") { answer($0) }
        let took = ContinuousClock.now - t0
        trickle.cancel()
        #expect(g.counters.closedIdle == 1 && g.counters.answered == 0 && s.written.isEmpty)
        #expect(took >= .milliseconds(390) && took < .seconds(3), "closed at the deadline set before the first byte, \(took)")
    }

    @Test func messagesThatGetNoAnswerDoNotRenewTheDeadline() async {
        let g = fast(idle: .milliseconds(400)), s = FakeStream()
        let feed = Task { for _ in 0..<40 { s.send(framed(makeQuery("silent.example"))); try? await Task.sleep(for: .milliseconds(50)) } }
        let t0 = ContinuousClock.now
        await g.serve(s, client: "a") { answer($0) }
        feed.cancel()
        #expect(g.counters.closedIdle == 1 && g.counters.answered == 0)
        #expect(ContinuousClock.now - t0 < .seconds(3))
    }

    @Test func eachAnsweredQueryRenewsTheDeadline() async {
        let g = fast(idle: .milliseconds(300)), s = FakeStream()
        let t = Task { await g.serve(s, client: "a") { answer($0) } }
        for i in 0..<6 {                                   // 6 × 200 ms: well past one idle period in total
            s.send(framed(makeQuery("k\(i).example")))
            #expect(await eventually { s.written.count == i + 1 })
            try? await Task.sleep(for: .milliseconds(200))
        }
        #expect(!s.isClosed, "still open: every query was answered within the idle period")
        await t.value                                      // then idle: closed at the deadline
        #expect(g.counters.answered == 6 && g.counters.closedIdle == 1)
    }

    /// A query in progress is not idle: a resolver slower than the idle period still answers on the same connection.
    @Test func aConnectionAnsweringAQueryIsNotIdle() async {
        let g = fast(idle: .milliseconds(200)), s = FakeStream()
        s.send(framed(makeQuery("busy.example")))
        let t = Task { await g.serve(s, client: "a") { q in try? await Task.sleep(for: .milliseconds(700)); return answer(q) } }
        #expect(await eventually { s.written.count == 1 })
        await t.value
        #expect(g.counters.answered == 1 && g.counters.closedIdle == 1 && g.counters.closedWriteTimeout == 0)
    }

    /// A client that stops reading replies: the write deadline closes the connection and nothing stays parked.
    @Test func aClientThatDoesNotTakeItsReplyIsClosed() async {
        let g = fast(write: .milliseconds(250)), s = FakeStream(stallWrites: true)
        s.send(framed(makeQuery("stall.example")))
        let t0 = ContinuousClock.now
        await g.serve(s, client: "a") { answer($0) }
        #expect(g.counters.closedWriteTimeout == 1 && g.counters.open == 0 && s.isClosed)
        #expect(ContinuousClock.now - t0 < .seconds(3))
    }

    @Test func anOversizedReplyBecomesServfailNotATruncatedFrame() async {
        let g = fast(), s = FakeStream(), q = makeQuery("big.example")
        s.send(framed(q))
        let t = Task { await g.serve(s, client: "a") { _ in Data(repeating: 0, count: 70_000) } }
        #expect(await eventually { s.written.count == 1 })
        s.hangUp(); await t.value
        let r = [UInt8](s.written[0].dropFirst(2))
        #expect(r.count < 600 && r[3] & 0x0F == 2, "SERVFAIL")
    }
}

// MARK: Slots, fairness and accounting

@Suite struct Phase5TCPSlotTests {
    @Test func oneClientCannotTakeMoreThanItsShare() async {
        let g = fast(total: 8, perClient: 2)
        let a = (0..<3).map { _ in FakeStream() }
        var tasks = a.map { s in Task { await g.serve(s, client: "app-a") { answer($0) } } }
        #expect(await eventually { g.counters.refusedClientShare == 1 })
        #expect(g.open(for: "app-a") == 2)
        #expect(await eventually { a.filter(\.isClosed).count == 1 }, "the third connection is closed at once")
        let b = FakeStream()
        tasks.append(Task { await g.serve(b, client: "app-b") { answer($0) } })
        b.send(framed(makeQuery("b.example")))
        #expect(await eventually { b.written.count == 1 }, "another app is still served")
        a.forEach { $0.hangUp() }; b.hangUp()
        for t in tasks { await t.value }
        #expect(g.counters.open == 0)
    }

    /// RFC 7766 §6.2.2: at the limit, a new connection replaces the one that has waited longest for a query.
    @Test func atTheLimitTheLongestWaitingConnectionMakesRoom() async {
        let g = fast(total: 4, perClient: 2, idle: .seconds(30))
        let held = (0..<4).map { _ in FakeStream() }
        var tasks: [Task<Void, Never>] = []
        for (i, s) in held.enumerated() {
            tasks.append(Task { await g.serve(s, client: "holder-\(i / 2)") { answer($0) } })
            #expect(await eventually { g.counters.open == i + 1 })
            try? await Task.sleep(for: .milliseconds(20))      // distinct waiting times
        }
        let legit = FakeStream()
        legit.send(framed(makeQuery("legit.example")))
        tasks.append(Task { await g.serve(legit, client: "browser") { answer($0) } })
        #expect(await eventually { legit.written.count == 1 }, "the new client is answered")
        #expect(held[0].isClosed && !held[1].isClosed && !held[2].isClosed && !held[3].isClosed, "the oldest waiting one was replaced")
        #expect(g.counters.replacedWaiting == 1 && g.counters.refusedFull == 0 && g.counters.open == 4)
        (held + [legit]).forEach { $0.hangUp() }
        for t in tasks { await t.value }
        #expect(g.counters.open == 0)
    }

    @Test func atTheLimitWithEveryConnectionBusyTheNewOneIsRefused() async {
        let g = fast(total: 3, perClient: 3, idle: .seconds(30))
        let gate = P5Gate()
        let busy = (0..<3).map { _ in FakeStream() }
        var tasks = busy.map { s in Task { await g.serve(s, client: "x") { q in await gate.wait(); return answer(q) } } }
        busy.forEach { $0.send(framed(makeQuery("busy.example"))) }
        #expect(await eventually { gate.waiting == 3 })
        let late = FakeStream(), calls = P5Counter()
        tasks.append(Task { await g.serve(late, client: "y") { q in calls.add(); return answer(q) } })
        #expect(await eventually { g.counters.refusedFull == 1 })
        #expect(await eventually { late.isClosed }, "the refused connection is closed (the count is taken just before the close)")
        #expect(calls.value == 0 && late.written.isEmpty, "refused before anything was read or resolved")
        #expect(busy.allSatisfy { !$0.isClosed }, "a connection with a query in progress is never replaced")
        gate.open()
        #expect(await eventually { busy.allSatisfy { $0.written.count == 1 } })
        busy.forEach { $0.hangUp() }
        for t in tasks { await t.value }
        #expect(g.counters.open == 0)
    }

    @Test func countersStayExactUnderConcurrency() async {
        let g = TCPIngress(limits: .init(total: 64, perClient: 16, idle: .seconds(2), write: .seconds(2)))
        let streams = (0..<400).map { _ in FakeStream() }
        await withTaskGroup(of: Void.self) { group in
            for (i, s) in streams.enumerated() {
                group.addTask {
                    s.send(framed(makeQuery("c\(i).example")))
                    let serving = Task { await g.serve(s, client: "client-\(i % 25)") { answer($0) } }
                    _ = await eventually(.seconds(4)) { !s.written.isEmpty || s.isClosed }
                    s.hangUp(); await serving.value
                }
            }
        }
        let c = g.counters
        #expect(c.open == 0)
        #expect(c.admitted + c.refusedClientShare + c.refusedFull == 400)
        #expect(c.admitted == c.closedByClient + c.closedIdle + c.closedWriteTimeout + c.replacedWaiting + c.closedByStop)
        #expect(c.answered == UInt64(streams.filter { !$0.written.isEmpty }.count))
        #expect((0..<25).allSatisfy { g.open(for: "client-\($0)") == 0 })
    }

    @Test func stoppingClosesEveryConnectionAndEndsEveryServe() async {
        let g = fast(total: 16, perClient: 16, idle: .seconds(30))
        let streams = (0..<10).map { _ in FakeStream() }
        let tasks = streams.map { s in Task { await g.serve(s, client: "a") { answer($0) } } }
        #expect(await eventually { g.counters.open == 10 })
        g.closeAll()
        for t in tasks { await t.value }
        #expect(streams.allSatisfy(\.isClosed) && g.counters.open == 0 && g.counters.closedByStop == 10)
        let after = FakeStream()
        after.send(framed(makeQuery("again.example")))
        let t = Task { await g.serve(after, client: "a") { answer($0) } }
        #expect(await eventually { after.written.count == 1 }, "the proxy serves again after a restart")
        after.hangUp(); await t.value
    }

    /// Legitimate use: a burst at one client's full share, then sustained pipelined traffic on several connections; nothing refused.
    @Test func legitimateBurstAndSustainedTrafficIsNeverRefused() async {
        let g = TCPIngress()
        let burst = (0..<16).map { _ in FakeStream() }
        await withTaskGroup(of: Void.self) { group in
            for (i, s) in burst.enumerated() {
                group.addTask {
                    s.send(framed(makeQuery("burst\(i).example")))
                    let t = Task { await g.serve(s, client: "com.apple.WebKit.Networking|00") { answer($0) } }
                    _ = await eventually { s.written.count == 1 }
                    s.hangUp(); await t.value
                }
            }
        }
        let sustained = (0..<8).map { _ in FakeStream() }
        await withTaskGroup(of: Void.self) { group in
            for (i, s) in sustained.enumerated() {
                group.addTask {
                    let t = Task { await g.serve(s, client: "app-\(i % 3)") { answer($0) } }
                    for k in 0..<25 { s.send((0..<10).map { framed(makeQuery("s\(i)-\(k)-\($0).example")) }.reduce(Data(), +)) }
                    _ = await eventually(.seconds(10)) { s.written.count == 250 }
                    s.hangUp(); await t.value
                }
            }
        }
        let c = g.counters
        #expect(c.refusedClientShare == 0 && c.refusedFull == 0 && c.replacedWaiting == 0 && c.closedIdle == 0)
        #expect(c.answered == 16 + 8 * 250 && c.open == 0)
    }

    @Test func clientKeysSeparateAppsAndKeepUnattributedFlowsTogether() {
        let safari = TCPIngress.clientKey(signingIdentifier: "com.apple.Safari", uniqueIdentifier: Data([1, 2]))
        let impostor = TCPIngress.clientKey(signingIdentifier: "com.apple.Safari", uniqueIdentifier: Data([9, 9]))
        #expect(safari == "com.apple.Safari|0102" && safari != impostor, "the same claimed name from other code counts separately")
        #expect(TCPIngress.clientKey(signingIdentifier: "", uniqueIdentifier: Data()) == "")
        #expect(TCPIngress.Limits.standard == .init(total: 64, perClient: 16, idle: .seconds(10), write: .seconds(10)))
    }
}

final class P5Gate: @unchecked Sendable {
    private let lock = NSLock(); private var parked: [CheckedContinuation<Void, Never>] = []; private var isOpen = false
    var waiting: Int { lock.withLock { parked.count } }
    func wait() async { await withCheckedContinuation { c in let go = lock.withLock { isOpen ? true : { parked.append(c); return false }() }; if go { c.resume() } } }
    func open() { let all = lock.withLock { isOpen = true; defer { parked = [] }; return parked }; all.forEach { $0.resume() } }
}
final class P5Counter: @unchecked Sendable {
    private let lock = NSLock(); private var n = 0
    var value: Int { lock.withLock { n } }
    func add() { lock.withLock { n += 1 } }
}

// MARK: Control messages (XPC)

@Suite struct Phase5ControlBoundsTests {
    func tempDir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-p5f-\(UUID().uuidString)") }
    func resolver(_ name: String, _ address: String) -> DNSProxyConfiguration {
        DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
    }
    func runtimeJSON(_ routing: RoutingPolicy?) throws -> Data {
        var r = FilterSettings.Runtime(enabled: false, blockMode: .nxdomain, cacheEnabled: true); r.routing = routing
        return try JSONEncoder().encode(r)
    }
    func apply(_ rt: ProxyRuntime, _ json: Data, version: UInt64) async -> String? {
        await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: version) { c.resume(returning: $0) } }
    }

    @Test func anOversizedForwarderListIsRefusedBeforeAnyResolverIsContacted() async throws {
        let clients = Phase4Clients([:])
        let rt = ProxyRuntime(store: ProxyStore(directory: tempDir()), makeUpstream: clients.make, verificationTimeout: .seconds(2))
        var big = try JSONEncoder().encode([ConditionalForwarder(domain: "corp.example", resolver: resolver("B", "192.0.2.11"))])
        big.append(Data(repeating: 0x20, count: ProxyRuntime.maxForwarderBytes))      // valid JSON padded past the bound
        let ack = await rt.applyForwarders(big)
        #expect(!ack.applied && ack.error == "The forwarder list is too large.")
        #expect(clients.count == 0 && rt.currentPolicyVersion == 0)
    }

    @Test func tooManyDomainsOrResolversAreRefusedBeforeAnyResolverIsContacted() async throws {
        let clients = Phase4Clients([:])
        let rt = ProxyRuntime(store: ProxyStore(directory: tempDir()), makeUpstream: clients.make, verificationTimeout: .seconds(2))
        let domains = (0...RoutingPolicy.hardMaxRoutes).map { ConditionalForwarder(domain: "d\($0).corp.example", resolver: resolver("B", "192.0.2.11")) }
        #expect(await !rt.applyForwarders(try JSONEncoder().encode(domains)).applied)
        let resolvers = (0...RoutingPolicy.hardMaxTargets).map { ConditionalForwarder(domain: "r\($0).corp.example", resolver: resolver("R\($0)", "192.0.2.\($0 + 1)")) }
        #expect(await !rt.applyForwarders(try JSONEncoder().encode(resolvers)).applied)
        #expect(clients.count == 0 && rt.currentPolicyVersion == 0)
    }

    /// The forwarder list merges with the routes in force. A merge past what a saved policy may hold is refused, so whatever is saved
    /// can always be restored; within the bound it commits and survives a restart.
    @Test func aMergeBeyondTheSavedPolicyBoundIsRefusedAndOneWithinItRestores() async throws {
        let dir = tempDir(), clients = Phase4Clients(["P": 7, "B": 8])
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make, verificationTimeout: .seconds(2))
        let publicRoutes = (0..<400).map { DomainRoute(domain: "p\($0).example", network: .publicInternet, target: "P") }
        let held = RoutingPolicy(routes: publicRoutes, targets: ["P": resolver("P", "192.0.2.20")])
        #expect(await apply(rt, try runtimeJSON(held), version: 1) == nil)

        let over = (0..<113).map { ConditionalForwarder(domain: "o\($0).corp.example", resolver: resolver("B", "192.0.2.11")) }
        let refused = await rt.applyForwarders(try JSONEncoder().encode(over))
        #expect(!refused.applied && refused.error?.contains("more routes or resolvers") == true)
        #expect(rt.currentPolicyVersion == 1 && rt.pipeline.routesInForce().source == held, "nothing changed")

        let within = (0..<112).map { ConditionalForwarder(domain: "w\($0).corp.example", resolver: resolver("B", "192.0.2.11")) }
        let ok = await rt.applyForwarders(try JSONEncoder().encode(within))
        #expect(ok.applied, "\(ok.error ?? "")")
        #expect(rt.pipeline.routesInForce().source?.routes.count == RoutingPolicy.hardMaxRoutes)

        let restarted = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: clients.make); restarted.loadPersisted()
        #expect(restarted.pipeline.routesInForce().source == rt.pipeline.routesInForce().source)
        #expect(await restarted.statusReport().routingNote == nil)
    }

    /// End to end over a real XPC connection: a listener holding the app requirement refuses a peer that does not satisfy it (this
    /// test process), and the exported object is never called. The same listener without the requirement answers: the control.
    @Test func aPeerWithoutTheAppSignatureIsRefusedOverXPC() async {
        final class Probe: NSObject, NSXPCListenerDelegate, DNSProxyControlProtocol, @unchecked Sendable {
            let listener = NSXPCListener.anonymous(), calls = P5Counter()
            init(requirement: String?) { super.init(); if let requirement { listener.setConnectionCodeSigningRequirement(requirement) }; listener.delegate = self; listener.resume() }
            func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
                c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self); c.exportedObject = self; c.resume(); return true
            }
            func hello(clientVersion: Int, reply: @escaping (Data?) -> Void) { calls.add(); reply(Data("hello".utf8)) }
            func fetchStats(reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
            func applyRuntime(_ json: Data, reply: @escaping (String?) -> Void) { calls.add(); reply(nil) }
            func applyFilter(_ blob: Data, reply: @escaping (String?) -> Void) { calls.add(); reply(nil) }
            func resetStats(reply: @escaping () -> Void) { calls.add(); reply() }
            func applyPolicy(filter: Data, runtime: Data, version: UInt64, reply: @escaping (String?) -> Void) { calls.add(); reply(nil) }
            func applyUpstream(_ json: Data, reply: @escaping (String?) -> Void) { calls.add(); reply(nil) }
            func switchUpstream(_ json: Data, generation: UInt64, reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
            func fetchStatus(reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
            func setForwarders(_ json: Data, reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
            func inspect(_ request: Data, reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
            func verifyRoute(_ request: Data, reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
            func fetchRouting(reply: @escaping (Data?) -> Void) { calls.add(); reply(nil) }
        }
        enum Outcome: Equatable { case answered, refused }
        func call(_ p: Probe) async -> Outcome {
            let c = NSXPCConnection(listenerEndpoint: p.listener.endpoint)
            c.remoteObjectInterface = NSXPCInterface(with: DNSProxyControlProtocol.self)
            c.resume(); defer { c.invalidate() }
            return await withCheckedContinuation { (k: CheckedContinuation<Outcome, Never>) in
                let once = P5Once()
                let proxy = c.remoteObjectProxyWithErrorHandler { _ in if once.claim() { k.resume(returning: .refused) } } as? DNSProxyControlProtocol
                proxy?.hello(clientVersion: ProxyControl.protocolVersion) { _ in if once.claim() { k.resume(returning: .answered) } }
            }
        }
        let open = Probe(requirement: nil)
        #expect(await call(open) == .answered && open.calls.value == 1, "control: the same listener answers without the requirement")
        let guarded = Probe(requirement: ProxyRuntime.appRequirement)
        #expect(await call(guarded) == .refused)
        #expect(guarded.calls.value == 0, "the exported object was never reached")
        withExtendedLifetime((open, guarded)) {}
    }
}

final class P5Once: @unchecked Sendable {
    private let lock = NSLock(); private var done = false
    func claim() -> Bool { lock.withLock { if done { return false }; done = true; return true } }
}

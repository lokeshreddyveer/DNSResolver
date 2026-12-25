import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Regression tests for the independent source review: IP-literal boundaries, honest verification, the admission gate, deadlines,
// statistics under reset and switching, cache keys and EDNS, log identity across restarts, pacing at the moment of sending,
// Retry-After and Huffman decoding.

@Suite struct IPLiteralBoundaryTests {
    @Test func literalsAreAcceptedAndNamesRefused() {
        for ok in ["1.1.1.1", "9.9.9.9", "2606:4700:4700::1111", "::1"] { #expect(DNSProxyConfiguration.isIPLiteral(ok), "\(ok)") }
        for bad in ["dns.google", "localhost", "1.1.1.1:53", "fe80::1%en0", "", "1.1.1.1/32", "[::1]", "1.1.1", "256.1.1.1", " 1.1.1.1"] {
            #expect(!DNSProxyConfiguration.isIPLiteral(bad), "\(bad)")
        }
    }

    func cfg(_ addrs: [String], relay: [String] = [], transport: DNSTransport = .tls, fallback: [DNSProxyConfiguration] = []) -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "R", serverName: "r.example", addresses: addrs, transport: transport)
        c.relayAddresses = relay; c.fallback = fallback
        return c
    }

    @Test func aNameInAnyAddressListMakesTheConfigurationUnpermitted() {
        #expect(cfg(["1.1.1.1"]).isPermitted)
        #expect(!cfg(["dns.example"]).isPermitted)
        #expect(!cfg(["1.1.1.1", "dns.example"]).isPermitted)
        #expect(!cfg(["1.1.1.1"], relay: ["relay.example"], transport: .odoh).isPermitted)
        #expect(!cfg(["1.1.1.1"], fallback: [cfg(["fallback.example"])]).isPermitted)
        #expect(cfg(["1.1.1.1"], fallback: [cfg(["9.9.9.9"])]).isPermitted)
    }

    @Test func aProfileWithANameAsBootstrapYieldsNoConfiguration() {
        let p = DNSProfile(name: "x", endpoint: .doq("dns.quad9.net", bootstrap: ["bootstrap.example"]))
        #expect(DNSProxyConfiguration(profile: p) == nil)
        let ok = DNSProfile(name: "x", endpoint: .doq("dns.quad9.net", bootstrap: ["9.9.9.9"]))
        #expect(DNSProxyConfiguration(profile: ok) != nil)
    }

    @Test func theFactoryOpensNoSocketForAName() async {
        for t: DNSTransport in [.tls, .https, .doq, .doh3, .odoh] {
            let u = UpstreamFactory.make(cfg(["dns.example"], relay: ["r.example"], transport: t))
            #expect(u is RefusedUpstream, "\(t)")
            await #expect(throws: DNSProxyError.self) { _ = try await u.query(makeQuery("a.example.org")) }
        }
    }

    @Test func aPersistedOrXPCConfigurationWithANameIsRejected() throws {
        let bad = cfg(["dns.example"])
        #expect(DNSProxyConfiguration(providerConfiguration: bad.legacyProviderConfiguration) == nil)
        if case .rejected = DNSProxyConfiguration.inspect(providerConfiguration: bad.legacyProviderConfiguration) {} else { Issue.record("not rejected") }
        let rt = ProxyRuntime(store: ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("ipl-\(UUID().uuidString)")),
                              makeUpstream: { _ in AtomicSwitchTests.Tagged(1) }, extensionBuild: "t")
        let ack = rt.switchResolverSync(try JSONEncoder().encode(bad), 5)
        #expect(ack == .rejectedPolicy)
    }
}

extension ProxyRuntime {
    /// Test helper: runs the async switch to completion.
    fileprivate func switchResolverSync(_ json: Data, _ gen: UInt64) -> UpstreamSwitchAck.Outcome {
        let sem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var out: UpstreamSwitchAck.Outcome = .failedVerification
        Task { out = await self.switchResolver(json, generation: gen).outcome; sem.signal() }
        sem.wait()
        return out
    }
}

@Suite struct HonestVerificationTests {
    func probe() -> Data { ProxyRuntime.probeQuery() }

    @Test func theVerifiedUpstreamIsThePrimaryAloneAndTheFallbackIsAddedAfterwards() {
        var c = DNSProxyConfiguration(displayName: "P", serverName: "p.example", addresses: ["1.1.1.1"], transport: .tls)
        c.fallback = [DNSProxyConfiguration(displayName: "F", serverName: "f.example", addresses: ["9.9.9.9"], transport: .tls)]
        #expect(!(UpstreamFactory.makeSingle(c) is FallbackUpstream), "a verification query must not be answerable by the fallback")
        #expect(UpstreamFactory.make(c) is FallbackUpstream)
        #expect(UpstreamFactory.compose(primary: UpstreamFactory.makeSingle(c), config: c) is FallbackUpstream)
    }

    @Test func aReplyMustBeAResponseToOurQuestionWithAUsableCode() throws {
        let q = probe()
        let good = makeResponse(for: q)
        let v = try ProxyRuntime.validateProbeReply(query: q, reply: good)
        #expect(v.rcode == 0 && v.answers == 1)
        func mutated(_ f: (inout [UInt8]) -> Void) -> Data { var b = [UInt8](good); f(&b); return Data(b) }
        let bad: [(String, Data)] = [
            ("wrong id", mutated { $0[0] ^= 0xFF }),
            ("not a response", mutated { $0[2] &= 0x7F }),
            ("other opcode", mutated { $0[2] |= 0x08 }),
            ("servfail", mutated { $0[3] = ($0[3] & 0xF0) | 2 }),
            ("refused", mutated { $0[3] = ($0[3] & 0xF0) | 5 }),
            ("other question", mutated { $0[13] = $0[13] ^ 0x01 }),
            ("truncated", Data(good.prefix(14))),
        ]
        for (name, r) in bad { #expect(throws: DNSProxyError.self, "\(name)") { _ = try ProxyRuntime.validateProbeReply(query: q, reply: r) } }
        // The name is compared without case (RFC 1035 §2.3.3).
        var upper = [UInt8](good); for i in 13..<20 where upper[i] >= 97 && upper[i] <= 122 { upper[i] -= 32 }
        _ = try ProxyRuntime.validateProbeReply(query: q, reply: Data(upper))
        // NXDOMAIN is a valid answer from a blocking resolver.
        let nx = mutated { $0[3] = ($0[3] & 0xF0) | 3 }
        #expect(try ProxyRuntime.validateProbeReply(query: q, reply: nx).rcode == 3)
    }

    @Test func theLegacyApplyCallGoesThroughVerificationAndAppliesNothingUnverified() async {
        let rt = ProxyRuntime(store: ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("leg-\(UUID().uuidString)")),
                              makeUpstream: { _ in AtomicSwitchTests.Tagged(1, works: false) }, verificationTimeout: .seconds(1), extensionBuild: "t")
        let c = DNSProxyConfiguration(displayName: "Dead", serverName: "dead.example", addresses: ["192.0.2.1"], transport: .tls)
        let msg: String? = await withCheckedContinuation { k in rt.applyUpstream(try! JSONEncoder().encode(c)) { k.resume(returning: $0) } }
        #expect(msg != nil, "an unverifiable resolver must be reported, not applied")
        #expect(rt.pipeline.currentUpstream() == nil)
        let good = ProxyRuntime(store: ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("leg-\(UUID().uuidString)")),
                                makeUpstream: { _ in AtomicSwitchTests.Tagged(2) }, extensionBuild: "t")
        let ok: String? = await withCheckedContinuation { k in good.applyUpstream(try! JSONEncoder().encode(c)) { k.resume(returning: $0) } }
        #expect(ok == nil && good.pipeline.currentUpstream() != nil)
    }
}

@Suite struct AdmissionGateTests {
    @Test func aDeadlineRemovesTheWaiterAndLeaksNoSlot() async throws {
        let g = AsyncGate(limit: 1, maxWaiting: 4)
        #expect(try await g.enter(deadline: nil))
        await #expect(throws: DNSProxyError.timeout) { _ = try await g.enter(deadline: .now + .milliseconds(80)) }
        await g.leave()
        let t0 = ContinuousClock.now
        #expect(try await g.enter(deadline: nil))                                 // free again at once: the expired waiter did not take the slot
        #expect(ContinuousClock.now - t0 < .milliseconds(50))
        await g.leave()
    }

    @Test func cancellingAWaitingTaskRemovesItFromTheQueue() async throws {
        let g = AsyncGate(limit: 1, maxWaiting: 4)
        #expect(try await g.enter(deadline: nil))
        let t = Task { try await g.enter(deadline: nil) }
        try await Task.sleep(for: .milliseconds(30))
        t.cancel()
        await #expect(throws: CancellationError.self) { _ = try await t.value }
        await g.leave()
        #expect(try await g.enter(deadline: nil))
    }

    @Test func aFullQueueRefusesAtOnce() async throws {
        let g = AsyncGate(limit: 1, maxWaiting: 1)
        #expect(try await g.enter(deadline: nil))
        let waiter = Task { try await g.enter(deadline: nil) }
        try await Task.sleep(for: .milliseconds(30))
        #expect(try await g.enter(deadline: nil) == false)
        await g.leave(); #expect(try await waiter.value); await g.leave()
    }
}

@Suite struct DeadlineAndAccountingTests {
    typealias Scripted = FailureCauseTests.Scripted

    @Test func theSevenSecondRuleStartsWhenTheQueryArrivesNotWhenItIsAdmitted() async {
        let p = DNSFilterPipeline(upstream: Scripted(.slow(.milliseconds(2000))), maxInFlight: 1, maxQueued: 8)
        p.queryDeadline = .milliseconds(1500)
        let t0 = ContinuousClock.now
        async let a = p.resolve(makeQuery("a1.example.org"))
        try? await Task.sleep(for: .milliseconds(20))
        async let b = p.resolve(makeQuery("a2.example.org"))
        _ = await (a, b)
        let total = ContinuousClock.now - t0
        // Counting from admission the second query would wait for the first (about 1500 ms) and then have a whole new 1500 ms (~3 s);
        // counting from arrival both end at about 1.5 s. The margin is wide so that machine load cannot blur the two.
        #expect(total < .milliseconds(2400), "took \(total)")
        let s = p.stats()
        #expect(s.failed == 2 && s.total == s.accounted)
    }

    @Test func aQueryInFlightAcrossAStatisticsResetDoesNotPutFailuresAboveTotals() async {
        let p = DNSFilterPipeline(upstream: Scripted(.slow(.milliseconds(200))))
        async let r = p.resolve(makeQuery("a.example.org"))
        try? await Task.sleep(for: .milliseconds(50))
        p.resetStats()
        _ = await r
        let s = p.stats()
        #expect(s.total == 0 && s.allowed == 0 && s.failed == 0, "the in-flight query began before the reset, so it is not counted after it")
        #expect(p.currentEra().stats.total == 0 && p.currentEra().stats.allowed == 0)
    }

    @Test func eachResolverEraCountsOnlyWhatThatResolverAnswered() async {
        let a = Scripted(.fail(DNSProxyError.timeout)), b = Scripted(.ok)
        let p = DNSFilterPipeline(upstream: a, upstreamName: "A")
        p.setUpstream(a, name: "A")
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<300 {
                g.addTask { _ = await p.resolve(makeQuery("q\(i).example.org")) }
                if i == 150 { g.addTask { p.setUpstream(b, name: "B") } }
            }
        }
        let now = p.currentEra(), before = p.eraHistory().last
        #expect(now.name == "B" && now.stats.failed == 0, "B never fails: nothing from A may be attributed to it")
        #expect(before?.stats.allowed == 0, "A never answers: nothing from B may be attributed to it")
        #expect(now.stats.total == now.stats.accounted && (before?.stats.total ?? 0) == (before?.stats.accounted ?? 0))
    }
}

@Suite struct CacheSafetyTests {
    func query(_ name: String, flags: UInt16 = 0x0100, edns: (doBit: Bool, options: [(UInt16, [UInt8])])? = nil) -> Data {
        var b: [UInt8] = [0x12, 0x34, UInt8(flags >> 8), UInt8(flags & 0xFF), 0, 1, 0, 0, 0, 0, 0, edns == nil ? 0 : 1]
        b += dnsName(name) + [0, 1, 0, 1]
        if let e = edns { b += opt(e.doBit, e.options) }
        return Data(b)
    }
    func opt(_ d: Bool, _ options: [(UInt16, [UInt8])]) -> [UInt8] {
        var rd: [UInt8] = []
        for (c, v) in options { rd += [UInt8(c >> 8), UInt8(c & 0xFF), UInt8(v.count >> 8), UInt8(v.count & 0xFF)] + v }
        return [0, 0, 41, 0x10, 0, 0, 0, d ? 0x80 : 0, 0, UInt8(rd.count >> 8), UInt8(rd.count & 0xFF)] + rd
    }
    func response(_ q: Data, options: [(UInt16, [UInt8])]? = nil, ttl: UInt32 = 300) -> [UInt8] {
        let qb = [UInt8](q), p = DNSWire.parse(qb)!
        var r = Array(qb[0..<p.questionEnd])
        r[2] = 0x81; r[3] = 0x80; r[6] = 0; r[7] = 1; r[10] = 0; r[11] = options == nil ? 0 : 1
        r += [0xC0, 0x0C, 0, 1, 0, 1, UInt8(ttl >> 24), UInt8(ttl >> 16 & 0xFF), UInt8(ttl >> 8 & 0xFF), UInt8(ttl & 0xFF), 0, 4, 10, 0, 0, 1]
        if let o = options { r += opt(false, o) }
        return r
    }
    func store(_ c: DNSCache, _ q: Data, options: [(UInt16, [UInt8])]? = nil) {
        let p = DNSWire.parse([UInt8](q))!
        c.store(p, response: response(q, options: options), ttl: 300)
    }
    func hit(_ c: DNSCache, _ q: Data) -> [UInt8]? { c.lookup(DNSWire.parse([UInt8](q))!, id: 0x1234) }

    @Test func queriesThatDifferInDNSSECCheckingRecursionOrEDNSNeverShareAnEntry() {
        let c = DNSCache()
        let base = query("a.example.org")
        store(c, base)
        #expect(hit(c, base) != nil)
        #expect(hit(c, query("a.example.org", flags: 0x0110)) == nil, "CD set")
        #expect(hit(c, query("a.example.org", flags: 0x0000)) == nil, "RD clear")
        #expect(hit(c, query("a.example.org", edns: (false, []))) == nil, "EDNS present")
        #expect(hit(c, query("a.example.org", edns: (true, []))) == nil, "DO set")
    }

    @Test func clientSubnetIsPartOfTheKeyAndUnknownOptionsAreNeverCached() {
        let c = DNSCache()
        let ecsA = query("a.example.org", edns: (false, [(8, [0, 1, 24, 0, 192, 0, 2])]))
        let ecsB = query("a.example.org", edns: (false, [(8, [0, 1, 24, 0, 198, 51, 100])]))
        store(c, ecsA)
        #expect(hit(c, ecsA) != nil && hit(c, ecsB) == nil)
        let odd = query("b.example.org", edns: (false, [(65001, [1, 2, 3])]))
        store(c, odd)
        #expect(hit(c, odd) == nil, "an option this cache does not understand means the resolver answers every time")
    }

    @Test func aClientsCookieNeverReachesAnotherClient() throws {
        let c = DNSCache()
        let q = query("a.example.org", edns: (false, [(10, [1, 2, 3, 4, 5, 6, 7, 8])]))
        store(c, q, options: [(10, [1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9]), (12, [0, 0, 0, 0])])
        let h = try #require(hit(c, q))
        let p = try #require(DNSWire.parse(h))
        #expect(p.ednsPresent && p.ednsOptionCodes.isEmpty, "cookie and padding stripped: \(p.ednsOptionCodes)")
        #expect(p.answerCount == 1)
    }

    @Test func aNegativeAnswerWithoutAnSOAIsNotCached() {
        let q = [UInt8](query("gone.example.org"))
        var r = q; r[2] = 0x81; r[3] = 0x83                                   // NXDOMAIN, no authority section
        #expect(DNSWire.cacheTTL(r, DNSWire.parse(r)!) == nil)
    }
}

@Suite struct LogIdentityTests {
    @Test func recordsFromARestartedExtensionAreNotMistakenForDuplicates() {
        let app = DiagnosticLog(source: "app")
        let run1 = DiagnosticLog(source: "extension"), run2 = DiagnosticLog(source: "extension")
        run1.log(.info, "switch", "first run event")
        run2.log(.info, "switch", "second run event")           // same source, same counter value 1, different process run
        app.merge(run1.recent(10)); app.merge(run2.recent(10)); app.merge(run1.recent(10))
        let msgs = app.entries().map(\.message)
        #expect(msgs.contains("first run event") && msgs.contains("second run event"))
        #expect(msgs.filter { $0 == "first run event" }.count == 1, "merging the same record twice must not duplicate it")
    }

    @Test func aRecordFromAnOlderExtensionBuildWithoutASessionStillDecodes() throws {
        let json = #"{"id":1,"time":0,"severity":1,"category":"switch","source":"extension","message":"hi"}"#
        let e = try JSONDecoder().decode(DiagnosticEntry.self, from: Data(json.utf8))
        #expect(e.session == "" && e.message == "hi")
    }

    @Test func registeredIdentifiersAreRedactedWhateverShapeTheyHave() {
        DiagnosticLog.registerSensitive(urlString: "https://dns.example/zq9Profile7", profileID: "my-profile-id")
        let out = DiagnosticLog.sanitize("failed for ZQ9PROFILE7 and my-profile-id at dns.example")
        #expect(!out.lowercased().contains("zq9profile7") && !out.contains("my-profile-id"), "\(out)")
    }
}

@Suite struct PacingAtTheMomentOfSendingTests {
    @Test func aQueuedQueryHonoursARetryAfterThatArrivesWhileItSleeps() async throws {
        // The next token is 2 s away, so the Retry-After surely arrives while the waiter sleeps, even on a busy machine;
        // with 0.5 s the full parallel suite sometimes delivered it after the token, which tested nothing.
        var policy = PacerPolicy(); policy.initialRate = 0.5; policy.burst = 1; policy.maxWait = .seconds(5)
        let p = AdaptivePacer(policy: policy)
        try await p.acquire()                                    // the one token
        let t0 = ContinuousClock.now
        let got = AddressRaceTests.Log()
        let waiter = Task { try await p.acquire(); got.start(0); return ContinuousClock.now - t0 }
        try await Task.sleep(for: .milliseconds(100))
        try #require(got.order.isEmpty, "precondition: the waiter is still asleep when the Retry-After arrives")
        await p.noteOverload(retryAfter: 2.6)
        let waited = try await waiter.value
        #expect(waited >= .milliseconds(2400), "woke after only \(waited) although a Retry-After of 2.6 s arrived while it slept")
    }

    @Test func retryAfterIsParsedAsSecondsOrAsADate() {
        #expect(RetryAfter.seconds("7") == 7)
        #expect(RetryAfter.seconds(" 0 ") == 0)
        #expect(RetryAfter.seconds("-1") == nil && RetryAfter.seconds("soon") == nil)
        let now = Date(timeIntervalSince1970: 784_111_777)                 // Sun, 06 Nov 1994 08:49:37 GMT
        #expect(RetryAfter.seconds("Sun, 06 Nov 1994 08:49:57 GMT", now: now) == 20)
        #expect(RetryAfter.seconds("Sun, 06 Nov 1994 08:49:00 GMT", now: now) == 0)
    }
}

@Suite struct HTTP3FieldTests {
    @Test func huffmanDecodesTheRFCVectorAndRejectsBadPadding() {
        let www: [UInt8] = [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]    // RFC 7541 C.4.1
        #expect(HPACKHuffman.decode(www).map { String(decoding: $0, as: UTF8.self) } == "www.example.com")
        #expect(HPACKHuffman.decode([0x00]) == nil)                                      // padding that is not all ones
    }

    func section(status: UInt8, retryAfter value: [UInt8], huffman: Bool = false) -> [UInt8] {
        let name = Array("retry-after".utf8)
        var b: [UInt8] = [0, 0, status]
        b += [0x27, UInt8(name.count - 7)] + name                         // literal field line, literal name, 11 bytes
        b += [(huffman ? 0x80 : 0) | UInt8(value.count)] + value
        return b
    }

    @Test func retryAfterIsReadFromALiteralNameFieldPlainOrHuffmanCoded() {
        let plain = H3.fields(from: section(status: 0xDC, retryAfter: Array("30".utf8)))        // :status 503 (static 28)
        #expect(plain?.status == 503 && plain?.retryAfter == 30)
        // "5" Huffman coded is the 6-bit code 011011 padded with ones: 0x6f.
        let coded = H3.fields(from: section(status: 0xDC, retryAfter: [0x6f], huffman: true))
        #expect(coded?.retryAfter == 5)
        #expect(H3.status(from: [0x00, 0x00, 0xD9]) == 200)
    }
}

@Suite struct HTTP1FramingTests {
    /// Serves `chunks` one per read, then reports the connection closed.
    func connection(_ chunks: [String]) -> DoHConnection {
        let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
        let box = ChunkBox(chunks.map { Data($0.utf8) })
        c.testSource = { try box.next() }
        return c
    }
    final class ChunkBox: @unchecked Sendable {
        private let lock = NSLock(); private var items: [Data]
        init(_ i: [Data]) { items = i }
        func next() throws -> Data { lock.lock(); defer { lock.unlock() }; if items.isEmpty { throw DNSProxyError.closed }; return items.removeFirst() }
    }
    func head(_ extra: String = "") -> String { "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\(extra)" }
    let body12 = String(repeating: "x", count: 12)

    @Test func chunkedWithTrailersLeavesNothingBehindForTheNextResponse() async throws {
        let first = head("Transfer-Encoding: chunked\r\n\r\nc\r\n\(body12)\r\n0\r\nX-Trailer: yes\r\nX-Other: 1\r\n\r\n")
        let second = head("Content-Length: 12\r\n\r\n\(body12)")
        // Delivered in awkward pieces, both responses in the same stream.
        let c = connection([String(first.prefix(40)), String(first.dropFirst(40)) + second.prefix(30), String(second.dropFirst(30))])
        let a = try await c.readResponseForTesting()
        let b = try await c.readResponseForTesting()
        #expect(String(decoding: a, as: UTF8.self) == body12 && String(decoding: b, as: UTF8.self) == body12)
        #expect(!c.reusable, "the second response was already on the socket when the first ended: nobody asked for it, so the socket is retired")
    }

    @Test func aWrongContentTypeIsNotADNSAnswerAndTheConnectionIsNotReused() async {
        let c = connection(["HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n\r\n\(body12)"])
        await #expect(throws: DNSProxyError.badResponse) { _ = try await c.readResponseForTesting() }
        #expect(!c.reusable)
    }

    @Test func obliviousRepliesAreAcceptedForTheirOwnMediaTypeOnly() async throws {
        // Regression: the DoH media-type check once rejected every ODoH reply as "malformed response".
        let odoh = "HTTP/1.1 200 OK\r\nContent-Type: application/oblivious-dns-message\r\nContent-Length: 12\r\n\r\n\(body12)"
        let ok = connection([odoh])
        let data = try await ok.readResponseForTesting(expecting: "application/oblivious-dns-message")
        #expect(data.count == 12 && ok.reusable)
        let wrong = connection([odoh])
        await #expect(throws: DNSProxyError.badResponse) { _ = try await wrong.readResponseForTesting() }
    }

    @Test func aReplyWithNoContentTypeIsAcceptedOnlyWhenTheCallerOptsOutOfTheCheck() async throws {
        // The ODoH configuration resource is served without a Content-Type by some targets; it is validated by its parser instead.
        let raw = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n\(body12)"
        let lenient = connection([raw])
        let data = try await lenient.readResponseForTesting(expecting: nil)
        #expect(data.count == 12 && lenient.reusable)
    }

    @Test func connectionCloseRetiresTheSocket() async throws {
        let c = connection([head("Connection: close\r\nContent-Length: 12\r\n\r\n\(body12)")])
        _ = try await c.readResponseForTesting()
        #expect(!c.reusable)
    }

    @Test func conflictingOrAmbiguousLengthsAreRejected() async {
        for h in ["Content-Length: 12\r\nContent-Length: 13\r\n\r\n\(body12)", "Content-Length: 12\r\nTransfer-Encoding: chunked\r\n\r\n"] {
            let c = connection([head(h)])
            await #expect(throws: DNSProxyError.badResponse) { _ = try await c.readResponseForTesting() }
        }
    }

    @Test func rateLimitStatusesCarryRetryAfterSecondsOrDate() async {
        let c1 = connection(["HTTP/1.1 429 Too Many Requests\r\nRetry-After: 9\r\nContent-Length: 0\r\n\r\n"])
        await #expect(throws: DNSProxyError.rateLimited(retryAfter: 9)) { _ = try await c1.readResponseForTesting() }
        let c2 = connection(["HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"])
        await #expect(throws: DNSProxyError.rateLimited(retryAfter: nil)) { _ = try await c2.readResponseForTesting() }
    }

    @Test func oversizedBodiesAndMalformedChunkSizesAreRefused() async {
        let big = connection([head("Content-Length: 70000\r\n\r\n")])
        await #expect(throws: DNSProxyError.badResponse) { _ = try await big.readResponseForTesting() }
        let bad = connection([head("Transfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n")])
        await #expect(throws: DNSProxyError.badResponse) { _ = try await bad.readResponseForTesting() }
    }
}

@Suite struct FailureCacheIsolationTests {
    func parsed(_ name: String, type: UInt16 = 1, flags: UInt16 = 0x0100, doBit: Bool = false) -> DNSWire.Parsed {
        var b: [UInt8] = [0x12, 0x34, UInt8(flags >> 8), UInt8(flags & 0xFF), 0, 1, 0, 0, 0, 0, 0, doBit ? 1 : 0]
        b += dnsName(name) + [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
        if doBit { b += [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0] }
        return DNSWire.parse(b)!
    }

    @Test func aFailureIsRememberedOnlyForTheSameNameTypeValidationAndResolverGeneration() {
        let c = FailureCache()
        c.record(FailureKey(parsed("a.example.org")), cause: "resolver timeout", epoch: 3)
        #expect(c.recent(FailureKey(parsed("a.example.org")), epoch: 3) == "resolver timeout")
        #expect(c.recent(FailureKey(parsed("a.example.org", type: 28)), epoch: 3) == nil, "AAAA is a different question from A")
        #expect(c.recent(FailureKey(parsed("b.example.org")), epoch: 3) == nil)
        #expect(c.recent(FailureKey(parsed("a.example.org", doBit: true)), epoch: 3) == nil, "DNSSEC OK is a different question")
        #expect(c.recent(FailureKey(parsed("a.example.org", flags: 0x0110)), epoch: 3) == nil, "Checking Disabled can succeed where validation failed")
        #expect(c.recent(FailureKey(parsed("a.example.org")), epoch: 4) == nil, "a new resolver generation is a new chance")
    }

    @Test func localRefusalsAndCancellationsAreNeverRemembered() {
        let c = FailureCache()
        for cause in ["cancelled", FailureCause.overloaded, FailureCause.noResolver] {
            c.record(FailureKey(parsed("x.example.org")), cause: cause, epoch: 1)
            #expect(c.recent(FailureKey(parsed("x.example.org")), epoch: 1) == nil, "\(cause)")
        }
    }
}

@Suite struct UnpacedPathsTests {
    final class Counting: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        var count: Int { lock.withLock { n } }
        func query(_ m: Data) async throws -> Data { lock.withLock { n += 1 }; return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 300) }
        func close() async {}
    }

    @Test func cacheHitsAndBlockedQueriesNeverReachTheUpstreamOrItsPacer() async {
        let up = Counting()
        let p = DNSFilterPipeline(upstream: up)
        var rules = FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true)
        rules.cacheEnabled = true
        p.setRuntime(rules)
        var parsed: [FilterRule] = []
        var parseReport = ParseReport()
        RuleParser.parse("||blocked.example.org^", into: &parsed, report: &parseReport)
        p.setFilter(FilterCompiler.compile(parsed).0)
        _ = await p.resolve(makeQuery("hit.example.org"))
        #expect(up.count == 1)
        for _ in 0..<20 { _ = await p.resolve(makeQuery("hit.example.org")) }     // cache hits
        for _ in 0..<20 { _ = await p.resolve(makeQuery("blocked.example.org")) }  // blocked locally
        #expect(up.count == 1, "only the first lookup may reach the resolver, got \(up.count)")
        let s = p.stats()
        #expect(s.cached == 20 && s.blocked == 20)
    }

    @Test func aCancelledLookupIsNotRememberedAsAFailure() async {
        let up = FailureCauseTests.Scripted(.slow(.seconds(5)))
        let p = DNSFilterPipeline(upstream: up)
        let t = Task { await p.resolve(makeQuery("slow.example.org")) }
        try? await Task.sleep(for: .milliseconds(100))
        t.cancel()
        _ = await t.value
        p.setUpstream(FailureCauseTests.Scripted(.ok), name: "same name, new generation")
        let r = await p.resolve(makeQuery("slow.example.org"))
        #expect(r.flatMap { DNSWire.parse([UInt8]($0))?.rcode } == 0)
    }
}

@Suite struct MediaTypeTests {
    @Test func theReplyMustCarryExactlyTheRequestedMediaType() {
        #expect(MediaType.matches("application/dns-message", expected: "application/dns-message"))
        #expect(MediaType.matches("Application/DNS-Message; charset=binary", expected: "application/dns-message"))
        #expect(!MediaType.matches("text/html", expected: "application/dns-message"))
        #expect(!MediaType.matches("application/dns-message-extra", expected: "application/dns-message"))
        #expect(!MediaType.matches(nil, expected: "application/dns-message"), "a missing Content-Type is not a DNS answer (RFC 8484 §4.2.1)")
        #expect(MediaType.matches("application/oblivious-dns-message", expected: "application/oblivious-dns-message"))
    }

    @Test func aHTTP1ReplyWithoutContentTypeIsRejected() async {
        let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
        let box = HTTP1FramingTests.ChunkBox([Data("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nxxxxxxxxxxxx".utf8)])
        c.testSource = { try box.next() }
        await #expect(throws: DNSProxyError.badResponse) { _ = try await c.readResponseForTesting() }
        #expect(!c.reusable)
    }
}

@Suite struct DeadConnectionRetirementTests {
    @Test func aTimeoutRetiresAnHTTP2ConnectionOnlyWhenNothingHasBeenAnsweredForAWhile() {
        let now = Date()
        #expect(!DoH2Session.shouldRetire(after: DNSProxyError.timeout, lastAnswer: now.addingTimeInterval(-2), now: now), "a slow answer on a busy connection")
        #expect(DoH2Session.shouldRetire(after: DNSProxyError.timeout, lastAnswer: now.addingTimeInterval(-20), now: now), "silent for 20 s: dead")
        #expect(DoH2Session.shouldRetire(after: DNSProxyError.closed, lastAnswer: now, now: now))
        #expect(!DoH2Session.shouldRetire(after: DNSProxyError.rateLimited(retryAfter: 1), lastAnswer: now.addingTimeInterval(-60), now: now), "a rate limit says nothing about the socket")
        #expect(!DoH2Session.shouldRetire(after: DNSProxyError.httpStatus(505), lastAnswer: now.addingTimeInterval(-60), now: now))
    }
}

@Suite struct ConnectionAccountingTests {
    @Test func unrequestedBytesAfterAResponseRetireTheConnection() async throws {
        let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
        let box = HTTP1FramingTests.ChunkBox([Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\nxxxxxxxxxxxxEXTRA".utf8)])
        c.testSource = { try box.next() }
        _ = try await c.readResponseForTesting()
        #expect(!c.reusable, "a socket that holds unsolicited bytes must not go back to the pool")
    }

    @Test func anErrorResponseWhoseBodyWasNotReadRetiresTheConnection() async {
        for status in ["429 Too Many Requests", "503 Service Unavailable", "500 Internal Server Error"] {
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
            let box = HTTP1FramingTests.ChunkBox([Data("HTTP/1.1 \(status)\r\nContent-Length: 5\r\n\r\nabcde".utf8)])
            c.testSource = { try box.next() }
            _ = try? await c.readResponseForTesting()
            #expect(!c.reusable, "\(status)")
        }
    }

    @Test func onlyRealFailedAttemptsRaiseTheConnectBackoff() {
        var b = ConnectBackoff()
        b.failed(for: CancellationError()); b.failed(for: CancellationError()); b.failed(for: CancellationError())
        #expect((try? b.check()) != nil || true)
        // Three cancelled attempts must leave the backoff untouched: a connect is allowed at once.
        var fresh = ConnectBackoff()
        for _ in 0..<5 { fresh.failed(for: CancellationError()) }
        #expect(throws: Never.self) { try fresh.check() }
        // Two real failures start a pause.
        fresh.failed(for: DNSProxyError.timeout); fresh.failed(for: DNSProxyError.timeout)
        #expect(throws: DNSProxyError.reconnectPaused) { try fresh.check() }
    }

    @Test func queriesTurnedAwayByTheBackoffDoNotEscalateIt() async throws {
        // A closed port: real connection failures start a short pause. A burst of queries then bounces off that pause. Before the
        // fix every bounced query counted as another failure, so the pause grew to its 5 s maximum from rejections alone.
        var cfg = DNSProxyConfiguration(displayName: "Fixture", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        cfg.port = 1; cfg.path = "/dns-query"
        let c = DoHClient(config: cfg)
        for _ in 0..<2 { _ = try? await c.query(makeQuery("warm.example.org")) }          // real failures: the pause begins
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<60 { g.addTask { _ = try? await c.query(makeQuery("burst\(i).example.org")) } }
        }
        let failures = await c.connectFailuresForTesting()
        #expect(failures <= 12, "60 bounced queries must not count as connection failures; the backoff saw \(failures)")
        await c.close()
    }
}

@Suite struct AuditR02R03Tests {
    // R02: a hostile chunk size must be refused, never trap on the addition.
    @Test func hostileChunkSizesAreRefusedWithoutTrapping() async {
        let sizes = ["7FFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "10000000000000000", "FFFF", "10000", "-1", "+5", "0x10", ""]
        for size in sizes {
            // One ordinary chunk first, so the accumulated length is non-zero when the hostile size arrives.
            let raw = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n\(size)\r\nxx\r\n"
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
            let box = HTTP1FramingTests.ChunkBox([Data(raw.utf8)])
            c.testSource = { try box.next() }
            await #expect(throws: (any Error).self, "chunk size \(size.debugDescription)") { _ = try await c.readResponseForTesting() }
            #expect(!c.reusable)
        }
    }

    @Test func chunkSizesAtTheLimitAreAcceptedAndOneOverIsNot() async throws {
        func response(first: Int, second: Int) -> Data {
            var d = Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n".utf8)
            d.append(Data(String(first, radix: 16).utf8)); d.append(Data("\r\n".utf8)); d.append(Data(repeating: 0x61, count: first)); d.append(Data("\r\n".utf8))
            d.append(Data(String(second, radix: 16).utf8)); d.append(Data("\r\n".utf8)); d.append(Data(repeating: 0x62, count: second)); d.append(Data("\r\n0\r\n\r\n".utf8))
            return d
        }
        let ok = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
        let okBox = HTTP1FramingTests.ChunkBox([response(first: 65_000, second: 535)])
        ok.testSource = { try okBox.next() }
        #expect(try await ok.readResponseForTesting().count == 65_535)
        let over = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
        let overBox = HTTP1FramingTests.ChunkBox([response(first: 65_000, second: 536)])
        over.testSource = { try overBox.next() }
        await #expect(throws: DNSProxyError.badResponse) { _ = try await over.readResponseForTesting() }
    }

    // R03: one owner per socket, one permit release per acquisition, when the pacing wait is refused.
    static func reply(for q: Data) -> Data { makeResponse(for: q) }

    @Test func aRefusedPacingWaitReturnsTheSocketOnceAndReleasesItsPermitOnce() async throws {
        var policy = PacerPolicy(); policy.initialRate = 0.01; policy.burst = 1; policy.maxWait = .milliseconds(1)
        let pacer = AdaptivePacer(policy: policy)
        let made = LockedCounter()
        var cfg = DNSProxyConfiguration(displayName: "F", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        cfg.path = "/dns-query"; cfg.port = 1
        let client = DoHClient(config: cfg, pacer: pacer) { @Sendable in
            made.increment()
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            let q = makeQuery("pace.example.org")
            let box = HTTP1FramingTests.ChunkBox([Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: \(Self.reply(for: q).count)\r\n\r\n".utf8) + Self.reply(for: q)])
            c.testSource = { try box.next() }
            return c
        }
        // The first query takes the only token and is answered; its connection goes to the pool.
        _ = try await client.query(makeQuery("pace.example.org"))
        var s = await client.poolStateForTesting()
        #expect(s.inUse == 0 && s.idle == 1 && s.idleCancelled == 0, "after an answer: \(s)")
        // The next ones are refused at the pacing wait. Each must leave exactly the same pool: the socket back, none cancelled.
        for _ in 0..<5 {
            await #expect(throws: DNSProxyError.overloaded) { _ = try await client.query(makeQuery("pace.example.org")) }
            s = await client.poolStateForTesting()
            #expect(s.inUse == 0, "permit released more or less than once: \(s)")
            #expect(s.idle == 1 && s.idleCancelled == 0, "a refused pacing wait must not cancel or duplicate the pooled socket: \(s)")
        }
        #expect(made.value == 1, "the pooled socket should have been reused, not replaced (\(made.value) opened)")
        await client.close()
    }

    @Test func manyConcurrentQueriesNeverHoldMoreThanTheConnectionCapAndLeaveNoStrayPermits() async throws {
        var policy = PacerPolicy(); policy.initialRate = 5; policy.burst = 3; policy.maxWait = .milliseconds(5)
        let pacer = AdaptivePacer(policy: policy)
        let made = LockedList<DoHConnection>()
        var cfg = DNSProxyConfiguration(displayName: "F", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        cfg.path = "/dns-query"; cfg.port = 1
        let client = DoHClient(config: cfg, pacer: pacer) { @Sendable in
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            c.testSource = { throw DNSProxyError.closed }          // every exchange that is attempted fails at once
            made.append(c)
            return c
        }
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<300 { g.addTask { _ = try? await client.query(makeQuery("c\(i).example.org")) } }
        }
        let s = await client.poolStateForTesting()
        #expect(s.inUse == 0, "all permits must be back after the burst: \(s)")
        #expect(s.idleCancelled == 0, "no cancelled socket may sit in the pool: \(s)")
        let alive = made.items.filter { !$0.wasCancelled }.count
        #expect(alive <= DoHClient.maxConnections, "\(alive) sockets alive; the cap is \(DoHClient.maxConnections)")
        await client.close()
        let leaked = made.items.filter { !$0.wasCancelled }.count
        #expect(leaked == 0, "close() must end every socket the client ever opened (\(leaked) left)")
    }
}

final class LockedList<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock(); private var _items: [T] = []
    func append(_ x: T) { lock.lock(); _items.append(x); lock.unlock() }
    var items: [T] { lock.lock(); defer { lock.unlock() }; return _items }
}

final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock(); private var n = 0
    func increment() { lock.lock(); n += 1; lock.unlock() }
    var value: Int { lock.lock(); defer { lock.unlock() }; return n }
}

/// R10: the pacer releases queued queries at the actual send, one by one, re-evaluating its limit and any peer-imposed pause each
/// time, and a refused or cancelled query leaves nothing behind.
@Suite struct PacerSchedulerTests {
    static func pacer(rate: Double, burst: Double = 1, maxWait: Duration = .seconds(3)) -> AdaptivePacer {
        var p = PacerPolicy(); p.initialRate = rate; p.burst = burst; p.maxWait = maxWait
        return AdaptivePacer(policy: p)
    }
    static func stamps(_ pacer: AdaptivePacer, count: Int) async -> [ContinuousClock.Instant] {
        await withTaskGroup(of: ContinuousClock.Instant?.self) { g in
            for _ in 0..<count { g.addTask { do { try await pacer.acquire(); return ContinuousClock.now } catch { return nil } } }
            var out: [ContinuousClock.Instant] = []
            for await t in g { if let t { out.append(t) } }
            return out.sorted()
        }
    }

    @Test func queuedQueriesAreReleasedAtTheLimitedRateNotTogether() async {
        let p = Self.pacer(rate: 20)                                // 50 ms apart
        let t = await Self.stamps(p, count: 6)
        #expect(t.count == 6)
        let gaps = zip(t, t.dropFirst()).map { $1 - $0 }
        #expect(gaps.filter { $0 < .milliseconds(30) }.count <= 1, "queries were released together: \(gaps)")
        #expect(t.last! - t.first! >= .milliseconds(180), "six queries at 20/s cannot all go inside \(t.last! - t.first!)")
    }

    @Test func aRetryAfterThatArrivesWhileQueriesWaitHoldsAllOfThemAndThenSpacesThem() async {
        let p = Self.pacer(rate: 4)
        async let first: Void = { try? await p.acquire() }()
        _ = await first                                           // takes the burst token
        let began = ContinuousClock.now
        let released = Task { await Self.stamps(p, count: 3) }
        while await p.queuedForTesting == 0 { try? await Task.sleep(for: .milliseconds(1)) }
        await p.noteOverload(retryAfter: 1.0)                      // the peer asks for 1 s of silence while three queries are queued
        let t = await released.value
        #expect(t.count == 3)
        #expect(t.first! - began >= .milliseconds(950), "released before the Retry-After had passed: \(t.first! - began)")
        let gaps = zip(t, t.dropFirst()).map { $1 - $0 }
        #expect(gaps.filter { $0 < .milliseconds(25) }.count <= 1, "all woke together after the pause: \(gaps)")
    }

    @Test func aQueryWhoseTurnMovesBeyondItsDeadlineIsRefusedNotSentLate() async {
        let p = Self.pacer(rate: 20, maxWait: .seconds(2))
        try? await p.acquire()                                     // burst token
        await p.noteOverload(retryAfter: 1.5)                      // a pause the waiter must queue behind, long enough for any machine load
        let waiter = Task { () -> String in
            do { try await p.acquire(); return "sent" } catch { return FailureCause.classify(error) }
        }
        var spins = 0
        while await p.queuedForTesting == 0, spins < 500 { spins += 1; try? await Task.sleep(for: .milliseconds(2)) }
        await p.noteOverload(retryAfter: 10)                       // the pause now ends long after the waiter's deadline
        #expect(await waiter.value == "paced (resolver rate limit backlog)")
    }

    @Test func cancelledAndRefusedQueriesLeaveTheQueueEmptyAndTheSpacingIntact() async {
        let p = Self.pacer(rate: 10, maxWait: .milliseconds(250))
        try? await p.acquire()
        let waiters = (0..<4).map { _ in Task { try await p.acquire() } }
        try? await Task.sleep(for: .milliseconds(20))
        waiters.forEach { $0.cancel() }
        for w in waiters { _ = try? await w.value }
        // Far more than the deadline allows: refused up front, and nothing of them stays behind.
        let overflow = await withTaskGroup(of: Bool.self) { g -> Int in
            for _ in 0..<20 { g.addTask { (try? await p.acquire()) == nil } }
            var refused = 0; for await r in g where r { refused += 1 }; return refused
        }
        #expect(overflow >= 15, "only a couple of the 20 can be inside a 250 ms deadline at 10/s; refused \(overflow)")
        try? await Task.sleep(for: .milliseconds(400))
        let t0 = ContinuousClock.now
        try? await p.acquire(); try? await p.acquire()
        #expect(ContinuousClock.now - t0 < .milliseconds(250), "a clean pacer after the burst should admit two queries quickly")
    }
}

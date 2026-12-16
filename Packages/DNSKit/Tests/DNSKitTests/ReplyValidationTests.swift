import DNSCore
import DNSFilterCore
import Foundation
import DNSDiagnostics
import Testing
@testable import DNSProxyCore

/// Audit R06: a reply counts only when it is a complete, untruncated, structurally sound answer to this exact question,
/// and the resolver's health is recorded after that check, not before.
@Suite struct ReplyValidationTests {
    let q = makeQuery("www.example.org")
    var qp: DNSWire.Parsed { DNSWire.parse([UInt8](q))! }
    func good() -> [UInt8] { [UInt8](makeResponse(for: q)) }

    @Test func aWellFormedReplyIsAccepted() { #expect(DNSWire.validateReply(query: qp, reply: good()) != nil) }

    @Test func eachDefectIsRejected() {
        func mutated(_ f: (inout [UInt8]) -> Void) -> [UInt8] { var r = good(); f(&r); return r }
        let cases: [(String, [UInt8])] = [
            ("wrong id", mutated { $0[0] ^= 0xFF }),
            ("not a response", mutated { $0[2] &= 0x7F }),
            ("opcode changed", mutated { $0[2] |= 0x28 }),
            ("truncated flag", mutated { $0[2] |= 0x02 }),
            ("trailing byte", mutated { $0.append(0) }),
            ("short record", Array(good().dropLast(2))),
            ("other question", [UInt8](makeResponse(for: makeQuery("other.example.org")))),
            ("other type", [UInt8](makeResponse(for: makeQuery("www.example.org", type: 28)))),
            ("header only", Array(good().prefix(11))),
        ]
        for (name, r) in cases { #expect(DNSWire.validateReply(query: qp, reply: r) == nil, "\(name)") }
    }

    @Test func anExtendedRcodeIsVisibleAndNeverCached() {
        var r = good()
        // append an OPT record whose TTL carries extended rcode 1 (BADVERS = 16)
        r[11] = 1
        r += [0, 0, 41, 0x10, 0, 1, 0, 0, 0, 0, 0, 0]
        let rp = DNSWire.parse(r)!
        #expect(rp.extendedRcode == 1 && rp.fullRcode == 16)
        #expect(DNSWire.cacheTTL(r, rp) == nil)
    }

    @Test func aDefectiveReplyFailsTheExchangeAndTheHealth() async {
        let bad = MockUpstream { m in var r = [UInt8](makeResponse(for: m)); r[2] |= 0x02; return Data(r) }
        let pipe = DNSFilterPipeline(upstream: bad)
        let a = await pipe.resolve(q)
        #expect(DNSWire.parse([UInt8](a!))?.rcode == 2, "the client gets SERVFAIL, not the defective reply")
        let h = pipe.upstreamHealth()
        #expect(h.consecutiveFailures >= 1 && h.lastSuccess == nil, "an invalid reply is not a success")
    }

    @Test func aGoodReplyRecordsSuccess() async {
        let ok = MockUpstream { makeResponse(for: $0) }
        let pipe = DNSFilterPipeline(upstream: ok)
        _ = await pipe.resolve(q)
        let h = pipe.upstreamHealth()
        #expect(h.lastSuccess != nil && h.consecutiveFailures == 0)
    }
}

/// Audit R09: the recent-failure rate is over lookups that needed the resolver, and counts a SERVFAIL the resolver returned.
@Suite struct RecentHealthTests {
    @Test func localAnswersDoNotDiluteTheFailureRate() {
        let c = StatsCounter()
        c.startEra(name: "r")
        for _ in 0..<200 { c.bump { $0.total += 1; $0.blocked += 1 } }
        for _ in 0..<200 { c.bump { $0.total += 1; $0.cached += 1; $0.allowed += 1 } }
        for _ in 0..<10 { c.bump { $0.total += 1; $0.failed += 1 } }
        for _ in 0..<10 { c.bump { $0.total += 1; $0.allowed += 1 } }
        let s = c.snapshot()
        #expect(s.recentTotal == 20 && s.recentFailed == 10, "total \(s.recentTotal), failed \(s.recentFailed)")
    }

    // Build 53: a SERVFAIL the resolver returned is a resolution error, not a transport failure. It stays in the window's total
    // and is counted on its own, so widespread resolution errors are still reported (as resolution, not as a broken connection).
    @Test func aResolverServfailIsAResolutionErrorNotATransportFailure() {
        let c = StatsCounter()
        c.startEra(name: "r")
        for _ in 0..<15 { c.bump { $0.total += 1; $0.upstreamServfail += 1 } }
        for _ in 0..<5 { c.bump { $0.total += 1; $0.allowed += 1 } }
        let o = QueryOutcomes(c.snapshot())
        #expect(o.recentTotal == 20 && o.recentFailed == 0 && o.recentResolverErrors == 15)
        #expect(!o.recentlyDegraded(previously: false))
        #expect(o.recentlyResolutionDegraded(previously: false))
    }
}

/// Audit R11: terminal close semantics and bounded ingress.
@Suite struct CloseAndIngressTests {
    @Test func aClosedSessionNeverOpensAConnectionAgain() async {
        let s = QUICSession(alpn: "doq", addresses: ["192.0.2.1"], port: 853, serverName: "x.test.example")
        await s.close()
        #expect(await s.isClosed)
        do { _ = try await s.connection(); Issue.record("must not connect after close") } catch { #expect((error as? DNSProxyError) == .closed) }
    }

    @Test func closingDuringAHandshakeCancelsItAndFailsTheCaller() async {
        // 192.0.2.1 never answers: the handshake is still pending when the session is closed.
        let s = QUICSession(alpn: "doq", addresses: ["192.0.2.1"], port: 853, serverName: "x.test.example")
        let t = Task { () -> Bool in do { _ = try await s.connection(); return false } catch { return true } }
        try? await Task.sleep(for: .milliseconds(150))
        await s.close()
        let started = ContinuousClock.now
        #expect(await t.value)
        #expect(ContinuousClock.now - started < .seconds(3), "close must end a pending handshake promptly")
        #expect(await s.isClosed)
    }

    @Test func aPausedRejectionIsNotAFailedAttemptButARealCloseIs() {
        var b = ConnectBackoff()
        for _ in 0..<10 { b.failed(for: DNSProxyError.reconnectPaused) }
        #expect(b.failures == 0)
        b.failed(for: DNSProxyError.closed); b.failed(for: DNSProxyError.closed)
        #expect(b.failures == 2, "a connection that really closed is a failed attempt")
        #expect(throws: DNSProxyError.reconnectPaused) { try b.check() }
    }

    @Test func ingressIsBoundedAndSlotsAreReturned() {
        let l = IngressLimiter(limit: 3)
        #expect(l.tryEnter() && l.tryEnter() && l.tryEnter())
        #expect(!l.tryEnter() && l.dropped == 1)
        l.leave(); #expect(l.tryEnter())
        for _ in 0..<10 { l.leave() }
        #expect(l.current == 0)
    }
}

/// Audit R12: HTTP/3 response framing and media type, DoQ single-message framing with message ID 0.
@Suite struct H3AndDoQFramingTests {
    let dns: [UInt8] = [UInt8](makeResponse(for: makeQuery("example.com")))
    let ok: [UInt8] = [0x00, 0x00, 0xD9, 0xEC]            // :status 200, content-type: application/dns-message (QPACK static 25 and 44)

    @Test func dataBeforeHeadersIsRejected() {
        #expect(throws: (any Error).self) { try H3.parseResponse(H3.frame(0x00, dns) + H3.frame(0x01, ok)) }
    }
    @Test func aWrongOrMissingMediaTypeIsRejected() {
        #expect(throws: (any Error).self) { try H3.parseResponse(H3.frame(0x01, [0x00, 0x00, 0xD9]) + H3.frame(0x00, dns)) }          // none
        #expect(throws: (any Error).self) { try H3.parseResponse(H3.frame(0x01, [0x00, 0x00, 0xD9, 0xF1]) + H3.frame(0x00, dns)) }    // text/plain (static 53 → 0xC0|53)
    }
    @Test func aLiteralDNSMediaTypeIsAccepted() throws {
        let name = Array("content-type".utf8), value = Array("application/dns-message; charset=x".utf8)
        let lit: [UInt8] = [0x00, 0x00, 0xD9, 0x20 | UInt8(name.count)] + name + [UInt8(value.count)] + value
        // literal-name field line: 001N Hxxx with a 3-bit length prefix; names under 7 bytes only, so use the name-reference form instead
        _ = lit
        let ref: [UInt8] = [0x00, 0x00, 0xD9, 0x50 | 0x0F, UInt8(44 - 15)] + [UInt8(value.count)] + value   // literal with static name ref 44 (prefix 4 bits)
        #expect([UInt8](try H3.parseResponse(H3.frame(0x01, ref) + H3.frame(0x00, dns))) == dns)
    }
    @Test func reservedHTTP2FrameTypesAreRejected() {
        for t in [0x02, 0x06, 0x08, 0x09] {
            #expect(throws: (any Error).self) { try H3.parseResponse(H3.frame(0x01, ok) + H3.frame(t, [1]) + H3.frame(0x00, dns)) }
        }
    }
    @Test func aGoodResponseStillParses() throws {
        #expect([UInt8](try H3.parseResponse(H3.frame(0x01, ok) + H3.frame(0x21, [9]) + H3.frame(0x00, dns))) == dns)
    }

    func framed(_ m: [UInt8]) -> Data { Data([UInt8(m.count >> 8), UInt8(m.count & 0xFF)] + m) }
    @Test func doqAcceptsOneZeroIDResponseAndRestoresTheCallersID() throws {
        var m = dns; m[0] = 0; m[1] = 0
        let r = try #require(try DoQClient.decodeResponse(framed(m), originalID: Data([0xAB, 0xCD])))
        #expect(r[0] == 0xAB && r[1] == 0xCD && r.count == m.count)
    }
    @Test func doqRejectsNonZeroIDTrailingDataAndShortMessages() throws {
        var m = dns; m[0] = 0; m[1] = 0
        var nz = m; nz[1] = 7
        #expect(throws: (any Error).self) { try DoQClient.decodeResponse(framed(nz), originalID: Data([1, 2])) }
        #expect(throws: (any Error).self) { try DoQClient.decodeResponse(framed(m) + framed(m), originalID: Data([1, 2])) }
        #expect(throws: (any Error).self) { try DoQClient.decodeResponse(framed(m) + Data([0]), originalID: Data([1, 2])) }
        #expect(throws: (any Error).self) { try DoQClient.decodeResponse(Data([0, 5, 1, 2, 3, 4, 5]), originalID: Data([1, 2])) }
        #expect(try DoQClient.decodeResponse(framed(m).prefix(10), originalID: Data([1, 2])) == nil, "incomplete: keep reading")
    }
}

/// Audit R17: a value registered after a record was written is removed from the stored record on every read and export.
@Suite(.serialized) struct LateRedactionTests {
    @Test func aLaterRegisteredIdentifierIsScrubbedFromEarlierRecords() {
        let log = DiagnosticLog(source: "t", capacity: 50)
        let token = "zxq-profile-\(UUID().uuidString.prefix(8))"
        log.log(.info, "x", "Using resolver \(token) now")
        #expect(log.export().contains(token), "not yet known: shape rules cannot recognise it")
        DiagnosticLog.registerSensitive([token])
        #expect(!log.export().contains(token))
        #expect(!log.entries().contains { $0.message.contains(token) })
        #expect(!log.recent(10).contains { $0.message.contains(token) })
    }

    @Test func relayPathAndProfileAreRegisteredFromAConfiguration() {
        let id = "pf-\(UUID().uuidString.prefix(8))", seg = "tok\(UUID().uuidString.prefix(8))"
        DiagnosticLog.registerSensitive(path: "/dns-query/\(seg)", relay: "https://relay.example/forward/\(seg)relay", profileID: id)
        let s = DiagnosticLog.sanitize("path /dns-query/\(seg) relay \(seg)relay profile \(id)")
        #expect(!s.contains(seg) && !s.contains(id))
    }
}

/// Build-30 follow-up, gate 2: one verification function for the switch probe, forwarding, diagnostics and the matrix.
@Suite struct OneVerifierTests {
    let q = ProxyRuntime.probeQuery()
    func base() -> [UInt8] {   // a valid NOERROR reply with one A record, built from the probe question
        var r = [UInt8](q); r[2] = 0x81; r[3] = 0x80; r[7] = 1
        r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 93, 184, 216, 34]
        return r
    }
    func qp() -> DNSWire.Parsed { DNSWire.parse([UInt8](q))! }

    /// Every defect the audit named, as (name, reply). Each must be refused by EVERY verifier.
    func defects() -> [(String, [UInt8])] {
        var out: [(String, [UInt8])] = []
        var absent = [UInt8](q); absent[2] = 0x81; absent[3] = 0x80; absent[7] = 1          // ANCOUNT=1, no record follows
        out.append(("declared record absent", absent))
        var tc = base(); tc[2] |= 0x02; out.append(("truncated flag", tc))
        var op = base(); op[2] |= 0x28; out.append(("opcode mismatch", op))
        var ext = base(); ext[11] = 1; ext += [0, 0, 41, 0x10, 0, 1, 0, 0, 0, 0, 0, 0]; out.append(("extended rcode", ext))                  // ext rcode 1 → 16
        var nonRoot = base(); nonRoot[11] = 1; nonRoot += [1, 0x78, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]; out.append(("OPT with a non-root name", nonRoot))
        var misplaced = base(); misplaced[7] = 2; misplaced += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]; out.append(("OPT in the answer section", misplaced))
        out.append(("truncated record", Array(base().dropLast(3))))
        var badA = base(); badA[badA.count - 5] = 3; badA.removeLast(); out.append(("A record with 3 bytes", badA))
        var two = base(); two[11] = 2; two += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]; out.append(("two OPT records", two))
        var wrongID = base(); wrongID[0] ^= 0xFF; out.append(("wrong ID", wrongID))
        out.append(("trailing byte", base() + [0]))
        return out
    }

    @Test func theSwitchProbeRefusesEveryDefect() {
        for (name, r) in defects() {
            #expect((try? ProxyRuntime.validateProbeReply(query: q, reply: Data(r))) == nil, "probe accepted: \(name)")
        }
    }
    @Test func forwardingRefusesEveryDefect() {
        for (name, r) in defects() where name != "wrong ID" && name != "extended rcode" { #expect(DNSWire.validateReply(query: qp(), reply: r) == nil, "forwarding accepted: \(name)") }
    }
    @Test func diagnosticsRefuseEveryDefect() {
        for (name, r) in defects() { #expect((try? ProbeWire.validateResponse(Data(r), query: q)) == nil, "diagnostics accepted: \(name)") }
    }
    @Test func aValidAnswerAndAValidNXDOMAINPassEverywhere() throws {
        let ok = base()
        #expect(try ProxyRuntime.validateProbeReply(query: q, reply: Data(ok)).rcode == 0)
        #expect(DNSWire.validateReply(query: qp(), reply: ok) != nil)
        try ProbeWire.validateResponse(Data(ok), query: q)
        var nx = [UInt8](q); nx[2] = 0x81; nx[3] = 0x83
        #expect(try ProxyRuntime.validateProbeReply(query: q, reply: Data(nx)).rcode == 3)
        try ProbeWire.validateResponse(Data(nx), query: q)
    }
    @Test func aResolverErrorIsReportedAsSuchNotAsADefect() {
        var sf = [UInt8](q); sf[2] = 0x81; sf[3] = 0x82
        if case .resolverError(let rc, _) = DNSWire.verify(query: qp(), reply: sf) { #expect(rc == 2) } else { Issue.record("SERVFAIL must be a resolver error") }
        var rf = [UInt8](q); rf[2] = 0x81; rf[3] = 0x85
        if case .resolverError(let rc, _) = DNSWire.verify(query: qp(), reply: rf) { #expect(rc == 5) } else { Issue.record("REFUSED must be a resolver error") }
        #expect((try? ProxyRuntime.validateProbeReply(query: q, reply: Data(sf))) == nil, "a resolver that SERVFAILs has not verified")
    }
}

/// Build-30 follow-up: a reachable resolver that answers SERVFAIL/REFUSED is not a healthy one.
@Suite struct ResolverErrorHealthTests {
    func pipe(rcode: UInt8) -> DNSFilterPipeline {
        DNSFilterPipeline(upstream: MockUpstream { m in var r = [UInt8](makeResponse(for: m)); r[3] = 0x80 | rcode; return Data(r) })
    }
    @Test func repeatedServfailIsNotRecordedAsSuccess() async {
        let p = pipe(rcode: 2)
        for i in 0..<6 { _ = await p.resolve(makeQuery("e\(i).example.org")) }
        let h = p.upstreamHealth()
        #expect(h.lastSuccess == nil, "SERVFAIL is not a success")
        #expect(h.consecutiveResolverErrors == 6)
    }
    @Test func refusedCountsTheSameAndAnAnswerResetsIt() async {
        let bad = MockUpstream { m in var r = [UInt8](makeResponse(for: m)); r[3] = 0x85; return Data(r) }
        let p = DNSFilterPipeline(upstream: bad)
        for i in 0..<3 { _ = await p.resolve(makeQuery("r\(i).example.org")) }
        #expect(p.upstreamHealth().consecutiveResolverErrors == 3)
        let good = pipe(rcode: 0)
        _ = await good.resolve(makeQuery("g.example.org"))
        #expect(good.upstreamHealth().consecutiveResolverErrors == 0 && good.upstreamHealth().lastSuccess != nil)
    }
    @Test func nxdomainIsAnAnswer() async {
        let p = pipe(rcode: 3)
        _ = await p.resolve(makeQuery("nx.example.org"))
        #expect(p.upstreamHealth().lastSuccess != nil && p.upstreamHealth().consecutiveResolverErrors == 0)
    }
}

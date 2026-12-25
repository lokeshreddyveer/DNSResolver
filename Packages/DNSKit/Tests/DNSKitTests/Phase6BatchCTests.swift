import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSDiagnostics
@testable import DNSProxyCore
@testable import PlatformMacOS

// Phase 6 Batch C: the lookup tool. Every lookup goes through the real pipeline with in-process resolvers; nothing reaches the network,
// and every runtime uses its own temporary store.

/// A diagnostic lookup straight through the pipeline, described as the extension describes it (without the rule tester's part).
func p6cLookup(_ p: DNSFilterPipeline, _ name: String, _ type: UInt16 = 1) async -> DiagnosticLookupResult {
    let trace = LookupTrace(), n = Array(name.utf8)
    let reply = await p.diagnosticResolve(Data(DiagnosticLookup.query(name: n, qtype: type)), trace: trace)
    return DiagnosticLookup.result(id: 1, name: n, qtype: type, reply: reply, trace: trace.state, micros: 0)
}
func p6cPipeline(_ up: any DNSUpstream, runtime: FilterSettings.Runtime = .init(enabled: false, blockMode: .nxdomain, cacheEnabled: true),
                 rules: String = "") -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: nil)
    p.setUpstream(up, name: "Witness · DNS over TLS")
    p.setPolicy(filter: compiled(rules), runtime: runtime)
    return p
}
func p6cRuntime(_ up: any DNSUpstream, rules: String = "", runtime: FilterSettings.Runtime? = nil) -> ProxyRuntime {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p6c-\(UUID().uuidString)")
    let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in up }, extensionBuild: "test")
    rt.pipeline.setUpstream(up, name: "Witness · DNS over TLS")
    rt.pipeline.setPolicy(filter: compiled(rules), runtime: runtime ?? .init(enabled: !rules.isEmpty, blockMode: .nxdomain, cacheEnabled: true))
    return rt
}
func p6cAsk(_ rt: ProxyRuntime, _ body: Data) async -> DiagnosticLookupResult? {
    let d: Data? = await withCheckedContinuation { c in rt.lookup(body) { c.resume(returning: $0) } }
    return d.flatMap { try? JSONDecoder.iso.decode(DiagnosticLookupResult.self, from: $0) }
}
func p6cAsk(_ rt: ProxyRuntime, _ name: String, _ type: UInt16 = 1, id: UInt64 = 7) async -> DiagnosticLookupResult? {
    await p6cAsk(rt, try! JSONEncoder().encode(DiagnosticLookupRequest(id: id, name: name, qtype: type)))
}

/// A resolver that holds every query until released; a cancelled query ends with the cancellation (counted).
final class P6CHeld: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var _sent = 0, _cancelled = 0, _released = false
    var sent: Int { lock.withLock { _sent } }
    var cancelled: Int { lock.withLock { _cancelled } }
    func release() { lock.withLock { _released = true } }
    func query(_ m: Data) async throws -> Data {
        lock.withLock { _sent += 1 }
        do { while !lock.withLock({ _released }) { try await Task.sleep(for: .milliseconds(5)) } }
        catch { lock.withLock { _cancelled += 1 }; throw error }
        return makeResponse(for: m, a: [192, 0, 2, 44])
    }
    func waitForSent(_ n: Int) async { for _ in 0..<2000 where sent < n { try? await Task.sleep(for: .milliseconds(2)) } }
    func close() async {}
}

final class P6CClock: @unchecked Sendable {
    private let lock = NSLock(); private var t = ContinuousClock.now
    var now: ContinuousClock.Instant { lock.withLock { t } }
    func advance(_ d: Duration) { lock.withLock { t = t + d } }
}

@Suite struct Phase6LookupEngineTests {
    @Test func aLookupGoesThroughThePipelineSharesTheCacheAndIsNeverCounted() async {
        let up = MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 1]) }
        let p = p6cPipeline(up)
        let first = await p6cLookup(p, "www.example")
        #expect(first.status == .completed && first.decision == .resolverAnswer && first.source == .exchange && first.cache == .miss)
        #expect(first.answer == .positive && first.rcode == 0 && first.records.map(\.value) == ["192.0.2.1"] && first.records.first?.ttl == 300)
        #expect(first.route == .mainResolver && first.resolverName == "Witness · DNS over TLS" && first.failure == nil)
        let second = await p6cLookup(p, "www.example")
        #expect(second.source == .cache && second.cache == .hit && second.decision == .resolverAnswer && up.calls == 1)
        // An app's ordinary query is answered from what the lookup stored (the lookup asks exactly as macOS does)…
        _ = await p.resolve(stabQuery("www.example"))
        #expect(up.calls == 1)
        // …and only that query is counted: the two diagnostic lookups changed no statistic, Traffic number or health record.
        #expect(p.stats().total == 1 && p.stats().cached == 1)
        let t = p.p6Traffic
        #expect(t.total.count == 1 && t.cached.count == 1 && t.exchanges == 0 && t.cacheMisses == 0 && t.upstream.count == 0)
        #expect(p.upstreamHealth().lastSuccess == nil && p.upstreamHealth().consecutiveAnswers == 0)
        // An answer an app's query put in the cache serves the lookup too.
        _ = await p.resolve(stabQuery("mail.example"))
        let fromApp = await p6cLookup(p, "mail.example")
        #expect(fromApp.source == .cache && up.calls == 2)
    }

    @Test func ordinaryTypesAreAskedLikeMacOSAndDNSSECTypesRequestValidation() {
        let a = DNSWire.parse(DiagnosticLookup.query(name: Array("example.com".utf8), qtype: 1))!
        #expect(a.flags == 0x0100 && !a.ednsPresent && !a.dnssecOK && a.qtype == 1 && a.qclass == 1)
        for t: UInt16 in [43, 48, 46] {
            let d = DNSWire.parse(DiagnosticLookup.query(name: Array("example.com".utf8), qtype: t))!
            #expect(d.ednsPresent && d.dnssecOK && d.flags & 0x0020 != 0 && d.flags & 0x0100 != 0, "type \(t)")
        }
    }

    @Test func aLookupJoinsARequestInFlightButNeverStartsOneOthersJoin() async {
        // An app's query in flight first: the lookup waits for the same exchange (nothing extra is sent).
        let held = P6CHeld(), p = p6cPipeline(held)
        let app = Task { await p.resolve(stabQuery("shared.example")) }
        await held.waitForSent(1)
        let lookup = Task { await p6cLookup(p, "shared.example") }
        try? await Task.sleep(for: .milliseconds(80))
        held.release()
        let r = await lookup.value; _ = await app.value
        #expect(held.sent == 1 && r.source == .sharedExchange && r.decision == .resolverAnswer)
        #expect(p.p6Traffic.exchanges == 1 && p.p6Traffic.sharedLookups == 0, "the app's exchange is counted; the lookup that joined is not")

        // The lookup in flight first: the app's query makes its own exchange, which is counted and timed as the app's.
        let held2 = P6CHeld(), p2 = p6cPipeline(held2)
        let lookup2 = Task { await p6cLookup(p2, "own.example") }
        await held2.waitForSent(1)
        let app2 = Task { await p2.resolve(stabQuery("own.example")) }
        await held2.waitForSent(2)
        held2.release()
        _ = await lookup2.value; _ = await app2.value
        #expect(held2.sent == 2 && p2.p6Traffic.exchanges == 1 && p2.p6Traffic.sharedLookups == 0)
    }

    @Test func localBlockingRewritingAndAnswerRulesAreReportedAsLocal() async {
        let up = MockUpstream { makeResponse(for: $0, cnames: ["tracker-cdn.example"], a: [192, 0, 2, 9]) }
        let p = p6cPipeline(up, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true),
                            rules: "||blocked.example^\n||rw.example^$dnsrewrite=192.0.2.55\n||tracker-cdn.example^\n")
        let blocked = await p6cLookup(p, "ads.blocked.example")
        #expect(blocked.decision == .blockedByRule && blocked.source == .local && blocked.answer == nil && blocked.rcode == 3)
        let rewritten = await p6cLookup(p, "rw.example")
        #expect(rewritten.decision == .rewritten && rewritten.source == .local && rewritten.records.map(\.value) == ["192.0.2.55"])
        #expect(up.calls == 0, "nothing was sent for either")
        let answerRule = await p6cLookup(p, "www.example")
        #expect(answerRule.decision == .blockedByAnswerRule && answerRule.answer == .positive && answerRule.resolverRcode == 0 && up.calls == 1)
        #expect(p.stats().total == 0 && p.stats().blocked == 0)
    }

    @Test func rebindingProtectionIsNamedAsSuch() async {
        let up = MockUpstream { makeResponse(for: $0, a: [192, 168, 1, 5]) }
        let p = p6cPipeline(up, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true, rebindingProtection: true))
        let r = await p6cLookup(p, "printer.example")
        #expect(r.decision == .blockedByRebindingProtection && r.answer == .positive && !r.records.contains { $0.value == "192.168.1.5" })
        #expect(r.localEDE == [] || r.localEDE == [15])
    }

    @Test func providerIndicationsAreReadFromTheResolversCodes() async {
        let filtered = await p6cLookup(p6cPipeline(P6PaddedResolver(options: [p6EDE(15, "blocked by policy")], answers: [(1, [0, 0, 0, 0])])), "f.example")
        #expect(filtered.answer == .providerFiltered && filtered.resolverEDE == [15] && filtered.decision == .resolverAnswer)
        let prohibited = await p6cLookup(p6cPipeline(P6PaddedResolver(options: [p6EDE(18)], answers: [])), "p.example")
        #expect(prohibited.answer == .prohibited && prohibited.resolverEDE == [18])
        let zero = await p6cLookup(p6cPipeline(MockUpstream { makeResponse(for: $0, a: [0, 0, 0, 0]) }), "z.example")
        #expect(zero.answer == .suspectedBlocked && zero.resolverEDE.isEmpty)
        let unknown = await p6cLookup(p6cPipeline(P6PaddedResolver(options: [p6EDE(400)])), "u.example")
        #expect(unknown.resolverEDE.isEmpty && unknown.resolverEDEOther == 1 && unknown.answer == .positive)
    }

    @Test func routedNamesAndExceptionsAreObserved() async {
        let main = MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 1]) }
        let office = MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 30]) }
        let p = p6cPipeline(main, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true,
                                                 temporaryExceptions: [.init(domain: "ads.example", until: Date().addingTimeInterval(600))]),
                            rules: "||ads.example^\n")
        p.setRoutes(RouteCompiler.compile(forwarders: [(domain: "corp.example", upstream: office, name: "Office")], previous: .empty).routes)
        let routed = await p6cLookup(p, "host.corp.example")
        #expect(routed.route == .privateNetwork && routed.routeDomain == "corp.example" && routed.resolverName == "Office")
        #expect(routed.records.map(\.value) == ["192.0.2.30"] && office.calls == 1 && main.calls == 0)
        let excepted = await p6cLookup(p, "ads.example")
        #expect(excepted.decision == .resolverAnswer && excepted.exception == .temporary && excepted.route == .mainResolver && main.calls == 1)
    }

    @Test func negativeAnswersAndResolverFailuresAreNotConnectionFailures() async {
        let nx = await p6cLookup(p6cPipeline(MockUpstream { makeResponse(for: $0, a: nil, rcode: 3, soaMin: 60) }), "nope.example")
        #expect(nx.answer == .nxdomain && nx.rcode == 3 && nx.decision == .resolverAnswer && nx.failure == nil && nx.records.first?.type == 6 && nx.records.first?.section == 1)
        let nodata = await p6cLookup(p6cPipeline(MockUpstream { makeResponse(for: $0, a: nil, soaMin: 60) }), "empty.example", 28)
        #expect(nodata.answer == .nodata && nodata.rcode == 0 && nodata.failure == nil)
        let servfail = await p6cLookup(p6cPipeline(MockUpstream { makeResponse(for: $0, a: nil, rcode: 2) }), "broken.example")
        #expect(servfail.answer == .other && servfail.resolverRcode == 2 && servfail.decision == .resolverAnswer && servfail.failure == nil)
        for r in [nx, nodata] { #expect(LookupPresentation(r).tone == .neutral && !LookupPresentation(r).headline.lowercased().contains("fail")) }
    }

    @Test func validationFlagsAndExtendedResponseCodesAreReported() async {
        let ds = dnsName("example") + [0x09, 0x3B, 13, 2] + [UInt8](repeating: 0xAB, count: 32)
        let up = MockUpstream { q in
            var b = [UInt8](p6Reply(q, answers: [(43, Array(ds.suffix(36)))], options: []))
            b[3] |= 0x20                                                          // AD: the resolver says it validated
            return Data(b)
        }
        let r = await p6cLookup(p6cPipeline(up), "example", 43)
        #expect(r.dnssecRequested && r.flags?.ad == true && r.records.first?.value.hasPrefix("2363 13 2 ABAB") == true)
        #expect(LookupPresentation(r).rows.first { $0.id == "lookup.dnssec" }?.value == "Validated by the resolver (AD)")
        let badvers = await p6cLookup(p6cPipeline(MockUpstream { p6Reply($0, answers: [], options: [], extRcode: 1) }), "example", 48)
        #expect(badvers.resolverRcode == 16 && badvers.answer == .other)
        let plain = await p6cLookup(p6cPipeline(MockUpstream { makeResponse(for: $0) }), "example")
        #expect(!plain.dnssecRequested && LookupPresentation(plain).rows.first { $0.id == "lookup.dnssec" }?.value == "Not requested")
    }

    @Test func anUnreachableResolverIsATransportFailureThatLeavesHealthAlone() async {
        let up = MockUpstream { _ in nil }                                       // every query times out
        let p = p6cPipeline(up)
        let r = await p6cLookup(p, "down.example")
        #expect(r.decision == .failed && r.failure == FailureCause.timeout && r.failureIsTransport == true && r.rcode == 2 && r.source == .exchange)
        #expect(p.upstreamHealth().consecutiveFailures == 0 && p.upstreamHealth().lastFailure == nil, "not resolver health")
        _ = await p.resolve(stabQuery("down.example"))
        #expect(up.calls == 2, "not remembered as a failure: an app's query is still sent")
        let malformed = await p6cLookup(p6cPipeline(MockUpstream { _ in Data([0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]) }), "bad.example")
        #expect(malformed.decision == .failed && malformed.failure == FailureCause.invalidReply)
        #expect(LookupPresentation(malformed).headline == "Malformed response" && LookupPresentation(r).headline.contains("timed out"))
    }

    @Test func aRememberedFailureIsReportedAsOneAndNothingIsSent() async {
        let up = MockUpstream { _ in nil }
        let p = p6cPipeline(up)
        _ = await p.resolve(stabQuery("flaky.example"))                          // an app's query fails and is remembered (RFC 9520)
        let r = await p6cLookup(p, "flaky.example")
        #expect(r.source == .rememberedFailure && r.decision == .failed && up.calls == 1)
    }
}

@Suite(.serialized) struct Phase6LookupControlTests {
    @Test func oneAtATimeAndTenPerRollingMinute() {
        let clock = P6CClock()
        let g = DiagnosticLookupGate(clock: { clock.now })
        #expect(g.admit(id: 1) == .admitted)
        #expect(g.admit(id: 2) == .busy, "one at a time")
        g.finish(id: 1)
        for i in 2...10 { #expect(g.admit(id: UInt64(i)) == .admitted); g.finish(id: UInt64(i)); clock.advance(.seconds(1)) }
        guard case .rateLimited(let after) = g.admit(id: 11) else { Issue.record("the eleventh in a minute is refused"); return }
        #expect(after == .seconds(51), "until the oldest start leaves the window")
        clock.advance(.seconds(51))
        #expect(g.admit(id: 12) == .admitted)
        g.finish(id: 12)
        #expect(!g.cancel(id: 99) && !g.isRunning)
    }

    @Test func aCancelBeforeTheTaskIsAttachedStillCancelsIt() async {
        let g = DiagnosticLookupGate()
        #expect(g.admit(id: 5) == .admitted)
        #expect(g.cancel(id: 5))
        let t = Task { _ = try? await Task.sleep(for: .seconds(30)) }
        g.attach(id: 5, task: t)
        await t.value
        #expect(t.isCancelled)
    }

    @Test func badRequestsAreRefusedBeforeAnythingIsResolvedAndCostNothing() async {
        let up = MockUpstream { makeResponse(for: $0) }
        let rt = p6cRuntime(up)
        let bodies: [Data] = [
            Data("nope".utf8),
            Data(repeating: 0x20, count: DiagnosticLookupRequest.maxEncodedBytes + 1),
            try! JSONEncoder().encode(DiagnosticLookupRequest(id: 1, name: "bad name!", qtype: 1)),
            try! JSONEncoder().encode(DiagnosticLookupRequest(id: 2, name: "example.com", qtype: 255)),     // ANY is not offered
            try! JSONEncoder().encode(DiagnosticLookupRequest(id: 3, name: String(repeating: "a.", count: 127) + "a", qtype: 1)),
            try! JSONEncoder().encode(DiagnosticLookupRequest(id: 4, name: "", qtype: 1)),
            try! JSONEncoder().encode(DiagnosticLookupRequest(id: 5, name: "a..example", qtype: 1)),
        ]
        for _ in 0..<2 { for b in bodies { #expect(await p6cAsk(rt, b)?.status == .invalidRequest) } }
        #expect(up.calls == 0 && !rt.lookupGate.isRunning)
        #expect(await p6cAsk(rt, "example.com")?.status == .completed, "refusals did not use the minute's budget")
        let echoed = await p6cAsk(rt, try! JSONEncoder().encode(DiagnosticLookupRequest(id: 42, name: "bad name!", qtype: 1)))
        #expect(echoed?.id == 42)
    }

    @Test func theRuntimeEnforcesItsLimitsAndAddsTheDecidingRule() async {
        let up = MockUpstream { makeResponse(for: $0) }
        let rt = p6cRuntime(up, rules: "||blocked.example^\n")
        let b = await p6cAsk(rt, "x.blocked.example", id: 1)
        #expect(b?.decision == .blockedByRule && b?.rule?.decision == .blocked && b?.rule?.decidingRule?.rule.contains("blocked.example") == true)
        let row = b.map { LookupPresentation($0).rows.first { $0.id == "lookup.filtering" } }
        #expect(row??.value == "Blocked" && row??.note?.contains("blocked.example") == true)
        var statuses: [DiagnosticLookupResult.Status] = []
        for i in 2...11 { statuses.append(await p6cAsk(rt, "ok\(i).example", id: UInt64(i))?.status ?? .invalidRequest) }
        #expect(statuses.prefix(9).allSatisfy { $0 == .completed } && statuses.last == .rateLimited)
        let limited = await p6cAsk(rt, "late.example", id: 99)
        #expect(limited?.status == .rateLimited && (1...60).contains(limited?.retryAfterSeconds ?? 0))
        #expect(LookupPresentation(limited!).headline == "Limit reached")
    }

    @Test func cancellingEndsTheExchangeAndFreesTheSlot() async {
        let held = P6CHeld(), rt = p6cRuntime(held)
        let pending = Task { await p6cAsk(rt, "slow.example", id: 77) }
        await held.waitForSent(1)
        #expect(await p6cAsk(rt, "other.example", id: 78)?.status == .busy)
        let cancelled: Bool = await withCheckedContinuation { c in rt.cancelLookup(77) { c.resume(returning: $0) } }
        #expect(cancelled)
        let r = await pending.value
        #expect(r?.status == .cancelled && r?.id == 77)
        for _ in 0..<200 where held.cancelled == 0 { try? await Task.sleep(for: .milliseconds(5)) }
        #expect(held.cancelled == 1, "the resolver exchange itself was cancelled, not left running")
        #expect(!rt.lookupGate.isRunning)
        held.release()
        #expect(await p6cAsk(rt, "next.example", id: 79)?.status == .completed)
    }

    @Test func aResolverSwitchDuringALookupIsReported() async {
        let held = P6CHeld(), rt = p6cRuntime(held)
        let pending = Task { await p6cAsk(rt, "switch.example", id: 3) }
        await held.waitForSent(1)
        let next = MockUpstream { makeResponse(for: $0) }
        rt.pipeline.setUpstream(next, name: "Second · DNS over HTTPS")
        held.release()
        let r = await pending.value
        #expect(r?.resolverChanged == true && r?.resolverName == "Witness · DNS over TLS" && next.calls == 0)
        #expect(r.map { LookupPresentation($0).notes.contains { $0.contains("resolver changed") } } == true)
    }

    @Test func aRestartedExtensionStartsWithAFreeSlotAndNothingCarriedOver() async {
        let held = P6CHeld(), rt = p6cRuntime(held)
        let pending = Task { await p6cAsk(rt, "a.example", id: 1) }
        await held.waitForSent(1)
        let restarted = p6cRuntime(MockUpstream { makeResponse(for: $0) })        // a new extension process
        #expect(!restarted.lookupGate.isRunning)
        #expect(await p6cAsk(restarted, "a.example", id: 2)?.status == .completed)
        #expect(restarted.pipeline.stats().total == 0)
        held.release(); _ = await pending.value
    }

    @Test func overXPCALookupAnswersAndADroppedChannelFailsWithinABound() async {
        let s = XPCLifecycleTests.Service()
        s.runtime.pipeline.setUpstream(XPCLifecycleTests.OKUpstream(), name: "Test · DNS over TLS")
        let ok = await s.client().lookup(DiagnosticLookupRequest(id: 11, name: "xpc.example", qtype: 1))
        guard case .success(let r) = ok else { Issue.record("lookup over XPC: \(ok)"); return }
        #expect(r.id == 11 && r.records.map(\.value) == ["10.0.0.1"] && r.resolverName == "Test · DNS over TLS")
        let dropped = XPCLifecycleTests.Service(); dropped.dropAll = true
        let t0 = ContinuousClock.now
        if case .success = await dropped.client().lookup(DiagnosticLookupRequest(id: 12, name: "xpc.example", qtype: 1)) { Issue.record("a dropped channel cannot answer") }
        #expect(ContinuousClock.now - t0 < .seconds(16))
        #expect(await dropped.client().cancelLookup(12) == false)
    }

    @Test func aPeerWithoutTheAppSignatureCannotRunALookup() async {
        let up = MockUpstream { makeResponse(for: $0) }
        let rt = p6cRuntime(up)
        let listener = NSXPCListener.anonymous()
        listener.setConnectionCodeSigningRequirement(ProxyRuntime.appRequirement)
        listener.delegate = rt; listener.resume()
        let ep = listener.endpoint
        let c = ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) })
        if case .success = await c.lookup(DiagnosticLookupRequest(id: 1, name: "example.com", qtype: 1)) { Issue.record("refused peer answered") }
        #expect(up.calls == 0 && !rt.lookupGate.isRunning)
        listener.invalidate()
    }

    @Test func theLookedUpNameIsNotKeptAnywhere() async throws {
        let up = MockUpstream { _ in nil }
        let rt = p6cRuntime(up)
        let planted = "p6c-planted-secret.example"
        for (i, t) in [UInt16(1), 28, 16].enumerated() { _ = await p6cAsk(rt, planted, t, id: UInt64(i + 1)) }
        let report = String(decoding: try JSONEncoder.iso.encode(await rt.statusReport()), as: UTF8.self)
        #expect(!report.contains("p6c-planted"))
        #expect(!rt.diagnostics.recent(400).contains { "\($0)".contains("p6c-planted") })
        #expect(rt.pipeline.stats().total == 0 && rt.pipeline.stats().failed == 0)
    }
}

@Suite struct Phase6RecordTextTests {
    func text(_ t: UInt16, _ b: [UInt8]) -> String? { RecordText.text(t, b, 0, b.count) }

    @Test func everyOfferedTypeHasItsPresentationForm() {
        #expect(text(1, [192, 0, 2, 1]) == "192.0.2.1")
        #expect(text(28, [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [1]) == "2001:db8::1")
        for t: UInt16 in [2, 5, 12, 39] { #expect(text(t, dnsName("target.example")) == "target.example.") }
        #expect(text(15, [0, 10] + dnsName("mx.example")) == "10 mx.example.")
        #expect(text(16, [5] + Array("hello".utf8) + [7] + Array("a \"q\" \\".utf8)) == "\"hello\" \"a \\\"q\\\" \\\\\"")
        #expect(text(16, [2, 0x41, 0x07]) == "\"A\\007\"")
        let soa = dnsName("ns.example") + dnsName("host.example") + [UInt32](arrayLiteral: 2026121801, 7200, 900, 86400, 300).flatMap(DNSWire.be32)
        #expect(text(6, soa) == "ns.example. host.example. 2026121801 7200 900 86400 300")
        #expect(text(33, [0, 1, 0, 5, 0x01, 0xBB] + dnsName("svc.example")) == "1 5 443 svc.example.")
        #expect(text(257, [0, 5] + Array("issue".utf8) + Array("ca.example".utf8)) == "0 issue \"ca.example\"")
        let alpn: [UInt8] = [0, 1, 0, 6, 2] + Array("h2".utf8) + [2] + Array("h3".utf8)
        let hint: [UInt8] = [0, 4, 0, 4, 192, 0, 2, 1], port: [UInt8] = [0, 3, 0, 2, 0x01, 0xBB]
        #expect(text(65, [0, 1, 0] + alpn + port + hint) == "1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1")
        #expect(text(64, [0, 0] + dnsName("alias.example")) == "0 alias.example.")
        #expect(text(43, [0x4F, 0x66, 8, 2, 0xE0, 0x6D]) == "20326 8 2 E06D")
        let key = Data(base64Encoded: "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=")!
        #expect(text(48, [1, 1, 3, 8] + [UInt8](key))?.hasSuffix("(key tag 20326)") == true, "the root zone's 2017 key-signing key")
        let sig: [UInt8] = [0, 1, 13, 2] + DNSWire.be32(300) + DNSWire.be32(1_800_000_000) + DNSWire.be32(1_790_000_000) + [0x30, 0x39] + dnsName("example") + [1, 2, 3]
        #expect(text(46, sig) == "A 13 2 300 20270115080000 20260921141320 12345 example. AQID")
    }

    @Test func malformedRecordsAreShownInTheGenericFormAndNamesAreEscaped() {
        let reply: [UInt8] = [0, 1, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0] + dnsName("x.example") + [0, 1, 0, 1]
            + [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]                           // an A record of three bytes
            + [0xC0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 4, 0, 1, 9, 0x61]                    // MX whose name runs past its RDATA
            + [3, 0x61, 0x00, 0x62, 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 0x7F]             // owner with a NUL byte; TXT with DEL
        let p = DNSWire.parse(reply)!
        let (records, omitted) = RecordText.records(reply, p)
        #expect(omitted == 0 && records.count == 3)
        #expect(records[0].malformed && records[0].value == "\\# 3 010203")
        #expect(records[1].malformed && records[1].type == 15)
        #expect(records[2].name == "a\\000b" && records[2].value == "\"\\127\"" && !records[2].malformed)
        #expect(text(16, [9, 1]) == nil && text(65, [0, 1, 0, 0, 3, 0, 9]) == nil && text(257, [0, 0]) == nil)
    }

    @Test func resultsAreBoundedInRecordsAndCharacters() {
        var reply: [UInt8] = [0, 1, 0x81, 0x80, 0, 1, 0, 61, 0, 0, 0, 0] + dnsName("many.example") + [0, 16, 0, 1]
        let long = [UInt8](repeating: 0x61, count: 255)
        let txt = [255] + long + [255] + long + [255] + long + [255] + long + [255] + long     // 1,280 bytes of text
        reply += [0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60] + DNSWire.be16(UInt16(txt.count)) + txt
        for i in 0..<60 { reply += [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, UInt8(i)] }
        let p = DNSWire.parse(reply)!
        let (records, omitted) = RecordText.records(reply, p)
        #expect(records.count == DiagnosticLookupResult.maxRecords && omitted == 11)
        #expect(records[0].truncated && records[0].value.count == DiagnosticLookupResult.maxRecordValue)
        #expect(LookupPresentation.record(records[0], index: 0).note?.contains("1,024") == true)
    }
}

@Suite struct Phase6LookupRequestTests {
    @Test func namesAreBoundedAndConvertedAndAddressesBecomeReverseNames() {
        #expect(DiagnosticLookupRequest(id: 1, name: " Example.COM. ", qtype: 1).normalizedName() == Array("example.com".utf8))
        #expect(DiagnosticLookupRequest(id: 1, name: "bücher.example", qtype: 1).normalizedName() == Array("xn--bcher-kva.example".utf8))
        #expect(DiagnosticLookupRequest(id: 1, name: "_sip._tcp.example", qtype: 33).normalizedName() != nil)
        #expect(DiagnosticLookupRequest(id: 1, name: String(repeating: "a", count: 64) + ".example", qtype: 1).normalizedName() == nil)
        #expect(DiagnosticLookupRequest(id: 1, name: "example.com", qtype: 252).normalizedName() == nil)
        #expect(DiagnosticLookupRequest.reverseName(for: "192.0.2.1") == "1.2.0.192.in-addr.arpa")
        #expect(DiagnosticLookupRequest.reverseName(for: "2001:db8::1") == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
        #expect(DiagnosticLookupRequest.reverseName(for: "example.com") == nil)
        #expect(DiagnosticRecordTypes.supported == [1, 28, 5, 39, 15, 16, 2, 6, 12, 33, 65, 64, 257, 43, 48, 46])
        #expect(DiagnosticRecordTypes.groups.allSatisfy { !$0.types.isEmpty })
    }
}

@Suite struct Phase6LookupPresentationTests {
    func result(_ f: (inout DiagnosticLookupResult) -> Void) -> DiagnosticLookupResult {
        var r = DiagnosticLookupResult(id: 1, status: .completed, qtype: 1)
        r.name = "www.example"; r.decision = .resolverAnswer; r.source = .exchange; r.answer = .positive; r.rcode = 0; r.resolverRcode = 0
        r.flags = .init(aa: false, tc: false, ra: true, ad: false, cd: false); r.route = .mainResolver; r.resolverName = "Example · DNS over HTTPS"
        r.records = [.init(section: 0, name: "www.example", type: 1, ttl: 60, value: "192.0.2.1")]
        f(&r); return r
    }

    @Test func eachOutcomeSaysWhoDecidedIt() {
        let cases: [(DiagnosticLookupResult, String, LookupPresentation.Tone)] = [
            (result { _ in }, "Answered", .good),
            (result { $0.answer = .providerFiltered; $0.resolverEDE = [15] }, "Blocked by the resolver", .warning),
            (result { $0.answer = .prohibited; $0.resolverEDE = [18] }, "Refused by the resolver's access rules", .warning),
            (result { $0.answer = .suspectedBlocked }, "Possibly blocked by the resolver", .warning),
            (result { $0.answer = .other; $0.resolverRcode = 2; $0.rcode = 2 }, "The resolver could not answer (SERVFAIL)", .bad),
            (result { $0.decision = .blockedByRule; $0.source = .local }, "Blocked by your filtering", .warning),
            (result { $0.decision = .blockedByRebindingProtection }, "Removed by rebinding protection", .warning),
            (result { $0.decision = .failed; $0.failure = FailureCause.timeout; $0.failureIsTransport = true }, "No answer: the resolver timed out", .bad),
            (result { $0.decision = .failed; $0.failure = "TLS handshake failed"; $0.failureIsTransport = true }, "No answer: connection failure", .bad),
            (result { $0.decision = .failed; $0.failure = FailureCause.invalidReply }, "Malformed response", .bad),
            (result { $0.decision = .privateWithoutResolver; $0.source = .local }, "Refused: private domain", .warning),
        ]
        for (r, headline, tone) in cases {
            let p = LookupPresentation(r)
            #expect(p.headline == headline && p.tone == tone, "\(p.headline)")
        }
        let prohibited = LookupPresentation(result { $0.answer = .prohibited; $0.resolverEDE = [18] })
        #expect(prohibited.detail.contains("not a filtering decision"))
        #expect(LookupPresentation(result { $0.answer = .suspectedBlocked }).detail.contains("estimate"))
    }

    @Test func theDecidingRuleIsShownOnlyWhenItAgreesWithWhatHappened() {
        var agreeing = RuleInspection(name: "x.example", qtype: 1, decision: .blocked, reason: "", decidingRule: RuleMatch(tier: .block, rule: "||x.example^"),
                                      filteringEnabled: true, source: .activePolicy)
        let blocked = LookupPresentation(result { $0.decision = .blockedByRule; $0.source = .local; $0.rule = agreeing })
        #expect(blocked.rows.first { $0.id == "lookup.filtering" }?.note == "Rule: ||x.example^")
        agreeing.decision = .allowed
        let disagreeing = LookupPresentation(result { $0.decision = .blockedByRule; $0.source = .local; $0.rule = agreeing })
        #expect(disagreeing.rows.first { $0.id == "lookup.filtering" }?.note == "The deciding rule could not be confirmed")
        let changed = LookupPresentation(result { $0.policyChanged = true })
        #expect(changed.rows.first { $0.id == "lookup.filtering" }?.value == "Not shown: the policy changed during the lookup")
        #expect(changed.notes.contains { $0.contains("matching rule is not shown") })
        let unknown = LookupPresentation(result { $0.rule = nil })
        #expect(unknown.rows.first { $0.id == "lookup.filtering" }?.value == "Not reported", "nothing inferred")
    }

    @Test func refusalsAndStatesAreExplainedAndCopyTextHoldsOnlyTheResult() {
        var busy = DiagnosticLookupResult(id: 1, status: .busy, qtype: 1)
        #expect(LookupPresentation(busy).headline == "Another lookup is still running" && !LookupPresentation(busy).hasDetails)
        busy.status = .invalidRequest
        #expect(LookupPresentation(busy).headline == "Not a name that can be looked up")
        let p = LookupPresentation(result { $0.resolverEDE = [3]; $0.localEDE = [] })
        #expect(p.copyText.contains("Lookup: www.example · A") && p.copyText.contains("answer\twww.example\t60 s\tA\t192.0.2.1"))
        #expect(p.copyText.contains("Extended DNS Error: Stale Answer (3)"))
        #expect(p.noticesFootnote?.contains("never shown or kept") == true)
        let local = LookupPresentation(result { $0.decision = .blockedByRule; $0.source = .local; $0.localEDE = [15]; $0.answer = nil; $0.resolverRcode = nil })
        #expect(local.notices.first?.value == "Added by DNS Resolver" && local.rows.first { $0.id == "lookup.dnssec" }?.value == "Not applicable")
        #expect(!local.rows.contains { $0.id == "lookup.resolver" }, "no resolver is named for an answer made here")
    }
}

import DNSCore
import Foundation
import Network
import Testing
@testable import DNSProxyCore

/// Every locally generated SERVFAIL is attributed to exactly one cause, separately from a SERVFAIL the resolver itself returned,
/// and failures right after a resolver change are told apart from steady-state ones.
@Suite struct FailureCauseTests {
    /// Fails (or answers) according to a script; counts concurrent entries so pool/initialisation races are visible.
    final class Scripted: DNSUpstream, @unchecked Sendable {
        enum Mode { case ok, fail(Error), servfail, wrongID, wrongQuestion, slow(Duration) }
        let mode: Mode
        private let lock = NSLock(); private var _peak = 0; private var _active = 0
        var peak: Int { lock.withLock { _peak } }
        init(_ m: Mode) { mode = m }
        func query(_ m: Data) async throws -> Data {
            lock.withLock { _active += 1; _peak = max(_peak, _active) }
            defer { lock.withLock { _active -= 1 } }
            switch mode {
            case .ok: return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)
            case .fail(let e): throw e
            case .servfail:
                var r = [UInt8](makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)); r[3] = (r[3] & 0xF0) | 2; r[10] = 0; r[11] = 0; return Data(r)   // the helper copies the query's ARCOUNT; this reply has no OPT
            case .wrongID:
                var r = [UInt8](makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)); r[0] ^= 0xFF; return Data(r)
            case .wrongQuestion: return makeResponse(for: makeQuery("other.example.org"), a: [10, 0, 0, 1], ttl: 60)
            case .slow(let d): try await Task.sleep(for: d); return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)
            }
        }
        func close() async {}
    }

    func ask(_ p: DNSFilterPipeline, _ name: String = "a.example.org") async -> Int? {
        guard let r = await p.resolve(makeQuery(name)), let parsed = DNSWire.parse([UInt8](r)) else { return nil }
        return parsed.rcode
    }

    @Test func classifiesEveryUpstreamErrorKind() {
        #expect(FailureCause.classify(DNSProxyError.timeout) == "resolver timeout")
        #expect(FailureCause.classify(DNSProxyError.closed) == "connection closed")
        #expect(FailureCause.classify(DNSProxyError.badResponse) == "malformed response")
        #expect(FailureCause.classify(DNSProxyError.noAddresses) == "no resolver address")
        #expect(FailureCause.classify(DNSProxyError.httpStatus(505)) == "HTTP version rejected")
        #expect(FailureCause.classify(DNSProxyError.httpStatus(403)) == "HTTP error")
        #expect(FailureCause.classify(DNSProxyError.notPermitted("x")) == "refused by policy")
        #expect(FailureCause.classify(NWError.tls(-9808)) == "TLS/QUIC security error")
        #expect(FailureCause.classify(NWError.posix(.ECONNREFUSED)) == "connection refused")
        #expect(FailureCause.classify(NWError.posix(.ECONNRESET)) == "connection reset")
        #expect(FailureCause.classify(NWError.posix(.EHOSTUNREACH)) == "network unreachable")
        #expect(FailureCause.classify(NWError.posix(.ETIMEDOUT)) == "resolver timeout")
        #expect(FailureCause.classify(CancellationError()) == "cancelled")
        #expect(FailureCause.classify(NSError(domain: "x", code: 1)) == "other error")
    }

    @Test func eachLocalFailureIsCountedUnderItsOwnCause() async {
        let cases: [(Scripted.Mode, String)] = [
            (.fail(DNSProxyError.timeout), "resolver timeout"), (.fail(NWError.tls(-9808)), "TLS/QUIC security error"),
            (.fail(NWError.posix(.ECONNREFUSED)), "connection refused"), (.wrongID, FailureCause.invalidReply),
            (.wrongQuestion, FailureCause.invalidReply)]
        for (mode, label) in cases {
            let p = DNSFilterPipeline(upstream: Scripted(mode))
            #expect(await ask(p) == 2, "\(label)")
            let s = p.stats()
            #expect(s.failed == 1 && s.failedBy[label] == 1 && s.upstreamServfail == 0, "\(label): \(s.failedBy)")
            #expect(s.total == s.accounted)
        }
    }

    @Test func noResolverIsItsOwnCause() async {
        let p = DNSFilterPipeline(upstream: nil)
        #expect(await ask(p) == 2)
        #expect(p.stats().failedBy[FailureCause.noResolver] == 1)
    }

    @Test func aSERVFAILFromTheResolverIsNotCountedAsALocalFailure() async {
        let p = DNSFilterPipeline(upstream: Scripted(.servfail))
        #expect(await ask(p) == 2)
        let s = p.stats()
        #expect(s.upstreamServfail == 1 && s.failed == 0 && s.failedBy.isEmpty && s.allowed == 0 && s.total == s.accounted)   // its own bucket: neither a local failure nor an allowed query
    }

    @Test func overloadIsCountedWhenTheQueueIsFull() async {
        let p = DNSFilterPipeline(upstream: Scripted(.slow(.milliseconds(300))), maxInFlight: 1, maxQueued: 1)
        async let r1 = ask(p, "a1.example.org"); async let r2 = ask(p, "a2.example.org"); async let r3 = ask(p, "a3.example.org")
        let rc = await [r1, r2, r3]
        let s = p.stats()
        #expect(rc.filter { $0 == 2 }.count == 1)
        #expect(s.failedBy[FailureCause.overloaded] == 1 && s.failed == 1 && s.total == s.accounted)
    }

    @Test func failuresRightAfterAResolverChangeAreCountedAsColdStart() async {
        let p = DNSFilterPipeline(upstream: Scripted(.ok))
        p.setUpstream(Scripted(.fail(DNSProxyError.timeout)), name: "new")
        #expect(await ask(p) == 2)
        #expect(p.stats().failedInWarmup == 1)
        try? await Task.sleep(for: .milliseconds(10))
    }

    @Test func aBurstOnAColdResolverRunsConcurrentlyWithoutLocalFailures() async {
        let up = Scripted(.slow(.milliseconds(50)))
        let p = DNSFilterPipeline(upstream: up)
        await withTaskGroup(of: Int?.self) { g in
            for i in 0..<40 { g.addTask { await self.ask(p, "n\(i).example.org") } }
            for await rc in g { #expect(rc == 0) }
        }
        let s = p.stats()
        #expect(s.failed == 0 && s.total == 40 && up.peak > 1)     // queries overlap, none is dropped
    }

    @Test func outcomesSummaryNamesTheCauses() {
        var s = DNSProxyStats(); s.total = 100; s.failed = 11; s.failedBy = ["resolver timeout": 9, "connection closed": 2]; s.failedInWarmup = 11
        let sum = QueryOutcomes(s).summary
        #expect(sum?.contains("9 resolver timeout") == true && sum?.contains("2 connection closed") == true && sum?.contains("11 of 100") == true)
        #expect(QueryOutcomes(DNSProxyStats()).summary == nil)
    }

    @Test func statsFromAnOlderExtensionStillDecode() throws {
        let old = #"{"total":1,"allowed":1,"blocked":0,"rewritten":0,"cached":0,"failed":0,"since":0,"filterRules":0,"filteringEnabled":false,"upstream":"x"}"#
        let s = try JSONDecoder().decode(DNSProxyStats.self, from: Data(old.utf8))
        #expect(s.failedBy.isEmpty && s.failedInWarmup == 0)
    }

    @Test func failedVerificationCarriesTheCause() async {
        let store = ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("dnscause-\(UUID().uuidString)"))
        let rt = ProxyRuntime(store: store, makeUpstream: { _ in Scripted(.fail(NWError.tls(-9808))) }, verificationTimeout: .seconds(1), extensionBuild: "t")
        let c = DNSProxyConfiguration(displayName: "X", serverName: "x.test.example", addresses: ["192.0.2.1"], transport: .tls)
        let ack = await rt.switchResolver(try! JSONEncoder().encode(c), generation: 5)
        #expect(ack.outcome == .failedVerification && ack.cause == "TLS/QUIC security error")
        #expect(ack.detail.contains("certificate could not be verified for x.test.example"))
        #expect(!ack.detail.contains("-9808"))
    }
}

@Suite struct QUICStreamLimitTests {
    @Test func concurrentStreamsPerConnectionAreCapped() async throws {
        let s = QUICSession(alpn: "doq", addresses: ["192.0.2.1"], port: 853, serverName: "x\(UUID().uuidString.prefix(8).lowercased()).test.example")   // a fresh pacer: the registry is process-wide
        let peak = Counter()
        try await withThrowingTaskGroup(of: Void.self) { g in
            for _ in 0..<200 {
                g.addTask {
                    try await s.withStream { peak.enter(); try await Task.sleep(for: .milliseconds(5)); peak.leave() }
                }
            }
            try await g.waitForAll()
        }
        #expect(peak.max <= QUICSession.defaultMaxConcurrentStreams && peak.max > 1, "peak \(peak.max)")
    }

    @Test func aFailingStreamReleasesItsSlot() async {
        let s = QUICSession(alpn: "doq", addresses: ["192.0.2.1"], port: 853, serverName: "x\(UUID().uuidString.prefix(8).lowercased()).test.example")   // a fresh pacer: the registry is process-wide
        for _ in 0..<(QUICSession.defaultMaxConcurrentStreams * 3) { _ = try? await s.withStream { throw DNSProxyError.timeout } as Void }
        let ok: Int? = try? await s.withStream { 7 }       // would hang forever if slots leaked
        #expect(ok == 7)
    }

    @Test func networkErrorLabelsKeepTheErrnoForDiagnosis() {
        #expect(FailureCause.classify(NWError.posix(.ECANCELED)) == "network error (posix 89)")
        #expect(FailureCause.classify(NWError.posix(.ENETDOWN)) == "network unreachable")
    }

    final class Counter: @unchecked Sendable {
        private let l = NSLock(); private var cur = 0; private(set) var max = 0
        func enter() { l.withLock { cur += 1; max = Swift.max(max, cur) } }
        func leave() { l.withLock { cur -= 1 } }
    }
}

@Suite struct ExtendedErrorTests {
    func queryWithEDNS(_ name: String, dnssec: Bool = false) -> Data {
        var q = [UInt8](makeQuery(name)); q[10] = 0; q[11] = 1
        q.append(contentsOf: [0, 0, 41, 0x10, 0, 0, 0, dnssec ? 0x80 : 0, 0, 0, 0]); return Data(q)
    }
    @Test func aLocalSERVFAILToAnEDNSClientCarriesAnExtendedError() async {
        let p = DNSFilterPipeline(upstream: FailureCauseTests.Scripted(.fail(DNSProxyError.timeout)))
        let r = [UInt8](await p.resolve(queryWithEDNS("a.example.org", dnssec: true))!)
        let parsed = DNSWire.parse(r)!
        #expect(parsed.rcode == 2 && parsed.records.contains { $0.type == 41 })
        let text = String(decoding: r.suffix(from: r.count - 31), as: UTF8.self)
        #expect(String(decoding: r, as: UTF8.self).contains("DNS Resolver: resolver timeout"), "\(text)")
        // option code 15, info code 23 (Network Error) sit right before the text
        let marker = Array("DNS Resolver: resolver timeout".utf8)
        let at = r.firstIndex(of: marker[0])!
        let tail = r[(at - 6)..<at]
        #expect(Array(tail) == [0, 15, 0, UInt8(2 + marker.count), 0, 23])
        #expect(r[(at - 6 - 4)...(at - 6 - 1)].count == 4 && r[parsed.questionEnd + 8 - 1] != 0xFF)
    }
    @Test func aClientWithoutEDNSGetsAPlainSERVFAIL() async {
        let p = DNSFilterPipeline(upstream: FailureCauseTests.Scripted(.fail(DNSProxyError.timeout)))
        let r = [UInt8](await p.resolve(makeQuery("a.example.org"))!)
        #expect(DNSWire.parse(r)?.rcode == 2 && !DNSWire.parse(r)!.records.contains { $0.type == 41 })
        #expect(r[10] == 0 && r[11] == 0)
    }
    @Test func aSERVFAILFromTheResolverIsPassedThroughWithoutOurOption() async {
        let p = DNSFilterPipeline(upstream: FailureCauseTests.Scripted(.servfail))
        let r = [UInt8](await p.resolve(queryWithEDNS("a.example.org"))!)
        #expect(!String(decoding: r, as: UTF8.self).contains("DNS Resolver:"))
    }
}

@Suite struct HandshakeWordingTests {
    @Test func aQUICHandshakeThatNeverCompletesIsNotCalledAResolverTimeout() {
        #expect(FailureCause.classify(DNSProxyError.handshakeIncomplete) == "QUIC handshake not completed")
        let why = FailureCause.reason("QUIC handshake not completed", serverName: "dns.example")
        #expect(why.contains("certificate") && why.contains("dns.example") && why.contains("no query was sent"))
        #expect(LoadShedding.signal(DNSProxyError.handshakeIncomplete) == .none)
    }
}

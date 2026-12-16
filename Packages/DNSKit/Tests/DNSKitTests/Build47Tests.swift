import CryptoKit
import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore

// MARK: Fixtures

final class Toggle: @unchecked Sendable {
    private let lock = NSLock(); private var v: Bool
    init(_ v: Bool) { self.v = v }
    var value: Bool { lock.withLock { v } }
    func set(_ x: Bool) { lock.withLock { v = x } }
}
final class PipelineHolder: @unchecked Sendable {
    private let lock = NSLock(); private var _p: DNSFilterPipeline?
    var p: DNSFilterPipeline? { get { lock.withLock { _p } } set { lock.withLock { _p = newValue } } }
}
private func reply(_ d: Data?) -> (rcode: Int, last: UInt8?, ede: UInt16?) {
    guard let v = ReplyView(d) else { return (-1, nil, nil) }
    let a = v.answers.first { $0.type == 1 }
    return (v.rcode, a.map { v.bytes[$0.rdataOffset + 3] }, v.ede)
}
private func be16(_ v: Int) -> [UInt8] { [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
private func be32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
private func withARCount(_ m: [UInt8], _ delta: Int) -> [UInt8] {
    var b = m; let n = (Int(b[10]) << 8 | Int(b[11])) + delta; b[10] = UInt8(n >> 8); b[11] = UInt8(n & 0xFF); return b
}

/// Real transaction signatures, made and checked here with test-only keys (nothing is sent off the machine).
enum Signatures {
    static let keyName = dnsName("key.test")
    static let hmacSHA256 = dnsName("hmac-sha256")

    /// RFC 8945 §4.3.3: the MAC covers the message as it was before the TSIG record was added (its own ID and ARCOUNT) and the TSIG
    /// variables. The record carries that ID as its Original ID.
    static func tsig(_ m: [UInt8], key: SymmetricKey, time: UInt64 = 1_765_000_000) -> [UInt8] {
        let t48: [UInt8] = (0..<6).map { UInt8((time >> (8 * UInt64(5 - $0))) & 0xFF) }
        let vars = keyName + [0, 255] + [0, 0, 0, 0] + hmacSHA256 + t48 + be16(300) + be16(0) + be16(0)
        let mac = [UInt8](HMAC<SHA256>.authenticationCode(for: Data(m + vars), using: key))
        let rdata = hmacSHA256 + t48 + be16(300) + be16(mac.count) + mac + Array(m[0..<2]) + be16(0) + be16(0)
        return withARCount(m, 1) + keyName + [0, 250, 0, 255, 0, 0, 0, 0] + be16(rdata.count) + rdata
    }
    /// Verification as a TSIG-aware server does it: the record removed, ARCOUNT decremented, the Original ID put back.
    static func verifyTSIG(_ got: [UInt8], key: SymmetricKey) -> Bool {
        guard let p = DNSWire.parse(got), let r = p.records.last, r.type == 250 else { return false }
        let rd = Array(got[r.rdataOffset..<r.rdataOffset + r.rdataLength])
        let a = hmacSHA256.count
        let t48 = Array(rd[a..<a + 6]), fudge = Array(rd[a + 6..<a + 8])
        let macLen = Int(rd[a + 8]) << 8 | Int(rd[a + 9])
        let mac = Array(rd[a + 10..<a + 10 + macLen])
        let rest = Array(rd[(a + 10 + macLen)...])                 // Original ID, Error, Other Len, Other Data
        var m = withARCount(Array(got[0..<r.nameOffset]), -1)
        m[0] = rest[0]; m[1] = rest[1]
        let vars = Array(got[r.nameOffset..<r.nameOffset + r.nameLength]) + [0, 255] + [0, 0, 0, 0] + hmacSHA256 + t48 + fudge + Array(rest[2...])
        return HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: Data(m + vars), using: key)
    }

    /// RFC 2931 §3.1: SIG(0) signs its own RDATA (without the signature) followed by the whole request as sent, header and ID included.
    /// ECDSA P-256 with SHA-256 (algorithm 13, RFC 6605).
    static func sig0(_ m: [UInt8], key: P256.Signing.PrivateKey) throws -> [UInt8] {
        let prefix = be16(0) + [13, 0] + be32(0) + be32(1_800_000_000) + be32(1_700_000_000) + be16(4242) + keyName
        let signature = try key.signature(for: Data(prefix + m)).rawRepresentation
        return withARCount(m, 1) + [0, 0, 24, 0, 255, 0, 0, 0, 0] + be16(prefix.count + signature.count) + prefix + [UInt8](signature)
    }
    static func verifySIG0(_ got: [UInt8], key: P256.Signing.PublicKey) -> Bool {
        guard let p = DNSWire.parse(got), let r = p.records.last, r.type == 24, r.rdataLength > 64 else { return false }
        let rd = Array(got[r.rdataOffset..<r.rdataOffset + r.rdataLength])
        let m = withARCount(Array(got[0..<r.nameOffset]), -1)
        guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: Data(rd.suffix(64))) else { return false }
        return key.isValidSignature(sig, for: Data(Array(rd.dropLast(64)) + m))
    }
}

private let corpName = "wiki.corp.example"
private let publicName = "www.example.org"

// MARK: B46-01: the route is checked at the actual send, in every transport

@Suite(.serialized) struct Build47SendBoundaryTests {
    static func dotConfig() -> DNSProxyConfiguration { DNSProxyConfiguration(displayName: "F", serverName: "dot.fixture.test", addresses: ["127.0.0.1"], transport: .tls) }
    static func dohConfig() -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "F", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        c.path = "/dns-query"; c.port = 1
        return c
    }
    static func scriptedDoT(_ name: String, writes: LockedCounter, then: (@Sendable () throws -> Void)? = nil) -> DoTConnection {
        let c = DoTConnection(address: "127.0.0.1", port: 1, serverName: "dot.fixture.test")
        c.testSource = { writes.increment(); try then?(); return makeResponse(for: makeQuery(name)) }       // stands for the write and its answer
        return c
    }

    @Test func http2WithAQueryHeldAtItsPacingTurnWritesNothingOnceTheRouteIsWithdrawn() async throws {
        let f = try await H2Fixture(); f.run()
        let session = try #require(try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", anchorsForTesting: [f.certificate]))
        var policy = PacerPolicy(); policy.initialRate = 2; policy.burst = 1; policy.maxWait = .seconds(5)
        let pacer = AdaptivePacer(policy: policy)
        try await pacer.acquire()                                                   // the next turn is ~0.5 s away
        let allowed = Toggle(true), checkedAt = LockedList<ContinuousClock.Instant>()
        let permit: @Sendable () -> Bool = { checkedAt.append(.now); return allowed.value }
        let refusal = PacingRefusal(), budget = ContinuousClock.now + .seconds(5)
        let held = Task {
            try await SendPermit.$current.withValue(permit) {
                try await session.exchange(makeQuery(corpName), notAfter: budget, beforeWrite: DoHClient.beforeWrite(pacer: pacer, budget: budget, refusal: refusal))
            }
        }
        try await Task.sleep(for: .milliseconds(150))                               // the query waits for its pacing turn
        let changed = ContinuousClock.now
        allowed.set(false)
        await #expect(throws: SendPermit.Withdrawn.self) { _ = try await held.value }
        #expect(f.receivedMessages.isEmpty && f.requestArrivals.isEmpty, "nothing reached the resolver")
        #expect(checkedAt.items.count == 1 && checkedAt.items.allSatisfy { $0 > changed }, "checked once, after the pacing wait, at the write")
        #expect(refusal.error is SendPermit.Withdrawn, "recorded as 'nothing written', so the session is not blamed")
        allowed.set(true)
        let budget2 = ContinuousClock.now + .seconds(5)
        _ = try await SendPermit.$current.withValue(permit) {
            try await session.exchange(makeQuery(publicName), notAfter: budget2, beforeWrite: DoHClient.beforeWrite(pacer: pacer, budget: budget2, refusal: PacingRefusal()))
        }
        #expect(f.receivedMessages.count == 1 && session.isUsable, "the same connection carries the next permitted query")
        session.close(); await f.stop()
    }

    @Test func http11WritesNothingAndKeepsItsConnectionWhenTheRouteChangesBeforeTheSend() async throws {
        let opens = LockedCounter(), sent = LockedList<Data>(), allowed = Toggle(true)
        let client = DoHClient(config: Self.dohConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            opens.increment(); allowed.set(false)                                   // the route changes while the connection opens
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            c.testSent = { sent.append($0) }; c.testSource = { throw DNSProxyError.closed }
            return c
        }
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) { try await client.query(makeQuery(corpName)) }
        }
        let s = await client.poolStateForTesting()
        #expect(sent.items.isEmpty && opens.value == 1)
        #expect(s.inUse == 0 && s.idle == 1 && s.idleCancelled == 0, "the unused connection goes back to the pool: \(s)")
        await client.close()
    }

    @Test func http11DoesNotRetryOrReconnectOnAWithdrawnRoute() async throws {
        let opens = LockedCounter(), sent = LockedList<Data>(), allowed = Toggle(true)
        let client = DoHClient(config: Self.dohConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            opens.increment()
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            c.testSent = { sent.append($0) }
            c.testSource = { allowed.set(false); throw DNSProxyError.closed }        // the first attempt fails as the route changes
            return c
        }
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) { try await client.query(makeQuery(corpName)) }
        }
        #expect(opens.value == 1 && sent.items.count == 1, "one write before the change; no reconnect and no second write after it")
        await client.close()
    }

    @Test func dotWritesNothingAndKeepsItsConnectionWhenTheRouteChangesBeforeTheSend() async throws {
        let writes = LockedCounter(), allowed = Toggle(true)
        let client = DoTClient(config: Self.dotConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            allowed.set(false); return Self.scriptedDoT(corpName, writes: writes)
        }
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) { try await client.query(makeQuery(corpName)) }
        }
        let s = await client.poolStateForTesting()
        #expect(writes.value == 0 && s.idle == 1 && s.idleCancelled == 0, "\(s)")
        await client.close()
    }

    @Test func dotDoesNotRetryOrReconnectOnAWithdrawnRoute() async throws {
        let writes = LockedCounter(), opens = LockedCounter(), allowed = Toggle(true)
        let client = DoTClient(config: Self.dotConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            opens.increment()
            return Self.scriptedDoT(corpName, writes: writes, then: { allowed.set(false); throw DNSProxyError.closed })
        }
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) { try await client.query(makeQuery(corpName)) }
        }
        #expect(opens.value == 1 && writes.value == 1)
        await client.close()
    }

    @Test func odohWritesNothingToTheRelayWhenTheRouteChangesBeforeTheSend() async throws {
        let f = ODoHFixture(), writes = LockedCounter(), allowed = Toggle(true)
        let client = ODoHClient(config: ODoHOwnershipTests.config(), pacer: AdaptivePacer(policy: PacerPolicy()), target: f.target,
                                open: { @Sendable in
                                    allowed.set(false)
                                    let c = f.relayConnection(); let record = c.testSent
                                    c.testSent = { writes.increment(); record?($0) }
                                    return c
                                }, fetchTarget: nil)
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) { try await client.query(makeQuery(corpName)) }
        }
        let s = await client.poolStateForTesting()
        #expect(writes.value == 0 && s.idle == 1 && s.idleCancelled == 0, "\(s)")
        await client.close()
    }

    @Test func quicChecksAfterItsPacingTurnAndReleasesTheStreamSlot() async throws {
        let session = QUICSession(alpn: "doq", addresses: ["127.0.0.1"], port: 853, serverName: "q.fixture.test")
        let ran = LockedCounter()
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ false }) { try await session.withStream { ran.increment(); return 1 } }
        }
        let active = await session.streamGate.activeCount
        #expect(ran.value == 0 && active == 0, "the body never ran and the stream slot was released")
        await session.close()
    }

    final class FakeGroup: Sendable {}
    @Test func quicAttemptsDoNotRetryOrReconnectOnAWithdrawnRoute() async throws {
        let connects = LockedCounter(), allowed = Toggle(true)
        let use: @Sendable (FakeGroup) async throws -> Data = { _ in allowed.set(false); throw DNSProxyError.closed }
        await #expect(throws: SendPermit.Withdrawn.self) {
            _ = try await SendPermit.$current.withValue({ allowed.value }) {
                try await AttemptLoop.run(attempts: 3, pacer: AdaptivePacer(policy: PacerPolicy()), telemetry: TransportTelemetry(),
                                          connect: { connects.increment(); return FakeGroup() }, use: use, discard: { _, _ in })
            }
        }
        #expect(connects.value == 1)
    }

    final class Withdrawing: DNSUpstream {
        func query(_ message: Data) async throws -> Data { throw SendPermit.Withdrawn() }
        func close() async {}
    }
    @Test func aFallbackChainNeitherBlamesThePrimaryNorAsksTheNextResolver() async {
        let next = HeldUpstream(2, hold: false)
        let chain = FallbackUpstream(primary: Withdrawing(), secondary: next)
        await #expect(throws: SendPermit.Withdrawn.self) { _ = try await chain.query(makeQuery(corpName)) }
        let onFallback = await chain.servingFromFallback()
        #expect(next.asked.isEmpty && !onFallback)
    }

    @Test func outsideAPipelineExchangeNothingIsChecked() async throws {
        let writes = LockedCounter()
        let client = DoTClient(config: Self.dotConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in Self.scriptedDoT(publicName, writes: writes) }
        _ = try await client.query(makeQuery(publicName))                         // verification and downloads carry no permit
        #expect(writes.value == 1)
        await client.close()
    }
}

/// The pipeline and a real transport loop together: a query held inside the public resolver's transport when its name becomes
/// forwarded is never written there, the connection is kept, and nothing is remembered as the resolver's failure.
@Suite(.serialized) struct Build47PipelineSendTests {
    @Test func aQueryInsideThePublicTransportWhenItsNameBecomesForwardedIsNeverWritten() async {
        let writes = LockedCounter(), holder = PipelineHolder()
        let corp = HeldUpstream(2, hold: false)
        let dot = DoTClient(config: Build47SendBoundaryTests.dotConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            holder.p?.setForwarders([("corp.example", corp, "Corp DoH")])          // the route changes after admission, before the send
            return Build47SendBoundaryTests.scriptedDoT(corpName, writes: writes)
        }
        let p = DNSFilterPipeline(upstream: dot); holder.p = p
        #expect(reply(await p.resolve(makeQuery(corpName))).rcode == 2)
        #expect(writes.value == 0, "the public resolver was never sent the now-private name")
        #expect(p.stats().failedBy[FailureCause.routingChanged] == 1)
        let s = await dot.poolStateForTesting()
        #expect(s.idle == 1 && s.idleCancelled == 0, "the connection is kept: \(s)")
        let next = reply(await p.resolve(makeQuery(corpName)))
        #expect(next.rcode == 0 && next.last == 2 && corp.asked.count == 1 && writes.value == 0, "the next query takes the new route at once")
        await dot.close()
    }

    @Test func anUnaffectedNameInsideTheTransportIsStillSent() async {
        let writes = LockedCounter(), holder = PipelineHolder()
        let dot = DoTClient(config: Build47SendBoundaryTests.dotConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            holder.p?.setForwarders([("corp.example", HeldUpstream(2, hold: false), "Corp DoH")])
            return Build47SendBoundaryTests.scriptedDoT(publicName, writes: writes)
        }
        let p = DNSFilterPipeline(upstream: dot); holder.p = p
        #expect(reply(await p.resolve(makeQuery(publicName))).rcode == 0 && writes.value == 1)
        await dot.close()
    }
}

// MARK: B46-02: authenticated and transaction-specific requests

@Suite(.serialized) struct Build47SignedRequestTests {
    @Test func aTSIGSignedQueryCrossesARealHTTP2ConnectionWithIDZeroAndStillVerifies() async throws {
        let f = try await H2Fixture(); f.run()
        let session = try #require(try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", anchorsForTesting: [f.certificate]))
        let key = SymmetricKey(size: .bits256)
        let q = Signatures.tsig([UInt8](stabQuery("signed.example.org", id: 0x5A5A, opt: (version: 0, doBit: false, payload: 1232, options: []))), key: key)
        #expect(Signatures.verifyTSIG(q, key: key), "the fixture's own signature is valid")
        let r = try await session.exchange(Data(q))
        let got = try #require(f.receivedMessages.first.map { [UInt8]($0) })
        #expect(got[0] == 0 && got[1] == 0, "RFC 8484 §4.1: ID 0 on the wire")
        #expect(Array(got[2...]) == Array(q[2...]), "everything after the ID is unchanged")
        #expect(Signatures.verifyTSIG(got, key: key), "RFC 8945: a TSIG-aware server verifies it with the Original ID")
        var tampered = got; tampered[20] ^= 0x01
        #expect(!Signatures.verifyTSIG(tampered, key: key), "the check is real: any other change fails")
        #expect(r[r.startIndex] == 0x5A && r[r.startIndex + 1] == 0x5A, "the client's ID is restored on the answer")
        session.close(); await f.stop()
    }

    @Test func aSIG0SignedQueryCrossesARealHTTP2ConnectionByteForByte() async throws {
        let f = try await H2Fixture(); f.run()
        let session = try #require(try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", anchorsForTesting: [f.certificate]))
        let key = P256.Signing.PrivateKey()
        let q = try Signatures.sig0([UInt8](stabQuery("signed.example.org", id: 0x5A5A)), key: key)
        let r = try await session.exchange(Data(q))
        let got = try #require(f.receivedMessages.first.map { [UInt8]($0) })
        #expect(got == q, "a SIG(0) signature covers the ID, so the message keeps it")
        #expect(Signatures.verifySIG0(got, key: key.publicKey))
        var zeroed = q; zeroed[0] = 0; zeroed[1] = 0
        #expect(!Signatures.verifySIG0(zeroed, key: key.publicKey), "what was sent before Build 47 (ID zeroed) does not verify")
        #expect(r[r.startIndex] == 0x5A && r[r.startIndex + 1] == 0x5A)
        session.close(); await f.stop()
    }

    @Test func http11CarriesASIG0SignedQueryUnchanged() async throws {
        let key = P256.Signing.PrivateKey()
        let q = try Signatures.sig0([UInt8](stabQuery("signed.example.org", id: 0x5A5A)), key: key)
        let sent = LockedList<Data>()
        let answer = makeResponse(for: Data(q))
        let client = DoHClient(config: Build47SendBoundaryTests.dohConfig(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            c.testSent = { sent.append($0) }
            c.testSource = { Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: \(answer.count)\r\n\r\n".utf8) + answer }
            return c
        }
        _ = try await client.query(Data(q))
        let body = try #require(sent.items.first.flatMap { ODoHFixture.body(of: $0) })
        #expect(body == q && Signatures.verifySIG0(body, key: key.publicKey))
        await client.close()
    }

    /// Stands for DNS over QUIC at the pipeline (RFC 9250 §4.2.1: ID 0 on the wire).
    final class ZeroIDUpstream: DNSUpstream {
        let inner = HeldUpstream(1, hold: false)
        var zeroesMessageID: Bool { true }
        func query(_ message: Data) async throws -> Data { try await inner.query(message) }
        func close() async {}
    }
    @Test func overQUICASIG0QueryWithANonZeroIDIsRefusedVisiblyAndNeverSent() async throws {
        let up = ZeroIDUpstream(), p = DNSFilterPipeline(upstream: up)
        let key = P256.Signing.PrivateKey(), hmac = SymmetricKey(size: .bits256)
        let edns = (version: UInt8(0), doBit: false, payload: UInt16(1232), options: [(UInt16, [UInt8])]())
        let refused = reply(await p.resolve(Data(try Signatures.sig0([UInt8](stabQuery("s.example.org", id: 7, opt: edns)), key: key))))
        #expect(refused.rcode == 5 && refused.ede == 21 && up.inner.asked.isEmpty, "REFUSED with EDE 21 (Not Supported); nothing sent")
        let noEDNS = reply(await p.resolve(Data(try Signatures.sig0([UInt8](stabQuery("s.example.org", id: 7)), key: key))))
        #expect(noEDNS.rcode == 5 && up.inner.asked.isEmpty, "without EDNS there is no room for EDE; still REFUSED")
        #expect(reply(await p.resolve(Data(try Signatures.sig0([UInt8](stabQuery("s.example.org", id: 0)), key: key)))).rcode == 0, "ID 0 needs no change")
        #expect(reply(await p.resolve(Data(Signatures.tsig([UInt8](stabQuery("t.example.org", id: 7)), key: hmac)))).rcode == 0, "TSIG carries its Original ID")
        #expect(up.inner.asked.count == 2)
        let plain = DNSFilterPipeline(upstream: HeldUpstream(1, hold: false))
        #expect(reply(await plain.resolve(Data(try Signatures.sig0([UInt8](stabQuery("s.example.org", id: 7)), key: key)))).rcode == 0, "other transports keep the ID")
    }

    @Test func eachTransportDeclaresItsIDRule() {
        func cfg(_ t: DNSTransport) -> DNSProxyConfiguration { DNSProxyConfiguration(displayName: "T", serverName: "t.fixture.test", addresses: ["192.0.2.1"], transport: t) }
        #expect(DoQClient(config: cfg(.doq)).zeroesMessageID)
        #expect(!DoTClient(config: cfg(.tls)).zeroesMessageID && !DoHClient(config: cfg(.https)).zeroesMessageID && !DoH3Client(config: cfg(.doh3)).zeroesMessageID)
        #expect(UpstreamFactory.chain([DoTClient(config: cfg(.tls)), DoQClient(config: cfg(.doq))]).zeroesMessageID, "a chain that may reach DoQ is treated as DoQ")
    }

    @Test func signedAndOrdinaryFailuresAreRememberedSeparately() async throws {
        let hmac = SymmetricKey(size: .bits256)
        let ordinary = stabQuery("f.example.org"), signed = Data(Signatures.tsig([UInt8](stabQuery("f.example.org")), key: hmac))
        let up = HeldUpstream(1, hold: false, fails: true), p = DNSFilterPipeline(upstream: up)
        _ = await p.resolve(ordinary)
        _ = await p.resolve(signed)
        #expect(up.asked.count == 2, "a signed query is not refused because an ordinary one just failed")
        _ = await p.resolve(signed)
        #expect(up.asked.count == 3, "nor is a signed query's failure remembered for it")
        _ = await p.resolve(ordinary)
        #expect(up.asked.count == 3, "the ordinary failure is still remembered (RFC 9520)")

        let up2 = HeldUpstream(1, hold: false, fails: true), p2 = DNSFilterPipeline(upstream: up2)
        _ = await p2.resolve(signed)
        _ = await p2.resolve(ordinary)
        #expect(up2.asked.count == 2, "an ordinary query is not refused because a signed one failed")
    }
}

import CryptoKit
import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Build-30 follow-up gate 4: one ownership rule for every pooled connection, on every protocol.
@Suite struct ConnectionPoolTests {
    final class Fake: PooledConnection, @unchecked Sendable {
        var lastUsed = Date()
        var reusable = true
        var openedAt = ContinuousClock.now
        private(set) var isCancelled = false
        func cancel() { isCancelled = true }
    }
    @Test func nothingCancelledOrUnusableIsEverKept() {
        var pool = ConnectionPool<Fake>(capacity: 2, maxAge: 6)
        let a = Fake(), b = Fake(), c = Fake(), dead = Fake(), odd = Fake()
        pool.giveBack(a); pool.giveBack(b); pool.giveBack(c)
        #expect(pool.count == 2 && c.isCancelled, "over the cap: the extra one is cancelled, not dropped open")
        dead.cancel(); odd.reusable = false
        var fresh = ConnectionPool<Fake>(capacity: 4, maxAge: 6)
        fresh.giveBack(dead); fresh.giveBack(odd)
        #expect(fresh.count == 0 && odd.isCancelled, "a cancelled or out-of-step socket is never pooled")
    }
    @Test func aClosedPoolIsTerminal() {
        var pool = ConnectionPool<Fake>(capacity: 4, maxAge: 6)
        let a = Fake(), late = Fake()
        pool.giveBack(a)
        pool.close()
        #expect(a.isCancelled && pool.count == 0)
        pool.giveBack(late)
        #expect(late.isCancelled && pool.count == 0 && pool.take() == nil, "returned after close: cancelled, never pooled")
    }
    @Test func staleConnectionsAreCancelledNotReused() {
        var pool = ConnectionPool<Fake>(capacity: 4, maxAge: 6)
        let old = Fake(); pool.giveBack(old, now: Date().addingTimeInterval(-60))
        #expect(pool.take() == nil && old.isCancelled)
    }
}

@Suite(.serialized) struct DoTOwnershipTests {
    static func config() -> DNSProxyConfiguration { DNSProxyConfiguration(displayName: "F", serverName: "dot.fixture.test", addresses: ["127.0.0.1"], transport: .tls) }
    static func scripted(_ made: LockedCounter? = nil, fail: Bool = false) -> DoTConnection {
        made?.increment()
        let c = DoTConnection(address: "127.0.0.1", port: 1, serverName: "dot.fixture.test")
        c.testSource = { if fail { throw DNSProxyError.closed }; return makeResponse(for: makeQuery("pace.example.org")) }
        return c
    }

    @Test func aRefusedPacingWaitReturnsTheSocketOnceAndNeverCancelsIt() async throws {
        var policy = PacerPolicy(); policy.initialRate = 0.01; policy.burst = 1; policy.maxWait = .milliseconds(1)
        let made = LockedCounter()
        let client = DoTClient(config: Self.config(), pacer: AdaptivePacer(policy: policy)) { @Sendable in Self.scripted(made) }
        _ = try await client.query(makeQuery("pace.example.org"))
        var s = await client.poolStateForTesting()
        #expect(s.inUse == 0 && s.idle == 1 && s.idleCancelled == 0, "after an answer: \(s)")
        for _ in 0..<5 {
            await #expect(throws: DNSProxyError.overloaded) { _ = try await client.query(makeQuery("pace.example.org")) }
            s = await client.poolStateForTesting()
            #expect(s.inUse == 0 && s.idle == 1 && s.idleCancelled == 0, "a refused pacing wait must hand the socket back untouched: \(s)")
        }
        #expect(made.value == 1, "the pooled socket was reused, not replaced")
        await client.close()
    }

    @Test func closeWhileAConnectionIsOpeningLeavesNothingOpen() async throws {
        let gate = LockedList<CheckedContinuation<Void, Never>>()
        let made = LockedList<DoTConnection>()
        let client = DoTClient(config: Self.config(), pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            await withCheckedContinuation { gate.append($0) }
            let c = Self.scripted(); made.append(c); return c
        }
        let q = Task { try await client.query(makeQuery("a.example.org")) }
        for _ in 0..<200 where gate.items.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        #expect(gate.items.count == 1, "the open is pending")
        await client.close()
        gate.items.forEach { $0.resume() }
        await #expect(throws: CancellationError.self) { _ = try await q.value }
        #expect(made.items.allSatisfy { $0.isCancelled }, "a socket that finished opening after close() is cancelled")
        let s = await client.poolStateForTesting()
        #expect(s.idle == 0)
    }
}

@Suite(.serialized) struct DoHOwnershipTests {
    @Test func closeWhileAConnectionIsOpeningLeavesNothingOpen() async throws {
        let gate = LockedList<CheckedContinuation<Void, Never>>()
        let made = LockedList<DoHConnection>()
        var cfg = DNSProxyConfiguration(displayName: "F", serverName: "dns.fixture.test", addresses: ["127.0.0.1"], transport: .https)
        cfg.path = "/dns-query"; cfg.port = 1
        let client = DoHClient(config: cfg, pacer: AdaptivePacer(policy: PacerPolicy())) { @Sendable in
            await withCheckedContinuation { gate.append($0) }
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "dns.fixture.test", path: "/dns-query")
            made.append(c); return c
        }
        let q = Task { try await client.query(makeQuery("a.example.org")) }
        for _ in 0..<200 where gate.items.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        await client.close()
        gate.items.forEach { $0.resume() }
        await #expect(throws: CancellationError.self) { _ = try await q.value }
        #expect(made.items.allSatisfy { $0.wasCancelled })
        let s = await client.poolStateForTesting()
        #expect(s.idle == 0 && s.inUse == 0, "\(s)")
    }
}

/// A scripted ODoH target and relay: decrypts what the client sent and answers like RFC 9230 §8.
final class ODoHFixture: @unchecked Sendable {
    let key = Curve25519.KeyAgreement.PrivateKey()
    let keyID = (0..<32).map { UInt8($0) }
    var target: ODoHClient.TargetConfig { .init(publicKey: key.publicKey, keyID: keyID, fetched: Date()) }
    private let lock = NSLock()
    private(set) var corrupt = false
    func setCorrupt(_ v: Bool) { lock.withLock { corrupt = v } }
    var isCorrupt: Bool { lock.withLock { corrupt } }

    /// The HTTP body of a request the client "sent" (after the header block).
    static func body(of sent: Data) -> [UInt8]? {
        guard let r = sent.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        return [UInt8](sent[r.upperBound...])
    }
    func answer(forBody body: [UInt8]) throws -> Data {
        let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
        let encLen = Int(body[35]) << 8 | Int(body[36])
        let encrypted = Array(body[37..<37 + encLen])
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: Data("odoh query".utf8), encapsulatedKey: Data(encrypted[0..<32]))
        let plain = [UInt8](try recipient.open(Data(encrypted[32...]), authenticating: Data([0x01, 0, 32] + keyID)))
        let n = Int(plain[0]) << 8 | Int(plain[1])
        let query = Data(plain[2..<2 + n])
        let answerMsg = [UInt8](makeResponse(for: query))
        let respNonce = (0..<16).map { UInt8($0 + 100) }
        let secret = try recipient.exportSecret(context: Data("odoh response".utf8), outputByteCount: 16)
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: secret, salt: Data(plain + [0, 16] + respNonce))
        let k = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh key".utf8), outputByteCount: 16)
        let nonce = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh nonce".utf8), outputByteCount: 12).withUnsafeBytes { Array($0) }
        let rplain: [UInt8] = [UInt8(answerMsg.count >> 8), UInt8(answerMsg.count & 0xff)] + answerMsg + [0, 4, 0, 0, 0, 0]
        let sealed = try AES.GCM.seal(Data(rplain), using: k, nonce: AES.GCM.Nonce(data: nonce), authenticating: Data([0x02, 0, 16] + respNonce))
        var ct = [UInt8](sealed.ciphertext) + [UInt8](sealed.tag)
        if isCorrupt { ct[ct.count - 1] ^= 0x55 }
        let wire: [UInt8] = [0x02, 0, 16] + respNonce + [UInt8(ct.count >> 8), UInt8(ct.count & 0xff)] + ct
        return Data("HTTP/1.1 200 OK\r\nContent-Type: application/oblivious-dns-message\r\nContent-Length: \(wire.count)\r\n\r\n".utf8) + Data(wire)
    }
    func relayConnection() -> DoHConnection {
        let c = DoHConnection(address: "127.0.0.1", port: 443, serverName: "relay.fixture.test", path: "/proxy")
        let sent = LockedList<Data>()                      // each connection answers only what it was sent
        c.testSent = { sent.append($0) }
        c.testSource = { [self] in
            guard let last = sent.items.last, let body = Self.body(of: last) else { throw DNSProxyError.badResponse }
            return try answer(forBody: body)
        }
        return c
    }
}

@Suite(.serialized) struct ODoHOwnershipTests {
    static func config() -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "O", serverName: "target.fixture.test", addresses: ["192.0.2.1"], transport: .odoh)
        c.relay = "https://relay.fixture.test/proxy"; c.relayAddresses = ["192.0.2.9"]; c.path = "/dns-query"
        return c
    }
    func client(_ f: ODoHFixture, made: LockedList<DoHConnection>, fetch: (@Sendable () async throws -> ODoHClient.TargetConfig)? = nil, withTarget: Bool = true) -> ODoHClient {
        ODoHClient(config: Self.config(), pacer: AdaptivePacer(policy: PacerPolicy()), target: withTarget ? f.target : nil,
                   open: { @Sendable in let c = f.relayConnection(); made.append(c); return c }, fetchTarget: fetch)
    }

    @Test func aReplyThatDoesNotAuthenticateNeverLeavesItsSocketInThePool() async throws {
        let f = ODoHFixture(); let made = LockedList<DoHConnection>()
        let c = client(f, made: made, fetch: { @Sendable in f.target })
        _ = try await c.query(makeQuery("a.example.org"))
        var s = await c.poolStateForTesting()
        #expect(s.idle == 1 && s.idleCancelled == 0, "an authenticated answer returns the socket for reuse")
        f.setCorrupt(true)
        await #expect(throws: (any Error).self) { _ = try await c.query(makeQuery("b.example.org")) }
        s = await c.poolStateForTesting()
        #expect(s.idleCancelled == 0, "a cancelled socket must never sit in the pool: \(s)")
        #expect(made.items.filter { !$0.wasCancelled }.count <= 1)
        await c.close()
        #expect(made.items.allSatisfy { $0.wasCancelled }, "close() ends every relay socket")
    }

    @Test func aClosedClientNeverOpensOrPoolsAgain() async throws {
        let f = ODoHFixture(); let made = LockedList<DoHConnection>()
        let c = client(f, made: made)
        await c.close()
        await #expect(throws: CancellationError.self) { _ = try await c.query(makeQuery("a.example.org")) }
        #expect(made.items.isEmpty)
    }

    @Test func concurrentQueriesShareOneTargetConfigurationFetch() async throws {
        let f = ODoHFixture(); let made = LockedList<DoHConnection>(); let fetches = LockedCounter()
        let c = client(f, made: made, fetch: { @Sendable in
            fetches.increment(); try await Task.sleep(for: .milliseconds(150)); return f.target
        }, withTarget: false)
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<12 { g.addTask { _ = try? await c.query(makeQuery("c\(i).example.org")) } }
        }
        #expect(fetches.value == 1, "twelve queries started with no target key: \(fetches.value) fetches")
        await c.close()
    }
}

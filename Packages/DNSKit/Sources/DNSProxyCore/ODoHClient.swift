import CryptoKit
import DNSCore
import Foundation

/// Oblivious DoH (RFC 9230): queries are HPKE-encrypted for the target and carried through a relay, so the relay sees who
/// asks but not what, and the target sees what but not who. Suite: DHKEM(X25519,HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM.
public actor ODoHClient: DNSUpstream {
    public enum Failure: Error, Equatable, Sendable { case noSupportedConfig, badConfig, badMessage, decryptionFailed }

    struct TargetConfig: Equatable {
        var publicKey: Curve25519.KeyAgreement.PublicKey
        var keyID: [UInt8]
        var fetched: Date
        static func == (a: TargetConfig, b: TargetConfig) -> Bool { a.keyID == b.keyID }
    }

    private let config: DNSProxyConfiguration
    private let relayHost: String, relayPath: String, relayPort: UInt16
    private var target: TargetConfig?
    private var pool = ConnectionPool<DoHConnection>(capacity: ODoHClient.maxIdle, maxAge: ODoHClient.maxIdleAge)
    /// Relay connections lent to a query right now (D36-08): cancelled when the network path changes.
    private var inUse: [ObjectIdentifier: DoHConnection] = [:]
    private var targetFetch: Task<TargetConfig, Error>?
    private var fetchOverride: (@Sendable () async throws -> TargetConfig)?
    private var openOverride: (@Sendable () async throws -> DoHConnection)?
    /// Relay connections are kept only briefly; a resolver or relay closes idle ones soon after.
    private static let maxIdleAge: TimeInterval = 6
    /// P3-03: order of the relay's addresses (families interleaved by what the path routes; the last winner of this path first).
    let planner: AddressPlanner
    /// P3-08: how long a relay connection attempt may take on this route, inside the lookup's deadline.
    let connectLimit = ConnectLimit()
    private static let maxIdle = 4
    private static let configTTL: TimeInterval = 3600
    private static let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)

    public init(config: DNSProxyConfiguration) { self.init(config: config, pacer: nil, target: nil, open: nil) }

    /// Test seams: a private pacer, a scripted relay connection and a known target key.
    init(config: DNSProxyConfiguration, pacer injected: AdaptivePacer?, target: TargetConfig?, open: (@Sendable () async throws -> DoHConnection)?,
         fetchTarget: (@Sendable () async throws -> TargetConfig)? = nil) {
        self.target = target; self.openOverride = open; self.fetchOverride = fetchTarget
        self.config = config
        planner = AddressPlanner(config.relayAddresses)
        let u = URL(string: config.relay)
        relayHost = u?.host ?? ""
        relayPort = UInt16(exactly: u?.port ?? 443) ?? 443        // validated to 443 or absent; never a trap on an odd value
        // The request line is written by hand, so the path keeps its percent-encoding: a decoded %0D%0A would split the request.
        var p = u.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.percentEncodedPath } ?? "/"
        if p.isEmpty { p = "/" }
        relayPath = p
        pacer = injected ?? PacerRegistry.shared.pacer(transport: "odoh", serverName: config.relayAddresses.isEmpty ? config.serverName : relayHost, port: relayPort)
    }

    /// Connections to the relay in use at once (bounded, like the other transports); the pacer adapts to a relay that sheds load.
    private let gate = AsyncGate(limit: 8, maxWaiting: 1024)
    let pacer: AdaptivePacer
    let telemetry = TransportTelemetry()
    public func transportSnapshot() async -> TransportTelemetry.Snapshot? {
        var s = telemetry.snapshot(pacer: await pacer.snapshot()); s.lastConnection = planner.lastAttempts; return s
    }

    /// Terminal: nothing is pooled, opened or fetched afterwards, and a configuration fetch still running is abandoned.
    public func close() { pool.close(); target = nil; targetFetch?.cancel(); targetFetch = nil }

    /// D36-08: relay connections opened on the old route are not reused.
    public func networkPathChanged() async {      // async: it must be the protocol's witness, not the default no-op
        pool.retireAll(); planner.forget(); connectLimit.forget()
        for c in inUse.values { c.cancel() }
        inUse.removeAll()
    }

    private var activePacer: AdaptivePacer { pacer }
    func routeRetiredForTesting() -> Bool { pool.retiredBefore != nil }
    func poolStateForTesting() -> (idle: Int, idleCancelled: Int) { (pool.count, pool.idleConnections.filter(\.wasCancelled).count) }

    public func query(_ message: Data) async throws -> Data {
        if pool.isClosed { throw CancellationError() }
        guard !relayHost.isEmpty, !config.relayAddresses.isEmpty, !config.addresses.isEmpty else { throw DNSProxyError.noAddresses }
        var last: Error = DNSProxyError.noAddresses
        let budget = ContinuousClock.now + activePacer.maxWait     // D36-05: one pre-send budget for the slot and the first pacing turn
        try await gate.admit(by: budget)
        defer { Task { await gate.leave() } }
        var failures = 0
        for attempt in 0..<2 {
            if pool.isClosed { throw CancellationError() }
            if attempt > 0 { try SendPermit.check() }     // B46-01: no retry or reconnect on a route the query no longer has
            do {
                let t = try await currentTarget(forceRefresh: attempt > 0)
                let r = try await exchange(message, target: t, notAfter: attempt == 0 ? budget : nil)      // paces at the actual send, once the relay connection is in hand
                await activePacer.noteReply(r, query: message); telemetry.answered(afterFailures: failures)
                return r
            } catch {
                if error is CancellationError || error is SendPermit.Withdrawn { throw error }
                if (error as? DNSProxyError) == .overloaded { if failures > 0 { break }; throw error }    // shed before the send: not a failed attempt
                last = error; failures += 1; telemetry.attemptFailed()
                switch LoadShedding.signal(error) {
                case .none: break
                case .closedByPeer: await activePacer.noteOverload()
                case .rateLimited(let r): await activePacer.noteOverload(retryAfter: r)
                }
                target = nil   // a rotated key or a stale config: fetch again once
            }
        }
        telemetry.failedFinally()
        throw last
    }

    private func exchange(_ message: Data, target t: TargetConfig, notAfter: ContinuousClock.Instant? = nil) async throws -> Data {
        let (body, context) = try Self.encryptQuery([UInt8](message), target: t)
        let path = relayPath + (relayPath.contains("?") ? "&" : "?") + "targethost=\(config.serverName)&targetpath=\(Self.pathEscape(config.path))"
        let conn: DoHConnection
        if let c = pool.take() { conn = c } else {
            conn = try await openRelay()
            if pool.isClosed { conn.cancel(); throw CancellationError() }      // closed while connecting: never used, never pooled
            if pool.isRetired(conn) { conn.cancel(); throw DNSProxyError.routeChanged }    // opened across a path change (D36-08)
        }
        // Paced at the actual send. A refused or cancelled wait hands the untouched connection back; it is not a failed exchange.
        do { try await activePacer.acquire(notAfter: notAfter) } catch { pool.giveBack(conn); throw error }
        let reply: Data
        inUse[ObjectIdentifier(conn)] = conn
        do {
            reply = try await withTimeout(.seconds(6)) {
                try await conn.request(method: "POST", path: path, contentType: "application/oblivious-dns-message", body: Data(body))
            }
            inUse[ObjectIdentifier(conn)] = nil
        } catch {
            inUse[ObjectIdentifier(conn)] = nil
            // B47-01: withdrawn at the write (the route check inside the relay request): nothing was written, the connection is
            // untouched and goes back to the pool.
            if error is SendPermit.Withdrawn { pool.giveBack(conn); throw error }
            conn.cancel()
            if pool.isRetired(conn), !(error is CancellationError) { throw DNSProxyError.routeChanged }   // cancelled on purpose (D36-08)
            throw error
        }
        // The reply is authenticated and checked BEFORE the connection may be reused: a relay that returned something that does
        // not decrypt has a connection we do not trust, and it must never sit in the pool.
        do {
            let dns = try Self.decryptResponse([UInt8](reply), context: context)
            guard dns.count >= 12, dns[0] == message[message.startIndex], dns[1] == message[message.startIndex + 1] else { throw Failure.badMessage }
            pool.giveBack(conn)        // honours `reusable` (unread bytes, Connection: close), the cap and a closed client
            return Data(dns)
        } catch { conn.cancel(); throw error }
    }

    private func openRelay() async throws -> DoHConnection {
        if let openOverride { return try await openOverride() }
        if pool.isClosed { throw CancellationError() }
        let port = relayPort, host = relayHost, path = relayPath, limiter = connectLimit, limit = connectLimit.limit()
        return try await planner.race(attempt: { a in
            let c = DoHConnection(address: a.address, port: port, serverName: host, path: path, connectTimeout: limit)
            do {
                try await withTaskCancellationHandler { try await limiter.run(limit) { try await c.start() } } onCancel: { c.cancel() }
                return c
            } catch { c.cancel(); throw error }
        }, discard: { $0.cancel() }).value
    }

    // MARK: Target configuration

    /// One configuration fetch at a time: concurrent queries (and the retry of each) join the fetch already running instead of each
    /// opening its own connection to the target.
    private func currentTarget(forceRefresh: Bool) async throws -> TargetConfig {
        if !forceRefresh, let t = target, Date().timeIntervalSince(t.fetched) < Self.configTTL { return t }
        if let running = targetFetch { return try await running.value }
        let override = fetchOverride
        // The configuration fetch carries no query name and is shared by every query waiting for it, so it runs without the route
        // permit of whichever query happened to start it: one withdrawn query must not fail the fetch for all the others (B47-01).
        let task = Task { [config] in
            try await SendPermit.$current.withValue(nil) {
                if let override { return try await override() }
                return try await Self.fetchTarget(config: config)
            }
        }
        targetFetch = task
        do {
            let t = try await task.value
            targetFetch = nil
            if pool.isClosed { throw CancellationError() }
            target = t
            return t
        } catch { targetFetch = nil; throw error }
    }

    private static func fetchTarget(config: DNSProxyConfiguration) async throws -> TargetConfig {
        var last: Error = DNSProxyError.noAddresses
        for addr in config.addresses {
            try Task.checkCancellation()
            let c = DoHConnection(address: addr, port: config.port, serverName: config.serverName, path: "/")
            do {
                try await withTimeout(.seconds(4)) { try await c.start() }
                // The configuration blob is checked by its own parser; some targets (Cloudflare) send it with no Content-Type at all.
                let data = try await withTimeout(.seconds(5)) { try await c.request(method: "GET", path: "/.well-known/odohconfigs", contentType: "application/octet-stream", body: nil, checkReplyType: false) }
                c.cancel()
                return try Self.parseConfigs([UInt8](data))
            } catch { c.cancel(); if error is CancellationError { throw error }; last = error }
        }
        throw last
    }

    /// Picks the first supported config (X25519 / HKDF-SHA256 / AES-128-GCM) from an `ObliviousDoHConfigs` vector.
    static func parseConfigs(_ b: [UInt8], now: Date = Date()) throws -> TargetConfig {
        guard b.count >= 2 else { throw Failure.badConfig }
        let total = Int(b[0]) << 8 | Int(b[1])
        guard total + 2 <= b.count else { throw Failure.badConfig }
        var i = 2
        while i + 4 <= 2 + total {
            let version = Int(b[i]) << 8 | Int(b[i + 1]); let len = Int(b[i + 2]) << 8 | Int(b[i + 3]); i += 4
            guard i + len <= 2 + total else { throw Failure.badConfig }
            let contents = Array(b[i..<i + len]); i += len
            guard version == 1, contents.count >= 8 else { continue }
            let kem = Int(contents[0]) << 8 | Int(contents[1]), kdf = Int(contents[2]) << 8 | Int(contents[3]), aead = Int(contents[4]) << 8 | Int(contents[5])
            let pkLen = Int(contents[6]) << 8 | Int(contents[7])
            guard kem == 0x0020, kdf == 0x0001, aead == 0x0001, pkLen == 32, contents.count == 8 + pkLen else { continue }
            guard let pk = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(contents[8...])) else { continue }
            // key_id = Expand(Extract("", config), "odoh key id", Nh)
            let prk = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: contents), salt: Data())
            let id = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh key id".utf8), outputByteCount: 32)
            return TargetConfig(publicKey: pk, keyID: id.withUnsafeBytes { Array($0) }, fetched: now)
        }
        throw Failure.noSupportedConfig
    }

    // MARK: Message encryption (RFC 9230 §6–7)

    struct QueryContext {
        var sender: HPKE.Sender
        var plaintext: [UInt8]
    }

    static func encryptQuery(_ dns: [UInt8], target t: TargetConfig, padTo block: Int = 128) throws -> (body: [UInt8], context: QueryContext) {
        guard dns.count >= 1, dns.count <= 60_000 else   // leaves room for padding, the HPKE tag and the 16-bit length fields
         { throw Failure.badMessage }
        var plain: [UInt8] = [UInt8(dns.count >> 8), UInt8(dns.count & 0xff)] + dns
        let pad = (block - (plain.count + 2) % block) % block
        plain += [UInt8(pad >> 8), UInt8(pad & 0xff)] + [UInt8](repeating: 0, count: pad)
        var sender = try HPKE.Sender(recipientKey: t.publicKey, ciphersuite: suite, info: Data("odoh query".utf8))
        let aad: [UInt8] = [0x01, UInt8(t.keyID.count >> 8), UInt8(t.keyID.count & 0xff)] + t.keyID
        let ct = try sender.seal(Data(plain), authenticating: Data(aad))
        let encrypted = [UInt8](sender.encapsulatedKey) + [UInt8](ct)
        guard encrypted.count <= 65_535 else { throw Failure.badMessage }
        let body: [UInt8] = [0x01, UInt8(t.keyID.count >> 8), UInt8(t.keyID.count & 0xff)] + t.keyID
            + [UInt8(encrypted.count >> 8), UInt8(encrypted.count & 0xff)] + encrypted
        return (body, QueryContext(sender: sender, plaintext: plain))
    }

    static func decryptResponse(_ msg: [UInt8], context: QueryContext) throws -> [UInt8] {
        guard msg.count >= 5, msg[0] == 0x02 else { throw Failure.badMessage }
        let nonceLen = Int(msg[1]) << 8 | Int(msg[2])
        guard nonceLen == 16, msg.count >= 3 + nonceLen + 2 else { throw Failure.badMessage }
        let respNonce = Array(msg[3..<3 + nonceLen])
        let ctLen = Int(msg[3 + nonceLen]) << 8 | Int(msg[4 + nonceLen])
        guard msg.count == 5 + nonceLen + ctLen, ctLen >= 16 else { throw Failure.badMessage }
        let ct = Array(msg[(5 + nonceLen)...])
        let secret = try context.sender.exportSecret(context: Data("odoh response".utf8), outputByteCount: 16)
        let salt = context.plaintext + [UInt8(nonceLen >> 8), UInt8(nonceLen & 0xff)] + respNonce
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: secret, salt: Data(salt))
        let key = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh key".utf8), outputByteCount: 16)
        let nonceBytes = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh nonce".utf8), outputByteCount: 12).withUnsafeBytes { Array($0) }
        let aad = Data([0x02, UInt8(nonceLen >> 8), UInt8(nonceLen & 0xff)] + respNonce)
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonceBytes), ciphertext: Data(ct.dropLast(16)), tag: Data(ct.suffix(16)))
            let plain = [UInt8](try AES.GCM.open(box, using: key, authenticating: aad))
            guard plain.count >= 2 else { throw Failure.badMessage }
            let n = Int(plain[0]) << 8 | Int(plain[1])
            guard n >= 12, 2 + n + 2 <= plain.count else { throw Failure.badMessage }
            let padLen = Int(plain[2 + n]) << 8 | Int(plain[3 + n])
            guard 4 + n + padLen == plain.count, plain[(4 + n)...].allSatisfy({ $0 == 0 }) else { throw Failure.badMessage }
            return Array(plain[2..<2 + n])
        } catch let e as Failure { throw e } catch { throw Failure.decryptionFailed }
    }

    static func pathEscape(_ p: String) -> String {
        p.addingPercentEncoding(withAllowedCharacters: CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))) ?? p
    }
}

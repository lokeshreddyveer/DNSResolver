import Foundation
import Network
import Security
import Testing
import DNSCore
import DNSFilterCore
import DNSProviders
@testable import DNSProxyCore

/// D36-02: filter-list downloads use exactly the selected resolver and protocol. The optional encrypted fallback that normal DNS
/// queries may use is never part of the download path, so a failing resolver fails the download (the last-good lists stay).
@Suite struct DownloadResolverScopeTests {
    private func cfg(fallback: [DNSProxyConfiguration] = []) -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: "R", serverName: "r.example", addresses: ["192.0.2.1"], transport: .tls)
        c.fallback = fallback
        return c
    }

    @Test func singleUpstreamNeverContainsTheConfiguredFallback() async {
        let withFallback = cfg(fallback: [cfg()])
        let single = UpstreamFactory.makeSingle(withFallback)
        #expect(!(single is FallbackUpstream), "makeSingle must not chain the fallback")
        let composed = UpstreamFactory.make(withFallback)
        #expect(composed is FallbackUpstream, "make still composes it for normal DNS queries (unchanged)")
        await single.close(); await composed.close()
    }

    @Test func theListDownloaderBuildsOnlyTheSelectedResolver() throws {
        let path = #filePath.replacingOccurrences(of: "Packages/DNSKit/Tests/DNSKitTests/Build37Tests.swift", with: "Apps/macOS/Sources/FilterManager.swift")
        let src = try String(contentsOfFile: path, encoding: .utf8)
        #expect(src.contains("UpstreamFactory.makeSingle("), "downloads must use the selected resolver only")
        #expect(!src.contains("UpstreamFactory.make("), "the fallback-composing factory must not appear in the download path")
    }
}

/// D36-06: a REFUSED the resolver returns reaches the client unchanged, is counted on its own (never as allowed), enters the
/// recent-failure rate, and is named in the failure summary, so a resolver that declines lookups cannot look healthy.
@Suite struct UpstreamRefusedAccountingTests {
    final class Refusing: DNSUpstream, @unchecked Sendable {
        let rcode: UInt8
        init(rcode: UInt8) { self.rcode = rcode }
        func query(_ m: Data) async throws -> Data {
            var r = [UInt8](makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)); r[3] = (r[3] & 0xF0) | rcode; r[10] = 0; r[11] = 0; return Data(r)
        }
        func close() async {}
    }

    private func rcode(_ p: DNSFilterPipeline, _ name: String) async -> Int? {
        guard let r = await p.resolve(makeQuery(name)), let parsed = DNSWire.parse([UInt8](r)) else { return nil }
        return parsed.rcode
    }

    @Test func aRefusedAnswerIsPassedThroughAndCountedOnItsOwn() async {
        let p = DNSFilterPipeline(upstream: Refusing(rcode: 5))
        for i in 0..<3 { #expect(await rcode(p, "r\(i).example.org") == 5) }
        let s = p.stats()
        #expect(s.upstreamRefused == 3 && s.allowed == 0 && s.failed == 0 && s.upstreamServfail == 0)
        #expect(s.total == s.accounted && s.unsuccessful == 3)
    }

    // Build 53: REFUSED stays in the session summary, but in the recent window it is a resolution error, not a transport failure.
    @Test func refusedAnswersEnterTheResolutionWindowAndTheSummary() {
        let a = DNSProxyStats(); var b = DNSProxyStats()
        b.allowed = 6; b.upstreamRefused = 4; b.total = 10
        let o = StatsCounter.resolverOutcomes(from: a, to: b)
        #expect(o.total == 10 && o.failed == 0 && o.resolverErrors == 4)
        let sum = QueryOutcomes(b).summary
        #expect(sum?.contains("4 of 10 failed") == true && sum?.contains("4 refused by the resolver") == true, "\(sum ?? "nil")")
        var sf = DNSProxyStats(); sf.total = 5; sf.upstreamServfail = 2; sf.allowed = 3
        #expect(QueryOutcomes(sf).summary?.contains("2 SERVFAIL from the resolver") == true)
    }

    @Test func statsAndOutcomesFromAnOlderExtensionStillDecode() throws {
        let old = #"{"total":2,"allowed":2,"blocked":0,"rewritten":0,"cached":0,"failed":0,"since":0,"filterRules":0,"filteringEnabled":false,"upstream":"x"}"#
        let s = try JSONDecoder().decode(DNSProxyStats.self, from: Data(old.utf8))
        #expect(s.upstreamRefused == 0 && s.total == s.accounted)
        let oldOutcomes = #"{"total":3,"failed":1,"failedInWarmup":0,"upstreamServfail":0,"failedBy":{"resolver timeout":1}}"#
        let o = try JSONDecoder().decode(QueryOutcomes.self, from: Data(oldOutcomes.utf8))
        #expect(o.upstreamRefused == nil && o.summary?.contains("1 of 3 failed") == true)
    }
}

/// D36-05: under a resolver's rate limit, queries used to queue in front of the pacer (stream, connection and slot gates entered
/// with no deadline) until the outer timeout, so clients hung 6–8 s. Now the slot wait and the pacing turn share one pre-send
/// budget (the pacer's maxWait) and a backlog is shed at once as `overloaded` (a prompt local SERVFAIL).
@Suite(.serialized) struct PreSendBudgetTests {
    @Test func aGateSlotThatDoesNotFreeUpInTimeFailsAsOverloaded() async throws {
        let gate = AsyncGate(limit: 1, maxWaiting: 16)
        try await gate.admit(by: .now + .seconds(1))                       // takes the only slot
        let t0 = ContinuousClock.now
        await #expect(throws: DNSProxyError.overloaded) { try await gate.admit(by: .now + .milliseconds(150)) }
        #expect(ContinuousClock.now - t0 < .seconds(1), "refused at its own deadline, not held")
        await gate.leave()
        try await gate.admit(by: .now + .milliseconds(150))                // the freed slot is taken normally
        await gate.leave()
        #expect(await gate.activeCount == 0, "no slot is leaked by the refused waiter")
    }

    @Test func thePacerNeverWaitsPastTheCallersBudget() async throws {
        var policy = PacerPolicy(); policy.initialRate = 2; policy.burst = 1; policy.maxWait = .seconds(5)
        let pacer = AdaptivePacer(policy: policy)
        try await pacer.acquire()                                          // spends the burst
        let t0 = ContinuousClock.now
        await #expect(throws: DNSProxyError.overloaded) { try await pacer.acquire(notAfter: .now + .milliseconds(100)) }
        #expect(ContinuousClock.now - t0 < .milliseconds(400), "a turn ~0.5 s away is refused at once when only 0.1 s of budget is left")
        try await pacer.acquire(notAfter: .now + .seconds(2))              // within a larger budget it waits its turn and goes
        await #expect(throws: DNSProxyError.overloaded) { try await pacer.acquire(notAfter: .now - .milliseconds(1)) }   // exhausted
    }

    @Test func anHTTP2BacklogIsShedWithinTheBudgetInsteadOfQueueingToTheTimeout() async throws {
        let f = try await H2Fixture(); f.run()
        let s = try await DoH2Session.connect(address: "127.0.0.1", port: UInt16(f.port), serverName: "doh.test.local", streamCap: 4, anchorsForTesting: [f.certificate])
        let session = try #require(s)
        var policy = PacerPolicy(); policy.initialRate = 5; policy.burst = 1; policy.maxWait = .seconds(1)
        let pacer = AdaptivePacer(policy: policy)
        let results = try await withThrowingTaskGroup(of: (ok: Bool, waited: Duration).self) { g in
            for i in 0..<60 {
                g.addTask {
                    let start = ContinuousClock.now
                    let budget = start + pacer.maxWait
                    do {
                        _ = try await session.request(method: "POST", path: "/dns-query", contentType: "application/dns-message", accept: "application/dns-message",
                                                      body: HTTP2WirePacingTests.query(i), notAfter: budget, beforeWrite: { try await pacer.acquire(notAfter: budget) })
                        return (true, ContinuousClock.now - start)
                    } catch DNSProxyError.overloaded {
                        return (false, ContinuousClock.now - start)
                    }
                }
            }
            var all: [(ok: Bool, waited: Duration)] = []
            for try await r in g { all.append(r) }
            return all
        }
        let answered = results.filter(\.ok).count, shed = results.count - answered
        let slowest = results.map(\.waited).max() ?? .zero
        #expect(results.count == 60)
        #expect(answered >= 2 && shed >= 40, "the rate limit admits a few and sheds the backlog: answered \(answered), shed \(shed)")
        #expect(slowest < .seconds(2.5), "nothing waits past the 1 s budget plus a round trip; slowest \(slowest)")
        session.close()
        await f.stop()
    }
}

/// D36-03: an acknowledged version never describes a newer, unacknowledged candidate.
@Suite struct FilterAttributionTests {
    @Test func aCandidateIsPendingUntilItsOwnPublicationIsAcknowledged() {
        var a = FilterAttribution()
        #expect(!a.inSync(extensionVersion: 5), "nothing built or acknowledged yet")
        let t1 = a.built(rules: 1_000)
        #expect(a.candidatePending && !a.inSync(extensionVersion: 9))
        a.acknowledged(token: t1, fullVersion: 7)
        #expect(a.inSync(extensionVersion: 7) && a.inSync(extensionVersion: 8), "a later settings-only version keeps the same filter")
        #expect(!a.inSync(extensionVersion: 6), "an extension holding an older publication is not in sync")
    }

    @Test func aFailedPublicationWithAnEqualRuleCountStaysPending() {
        var a = FilterAttribution()
        a.acknowledged(token: a.built(rules: 500), fullVersion: 3)
        _ = a.built(rules: 500)                       // same count, new content; its publication then fails (no acknowledgement)
        #expect(a.candidatePending && !a.inSync(extensionVersion: 3))
        #expect(!a.inSync(extensionVersion: 10), "a newer runtime-only version must not vouch for the unacknowledged filter")
    }

    @Test func anOlderCandidatesAcknowledgementDoesNotClearANewerOne() {
        var a = FilterAttribution()
        let older = a.built(rules: 100)
        let newer = a.built(rules: 200)               // built while the older one's publication was in flight
        a.acknowledged(token: older, fullVersion: 4)
        #expect(a.candidatePending && a.candidateRules == 200 && !a.inSync(extensionVersion: 4))
        a.acknowledged(token: newer, fullVersion: 5)
        #expect(!a.candidatePending && a.inSync(extensionVersion: 5) && a.acknowledgedVersion == 5)
    }

    @Test func aRenewedAcknowledgementAfterFailureClearsPending() {
        var a = FilterAttribution()
        let t = a.built(rules: 42)                    // the first push failed; the retry publishes the same candidate
        a.acknowledged(token: t, fullVersion: 11)
        #expect(a.inSync(extensionVersion: 11))
    }
}

/// D36-01: the list downloader's trust evaluation does not fetch missing certificates over the network. A cold-chain fixture
/// (root → intermediate → leaf, the leaf naming a local AIA URL for its intermediate) shows that a server sending its full chain is
/// accepted, while a leaf alone fails securely and the AIA endpoint receives no request.
@Suite(.serialized) struct CertificateChainFetchTests {
    /// Counts requests to the local AIA endpoint and serves the intermediate's DER.
    final class AIAServer: @unchecked Sendable {
        let listener: NWListener
        private let lock = NSLock(); private var _hits = 0; var body = Data()
        var hits: Int { lock.withLock { _hits } }
        var port: UInt16 { listener.port?.rawValue ?? 0 }
        init() throws {
            let p = NWParameters.tcp; p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
            listener = try NWListener(using: p)
            listener.newConnectionHandler = { [weak self] c in
                c.start(queue: .global())
                c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                    guard let self else { return }
                    self.lock.withLock { self._hits += 1 }
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: \(self.body.count)\r\nConnection: close\r\n\r\n"
                    c.send(content: Data(head.utf8) + self.body, completion: .contentProcessed { _ in c.cancel() })
                }
            }
        }
        func start() async throws {
            try await withCheckedThrowingContinuation { (k: CheckedContinuation<Void, Error>) in
                let once = OnceBox(k)
                listener.stateUpdateHandler = { s in if case .ready = s { once.resume() } else if case .failed(let e) = s { once.fail(e) } }
                listener.start(queue: .global())
            }
        }
    }
    final class OnceBox: @unchecked Sendable {
        private var k: CheckedContinuation<Void, Error>?; private let lock = NSLock()
        init(_ k: CheckedContinuation<Void, Error>) { self.k = k }
        func resume() { lock.withLock { let c = k; k = nil; return c }?.resume() }
        func fail(_ e: Error) { lock.withLock { let c = k; k = nil; return c }?.resume(throwing: e) }
    }

    struct Chain { let root: SecCertificate, intermediate: SecCertificate, leaf: SecCertificate }

    /// LibreSSL (the system openssl) ignores `-subj` when the config says `prompt=no` and signs with SHA-1 by default, which macOS
    /// rejects as a broken signature algorithm: so no `prompt=no` and explicit `-sha256`.
    static func makeChain(host: String, aia: String) throws -> Chain {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("coldchain-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        func openssl(_ args: [String]) throws {
            let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl"); p.arguments = args; p.currentDirectoryURL = dir
            p.standardOutput = Pipe(); p.standardError = Pipe()
            try p.run(); p.waitUntilExit()
            guard p.terminationStatus == 0 else { throw NSError(domain: "openssl", code: Int(p.terminationStatus), userInfo: ["args": args.joined(separator: " ")]) }
        }
        try """
        [req]
        distinguished_name=dn
        [dn]
        [root]
        basicConstraints=critical,CA:TRUE
        keyUsage=critical,keyCertSign,cRLSign
        subjectKeyIdentifier=hash
        [int]
        basicConstraints=critical,CA:TRUE,pathlen:0
        keyUsage=critical,keyCertSign,cRLSign
        subjectKeyIdentifier=hash
        authorityKeyIdentifier=keyid
        [leaf]
        basicConstraints=critical,CA:FALSE
        keyUsage=critical,digitalSignature
        extendedKeyUsage=serverAuth
        subjectAltName=DNS:\(host)
        authorityKeyIdentifier=keyid
        authorityInfoAccess=caIssuers;URI:\(aia)
        """.write(to: dir.appendingPathComponent("c.cnf"), atomically: true, encoding: .utf8)
        for k in ["root", "int", "leaf"] { try openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "\(k).key"]) }
        try openssl(["req", "-new", "-x509", "-sha256", "-key", "root.key", "-out", "root.pem", "-days", "2", "-config", "c.cnf", "-extensions", "root", "-subj", "/CN=Cold Chain Test Root"])
        try openssl(["req", "-new", "-sha256", "-key", "int.key", "-out", "int.csr", "-config", "c.cnf", "-subj", "/CN=Cold Chain Test Intermediate"])
        try openssl(["x509", "-req", "-sha256", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-out", "int.pem", "-days", "2", "-extfile", "c.cnf", "-extensions", "int"])
        try openssl(["req", "-new", "-sha256", "-key", "leaf.key", "-out", "leaf.csr", "-config", "c.cnf", "-subj", "/CN=\(host)"])
        try openssl(["x509", "-req", "-sha256", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key", "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-extfile", "c.cnf", "-extensions", "leaf"])
        func der(_ name: String) throws -> SecCertificate {
            try openssl(["x509", "-in", "\(name).pem", "-outform", "der", "-out", "\(name).der"])
            return try #require(SecCertificateCreateWithData(nil, try Data(contentsOf: dir.appendingPathComponent("\(name).der")) as CFData))
        }
        return Chain(root: try der("root"), intermediate: try der("int"), leaf: try der("leaf"))
    }

    private func evaluate(_ certs: [SecCertificate], anchor: SecCertificate, host: String) throws -> (ok: Bool, configured: Bool) {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certs as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess, let trust else { throw NSError(domain: "trust", code: 1) }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray); SecTrustSetAnchorCertificatesOnly(trust, true)
        let configured = EncryptedHTTPSTransport.configureTrust(trust, host: host)
        var err: CFError?
        return (SecTrustEvaluateWithError(trust, &err), configured)
    }

    @Test func networkFetchIsOnByDefaultForTheSSLPolicyAndOffAfterConfiguration() throws {
        let chain = try Self.makeChain(host: "list.test.local", aia: "http://127.0.0.1:9/int.der")
        var trust: SecTrust?
        #expect(SecTrustCreateWithCertificates([chain.leaf] as CFArray, SecPolicyCreateSSL(true, "list.test.local" as CFString), &trust) == errSecSuccess)
        let t = try #require(trust)
        var allowed: DarwinBoolean = false
        #expect(SecTrustGetNetworkFetchAllowed(t, &allowed) == errSecSuccess)
        #expect(allowed.boolValue, "Apple documents fetching as enabled by default for the SSL policy; this is what D36-01 is about")
        #expect(EncryptedHTTPSTransport.configureTrust(t, host: "list.test.local"))
        #expect(SecTrustGetNetworkFetchAllowed(t, &allowed) == errSecSuccess && !allowed.boolValue, "the downloader switches it off")
    }

    @Test func aCompleteChainIsAcceptedAndALeafAloneFailsWithoutContactingTheAIAEndpoint() async throws {
        let aia = try AIAServer(); try await aia.start()
        let host = "list.test.local"
        let chain = try Self.makeChain(host: host, aia: "http://127.0.0.1:\(aia.port)/int.der")
        aia.body = SecCertificateCopyData(chain.intermediate) as Data
        let full = try evaluate([chain.leaf, chain.intermediate], anchor: chain.root, host: host)
        #expect(full.configured && full.ok, "the fixture is a valid chain when the server sends its intermediate")
        let wrongName = try evaluate([chain.leaf, chain.intermediate], anchor: chain.root, host: "other.test.local")
        #expect(!wrongName.ok, "hostname validation is unchanged")
        let cold = try evaluate([chain.leaf], anchor: chain.root, host: host)
        #expect(cold.configured && !cold.ok, "a missing intermediate now fails securely")
        try await Task.sleep(for: .milliseconds(300))
        #expect(aia.hits == 0, "the intermediate is never fetched from the AIA URL, saw \(aia.hits) request(s)")
        aia.listener.cancel()
    }
}

/// B34-06 refinements: a resolver that answers up to its limit and refuses only the excess (seen live on Control D: about 27 % at
/// 1.4× its limit) is examined and paced, and the pacer learns only from replies that pass the shared complete validator.
@Suite struct RefusedRefinementTests {
    typealias I = ContinuousClock.Instant

    /// Answers at most `limit` queries in any one second and refuses the rest; the sender offers `offered` per second, or less when
    /// the pacer has lowered its rate.
    func runPartial(_ p: AdaptivePacer, seconds: Double, offered: Double, limit: Int) async -> (early: Double, late: Double) {
        let t0 = ContinuousClock.now
        var t = t0, answered: [I] = [], outcomes: [(I, Bool)] = []
        while t < t0 + .seconds(seconds) {
            await p.recordSend(t, waited: .zero)
            answered.removeAll { t - $0 >= .seconds(1) }
            let refused = answered.count >= limit
            if !refused { answered.append(t) }
            outcomes.append((t, refused))
            await p.noteReply(refused ? .refused : .answer, now: t + .milliseconds(5))
            let rate = min(offered, await p.snapshot().ratePerSecond ?? offered)
            t += .seconds(1 / max(rate, 1))
        }
        func share(_ r: ClosedRange<Double>) -> Double {
            let w = outcomes.filter { r.contains(($0.0 - t0) / .seconds(1)) }
            return w.isEmpty ? 0 : Double(w.filter(\.1).count) / Double(w.count)
        }
        // The resolver answers its first `limit` queries before it refuses anything, so the refusal shows up after about a second:
        // the peak share over any one-second window in the first ten seconds, against the share at the settled end.
        let peak = stride(from: 0.0, through: 9.0, by: 0.25).map { share($0...($0 + 1)) }.max() ?? 0
        return (peak, share((seconds - 10)...seconds))
    }

    @Test func aSteadyPartialRefusalIsExaminedAndPacedBelowItsLimit() async {
        let p = AdaptivePacer()
        let (early, late) = await runPartial(p, seconds: 40, offered: 82, limit: 60)
        let s = await p.snapshot()
        #expect(early > 0.1, "the fixture really refused part of the load at first (peak one-second share \(early))")
        #expect(s.refusedRateLimited >= 1, "a ~27 % refusal that depends on the rate is now recognised")
        #expect((s.ratePerSecond ?? .infinity) < 82, "the sender is paced below what it offered")
        #expect(late < early && late < 0.1, "it settles at what the resolver answers instead of refusing a steady share: early \(early), late \(late)")
    }

    @Test func aFewRefusedNamesStillNeverStartAnExperiment() async {
        let p = AdaptivePacer()
        let t0 = ContinuousClock.now
        var t = t0, n = 0
        while t < t0 + .seconds(20) {
            await p.recordSend(t, waited: .zero)
            n += 1
            await p.noteReply(n % 12 == 0 ? .refused : .answer, now: t + .milliseconds(5))      // about 8 %: policy, not load
            t += .seconds(1.0 / 60)
        }
        #expect(await p.snapshot().refusedRateLimited == 0)
        let r = await p.snapshot().ratePerSecond
        #expect(r == nil || r! >= 100, "nothing was slowed")
    }

    @Test func onlyACompleteMatchingReplyTeachesThePacer() {
        let q = makeQuery("a.example.org")
        let good = makeResponse(for: q, a: [10, 0, 0, 1], ttl: 60)
        #expect(AdaptivePacer.classify(reply: good, query: q) == .answer)
        var refused = [UInt8](good); refused[3] = (refused[3] & 0xF0) | 5
        #expect(AdaptivePacer.classify(reply: Data(refused), query: q) == .refused)
        var wrongID = [UInt8](good); wrongID[0] ^= 0xFF
        #expect(AdaptivePacer.classify(reply: Data(wrongID), query: q) == .invalid)
        let otherQuestion = makeResponse(for: makeQuery("other.example.org"), a: [10, 0, 0, 1], ttl: 60)
        #expect(AdaptivePacer.classify(reply: otherQuestion, query: q) == .invalid, "a reply to another question is not learned from")
        #expect(AdaptivePacer.classify(reply: Data([1, 2, 3]), query: q) == .invalid)
    }
}

/// D36-08 (seen live with a VPN): upstream connections stayed on the route they were opened on. After the VPN reconnected, the
/// proxy kept reusing a connection opened directly, so encrypted DNS left outside the tunnel; after it disconnected, queries hung on
/// dead tunnel connections for about 24 s. A path change now retires every connection opened on the old route.
@Suite struct NetworkPathChangeTests {
    final class Conn: PooledConnection, @unchecked Sendable {
        var lastUsed = Date(); var reusable = true; let openedAt: ContinuousClock.Instant
        private(set) var isCancelled = false
        init(openedAt: ContinuousClock.Instant) { self.openedAt = openedAt }
        func cancel() { isCancelled = true }
    }

    @Test func retiringThePoolCancelsIdleAndNeverRepoolsConnectionsFromTheOldRoute() {
        var pool = ConnectionPool<Conn>(capacity: 4, maxAge: 60)
        let t0 = ContinuousClock.now
        let idle = Conn(openedAt: t0), inUse = Conn(openedAt: t0)
        pool.giveBack(idle)
        pool.retireAll(now: t0 + .seconds(1))
        #expect(idle.isCancelled && pool.count == 0, "idle connections from the old route are closed")
        #expect(pool.isRetired(inUse))
        pool.giveBack(inUse)                                             // it was in flight across the change
        #expect(inUse.isCancelled && pool.count == 0, "a connection created before the change is not pooled again")
        let fresh = Conn(openedAt: t0 + .seconds(2))
        #expect(!pool.isRetired(fresh))
        pool.giveBack(fresh)
        #expect(!fresh.isCancelled && pool.count == 1, "connections created on the new route are pooled as usual")
    }

    final class Counting: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        var changes: Int { lock.withLock { n } }
        func query(_ m: Data) async throws -> Data { makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60) }
        func close() async {}
        func networkPathChanged() async { lock.withLock { n += 1 } }
    }

    @Test func thePipelineRetiresTheCurrentResolversConnectionsAndForgetsOldRouteFailures() async {
        let up = Counting()
        let p = DNSFilterPipeline(upstream: up)
        let key = FailureKey(DNSWire.parse([UInt8](makeQuery("a.example.org")))!)
        p.failures.record(key, cause: "resolver timeout", epoch: 0)
        await p.networkPathChanged()
        #expect(up.changes == 1)
        #expect(p.failures.recent(key, epoch: 0) == nil, "a failure on the old route does not refuse the name on the new one")
    }

    @Test func theFallbackChainPassesTheChangeToBothResolvers() async {
        let a = Counting(), b = Counting()
        let chain = FallbackUpstream(primary: a, secondary: b)
        await chain.networkPathChanged()
        #expect(a.changes == 1 && b.changes == 1)
    }

    @Test func onlyARealPathChangeTriggersRenewal() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("path-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = ProxyRuntime(store: ProxyStore(directory: dir))
        let wifi = ProxyRuntime.pathSignature(status: "satisfied", interfaces: ["en0:wifi"])
        let vpn = ProxyRuntime.pathSignature(status: "satisfied", interfaces: ["utun9:other", "en0:wifi"])
        #expect(!r.notePath(wifi), "the first path only sets the baseline")
        #expect(!r.notePath(wifi), "an identical update is not a change")
        #expect(r.notePath(vpn), "a tunnel interface appearing is a change")
        #expect(r.notePath(wifi), "and disappearing again")
    }

    @Test func aShedQueryIsNotRememberedAsAResolverFailure() {
        let c = FailureCache()
        let key = FailureKey(DNSWire.parse([UInt8](makeQuery("b.example.org")))!)
        c.record(key, cause: FailureCause.paced, epoch: 0)
        #expect(c.recent(key, epoch: 0) == nil)
        #expect(FailureCause.classify(DNSProxyError.overloaded) == FailureCause.paced)
    }
}

/// D36-08 hardening: in-flight exchanges on the old route are cancelled and retried on a fresh connection (without being mistaken for
/// load shedding), the serving resolver is verified again on the new route, and only the newest of rapid changes decides the status.
@Suite struct RouteChangeHardeningTests {
    final class Counter: @unchecked Sendable { private let lock = NSLock(); private var n = 0; func next() -> Int { lock.withLock { n += 1; return n } }; var value: Int { lock.withLock { n } } }

    @Test func anInFlightDoTExchangeIsCancelledOnAPathChangeAndRetriedOnAFreshConnection() async throws {
        let q = makeQuery("inflight.example.org")
        let answer = makeResponse(for: q, a: [10, 0, 0, 7], ttl: 60)
        let opens = Counter()
        let cfg = DNSProxyConfiguration(displayName: "T", serverName: "t.example", addresses: ["192.0.2.1"], transport: .tls)
        let pacer = AdaptivePacer()
        let first = DoTConnection(address: "192.0.2.1", port: 853, serverName: "t.example")
        first.testSource = { [weak first] in
            while let c = first, !c.isCancelled { try await Task.sleep(for: .milliseconds(20)) }     // in flight until cancelled
            throw DNSProxyError.closed
        }
        let client = DoTClient(config: cfg, pacer: pacer, open: {
            if opens.next() == 1 { return first }
            let c = DoTConnection(address: "192.0.2.1", port: 853, serverName: "t.example"); c.testSource = { answer }; return c
        })
        let t0 = ContinuousClock.now
        let task = Task { try await client.query(q) }
        try await Task.sleep(for: .milliseconds(200))
        await (client as any DNSUpstream).networkPathChanged()          // the way the pipeline calls it
        let reply = try await task.value
        #expect(reply == answer, "the query was answered over a connection opened after the change")
        #expect(first.isCancelled && opens.value == 2)
        #expect(ContinuousClock.now - t0 < .seconds(2), "no wait for a timeout on the old route")
        #expect(await pacer.snapshot().overloadEvents == 0, "our own cancellation is not mistaken for the resolver shedding load")
    }

    /// The pipeline calls `networkPathChanged()` through `any DNSUpstream`. A transport whose own method did not match the protocol's
    /// async requirement would silently get the default no-op (this happened before the methods were made async); checked for each.
    @Test func everyPooledTransportRetiresWhenCalledThroughTheProtocol() async {
        let tls = DNSProxyConfiguration(displayName: "T", serverName: "t.example", addresses: ["192.0.2.1"], transport: .tls)
        let https = DNSProxyConfiguration(displayName: "H", serverName: "h.example", addresses: ["192.0.2.1"], port: 443, transport: .https)
        let dot = DoTClient(config: tls), doh = DoHClient(config: https), odoh = ODoHClient(config: https)
        for u in [dot as any DNSUpstream, doh as any DNSUpstream, odoh as any DNSUpstream] { await u.networkPathChanged() }
        #expect(await dot.routeRetiredForTesting(), "DoT")
        #expect(await doh.routeRetiredForTesting(), "DoH")
        #expect(await odoh.routeRetiredForTesting(), "ODoH")
        await dot.close(); await doh.close(); await odoh.close()
    }

    final class Switchable: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var _works = true; private var _changes = 0; private var _calls = 0
        let delays: [Int: Duration]; let failOn: Set<Int>
        init(delays: [Int: Duration] = [:], failOn: Set<Int> = []) { self.delays = delays; self.failOn = failOn }
        var works: Bool { get { lock.withLock { _works } } set { lock.withLock { _works = newValue } } }
        var changes: Int { lock.withLock { _changes } }
        func query(_ m: Data) async throws -> Data {
            let n = lock.withLock { _calls += 1; return _calls }
            if let d = delays[n] { try await Task.sleep(for: d) }
            guard works, !failOn.contains(n) else { throw DNSProxyError.timeout }
            return makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60)
        }
        func close() async {}
        func networkPathChanged() async { lock.withLock { _changes += 1 } }
    }
    private func runtime(_ up: Switchable) -> ProxyRuntime {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("route-\(UUID().uuidString)")
        return ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in up }, verificationTimeout: .seconds(1), extensionBuild: "test")
    }
    private let cfg = DNSProxyConfiguration(displayName: "R", serverName: "r.test.example", addresses: ["192.0.2.1"], transport: .tls)

    @Test func aPathChangeMakesTheVerificationStaleUntilTheResolverAnswersOnTheNewRoute() async throws {
        let up = Switchable()
        let rt = runtime(up)
        let ack = await rt.switchResolver(try JSONEncoder().encode(cfg), generation: 10)
        #expect(ack.outcome == .applied && rt.routeCheckForTesting() == nil)
        up.works = false
        await rt.handlePathChange()                                     // e.g. a kill switch blocks the new route
        let failed = try #require(rt.routeCheckForTesting())
        #expect(failed.verifiedAt == nil && failed.failure != nil, "not shown as verified on a route where the resolver did not answer")
        let report = await rt.statusReport()
        #expect(report.applied?.generation == 10 && report.routeCheck?.verifiedAt == nil, "no restart, no other resolver: the same one, honestly unverified")
        up.works = true
        await rt.handlePathChange()                                     // the VPN is back
        let ok = try #require(rt.routeCheckForTesting())
        #expect(ok.verifiedAt != nil && ok.failure == nil)
        #expect(up.changes == 2, "every change retired the serving resolver's connections")
        #expect(await rt.statusReport().hello.generation == 10, "the extension kept its generation: nothing was restarted")
    }

    @Test func onlyTheNewestOfRapidPathChangesDecidesTheStatus() async throws {
        // Call 1 verifies the switch; call 2 (first change) answers late; call 3 (second change) fails at once.
        let up = Switchable(delays: [2: .milliseconds(400)], failOn: [3])
        let rt = runtime(up)
        _ = await rt.switchResolver(try JSONEncoder().encode(cfg), generation: 20)
        async let a: Void = rt.handlePathChange()
        try await Task.sleep(for: .milliseconds(50))
        async let b: Void = rt.handlePathChange()
        _ = await (a, b)
        let rc = try #require(rt.routeCheckForTesting())
        #expect(rc.verifiedAt == nil && rc.failure != nil, "the late success of the older change does not overwrite the newer failure")
    }
}

/// Filter-list redirect policy (owner decision): a public source never reaches a private destination, private answers for a public
/// host are never contacted, and a deliberately configured local HTTPS source still works (with full certificate validation).
@Suite struct ListRedirectPolicyTests {
    @Test func publicAndPrivateAddressesAreToldApart() {
        for a in ["1.1.1.1", "8.8.8.8", "104.16.249.249", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:1.1.1.1", "64:ff9b::808:808"] {
            #expect(EncryptedHTTPSTransport.isPublic(a), "\(a) is public")
        }
        for a in ["10.0.0.1", "172.16.5.4", "172.31.255.255", "192.168.1.254", "100.64.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0",
                  "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1", "224.0.0.251", "240.0.0.1",
                  "::", "::1", "fe80::1", "fd12:3456::1", "fc00::1", "ff02::fb", "2001:db8::1", "::ffff:192.168.1.1", "64:ff9b::a00:1", "not-an-ip"] {
            #expect(!EncryptedHTTPSTransport.isPublic(a), "\(a) is not public")
        }
    }

    @Test func aPublicSourceNeverReachesAPrivateDestination() throws {
        // First hop: a public host whose answers include a private address (rebinding attempt): only the public one is contacted.
        let first = try EncryptedHTTPSTransport.destinations(["192.168.1.10", "104.16.249.249"], requirePublic: false)
        #expect(first.isPublic && first.targets == ["104.16.249.249"])
        // A redirect from that public source to a host that resolves only privately is refused.
        #expect(throws: ListFetchError.redirectRefused) { try EncryptedHTTPSTransport.destinations(["10.0.0.5", "fd00::5"], requirePublic: true) }
        #expect(throws: ListFetchError.redirectRefused) { try EncryptedHTTPSTransport.destinations(["127.0.0.1"], requirePublic: true) }
        // A redirect to another public host is fine.
        #expect(try EncryptedHTTPSTransport.destinations(["2606:4700:4700::1111"], requirePublic: true).targets == ["2606:4700:4700::1111"])
    }

    @Test func aDeliberatelyLocalSourceIsAllowed() throws {
        let local = try EncryptedHTTPSTransport.destinations(["192.168.1.20"], requirePublic: false)
        #expect(!local.isPublic && local.targets == ["192.168.1.20"], "an owner-configured local HTTPS list is reachable; TLS still validates its certificate")
    }
}

/// Split DNS without plaintext (owner decision): private names never reach the public resolver; a configured encrypted forwarder
/// answers them; special-use names are answered locally; a discovered private domain without a forwarder fails instead of leaking.
@Suite struct PrivateDomainTests {
    final class Recording: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var names: [String] = []; let tag: UInt8; let works: Bool
        init(_ tag: UInt8, works: Bool = true) { self.tag = tag; self.works = works }
        var asked: [String] { lock.withLock { names } }
        func query(_ m: Data) async throws -> Data {
            if let p = DNSWire.parse([UInt8](m)) { lock.withLock { names.append(String(decoding: p.qname, as: UTF8.self)) } }
            guard works else { throw DNSProxyError.timeout }
            return makeResponse(for: m, a: [10, 0, 0, tag], ttl: 60)
        }
        func close() async {}
    }
    private func rcode(_ p: DNSFilterPipeline, _ n: String) async -> (Int?, UInt8?) {
        guard let r = await p.resolve(makeQuery(n)), let parsed = DNSWire.parse([UInt8](r)) else { return (nil, nil) }
        return (parsed.rcode, [UInt8](r).last)
    }

    @Test func namesAreMatchedOnWholeLabels() {
        #expect(PrivateDomains.normalize(" Corp.Example.COM. ") == "corp.example.com")
        #expect(PrivateDomains.normalize("bad..name") == nil && PrivateDomains.normalize("") == nil && PrivateDomains.normalize("a b") == nil)
        #expect(PrivateDomains.isUnder("host.corp.example", "corp.example") && PrivateDomains.isUnder("corp.example", "corp.example"))
        #expect(!PrivateDomains.isUnder("badcorp.example", "corp.example"))
        for n in ["printer.local", "nas.home.arpa", "svc.internal", "x.onion", "localhost", "67.1.168.192.in-addr.arpa", "5.20.172.in-addr.arpa", "1.0.0.10.in-addr.arpa", "x.d.f.ip6.arpa"] {
            #expect(PrivateDomains.isSpecialUse(n), "\(n)")
        }
        for n in ["example.com", "local.example.com", "8.8.8.8.in-addr.arpa", "1.15.172.in-addr.arpa", "apple.com"] { #expect(!PrivateDomains.isSpecialUse(n), "\(n)") }
    }

    @Test func privateNamesNeverReachThePublicResolver() async {
        let main = Recording(1), corp = Recording(2)
        let p = DNSFilterPipeline(upstream: main)
        p.setDiscoveredPrivateDomains(["corp.example", "vpn.example"])
        p.setForwarders([("corp.example", corp, "Corp DoH")])
        let special = await rcode(p, "printer.local")
        #expect(special.0 == 3, "special-use: NXDOMAIN, answered here")
        let unforwarded = await rcode(p, "host.vpn.example")
        #expect(unforwarded.0 == 5, "a private domain with no encrypted resolver is refused (EDE 18) instead of leaking")
        let forwarded = await rcode(p, "wiki.corp.example")
        #expect(forwarded.0 == 0 && forwarded.1 == 2, "answered by the encrypted forwarder")
        let pub = await rcode(p, "www.example.org")
        #expect(pub.0 == 0 && pub.1 == 1)
        #expect(main.asked == ["www.example.org"], "the public resolver saw only the public name: \(main.asked)")
        #expect(corp.asked == ["wiki.corp.example"])
        #expect(p.privateDomainsReport().forwarders["corp.example"] == "Corp DoH")
    }

    @Test func aForwarderCanCoverASpecialUseName() async {
        let main = Recording(1), home = Recording(3)
        let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("home.arpa", home, "Home DoT")])
        #expect(await rcode(p, "nas.home.arpa").1 == 3 && main.asked.isEmpty)
    }

    private func runtime(_ ups: [String: Recording], dir: URL) -> ProxyRuntime {
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { ups[$0.displayName] ?? Recording(0, works: false) }, verificationTimeout: .seconds(1), extensionBuild: "t")
        rt.discoverPrivateDomains = { [] }
        return rt
    }
    private func cfg(_ name: String, _ t: DNSTransport = .https, address: String = "192.0.2.1") -> DNSProxyConfiguration {
        var c = DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).test.example", addresses: [address], transport: t)
        if t == .https { c.path = "/dns-query" }
        return c
    }

    @Test func forwardersAreVerifiedAndAppliedTogetherOrNotAtAll() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fwd-\(UUID().uuidString)")
        let good = Recording(2), dead = Recording(4, works: false)
        let rt = runtime(["Good": good, "Dead": dead], dir: dir)
        let ok = await rt.applyForwarders(try JSONEncoder().encode([ConditionalForwarder(domain: "Corp.Example", resolver: cfg("Good"))]))
        #expect(ok.applied && ok.domains == ["corp.example"] && good.asked == ["corp.example"], "verified with a query for the domain itself")
        // P4-R03: the copy is written by the commit, from the routes it put in force (the name as routed), not the list as it arrived.
        #expect(ProxyStore(directory: dir).loadForwarders().map(\.domain) == ["corp.example"], "kept for the next start")
        let mixed = await rt.applyForwarders(try JSONEncoder().encode([ConditionalForwarder(domain: "a.example", resolver: cfg("Good")),
                                                                         ConditionalForwarder(domain: "b.example", resolver: cfg("Dead"))]))
        #expect(!mixed.applied && mixed.error != nil)
        #expect(rt.pipeline.privateDomainsReport().forwarders.keys.sorted() == ["corp.example"], "a failed change leaves the previous forwarders in force")
        let plain = await rt.applyForwarders(try JSONEncoder().encode([ConditionalForwarder(domain: "c.example", resolver: cfg("Good", .cleartext))]))
        #expect(!plain.applied, "plain DNS is refused, even for a private domain")
        let named = await rt.applyForwarders(try JSONEncoder().encode([ConditionalForwarder(domain: "d.example", resolver: cfg("Good", address: "dns.corp.example"))]))
        #expect(!named.applied, "a resolver given by name would need a lookup: refused")
    }
}

/// Private-domain leakage through aliases, caching, fallback and network transitions.
@Suite struct PrivateDomainLeakageTests {
    typealias Rec = PrivateDomainTests.Recording

    @Test func aDomainThatJustDisappearedStaysPrivateThroughAReconnect() {
        var policy = PrivateDomainPolicy()
        let t0 = ContinuousClock.now
        policy.setDiscovered(["corp.example"], now: t0)
        policy.setDiscovered([], now: t0 + .seconds(1))                       // the VPN dropped; it reconnects in a moment
        if case .privateWithoutForwarder = policy.route("wiki.corp.example", now: t0 + .seconds(30)) {} else { Issue.record("left private during the gap") }
        if case .publicResolver = policy.route("wiki.corp.example", now: t0 + .seconds(200)) {} else { Issue.record("held longer than the hold-down") }
        policy.setDiscovered(["corp.example"], now: t0 + .seconds(40))         // declared again: no longer only "recently gone"
        #expect(policy.recentlyGone.isEmpty && policy.privateDomains(now: t0 + .seconds(500)) == ["corp.example"])
    }

    final class Aliasing: DNSUpstream, @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        var calls: Int { lock.withLock { n } }
        func query(_ m: Data) async throws -> Data { lock.withLock { n += 1 }; return makeResponse(for: m, cnames: ["intranet.corp.example"], a: [10, 1, 2, 3], ttl: 300) }
        func close() async {}
    }

    @Test func aPublicAnswerThatAliasesIntoAPrivateDomainIsNeitherReturnedNorCached() async {
        let main = Aliasing()
        let p = DNSFilterPipeline(upstream: main)
        p.setDiscoveredPrivateDomains(["corp.example"])
        for _ in 0..<2 {
            let r = await p.resolve(makeQuery("portal.example.org"))
            #expect(r.flatMap { DNSWire.parse([UInt8]($0)) }?.rcode == 5, "public data never answers for a private name (REFUSED, EDE 18)")
        }
        #expect(main.calls == 2, "nothing was cached from that answer")
    }

    @Test func aFailingForwarderNeverFallsBackToThePublicResolver() async {
        let main = Rec(1), dead = Rec(9, works: false)
        let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("corp.example", dead, "Corp DoT")])
        let r = await p.resolve(makeQuery("wiki.corp.example"))
        #expect(r.flatMap { DNSWire.parse([UInt8]($0)) }?.rcode == 2)
        #expect(main.asked.isEmpty, "the public resolver was not asked")
    }

    @Test func forwardersAreRetiredOnANetworkChangeLikeTheMainResolver() async {
        let main = NetworkPathChangeTests.Counting(), fwd = NetworkPathChangeTests.Counting()
        let p = DNSFilterPipeline(upstream: main)
        p.setForwarders([("corp.example", fwd, "Corp")])
        await p.networkPathChanged()
        #expect(main.changes == 1 && fwd.changes == 1)
    }
}

/// Connection racing over a resolver's fixed addresses (RFC 8305 style). Network.framework races only when it resolves a name itself;
/// the proxy never lets it, so a blackholed first address used to cost its whole connect timeout before the next was tried.
@Suite struct AddressRaceTests {
    final class Log: @unchecked Sendable {
        private let lock = NSLock(); private var started: [Int] = []; private var cancelled: Set<Int> = []; private var discarded: [Int] = []
        private var startTimes: [Int: ContinuousClock.Instant] = [:]
        func start(_ i: Int) { lock.withLock { started.append(i); startTimes[i] = .now } }
        func startTime(_ i: Int) -> ContinuousClock.Instant? { lock.withLock { startTimes[i] } }
        func cancel(_ i: Int) { _ = lock.withLock { cancelled.insert(i) } }
        func discard(_ i: Int) { lock.withLock { discarded.append(i) } }
        var order: [Int] { lock.withLock { started } }
        var wasCancelled: Set<Int> { lock.withLock { cancelled } }
        var wasDiscarded: [Int] { lock.withLock { discarded } }
    }
    /// Waits for an event instead of a fixed sleep, so a busy machine (the full parallel suite) changes only how long it takes.
    func eventually(_ what: @Sendable () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(10)
        while !what(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
    }
    /// An attempt that connects after `delay`, fails after `delay` if `fails`, or hangs until cancelled if `delay` is nil.
    func attempt(_ log: Log, _ plan: [Int: (delay: Duration?, fails: Bool)]) -> @Sendable (Int) async throws -> Int {
        { i in
            log.start(i)
            let p = plan[i] ?? (nil, false)
            do {
                if let d = p.delay { try await Task.sleep(for: d) } else { while true { try await Task.sleep(for: .seconds(60)) } }
            } catch { log.cancel(i); throw error }
            if p.fails { throw DNSProxyError.closed }
            return i
        }
    }

    @Test func aBlackholedFirstAddressLosesToTheNextAfterTheStagger() async throws {
        let log = Log()
        let r = try await AddressRace.first(count: 3, startAt: 0, attempt: attempt(log, [0: (nil, false), 1: (.milliseconds(20), false)]), discard: { log.discard($0) })
        #expect(r.index == 1 && r.value == 1)
        // The second address starts one stagger (250 ms) after the first: not at once, and not after a connect timeout (seconds).
        // Measured between the two starts, so time the test runner spends elsewhere is not counted.
        let gap = try #require(log.startTime(1)) - (try #require(log.startTime(0)))
        #expect(gap >= .milliseconds(240) && gap < .seconds(2), "about one stagger, not a connect timeout: \(gap)")
        try await eventually { log.wasCancelled.contains(0) }
        #expect(log.wasCancelled.contains(0), "the losing attempt was cancelled")
        #expect(log.order == [0, 1], "the third address was never needed")
    }

    @Test func aFailingAddressHandsOverAtOnceWithoutWaitingForTheStagger() async throws {
        let log = Log(), t0 = ContinuousClock.now
        let r = try await AddressRace.first(count: 2, startAt: 0, stagger: .seconds(5), attempt: attempt(log, [0: (.milliseconds(5), true), 1: (.milliseconds(5), false)]), discard: { log.discard($0) })
        #expect(r.index == 1 && ContinuousClock.now - t0 < .seconds(1))
    }

    @Test func whenEveryAddressFailsTheLastErrorIsReported() async {
        let log = Log()
        await #expect(throws: DNSProxyError.closed) {
            _ = try await AddressRace.first(count: 3, startAt: 1, attempt: self.attempt(log, [0: (.milliseconds(5), true), 1: (.milliseconds(5), true), 2: (.milliseconds(5), true)]), discard: { log.discard($0) })
        }
        #expect(log.order == [1, 2, 0], "rotation decides the order; every address is tried once")
    }

    @Test func aSecondSuccessArrivingLateIsDiscarded() async throws {
        let log = Log(), won = Log()
        let r = try await AddressRace.first(count: 2, startAt: 0, stagger: .milliseconds(10), attempt: { i in
            log.start(i)
            if i == 1 { try? await Task.sleep(for: .milliseconds(40)); won.start(1); return i }
            // The first address completes only after the second has connected, and ignores cancellation on purpose.
            let deadline = ContinuousClock.now + .seconds(10)
            while won.order.isEmpty, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }
            try? await Task.sleep(for: .milliseconds(20))
            return i
        }, discard: { log.discard($0) })
        #expect(r.index == 1)
        try await eventually { !log.wasDiscarded.isEmpty }
        #expect(log.wasDiscarded == [0], "a connection that completes after the winner is closed, never leaked or used")
    }

    @Test func cancellingTheCallerStopsEveryAttempt() async throws {
        let log = Log()
        let task = Task { try await AddressRace.first(count: 2, startAt: 0, stagger: .milliseconds(20), attempt: self.attempt(log, [:]), discard: { log.discard($0) }) }
        try await eventually { log.order.count == 2 }              // both addresses are being tried
        task.cancel()
        await #expect(throws: CancellationError.self) { _ = try await task.value }
        try await eventually { log.wasCancelled.count == 2 }
        #expect(log.wasCancelled == [0, 1])
    }

    @Test func noAddressesIsAnErrorNotAHang() async {
        await #expect(throws: DNSProxyError.noAddresses) { _ = try await AddressRace.first(count: 0, startAt: 0, attempt: { $0 }, discard: { _ in }) }
    }
}

/// Research-driven corrections (2026-12-13): RFC 6761 §6.3 localhost, RFC 8375 §4 home.arpa DS, RFC 9462 §8.2 resolver.arpa,
/// RFC 9476 .alt (not special-cased), AdGuard's published IPv6 addresses, and debounced path changes (Apple DTS guidance).
@Suite struct StandardsAlignmentTests {
    typealias Rec = PrivateDomainTests.Recording
    private func answer(_ p: DNSFilterPipeline, _ n: String, type: UInt16 = 1) async -> (rcode: Int?, tail: [UInt8], answers: Int) {
        guard let r = await p.resolve(makeQuery(n, type: type)), let parsed = DNSWire.parse([UInt8](r)) else { return (nil, [], 0) }
        return (parsed.rcode, Array([UInt8](r).suffix(16)), parsed.records.filter { $0.section == 0 }.count)
    }

    @Test func localhostReturnsLoopbackForAddressesAndNoDataOtherwise() async {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let a = await answer(p, "localhost")
        #expect(a.rcode == 0 && a.answers == 1 && Array(a.tail.suffix(4)) == [127, 0, 0, 1])
        let aaaa = await answer(p, "app.localhost", type: 28)
        #expect(aaaa.rcode == 0 && aaaa.answers == 1 && aaaa.tail == [UInt8](repeating: 0, count: 15) + [1])
        let txt = await answer(p, "localhost", type: 16)
        #expect(txt.rcode == 0 && txt.answers == 0, "a negative answer (no data), not NXDOMAIN")
        #expect(main.asked.isEmpty, "localhost never leaves the machine")
    }

    @Test func theHomeArpaDSQueryGetsThePublicAnswerAndEverythingElseStaysLocal() async {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        _ = await answer(p, "home.arpa", type: 43)
        #expect(main.asked == ["home.arpa"], "RFC 8375 §4: the DS query for home.arpa is the one exception")
        #expect(await answer(p, "nas.home.arpa").rcode == 3)
        let apex = await answer(p, "home.arpa")
        #expect(apex.rcode == 0 && apex.answers == 0, "only DS is forwarded; the apex exists, so NODATA (RFC 6303 §3)")
        #expect(main.asked == ["home.arpa"])
    }

    @Test func resolverArpaIsNeverForwardedAndAltIsNotSpecial() async {
        let main = Rec(1); let p = DNSFilterPipeline(upstream: main)
        let ra = await answer(p, "x.resolver.arpa")
        #expect(ra.rcode == 0 && ra.answers == 0, "RFC 9462 §6.4: NODATA for any name under resolver.arpa, not NXDOMAIN")
        _ = await answer(p, "name.alt")
        #expect(main.asked == ["name.alt"], "RFC 9476: caching resolvers do not special-case .alt")
    }

    @Test func adguardVariantsCarryThePublishedIPv6Addresses() {
        let variants = ProviderCatalog.all.first { $0.id == "adguard" }?.variants ?? []
        #expect(variants.first { $0.id == "family" }?.ipv6 == ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"])
        #expect(variants.first { $0.id == "unfiltered" }?.ipv6 == ["2a10:50c0::1:ff", "2a10:50c0::2:ff"])
    }

    @Test func aBurstOfPathUpdatesIsHandledOnceAndAFlappingPathStillWithinTheLimit() async throws {
        let up = RouteChangeHardeningTests.Switchable()
        let rt = ProxyRuntime(store: ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("deb-\(UUID().uuidString)")),
                              makeUpstream: { _ in up }, verificationTimeout: .seconds(1), extensionBuild: "t")
        _ = await rt.switchResolver(try JSONEncoder().encode(DNSProxyConfiguration(displayName: "R", serverName: "r.test.example", addresses: ["192.0.2.1"], transport: .tls)), generation: 5)
        for _ in 0..<5 { rt.schedulePathChange(); try await Task.sleep(for: .milliseconds(20)) }
        try await Task.sleep(for: .milliseconds(600))
        #expect(up.changes == 1, "five updates within the debounce window renew the connections once, saw \(up.changes)")
        let t0 = ContinuousClock.now
        while ContinuousClock.now - t0 < .milliseconds(2600) { rt.schedulePathChange(); try await Task.sleep(for: .milliseconds(100)) }
        #expect(up.changes >= 2, "a path that keeps flapping is still handled within the 2 s limit")
    }
}

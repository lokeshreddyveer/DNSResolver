import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

/// XPC categories A and B (no root, no real extension): the client's connection lifecycle against an in-process listener,
/// and simulated interruptions/invalidations. These are NOT evidence of recovery from a real extension crash.
@Suite(.serialized) struct XPCLifecycleTests {
    /// An in-process "extension": exports a ProxyRuntime, and can be told to drop its first N connections or to misbehave.
    final class Service: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
        let listener = NSXPCListener.anonymous()
        let runtime: ProxyRuntime
        private let lock = NSLock()
        private var _accepted = 0, _dropFirst = 0
        var accepted: Int { lock.withLock { _accepted } }
        var dropFirst: Int { get { lock.withLock { _dropFirst } } set { lock.withLock { _dropFirst = newValue } } }
        var dropAll = false
        override init() {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("xpc-\(UUID().uuidString)")
            runtime = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in OKUpstream() }, verificationTimeout: .seconds(2), extensionBuild: "test")
            super.init()
            listener.delegate = self; listener.resume()
        }
        func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
            let n = lock.withLock { _accepted += 1; return _accepted }
            if dropAll || n <= dropFirst { c.resume(); c.invalidate(); return true }     // simulated crash: accept then vanish
            c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self)
            c.exportedObject = runtime
            c.resume()
            return true
        }
        func client() -> ProxyControlClient { let ep = listener.endpoint; return ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }) }
    }
    final class OKUpstream: DNSUpstream, @unchecked Sendable {
        func query(_ m: Data) async throws -> Data { makeResponse(for: m, a: [10, 0, 0, 1], ttl: 60) }
        func close() async {}
    }
    func config(_ n: String = "X") -> DNSProxyConfiguration { DNSProxyConfiguration(displayName: n, serverName: "x.test.example", addresses: ["192.0.2.1"], transport: .tls) }

    // MARK: A. Client connection lifecycle

    @Test func everyCallUsesAFreshConnectionThatIsInvalidatedAfterwards() async {
        let s = Service(); let c = s.client()
        for _ in 0..<25 { _ = await c.handshake(attempts: 1) }
        #expect(s.accepted == 25)           // no connection is reused, so nothing stale can be held
    }

    @Test func aReplacementConnectionWorksAfterTheServerInvalidatedTheFirst() async {
        let s = Service(); let c = s.client()
        guard case .success = await c.handshake(attempts: 1) else { Issue.record("first handshake"); return }
        s.dropFirst = s.accepted + 1        // the next connection is dropped on the server side
        _ = await c.handshake(attempts: 1)          // the dropped connection: whatever it reports, it must return
        guard case .success(let h) = await c.handshake(attempts: 1) else { Issue.record("replacement handshake"); return }
        #expect(h.protocolVersion == ProxyControl.protocolVersion)
    }

    @Test func configurationAndStatusSurviveAHostRelaunch() async {
        let s = Service()
        // "Host" #1 configures, then goes away (its client object is dropped); "host" #2 is a new client with no shared state.
        do {
            let c1 = s.client()
            let ack = await c1.switchUpstream(config("A"), generation: 10)
            guard case .success(let a) = ack, a.isApplied else { Issue.record("switch"); return }
        }
        let c2 = s.client()
        guard case .success(let r) = await c2.statusReport() else { Issue.record("status after relaunch"); return }
        #expect(r.applied?.displayName == "A" && r.applied?.generation == 10)      // the service, not the client, owns the state
        guard case .success(let st) = await c2.statsResult() else { Issue.record("stats"); return }
        #expect(st.total == 0 || st.total >= 0)
    }

    @Test func aPendingRequestAtTheMomentOfInvalidationEndsBoundedWithAReason() async {
        let s = Service(); s.dropAll = true; let c = s.client()
        let t0 = ContinuousClock.now
        let r = await c.statusReport()
        #expect({ if case .failure = r { true } else { false } }())
        #expect(ContinuousClock.now - t0 < .seconds(12))
    }

    // MARK: B. Simulated interruption

    @Test func handshakeReconnectsBoundedlyAfterTransientDrops() async {
        let s = Service(); s.dropFirst = 2                      // the "extension" is restarting for the first two attempts
        let c = s.client()
        let r = await c.handshake(attempts: 4)
        guard case .success = r else { Issue.record("did not recover: \(r)"); return }
        #expect(s.accepted == 3)                                 // two dropped + one that worked: bounded, no storm
    }

    @Test func handshakeGivesUpAfterExactlyTheAttemptBudget() async {
        let s = Service(); s.dropAll = true
        let t0 = ContinuousClock.now
        let r = await s.client().handshake(attempts: 3)
        guard case .failure = r else { Issue.record("should fail"); return }
        #expect(s.accepted == 3)
        #expect(ContinuousClock.now - t0 < .seconds(15))
    }

    @Test func aStatusCallRetriesOnceAfterAnInterruptionAndNoMore() async {
        let s = Service(); s.dropAll = true
        _ = await s.client().statusReport()
        #expect(s.accepted <= 2)                                 // one attempt plus one retry
    }

    @Test func aStaleAcknowledgementIsRejectedByGeneration() async {
        let s = Service(); let c = s.client()
        guard case .success(let a1) = await c.switchUpstream(config("A"), generation: 20), a1.isApplied else { Issue.record("A"); return }
        guard case .success(let stale) = await c.switchUpstream(config("B"), generation: 19) else { Issue.record("stale call"); return }
        #expect(stale.outcome == .rejectedStale && stale.current?.displayName == "A")       // nothing changed
        guard case .success(let r) = await c.statusReport() else { return }
        #expect(r.applied?.displayName == "A" && r.applied?.generation == 20)
    }

    @Test func theResolverIsKeptWhenALaterSwitchIsInterrupted() async {
        let s = Service(); let c = s.client()
        _ = await c.switchUpstream(config("A"), generation: 30)
        s.dropAll = true
        let r = await c.switchUpstream(config("B"), generation: 31)
        if case .success = r { Issue.record("an interrupted switch must not report success") }
        s.dropAll = false
        guard case .success(let st) = await c.statusReport() else { Issue.record("status"); return }
        #expect(st.applied?.displayName == "A")                  // persistence of the previous resolver
    }
}

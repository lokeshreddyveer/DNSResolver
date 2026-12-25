import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSDiagnostics
@testable import DNSProxyCore
@testable import PlatformMacOS

// Phase 6 Batch D: the lookup tool's Fresh answer, and temporary query inspection. In-process resolvers only; nothing reaches the network,
// every runtime has its own temporary store, and every name is a reserved example name.

func p6dFresh(_ p: DNSFilterPipeline, _ name: String, _ type: UInt16 = 1) async -> DiagnosticLookupResult {
    let trace = LookupTrace(diagnostic: true, fresh: true), n = Array(name.utf8)
    let reply = await p.diagnosticResolve(Data(DiagnosticLookup.query(name: n, qtype: type)), trace: trace)
    var r = DiagnosticLookup.result(id: 1, name: n, qtype: type, reply: reply, trace: trace.state, micros: 0)
    r.fresh = true
    return r
}

/// Answers with the address set now, or times out at once when `failing` (no deadline wait).
final class P6DResolver: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var _last: UInt8 = 1, _failing = false, _calls = 0
    var last: UInt8 { get { lock.withLock { _last } } set { lock.withLock { _last = newValue } } }
    var failing: Bool { get { lock.withLock { _failing } } set { lock.withLock { _failing = newValue } } }
    var calls: Int { lock.withLock { _calls } }
    func query(_ m: Data) async throws -> Data {
        let (fail, last) = lock.withLock { _calls += 1; return (_failing, _last) }
        if fail { throw DNSProxyError.timeout }
        return makeResponse(for: m, a: [192, 0, 2, last])
    }
    func close() async {}
}

final class P6DBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock(); private var v: [T] = []
    func add(_ x: T) { lock.withLock { v.append(x) } }
    var all: [T] { lock.withLock { v } }
}

func p6dInspect(_ rt: ProxyRuntime, _ r: QueryInspectionRequest) async -> QueryInspectionSnapshot? {
    let d: Data? = await withCheckedContinuation { c in rt.inspection(try! JSONEncoder().encode(r)) { c.resume(returning: $0) } }
    return d.flatMap { try? JSONDecoder.iso.decode(QueryInspectionSnapshot.self, from: $0) }
}

@Suite struct Phase6FreshAnswerTests {
    @Test func aFreshAnswerNeitherReadsNorChangesTheCache() async {
        let up = P6DResolver()
        let p = p6cPipeline(up)
        _ = await p.resolve(stabQuery("www.example"))                          // an app's answer is cached: 192.0.2.1
        let stored = p.cacheSummary().stored
        up.last = 2                                                             // the record changed at the resolver
        let fresh = await p6dFresh(p, "www.example")
        #expect(fresh.source == .exchange && fresh.cache == .bypassed && fresh.records.map(\.value) == ["192.0.2.2"] && up.calls == 2)
        #expect(p.cacheSummary().stored == stored, "nothing was stored")
        let cached = await p6cLookup(p, "www.example")
        #expect(cached.source == .cache && cached.records.map(\.value) == ["192.0.2.1"], "the ordinary cache still holds the app's answer")
        // A name not cached yet stays uncached after a Fresh answer.
        _ = await p6dFresh(p, "new.example")
        let after = await p6cLookup(p, "new.example")
        #expect(after.source == .exchange && up.calls == 4)
        #expect(p.stats().total == 1 && p.upstreamHealth().consecutiveAnswers == 1, "only the app's query is counted or recorded as health")
    }

    @Test func aFreshAnswerNeverJoinsAnExchangeInFlight() async {
        let held = P6CHeld(), p = p6cPipeline(held)
        let app = Task { await p.resolve(stabQuery("shared.example")) }
        await held.waitForSent(1)
        let fresh = Task { await p6dFresh(p, "shared.example") }
        await held.waitForSent(2)
        held.release()
        let r = await fresh.value; _ = await app.value
        #expect(held.sent == 2 && r.source == .exchange && r.cache == .bypassed)
        // And nobody joins it: an app's query arriving while a Fresh answer is in flight makes its own exchange.
        let held2 = P6CHeld(), p2 = p6cPipeline(held2)
        let fresh2 = Task { await p6dFresh(p2, "own.example") }
        await held2.waitForSent(1)
        let app2 = Task { await p2.resolve(stabQuery("own.example")) }
        await held2.waitForSent(2)
        held2.release()
        _ = await fresh2.value; _ = await app2.value
        #expect(held2.sent == 2 && p2.p6Traffic.sharedLookups == 0)
    }

    @Test func aFreshAnswerAsksAgainAfterARememberedFailure() async {
        let up = P6DResolver(); up.failing = true
        let p = p6cPipeline(up)
        _ = await p.resolve(stabQuery("flaky.example"))                         // remembered (RFC 9520)
        let remembered = await p6cLookup(p, "flaky.example")
        #expect(remembered.source == .rememberedFailure && up.calls == 1)
        up.failing = false
        let fresh = await p6dFresh(p, "flaky.example")
        #expect(fresh.decision == .resolverAnswer && fresh.source == .exchange && up.calls == 2)
        #expect(await p6cLookup(p, "flaky.example").source == .rememberedFailure, "the remembered failure is left as it was for apps")
    }

    @Test func localDecisionsStayLocalAndTheAnswerStageStillApplies() async {
        let up = MockUpstream { makeResponse(for: $0, cnames: ["tracker-cdn.example"], a: [192, 0, 2, 9]) }
        let p = p6cPipeline(up, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true, rebindingProtection: true),
                            rules: "||blocked.example^\n||rw.example^$dnsrewrite=192.0.2.55\n||tracker-cdn.example^\n")
        let blocked = await p6dFresh(p, "ads.blocked.example")
        #expect(blocked.decision == .blockedByRule && blocked.source == .local && blocked.cache == nil)
        let rewritten = await p6dFresh(p, "rw.example")
        #expect(rewritten.decision == .rewritten && rewritten.source == .local && up.calls == 0)
        let answerRule = await p6dFresh(p, "www.example")
        #expect(answerRule.decision == .blockedByAnswerRule && up.calls == 1)
        let rebind = await p6dFresh(p6cPipeline(MockUpstream { makeResponse(for: $0, a: [192, 168, 1, 5]) },
                                                runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true, rebindingProtection: true)), "printer.example")
        #expect(rebind.decision == .blockedByRebindingProtection && rebind.cache == .bypassed)
    }

    @Test func routesAndExceptionsHoldForAFreshAnswer() async {
        let main = MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 1]) }
        let office = MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 30]) }
        let p = p6cPipeline(main, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true,
                                                 temporaryExceptions: [.init(domain: "ads.example", until: Date().addingTimeInterval(600))]),
                            rules: "||ads.example^\n")
        p.setRoutes(RouteCompiler.compile(forwarders: [(domain: "corp.example", upstream: office, name: "Office")], previous: .empty).routes)
        let routed = await p6dFresh(p, "host.corp.example")
        #expect(routed.route == .privateNetwork && routed.resolverName == "Office" && office.calls == 1 && main.calls == 0)
        let excepted = await p6dFresh(p, "ads.example")
        #expect(excepted.exception == .temporary && excepted.decision == .resolverAnswer && main.calls == 1)
    }

    @Test func theRuntimeTakesFreshFromTheRequestAndKeepsTheLimits() async throws {
        let up = MockUpstream { makeResponse(for: $0) }
        let rt = p6cRuntime(up)
        _ = await rt.pipeline.resolve(stabQuery("www.example"))
        let body = try JSONEncoder().encode(DiagnosticLookupRequest(id: 1, name: "www.example", qtype: 1, fresh: true))
        let r = await p6cAsk(rt, body)
        #expect(r?.fresh == true && r?.cache == .bypassed && r?.source == .exchange && up.calls == 2)
        for i in 2...10 { _ = await p6cAsk(rt, try JSONEncoder().encode(DiagnosticLookupRequest(id: UInt64(i), name: "n\(i).example", qtype: 1, fresh: true))) }
        let eleventh = await p6cAsk(rt, try JSONEncoder().encode(DiagnosticLookupRequest(id: 11, name: "x.example", qtype: 1, fresh: true)))
        #expect(eleventh?.status == .rateLimited, "Fresh answers share the ten-a-minute limit")
        // A request from an app that does not know the field is an ordinary lookup.
        let old = #"{"id":12,"name":"www.example","qtype":1}"#
        #expect((try? JSONDecoder().decode(DiagnosticLookupRequest.self, from: Data(old.utf8)))?.fresh == false)
    }

    @Test func theResultSaysItWasAFreshAnswer() {
        var r = DiagnosticLookupResult(id: 1, status: .completed, qtype: 1)
        r.name = "www.example"; r.decision = .resolverAnswer; r.source = .exchange; r.cache = .bypassed; r.answer = .positive; r.rcode = 0; r.fresh = true
        let p = LookupPresentation(r)
        #expect(p.badge == "Fresh answer from the resolver")
        #expect(p.rows.first { $0.id == "lookup.cache" }?.value == "Not read or written (Fresh answer)")
        #expect(p.rows.first { $0.id == "lookup.source" }?.value.contains("for this lookup alone") == true)
        #expect(p.notes.contains { $0.hasPrefix("Fresh answer: this lookup went to the resolver") })
        #expect(p.copyText.hasPrefix("Lookup: www.example · A · Fresh answer from the resolver"))
        // Owner, 2026-12-19: a name decided on this Mac is not a fresh answer from the resolver, and says so; nor is one that got no reply.
        var local = r; local.decision = .blockedByRule; local.source = .local; local.answer = nil; local.cache = nil
        let lp = LookupPresentation(local)
        #expect(lp.badge == "Blocked on this Mac · resolver not asked" && lp.notes.contains { $0.contains("nothing was sent to the resolver") })
        var rewritten = local; rewritten.decision = .rewritten
        #expect(LookupPresentation(rewritten).badge == "Decided on this Mac · resolver not asked")
        var failed = r; failed.decision = .failed; failed.answer = nil; failed.failure = FailureCause.timeout
        #expect(LookupPresentation(failed).badge == "Fresh answer asked · no reply from the resolver")
        r.fresh = false; r.source = .cache; r.cache = .hit
        #expect(LookupPresentation(r).badge == "From the cache")
    }
}

@Suite struct Phase6InspectorTests {
    func entry(_ name: String, source: DiagnosticLookupResult.Source = .exchange) -> QueryInspectionEntry {
        var e = QueryInspectionEntry(seq: 0, time: Date(), name: name, qtype: 1); e.source = source; e.decision = .resolverAnswer; e.answer = .positive; return e
    }

    @Test func offByDefaultAndNothingIsKeptWhileOff() async {
        let up = MockUpstream { makeResponse(for: $0) }
        let p = p6cPipeline(up)
        _ = await p.resolve(stabQuery("www.example"))
        #expect(!p.inspector.isActive && p.inspector.status() == nil)
        let s = p.inspector.snapshot()
        #expect(s.session == nil && s.entries.isEmpty && s.held == 0)
    }

    @Test func expiryRunsOnMonotonicTimeAndErasesEverything() {
        let clock = P6CClock()
        let i = QueryInspector(now: { clock.now })
        let sessions = P6DBox<UInt64?>()
        i.attach { sessions.add($0) }
        let s = i.start(wall: Date(timeIntervalSince1970: 0))                 // a wall clock far in the past changes nothing
        let id = s.session!
        i.record(session: id, entry("a.example"))
        #expect(i.status()?.remainingSeconds == 900 && i.snapshot().held == 1)
        clock.advance(.seconds(899))
        #expect(i.isActive && i.status()?.remainingSeconds == 1)
        clock.advance(.seconds(1))                                              // 15 minutes of monotonic time, asleep or awake
        #expect(!i.isActive && i.snapshot().entries.isEmpty && i.status() == nil)
        i.record(session: id, entry("late.example"))
        #expect(i.snapshot().held == 0, "an entry for an ended capture is dropped")
        #expect(sessions.all == [id, nil], "the pipeline was told when it started and when it ended")
        // A sleep longer than the capture: the first use after waking ends it.
        let j = QueryInspector(now: { clock.now })
        let k = j.start().session!
        clock.advance(.seconds(3600))
        j.record(session: k, entry("after-wake.example"))
        #expect(!j.isActive && j.snapshot().held == 0)
    }

    @Test func theCaptureEndsOnTimeWithoutAnyUse() async {
        let i = QueryInspector(duration: .milliseconds(150))
        let sessions = P6DBox<UInt64?>()
        i.attach { sessions.add($0) }
        let id = i.start().session!
        i.record(session: id, entry("a.example"))
        for _ in 0..<200 where sessions.all.count < 2 { try? await Task.sleep(for: .milliseconds(10)) }
        #expect(sessions.all == [id, nil], "ended by its own timer, with no fetch or query")
    }

    @Test func stopClearAndGenerations() {
        let i = QueryInspector()
        let s = i.start()
        let id = s.session!
        #expect(i.start().session == id, "Start while running keeps the capture")
        for n in 0..<3 { i.record(session: id, entry("n\(n).example")) }
        let before = i.snapshot(session: id, generation: s.generation, after: 0)
        #expect(!before.complete && before.entries.map(\.seq) == [1, 2, 3])
        #expect(i.snapshot(session: id, generation: s.generation, after: 2).entries.map(\.seq) == [3])
        let cleared = i.clear()
        #expect(cleared.session == id && cleared.generation == s.generation + 1 && cleared.held == 0)
        let stale = i.snapshot(session: id, generation: s.generation, after: 3)
        #expect(stale.complete, "a reader of the earlier generation gets the whole (empty) list, never its old entries")
        i.record(session: id, entry("x.example"))
        #expect(i.snapshot(session: id, generation: cleared.generation, after: 0).entries.map(\.seq) == [4])
        let stopped = i.stop()
        #expect(stopped.session == nil && stopped.entries.isEmpty && !i.isActive && stopped.generation > cleared.generation)
        let next = i.start()
        #expect(next.session != id && next.held == 0, "a new capture starts empty, with a new session")
    }

    @Test func theBufferKeepsTheNewest200() {
        let i = QueryInspector()
        let id = i.start().session!
        for n in 1...230 { i.record(session: id, entry("n\(n).example")) }
        let s = i.snapshot()
        #expect(s.held == 200 && s.rolledOver == 30 && s.oldestSeq == 31 && s.latestSeq == 230)
        #expect(s.entries.map(\.seq) == Array(31...230))
        #expect(s.entries.first?.name == "n31.example" && s.entries.last?.name == "n230.example")
    }

    @Test func requestsAreBounded() async {
        let rt = p6cRuntime(MockUpstream { makeResponse(for: $0) })
        func ask(_ d: Data) async -> Data? { await withCheckedContinuation { c in rt.inspection(d) { c.resume(returning: $0) } } }
        #expect(await ask(Data(repeating: 0x20, count: 600)) == nil)
        #expect(await ask(Data("{}".utf8)) == nil)
        #expect(await ask(Data(#"{"command":"delete"}"#.utf8)) == nil)
        #expect(!rt.pipeline.inspector.isActive)
    }
}

@Suite(.serialized) struct Phase6InspectionPipelineTests {
    @Test func everyQueryIsObservedAsItHappenedAndStillCounted() async {
        let up = MockUpstream { q in
            let p = DNSWire.parse([UInt8](q))!
            return String(decoding: p.qname, as: UTF8.self).hasPrefix("nope") ? makeResponse(for: q, a: nil, rcode: 3, soaMin: 60) : makeResponse(for: q)
        }
        let p = p6cPipeline(up, runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true), rules: "||blocked.example^\n")
        p.inspector.start()
        _ = await p.resolve(stabQuery("www.example"))
        _ = await p.resolve(stabQuery("www.example"))
        _ = await p.resolve(stabQuery("ads.blocked.example"))
        _ = await p.resolve(stabQuery("nope.example"))
        let e = p.inspector.snapshot().entries
        #expect(e.map(\.name) == ["www.example", "www.example", "ads.blocked.example", "nope.example"])
        #expect(e[0].source == .exchange && e[0].cache == .miss && e[0].resolverName == "Witness · DNS over TLS" && e[0].rcode == 0 && e[0].route == .mainResolver)
        #expect(e[1].source == .cache && e[1].cache == .hit)
        #expect(e[2].decision == .blockedByRule && e[2].source == .local && e[2].resolverName == nil && e[2].answer == nil)
        #expect(e[3].answer == .nxdomain && e[3].rcode == 3 && e[3].decision == .resolverAnswer)
        #expect(e.allSatisfy { !$0.fromLookupTool && $0.qtype == 1 })
        #expect(p.stats().total == 4 && p.stats().blocked == 1 && p.stats().cached == 1, "observed queries are counted exactly as before")
        #expect(p.upstreamHealth().consecutiveAnswers == 2)
    }

    @Test func lookupToolEntriesAreMarkedAndNotCounted() async {
        let p = p6cPipeline(MockUpstream { makeResponse(for: $0) })
        p.inspector.start()
        _ = await p6cLookup(p, "tool.example")
        _ = await p6dFresh(p, "fresh.example")
        let e = p.inspector.snapshot().entries
        #expect(e.count == 2 && e.allSatisfy(\.fromLookupTool) && e[1].fresh && !e[0].fresh && e[1].cache == .bypassed)
        #expect(p.stats().total == 0)
    }

    @Test func aCaptureThatEndsWhileALookupIsInFlightGetsNoEntry() async {
        let held = P6CHeld(), p = p6cPipeline(held)
        p.inspector.start()
        let app = Task { await p.resolve(stabQuery("late.example")) }
        await held.waitForSent(1)
        p.inspector.stop()
        let next = p.inspector.start()                                         // even a new capture does not take the old session's query
        held.release(); _ = await app.value
        #expect(p.inspector.snapshot().held == 0 && next.session != nil)
    }

    @Test func concurrentQueriesFillTheBufferWithUniqueOrderedEntries() async {
        let p = p6cPipeline(MockUpstream { makeResponse(for: $0) }, runtime: .init(enabled: false, blockMode: .nxdomain, cacheEnabled: false))
        p.inspector.start()
        await withTaskGroup(of: Void.self) { g in
            for n in 0..<300 { g.addTask { _ = await p.resolve(stabQuery("c\(n).example")) } }
        }
        let s = p.inspector.snapshot()
        #expect(s.held == 200 && s.rolledOver == 100 && Set(s.entries.map(\.seq)).count == 200)
        #expect(zip(s.entries, s.entries.dropFirst()).allSatisfy { $0.seq < $1.seq })
        #expect(p.stats().total == 300)
    }

    @Test func resolverAndPolicyChangesAreObservedAndTheCaptureGoesOn() async {
        let a = MockUpstream { makeResponse(for: $0) }, b = MockUpstream { makeResponse(for: $0) }
        let p = p6cPipeline(a)
        let id = p.inspector.start().session
        _ = await p.resolve(stabQuery("one.example"))
        p.setUpstream(b, name: "Second · DNS over HTTPS")
        _ = await p.resolve(stabQuery("two.example"))
        p.setPolicy(filter: compiled("||three.example^\n"), runtime: .init(enabled: true, blockMode: .nxdomain, cacheEnabled: true))
        _ = await p.resolve(stabQuery("three.example"))
        let e = p.inspector.snapshot().entries
        #expect(p.inspector.status()?.session == id && e.count == 3)
        #expect(e[0].resolverName == "Witness · DNS over TLS" && e[1].resolverName == "Second · DNS over HTTPS" && e[2].decision == .blockedByRule)
    }

    @Test func stoppingTheProxyOrRestartingTheExtensionEndsTheCapture() async {
        let rt = p6cRuntime(MockUpstream { makeResponse(for: $0) })
        rt.pipeline.inspector.start()
        _ = await rt.pipeline.resolve(stabQuery("www.example"))
        rt.pipeline.stop()
        #expect(!rt.pipeline.inspector.isActive && rt.pipeline.inspector.snapshot().entries.isEmpty)
        let restarted = p6cRuntime(MockUpstream { makeResponse(for: $0) })     // a new extension process: nothing resumes
        #expect(!restarted.pipeline.inspector.isActive)
        #expect(await restarted.statusReport().inspection == nil)
    }

    /// Owner, 2026-12-19: quitting the app ends the capture. It belongs to the connection that started it; when that connection ends
    /// (the app closes it, quits, is force-quit or crashes) the DNS proxy stops it and erases the entries. No heartbeat is involved.
    @Test func aCaptureEndsWithTheConnectionThatStartedIt() async {
        let s = XPCLifecycleTests.Service()
        s.runtime.pipeline.setUpstream(XPCLifecycleTests.OKUpstream(), name: "Test · DNS over TLS")
        guard let channel = s.client().inspectionChannel(onLost: {}), case .success(let on) = await channel.start(), let id = on.session
        else { Issue.record("start on a channel"); return }
        _ = await s.runtime.pipeline.resolve(stabQuery("www.example"))
        // Reads on other connections (the screen's refresh) do not end it.
        guard case .success(let read) = await s.client().inspection(.init(command: .fetch, session: id, generation: on.generation)) else { Issue.record("fetch"); return }
        #expect(read.entries.map(\.name) == ["www.example"] && s.runtime.pipeline.inspector.isActive)
        #expect(s.runtime.inspectionOwners.ownerSession == id)
        channel.end()                                                            // what quitting does
        var waited = 0
        while s.runtime.pipeline.inspector.isActive, waited < 200 { try? await Task.sleep(for: .milliseconds(10)); waited += 1 }
        #expect(!s.runtime.pipeline.inspector.isActive && s.runtime.pipeline.inspector.snapshot().entries.isEmpty, "ended and erased")
        #expect(await s.runtime.statusReport().inspection == nil && s.runtime.inspectionOwners.ownerSession == nil)
        // Start is refused on a one-reply connection (it would end with the reply), so nothing can start a capture nobody holds.
        if case .success = await s.client().inspection(.init(command: .start)) { Issue.record("Start on a one-reply connection") }
        #expect(!s.runtime.pipeline.inspector.isActive)
    }

    @Test func aStartWhoseConnectionIsGoneEndsAtOnceAndTheAppHearsOfALostChannel() async {
        let owners = ProxyRuntime.InspectionOwners()
        let a = NSObject(), b = NSObject()
        let ka = ObjectIdentifier(a), kb = ObjectIdentifier(b)
        let sa = owners.register(ka), sb = owners.register(kb)
        #expect(owners.bind(ka, session: 7) && owners.ownerSession == 7)
        #expect(owners.ended(kb, sb) == nil, "another connection ending leaves the capture alone")
        #expect(owners.ended(ka, sa) == 7 && owners.ownerSession == nil, "its own connection ending ends it")
        #expect(!owners.bind(ka, session: 8), "a Start whose connection already closed is not kept")
        #expect(owners.bind(nil, session: 9), "in-process use (no connection): only the 15-minute limit applies")
        _ = (a, b)
        // The DNS proxy side dropping the channel: Start fails and the app is told, once.
        let s = XPCLifecycleTests.Service(); s.dropAll = true
        let told = P6DBox<Bool>()
        guard let channel = s.client().inspectionChannel(onLost: { told.add(true) }) else { Issue.record("channel"); return }
        if case .success = await channel.start(timeout: 2) { Issue.record("a dropped channel started a capture") }
        #expect(!channel.isOpen && told.all.count <= 1)
        #expect(!s.runtime.pipeline.inspector.isActive)
    }

    @Test func aLaterRunStopsACaptureItDidNotStartAndClosesAChannelWhoseCaptureEnded() {
        #expect(InspectionOwnership.decide(reported: nil, held: nil, settled: true) == .keep)
        #expect(InspectionOwnership.decide(reported: 5, held: 5, settled: true) == .keep)
        #expect(InspectionOwnership.decide(reported: 5, held: nil, settled: true) == .stopUnowned, "never adopted")
        #expect(InspectionOwnership.decide(reported: nil, held: 5, settled: true) == .closeChannel)
        #expect(InspectionOwnership.decide(reported: 6, held: 5, settled: true) == .stopUnownedAndCloseChannel)
        #expect(InspectionOwnership.decide(reported: 5, held: nil, settled: false) == .keep, "a report asked for before Start finished decides nothing")
        #expect(InspectionOwnership.decide(reported: nil, held: 5, settled: false) == .keep)
    }

    @Test func overXPCAndOnlyForTheSignedApp() async {
        let s = XPCLifecycleTests.Service()
        s.runtime.pipeline.setUpstream(XPCLifecycleTests.OKUpstream(), name: "Test · DNS over TLS")
        guard let channel = s.client().inspectionChannel(onLost: {}), case .success(let on) = await channel.start(), let id = on.session
        else { Issue.record("start over XPC"); return }
        _ = await s.runtime.pipeline.resolve(stabQuery("xpc.example"))
        guard case .success(let read) = await s.client().inspection(.init(command: .fetch, session: id, generation: on.generation, after: 0)) else { Issue.record("fetch"); return }
        #expect(read.entries.map(\.name) == ["xpc.example"] && !read.complete)
        guard case .success(let off) = await s.client().inspection(.init(command: .stop)) else { Issue.record("stop"); return }
        #expect(off.session == nil && off.entries.isEmpty)
        channel.end()

        let rt = p6cRuntime(MockUpstream { makeResponse(for: $0) })
        let listener = NSXPCListener.anonymous()
        listener.setConnectionCodeSigningRequirement(ProxyRuntime.appRequirement)
        listener.delegate = rt; listener.resume()
        let ep = listener.endpoint
        let c = ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) })
        if let ch = c.inspectionChannel(onLost: {}), case .success = await ch.start(timeout: 2) { Issue.record("refused peer answered") }
        #expect(!rt.pipeline.inspector.isActive)
        listener.invalidate()
    }

    @Test func capturedNamesStayOutOfTheReportTheLogAndEveryCounter() async throws {
        let rt = p6cRuntime(MockUpstream { makeResponse(for: $0) })
        rt.pipeline.inspector.start()
        let planted = "p6d-planted-secret.example"
        _ = await rt.pipeline.resolve(stabQuery(planted))
        _ = await p6cAsk(rt, planted, 1, id: 5)
        #expect(rt.pipeline.inspector.snapshot().entries.filter { $0.name == planted }.count == 2)
        let report = String(decoding: try JSONEncoder.iso.encode(await rt.statusReport()), as: UTF8.self)
        #expect(!report.contains("p6d-planted") && report.contains("\"inspection\""))
        #expect(!rt.diagnostics.recent(400).contains { "\($0)".contains("p6d-planted") })
        rt.pipeline.inspector.stop()
        #expect(!String(decoding: try JSONEncoder.iso.encode(rt.pipeline.inspector.snapshot()), as: UTF8.self).contains("p6d-planted"))
    }

    @Test func entriesAreBoundedAndNamesEscaped() {
        var q = stabQuery("x.example")
        var name: [UInt8] = []
        for n in [63, 63, 63, 61] { name += [UInt8(n)] + [UInt8](repeating: 0x61, count: n) }      // 255 bytes on the wire, the most a name has
        name += [0]
        q = Data(Array(q.prefix(12)) + name + [0, 1, 0, 1])
        let p = DNSWire.parse([UInt8](q))
        var t = LookupTrace.State(); t.resolverName = String(repeating: "R", count: 500); t.signals.edeMask = UInt64.max
        t.answer = .some(.providerFiltered)
        if let p {
            let e = QueryInspectionEntry.observed(p, reply: nil, trace: t, micros: 1, fromLookupTool: false, fresh: false)
            #expect(e.name.utf8.count <= 255 && e.resolverName?.count == 120 && e.resolverEDE.count == 8)
        } else { Issue.record("a 255-byte name parses") }
        let odd = DNSWire.parse([UInt8](Data(Array(stabQuery("x.example").prefix(12)) + [3, 0x61, 0x0A, 0x62, 0] + [0, 1, 0, 1])))!
        #expect(QueryInspectionEntry.observed(odd, reply: nil, trace: .init(), micros: 0, fromLookupTool: false, fresh: false).name == "a\\010b")
    }
}

@Suite struct Phase6InspectionPresentationTests {
    func e(_ seq: UInt64, _ name: String, _ build: (inout QueryInspectionEntry) -> Void = { _ in }) -> QueryInspectionEntry {
        var x = QueryInspectionEntry(seq: seq, time: Date(timeIntervalSince1970: 1_800_000_000), name: name, qtype: 1)
        x.decision = .resolverAnswer; x.source = .exchange; x.answer = .positive; x.rcode = 0; x.resolverName = "Example · DNS over HTTPS"; x.micros = 12_000
        build(&x); return x
    }
    func snap(_ session: UInt64?, _ gen: UInt64, _ entries: [QueryInspectionEntry], complete: Bool = true) -> QueryInspectionSnapshot {
        var s = QueryInspectionSnapshot(session: session, generation: gen)
        s.entries = entries; s.complete = complete; s.held = entries.count
        s.oldestSeq = entries.first?.seq; s.latestSeq = entries.last?.seq ?? 0; s.remainingSeconds = 600
        return s
    }

    @Test func rowsSayWhatHappenedAndWhoDecided() {
        let answered = InspectionRow(e(1, "www.example"))
        #expect(answered.outcome == "Answered" && answered.category == .answered && answered.detail.hasPrefix("Asked the resolver · Example · DNS over HTTPS · 12 ms"))
        let local = InspectionRow(e(2, "ads.example") { $0.decision = .blockedByRule; $0.source = .local; $0.answer = nil; $0.resolverName = nil })
        #expect(local.outcome == "Blocked by your filtering" && local.category == .blockedHere && !local.detail.contains("Example"))
        let provider = InspectionRow(e(3, "p.example") { $0.answer = .providerFiltered; $0.resolverEDE = [15] })
        #expect(provider.outcome == "Blocked by the resolver" && provider.category == .blockedByResolver && provider.marks.contains("EDE 15"))
        let suspected = InspectionRow(e(4, "z.example") { $0.answer = .suspectedBlocked })
        #expect(suspected.outcome == "Possibly blocked by the resolver" && suspected.category == .blockedByResolver)
        let failed = InspectionRow(e(5, "t.example") { $0.decision = .failed; $0.answer = nil; $0.failure = FailureCause.timeout })
        #expect(failed.outcome == "No answer: the resolver timed out" && failed.category == .failed)
        let tool = InspectionRow(e(6, "w.example") { $0.fromLookupTool = true; $0.fresh = true; $0.exception = .temporary; $0.route = .privateNetwork })
        #expect(tool.marks == ["Lookup tool", "Fresh answer from the resolver", "Temporary exception", "Private network route"] && tool.spoken.contains("Lookup tool"))
        let localFresh = InspectionRow(e(7, "x.example") { $0.fresh = true; $0.decision = .blockedByRule; $0.source = .local; $0.answer = nil })
        #expect(localFresh.marks == ["Blocked on this Mac · resolver not asked"])
    }

    @Test func searchAndFilterNarrowTheList() {
        let rows = [e(3, "ads.example") { $0.decision = .blockedByRule; $0.source = .local; $0.answer = nil },
                    e(2, "www.example") { $0.source = .cache }, e(1, "mail.example")].map { InspectionRow($0) }
        #expect(InspectionFilter.apply(rows, cachedIDs: [2], filter: .all, search: "").count == 3)
        #expect(InspectionFilter.apply(rows, cachedIDs: [2], filter: .all, search: " WWW ").map(\.id) == [2])
        #expect(InspectionFilter.apply(rows, cachedIDs: [2], filter: .blocked, search: "").map(\.id) == [3])
        #expect(InspectionFilter.apply(rows, cachedIDs: [2], filter: .fromCache, search: "").map(\.id) == [2])
        #expect(InspectionFilter.apply(rows, cachedIDs: [2], filter: .failed, search: "").isEmpty)
        #expect(InspectionText.remaining(600) == "10 min left" && InspectionText.remaining(30) == "Less than a minute left")
        #expect(InspectionText.held(200, capacity: 200, rolledOver: 12).contains("12 older removed"))
    }

    @Test func staleRepliesNeverRefillAClearedList() {
        var s = InspectionState()
        let t1 = s.begin()
        let first = s.apply(snap(9, 1, [e(1, "a.example"), e(2, "b.example")]), token: t1)
        #expect(first && s.rows.map(\.id) == [2, 1] && s.isActive)
        let fetch = s.begin()                         // a read in flight…
        s.eraseRows(); let clear = s.begin()          // …when the user clears
        let late = s.apply(snap(9, 1, [e(1, "a.example"), e(2, "b.example"), e(3, "c.example")], complete: false), token: fetch)
        #expect(!late && s.rows.isEmpty, "the earlier read is dropped")
        let cleared = s.apply(snap(9, 2, []), token: clear)
        #expect(cleared && s.rows.isEmpty && s.generation == 2)
        // A reply for an older generation of the same capture is ignored even when it is the newest request's.
        let old = s.begin()
        let older = s.apply(snap(9, 1, [e(1, "a.example")]), token: old)
        #expect(!older && s.rows.isEmpty)
        // Incremental: only new entries are added, at the top; rows already shown keep their identity.
        let r1 = s.begin()
        let a1 = s.apply(snap(9, 2, [e(4, "d.example")], complete: false), token: r1)
        #expect(a1 && s.rows.map(\.id) == [4])
        let r2 = s.begin()
        var more = snap(9, 2, [e(4, "d.example"), e(5, "e.example")], complete: false); more.oldestSeq = 4
        let a2 = s.apply(more, token: r2)
        #expect(a2 && s.rows.map(\.id) == [5, 4] && s.latestSeq == 5)
        // Rolled over: entries older than the capture's oldest go.
        let r3 = s.begin()
        var rolled = snap(9, 2, [e(6, "f.example")], complete: false); rolled.oldestSeq = 5; rolled.latestSeq = 6
        let a3 = s.apply(rolled, token: r3)
        #expect(a3 && s.rows.map(\.id) == [6, 5])
        // Ended (stopped, expired, extension gone): nothing is kept.
        let r4 = s.begin()
        let a4 = s.apply(QueryInspectionSnapshot(session: nil, generation: 3), token: r4)
        #expect(a4 && s.rows.isEmpty && !s.isActive)
        // Erased here (leaving the screen): a reply to a request from before is ignored.
        let r5 = s.begin(); s.erase()
        let a5 = s.apply(snap(9, 2, [e(7, "g.example")]), token: r5)
        #expect(!a5 && s.rows.isEmpty)
    }
}

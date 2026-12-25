import CryptoKit
import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 7, Batch 7C: the extension's start decodes the saved filter once, reading the file's bytes in place. The file format, the
// checks, the fallback to the last good generation and the rollback path are the same as before; these pin that.
// Synthetic names and temporary stores only.

private func exc(_ domain: String, for duration: TimeInterval?, at clock: TestClock) -> DomainException {
    DomainException(id: UUID().uuidString, domain: domain, match: .domainAndSubdomains, kind: .local, target: nil,
                    expiry: duration.map { ExceptionExpiry.starting(at: clock.now, for: $0) })
}

@Suite struct Phase7StartupTests {
    func dir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("p7c-\(UUID().uuidString)") }
    let rules = "||ads.example^\n||tracker.example^\n@@||ok.ads.example^\n||*.wild.example^\n/^re[0-9]+\\.example$/\n"
    func settings(_ mode: BlockMode = .nxdomain, routing: RoutingPolicy? = nil) -> Data {
        var r = FilterSettings.Runtime(enabled: true, blockMode: mode, cacheEnabled: false)
        r.routing = routing
        let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]
        return try! e.encode(r)
    }
    let probes = ["ads.example", "x.ads.example", "ok.ads.example", "tracker.example", "a.wild.example", "re42.example", "example.org"]
    func verdicts(_ f: CompiledFilter) -> [FilterVerdict] { probes.map { f.verdict(name: Array($0.utf8), qtype: 1) } }
    func rcode(_ rt: ProxyRuntime, _ name: String) async -> Int {
        guard let r = await rt.pipeline.resolve(makeQuery(name)), r.count > 3 else { return -1 }
        return Int(r[r.startIndex + 3] & 0x0F)
    }
    func runtime(_ d: URL, clock: TestClock? = nil) -> ProxyRuntime {
        let rt = clock.map { c in ProxyRuntime(store: ProxyStore(directory: d), makeUpstream: { _ in HeldUpstream(7, hold: false) }, exceptionClock: { c.now }) }
            ?? ProxyRuntime(store: ProxyStore(directory: d), makeUpstream: { _ in HeldUpstream(7, hold: false) })
        return rt
    }
    func apply(_ rt: ProxyRuntime, _ f: Data, _ s: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in rt.applyPolicy(filter: f, runtime: s, version: v) { c.resume(returning: $0) } }
    }
    /// An envelope written by hand, field by field as the format is documented, so a change to the format fails here.
    func envelope(version: UInt64, filter: Data, runtime: Data) -> Data {
        var d = Data("DNSPOL01".utf8)
        for i in (0..<8).reversed() { d.append(UInt8((version >> (8 * UInt64(i))) & 0xFF)) }
        for n in [filter.count, runtime.count] { for i in (0..<4).reversed() { d.append(UInt8((n >> (8 * i)) & 0xFF)) } }
        d.append(filter); d.append(runtime)
        d.append(Data(SHA256.hash(data: d)))
        return d
    }

    // MARK: one decode, same filter

    @Test func theFilterDecodedWhileValidatingIsTheFilterTheFileHolds() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let store = ProxyStore(directory: d)
        let blob = FilterBlob.encode(compiled(rules))
        try store.savePolicy(filter: blob, runtime: settings(), version: 3)
        let loaded = try #require(store.loadPolicyAndFilter())
        let once = try #require(loaded.filter, "the filter validated on load is returned, not thrown away")
        let separately = try FilterBlob.decode(loaded.policy.filter)
        #expect(loaded.policy.version == 3 && loaded.policy.filter == blob && loaded.policy.runtime == settings())
        #expect(FilterBlob.encode(once) == blob && FilterBlob.encode(separately) == blob)
        #expect(verdicts(once) == verdicts(separately) && once.totalRuleCount == separately.totalRuleCount)
        #expect(verdicts(once)[0] == .blocked && verdicts(once)[2] == .allowed && verdicts(once).last == FilterVerdict.none)
        #expect(store.loadPolicy() == loaded.policy, "loadPolicy is the same generation")
    }

    @Test func aBlobReadInPlaceDecodesTheSameAsACopyWithSegmentsToo() throws {
        let r = FilterAssembler.assemble([], userRules: rules, segments: [.init(id: "group.a", rules: "||seg-a.example^\n"),
                                                                           .init(id: "group.b", rules: "||seg-b.example^\n||*.pat-b.example^\n")])
        let blob = FilterBlob.encode(r.filter)
        // The same bytes at a non-zero offset inside a larger buffer: indexes are the buffer's, not the blob's.
        let host = Data(repeating: 0xA5, count: 37) + blob + Data(repeating: 0x5A, count: 11)
        let slice = host[37..<(37 + blob.count)]
        #expect(slice.startIndex == 37)
        let inPlace = try FilterBlob.decode(slice), copied = try FilterBlob.decode(Data(slice))
        #expect(FilterBlob.encode(inPlace) == blob && FilterBlob.encode(copied) == blob)
        #expect(inPlace.segments.map(\.id) == ["group.a", "group.b"] && verdicts(inPlace) == verdicts(copied))
        let seg = Array("x.seg-b.example".utf8)
        #expect(inPlace.verdict(name: seg, qtype: 1, active: [1]) == .blocked && inPlace.verdict(name: seg, qtype: 1, active: [0]) == FilterVerdict.none)
        // The checks still see exactly the slice: a short one, or one with a changed byte, is refused.
        #expect(throws: FilterBlobError.self) { _ = try FilterBlob.decode(host[37..<(37 + blob.count - 1)]) }
        var bad = host; bad[37 + blob.count / 2] ^= 0x01
        #expect(throws: FilterBlobError.badChecksum) { _ = try FilterBlob.decode(bad[37..<(37 + blob.count)]) }
    }

    @Test func theFileFormatIsUnchanged() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let blob = FilterBlob.encode(compiled(rules))
        try ProxyStore(directory: d).savePolicy(filter: blob, runtime: settings(), version: 0x0102_0304_0506_0708)
        let written = try Data(contentsOf: d.appendingPathComponent("policy.bin"))
        #expect(written == envelope(version: 0x0102_0304_0506_0708, filter: blob, runtime: settings()))
        // And a hand-written envelope is read as before.
        try envelope(version: 9, filter: blob, runtime: settings(.nullAddress)).write(to: d.appendingPathComponent("policy.bin"))
        let p = try #require(ProxyStore(directory: d).loadPolicyAndFilter())
        #expect(p.policy.version == 9 && p.policy.runtime == settings(.nullAddress) && p.filter.map(FilterBlob.encode) == blob)
    }

    // MARK: starts

    @Test func aStartWithAValidSavedPolicyFiltersFromTheFirstQuery() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let blob = FilterBlob.encode(compiled(rules))
        try ProxyStore(directory: d).savePolicy(filter: blob, runtime: settings(), version: 5)
        let rt = runtime(d); rt.loadPersisted()
        #expect(await rcode(rt, "x.ads.example") == 3)
        #expect(await rcode(rt, "re7.example") == 3)
        #expect(await rcode(rt, "ok.ads.example") != 3)
        let report = await rt.statusReport()
        #expect(report.policyVersion == 5 && report.filterRules == compiled(rules).totalRuleCount)
        #expect(report.policyDigest == PolicyFingerprint.blobDigest(blob), "the identity the app compares is the digest of the bytes on disk")
        #expect(report.settingsDigest == PolicyFingerprint.blobDigest(settings()))
    }

    @Test func aStartWithNothingSavedWaitsForTheAppAndFiltersNothing() async {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let rt = runtime(d)
        guard case .failClosed(let rejected, let reason) = rt.start(options: nil) else { Issue.record("not waiting"); return }
        defer { rt.stop() }
        #expect(rejected == nil && reason == ProxyRuntime.awaitingConfigurationReason)
        let report = await rt.statusReport()
        #expect(report.filterRules == 0 && (report.policyVersion ?? 0) == 0 && report.policyDigest == nil)
        #expect(await rcode(rt, "x.ads.example") == 2, "refused: nothing is forwarded while waiting")
    }

    @Test func aDamagedLatestStartsFromTheLastGoodGenerationAndBothDamagedStartsEmpty() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let store = ProxyStore(directory: d)
        let one = FilterBlob.encode(compiled("||one.example^\n"))
        try store.savePolicy(filter: one, runtime: settings(), version: 1)
        try store.savePolicy(filter: FilterBlob.encode(compiled("||two.example^\n")), runtime: settings(), version: 2)
        let latest = d.appendingPathComponent("policy.bin"), previous = d.appendingPathComponent("policy.prev.bin")
        let good = try Data(contentsOf: latest)
        for damaged in [good.prefix(good.count - 9), good.prefix(30), { var b = good; b[b.count - 40] ^= 0x10; return b }()] {
            try Data(damaged).write(to: latest)
            let rt = runtime(d); rt.loadPersisted()
            #expect(await rcode(rt, "one.example") == 3)
            #expect(await rcode(rt, "two.example") != 3, "the previous generation, whole")
            #expect(await rt.statusReport().policyDigest == PolicyFingerprint.blobDigest(one))
        }
        try Data("not an envelope".utf8).write(to: previous)
        let rt = runtime(d); rt.loadPersisted()
        let report = await rt.statusReport()
        #expect(report.filterRules == 0 && (report.policyVersion ?? 0) == 0 && report.policyDigest == nil, "nothing complete: nothing loaded")
        #expect(await rcode(rt, "one.example") != 3)
        #expect(await rcode(rt, "two.example") != 3)
    }

    @Test func aFilterWhoseOwnChecksumFailsIsRefusedInsideASoundEnvelope() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let store = ProxyStore(directory: d)
        let one = FilterBlob.encode(compiled("||one.example^\n"))
        try store.savePolicy(filter: one, runtime: settings(), version: 1)
        try store.savePolicy(filter: FilterBlob.encode(compiled("||two.example^\n")), runtime: settings(), version: 2)
        var inner = FilterBlob.encode(compiled("||two.example^\n")); inner[inner.count / 2] ^= 0x01
        try envelope(version: 2, filter: inner, runtime: settings()).write(to: d.appendingPathComponent("policy.bin"))
        let p = try #require(store.loadPolicyAndFilter())
        #expect(p.policy.version == 1 && p.policy.filter == one, "the envelope's checksum holds, the filter's does not: refused")
        try Data().write(to: d.appendingPathComponent("policy.prev.bin"))
        #expect(store.loadPolicyAndFilter() == nil)
        // Settings that are not valid JSON settings are refused the same way.
        try envelope(version: 3, filter: one, runtime: Data("{}x".utf8)).write(to: d.appendingPathComponent("policy.bin"))
        #expect(store.loadPolicyAndFilter() == nil)
    }

    @Test func aSaveInterruptedAtAnyStepLeavesAGenerationThatStarts() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let store = ProxyStore(directory: d)
        try store.savePolicy(filter: FilterBlob.encode(compiled("||one.example^\n")), runtime: settings(), version: 1)
        try store.savePolicy(filter: FilterBlob.encode(compiled("||two.example^\n")), runtime: settings(), version: 2)
        // Stopped while copying the fallback: a partial temporary copy is left next to sound files.
        try Data(repeating: 0, count: 100).write(to: d.appendingPathComponent("policy.prev.tmp"))
        var rt = runtime(d); rt.loadPersisted()
        #expect(await rcode(rt, "two.example") == 3)
        #expect(await rt.statusReport().policyVersion == 2)
        // Stopped while writing the latest (a torn file under the final name, which the atomic write never leaves, is still survived).
        let latest = d.appendingPathComponent("policy.bin")
        try Data(try Data(contentsOf: latest).prefix(64)).write(to: latest)
        rt = runtime(d); rt.loadPersisted()
        #expect(await rcode(rt, "one.example") == 3)
        #expect(await rt.statusReport().policyVersion == 1)
        // A start interrupted before it finished loading leaves the files as they were: the next one starts the same way.
        rt = runtime(d); rt.loadPersisted()
        #expect(await rcode(rt, "one.example") == 3)
        #expect(FileManager.default.fileExists(atPath: d.appendingPathComponent("policy.prev.tmp").path), "a start does not rewrite the store")
    }

    @Test func theSplitFilesOfAnOlderBuildStillStartWithTheFilter() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let store = ProxyStore(directory: d)
        let blob = FilterBlob.encode(compiled(rules))
        try store.saveFilter(blob)
        try settings().write(to: d.appendingPathComponent("runtime.json"))
        let p = try #require(store.loadPolicyAndFilter())
        #expect(p.policy.version == 0 && p.policy.filter == blob && p.filter.map(FilterBlob.encode) == blob)
        let rt = runtime(d); rt.loadPersisted()
        #expect(await rcode(rt, "x.ads.example") == 3)
        // A damaged older filter: its previous copy, decoded once too.
        try store.saveFilter(FilterBlob.encode(compiled("||newer.example^\n")))
        var b = try Data(contentsOf: d.appendingPathComponent("filter.bin")); b[b.count / 2] ^= 0x01
        try b.write(to: d.appendingPathComponent("filter.bin"))
        #expect(try #require(store.loadPolicyAndFilter()).filter.map(FilterBlob.encode) == blob)
    }

    @Test func aLargeFilterIsDecodedOnceAndServesTheSameVerdicts() throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        var text = ""
        text.reserveCapacity(60_000 * 24)
        for i in 0..<60_000 { text += "||host\(i).large-\(i % 97).example^\n" }
        let blob = FilterBlob.encode(compiled(text))
        try ProxyStore(directory: d).savePolicy(filter: blob, runtime: settings(), version: 1)
        let p = try #require(ProxyStore(directory: d).loadPolicyAndFilter())
        let f = try #require(p.filter)
        #expect(f.totalRuleCount == 60_000 && FilterBlob.encode(f) == blob)
        for i in stride(from: 0, to: 60_000, by: 7_919) {
            #expect(f.verdict(name: Array("host\(i).large-\(i % 97).example".utf8), qtype: 1) == .blocked)
            #expect(f.verdict(name: Array("host\(i).other.example".utf8), qtype: 1) == FilterVerdict.none)
        }
    }

    // MARK: routes and temporary exceptions come back with the filter

    @Test func routesAndTemporaryExceptionsComeBackWithTheFilterAfterARestart() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let c = TestClock()
        let route = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
        let p1 = DNSProxyConfiguration(displayName: "P1", serverName: "p1.resolver.example", addresses: ["192.0.2.41"], port: 853, transport: .tls)
        let routing = RoutingPolicy(routes: [route], targets: ["P1": p1], exceptions: [exc("ads.example", for: 3600, at: c), exc("tracker.example", for: nil, at: c)])
        let blob = FilterBlob.encode(compiled(rules))
        let a = runtime(d, clock: c)
        #expect(await apply(a, blob, settings(routing: routing), 1) == nil)
        c.advance(600)
        let b = runtime(d, clock: c); b.loadPersisted()        // the extension restarts; the app is not needed for this
        let held = b.pipeline.routesInForce()
        #expect(held.source?.routes == [route] && held.source?.exceptions?.count == 2)
        #expect(held.localExceptions?.match(Array("x.ads.example".utf8), at: c.now)?.remaining(at: c.now) == 3000)
        #expect(await rcode(b, "x.ads.example") != 3)
        #expect(await rcode(b, "x.tracker.example") != 3, "excepted, as before the restart")
        #expect(await rcode(b, "re1.example") == 3, "the rest of the filter applies")
        c.advance(3000)
        #expect(await rcode(b, "x.ads.example") == 3, "the exception ended on time")
    }

    // MARK: exception-anchors.json missing

    @Test func noTemporaryExceptionsNeedNoAnchorsFile() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let c = TestClock()
        let anchors = d.appendingPathComponent("exception-anchors.json")
        let a = runtime(d, clock: c)
        #expect(await apply(a, FilterBlob.encode(compiled(rules)), settings(routing: RoutingPolicy(exceptions: [exc("tracker.example", for: nil, at: c)])), 1) == nil)
        #expect(!FileManager.default.fileExists(atPath: anchors.path), "nothing to anchor: none is written")
        c.reboot(after: 100)
        let b = runtime(d, clock: c); b.loadPersisted()
        #expect(!FileManager.default.fileExists(atPath: anchors.path))
        #expect(await rcode(b, "x.ads.example") == 3)
        #expect(await rcode(b, "x.tracker.example") != 3, "the filter and the permanent exception, as saved")
    }

    func left(_ rt: ProxyRuntime, _ name: String, _ c: TestClock) -> TimeInterval? {
        rt.pipeline.routesInForce().localExceptions?.match(Array(name.utf8), at: c.now)?.remaining(at: c.now)
    }

    @Test func aMissingAnchorsFileInTheSameBootChangesNothingAndAfterARestartEndsEarlierExceptions() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let c = TestClock()
        let anchors = d.appendingPathComponent("exception-anchors.json")
        let routing = RoutingPolicy(exceptions: [exc("long.example", for: 3600, at: c), exc("short.example", for: 600, at: c),
                                                 exc("tracker.example", for: nil, at: c)])
        let a = runtime(d, clock: c)
        #expect(await apply(a, Data(), settings(routing: routing), 1) == nil)
        // The same boot: an extension restart with the file gone, and the wall clock set back. Only the continuous clock counts.
        c.advance(300)
        try FileManager.default.removeItem(at: anchors)
        c.setWall(c.now.wall - 5000)
        let b = runtime(d, clock: c); b.loadPersisted()
        #expect(left(b, "x.long.example", c) == 3300)
        #expect(left(b, "x.short.example", c) == 300)
        // A later boot with the file gone again, the clock right this time: nothing shows the clock is right, so both end.
        c.reboot(after: 0); c.setWall(routing.exceptions![0].expiry!.createdAt.addingTimeInterval(1000))
        try? FileManager.default.removeItem(at: anchors)
        let e = runtime(d, clock: c); e.loadPersisted()
        #expect(left(e, "x.long.example", c) == nil && left(e, "x.short.example", c) == nil, "ended, not revived or lengthened")
        #expect(e.pipeline.routesInForce().localExceptions?.match(Array("x.tracker.example".utf8), at: c.now) != nil, "a permanent exception stays")
        let saved = try #require(ProxyStore(directory: d).loadExceptionAnchors())
        #expect(saved.bootSession == "boot-B" && saved.anchors.count == 2 && saved.anchors.values.allSatisfy { $0.remaining == 0 },
                "written again, as ended")
        #expect(e.diagnostics.recent(50).contains { $0.message.contains("could not be read; they were ended") })
        // From then on they stay ended, whatever the clock does and whatever the app publishes again.
        c.advance(100); c.setWall(routing.exceptions![0].expiry!.createdAt)
        let f = runtime(d, clock: c); f.loadPersisted()
        #expect(left(f, "x.long.example", c) == nil && left(f, "x.short.example", c) == nil)
        #expect(await apply(f, Data(), settings(routing: routing), 2) == nil)
        #expect(left(f, "x.long.example", c) == nil && left(f, "x.short.example", c) == nil)
    }

    /// The defect reported in 7C (before the fix: 500 s revived, 3,500 s instead of at most 2,900 s): the file lost AND the clock set
    /// back while the Mac was off, below the latest time the extension had seen.
    @Test func aLostAnchorsFileAndAClockSetBackWhileOffCannotReviveOrLengthenAnException() async throws {
        let d = dir(); defer { try? FileManager.default.removeItem(at: d) }
        let c = TestClock()
        let routing = RoutingPolicy(exceptions: [exc("long.example", for: 3600, at: c), exc("short.example", for: 600, at: c)])
        let created = routing.exceptions![0].expiry!.createdAt
        #expect(await apply(runtime(d, clock: c), Data(), settings(routing: routing), 1) == nil)
        c.advance(700)
        runtime(d, clock: c).loadPersisted()                   // a start that saw the short one end: the latest time seen moves on
        #expect(ProxyStore(directory: d).loadExceptionAnchors()?.wallHighWater == created.addingTimeInterval(700))

        // With the file: the floor holds.
        c.reboot(after: 0); c.setWall(created.addingTimeInterval(100))
        let kept = runtime(d, clock: c); kept.loadPersisted()
        #expect(left(kept, "x.short.example", c) == nil && left(kept, "x.long.example", c) == 2900)

        // Without it: the same two faults.
        let d2 = dir(); defer { try? FileManager.default.removeItem(at: d2) }
        let c2 = TestClock()
        let routing2 = RoutingPolicy(exceptions: [exc("long.example", for: 3600, at: c2), exc("short.example", for: 600, at: c2)])
        #expect(await apply(runtime(d2, clock: c2), Data(), settings(routing: routing2), 1) == nil)
        c2.advance(700); runtime(d2, clock: c2).loadPersisted()
        try FileManager.default.removeItem(at: d2.appendingPathComponent("exception-anchors.json"))
        c2.reboot(after: 0); c2.setWall(routing2.exceptions![0].expiry!.createdAt.addingTimeInterval(100))
        let lost = runtime(d2, clock: c2); lost.loadPersisted()
        #expect(left(lost, "x.short.example", c2) == nil, "ended before the restart: stays ended")
        #expect(left(lost, "x.long.example", c2) == nil, "its end cannot be known: ended, never lengthened")
    }
}

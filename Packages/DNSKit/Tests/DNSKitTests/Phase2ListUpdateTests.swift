import Foundation
import Network
import Testing
@testable import DNSFilterCore
@testable import DNSProxyCore

/// A transport that answers from a script and records the validators each request carried.
final class ConditionalFake: ListTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var script: [Result<ListFetchResult, Error>]
    private var _sent: [ListValidators?] = []
    var sent: [ListValidators?] { lock.withLock { _sent } }
    init(_ script: [Result<ListFetchResult, Error>]) { self.script = script }
    func push(_ r: Result<ListFetchResult, Error>) { lock.withLock { script.append(r) } }
    func get(_ url: URL, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> Data {
        guard case .body(let d, _) = try await get(url, validators: nil, limit: limit, permit: permit) else { throw ListFetchError.badResponse }
        return d
    }
    func get(_ url: URL, validators: ListValidators?, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> ListFetchResult {
        let next: Result<ListFetchResult, Error> = lock.withLock { _sent.append(validators); return script.isEmpty ? .failure(ListFetchError.unreachable) : script.removeFirst() }
        return try next.get()
    }
}

final class Waits: @unchecked Sendable {
    private let l = NSLock(); private var v: [Duration] = []
    func add(_ d: Duration) { l.withLock { v.append(d) } }
    var all: [Duration] { l.withLock { v } }
}

@Suite struct Phase2ListUpdateTests {
    let source = FilterListSource(id: "t", name: "Test", url: "https://lists.example/t.txt", category: nil)
    func dir() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("p2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    func list(_ n: Int, header: String = "! Title: test\n", start: Int = 0) -> Data {
        Data((header + (start..<(start + n)).map { "||ads\($0).example^\n" }.joined()).utf8)
    }
    func env(_ waits: Waits = Waits(), now: Date = Date()) -> ListRefresher.Environment {
        .init(now: { now }, sleep: { waits.add($0) }, jitter: { 1.0 })
    }
    var deadline: ContinuousClock.Instant { .now + .seconds(900) }
    func refresh(_ t: ConditionalFake, _ d: URL, _ r: ListRecord?, waits: Waits = Waits(), now: Date = Date(), src: FilterListSource? = nil) async -> (record: ListRecord, changed: Bool) {
        await ListRefresher.refresh(src ?? source, in: d, record: r, limit: ListFetcher.sizeLimit, transport: t, permit: { true }, deadline: deadline, env: env(waits, now: now))
    }
    func saved(_ d: URL) -> Data? { try? Data(contentsOf: ListRefresher.savedFile("t", in: d)) }

    // MARK: Validators and Retry-After

    @Test func validatorsKeepOnlyHeaderSafeValues() {
        #expect(ListValidators(etag: "\"abc\"").etag == "\"abc\"")
        #expect(ListValidators(etag: "W/\"x\"").etag == "W/\"x\"")
        #expect(ListValidators(etag: "\"a\"\r\nX-Evil: 1").etag == nil, "a line break can never reach a request")
        #expect(ListValidators(etag: "\"a b\"").etag == nil, "no spaces in an entity tag")
        #expect(ListValidators(etag: String(repeating: "a", count: 257)).etag == nil)
        #expect(ListValidators(lastModified: "Sun, 14 Dec 2026 06:31:05 GMT").lastModified == "Sun, 14 Dec 2026 06:31:05 GMT")
        #expect(ListValidators(lastModified: "Sun,\t14 Dec").lastModified == nil)
    }

    @Test func anEntityTagIsPreferredAndTheDateIsSentOnlyWithoutOne() {
        let both = ListValidators(etag: "\"e\"", lastModified: "Sun, 14 Dec 2026 06:31:05 GMT")
        #expect(both.requestHeaders.map(\.0) == ["If-None-Match"], "RFC 9110 13.1.3: If-Modified-Since is ignored next to If-None-Match")
        #expect(ListValidators(lastModified: "Sun, 14 Dec 2026 06:31:05 GMT").requestHeaders.map(\.0) == ["If-Modified-Since"])
        #expect(ListValidators().requestHeaders.isEmpty)
    }

    @Test func a304FreshensOnlyTheValidatorsItCarries() {
        let stored = ListValidators(etag: "\"1\"", lastModified: "Sun, 14 Dec 2026 06:31:05 GMT")
        #expect(stored.freshened(by: ListValidators(etag: "\"2\"")) == ListValidators(etag: "\"2\"", lastModified: "Sun, 14 Dec 2026 06:31:05 GMT"))
        #expect(stored.freshened(by: ListValidators()) == stored)
    }

    // MARK: Content identity

    @Test func headersCommentsAndSpacingDoNotChangeTheContentIdentity() {
        let a = ListContent.analyze("! Version: 1\n! Last modified: today\n||a.example^\n0.0.0.0 b.example\n")
        let b = ListContent.analyze("! Version: 2\n! Last modified: tomorrow\n\n# a comment\n  ||a.example^  \n\t0.0.0.0 b.example \n")
        #expect(a.digest == b.digest && a.rules == 2)
        #expect(ListContent.analyze("||a.example^\r\n0.0.0.0 b.example\r\n").digest == a.digest, "Windows line endings")
        #expect(ListContent.analyze("[Adblock Plus 2.0]\n||a.example^\n0.0.0.0 b.example\n").digest == a.digest, "a section header")
        // P2-A05: spacing inside a line is kept (it can matter inside a pattern), so a change there compiles again (conservative).
        #expect(ListContent.analyze("||a.example^\n0.0.0.0\tb.example\n").digest != a.digest, "a tab inside the line")
        #expect(ListContent.analyze("||a.example^\n0.0.0.0   b.example\n").digest != a.digest, "more spaces inside the line")
        #expect(ListContent.analyze("||a.example^\n127.0.0.1 b.example\n").digest != a.digest,
                "the same rule spelled differently counts as a change (conservative: it compiles again)")
    }

    @Test func anyRuleChangeChangesTheContentIdentity() {
        let base = ListContent.analyze("||a.example^\n||b.example^\n")
        #expect(ListContent.analyze("||a.example^\n||c.example^\n").digest != base.digest, "a different rule")
        #expect(ListContent.analyze("||a.example^\n|b.example^\n").digest != base.digest, "exact instead of suffix")
        #expect(ListContent.analyze("||a.example^\n||b.example^$important\n").digest != base.digest, "a modifier")
        #expect(ListContent.analyze("||a.example^\n@@||b.example^\n").digest != base.digest, "allow instead of block")
        #expect(ListContent.analyze("||b.example^\n||a.example^\n").digest != base.digest, "order (conservative: compiles again)")
        #expect(ListContent.analyze("||a.example^\n||b.example^\n/path/x\n").digest != base.digest, "an added line, even an unusable one")
        #expect(ListContent.analyze("||a.example^\n||b.example^\n").rules == 2)
    }

    // MARK: Refreshing one list

    @Test func theFirstDownloadIsUnconditionalAndRecordsTheValidators() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(500), ListValidators(etag: "\"v1\"")))])
        let (r, changed) = await refresh(t, d, nil)
        #expect(changed && t.sent == [nil])
        #expect(r.outcome == .updated && r.rules == 500 && r.validators.etag == "\"v1\"" && r.fileDigest != nil && r.contentDigest != nil)
        #expect(saved(d) == list(500))
    }

    @Test func anUnchangedListCostsA304AndNothingIsWritten() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(500), ListValidators(etag: "\"v1\""))), .success(.notModified(ListValidators(etag: "\"v1\"")))])
        let first = await refresh(t, d, nil)
        let before = try FileManager.default.attributesOfItem(atPath: ListRefresher.savedFile("t", in: d).path)[.systemFileNumber] as? Int
        let later = Date().addingTimeInterval(3600)
        let (r, changed) = await refresh(t, d, first.record, now: later)
        #expect(!changed && t.sent.last??.etag == "\"v1\"")
        #expect(r.outcome == .unchanged && r.lastSuccess == later && r.lastChange == first.record.lastChange)
        #expect(saved(d) == list(500))
        #expect(try FileManager.default.attributesOfItem(atPath: ListRefresher.savedFile("t", in: d).path)[.systemFileNumber] as? Int == before, "the file was not rewritten")
    }

    @Test func aNewHeaderWithTheSameRulesKeepsTheSavedCopyByteForByte() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(500), ListValidators(etag: "\"v1\""))),
                                 .success(.body(list(500, header: "! Title: test\n! Version: 2\n"), ListValidators(etag: "\"v2\"")))])
        let first = await refresh(t, d, nil)
        let fp = PolicyFingerprint.ofSavedLists([source], userRules: "", directory: d)
        let (r, changed) = await refresh(t, d, first.record)
        #expect(!changed && r.outcome == .unchanged)
        #expect(saved(d) == list(500), "the old bytes stay, so the policy fingerprint (R4) is unchanged")
        #expect(PolicyFingerprint.ofSavedLists([source], userRules: "", directory: d) == fp, "nothing is compiled or sent again")
        #expect(r.validators.etag == "\"v2\"" && r.fileDigest == first.record.fileDigest, "the new validators describe an equivalent copy")
    }

    @Test func changedRulesReplaceTheSavedCopy() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(500), ListValidators(etag: "\"v1\""))), .success(.body(list(520), ListValidators(etag: "\"v2\"")))])
        let first = await refresh(t, d, nil)
        let (r, changed) = await refresh(t, d, first.record)
        #expect(changed && r.outcome == .updated && r.rules == 520 && r.validators.etag == "\"v2\"")
        #expect(saved(d) == list(520))
    }

    @Test func aListThatLosesMostOfItsRulesIsHeldAndTheAcceptedValidatorsStay() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(1000), ListValidators(etag: "\"big\""))), .success(.body(list(50), ListValidators(etag: "\"small\""))),
                                 .success(.body(list(50), ListValidators(etag: "\"small\"")))])
        let first = await refresh(t, d, nil)
        let (held, changed) = await refresh(t, d, first.record)
        #expect(!changed && held.outcome == .held && held.held?.rules == 50 && held.held?.previousRules == 1000)
        #expect(saved(d) == list(1000), "the accepted copy stays in use")
        #expect(held.validators.etag == "\"big\"", "a held copy's validators are never sent: no 304 can vouch for it")
        #expect(FileManager.default.fileExists(atPath: ListRefresher.heldFile("t", in: d).path))
        let again = await refresh(t, d, held)
        #expect(t.sent.last??.etag == "\"big\"" && again.record.outcome == .held, "still held on the next update")
        // The owner accepts it.
        let accepted = try #require(ListRefresher.acceptHeld("t", in: d, record: again.record))
        #expect(accepted.rules == 50 && accepted.validators.etag == "\"small\"" && accepted.held == nil && accepted.outcome == .updated)
        #expect(saved(d) == list(50) && !FileManager.default.fileExists(atPath: ListRefresher.heldFile("t", in: d).path))
    }

    @Test func keepingTheCurrentCopyDeletesTheHeldOne() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(1000), ListValidators())), .success(.body(list(10), ListValidators()))])
        let first = await refresh(t, d, nil)
        var (r, _) = await refresh(t, d, first.record)
        ListRefresher.discardHeld("t", in: d, record: &r)
        #expect(r.held == nil && r.outcome == .unchanged && !FileManager.default.fileExists(atPath: ListRefresher.heldFile("t", in: d).path))
        #expect(saved(d) == list(1000))
    }

    @Test func aSmallListIsNotHeldForShrinking() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(50), ListValidators())), .success(.body(list(2), ListValidators()))])
        let first = await refresh(t, d, nil)
        let (r, changed) = await refresh(t, d, first.record)
        #expect(changed && r.outcome == .updated && r.rules == 2, "below the minimum the guard does not apply")
    }

    @Test func transientFailuresAreRetriedWithBackoff() async throws {
        let d = try dir()
        let waits = Waits()
        let t = ConditionalFake([.failure(ListFetchError.unreachable), .failure(ListFetchError.timedOut), .success(.body(list(200), ListValidators()))])
        let (r, changed) = await refresh(t, d, nil, waits: waits)
        #expect(changed && r.outcome == .updated && t.sent.count == 3)
        #expect(waits.all == [.seconds(2), .seconds(4)], "2 s, then 4 s (jitter fixed at 1.0 here)")
    }

    @Test func permanentFailuresAreNotRetriedAndKeepTheSavedCopyAndValidators() async throws {
        for error in [ListFetchError.status(404), .certificate, .redirectRefused, .tooLarge, .badResponse] {
            let d = try dir()
            let t = ConditionalFake([.success(.body(list(300), ListValidators(etag: "\"v1\""))), .failure(error)])
            let first = await refresh(t, d, nil)
            let (r, changed) = await refresh(t, d, first.record)
            #expect(!changed && t.sent.count == 2, "\(error): one attempt only")
            #expect(r.outcome == .failedUsingCopy && r.failures == 1 && r.validators.etag == "\"v1\"" && r.rules == 300)
            #expect(saved(d) == list(300))
        }
    }

    @Test func invalidContentIsAFailureNotAnUpdate() async throws {
        for body in [Data("<!DOCTYPE html><html>error</html>".utf8), Data([0x50, 0x4B, 0x03, 0x04, 0x00, 0x00]), Data("! only comments\n".utf8), Data()] {
            let d = try dir()
            let t = ConditionalFake([.success(.body(list(300), ListValidators())), .success(.body(body, ListValidators()))])
            let first = await refresh(t, d, nil)
            let (r, changed) = await refresh(t, d, first.record)
            #expect(!changed && r.outcome == .failedUsingCopy && t.sent.count == 2)
            #expect(saved(d) == list(300))
        }
    }

    @Test func aBusyServerIsWaitedForOnlyWithinTheRound() async throws {
        let d = try dir(), waits = Waits()
        let t = ConditionalFake([.failure(ListFetchError.busy(503, retryAfter: 5)), .success(.body(list(200), ListValidators()))])
        let (r, _) = await refresh(t, d, nil, waits: waits)
        #expect(r.outcome == .updated && waits.all == [.seconds(5)])
        let now = Date()
        let t2 = ConditionalFake([.failure(ListFetchError.busy(429, retryAfter: 3600))])
        let (r2, _) = await refresh(t2, try dir(), nil, now: now)
        #expect(t2.sent.count == 1 && r2.outcome == .failedNoCopy && r2.notBefore == now.addingTimeInterval(3600), "a long wait defers the list instead")
        let t3 = ConditionalFake([.failure(ListFetchError.busy(429, retryAfter: 999_999))])
        let (r3, _) = await refresh(t3, try dir(), nil, now: now)
        #expect(r3.notBefore == now.addingTimeInterval(ListRefresher.Options.maxDeferral), "capped")
    }

    @Test func validatorsAreSentOnlyForTheExactSavedFileAndAddress() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(300), ListValidators(etag: "\"v1\""))), .success(.notModified(ListValidators())),
                                 .success(.body(list(300), ListValidators(etag: "\"v1\"")))])
        let first = await refresh(t, d, nil)
        try Data("||edited.example^\n".utf8).write(to: ListRefresher.savedFile("t", in: d))
        _ = await refresh(t, d, first.record)
        #expect(t.sent.last! == nil, "a saved file that changed on disk is not vouched for by the old validators")
        let moved = FilterListSource(id: "t", name: "Test", url: "https://other.example/t.txt", category: nil)
        let t2 = ConditionalFake([.success(.body(list(300), ListValidators()))])
        _ = await refresh(t2, d, first.record, src: moved)
        #expect(t2.sent == [nil], "validators belong to one address")
    }

    @Test func a304ToAnUnconditionalRequestIsRejected() async throws {
        let t = ConditionalFake([.success(.notModified(ListValidators()))])
        await #expect(throws: ListFetchError.badResponse) {
            _ = try await ListFetcher.download(URL(string: "https://lists.example/t.txt")!, validators: nil, transport: t)
        }
    }

    @Test func aLostPermissionIsNotCountedAsAFailure() async throws {
        let d = try dir()
        let t = ConditionalFake([.success(.body(list(300), ListValidators()))])
        let first = await refresh(t, d, nil)
        let r = await ListRefresher.refresh(source, in: d, record: first.record, limit: ListFetcher.sizeLimit, transport: t, permit: { false }, deadline: deadline, env: env())
        #expect(r.record == first.record && !r.changed)
    }

    @Test func theStateFileRoundTripsAndADamagedOneIsIgnored() throws {
        let d = try dir()
        var r = ListRecord(url: "https://lists.example/t.txt"); r.validators = ListValidators(etag: "\"e\""); r.rules = 7
        try ListStateFile.save(["t": r], to: d)
        #expect(ListStateFile.load(from: d) == ["t": r])
        try Data("{not json".utf8).write(to: d.appendingPathComponent(ListStateFile.fileName))
        #expect(ListStateFile.load(from: d).isEmpty)
    }

    // MARK: Schedule

    @Test func eachListIsDueOneIntervalAfterItWasLastConfirmed() {
        let now = Date(timeIntervalSince1970: 1_800_000_000), day: TimeInterval = 86_400
        #expect(ListSchedule.due(nil, interval: day, now: now) == now, "never fetched: now")
        var r = ListRecord(url: "u"); r.lastAttempt = now.addingTimeInterval(-3600); r.lastSuccess = r.lastAttempt; r.outcome = .unchanged
        #expect(ListSchedule.due(r, interval: day, now: now) == now.addingTimeInterval(day - 3600))
        r.failures = 1; r.outcome = .failedUsingCopy
        #expect(ListSchedule.due(r, interval: day, now: now) == now, "first failure: one hour after the attempt")
        r.failures = 3
        #expect(ListSchedule.due(r, interval: day, now: now) == now.addingTimeInterval(3 * 3600), "then 2 h, 4 h…")
        r.failures = 20
        #expect(ListSchedule.due(r, interval: day, now: now) == now.addingTimeInterval(day - 3600), "never longer than the interval")
        r.notBefore = now.addingTimeInterval(2 * day)
        #expect(ListSchedule.due(r, interval: day, now: now) == now.addingTimeInterval(day), "a server's Retry-After, but at most one interval from now")
        var held = ListRecord(url: "u"); held.outcome = .held; held.lastAttempt = now; held.lastSuccess = now.addingTimeInterval(-10 * day)
        #expect(ListSchedule.due(held, interval: day, now: now) == now.addingTimeInterval(day), "a held list is not retried at once")
        var future = ListRecord(url: "u"); future.lastAttempt = now.addingTimeInterval(30 * day); future.lastSuccess = future.lastAttempt; future.outcome = .unchanged
        #expect(ListSchedule.due(future, interval: day, now: now) == now.addingTimeInterval(day), "a clock set back does not postpone updates")
    }

    @Test func thePlanCoversOnlyEnabledRemoteListsWithTheirOwnRecords() {
        let now = Date(timeIntervalSince1970: 1_800_000_000), day: TimeInterval = 86_400
        let a = FilterListSource(id: "a", name: "A", url: "https://a.example/l", category: nil)
        let b = FilterListSource(id: "b", name: "B", url: "https://b.example/l", category: nil)
        let file = FilterListSource(id: "f", name: "F", url: "file:///tmp/l.txt", category: nil)
        var ra = ListRecord(url: a.url); ra.lastAttempt = now.addingTimeInterval(-100); ra.lastSuccess = ra.lastAttempt; ra.outcome = .unchanged
        var rb = ListRecord(url: "https://moved.example/l"); rb.lastAttempt = now; rb.lastSuccess = now; rb.outcome = .unchanged
        #expect(ListSchedule.dueLists([a, b, file], records: ["a": ra, "b": rb], interval: day, now: now) == ["b"], "b's record is for another address")
        #expect(ListSchedule.nextDue([a, file], records: ["a": ra], interval: day, now: now) == now.addingTimeInterval(day - 100))
        #expect(ListSchedule.nextDue([file], records: [:], interval: day, now: now) == nil, "local files need no timer")
        #expect(ListRefreshInterval.off.seconds == nil && ListRefreshInterval.daily.seconds == 86_400)
    }

    @Test func aCopySavedByAnOlderBuildKeepsItsSchedule() {
        let now = Date(timeIntervalSince1970: 1_800_000_000), day: TimeInterval = 86_400
        let a = FilterListSource(id: "a", name: "A", url: "https://a.example/l", category: nil)
        let b = FilterListSource(id: "b", name: "B", url: "https://b.example/l", category: nil)
        let recs = ListSchedule.planningRecords([a, b], records: [:]) { $0 == "a" ? now.addingTimeInterval(-3600) : nil }
        #expect(ListSchedule.dueLists([a, b], records: recs, interval: day, now: now) == ["b"], "a: saved an hour ago, not due; b: never saved, due")
        var mine = ListRecord(url: a.url); mine.lastAttempt = now.addingTimeInterval(-2 * day); mine.lastSuccess = mine.lastAttempt; mine.outcome = .unchanged
        #expect(ListSchedule.planningRecords([a], records: ["a": mine]) { _ in now } == ["a": mine], "a real record wins")
    }

    @Test func noAttemptStartsAfterTheRoundsDeadline() async throws {
        let t = ConditionalFake([.success(.body(list(10), ListValidators()))])
        let r = await ListRefresher.refresh(source, in: try dir(), record: nil, limit: ListFetcher.sizeLimit, transport: t, permit: { true }, deadline: .now - .seconds(1), env: env())
        #expect(t.sent.isEmpty && r.record.outcome == .failedNoCopy)
    }

    @Test func theIntervalDefaultsToDailyAndIsAnAppOnlySetting() throws {
        let old = try JSONDecoder().decode(FilterSettings.self, from: Data("{\"enabled\":true}".utf8))
        #expect(old.refreshInterval == .daily, "settings saved by Build 61 load with the default")
        var s = FilterSettings(); s.enabled = true
        var t = s; t.refreshInterval = .weekly
        #expect(t.differsOnlyInAppSettings(from: s) && t.runtime == s.runtime)
        t.blockMode = .nxdomain
        #expect(!t.differsOnlyInAppSettings(from: s))
        let back = try JSONDecoder().decode(FilterSettings.self, from: JSONEncoder().encode(t))
        #expect(back.refreshInterval == .weekly)
    }
}

/// The real transport against a local HTTPS server: conditional requests, 304 and busy replies.
@Suite(.serialized) struct Phase2ConditionalTransportTests {
    func transport(_ f: HTTPSFixture) -> EncryptedHTTPSTransport {
        EncryptedHTTPSTransport(resolve: { host in guard host == "doh.test.local" else { throw ListFetchError.resolution("no such name") }; return ["127.0.0.1"] },
                                limits: .init(), anchorsForTesting: [f.certificate])
    }
    func url(_ f: HTTPSFixture) -> URL { URL(string: "https://doh.test.local:\(f.port)/list.txt")! }
    static func notModified(_ extra: String = "") -> [HTTPSFixture.Step] { [.send(Data("HTTP/1.1 304 Not Modified\r\n\(extra)\r\n".utf8)), .close] }

    @Test func aConditionalRequestCarriesTheEntityTagAndA304IsNotModified() async throws {
        let f = try await HTTPSFixture()
        f.handler = { r in r.headers["if-none-match"] == "\"abc\"" ? Self.notModified("ETag: \"abc\"\r\n") : HTTPSFixture.ok(Data("||a.example^\n".utf8), extra: "ETag: \"abc\"\r\n") }
        let t = transport(f)
        let first = try await t.get(url(f), validators: nil, limit: 1 << 20, permit: { true })
        var served = ListValidators(etag: "\"abc\""); served.scope = ListValidators.scope(of: url(f))
        #expect(first == .body(Data("||a.example^\n".utf8), served), "the validators name the resource that answered")
        #expect(f.requests.first?.headers["if-none-match"] == nil && f.requests.first?.headers["if-modified-since"] == nil)
        let second = try await t.get(url(f), validators: ListValidators(etag: "\"abc\"", lastModified: "Sun, 14 Dec 2026 06:31:05 GMT"), limit: 1 << 20, permit: { true })
        #expect(second == .notModified(served))
        #expect(f.requests.last?.headers["if-modified-since"] == nil, "only the entity tag is sent when there is one")
        f.stop()
    }

    @Test func withoutAnEntityTagTheDateIsSent() async throws {
        let f = try await HTTPSFixture()
        let date = "Sun, 14 Dec 2026 06:31:05 GMT"
        f.handler = { r in r.headers["if-modified-since"] == date ? Self.notModified() : HTTPSFixture.ok(Data("||a.example^\n".utf8)) }
        let r = try await transport(f).get(url(f), validators: ListValidators(lastModified: date), limit: 1 << 20, permit: { true })
        var scoped = ListValidators(); scoped.scope = ListValidators.scope(of: url(f))
        #expect(r == .notModified(scoped))
        f.stop()
    }

    @Test func a304WithoutAConditionalRequestIsRefused() async throws {
        let f = try await HTTPSFixture()
        f.handler = { _ in Self.notModified() }
        await #expect(throws: ListFetchError.badResponse) { _ = try await self.transport(f).get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }

    @Test func aBusyServerReportsItsRetryAfter() async throws {
        let f = try await HTTPSFixture()
        f.handler = { _ in [.send(Data("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 120\r\nContent-Length: 0\r\n\r\n".utf8)), .close] }
        await #expect(throws: ListFetchError.busy(503, retryAfter: 120)) { _ = try await self.transport(f).get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.handler = { _ in [.send(Data("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n".utf8)), .close] }
        await #expect(throws: ListFetchError.busy(429, retryAfter: nil)) { _ = try await self.transport(f).get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }

    @Test func anUnsafeEntityTagFromTheServerIsNotKept() async throws {
        let f = try await HTTPSFixture()
        f.handler = { _ in HTTPSFixture.ok(Data("||a.example^\n".utf8), extra: "ETag: \"a\u{7}b\"\r\n") }
        let r = try await transport(f).get(url(f), validators: nil, limit: 1 << 20, permit: { true })
        var scoped = ListValidators(); scoped.scope = ListValidators.scope(of: url(f))
        #expect(r == .body(Data("||a.example^\n".utf8), scoped), "no entity tag kept; only where it came from")
        f.stop()
    }
}

/// Phase 2, batch B: per-list selection, groups of alternatives, presets, and settings saved by Build 61.
@Suite struct Phase2CatalogTests {
    let b61Defaults = ["adguard-dns", "adaway", "easyprivacy", "urlhaus", "phishing-army", "pollock"]

    @Test func settingsSavedByBuild61KeepExactlyTheirListsInTheSameOrderAndShowAsCustom() throws {
        let saved = try JSONDecoder().decode(FilterSettings.self, from: Data(#"{"enabled":true,"categories":["ads","trackers","malware"],"userRules":"@@||ok.example^"}"#.utf8))
        #expect(saved.activeSources.map(\.id) == b61Defaults, "same lists, same precedence order as Build 61")
        #expect(saved.activeSources.map(\.id) == FilterCatalog.sources(for: [.ads, .trackers, .malware]).map(\.id))
        #expect(saved.preset == .custom && saved.userRules == "@@||ok.example^" && saved.enabled)
        let all = try JSONDecoder().decode(FilterSettings.self, from: Data(#"{"categories":["ads","adult","fingerprinting","telemetry","future-thing"]}"#.utf8))
        #expect(all.activeSources.map(\.id) == ["adguard-dns", "adaway", "spy", "stevenblack-porn", "adguard-cname"], "only Build 61's lists; an unknown category is skipped")
        let none = try JSONDecoder().decode(FilterSettings.self, from: Data(#"{"enabled":false}"#.utf8))
        #expect(none.activeSources.map(\.id) == b61Defaults, "no categories saved: Build 61's defaults")
    }

    @Test func theOwnersPolicyFingerprintIsUnchangedByTheNewCatalog() throws {
        // The fingerprint covers the enabled lists in order, so an upgraded owner's unchanged lists are not compiled or sent again.
        let saved = try JSONDecoder().decode(FilterSettings.self, from: Data(#"{"categories":["ads","trackers","malware"]}"#.utf8))
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("p2b-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        for id in b61Defaults { try Data("||\(id).example^\n".utf8).write(to: d.appendingPathComponent("\(id).txt")) }
        #expect(PolicyFingerprint.ofSavedLists(saved.activeSources, userRules: "", directory: d)
                == PolicyFingerprint.ofSavedLists(FilterCatalog.sources(for: [.ads, .trackers, .malware]), userRules: "", directory: d))
    }

    @Test func aNewInstallStartsBalancedAndSelectionsRoundTrip() throws {
        let s = FilterSettings()
        #expect(s.preset == .balanced && s.catalogLists == FilterPreset.balanced.lists && !s.enabled)
        var t = s; t.setCatalogList("hagezi-apple", on: true)
        let back = try JSONDecoder().decode(FilterSettings.self, from: JSONEncoder().encode(t))
        #expect(back.catalogLists == t.catalogLists && back.preset == .custom)
        // A rollback to Build 61 reads only "categories": they match the lists that are on.
        let json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(t)) as? [String: Any])
        #expect(Set(json["categories"] as? [String] ?? []) == ["allInOne", "malware", "telemetry"])
    }

    @Test func listsInAGroupAreAlternatives() throws {
        var s = FilterSettings(); s.apply(.light)
        s.setCatalogList("hagezi-pro", on: true)
        #expect(s.catalogLists.contains("hagezi-pro") && !s.catalogLists.contains("hagezi-light"), "one Multi tier at a time")
        s.setCatalogList("hagezi-tif", on: true)
        #expect(s.catalogLists.contains("hagezi-tif") && !s.catalogLists.contains("hagezi-tif-mini"), "one size of the threat feed")
        s.setCatalogList("adguard-dns", on: true)
        #expect(s.catalogLists.contains("adguard-dns") && s.catalogLists.contains("hagezi-pro"), "lists outside a group combine freely")
        let tampered = try JSONDecoder().decode(FilterSettings.self, from: Data(#"{"catalogLists":["hagezi-ultimate","hagezi-light","hagezi-tif-mini","hagezi-tif","nope"]}"#.utf8))
        #expect(tampered.catalogLists == ["hagezi-light", "hagezi-tif"], "saved settings keep one per group (catalog order) and drop unknown ids")
        s.setCatalogList("not-a-list", on: true)
        #expect(!s.catalogLists.contains("not-a-list"))
    }

    @Test func aPresetChangesOnlyBuiltInLists() {
        var s = FilterSettings()
        s.enabled = true; s.userRules = "||mine.example^"; s.blockMode = .nxdomain
        s.customLists = [.init(id: "c1", name: "Mine", url: "https://lists.example/mine.txt", category: nil)]; s.disabledCustomLists = []
        s.temporaryExceptions = [.init(domain: "ok.example", until: Date().addingTimeInterval(600))]
        s.setCatalogList("stevenblack-porn", on: true)
        let before = s
        s.apply(.strict)
        #expect(s.catalogLists == FilterPreset.strict.lists && s.preset == .strict)
        var expected = before; expected.catalogLists = s.catalogLists; expected.customLevel = false
        #expect(s == expected, "added lists, rules, exceptions and every other setting stay")
        #expect(s.activeSources.map(\.id).last == "c1")
        #expect(!s.listsEditable, "a fixed level does not let lists be chosen one by one")
        s.apply(.custom)
        #expect(s.preset == .custom && s.listsEditable && s.catalogLists == FilterPreset.strict.lists,
                "Custom keeps the lists that are on and unlocks them")
        #expect(s.differsOnlyInAppSettings(from: expected), "choosing Custom changes nothing that is compiled or sent")
        s.apply(.balanced)
        #expect(s.preset == .balanced && !s.listsEditable)
    }

    @Test func theLevelIsAChoiceThatSurvivesSavingAndOlderSettingsDeriveIt() throws {
        var s = FilterSettings()
        s.apply(.custom)
        #expect(s.preset == .custom && s.catalogLists == FilterPreset.balanced.lists, "Custom with Balanced's lists is still Custom")
        let back = try JSONDecoder().decode(FilterSettings.self, from: JSONEncoder().encode(s))
        #expect(back.preset == .custom && back.customLevel)
        let older = try JSONDecoder().decode(FilterSettings.self, from: Data(#"{"catalogLists":["hagezi-light","hagezi-tif-mini"]}"#.utf8))
        #expect(older.preset == .light && !older.customLevel, "settings saved before the choice existed derive the level from the lists")
        var c = FilterSettings(); c.apply(.strict)
        c.setCategory(.adult, on: true)
        #expect(c.preset == .custom, "choosing a category by hand makes the level Custom")
    }

    @Test func categorySwitchesActOnTheirLists() {
        var s = FilterSettings(); s.apply(.balanced)
        s.setCategory(.ads, on: true)
        #expect(s.catalogLists.isSuperset(of: ["adguard-dns", "adaway"]) && s.categories.contains(.ads))
        s.setCategory(.malware, on: false)
        #expect(!s.catalogLists.contains("hagezi-tif-medium") && !s.categories.contains(.malware))
        s.setCategory(.allInOne, on: false); s.setCategory(.allInOne, on: true)
        #expect(s.catalogLists.contains("hagezi-pro"))
    }

    @Test func theCatalogIsConsistent() {
        let ids = FilterCatalog.all.map(\.id)
        #expect(Set(ids).count == ids.count)
        #expect(FilterCatalog.legacyIDs.isSubset(of: Set(ids)) && Array(ids.prefix(9)) == ["adguard-dns", "adaway", "easyprivacy", "urlhaus", "phishing-army", "spy", "stevenblack-porn", "adguard-cname", "pollock"],
                "Build 61's lists keep their places")
        for s in FilterCatalog.all {
            #expect(URL(string: s.url)?.scheme == "https" && s.category != nil, "\(s.id)")
            #expect(FilterCatalog.info[s.id] != nil, "\(s.id) has catalog details")
        }
        #expect(Set(FilterCatalog.info.keys) == Set(ids))
        for p in FilterPreset.allCases {
            guard let l = p.lists else { continue }
            #expect(l.isSubset(of: Set(ids)) && FilterCatalog.normalized(l) == l, "\(p): known lists, one per group")
            #expect(FilterPreset.matching(l) == p)
        }
        #expect(FilterPreset.matching(Set(["adguard-dns"])) == .custom)
    }
}

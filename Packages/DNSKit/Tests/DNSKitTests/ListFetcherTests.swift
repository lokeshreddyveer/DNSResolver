import Foundation
import Testing
@testable import DNSFilterCore

/// List downloads never run without an encrypted resolver, never over http, and go through one transport that the caller controls.
final class FakeTransport: ListTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var _requests: [URL] = []
    var requests: [URL] { lock.withLock { _requests } }
    let reply: @Sendable (URL) async throws -> Data
    init(_ reply: @escaping @Sendable (URL) async throws -> Data) { self.reply = reply }
    func get(_ url: URL, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> Data {
        lock.withLock { _requests.append(url) }
        return try await reply(url)
    }
}

@Suite struct ListFetcherTests {
    var list: Data { Data("||ads.example^\n||tracker.example^\n".utf8) }

    @Test func downloadIsAllowedOnlyWhenRequestedWithAResolverAndNotSimulated() {
        #expect(ListFetcher.mayDownload(requested: true, resolverAvailable: true, simulated: false))
        #expect(!ListFetcher.mayDownload(requested: false, resolverAvailable: true, simulated: false))
        #expect(!ListFetcher.mayDownload(requested: true, resolverAvailable: false, simulated: false))
        #expect(!ListFetcher.mayDownload(requested: true, resolverAvailable: true, simulated: true))
    }

    @Test func httpIsRefusedBeforeAnythingIsSent() async {
        let t = FakeTransport { _ in Data() }
        await #expect(throws: ListFetchError.insecure) { try await ListFetcher.download(URL(string: "http://lists.example/a.txt")!, transport: t) }
        #expect(t.requests.isEmpty)
    }

    @Test func noRequestIsMadeWhenPermissionIsAlreadyGone() async {
        let t = FakeTransport { _ in Data() }
        await #expect(throws: ListFetchError.notProtected) { try await ListFetcher.download(URL(string: "https://lists.example/a")!, transport: t, permit: { false }) }
        #expect(t.requests.isEmpty, "nothing is resolved or connected while the download is not permitted")
    }

    @Test func permissionLostDuringTheTransferFailsEvenAfterTheLastByte() async {
        final class Flag: @unchecked Sendable { let l = NSLock(); var v = true; var on: Bool { get { l.withLock { v } } set { l.withLock { v = newValue } } } }
        let flag = Flag(); let l = list
        let t = FakeTransport { _ in flag.on = false; return l }          // permission ends while the (short) body is being produced
        await #expect(throws: ListFetchError.notProtected) { try await ListFetcher.download(URL(string: "https://lists.example/a")!, transport: t, permit: { flag.on }) }
    }

    @Test func aBodyOverTheLimitIsRefusedWhatEverTheTransportDid() async {
        let t = FakeTransport { _ in Data(count: 2048) }
        await #expect(throws: ListFetchError.tooLarge) { try await ListFetcher.download(URL(string: "https://lists.example/a")!, transport: t, limit: 1024) }
    }

    @Test func aStillPermittedDownloadSucceeds() async throws {
        let l = list
        let t = FakeTransport { _ in l }
        let d = try await ListFetcher.download(URL(string: "https://lists.example/a")!, transport: t)
        #expect(d == l)
    }

    @Test func aTransportErrorIsReportedNotHiddenOrRetriedElsewhere() async {
        let t = FakeTransport { _ in throw ListFetchError.certificate }
        await #expect(throws: ListFetchError.certificate) { try await ListFetcher.download(URL(string: "https://lists.example/a")!, transport: t) }
        #expect(t.requests.count == 1, "one request: no silent second attempt through another route")
    }

    @Test func validateAcceptsAListAndRejectsHTMLAndEmptyFiles() throws {
        _ = try ListFetcher.validate(list)
        #expect(throws: ListFetchError.notAList) { try ListFetcher.validate(Data("<!doctype html><html></html>".utf8)) }
        #expect(throws: ListFetchError.notAList) { try ListFetcher.validate(Data("just some words\nand more\n".utf8)) }
        #expect(throws: ListFetchError.tooLarge) { try ListFetcher.validate(Data(count: 100), limit: 10) }
    }
}

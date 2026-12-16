import Foundation
import Network
import Security
import Testing
import DNSFilterCore
@testable import DNSProxyCore

// MARK: parser

@Suite struct HTTP1ParserTests {
    func parse(_ chunks: [String], limit: Int = 1 << 20, eof: Bool = false) throws -> (HTTP1ResponseParser.Head?, Data, Bool) {
        var p = HTTP1ResponseParser(limit: limit)
        var head: HTTP1ResponseParser.Head?; var body = Data(); var done = false
        var evs: [HTTP1ResponseParser.Event] = []
        for c in chunks { evs += try p.feed(Data(c.utf8)) }
        if eof { evs += try p.finishEOF() }
        for e in evs { switch e { case .head(let h): head = h; case .body(let b): body.append(b); case .done: done = true } }
        return (head, body, done)
    }

    @Test func aContentLengthBodySplitAnywhereIsReassembled() throws {
        let raw = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: text/plain\r\n\r\nhello world"
        for cut in 1..<raw.count - 1 {
            let (h, b, d) = try parse([String(raw.prefix(cut)), String(raw.dropFirst(cut))])
            #expect(h?.status == 200 && b == Data("hello world".utf8) && d, "split at \(cut)")
        }
    }

    @Test func chunkedBodiesWithExtensionsAndTrailersAreDecoded() throws {
        let raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: a\r\n\r\n"
        for cut in 1..<raw.count - 1 {
            let (_, b, d) = try parse([String(raw.prefix(cut)), String(raw.dropFirst(cut))])
            #expect(b == Data("hello world".utf8) && d, "split at \(cut)")
        }
    }

    @Test func aCloseDelimitedBodyEndsAtEOFAndATruncatedOneNeverCompletes() throws {
        let (_, b, d) = try parse(["HTTP/1.1 200 OK\r\n\r\nabc", "def"], eof: true)
        #expect(b == Data("abcdef".utf8) && d)
        #expect(throws: ListFetchError.badResponse) { try parse(["HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"], eof: true) }
        #expect(throws: ListFetchError.badResponse) { try parse(["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"], eof: true) }
        #expect(throws: ListFetchError.badResponse) { try parse(["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"], eof: true) }
    }

    @Test func ambiguousOrHostileHeadsAreRefused() {
        let bad = [
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",          // smuggling shape
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",                     // conflicting lengths
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\n",
            "HTTP/1.1 200 OK\r\n folded: header\r\nContent-Length: 3\r\n\r\n",
            "HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 3\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n", "NOTHTTP\r\n\r\n", "HTTP/1.1 99 X\r\n\r\n", "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: a\r\nLocation: b\r\n\r\n",
        ]
        for raw in bad { #expect(throws: ListFetchError.self, "\(raw.debugDescription)") { try parse([raw]) } }
    }

    @Test func sizesAreBoundedByDeclaredAndActualBytes() {
        #expect(throws: ListFetchError.tooLarge) { try parse(["HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"], limit: 100) }
        #expect(throws: ListFetchError.tooLarge) { try parse(["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3e8\r\n"], limit: 100) }
        #expect(throws: ListFetchError.tooLarge) { try parse(["HTTP/1.1 200 OK\r\n\r\n" + String(repeating: "a", count: 200)], limit: 100) }
        #expect(throws: ListFetchError.badResponse) { try parse(["HTTP/1.1 200 OK\r\n" + String(repeating: "X-A: b\r\n", count: 4000)]) }       // head over 16 KiB
        #expect(throws: ListFetchError.badResponse) { try parse(["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + String(repeating: "f", count: 2000)]) }
        #expect(throws: ListFetchError.badResponse) { try parse(["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"]) }
    }

    @Test func aRedirectEndsAtItsHeadAndKeepsNoBody() throws {
        let (h, b, d) = try parse(["HTTP/1.1 302 Found\r\nLocation: https://x.example/y\r\nContent-Length: 5\r\n\r\nabcde"])
        #expect(h?.status == 302 && h?.location == "https://x.example/y" && b.isEmpty && d)
    }

    @Test func bytesAfterTheEndAreIgnored() throws {
        let (_, b, _) = try parse(["HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcEXTRA"])
        #expect(b == Data("abc".utf8))
    }
}

// MARK: encrypted name resolution

/// A resolver fixture: answers each query from a script and records what it was asked.
final class ScriptedUpstream: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock(); private var asked: [(String, UInt16)] = []
    var queries: [(String, UInt16)] { lock.withLock { asked } }
    let answer: @Sendable (_ name: String, _ type: UInt16, _ query: Data) -> Data?
    init(_ answer: @escaping @Sendable (String, UInt16, Data) -> Data?) { self.answer = answer }
    func query(_ message: Data) async throws -> Data {
        let p = DNSWire.parse(Array(message))!
        lock.withLock { asked.append((String(decoding: p.qname, as: UTF8.self), p.qtype)) }
        guard let r = answer(String(decoding: p.qname, as: UTF8.self), p.qtype, message) else { throw DNSProxyError.timeout }
        return r
    }
    func close() async {}

    /// A reply to `query` carrying `records` (owner name as a pointer to the question, or a literal name).
    static func reply(to q: Data, rcode: UInt8 = 0, records: [(owner: String?, type: UInt16, rdata: [UInt8])] = [], id: UInt16? = nil) -> Data {
        var m = Array(q)
        let end = DNSMessage.questionEnd(q)!
        m = Array(m.prefix(end))
        m[2] = 0x81; m[3] = 0x80 | rcode
        m[6] = UInt8(records.count >> 8); m[7] = UInt8(records.count & 0xFF)
        for r in records {
            if let o = r.owner { for l in o.split(separator: ".") { m.append(UInt8(l.utf8.count)); m.append(contentsOf: l.utf8) }; m.append(0) } else { m.append(contentsOf: [0xC0, 0x0C]) }
            m.append(contentsOf: [UInt8(r.type >> 8), UInt8(r.type & 0xFF), 0, 1, 0, 0, 0, 60, UInt8(r.rdata.count >> 8), UInt8(r.rdata.count & 0xFF)])
            m.append(contentsOf: r.rdata)
        }
        if let id { m[0] = UInt8(id >> 8); m[1] = UInt8(id & 0xFF) }
        return Data(m)
    }
    static func name(_ n: String) -> [UInt8] { var o: [UInt8] = []; for l in n.split(separator: ".") { o.append(UInt8(l.utf8.count)); o.append(contentsOf: l.utf8) }; o.append(0); return o }
}

@Suite struct EncryptedNameResolverTests {
    @Test func aAndAAAAAnswersAreCollectedAndInterleaved() async throws {
        let up = ScriptedUpstream { name, type, q in
            type == 1 ? ScriptedUpstream.reply(to: q, records: [(nil, 1, [93, 184, 216, 34]), (nil, 1, [93, 184, 216, 35])])
                      : ScriptedUpstream.reply(to: q, records: [(nil, 28, [0x26, 0x06, 0x28, 0, 0x02, 0x20, 0, 1, 2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46])])
        }
        let a = try await EncryptedNameResolver(upstream: up).addresses(for: "lists.example")
        #expect(a.count == 3 && a[0].contains(":") && a[1] == "93.184.216.34" && a[2] == "93.184.216.35")
        #expect(Set(up.queries.map { $0.1 }) == [1, 28], "both families were asked, once each, through the upstream")
    }

    @Test func aCNAMEChainIsFollowedWithinTheAnswerAndOtherNamesAreIgnored() async throws {
        let up = ScriptedUpstream { name, type, q in
            guard type == 1 else { return ScriptedUpstream.reply(to: q) }
            return ScriptedUpstream.reply(to: q, records: [
                (nil, 5, ScriptedUpstream.name("edge.cdn.example")),
                ("edge.cdn.example", 1, [1, 2, 3, 4]),
                ("unrelated.example", 1, [6, 6, 6, 6])])
        }
        let a = try await EncryptedNameResolver(upstream: up).addresses(for: "lists.example")
        #expect(a == ["1.2.3.4"], "the unrelated record in the same reply was not used")
    }

    @Test func blockedLoopbackAndLinkLocalAnswersAreNotServers() async {
        let up = ScriptedUpstream { _, type, q in
            type == 1 ? ScriptedUpstream.reply(to: q, records: [(nil, 1, [0, 0, 0, 0]), (nil, 1, [127, 0, 0, 1]), (nil, 1, [169, 254, 1, 1]), (nil, 1, [224, 0, 0, 1])])
                      : ScriptedUpstream.reply(to: q, records: [(nil, 28, [UInt8](repeating: 0, count: 16)), (nil, 28, [UInt8](repeating: 0, count: 15) + [1])])
        }
        await #expect(throws: ListFetchError.self) { _ = try await EncryptedNameResolver(upstream: up).addresses(for: "lists.example") }
    }

    @Test func refusedServfailNxdomainAndGarbageAreFailuresWithNoFallback() async {
        for rcode: UInt8 in [5, 2, 3] {
            let up = ScriptedUpstream { _, _, q in ScriptedUpstream.reply(to: q, rcode: rcode) }
            await #expect(throws: ListFetchError.self, "rcode \(rcode)") { _ = try await EncryptedNameResolver(upstream: up).addresses(for: "lists.example") }
        }
        let garbage = ScriptedUpstream { _, _, _ in Data([1, 2, 3]) }
        await #expect(throws: ListFetchError.self) { _ = try await EncryptedNameResolver(upstream: garbage).addresses(for: "lists.example") }
        let down = ScriptedUpstream { _, _, _ in nil }
        await #expect(throws: ListFetchError.self) { _ = try await EncryptedNameResolver(upstream: down).addresses(for: "lists.example") }
    }

    @Test func aReplyToADifferentQuestionOrIDIsRejected() async {
        let wrongID = ScriptedUpstream { _, type, q in ScriptedUpstream.reply(to: q, records: [(nil, 1, [1, 2, 3, 4])], id: 0x0001) }
        await #expect(throws: ListFetchError.self) { _ = try await EncryptedNameResolver(upstream: wrongID).addresses(for: "lists.example") }
    }

    @Test func oneFamilyFailingStillWorksWithTheOther() async throws {
        let up = ScriptedUpstream { _, type, q in type == 1 ? ScriptedUpstream.reply(to: q, records: [(nil, 1, [8, 8, 4, 4])]) : nil }
        #expect(try await EncryptedNameResolver(upstream: up).addresses(for: "lists.example") == ["8.8.4.4"])
    }

    @Test func invalidNamesAreNeverQueried() async {
        let up = ScriptedUpstream { _, _, q in ScriptedUpstream.reply(to: q, records: [(nil, 1, [1, 2, 3, 4])]) }
        for bad in ["", "a..b", "-.", String(repeating: "a", count: 64) + ".example", "spa ce.example", "exa\r\nmple.com", "ünï.example"] {
            await #expect(throws: ListFetchError.self, "\(bad.debugDescription)") { _ = try await EncryptedNameResolver(upstream: up).addresses(for: bad) }
        }
        #expect(up.queries.isEmpty)
    }

    @Test func atMostEightAddressesAreReturned() async throws {
        let up = ScriptedUpstream { _, type, q in
            type == 1 ? ScriptedUpstream.reply(to: q, records: (1...20).map { (nil, 1, [8, 8, 8, UInt8($0)]) }) : ScriptedUpstream.reply(to: q)
        }
        #expect(try await EncryptedNameResolver(upstream: up).addresses(for: "lists.example").count == 8)
    }
}

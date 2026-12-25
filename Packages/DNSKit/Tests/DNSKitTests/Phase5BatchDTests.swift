import CryptoKit
import DNSFilterCore
import Foundation
import Network
import Testing
@testable import DNSProxyCore

/// Phase 5 Batch D: query padding, Client Subnet and cookie privacy, reply clean-up, BADCOOKIE, and record shape checks.
/// Synthetic names and documentation addresses only (RFC 5737, RFC 3849); no network beyond a loopback fixture.

// MARK: Helpers

private typealias Opt = [(UInt16, [UInt8])]

private func eq(_ name: String, type: UInt16 = 1, id: UInt16 = 0x4242, payload: UInt16 = 1232, doBit: Bool = false, _ options: Opt) -> Data {
    stabQuery(name, type: type, id: id, opt: (version: 0, doBit: doBit, payload: payload, options: options))
}
private func optRecord(_ options: Opt, payload: UInt16 = 1232, extRcode: UInt8 = 0, doBit: Bool = false) -> [UInt8] {
    var rd: [UInt8] = []
    for (c, v) in options { rd += DNSWire.be16(c) + DNSWire.be16(UInt16(v.count)) + v }
    return [0, 0, 41] + DNSWire.be16(payload) + [extRcode, 0, doBit ? 0x80 : 0, 0] + DNSWire.be16(UInt16(rd.count)) + rd
}
private let tsigRecord: [UInt8] = dnsName("key.example") + [0, 250, 0, 255, 0, 0, 0, 0, 0, 8] + [UInt8](repeating: 7, count: 8)
private let sig0Record: [UInt8] = [0, 0, 24, 0, 255, 0, 0, 0, 0, 0, 8] + [UInt8](repeating: 9, count: 8)

/// A query whose last record is a transaction signature (TSIG or SIG(0)) after its OPT record.
private func signedQuery(_ name: String, _ options: Opt, signature: [UInt8] = tsigRecord) -> Data {
    var b = [UInt8](eq(name, options))
    b[11] = 2
    return Data(b + signature)
}
/// A reply to `q`: `answers` owned by the question name, then `additional` raw records, then an OPT record when `options` is given,
/// then `trailer` (a signature) when given.
private func dReply(_ q: Data, answers: [(UInt16, [UInt8])] = [(1, [192, 0, 2, 1])], options: Opt? = nil, rcode: UInt8 = 0, extRcode: UInt8 = 0,
                    ttl: UInt32 = 300, additional: [[UInt8]] = [], trailer: [UInt8]? = nil) -> Data {
    let qb = [UInt8](q), p = DNSWire.parse(qb)!
    var r = Array(qb[0..<p.questionEnd])
    r[2] = 0x80 | (qb[2] & 0x01); r[3] = 0x80 | rcode
    r[6] = 0; r[7] = UInt8(answers.count); r[8] = 0; r[9] = 0
    r[10] = 0; r[11] = UInt8(additional.count + (options == nil ? 0 : 1) + (trailer == nil ? 0 : 1))
    for (t, rd) in answers { r += [0xC0, 0x0C] + DNSWire.be16(t) + [0, 1] + DNSWire.be32(ttl) + DNSWire.be16(UInt16(rd.count)) + rd }
    for a in additional { r += a }
    if let options { r += optRecord(options, extRcode: extRcode) }
    if let trailer { r += trailer }
    return Data(r)
}
/// The options of a message's OPT record, in order, or nil without one.
private func options(_ d: Data?) -> Opt? {
    guard let d, let p = DNSWire.parse([UInt8](d)), let o = p.records.first(where: { $0.type == 41 }) else { return nil }
    let b = [UInt8](d)
    var out: Opt = []
    var i = o.rdataOffset
    while i + 4 <= o.rdataOffset + o.rdataLength {
        let c = UInt16(b[i]) << 8 | UInt16(b[i + 1]), n = Int(b[i + 2]) << 8 | Int(b[i + 3])
        out.append((c, Array(b[(i + 4)..<(i + 4 + n)]))); i += 4 + n
    }
    return out
}
private func codes(_ d: Data?) -> [UInt16]? { options(d)?.map(\.0) }
private func fullRcode(_ d: Data?) -> Int? { d.flatMap { DNSWire.parse([UInt8]($0)) }?.fullRcode }

/// Records every query it receives and answers with `handler` after `delay`.
private final class Witness: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [Data] = []
    let handler: @Sendable (Data) -> Data
    let delay: Duration
    init(delay: Duration = .zero, _ handler: @escaping @Sendable (Data) -> Data = { dReply($0) }) { self.handler = handler; self.delay = delay }
    var queries: [Data] { lock.withLock { seen } }
    var calls: Int { lock.withLock { seen.count } }
    func query(_ m: Data) async throws -> Data {
        lock.withLock { seen.append(m) }
        if delay > .zero { try await Task.sleep(for: delay) }
        return handler(m)
    }
    func close() async {}
}
private func makePipeline(_ up: any DNSUpstream, cache: Bool = true, rules: String = "") -> DNSFilterPipeline {
    let p = DNSFilterPipeline(upstream: up, upstreamName: "witness")
    p.setPolicy(filter: compiled(rules), runtime: .init(enabled: !rules.isEmpty, blockMode: .nxdomain, cacheEnabled: cache))
    return p
}

private let ecs4: [UInt8] = [0, 1, 24, 0, 192, 0, 2]                                 // 192.0.2.0/24
private let ecs6: [UInt8] = [0, 2, 56, 0, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0]              // 2001:db8::/56
private let zero4: [UInt8] = [0, 1, 0, 0], zero6: [UInt8] = [0, 2, 0, 0]
private let clientCookie: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
private let fullCookie: [UInt8] = clientCookie + [UInt8](repeating: 0xAB, count: 16)

// MARK: Padding

@Suite struct Phase5PaddingTests {
    static func names() -> [String] {
        var out: [String] = []
        for n in [1, 2, 7, 20, 40, 63] { out.append(String(repeating: "a", count: n) + ".example.org") }
        out.append((0..<3).map { _ in String(repeating: "b", count: 63) }.joined(separator: ".") + ".example")     // near the name limit
        out.append("x")
        return out
    }

    @Test func everyOrdinaryQueryIsPaddedToA128ByteBlock() throws {
        for name in Self.names() {
            let variants: [(String, Data)] = [
                ("no EDNS", makeQuery(name)),
                ("empty OPT", eq(name, [])),
                ("DO, payload 4096, zero-prefix ECS", eq(name, payload: 4096, doBit: true, [(8, zero4)])),
                ("client padding", eq(name, [(12, [UInt8](repeating: 0, count: 300))])),
                ("unknown option", eq(name, [(65001, [1, 2, 3])])),
            ]
            for (label, q) in variants {
                let (padded, plan) = QueryPadding.pad(q)
                let b = [UInt8](padded), qb = [UInt8](q)
                #expect(plan.padded && b.count % 128 == 0, "\(label) \(name): \(b.count)")
                let p = try #require(DNSWire.parse(b), "\(label)")
                let qp = DNSWire.parse(qb)!
                #expect(DNSWire.queryIsWellFormed(b, p), "\(label)")
                #expect(Array(b[0..<10]) == Array(qb[0..<10]) && b[10] == 0 && b[11] == 1, "ID, flags and counts kept; one OPT")
                #expect(Array(b[12..<p.questionEnd]) == Array(qb[12..<qp.questionEnd]), "question unchanged")
                let opts = try #require(options(padded))
                #expect(opts.filter { $0.0 == 12 }.count == 1 && opts.last?.0 == 12, "one padding option, last: \(opts.map(\.0))")
                #expect(opts.last!.1.allSatisfy { $0 == 0 }, "padding is zero bytes (RFC 7830 §3)")
                // Build 78: an OPT added here also carries the zero-prefix request; a query's own OPT gets nothing added.
                let added: Opt = qp.ednsPresent ? [] : [(UInt16(8), zero4)]
                #expect(opts.dropLast().map(\.0) == (qp.ednsOptionCodes.filter { $0 != 12 }) + added.map(\.0), "other options kept in order")
                #expect(opts.dropLast().map(\.1) == (options(q) ?? []).filter { $0.0 != 12 }.map(\.1) + added.map(\.1))
                #expect(opts.filter { $0.0 == 8 }.count == (qp.clientSubnet != nil || !qp.ednsPresent ? 1 : 0), "never two Client Subnets")
                #expect(plan.addedOPT == !qp.ednsPresent)
                if qp.ednsPresent {
                    #expect(p.ednsPayload == qp.ednsPayload && p.dnssecOK == qp.dnssecOK && p.ednsVersion == 0, "payload, DO and version kept")
                    #expect(p.clientSubnet == qp.clientSubnet)
                } else {
                    #expect(p.ednsPayload == 512 && !p.dnssecOK, "an added OPT asks for no more than a client without EDNS accepts")
                    #expect(p.clientSubnet == zero4)
                }
            }
        }
    }

    @Test func messagesThatCannotBeModifiedAreSentExactlyAsGiven() {
        let ordinary = makeQuery("www.example.org")
        var trailing = [UInt8](ordinary); trailing.append(0)
        var response = [UInt8](ordinary); response[2] |= 0x80
        var notify = [UInt8](ordinary); notify[2] = 0x20                                       // opcode 4
        var answerInQuery = [UInt8](eq("www.example.org", [])); answerInQuery[7] = 1; answerInQuery[11] = 0
        answerInQuery = Array(answerInQuery.prefix(answerInQuery.count - 11)) + [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]
        let v1 = stabQuery("www.example.org", opt: (version: 1, doBit: false, payload: 1232, options: []))
        let cases: [(String, Data)] = [
            ("TSIG", signedQuery("www.example.org", [(10, clientCookie), (8, ecs4)])),
            ("SIG(0)", signedQuery("www.example.org", [], signature: sig0Record)),
            ("trailing byte", Data(trailing)), ("response", Data(response)), ("NOTIFY", Data(notify)),
            ("answer record", Data(answerInQuery)), ("EDNS version 1", v1), ("short", Data([0, 1, 2])),
            ("AXFR", makeQuery("example.org", type: 252)), ("TKEY", makeQuery("example.org", type: 249)),
        ]
        for (label, q) in cases {
            let (out, plan) = QueryPadding.pad(q)
            #expect(out == q && plan == .unchanged, "\(label) is sent unchanged and unpadded")
        }
    }

    @Test func aQueryThatWouldPassTheMessageLimitIsNotPadded() {
        // 34 bytes of header, question and OPT, plus a 65,400-byte option: padded, it would be 65,536 bytes.
        let q = eq("a", [(65001, [UInt8](repeating: 1, count: 65_400))])
        #expect(q.count == 65_434)
        let (out, plan) = QueryPadding.pad(q)
        #expect(out == q && plan == .unchanged)
        // One block smaller, it is padded to exactly 65,408.
        let (fits, fitsPlan) = QueryPadding.pad(eq("a", [(65001, [UInt8](repeating: 1, count: 65_300))]))
        #expect(fitsPlan.padded && fits.count == 65_408)
    }

    @Test func anAddedOPTIsTakenOutOfTheReplyAndNothingElseIs() throws {
        let q = makeQuery("www.example.org")
        let (padded, plan) = QueryPadding.pad(q)
        #expect(plan.addedOPT)
        // The resolver answers the padded query with its own OPT (padding, an Extended DNS Error) after an additional record.
        let glue: [UInt8] = dnsName("ns.example.org") + [0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 53]
        let reply = dReply(padded, options: [(8, zero6), (15, [0, 3]), (12, [UInt8](repeating: 0, count: 400))], additional: [glue])
        let restored = try QueryPadding.restore(reply, plan)
        let rp = try #require(DNSWire.parse([UInt8](restored)))
        #expect(!rp.ednsPresent && rp.records.count == 2 && rp.records.last?.type == 1, "the OPT record (echo, EDE, padding) is gone, the glue stays")
        var expected = Array([UInt8](reply).prefix(restored.count)); expected[11] -= 1
        #expect([UInt8](restored) == expected, "only the OPT record and ARCOUNT change")
        #expect(DNSWire.validateReply(query: DNSWire.parse([UInt8](q))!, reply: [UInt8](restored)) != nil)
        // No OPT in the reply: returned as it is.
        let plain = dReply(padded)
        #expect(try QueryPadding.restore(plain, plan) == plain)
        // An extended RCODE cannot be expressed to a client that did not use EDNS; an OPT that is not last cannot be removed cleanly.
        #expect(throws: DNSProxyError.badResponse) { try QueryPadding.restore(dReply(padded, options: [], rcode: 0, extRcode: 1), plan) }
        // BADVERS (16) would read as NOERROR and BADCOOKIE (23) as 7 without the OPT: both fail, with the request's echo present too.
        for (rcode, label) in [(UInt8(0), "BADVERS"), (7, "BADCOOKIE")] {
            #expect(throws: DNSProxyError.badResponse, "\(label)") {
                try QueryPadding.restore(dReply(padded, answers: [], options: [(8, zero4), (15, [0, 0])], rcode: rcode, extRcode: 1), plan)
            }
        }
        let optFirst = Data([UInt8](dReply(padded, options: [], additional: [])) + glue).replacingARCount(2)
        #expect(throws: DNSProxyError.badResponse) { try QueryPadding.restore(optFirst, plan) }
        // The client's own OPT: the reply is untouched here (the pipeline and the cache remove reply padding themselves).
        let (_, kept) = QueryPadding.pad(eq("www.example.org", []))
        let withPadding = dReply(eq("www.example.org", []), options: [(12, [0, 0, 0])])
        #expect(try QueryPadding.restore(withPadding, kept) == withPadding)
    }

    @Test func theTransportPadsOnTheWireAndOnlyOrdinaryQueries() async throws {
        let server = try Phase3DoTPipelineTests.LoopbackDoTServer(.answer)
        try await server.start(); defer { server.stop() }
        let client = Phase3DoTPipelineTests.client(server, pipelining: nil)
        defer { Task { await client.close() } }
        let q = makeQuery("www.example.org", id: 0x0101)
        let r = try await client.query(q, timeout: .seconds(5))
        #expect(Phase3DoTPipelineTests.matches(r, q))
        let signed = signedQuery("www.example.org", [(10, clientCookie)])
        _ = try await client.query(signed, timeout: .seconds(5))
        let wire = server.received
        #expect(wire.count == 2)
        // Build 77 sent [12] here: an ordinary query without EDNS reached the resolver with no zero-prefix request (report §11.10).
        #expect(wire[0].count % 128 == 0 && codes(wire[0]) == [8, 12], "padded, with the zero-prefix request: \(wire[0].count) bytes")
        #expect(options(wire[0])?.first?.1 == zero4)
        #expect(wire[1] == signed, "a signed query reached the resolver byte for byte")
    }
}

private extension Data {
    func replacingARCount(_ n: UInt8) -> Data { var d = self; d[10] = 0; d[11] = n; return d }
}

// MARK: Client Subnet and cookies

@Suite struct Phase5QueryPrivacyTests {
    @Test func clientValuesAreRemovedAndZeroPrefixRequestsKept() throws {
        let cases: [(String, Opt, Opt)] = [
            ("IPv4 subnet", [(8, ecs4)], []),
            ("IPv6 subnet", [(8, ecs6)], []),
            ("IPv4 zero prefix", [(8, zero4)], [(8, zero4)]),
            ("IPv6 zero prefix", [(8, zero6)], [(8, zero6)]),
            ("zero prefix with address bytes", [(8, [0, 1, 0, 0, 192])], []),
            ("unknown family", [(8, [0, 3, 0, 0])], []),
            ("short subnet option", [(8, [0, 1, 0])], []),
            ("client cookie", [(10, clientCookie)], []),
            ("client and server cookie", [(10, fullCookie)], []),
            ("keepalive", [(11, [])], []),
            ("padding", [(12, [0, 0, 0, 0])], []),
            ("all of them, with an unknown option kept in place", [(10, clientCookie), (65001, [9]), (8, ecs4), (11, []), (12, [0])], [(65001, [9])]),
            ("nothing to remove", [(65001, [9])], [(65001, [9])]),
        ]
        for (label, given, expected) in cases {
            let q = eq("www.example.org", doBit: true, given)
            let qb = [UInt8](q), p = DNSWire.parse(qb)!
            let (u, up) = MessagePrivacy.upstreamQuery(qb, p)
            let reparsed = try #require(DNSWire.parse(u), "\(label)")
            #expect(options(Data(u))!.map(\.0) == expected.map(\.0) && options(Data(u))!.map(\.1) == expected.map(\.1), "\(label)")
            #expect(DNSWire.queryIsWellFormed(u, reparsed) && reparsed.dnssecOK && reparsed.ednsPayload == 1232, "\(label)")
            // The parsed form updated in place is the parsed form of the bytes.
            #expect(up.ednsOptionCodes == reparsed.ednsOptionCodes && up.clientSubnet == reparsed.clientSubnet, "\(label)")
            #expect(up.records.count == reparsed.records.count && up.records[0].rdataLength == reparsed.records[0].rdataLength
                    && up.records[0].rdataOffset == reparsed.records[0].rdataOffset && up.questionEnd == reparsed.questionEnd, "\(label)")
            if given.map(\.0) == expected.map(\.0) { #expect(u == qb, "\(label): unchanged bytes") }
        }
    }

    @Test func zeroPrefixInsertionReplacesOrAddsOnlyWhenAsked() throws {
        for (given, label) in [([(UInt16(8), ecs4)], "subnet"), ([], "none"), ([(UInt16(10), clientCookie)], "cookie")] as [(Opt, String)] {
            let qb = [UInt8](eq("www.example.org", given)), p = DNSWire.parse(qb)!
            let (u, up) = MessagePrivacy.upstreamQuery(qb, p, addZeroPrefix: true)
            #expect(DNSWire.parse(u)?.clientSubnet == zero4 && up.clientSubnet == zero4 && codes(Data(u)) == [8], "\(label)")
        }
        let kept = [UInt8](eq("www.example.org", [(8, zero6)]))
        #expect(MessagePrivacy.upstreamQuery(kept, DNSWire.parse(kept)!, addZeroPrefix: true).0 == kept, "the client's own request stays")
        let noEDNS = [UInt8](makeQuery("www.example.org"))
        #expect(MessagePrivacy.upstreamQuery(noEDNS, DNSWire.parse(noEDNS)!, addZeroPrefix: true).0 == noEDNS, "no OPT record is added for it")
        #expect(DNSFilterPipeline.addsZeroPrefixSubnet, "on by default from Build 76 (crosswalk §23)")
    }

    @Test func signedAndUnusualQueriesReachTheResolverUnchanged() async {
        let up = Witness()
        let p = makePipeline(up)
        let signed = signedQuery("www.example.org", [(10, clientCookie), (8, ecs4)])
        let sig0 = signedQuery("www.example.org", [(8, ecs4)], signature: sig0Record)
        _ = await p.resolve(signed)
        _ = await p.resolve(sig0)
        #expect(up.queries == [signed, sig0])
    }

    @Test func theResolverNeverSeesClientIdentifiers() async throws {
        let up = Witness()
        let p = makePipeline(up, cache: false)
        let corp = Witness()
        p.setForwarders([("corp.example", corp, "Corp")])
        for (i, ecs) in [ecs4, ecs6].enumerated() {
            _ = await p.resolve(eq("n\(i).example.org", [(8, ecs), (10, fullCookie), (11, []), (12, [0, 0])]))
        }
        _ = await p.resolve(eq("host.corp.example", [(8, ecs4), (10, clientCookie)]))
        _ = await p.resolve(eq("z.example.org", [(8, zero6), (10, clientCookie)]))
        let sent = up.queries
        #expect(sent.count == 3 && corp.calls == 1)
        // Subnet, cookie, keepalive and padding removed; the zero-prefix request takes the subnet's place (Build 76).
        #expect(options(sent[0])?.map(\.0) == [8] && options(sent[0])?.map(\.1) == [zero4], "\(sent.map { codes($0) ?? [] })")
        #expect(options(sent[1])?.map(\.0) == [8] && options(sent[1])?.map(\.1) == [zero4], "an IPv6 subnet is replaced the same way")
        #expect(options(corp.queries.first)?.map(\.1) == [zero4], "a domain route is held to the same rule")
        #expect(options(sent[2])?.map(\.1) == [zero6], "a zero-prefix request is kept")
    }

    @Test func repliesReachTheAppWithoutTheResolversExchangeOptions() async throws {
        let up = Witness { q in
            let sent = DNSWire.parse([UInt8](q))?.clientSubnet
            let ecsBack: Opt = [(UInt16(8), sent ?? [0, 1, 24, 24, 192, 0, 2])]
            return dReply(q, options: [(10, fullCookie), (11, [0, 100])] + ecsBack + [(15, [0, 3]), (12, [UInt8](repeating: 0, count: 100))])
        }
        let p = makePipeline(up, cache: false)
        let r = await p.resolve(eq("www.example.org", [(10, clientCookie), (8, ecs4)]))
        #expect(codes(r) == [15], "only the Extended DNS Error reaches the app: \(codes(r) ?? [])")
        let z = await p.resolve(eq("zero.example.org", [(8, zero4)]))
        #expect(codes(z) == [8, 15] && options(z)?.first?.1 == zero4, "the echo of a zero-prefix request is kept")
        // Without EDNS the reply carries no OPT the app did not ask for (the pipeline passes on what the resolver sent otherwise).
        #expect(fullRcode(await p.resolve(makeQuery("plain.example.org"))) == 0)
    }

    @Test func subnetsAndCookiesNoLongerSplitTheCache() async throws {
        let up = Witness()
        let p = makePipeline(up)
        let a = await p.resolve(eq("cdn.example.org", id: 1, [(8, ecs4), (10, clientCookie)]))
        let b = await p.resolve(eq("cdn.example.org", id: 2, [(8, ecs6)]))
        let c = await p.resolve(eq("cdn.example.org", id: 3, [(10, [8, 7, 6, 5, 4, 3, 2, 1])]))
        #expect(up.calls == 1, "one exchange: the resolver was asked the same question each time")
        #expect([a, b, c].allSatisfy { (codes($0) ?? []).isEmpty && fullRcode($0) == 0 })
        #expect([a, b, c].map { $0.flatMap { DNSWire.parse([UInt8]($0))?.id } } == [1, 2, 3])
        // Build 76: those were all sent with the IPv4 zero-prefix request, so an app's own IPv4 zero-prefix request is the same
        // question and shares the entry; an IPv6 one is a different question to the resolver: its own entry.
        _ = await p.resolve(eq("cdn.example.org", [(8, zero4)]))
        #expect(up.calls == 1)
        _ = await p.resolve(eq("cdn.example.org", [(8, zero6)]))
        _ = await p.resolve(eq("cdn.example.org", [(8, zero6)]))
        #expect(up.calls == 2)
    }

    @Test func anUnexpectedSubnetInAReplyIsNeitherRelayedNorCached() async {
        let up = Witness { dReply($0, options: [(8, [0, 1, 24, 24, 192, 0, 2])]) }
        let p = makePipeline(up)
        for _ in 0..<2 { #expect(codes(await p.resolve(eq("odd.example.org", []))) == []) }
        #expect(up.calls == 2, "a reply tailored to a subnet nobody sent is not shared")
    }

    @Test func differentCookiesAndSubnetsShareOneExchange() async {
        let up = Witness(delay: .milliseconds(150))
        let p = makePipeline(up, cache: false)
        let rs = await withTaskGroup(of: Data?.self) { g in
            for i in 0..<8 {
                let ecs: [UInt8] = [0, 1, 24, 0, 192, 0, UInt8(i)]
                g.addTask { await p.resolve(eq("burst.example.org", id: UInt16(i), [(10, [UInt8](repeating: UInt8(i), count: 8)), (8, ecs)])) }
            }
            var out: [Data?] = []; for await r in g { out.append(r) }; return out
        }
        #expect(up.calls == 1 && rs.allSatisfy { fullRcode($0) == 0 }, "\(up.calls) exchanges")
    }

    @Test func badCookieToAQueryWithoutACookieIsAFailureAndNeverRetried() async {
        let up = Witness { dReply($0, answers: [], options: [], rcode: 7, extRcode: 1) }          // 23 = BADCOOKIE
        let p = makePipeline(up)
        let first = await p.resolve(eq("bc.example.org", [(10, clientCookie)]))
        let second = await p.resolve(eq("bc.example.org", [(10, clientCookie)]))
        #expect(fullRcode(first) == 2 && fullRcode(second) == 2, "SERVFAIL to the app")
        #expect(up.calls == 1, "not sent again with a cookie, nor at once without one")
        #expect(codes(up.queries.first) == [8], "no cookie went upstream; only the zero-prefix request (Build 76)")
    }

    @Test func badCookieToASignedQueryThatCarriedACookieIsPassedOn() async {
        let up = Witness { dReply($0, answers: [], options: [(10, fullCookie)], rcode: 7, extRcode: 1, trailer: tsigRecord) }
        let p = makePipeline(up)
        let q = signedQuery("bc.example.org", [(10, clientCookie)])
        let r = await p.resolve(q)
        #expect(fullRcode(r) == 23 && codes(r) == [10], "the signed reply is delivered unchanged")
        #expect(up.queries == [q])
    }

    @Test func aCachedAnswerReachesEveryAppWithoutExchangeOptions() async {
        let up = Witness { dReply($0, options: [(11, [0, 50]), (15, [0, 3])]) }
        let p = makePipeline(up)
        _ = await p.resolve(eq("ka.example.org", []))
        let hit = await p.resolve(eq("ka.example.org", [(11, [])]))
        #expect(up.calls == 1 && codes(hit) == [15], "keepalive is about the resolver's connection, not the app's")
    }
}

// MARK: Zero-prefix Client Subnet by default (Build 76)

@Suite struct Phase5ZeroPrefixDefaultTests {
    /// Echoes the Client Subnet it received with SCOPE PREFIX-LENGTH 0 (RFC 7871 §7.2.1), with an Extended DNS Error after it.
    fileprivate static func echoing() -> Witness {
        Witness { q in
            let sent = DNSWire.parse([UInt8](q))?.clientSubnet
            return dReply(q, options: (sent.map { [(UInt16(8), $0)] } ?? []) + [(15, [0, 3])])
        }
    }

    @Test func everyEligibleQueryCarriesTheRequestAndNothingElseChanges() async throws {
        let up = Witness()
        let p = makePipeline(up, cache: false)
        let plain = eq("a.example.org", doBit: true, [])
        let other = eq("b.example.org", [(65001, [9])])
        _ = await p.resolve(plain)
        _ = await p.resolve(other)
        let sent = up.queries
        let s0 = try #require(DNSWire.parse([UInt8](sent[0]))), s1 = try #require(DNSWire.parse([UInt8](sent[1])))
        #expect(s0.clientSubnet == zero4 && s0.dnssecOK && s0.ednsPayload == 1232 && s0.qname == DNSWire.parse([UInt8](plain))!.qname)
        #expect(DNSWire.queryIsWellFormed([UInt8](sent[0]), s0) && sent[0].count == plain.count + 8, "one 8-byte option, nothing else")
        #expect(Array(sent[0][2..<12]) == Array(plain[2..<12]), "flags and counts unchanged")
        #expect(options(sent[1])?.map(\.0) == [65001, 8], "an option the proxy does not know is kept in place, the request after it")
        #expect(s1.clientSubnet == zero4)
    }

    @Test func queriesThatAreNotEligibleReachTheResolverUnchanged() async {
        let up = Witness()
        let p = makePipeline(up, cache: false)
        let noEDNS = makeQuery("plain.example.org")
        let tsig = signedQuery("s.example.org", [])
        let sig0 = signedQuery("s0.example.org", [], signature: sig0Record)
        let ownV6 = eq("v6.example.org", [(8, zero6)])
        for q in [noEDNS, tsig, sig0, ownV6] { _ = await p.resolve(q) }
        #expect(up.queries == [noEDNS, tsig, sig0, ownV6], "no OPT added, signed messages byte for byte, the app's own request kept")
    }

    @Test func theEchoReachesOnlyAnAppThatSentTheSameRequest() async {
        let up = Self.echoing()
        let p = makePipeline(up, cache: false)
        #expect(codes(await p.resolve(eq("none.example.org", []))) == [15], "RFC 7871 §7.2.2: no ECS in a reply to a query without it")
        #expect(codes(await p.resolve(eq("addr.example.org", [(8, ecs4)]))) == [15], "nor to one whose subnet was replaced")
        let own = await p.resolve(eq("own.example.org", [(8, zero4)]))
        #expect(codes(own) == [8, 15] && options(own)?.first?.1 == zero4, "an app's own zero-prefix request gets its echo")
    }

    @Test func aMatchingEchoIsCachedAndServedWithoutTheOption() async {
        let up = Self.echoing()
        let p = makePipeline(up)
        let first = await p.resolve(eq("c.example.org", id: 1, []))
        let second = await p.resolve(eq("c.example.org", id: 2, [(10, clientCookie)]))
        let own = await p.resolve(eq("c.example.org", id: 3, [(8, zero4)]))
        #expect(up.calls == 1, "one exchange; \(up.calls)")
        #expect(codes(first) == [15] && codes(second) == [15] && codes(own) == [8, 15])
    }

    @Test func anEchoForAnotherSubnetIsNeverCached() async {
        // A subnet the proxy never sent, or a zero-prefix echo with a non-zero SCOPE (an answer tailored to some subnet): not shared.
        // A zero-prefix echo of the other family (SOURCE and SCOPE 0, no address: OpenDNS's answer to the IPv4 request) says no
        // subnet was used, and is shared.
        for (echo, shared) in [([UInt8]([0, 1, 24, 0, 192, 0, 2]), false), ([0, 1, 0, 24], false), ([0, 2, 0, 24], false),
                               ([0, 1, 0, 0, 0], false), ([0, 2, 0, 0], true), ([0, 1, 0, 0], true)] {
            let up = Witness { dReply($0, options: [(8, echo)]) }
            let p = makePipeline(up)
            for _ in 0..<2 { #expect(codes(await p.resolve(eq("t.example.org", []))) == [], "\(echo): never relayed to an app that sent none") }
            #expect(up.calls == (shared ? 1 : 2), "\(echo): \(up.calls) exchanges")
        }
        #expect(MessagePrivacy.subnetEchoMatches([0, 1, 24, 16, 192, 0, 2], sent: [0, 1, 24, 0, 192, 0, 2]), "same subnet, any SCOPE")
        #expect(!MessagePrivacy.subnetEchoMatches([0, 1, 24, 0, 192, 0, 3], sent: [0, 1, 24, 0, 192, 0, 2]))
        #expect(!MessagePrivacy.subnetEchoMatches([0, 2, 0, 0], sent: nil) && !MessagePrivacy.subnetEchoMatches(nil, sent: [0, 1, 0, 0]))
    }

    @Test func anAliasTargetIsAskedWithTheRequestAndAnsweredWithoutIt() async throws {
        let up = Self.echoing()
        let p = makePipeline(up, rules: "||old.example^$dnsrewrite=new.example\n")
        let r = try #require(await p.resolve(eq("old.example", [])))
        #expect(DNSWire.parse([UInt8](try #require(up.queries.first)))?.clientSubnet == zero4)
        #expect(!(codes(r) ?? []).contains(8), "the alias answer is built from the app's own query")
    }

    @Test func odohCarriesTheQueryAsSentInsideItsOwnPadding() throws {
        let q = [UInt8](eq("o.example.org", []))
        let (u, _) = MessagePrivacy.upstreamQuery(q, DNSWire.parse(q)!, addZeroPrefix: DNSFilterPipeline.addsZeroPrefixSubnet)
        let target = ODoHClient.TargetConfig(publicKey: Curve25519.KeyAgreement.PrivateKey().publicKey, keyID: [UInt8](repeating: 1, count: 32), fetched: Date())
        let (_, ctx) = try ODoHClient.encryptQuery(u, target: target)
        let n = Int(ctx.plaintext[0]) << 8 | Int(ctx.plaintext[1])
        #expect(n == u.count && Array(ctx.plaintext[2..<(2 + n)]) == u, "the inner DNS message is the query as sent, byte for byte")
        #expect(ctx.plaintext.count % 128 == 0, "ODoH's own padding (RFC 9230 §6), unchanged")
        #expect(DNSWire.parse(Array(ctx.plaintext[2..<(2 + n)]))?.clientSubnet == zero4)
    }
}

// MARK: Zero-prefix request for queries without EDNS (Build 78)

/// Stands in for an encrypted transport: pads the query exactly as DoH, DoH3, DoT and DoQ do, records what goes on the wire, answers
/// like a resolver (an A record and its own OPT: an echo of the Client Subnet it received, in the IPv6 family as OpenDNS sends it, an
/// Extended DNS Error and response padding), and restores the reply as the transport does.
private final class PaddingTransport: DNSUpstream, @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [Data] = []
    let delay: Duration
    let extRcode: UInt8
    init(delay: Duration = .zero, extRcode: UInt8 = 0) { self.delay = delay; self.extRcode = extRcode }
    var wire: [Data] { lock.withLock { seen } }
    func query(_ m: Data) async throws -> Data {
        let (padded, plan) = QueryPadding.pad(m)
        lock.withLock { seen.append(padded) }
        if delay > .zero { try await Task.sleep(for: delay) }
        let echo: Opt = DNSWire.parse([UInt8](padded))?.clientSubnet != nil ? [(UInt16(8), zero6)] : []
        let r = dReply(padded, options: echo + [(15, [0, 3]), (12, [UInt8](repeating: 0, count: 64))], extRcode: extRcode)
        return try QueryPadding.restore(r, plan)
    }
    func close() async {}
}

@Suite struct Phase5ZeroPrefixWithoutEDNSTests {
    @Test func everyOrdinaryQueryTypeWithoutEDNSCarriesTheRequestOnce() throws {
        for type: UInt16 in [1, 28, 16, 65, 64, 33, 15, 12] {          // A, AAAA, TXT, HTTPS, SVCB, SRV, MX, PTR
            let q = makeQuery("www.example.org", type: type)
            let (padded, plan) = QueryPadding.pad(q)
            let p = try #require(DNSWire.parse([UInt8](padded)))
            #expect(plan.addedOPT && padded.count % 128 == 0, "type \(type)")
            #expect(p.records.filter { $0.type == 41 }.count == 1 && codes(padded) == [8, 12], "one OPT: request, then padding (type \(type))")
            #expect(p.clientSubnet == zero4 && !p.dnssecOK && p.ednsPayload == 512 && p.ednsVersion == 0 && p.qtype == type)
        }
    }

    @Test func nothingIsAddedTwiceOrWhereItDoesNotBelong() throws {
        // A query whose own OPT already carries the request (the pipeline put it there): one Client Subnet, not two.
        let viaPipeline = eq("a.example.org", [(8, zero4)])
        #expect(codes(QueryPadding.pad(viaPipeline).0) == [8, 12])
        // An app's own IPv6 request is kept as it is; nothing else is added to a query's own OPT.
        #expect(options(QueryPadding.pad(eq("b.example.org", [(8, zero6)])).0)?.map(\.1).first == zero6)
        #expect(codes(QueryPadding.pad(eq("c.example.org", [])).0) == [12], "a query's own OPT: the pipeline decides, not the transport")
        // Signed and unusual messages: byte for byte, no OPT added.
        for q in [signedQuery("s.example.org", []), signedQuery("s.example.org", [], signature: sig0Record), makeQuery("example.org", type: 252)] {
            #expect(QueryPadding.pad(q).0 == q)
        }
        // With the request switched off the added OPT carries padding only (the setting is honoured, not hard-wired).
        #expect(codes(QueryPadding.pad(makeQuery("d.example.org"), addsZeroPrefix: false).0) == [12])
    }

    @Test func theAppGetsAPlainReplyAndTheCacheAndCoalescerStillShare() async throws {
        let t = PaddingTransport(delay: .milliseconds(100))
        let p = makePipeline(t)
        // Eight identical lookups at once: one exchange (coalesced), every app gets a reply without OPT.
        let rs = await withTaskGroup(of: Data?.self) { g in
            for i in 0..<8 { g.addTask { await p.resolve(makeQuery("shared.example.org", id: UInt16(i))) } }
            var out: [Data?] = []; for await r in g { out.append(r) }; return out
        }
        #expect(t.wire.count == 1, "\(t.wire.count) exchanges")
        #expect(rs.allSatisfy { r in r.flatMap { DNSWire.parse([UInt8]($0)) }.map { !$0.ednsPresent && $0.rcode == 0 && $0.answerCount == 1 } ?? false },
                "no OPT, no echo, no EDE reaches an app that sent no EDNS")
        // The answer is cached although the resolver echoed the request in the other family (OpenDNS's form).
        _ = await p.resolve(makeQuery("shared.example.org", id: 99))
        #expect(t.wire.count == 1, "served from the cache")
        #expect(codes(t.wire[0]) == [8, 12] && options(t.wire[0])?.first?.1 == zero4)
    }

    @Test func anExtendedRcodeToTheAddedOPTFailsAndIsNotRetried() async {
        let t = PaddingTransport(extRcode: 1)                           // BADVERS: low bits 0 would read as NOERROR
        let p = makePipeline(t)
        let r = await p.resolve(makeQuery("e.example.org"))
        #expect(fullRcode(r) == 2, "SERVFAIL, never NOERROR")
        #expect(t.wire.count == 1 && codes(t.wire[0]) == [8, 12], "sent once, with the request; not retried without it")
    }

    @Test func dnssecQueriesKeepTheirBitsAndGetTheRequestFromThePipeline() async throws {
        let t = PaddingTransport()
        let p = makePipeline(t, cache: false)
        _ = await p.resolve(stabQuery("v.example.org", flags: 0x0110, opt: (version: 0, doBit: true, payload: 1232, options: [])))
        let sent = try #require(t.wire.first)
        let w = try #require(DNSWire.parse([UInt8](sent)))
        #expect(w.dnssecOK && w.flags & 0x0010 != 0 && w.ednsPayload == 1232 && w.clientSubnet == zero4 && codes(t.wire[0]) == [8, 12])
    }
}

// MARK: Record shapes

@Suite struct Phase5RecordShapeTests {
    static func srv(_ target: [UInt8]) -> [UInt8] { [0, 10, 0, 5, 0x01, 0xBB] + target }
    static func svcb(priority: UInt16 = 1, target: [UInt8] = dnsName("svc.example.org"), _ params: [(UInt16, [UInt8])]) -> [UInt8] {
        var rd = DNSWire.be16(priority) + target
        for (k, v) in params { rd += DNSWire.be16(k) + DNSWire.be16(UInt16(v.count)) + v }
        return rd
    }
    static let ech: [UInt8] = [0x00, 0x3C] + (0..<60).map { UInt8($0) }
    static let fullService: [(UInt16, [UInt8])] = [(0, [0, 1, 0, 3]), (1, [2] + Array("h2".utf8) + [2] + Array("h3".utf8)), (3, [1, 187]),
                                                  (4, [192, 0, 2, 1, 192, 0, 2, 2]), (5, ech), (6, [0x20, 0x01, 0x0D, 0xB8] + [UInt8](repeating: 0, count: 11) + [1]),
                                                  (7, Array("/dns-query{?dns}".utf8)), (65000, [1, 2, 3])]

    func accepted(_ type: UInt16, _ rdata: [UInt8]) -> Bool {
        let q = makeQuery("www.example.org", type: type)
        return DNSWire.validateReply(query: DNSWire.parse([UInt8](q))!, reply: [UInt8](dReply(q, answers: [(type, rdata)]))) != nil
    }

    @Test func validRecordsOfEveryCheckedTypeAreAccepted() {
        let valid: [(String, UInt16, [UInt8])] = [
            ("SRV", 33, Self.srv(dnsName("sip.example.org"))), ("SRV root target", 33, Self.srv([0])),
            ("SRV compressed target", 33, Self.srv([0xC0, 0x0C])),
            ("TXT", 16, [5] + Array("hello".utf8)), ("TXT several", 16, [1, 65, 0, 3, 66, 67, 68]), ("TXT empty string", 16, [0]),
            ("TXT empty data", 16, []), ("TXT 255", 16, [255] + [UInt8](repeating: 0x61, count: 255)), ("SPF", 99, [4] + Array("v=sp".utf8)),
            ("DNAME", 39, dnsName("target.example.net")),
            ("HTTPS alias mode", 65, Self.svcb(priority: 0, target: dnsName("pool.example.net"), [])), ("HTTPS alias to root", 65, Self.svcb(priority: 0, target: [0], [])),
            ("HTTPS service mode, every defined key, ECH and an unknown key", 65, Self.svcb(Self.fullService)),
            ("SVCB, no params, root target", 64, Self.svcb(target: [0], [])), ("HTTPS ohttp", 65, Self.svcb([(1, [2, 104, 51]), (8, [])])),
            ("HTTPS no-default-alpn", 65, Self.svcb([(1, [2, 104, 50]), (2, [])])),
            ("HTTPS compressed target", 65, Self.svcb(target: [0xC0, 0x0C], [(3, [0, 80])])),
            ("RRSIG, opaque", 46, [UInt8](repeating: 1, count: 30)), ("DNSKEY, opaque", 48, [1, 1, 3, 13] + [UInt8](repeating: 2, count: 64)),
        ]
        for (label, type, rd) in valid { #expect(accepted(type, rd), "\(label)") }
    }

    @Test func malformedRecordsAreRejected() {
        let malformed: [(String, UInt16, [UInt8])] = [
            ("SRV too short", 33, [0, 10, 0, 5, 0, 80]), ("SRV byte after target", 33, Self.srv([0]) + [0]),
            ("SRV target runs past", 33, [0, 10, 0, 5, 0, 80, 9, 0x61]),
            ("TXT length past the end", 16, [6] + Array("hello".utf8)), ("TXT second string past the end", 16, [1, 65, 4, 66]),
            ("DNAME byte after name", 39, dnsName("t.example") + [0]), ("DNAME empty", 39, []),
            ("HTTPS too short", 65, [0, 1]), ("HTTPS no target", 65, [0, 1, 3, 0x61]),
            ("keys out of order", 65, Self.svcb([(3, [1, 187]), (1, [2, 104, 50])])), ("duplicate key", 65, Self.svcb([(3, [0, 1]), (3, [0, 2])])),
            ("value past the end", 65, Self.svcb([]) + [0, 3, 0, 4, 1, 187]), ("half a key", 65, Self.svcb([]) + [0, 3, 0]),
            ("SVCB keys out of order", 64, Self.svcb([(6, [UInt8](repeating: 0, count: 16)), (4, [192, 0, 2, 1])])),
            ("target name past the record", 65, [0, 1, 40, 0x61]),
        ]
        for (label, type, rd) in malformed { #expect(!accepted(type, rd), "\(label)") }
    }

    /// A value whose framing is sound but whose content breaks its key's rules (RFC 9460 §7, §8) is left to whoever reads it: the
    /// response stage blocks a record whose address hints it must read and cannot (Phase 1), and the asking app ignores the rest.
    @Test func svcParamValueFaultsAreLeftToTheirReaders() {
        let valueFaults: [(String, [UInt8])] = [
            ("empty alpn", Self.svcb([(1, [])])), ("empty alpn id", Self.svcb([(1, [0])])), ("alpn id past its value", Self.svcb([(1, [3, 104, 50])])),
            ("no-default-alpn with a value", Self.svcb([(2, [1])])), ("port of three bytes", Self.svcb([(3, [0, 0, 80])])),
            ("ipv4hint of five bytes", Self.svcb([(4, [192, 0, 2, 1, 9])])), ("ipv6hint of fifteen bytes", Self.svcb([(6, [UInt8](repeating: 0, count: 15))])),
            ("mandatory lists itself", Self.svcb([(0, [0, 0]), (3, [1, 187])])), ("mandatory key missing", Self.svcb([(0, [0, 3])])),
        ]
        for (label, rd) in valueFaults { #expect(accepted(65, rd), "\(label)") }
    }

    @Test func httpsRecordsReachTheAppByteForByte() async throws {
        let rd = Self.svcb(Self.fullService)
        let up = Witness { dReply($0, answers: [(65, rd)], options: []) }
        let p = makePipeline(up)
        let r = try #require(await p.resolve(eq("www.example.org", type: 65, [])))
        let rp = try #require(DNSWire.parse([UInt8](r)))
        let rec = try #require(rp.records.first { $0.type == 65 })
        #expect(Array([UInt8](r)[rec.rdataOffset..<(rec.rdataOffset + rec.rdataLength)]) == rd, "ECH, hints and unknown keys untouched")
    }

    @Test func anAliasAnswerWritesCompressedTargetsOutInFull() async throws {
        let up = Witness { q in
            let t = DNSWire.parse([UInt8](q))!.qtype
            return dReply(q, answers: [(t, t == 33 ? Self.srv([0xC0, 0x0C]) : Self.svcb(target: [0xC0, 0x0C], [(3, [0, 80])]))])
        }
        let p = makePipeline(up, rules: "||old.example^$dnsrewrite=new.example\n")
        for (type, expected) in [(UInt16(33), Self.srv(dnsName("new.example"))), (65, Self.svcb(target: dnsName("new.example"), [(3, [0, 80])]))] {
            let r = try #require(await p.resolve(makeQuery("old.example", type: type)))
            let b = [UInt8](r), rp = try #require(DNSWire.parse(b))
            let rec = try #require(rp.records.first { $0.type == type })
            #expect(Array(b[rec.rdataOffset..<(rec.rdataOffset + rec.rdataLength)]) == expected, "type \(type)")
        }
    }
}

// MARK: Fuzzing

@Suite struct Phase5MessageFuzzTests {
    typealias SplitMix = MalformedInputFuzzTests.SplitMix

    static func replySeeds() -> [([UInt8], DNSWire.Parsed, Int)] {
        let types: [(UInt16, [UInt8])] = [(33, Phase5RecordShapeTests.srv(dnsName("sip.example.org"))), (16, [3, 97, 98, 99, 1, 100]),
                                          (39, dnsName("t.example.net")), (65, Phase5RecordShapeTests.svcb(Phase5RecordShapeTests.fullService)),
                                          (64, Phase5RecordShapeTests.svcb(priority: 0, target: [0xC0, 0x0C], []))]
        return types.map { t, rd in
            let q = eq("www.example.org", type: t, [(8, zero4)])
            return ([UInt8](dReply(q, answers: [(t, rd)], options: [(10, fullCookie), (12, [0, 0])])), DNSWire.parse([UInt8](q))!, q.count)
        }
    }

    @Test func replyChecksNeverTrapOnMutatedRecords() {
        var rng = SplitMix(s: 0x5D5D_0001)
        var accepted = 0
        var cleaned = 0
        for (seed, qp, qcount) in Self.replySeeds() {
            for _ in 0..<4_000 {
                let m = MalformedInputFuzzTests.mutate(seed, &rng)
                if let rp = DNSWire.validateReply(query: qp, reply: m) {
                    accepted += 1
                    let (out, np) = MessagePrivacy.clientReply(m, rp, upstream: qp, client: qp, count: qcount)
                    if out != m { cleaned += 1 }
                    let op = DNSWire.parse(out)
                    #expect(op != nil && np.ednsOptionCodes == (op?.ednsOptionCodes ?? []) && np.clientSubnet == op?.clientSubnet)
                    #expect(DNSWire.validateReply(query: qp, reply: out) != nil, "a cleaned reply is still a valid reply")
                }
            }
        }
        #expect(accepted > 0 && cleaned > 0, "some mutations stay valid, so the accepted and clean-up paths are exercised too")
    }

    @Test func queryRewritingNeverTrapsAndAlwaysYieldsAWellFormedQuery() {
        var rng = SplitMix(s: 0x5D5D_0002)
        let seeds: [[UInt8]] = [
            [UInt8](eq("www.example.org", [(8, ecs4), (10, fullCookie), (11, []), (12, [0, 0, 0])])),
            [UInt8](eq("a.example", doBit: true, [(8, zero6), (65001, [1, 2])])),
            [UInt8](makeQuery("plain.example.org")), [UInt8](signedQuery("s.example.org", [(10, clientCookie)])),
        ]
        var rewritten = 0, padded = 0
        for seed in seeds {
            for _ in 0..<4_000 {
                let m = MalformedInputFuzzTests.mutate(seed, &rng)
                if let p = DNSWire.parse(m), !p.isResponse, DNSWire.queryIsWellFormed(m, p) {
                    let (u, up) = MessagePrivacy.upstreamQuery(m, p, addZeroPrefix: Bool.random(using: &rng))
                    if u != m { rewritten += 1 }
                    let rp = DNSWire.parse(u)
                    #expect(rp != nil && DNSWire.queryIsWellFormed(u, rp!) && rp!.ednsOptionCodes == up.ednsOptionCodes && rp!.clientSubnet == up.clientSubnet)
                }
                let (out, plan) = QueryPadding.pad(Data(m))
                if plan.padded {
                    padded += 1
                    let op = DNSWire.parse([UInt8](out))
                    #expect(out.count % 128 == 0 && op != nil && DNSWire.queryIsWellFormed([UInt8](out), op!))
                    _ = try? QueryPadding.restore(Data(MalformedInputFuzzTests.mutate([UInt8](out), &rng)), plan)
                } else {
                    #expect(out == Data(m))
                }
            }
        }
        #expect(rewritten > 0 && padded > 0)
    }
}

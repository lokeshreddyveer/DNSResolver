import DNSCore
import CryptoKit
import DNSFilterCore
import DNSProviders
import Persistence
import Foundation
import Testing
@testable import DNSProxyCore

/// Every parser that reads bytes from the network, fed truncated, bit-flipped, spliced and random input (seeded, reproducible).
/// A trap or hang here is a crash path in the extension; the assertion is simply that every case returns (nil / an error / a value).
@Suite struct MalformedInputFuzzTests {
    struct SplitMix: RandomNumberGenerator {
        var s: UInt64
        mutating func next() -> UInt64 { s &+= 0x9E3779B97F4A7C15; var z = s; z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9; z = (z ^ (z >> 27)) &* 0x94D049BB133111EB; return z ^ (z >> 31) }
    }

    /// Valid-looking seeds: a plain answer, a CNAME chain, a negative answer with SOA, and an EDNS query.
    static func seeds() -> [[UInt8]] {
        let q = makeQuery("www.example.org")
        return [
            [UInt8](makeResponse(for: q)),
            [UInt8](makeResponse(for: q, cnames: ["a.example.org", "b.example.org"])),
            [UInt8](makeResponse(for: q, a: nil, rcode: 3, soaMin: 60)),
            [UInt8](makeEDNSQuery("edns.example.org")),
        ]
    }

    static func mutate(_ seed: [UInt8], _ rng: inout SplitMix) -> [UInt8] {
        var b = seed
        switch Int.random(in: 0..<6, using: &rng) {
        case 0: if !b.isEmpty { b = Array(b.prefix(Int.random(in: 0..<b.count, using: &rng))) }                      // truncate
        case 1: for _ in 0..<Int.random(in: 1...8, using: &rng) where !b.isEmpty { b[Int.random(in: 0..<b.count, using: &rng)] ^= UInt8(1 << Int.random(in: 0..<8, using: &rng)) }   // bit flips
        case 2: for _ in 0..<Int.random(in: 1...6, using: &rng) where !b.isEmpty { b[Int.random(in: 0..<b.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng) }
        case 3: b += (0..<Int.random(in: 1...64, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }       // trailing junk
        case 4: b = (0..<Int.random(in: 0...300, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }       // pure noise
        default: if b.count > 14 { let i = Int.random(in: 12..<b.count, using: &rng); b[i] = 0xC0; if i + 1 < b.count { b[i + 1] = UInt8.random(in: 0...255, using: &rng) } }   // compression pointers anywhere
        }
        return b
    }

    @Test func dnsWireNeverTrapsOnMalformedMessages() {
        var rng = SplitMix(s: 0xD15C0)
        let seeds = Self.seeds()
        var parsed = 0
        for n in 0..<40_000 {
            let b = Self.mutate(seeds[n % seeds.count], &rng)
            _ = DNSWire.udpLimit(query: b)
            _ = DNSWire.servfail(query: b)
            _ = DNSWire.servfail(query: b, infoCode: 23, text: "x")
            _ = DNSWire.fitUDP(b, limit: Int.random(in: 0...1500, using: &rng))
            _ = DNSMessage.questionEnd(Data(b)); _ = DNSMessage.servfail(for: Data(b)); _ = DNSMessage.id(Data(b))
            // The same bytes as a slice with a non-zero start index, the shape network buffers really have.
            let padded = Data([9, 9, 9] + b).dropFirst(3)
            _ = DNSMessage.questionEnd(padded); _ = DNSMessage.servfail(for: padded); _ = DNSMessage.id(padded)
            guard let p = DNSWire.parse(b) else { continue }
            parsed += 1
            _ = DNSWire.cnameTargets(b, p)
            _ = DNSWire.cacheTTL(b, p)
            _ = DNSWire.removingEDNSOptions(b, p, codes: [10, 12])
            var copy = b; DNSWire.decrementTTLs(&copy, p, by: UInt32.random(in: 0...100_000, using: &rng))
            _ = DNSWire.synthesize(query: b, p, rcode: .nameError)
            _ = DNSWire.blocked(query: b, p, mode: .nullAddress)
            _ = DNSWire.rewritten(query: b, p, [])
            var id = b; DNSWire.setID(&id, 7)
        }
        #expect(parsed > 1000, "the mutator should still produce plenty of parseable messages (\(parsed))")
    }

    @Test func tcpFramerAndHTTP3FieldsNeverTrap() {
        var rng = SplitMix(s: 0xF2A3E)
        var framer = TCPFramer()
        for _ in 0..<20_000 {
            let chunk = Data((0..<Int.random(in: 0...200, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) })
            _ = framer.append(chunk)
            if Int.random(in: 0..<50, using: &rng) == 0 { framer = TCPFramer() }
            let block = (0..<Int.random(in: 0...120, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }
            _ = H3.fields(from: [0, 0] + block)
            _ = try? H3.parseResponse(block)
            _ = H3.huffmanDigits(block)
            _ = HPACKHuffman.decode(block)
            var i = 0; _ = H3.readVarint(block, &i)
            var j = 0; _ = H3.readPrefixed(block, &j, bits: Int.random(in: 1...8, using: &rng))
            _ = try? ODoHClient.parseConfigs(block)
        }
        // A valid response whose DATA frame claims an absurd length.
        _ = try? H3.parseResponse([0x01, 0x01, 0xD9, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        _ = try? H3.parseResponse([0x00, 0x80, 0x00, 0x00, 0x05, 1, 2])
    }

    @Test func httpOneFramingNeverTrapsOrHangsOnMalformedResponses() async {
        var rng = SplitMix(s: 0x417)
        let valid = [
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\nxxxxxxxxxxxx",
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\nc\r\nxxxxxxxxxxxx\r\n0\r\nT: 1\r\n\r\n",
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n",
        ].map { Array($0.utf8) }
        for n in 0..<3000 {
            var b = Self.mutate(valid[n % valid.count], &rng)
            // Deliver in random pieces; the source then reports the connection closed.
            var pieces: [Data] = []
            while !b.isEmpty { let k = min(b.count, Int.random(in: 1...40, using: &rng)); pieces.append(Data(b.prefix(k))); b.removeFirst(k) }
            let c = DoHConnection(address: "127.0.0.1", port: 1, serverName: "t.example", path: "/dns-query")
            let box = HTTP1FramingTests.ChunkBox(pieces)
            c.testSource = { try box.next() }
            _ = try? await c.readResponseForTesting()
        }
    }

    @Test func stampsArchivesSavedConfigurationAndObliviousRepliesNeverTrap() throws {
        var rng = SplitMix(s: 0x57A3)
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/:. sdns".utf8)
        let target = ODoHClient.TargetConfig(publicKey: Curve25519.KeyAgreement.PrivateKey().publicKey, keyID: Array(repeating: 7, count: 32), fetched: Date())
        let (_, context) = try ODoHClient.encryptQuery([UInt8](makeQuery("odoh.example.org")), target: target)
        let validArchive = try ProfileArchive.export([DNSProfile(name: "p", endpoint: ResolverEndpoint(transport: .https, addresses: ["9.9.9.9"], dohURL: "https://dns.quad9.net/dns-query"))])
        for n in 0..<8000 {
            // DNS stamps typed or pasted by the user.
            let text = "sdns://" + String((0..<Int.random(in: 0...120, using: &rng)).map { _ in Character(UnicodeScalar(alphabet[Int.random(in: 0..<alphabet.count, using: &rng)])) })
            _ = try? DNSStamp.parse(text)
            // Imported profile files: random bytes, and a valid file with damage.
            var file = [UInt8](validArchive)
            for _ in 0..<Int.random(in: 0...6, using: &rng) where !file.isEmpty { file[Int.random(in: 0..<file.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng) }
            if n % 4 == 0 { file = Array(file.prefix(Int.random(in: 0..<max(1, file.count), using: &rng))) }
            _ = try? ProfileArchive.importProfiles(from: Data(file))
            _ = try? ProfileArchive.importProfiles(from: Data((0..<Int.random(in: 0...200, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }))
            // Oblivious replies: structurally plausible headers with random contents and lengths.
            var msg: [UInt8] = [0x02, 0x00, 0x10] + (0..<16).map { _ in UInt8.random(in: 0...255, using: &rng) }
            let ctLen = Int.random(in: 0...80, using: &rng)
            msg += [UInt8(ctLen >> 8), UInt8(ctLen & 0xff)] + (0..<ctLen).map { _ in UInt8.random(in: 0...255, using: &rng) }
            if n % 3 == 0 { msg = Array(msg.prefix(Int.random(in: 0...msg.count, using: &rng))) }
            _ = try? ODoHClient.decryptResponse(msg, context: context)
        }
        // Saved proxy configuration as macOS hands it back: wrong types, missing keys, garbage blobs.
        _ = DNSProxyConfiguration.inspect(providerConfiguration: nil)
        _ = DNSProxyConfiguration.inspect(providerConfiguration: ["proxyConfiguration": Data([1, 2, 3])])
        _ = DNSProxyConfiguration.inspect(providerConfiguration: ["proxyConfiguration": "not data", "x": 5])
        _ = DNSProxyConfiguration.inspect(providerConfiguration: ["proxyConfiguration": Data("{\"addresses\": [1, 2]}".utf8)])
    }

    /// Whatever bytes a resolver returns, the pipeline hands the client a well-formed reply or SERVFAIL, never traps, and never
    /// returns bytes that are not a DNS answer to the question asked.
    @Test func thePipelineSurvivesAnyUpstreamReply() async {
        struct Garbage: DNSUpstream {
            let make: @Sendable (Data) -> Data
            func transportSnapshot() async -> TransportTelemetry.Snapshot? { nil }
            func query(_ message: Data) async throws -> Data { make(message) }
            func close() async {}
            func servingFromFallback() async -> Bool { false }
            func negotiatedDetail() async -> String? { nil }
        }
        let rngBox = LockedRNG(0xBAD)
        let up = Garbage { q in
            let good = [UInt8](makeResponse(for: q))
            return Data(rngBox.withRNG { MalformedInputFuzzTests.mutate(good, &$0) })
        }
        let p = DNSFilterPipeline(upstream: up)
        var rt = FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true)
        rt.cacheEnabled = true
        p.setRuntime(rt)
        for i in 0..<3000 {
            let q = makeQuery("fz\(i).example.org", id: UInt16(i & 0xFFFF))
            if let r = await p.resolve(q) {
                // Anything handed back must at least be parseable as a response to this question.
                if let parsed = DNSWire.parse([UInt8](r)) { #expect(parsed.isResponse, "a non-response was handed to the client"); #expect(String(decoding: parsed.qname, as: UTF8.self) == "fz\(i).example.org") }
                else { Issue.record("unparseable bytes were handed to the client: \(r.count) bytes") }
            }
        }
    }
}

final class LockedRNG: @unchecked Sendable {
    private let lock = NSLock(); private var rng: MalformedInputFuzzTests.SplitMix
    init(_ s: UInt64) { rng = .init(s: s) }
    func withRNG<T>(_ body: (inout MalformedInputFuzzTests.SplitMix) -> T) -> T { lock.lock(); defer { lock.unlock() }; return body(&rng) }
}

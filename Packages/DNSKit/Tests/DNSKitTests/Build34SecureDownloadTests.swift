import Foundation
import Network
import Security
import Testing
import DNSFilterCore
@testable import DNSProxyCore

/// A TLS 1.2+ HTTP/1.1 server on 127.0.0.1 with a per-run throw-away certificate (same isolation as `H2Fixture`: generated at run time,
/// memory-only identity, trusted only by the test's client through the debug-only anchor). It scripts what each request gets.
final class HTTPSFixture: @unchecked Sendable {
    enum Step: Sendable { case send(Data), wait(Double), close, hang }
    struct Request: Sendable { var line: String; var headers: [String: String]; var serverName: String? }
    let certificate: SecCertificate
    private(set) var port: UInt16 = 0
    private let queue = DispatchQueue(label: "https.fixture")
    private var listener: NWListener!
    private let lock = NSLock()
    private var _accepted = 0, _closedByPeer = 0
    private var _requests: [Request] = []
    private var conns: [NWConnection] = []
    var handler: @Sendable (Request) -> [Step] = { _ in [.close] }
    var accepted: Int { lock.withLock { _accepted } }
    var closedByPeer: Int { lock.withLock { _closedByPeer } }
    var requests: [Request] { lock.withLock { _requests } }

    init(name: String = "doh.test.local") async throws {
        let (identity, cert) = try H2Fixture.makeIdentity(name: name)
        certificate = cert
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(identity)!)
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
        listener = try NWListener(using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()), on: .any)
        listener.newConnectionHandler = { [unowned self] c in self.accept(c) }
        port = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<UInt16, Error>) in
            let once = Once(cont)
            listener.stateUpdateHandler = { [unowned self] s in
                switch s {
                case .ready: once.resume(self.listener.port?.rawValue ?? 0)
                case .failed(let e): once.fail(e)
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    private func accept(_ c: NWConnection) {
        lock.withLock { _accepted += 1; conns.append(c) }
        c.stateUpdateHandler = { [unowned self] s in
            guard case .ready = s else { return }
            let sni: String? = (c.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata)
                .flatMap { sec_protocol_metadata_get_server_name($0.securityProtocolMetadata) }.map { String(cString: $0) }
            self.readRequest(c, buffer: Data(), sni: sni)
        }
        c.start(queue: queue)
    }

    private func readRequest(_ c: NWConnection, buffer: Data, sni: String?) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [unowned self] d, _, done, e in
            var buf = buffer; if let d { buf.append(d) }
            if let r = buf.range(of: Data([13, 10, 13, 10])) {
                let lines = String(decoding: buf[buf.startIndex..<r.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
                var h: [String: String] = [:]
                for l in lines.dropFirst() { if let i = l.firstIndex(of: ":") { h[String(l[l.startIndex..<i]).lowercased()] = String(l[l.index(after: i)...]).trimmingCharacters(in: .whitespaces) } }
                let req = Request(line: lines[0], headers: h, serverName: sni)
                self.lock.withLock { self._requests.append(req) }
                let steps = self.handler(req)
                Task { await self.run(steps, on: c) }
            } else if e != nil || done { self.lock.withLock { self._closedByPeer += 1 } }
            else { self.readRequest(c, buffer: buf, sni: sni) }
        }
    }

    private func run(_ steps: [Step], on c: NWConnection) async {
        for s in steps {
            switch s {
            case .send(let d): await withCheckedContinuation { (k: CheckedContinuation<Void, Never>) in c.send(content: d, completion: .contentProcessed { _ in k.resume() }) }
            case .wait(let sec): try? await Task.sleep(for: .seconds(sec))
            case .close: c.cancel(); return
            case .hang: try? await Task.sleep(for: .seconds(30)); c.cancel(); return
            }
        }
        c.cancel()
    }

    func stop() { listener.cancel(); lock.withLock { conns }.forEach { $0.cancel() } }

    static func ok(_ body: Data, extra: String = "") -> [Step] {
        [.send(Data("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(body.count)\r\n\(extra)\r\n".utf8)), .send(body), .close]
    }
    static func redirect(to loc: String, status: Int = 302) -> [Step] {
        [.send(Data("HTTP/1.1 \(status) Found\r\nLocation: \(loc)\r\nContent-Length: 0\r\n\r\n".utf8)), .close]
    }
}

final class Seen: @unchecked Sendable {
    private let l = NSLock(); private var v: [String] = []
    func add(_ s: String) { l.withLock { v.append(s) } }
    var all: [String] { l.withLock { v } }
}

@Suite(.serialized) struct SecureDownloadTests {
    let list = Data((0..<2000).map { "||ads\($0).example^\n" }.joined().utf8)

    func transport(_ f: HTTPSFixture, names: [String: [String]] = [:], seen: Seen = Seen(), limits: EncryptedHTTPSTransport.Limits = .init(), anchors: Bool = true) -> EncryptedHTTPSTransport {
        EncryptedHTTPSTransport(resolve: { host in seen.add(host); guard let a = names[host] else { throw ListFetchError.resolution("no such name") }; return a },
                                limits: limits, anchorsForTesting: anchors ? [f.certificate] : nil)
    }
    func url(_ f: HTTPSFixture, _ path: String = "/list.txt", host: String = "doh.test.local") -> URL { URL(string: "https://\(host):\(f.port)\(path)")! }

    @Test func aListIsFetchedFromTheResolvedAddressWithTheHostNameForSNIAndHost() async throws {
        let f = try await HTTPSFixture(); let body = list; f.handler = { _ in HTTPSFixture.ok(body) }
        let seen = Seen()
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]], seen: seen)
        let d = try await ListFetcher.download(url(f, "/a/b.txt?x=1"), transport: t)
        #expect(d == body)
        #expect(seen.all == ["doh.test.local"], "the only name resolved is the list's host, through the encrypted resolver closure")
        let r = try #require(f.requests.first)
        #expect(r.serverName == "doh.test.local", "SNI carries the host name although the connection went to an address")
        #expect(r.line == "GET /a/b.txt?x=1 HTTP/1.1")
        #expect(r.headers["host"] == "doh.test.local:\(f.port)" && r.headers["accept-encoding"] == "identity" && r.headers["connection"] == "close")
        #expect(r.headers["cookie"] == nil && r.headers["authorization"] == nil)
        f.stop()
    }

    @Test func chunkedBodiesArriveInPiecesAndAreReassembled() async throws {
        let f = try await HTTPSFixture(); let body = list
        f.handler = { _ in
            var steps: [HTTPSFixture.Step] = [.send(Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".utf8))]
            var i = body.startIndex
            while i < body.endIndex { let j = min(i + 700, body.endIndex); steps.append(.send(Data("\(String(j - i, radix: 16))\r\n".utf8) + body[i..<j] + Data("\r\n".utf8))); i = j }
            return steps + [.send(Data("0\r\n\r\n".utf8)), .close]
        }
        let d = try await transport(f, names: ["doh.test.local": ["127.0.0.1"]]).get(url(f), limit: 1 << 20, permit: { true })
        #expect(d == body)
        f.stop()
    }

    @Test func redirectsAreFollowedAndEachHopIsResolvedAgainThroughTheEncryptedResolver() async throws {
        let f = try await HTTPSFixture(); let body = list
        f.handler = { req in
            if req.line.hasPrefix("GET /one") { return HTTPSFixture.redirect(to: "/two") }
            if req.line.hasPrefix("GET /two") { return HTTPSFixture.redirect(to: "https://doh.test.local:\(f.port)/three", status: 307) }
            return HTTPSFixture.ok(body)
        }
        let seen = Seen()
        let d = try await transport(f, names: ["doh.test.local": ["127.0.0.1"]], seen: seen).get(url(f, "/one"), limit: 1 << 20, permit: { true })
        #expect(d == body)
        #expect(seen.all == ["doh.test.local", "doh.test.local", "doh.test.local"], "no cached or system lookup: every hop asks the encrypted resolver")
        f.stop()
    }

    @Test func aRedirectToHTTPOrOffHTTPSIsRefusedAndNothingIsContacted() async throws {
        let f = try await HTTPSFixture()
        f.handler = { _ in HTTPSFixture.redirect(to: "http://doh.test.local/plain") }
        let seen = Seen()
        await #expect(throws: ListFetchError.redirectRefused) { _ = try await self.transport(f, names: ["doh.test.local": ["127.0.0.1"]], seen: seen).get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(seen.all.count == 1 && f.accepted == 1)
        f.handler = { _ in [.send(Data("HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n".utf8)), .close] }      // no Location at all
        await #expect(throws: ListFetchError.redirectRefused) { _ = try await self.transport(f, names: ["doh.test.local": ["127.0.0.1"]]).get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }

    @Test func moreThanFiveRedirectsAreRefused() async throws {
        let f = try await HTTPSFixture()
        f.handler = { req in HTTPSFixture.redirect(to: "/loop\(req.line.count)x") }
        await #expect(throws: ListFetchError.redirectRefused) { _ = try await self.transport(f, names: ["doh.test.local": ["127.0.0.1"]]).get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(f.accepted == 6, "the first request and five redirects, no more")
        f.stop()
    }

    @Test func aCertificateForTheWrongNameIsRefusedAndNoOtherAddressIsTried() async throws {
        let f = try await HTTPSFixture()           // certificate is for doh.test.local
        f.handler = { _ in HTTPSFixture.ok(Data("x".utf8)) }
        let t = transport(f, names: ["other.test.local": ["127.0.0.1", "127.0.0.1", "127.0.0.1"]])
        await #expect(throws: ListFetchError.certificate) { _ = try await t.get(self.url(f, host: "other.test.local"), limit: 1 << 20, permit: { true }) }
        #expect(f.accepted == 1, "validation failed on the first address; the others were not tried")
        #expect(f.requests.isEmpty, "no request was ever sent over the unauthenticated connection")
        f.stop()
    }

    @Test func aCertificateTheSystemDoesNotTrustIsRefusedWithoutTheTestAnchor() async throws {
        let f = try await HTTPSFixture(); f.handler = { _ in HTTPSFixture.ok(Data("x".utf8)) }
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]], anchors: false)
        await #expect(throws: ListFetchError.certificate) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(f.requests.isEmpty)
        f.stop()
    }

    @Test func anAddressLiteralHostIsNotResolvedAndIsValidatedAgainstTheAddress() async throws {
        let f = try await HTTPSFixture(); let body = list; f.handler = { _ in HTTPSFixture.ok(body) }
        let seen = Seen()
        let d = try await transport(f, seen: seen).get(URL(string: "https://127.0.0.1:\(f.port)/x")!, limit: 1 << 20, permit: { true })
        #expect(d == body && seen.all.isEmpty)
        f.stop()
    }

    @Test func anIPv6AddressIsConnectedWithTheHostNameForSNIAndValidation() async throws {
        let f = try await HTTPSFixture(); let body = list; f.handler = { _ in HTTPSFixture.ok(body) }
        let t = transport(f, names: ["doh.test.local": ["::1"]])
        let d = try await t.get(url(f), limit: 1 << 20, permit: { true })
        #expect(d == body)
        #expect(f.requests.first?.serverName == "doh.test.local")
        f.stop()
    }

    @Test func anIPv6LiteralHostIsConnectedDirectlyAndNeverResolved() async throws {
        let f = try await HTTPSFixture(); let body = list; f.handler = { _ in HTTPSFixture.ok(body) }
        let seen = Seen()
        let d = try await transport(f, seen: seen).get(URL(string: "https://[::1]:\(f.port)/x")!, limit: 1 << 20, permit: { true })
        #expect(d == body && seen.all.isEmpty)
        f.stop()
    }

    @Test func aWrongNameOverIPv6IsStillRefused() async throws {
        let f = try await HTTPSFixture(name: "other.test.local"); f.handler = { _ in HTTPSFixture.ok(Data("x".utf8)) }
        let t = transport(f, names: ["doh.test.local": ["::1"]])
        await #expect(throws: ListFetchError.self) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }

    @Test func aResolverThatReturnsANameInsteadOfAnAddressIsNeverHandedToTheSystem() async throws {
        let f = try await HTTPSFixture(); f.handler = { _ in HTTPSFixture.ok(Data("x".utf8)) }
        let t = transport(f, names: ["doh.test.local": ["localhost"]])
        await #expect(throws: ListFetchError.self) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(f.accepted == 0)
        f.stop()
    }

    @Test func theDownloadPathContainsNoSystemNameResolution() throws {
        let src = try String(contentsOfFile: #filePath.replacingOccurrences(of: "Tests/DNSKitTests/Build34SecureDownloadTests.swift", with: "Sources/DNSProxyCore/SecureFetch.swift"), encoding: .utf8)
        for forbidden in ["getaddrinfo", "gethostbyname", "URLSession", "NWEndpoint.hostPort(host: .name", "CFHost", "Host.current", "NSURLConnection"] {
            #expect(!src.contains(forbidden), "SecureFetch.swift must not use \(forbidden)")
        }
    }

    @Test func resolutionFailureMeansNoConnectionAndNoFallback() async throws {
        let f = try await HTTPSFixture(); f.handler = { _ in HTTPSFixture.ok(Data("x".utf8)) }
        await #expect(throws: ListFetchError.self) { _ = try await self.transport(f, names: [:]).get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(f.accepted == 0, "an unresolvable host is never reached by any other means")
        f.stop()
    }

    @Test func oversizedBodiesAreStoppedAtTheLimit() async throws {
        let f = try await HTTPSFixture()
        f.handler = { _ in HTTPSFixture.ok(Data(count: 50_000)) }
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]])
        await #expect(throws: ListFetchError.tooLarge) { _ = try await t.get(self.url(f), limit: 10_000, permit: { true }) }
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\n\r\n".utf8)), .send(Data(count: 30_000)), .close] }                   // close-delimited, no length
        await #expect(throws: ListFetchError.tooLarge) { _ = try await t.get(self.url(f), limit: 10_000, permit: { true }) }
        f.stop()
    }

    @Test func nonSuccessStatusesAndTruncatedBodiesFail() async throws {
        let f = try await HTTPSFixture()
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]])
        f.handler = { _ in [.send(Data("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".utf8)), .close] }
        await #expect(throws: ListFetchError.status(404)) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nshort".utf8)), .close] }
        await #expect(throws: ListFetchError.badResponse) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }

    @Test func aServerThatNeverAnswersOrStallsMidBodyTimesOut() async throws {
        let f = try await HTTPSFixture()
        var limits = EncryptedHTTPSTransport.Limits(); limits.head = .seconds(1); limits.idle = .seconds(1)
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]], limits: limits)
        f.handler = { _ in [.hang] }
        let began = ContinuousClock.now
        await #expect(throws: ListFetchError.timedOut) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(ContinuousClock.now - began < .seconds(5))
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc".utf8)), .hang] }
        await #expect(throws: ListFetchError.timedOut) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }

    @Test func theTotalTimeIsBounded() async throws {
        let f = try await HTTPSFixture()
        var limits = EncryptedHTTPSTransport.Limits(); limits.total = .seconds(2); limits.idle = .seconds(10)
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".utf8))] + (0..<30).flatMap { _ in [HTTPSFixture.Step.send(Data(count: 10)), .wait(0.3)] } + [.close] }
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]], limits: limits)
        let began = ContinuousClock.now
        await #expect(throws: ListFetchError.timedOut) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        #expect(ContinuousClock.now - began < .seconds(6), "a slow trickle cannot hold the download open past the total bound")
        f.stop()
    }

    @Test func cancellingTheTaskClosesTheConnectionPromptly() async throws {
        let f = try await HTTPSFixture(); f.handler = { _ in [.hang] }
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]])
        let u = url(f)
        let task = Task { try await t.get(u, limit: 1 << 20, permit: { true }) }
        try await Task.sleep(for: .milliseconds(700))
        let began = ContinuousClock.now
        task.cancel()
        await #expect(throws: (any Error).self) { _ = try await task.value }
        #expect(ContinuousClock.now - began < .seconds(2))
        f.stop()
    }

    @Test func permissionLostMidBodyStopsTheTransfer() async throws {
        let f = try await HTTPSFixture()
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\nContent-Length: 4000000\r\n\r\n".utf8))] + (0..<80).flatMap { _ in [HTTPSFixture.Step.send(Data(count: 50_000)), .wait(0.01)] } + [.close] }
        final class Gate: @unchecked Sendable { let l = NSLock(); var n = 0; func next() -> Bool { l.withLock { n += 1; return n < 4 } } }
        let g = Gate()
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]])
        await #expect(throws: ListFetchError.notProtected) { _ = try await t.get(self.url(f), limit: 8 << 20, permit: { g.next() }) }
        f.stop()
    }

    @Test func anUnreachableAddressFailsQuicklyAndOnlyAFewAddressesAreTried() async throws {
        let f = try await HTTPSFixture(); let p = f.port; f.stop()
        try await Task.sleep(for: .milliseconds(300))
        var limits = EncryptedHTTPSTransport.Limits(); limits.connect = .seconds(2)
        let t = transport(f, names: ["doh.test.local": Array(repeating: "127.0.0.1", count: 10)], limits: limits)
        let began = ContinuousClock.now
        await #expect(throws: ListFetchError.unreachable) { _ = try await t.get(URL(string: "https://doh.test.local:\(p)/x")!, limit: 1 << 20, permit: { true }) }
        #expect(ContinuousClock.now - began < .seconds(10))
    }

    @Test func aContentCodingOrSmugglingShapeFromTheServerIsRefused() async throws {
        let f = try await HTTPSFixture()
        let t = transport(f, names: ["doh.test.local": ["127.0.0.1"]])
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc".utf8)), .close] }
        await #expect(throws: ListFetchError.badResponse) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.handler = { _ in [.send(Data("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".utf8)), .close] }
        await #expect(throws: ListFetchError.badResponse) { _ = try await t.get(self.url(f), limit: 1 << 20, permit: { true }) }
        f.stop()
    }
}

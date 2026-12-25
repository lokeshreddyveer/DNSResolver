import CryptoKit
import Foundation
import Testing
@testable import DNSCore
@testable import DNSProxyCore
@testable import DNSProviders
@testable import DNSDiagnostics

private func hex(_ s: String) -> [UInt8] { DNSCryptClient.hexBytes(s.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: " ", with: "")) }
private func hexString(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

@Suite("XChaCha20-Poly1305 secretbox")
struct XSecretBoxTests {
    @Test func chaCha20BlockMatchesRFC8439() {
        // RFC 8439 §2.3.2: counter 1, nonce 00 00 00 09 00 00 00 4a 00 00 00 00 (12-byte layout = 32-bit counter + 96-bit nonce).
        let key = (0..<32).map { UInt8($0) }
        let counter: UInt64 = 1 | (UInt64(0x0900_0000) << 32)
        let out = XSecretBox.block(key: key, counter: counter, nonce8: [0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00])
        #expect(hexString(Array(out[0..<16])) == "10f1e7e4d13b5915500fdd1fa32071c4")
        #expect(hexString(Array(out[48..<64])) == "b5129cd1de164eb9cbd083e8a2503c4e")
    }

    @Test func hChaCha20MatchesDraftVector() {
        let key = (0..<32).map { UInt8($0) }
        let nonce = hex("000000090000004a0000000031415927")
        #expect(hexString(XSecretBox.hChaCha20(key: key, nonce16: nonce)) == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    }

    @Test func hSalsa20MatchesNaClFirstKey() throws {
        // NaCl's crypto_box example: HSalsa20(X25519(alice secret, bob public), 0) is the published "firstkey".
        let ask = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")))
        let bpk = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")))
        let shared = try ask.sharedSecretFromKeyAgreement(with: bpk).withUnsafeBytes { Array($0) }
        #expect(hexString(XSecretBox.hSalsa20(key: shared, nonce16: [UInt8](repeating: 0, count: 16))) == "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389")
    }

    @Test func xsalsaSealOpenRoundTripAndTamper() throws {
        let key = (0..<32).map { UInt8(255 - $0) }, nonce = (0..<24).map { UInt8($0 * 5) }
        for n in [0, 1, 63, 64, 65, 200] {
            let msg = (0..<n).map { UInt8($0 & 0xff) }
            let box = try XSecretBox.seal(message: msg, nonce: nonce, key: key, variant: .xsalsa20)
            #expect(try XSecretBox.open(box: box, nonce: nonce, key: key, variant: .xsalsa20) == msg)
            #expect(throws: XSecretBox.Failure.authenticationFailed) { try XSecretBox.open(box: box, nonce: nonce, key: key, variant: .xchacha20) }
        }
    }

    @Test func poly1305MatchesRFC8439() {
        let key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        let tag = XSecretBox.poly1305(key: key, message: Array("Cryptographic Forum Research Group".utf8))
        #expect(hexString(tag) == "a8061dc1305136c6c22b8baf0c0127a9")
    }

    @Test func poly1305HandlesEveryLength() {
        // Property: appending changes the tag; same input gives the same tag; empty input is valid.
        let key = (0..<32).map { UInt8(($0 * 7 + 3) & 0xff) }
        var seen = Set<String>()
        for n in 0...70 {
            let m = (0..<n).map { UInt8(($0 * 13 + 1) & 0xff) }
            let t = hexString(XSecretBox.poly1305(key: key, message: m))
            #expect(t == hexString(XSecretBox.poly1305(key: key, message: m)))
            #expect(seen.insert(t).inserted)
        }
    }

    @Test func sealOpenRoundTripAndTamper() throws {
        let key = (0..<32).map { UInt8(255 - $0) }
        let nonce = (0..<24).map { UInt8($0 * 3) }
        for n in [0, 1, 15, 16, 17, 63, 64, 65, 300] {
            let msg = (0..<n).map { UInt8($0 & 0xff) }
            let box = try XSecretBox.seal(message: msg, nonce: nonce, key: key)
            #expect(box.count == n + 16)
            #expect(try XSecretBox.open(box: box, nonce: nonce, key: key) == msg)
            var bad = box; bad[bad.count - 1] ^= 1
            #expect(throws: XSecretBox.Failure.authenticationFailed) { try XSecretBox.open(box: bad, nonce: nonce, key: key) }
            var n2 = nonce; n2[23] ^= 1
            #expect(throws: XSecretBox.Failure.authenticationFailed) { try XSecretBox.open(box: box, nonce: n2, key: key) }
        }
        #expect(throws: XSecretBox.Failure.badInput) { try XSecretBox.open(box: [1, 2, 3], nonce: nonce, key: key) }
    }
}

@Suite("DNS stamps")
struct DNSStampTests {
    static let cloudflareDoH = "sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5"
    static let adguardCrypt = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"
    static let odohTarget = "sdns://BQcAAAAAAAAAF29kb2guY2xvdWRmbGFyZS1kbnMuY29tCi9kbnMtcXVlcnk"
    static let odohRelay = "sdns://hQcAAAAAAAAAAAAab2RvaC1yZWxheS5lZGdlY29tcHV0ZS5hcHABLw"
    static let dnscryptRelay = "sdns://gQ8xNDYuNzAuODIuMzo0NDM"

    @Test func parsesDoH() throws {
        let s = try DNSStamp.parse(Self.cloudflareDoH)
        #expect(s.kind == .doh && s.address == "1.0.0.1" && s.hostname == "dns.cloudflare.com" && s.path == "/dns-query")
        #expect(s.properties.contains(.dnssec) && s.properties.contains(.noLogs) && s.properties.contains(.noFilter))
        let e = try #require(s.endpoint())
        #expect(e.transport == .https && e.dohURL == "https://dns.cloudflare.com/dns-query" && e.addresses == ["1.0.0.1"])
    }

    @Test func parsesDNSCrypt() throws {
        let s = try DNSStamp.parse(Self.adguardCrypt)
        #expect(s.kind == .dnscrypt && s.address == "94.140.14.14:5443" && s.publicKey.count == 32)
        #expect(s.providerName == "2.dnscrypt.default.ns1.adguard.com")
        let e = try #require(s.endpoint())
        #expect(e.transport == .dnscrypt && e.port == 5443 && e.addresses == ["94.140.14.14"] && e.publicKey?.count == 64)
    }

    @Test func parsesODoHAndRelays() throws {
        let t = try DNSStamp.parse(Self.odohTarget)
        #expect(t.kind == .odohTarget && t.hostname == "odoh.cloudflare-dns.com" && t.path == "/dns-query")
        let r = try DNSStamp.parse(Self.odohRelay)
        #expect(r.kind == .odohRelay && r.hostname == "odoh-relay.edgecompute.app" && r.path == "/")
        let c = try DNSStamp.parse(Self.dnscryptRelay)
        #expect(c.kind == .dnscryptRelay && c.address == "146.70.82.3:443")
    }

    @Test func roundTrips() throws {
        for text in [Self.cloudflareDoH, Self.adguardCrypt, Self.odohTarget, Self.odohRelay, Self.dnscryptRelay] {
            let s = try DNSStamp.parse(text)
            let again = try DNSStamp.parse(s.encoded())
            #expect(again == s)
        }
        var q = DNSStamp(kind: .doq)
        q.hostname = "dns.example.net:853"; q.address = "192.0.2.1"; q.bootstrap = ["192.0.2.2"]
        let back = try DNSStamp.parse(q.encoded())
        #expect(back == q)
        let e = try #require(back.endpoint())
        #expect(e.transport == .doq && e.dotHostname == "dns.example.net" && e.port == 853 && e.addresses == ["192.0.2.1", "192.0.2.2"])
    }

    @Test func rejectsMalformedInputWithoutCrashing() {
        let bad = ["", "sdns://", "http://x", "sdns://!!!", "sdns://AA", "sdns://" + String(repeating: "A", count: 5000),
                   "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zk"]   // truncated
        for t in bad { #expect(throws: DNSStamp.ParseError.self) { try DNSStamp.parse(t) } }
    }

    @Test func fuzzNeverCrashes() throws {
        var rng = SystemRandomNumberGenerator()
        let seeds = [Self.cloudflareDoH, Self.adguardCrypt, Self.odohTarget, Self.odohRelay]
        for _ in 0..<3000 {
            var raw = [UInt8](Data(base64Encoded: (try DNSStamp.parse(seeds.randomElement(using: &rng)!).encoded().dropFirst(7)
                .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")) + "==") ?? Data())
            if raw.isEmpty { raw = [0x02] }
            for _ in 0..<Int.random(in: 1...4) { raw[Int.random(in: 0..<raw.count)] = UInt8.random(in: 0...255) }
            if Bool.random() { raw = Array(raw.prefix(Int.random(in: 0...raw.count))) }
            let text = "sdns://" + Data(raw).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            _ = try? DNSStamp.parse(text)   // must return or throw, never trap
        }
    }
}

@Suite("Transport model and validation")
struct TransportModelTests {
    @Test func nativeEngineCarriesOnlyTwoTransports() {
        #expect(Set(DNSTransport.nativeCases) == [.https, .tls])
        for t in DNSTransport.advancedCases { #expect(t.needsProxy && t.isEncrypted) }
        for t in DNSTransport.nativeCases { #expect(!t.needsProxy) }
    }

    @Test func validatesAdvancedEndpoints() throws {
        let key = String(repeating: "ab", count: 32)
        _ = try DNSValidator.validate(.doq("dns.quad9.net", bootstrap: ["9.9.9.9"]))
        _ = try DNSValidator.validate(.doh3("https://cloudflare-dns.com/dns-query", bootstrap: ["1.1.1.1"]))
        // DNSCrypt certificate discovery is an unencrypted exchange, so the policy refuses it before any field is checked.
        #expect(throws: DNSValidationError.notAllowed(StrictPolicy.refusal(for: .dnscrypt)!)) {
            try DNSValidator.validate(.dnscrypt(addresses: ["94.140.14.14"], providerName: "2.dnscrypt-cert.example", publicKey: key.uppercased(), relay: "146.70.82.3"))
        }
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(.doq("dns.quad9.net", bootstrap: [])) }
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(.dnscrypt(addresses: ["1.2.3.4"], providerName: "x", publicKey: "zz")) }
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(.dnscrypt(addresses: ["1.2.3.4"], providerName: "x", publicKey: key, relay: "not an ip")) }
        let ok = ResolverEndpoint.odoh(target: "https://odoh.cloudflare-dns.com/dns-query", bootstrap: ["1.1.1.1"], relay: "https://relay.example/proxy", relayAddresses: ["192.0.2.5"])
        _ = try DNSValidator.validate(ok)
        var same = ok; same.relay = "https://odoh.cloudflare-dns.com/proxy"
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(same) }   // relay and target must differ
        var noRelay = ok; noRelay.relay = nil
        #expect(throws: DNSValidationError.self) { try DNSValidator.validate(noRelay) }
    }

    @Test func proxyConfigurationRoundTripsEveryTransport() throws {
        let key = String(repeating: "cd", count: 32)
        let endpoints: [ResolverEndpoint] = [
            .dot("dns.test.example", bootstrap: ["9.9.9.9"]), .doh("https://dns.quad9.net/dns-query", bootstrap: ["9.9.9.9"]), .dot("dns.quad9.net", bootstrap: ["9.9.9.9"]),
            .doq("dns.quad9.net", bootstrap: ["9.9.9.9"]), .doh3("https://dns.quad9.net/dns-query", bootstrap: ["9.9.9.9"]),
            .odoh(target: "https://odoh.cloudflare-dns.com/dns-query", bootstrap: ["104.16.249.249"], relay: "https://odoh-relay.numa.rs/relay", relayAddresses: ["203.0.113.7"]),
        ]
        for e in endpoints {
            let c = try #require(DNSProxyConfiguration(profile: DNSProfile(name: "t", endpoint: e)))
            #expect(c.transport == e.transport)
            let back = try #require(DNSProxyConfiguration(providerConfiguration: c.legacyProviderConfiguration))
            #expect(back == c)
        }
        // DNSCrypt is refused by the encrypted-only policy until certificate discovery is verified over an encrypted channel.
        let dnscrypt = ResolverEndpoint.dnscrypt(addresses: ["9.9.9.11"], providerName: "2.dnscrypt-cert.quad9.net", publicKey: key, port: 8443)
        #expect(DNSProxyConfiguration(profile: DNSProfile(name: "t", endpoint: dnscrypt)) == nil)
    }

    @Test func nativePlatformRefusesProxyOnlyTransports() async {
        let platform = MockDNSPlatform()
        let coordinator = DNSCoordinator(platform: platform, store: InMemoryAppliedStateStore())
        let p = DNSProfile(name: "q", endpoint: .doq("dns.quad9.net", bootstrap: ["9.9.9.9"]))
        await #expect(throws: DNSCoordinatorError.self) { try await coordinator.apply(p) }   // no proxy engine in this coordinator
    }
}

@Suite("DNSCrypt packets and certificates")
struct DNSCryptTests {
    private func makeCert(signing: Curve25519.Signing.PrivateKey, version: UInt8 = 2, from: UInt32, until: UInt32, serial: UInt32 = 1, corrupt: Bool = false) -> (blob: [UInt8], resolverKey: Curve25519.KeyAgreement.PrivateKey) {
        let rk = Curve25519.KeyAgreement.PrivateKey()
        var signed = Array(rk.publicKey.rawRepresentation) + Array("MAGIC123".utf8)
        for v in [serial, from, until] { signed += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
        var sig = [UInt8](try! signing.signature(for: Data(signed)))
        if corrupt { sig[0] ^= 1 }
        return (Array("DNSC".utf8) + [0, version, 0, 0] + sig + signed, rk)
    }

    private func txtReply(id: [UInt8], certs: [[UInt8]]) -> [UInt8] {
        var r: [UInt8] = id + [0x81, 0x80, 0, 1, 0, UInt8(certs.count), 0, 0, 0, 0]
        r += [0x01, 0x78, 0x00, 0, 16, 0, 1]   // question "x." TXT IN
        for c in certs { r += [0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, UInt8(c.count + 1), UInt8(c.count)] + c }
        return r
    }

    @Test func acceptsValidCertificateAndRoundTripsPackets() throws {
        let signing = Curve25519.Signing.PrivateKey()
        let now: UInt32 = 1_800_000_000
        let (blob, resolverSK) = makeCert(signing: signing, from: now - 100, until: now + 100_000)
        let reply = txtReply(id: [0x12, 0x34], certs: [blob])
        let cert = try #require(try DNSCryptClient.pickCertificate(from: reply, queryID: [0x12, 0x34], providerKey: signing.publicKey, now: now))
        #expect(cert.clientMagic == Array("MAGIC123".utf8))

        let query = [UInt8](DNSWireHelper.query("example.com"))
        let session = try DNSCryptClient.Session(cert: cert)
        let (packet, nonce) = try DNSCryptClient.encrypt(query, session: session)
        #expect(packet.count >= 8 + 32 + 12 + 16 + DNSCryptClient.minQuerySize)
        #expect(Array(packet[0..<8]) == cert.clientMagic && Array(packet[8..<40]) == session.clientPublicKey && (packet.count - 8 - 32 - 12 - 16) % 64 == 0)

        // Play the resolver: derive the same shared key from its side, decrypt the query, send an encrypted reply.
        let clientPK = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(packet[8..<40]))
        let shared = try resolverSK.sharedSecretFromKeyAgreement(with: clientPK).withUnsafeBytes { Array($0) }
        let key = XSecretBox.hChaCha20(key: shared, nonce16: [UInt8](repeating: 0, count: 16))
        let clientNonce = Array(packet[40..<52])
        let plain = try XSecretBox.open(box: Array(packet[52...]), nonce: clientNonce + [UInt8](repeating: 0, count: 12), key: key)
        #expect(Array(plain.prefix(query.count)) == query && plain[query.count] == 0x80)

        var answer = query; answer[2] = 0x81; answer[3] = 0x80
        let serverNonce = (0..<12).map { UInt8($0 + 40) }
        let box = try XSecretBox.seal(message: answer + [0x80] + [UInt8](repeating: 0, count: 100), nonce: clientNonce + serverNonce, key: key)
        let wire = Array("r6fnvWj8".utf8) + clientNonce + serverNonce + box
        #expect(try DNSCryptClient.decrypt(wire, clientNonce: nonce, session: session) == answer)

        var tampered = wire; tampered[tampered.count - 1] ^= 1
        #expect(throws: (any Error).self) { try DNSCryptClient.decrypt(tampered, clientNonce: nonce, session: session) }
        #expect(throws: DNSCryptClient.Failure.badReply) { try DNSCryptClient.decrypt(wire, clientNonce: [UInt8](repeating: 9, count: 12), session: session) }
        // Two sessions for one certificate are two key pairs: rotation never reuses the old one.
        #expect(try DNSCryptClient.Session(cert: cert).clientPublicKey != session.clientPublicKey)
    }

    @Test func rejectsBadCertificates() throws {
        let signing = Curve25519.Signing.PrivateKey()
        let other = Curve25519.Signing.PrivateKey()
        let now: UInt32 = 1_800_000_000
        let id: [UInt8] = [1, 2]
        func pick(_ blob: [UInt8], key: Curve25519.Signing.PublicKey? = nil) throws -> DNSCryptClient.Cert? {
            try DNSCryptClient.pickCertificate(from: txtReply(id: id, certs: [blob]), queryID: id, providerKey: key ?? signing.publicKey, now: now)
        }
        #expect(try pick(makeCert(signing: signing, from: now - 10, until: now - 1).blob) == nil)          // expired
        #expect(try pick(makeCert(signing: signing, from: now + 10, until: now + 100).blob) == nil)        // not yet valid
        #expect(try pick(makeCert(signing: signing, from: now - 10, until: now + 100, corrupt: true).blob) == nil)
        #expect(try pick(makeCert(signing: other, from: now - 10, until: now + 100).blob) == nil)          // wrong provider key
        #expect(try pick(makeCert(signing: signing, version: 1, from: now - 10, until: now + 100).blob)?.variant == .xsalsa20)   // older cipher accepted
        #expect(try pick(makeCert(signing: signing, version: 3, from: now - 10, until: now + 100).blob) == nil)                 // unknown version ignored
        #expect(throws: DNSCryptClient.Failure.badCertificate) {
            try DNSCryptClient.pickCertificate(from: txtReply(id: [9, 9], certs: []), queryID: id, providerKey: signing.publicKey, now: now)   // wrong reply ID
        }
    }

    @Test func newestValidSerialWins() throws {
        let signing = Curve25519.Signing.PrivateKey()
        let now: UInt32 = 1_800_000_000
        let a = makeCert(signing: signing, from: now - 10, until: now + 1000, serial: 5).blob
        let b = makeCert(signing: signing, from: now - 10, until: now + 2000, serial: 9).blob
        let c = try #require(try DNSCryptClient.pickCertificate(from: txtReply(id: [1, 1], certs: [a, b]), queryID: [1, 1], providerKey: signing.publicKey, now: now))
        #expect(c.serial == 9)
    }

    @Test func relayPrefixLayout() {
        let v4 = DNSCryptClient.relayPrefix(server: "192.0.2.9", port: 443)
        #expect(v4.count == 8 + 2 + 16 + 2 && v4[0..<8].allSatisfy { $0 == 0xff } && v4[8] == 0 && v4[9] == 0)
        #expect(Array(v4[10..<20]) == [UInt8](repeating: 0, count: 10) && Array(v4[20..<24]) == [0xff, 0xff, 192, 0] && Array(v4[24..<26]) == [2, 9] && Array(v4[26..<28]) == [0x01, 0xbb])
        let v6 = DNSCryptClient.relayPrefix(server: "2001:db8::1", port: 8443)
        #expect(v6[10] == 0x20 && v6[11] == 0x01 && v6[25] == 1 && Array(v6[26..<28]) == [0x20, 0xfb])
    }

    @Test func txtQueryIsWellFormed() throws {
        let q = [UInt8](DNSCryptClient.txtQuery("2.dnscrypt-cert.example.com"))
        let p = try #require(DNSWire.parse(q))
        #expect(p.qtype == 16 && String(decoding: p.qname, as: UTF8.self) == "2.dnscrypt-cert.example.com")
    }
}

enum DNSWireHelper {
    static func query(_ name: String) -> Data {
        var d = Data([0x4d, 0x2a, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        for l in name.split(separator: ".") { d.append(UInt8(l.utf8.count)); d.append(contentsOf: l.utf8) }
        d.append(0); d.append(contentsOf: [0, 1, 0, 1])
        return d
    }
}

@Suite("Oblivious DoH")
struct ODoHTests {
    @Test func parsesAndSelectsSupportedConfig() throws {
        let sk = Curve25519.KeyAgreement.PrivateKey()
        func cfg(kem: UInt16 = 0x20, kdf: UInt16 = 1, aead: UInt16 = 1, version: UInt16 = 1, key: [UInt8]) -> [UInt8] {
            let contents: [UInt8] = [UInt8(kem >> 8), UInt8(kem & 0xff), UInt8(kdf >> 8), UInt8(kdf & 0xff), UInt8(aead >> 8), UInt8(aead & 0xff), 0, UInt8(key.count)] + key
            return [UInt8(version >> 8), UInt8(version & 0xff), UInt8(contents.count >> 8), UInt8(contents.count & 0xff)] + contents
        }
        let pk = Array(sk.publicKey.rawRepresentation)
        let list = cfg(version: 2, key: pk) + cfg(kem: 0x10, key: pk) + cfg(key: pk)
        let wire = [UInt8(list.count >> 8), UInt8(list.count & 0xff)] + list
        let t = try ODoHClient.parseConfigs(wire)
        #expect(t.publicKey.rawRepresentation == sk.publicKey.rawRepresentation && t.keyID.count == 32)
        #expect(throws: ODoHClient.Failure.noSupportedConfig) { try ODoHClient.parseConfigs([0, 0]) }
        #expect(throws: ODoHClient.Failure.badConfig) { try ODoHClient.parseConfigs([0, 50, 1]) }
    }

    @Test func queryAndResponseRoundTripThroughATarget() throws {
        let sk = Curve25519.KeyAgreement.PrivateKey()
        let target = ODoHClient.TargetConfig(publicKey: sk.publicKey, keyID: (0..<32).map { UInt8($0) }, fetched: Date())
        let dns = [UInt8](DNSWireHelper.query("example.com"))
        let (body, ctx) = try ODoHClient.encryptQuery(dns, target: target)
        #expect(body[0] == 0x01 && Array(body[1..<3]) == [0, 32] && Array(body[3..<35]) == target.keyID)

        // Play the target (RFC 9230 §8).
        let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
        let encLen = Int(body[35]) << 8 | Int(body[36])
        let encrypted = Array(body[37..<37 + encLen])
        var recipient = try HPKE.Recipient(privateKey: sk, ciphersuite: suite, info: Data("odoh query".utf8), encapsulatedKey: Data(encrypted[0..<32]))
        let aad = Data([0x01, 0, 32] + target.keyID)
        let plain = [UInt8](try recipient.open(Data(encrypted[32...]), authenticating: aad))
        #expect(plain == ctx.plaintext)
        #expect(Array(plain[2..<2 + dns.count]) == dns)

        let respNonce = (0..<16).map { UInt8($0 + 100) }
        let secret = try recipient.exportSecret(context: Data("odoh response".utf8), outputByteCount: 16)
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: secret, salt: Data(plain + [0, 16] + respNonce))
        let key = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh key".utf8), outputByteCount: 16)
        let nonce = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("odoh nonce".utf8), outputByteCount: 12).withUnsafeBytes { Array($0) }
        var answer = dns; answer[2] = 0x81; answer[3] = 0x80
        let rplain: [UInt8] = [UInt8(answer.count >> 8), UInt8(answer.count & 0xff)] + answer + [0, 4, 0, 0, 0, 0]
        let sealed = try AES.GCM.seal(Data(rplain), using: key, nonce: AES.GCM.Nonce(data: nonce), authenticating: Data([0x02, 0, 16] + respNonce))
        let ct = [UInt8](sealed.ciphertext) + [UInt8](sealed.tag)
        let wire: [UInt8] = [0x02, 0, 16] + respNonce + [UInt8(ct.count >> 8), UInt8(ct.count & 0xff)] + ct
        #expect(try ODoHClient.decryptResponse(wire, context: ctx) == answer)

        var bad = wire; bad[bad.count - 1] ^= 1
        #expect(throws: (any Error).self) { try ODoHClient.decryptResponse(bad, context: ctx) }
        #expect(throws: ODoHClient.Failure.badMessage) { try ODoHClient.decryptResponse([0x01, 0, 0], context: ctx) }
    }
}

@Suite("HTTP/3 and QPACK subset")
struct H3Tests {
    @Test func varints() {
        for v in [0, 1, 63, 64, 300, 16_383, 16_384, 65_535, 1_000_000] {
            var i = 0
            #expect(H3.readVarint(H3.varint(v), &i) == v)
        }
        var j = 0
        #expect(H3.readVarint([0x40], &j) == nil)
    }

    @Test func prefixedIntegersMatchRFC7541() {
        #expect(H3.prefixed(10, bits: 5, flags: 0) == [0x0a])
        #expect(H3.prefixed(1337, bits: 5, flags: 0) == [0x1f, 0x9a, 0x0a])
        var i = 0
        #expect(H3.readPrefixed([0x1f, 0x9a, 0x0a], &i, bits: 5) == 1337 && i == 3)
    }

    @Test func requestUsesOnlyStaticReferences() {
        let h = H3.requestHeaders(authority: "dns.example", path: "/dns-query", bodyLength: 33)
        #expect(Array(h[0..<4]) == [0x00, 0x00, 0xD4, 0xD7])    // insert count 0, base 0, :method POST, :scheme https
        #expect(h[4] == 0x50 && h[5] == 11)                      // :authority literal with static name ref, length 11
    }

    @Test func parsesStatusInAllEncodings() {
        #expect(H3.status(from: [0x00, 0x00, 0xD9]) == 200)                                   // indexed static 25
        #expect(H3.status(from: [0x00, 0x00, 0xDC]) == 503)                                   // static 28
        #expect(H3.status(from: [0x00, 0x00, 0x5f, 0x0a, 0x03, 0x32, 0x30, 0x30]) == 200)           // literal, name ref :status, plain "200"
        #expect(H3.status(from: [0x00, 0x00, 0x5f, 0x0a, 0x82, 0x10, 0x01]) == 200)                 // Huffman "200"
        let other: [UInt8] = [0x00, 0x00, 0x23] + Array("foo".utf8) + [0x03] + Array("bar".utf8) + [0xD9]   // unrelated literal then :status
        #expect(H3.status(from: other) == 200)
        #expect(H3.status(from: [0x01, 0x00, 0xD9]) == nil)                                   // needs a dynamic table: refused
        #expect(H3.status(from: [0x00, 0x00, 0x10]) == nil)                                   // post-base reference
    }

    @Test func parsesResponseFramesAndIgnoresUnknown() throws {
        let dns = [UInt8](DNSWireHelper.query("example.com"))
        let unknown = H3.frame(0x21, [1, 2, 3])
        let data = unknown + H3.frame(0x01, [0x00, 0x00, 0xD9, 0xEC]) + H3.frame(0x00, Array(dns.prefix(10))) + H3.frame(0x00, Array(dns.dropFirst(10)))
        #expect([UInt8](try H3.parseResponse(data)) == dns)
        #expect(throws: (any Error).self) { try H3.parseResponse(H3.frame(0x01, [0x00, 0x00, 0xDB])) }   // 404
        #expect(throws: (any Error).self) { try H3.parseResponse([0x01, 0x40]) }                          // truncated
    }
}

@Suite("Fallback upstream")
struct FallbackTests {
    actor Fake: DNSUpstream {
        var fail: Bool; var calls = 0; let tag: UInt8
        init(fail: Bool, tag: UInt8) { self.fail = fail; self.tag = tag }
        func query(_ m: Data) async throws -> Data { calls += 1; if fail { throw DNSProxyError.timeout }; return Data([tag]) }
        func close() async {}
        func count() -> Int { calls }
        func set(_ f: Bool) { fail = f }
    }

    @Test func usesSecondaryOnlyOnFailureAndSkipsDeadPrimaryDuringCoolDown() async throws {
        let p = Fake(fail: true, tag: 1), s = Fake(fail: false, tag: 2)
        let f = FallbackUpstream(primary: p, secondary: s, coolDown: .milliseconds(150))
        #expect(try await f.query(Data([0])) == Data([2]))
        #expect(try await f.query(Data([0])) == Data([2]))
        #expect(await p.count() == 1)                // cool-down: second query did not touch the dead primary
        try await Task.sleep(for: .milliseconds(200))
        await p.set(false)
        #expect(try await f.query(Data([0])) == Data([1]))   // primary retried and recovered
    }

    @Test func strictModeHasNoSecondary() async {
        let p = Fake(fail: true, tag: 1)
        let cfg = DNSProxyConfiguration(displayName: "x", serverName: "a.example", addresses: ["192.0.2.1"], port: 853, transport: .doq)
        let up = UpstreamFactory.make(cfg)
        #expect(!(up is FallbackUpstream))
        _ = p
    }

    @Test func factoryWiresFallbackAndEveryTransport() {
        var cfg = DNSProxyConfiguration(displayName: "x", serverName: "a.example", addresses: ["192.0.2.1"], port: 853, transport: .doq)
        cfg.fallback = [DNSProxyConfiguration(displayName: "y", serverName: "a.example", addresses: ["192.0.2.1"])]
        #expect(UpstreamFactory.make(cfg) is FallbackUpstream)
        for t in DNSTransport.allCases {
            var c = DNSProxyConfiguration(displayName: "x", serverName: "a.example", addresses: ["192.0.2.1"], port: 853, transport: t)
            c.relay = ""
            _ = UpstreamFactory.make(c)
        }
    }
}

@Suite("Catalog advanced protocols")
struct CatalogAdvancedTests {
    @Test func everyAdvertisedTransportBuildsAValidProfileAndProxyConfig() throws {
        var advanced = 0
        for p in ProviderCatalog.all where !p.requiresConfigurationID {
            for v in p.variants {
                for t in v.supportedTransports {
                    let profile = try #require(ProviderCatalog.profile(provider: p, variant: v, transport: t), "\(p.id).\(v.id).\(t)")
                    let valid = try DNSValidator.validate(profile)
                    if t.needsProxy { advanced += 1; #expect(DNSProxyConfiguration(profile: valid) != nil, "\(p.id).\(v.id).\(t)") }
                }
            }
        }
        #expect(advanced >= 6)      // DoQ, DoH3 and ODoH tiers; DNSCrypt is unavailable under the encrypted-only policy
    }

    @Test func odohRelaysAreIndependentOfTheTarget() throws {
        for r in ODoHRelay.all {
            let p = try #require(ProviderCatalog.profile(provider: ProviderCatalog.provider(id: "cloudflare")!, variant: ProviderCatalog.provider(id: "cloudflare")!.variants[0], transport: .odoh, odohRelayID: r.id))
            let e = try DNSValidator.validate(p.endpoint)
            #expect(e.relay == r.url && e.relayAddresses == r.addresses)
        }
        #expect(ODoHRelay.all.count >= 3)
    }

    @Test func dnscryptProfilesAreNotBuiltWhileUnavailable() {
        let q = ProviderCatalog.provider(id: "quad9")!
        #expect(ProviderCatalog.profile(provider: q, variant: q.variants[0], transport: .dnscrypt, relay: "185.107.80.84:443") == nil)
    }

    @Test func nativeModesStillOfferOnlyNativeTransportsWhereTheProviderHasNoAdvancedOnes() {
        for e in ProviderCatalog.entries(for: .standard) { #expect(e.transports == [.cleartext]) }
    }
}

@Suite("Protocol CPU cost")
struct ProtocolCostTests {
    /// Prints per-operation cost so regressions are visible; the assertion is a loose ceiling, not a benchmark claim.
    @Test func dnsCryptPacketCost() throws {
        let key = (0..<32).map { UInt8($0) }, nonce = (0..<24).map { UInt8($0) }
        let msg = [UInt8](repeating: 7, count: 512)
        let n = 5000
        let clock = ContinuousClock()
        var sink = 0
        let t = clock.measure {
            for _ in 0..<n {
                let box = try! XSecretBox.seal(message: msg, nonce: nonce, key: key)
                sink &+= (try! XSecretBox.open(box: box, nonce: nonce, key: key)).count
            }
        }
        let us = (Double(t.components.seconds) * 1e6 + Double(t.components.attoseconds) / 1e12) / Double(n)
        print("COST xchacha20-poly1305 seal+open 512 B: \(String(format: "%.1f", us)) µs/query (sink \(sink))")
        #expect(us < 2000)
    }
}

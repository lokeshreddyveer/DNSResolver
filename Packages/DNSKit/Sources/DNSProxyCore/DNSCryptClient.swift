import CryptoKit
import DNSCore
import Foundation
import Network

/// DNSCrypt v2 client (X25519 + XChaCha20-Poly1305), optionally through an Anonymized DNSCrypt relay.
///
/// Dormant: `StrictPolicy.allows(.dnscrypt)` is false, so no production path builds this client (certificate discovery is an
/// unencrypted DNS query). It is kept correct for the day that changes.
///
/// Two separate pieces of state (R1, 2026-12-13):
/// - the resolver's certificate (`Cert`): fetched lazily, verified against the provider's Ed25519 key, kept until shortly before
///   it expires or `maxCertAge`. Fetching it is an unencrypted query, so it is not repeated without a reason.
/// - this client's key pair and the shared key derived for that certificate (`Session`): replaced when the network path changes
///   (draft-denis-dprive-dnscrypt: "Clients that change networks SHOULD replace their keys to avoid linking their old and new
///   addresses"), when the certificate changes, and when decryption fails. A new key removes one linkable value; it does not
///   make the client anonymous (the resolver still sees its address and queries).
public actor DNSCryptClient: DNSUpstream {
    /// A verified resolver certificate: the resolver's public key and the parameters it signed. No client key material.
    struct Cert: Equatable {
        var resolverPublicKey: [UInt8]
        var clientMagic: [UInt8]
        var serial: UInt32
        var validUntil: UInt32
        var fetched: Date
        var variant: XSecretBox.Variant = .xchacha20
    }

    /// This client's ephemeral key pair for one certificate, and the shared key derived from it.
    struct Session {
        let cert: Cert
        let clientPublicKey: [UInt8]
        let sharedKey: [UInt8]
        /// A fresh random X25519 key pair (CryptoKit) agreed with the certificate's resolver key. An all-zero shared secret
        /// (a low-order resolver key) is rejected (RFC 7748 §6.1).
        init(cert: Cert) throws {
            let resolverKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(cert.resolverPublicKey))
            let clientKey = Curve25519.KeyAgreement.PrivateKey()
            let shared = try clientKey.sharedSecretFromKeyAgreement(with: resolverKey).withUnsafeBytes { Array($0) }
            guard shared.contains(where: { $0 != 0 }) else { throw Failure.badCertificate }
            let zeros = [UInt8](repeating: 0, count: 16)
            self.cert = cert
            clientPublicKey = Array(clientKey.publicKey.rawRepresentation)
            sharedKey = cert.variant == .xchacha20 ? XSecretBox.hChaCha20(key: shared, nonce16: zeros) : XSecretBox.hSalsa20(key: shared, nonce16: zeros)
        }
    }

    public enum Failure: Error, Equatable, Sendable { case noCertificate, badCertificate, unsupportedVersion, badReply }

    private let config: DNSProxyConfiguration
    private let providerKey: Curve25519.Signing.PublicKey?
    private let relay: (host: String, port: UInt16)?
    private var cert: Cert?
    private var session: Session?
    private var rotation = 0
    private static let responseMagic: [UInt8] = Array("r6fnvWj8".utf8)
    private static let certMagic: [UInt8] = Array("DNSC".utf8)
    /// Never keep a certificate longer than this even if it is still valid (limits key reuse).
    static let maxCertAge: TimeInterval = 6 * 3600
    static let minQuerySize = 512

    public init(config: DNSProxyConfiguration) {
        self.config = config
        let hex = Self.hexBytes(config.publicKey)
        providerKey = hex.count == 32 ? try? Curve25519.Signing.PublicKey(rawRepresentation: Data(hex)) : nil
        if config.relay.isEmpty { relay = nil } else {
            let (h, p) = DNSStamp.splitHostPort(config.relay)
            relay = (h, p ?? 443)
        }
    }

    public func close() { cert = nil; session = nil }

    /// The network path changed: a new key pair for the next query, so the old and new networks are not linked by this client's key.
    /// The certificate is still valid and verified, so it is kept: no new unencrypted certificate query.
    public func networkPathChanged() async { session = nil }      // async: it must be the protocol witness, not the default no-op

    // MARK: Query

    public func query(_ message: Data) async throws -> Data {
        guard providerKey != nil, !config.addresses.isEmpty else { throw Failure.noCertificate }
        var last: Error = DNSProxyError.noAddresses
        for k in 0..<config.addresses.count {
            let addr = config.addresses[(rotation + k) % config.addresses.count]
            do {
                let s = try await currentSession(addr)
                let r = try await exchange(message, server: addr, session: s)
                rotation = (rotation + k) % config.addresses.count
                return r
            } catch {
                last = error
                if error is CancellationError { throw error }
                if error is XSecretBox.Failure { cert = nil; session = nil }      // the resolver may have rotated its key
            }
        }
        rotation = (rotation + 1) % config.addresses.count
        throw last
    }

    /// Uses the session it was given for the whole exchange (including a TCP retry), so a key rotation during the exchange never
    /// mixes two key pairs.
    private func exchange(_ message: Data, server: String, session c: Session) async throws -> Data {
        let (packet, nonce) = try Self.encrypt([UInt8](message), session: c)
        func transmit(tcp: Bool) async throws -> Data {
            if let relay {
                let wrapped = Data(Self.relayPrefix(server: server, port: config.port) + packet)
                return tcp ? try await NetIO.tcp(relay.host, relay.port, wrapped, timeout: .seconds(4))
                           : try await NetIO.udp(relay.host, relay.port, wrapped, timeout: .seconds(3))
            }
            return tcp ? try await NetIO.tcp(server, config.port, Data(packet), timeout: .seconds(4))
                       : try await NetIO.udp(server, config.port, Data(packet), timeout: .seconds(3))
        }
        var raw = try await transmit(tcp: false)
        var plain = try Self.decrypt([UInt8](raw), clientNonce: nonce, session: c)
        if plain.count >= 12, plain[2] & 0x02 != 0 {   // truncated: ask again over TCP
            raw = try await transmit(tcp: true)
            plain = try Self.decrypt([UInt8](raw), clientNonce: nonce, session: c)
        }
        guard plain.count >= 12, plain[0] == message[message.startIndex], plain[1] == message[message.startIndex + 1] else { throw Failure.badReply }
        return Data(plain)
    }

    // MARK: Packet construction (also used by tests)

    static func encrypt(_ query: [UInt8], session c: Session, clientNonce: [UInt8]? = nil) throws -> (packet: [UInt8], nonce: [UInt8]) {
        var nonce = clientNonce ?? (0..<12).map { _ in UInt8.random(in: 0...255) }
        precondition(nonce.count == 12)
        var padded = query + [0x80]
        let target = max(minQuerySize, (padded.count + 63) / 64 * 64)
        padded += [UInt8](repeating: 0, count: target - padded.count)
        let full = nonce + [UInt8](repeating: 0, count: 12)
        let box = try XSecretBox.seal(message: padded, nonce: full, key: c.sharedKey, variant: c.cert.variant)
        nonce = Array(nonce)
        return (c.cert.clientMagic + c.clientPublicKey + nonce + box, nonce)
    }

    static func decrypt(_ packet: [UInt8], clientNonce: [UInt8], session c: Session) throws -> [UInt8] {
        guard packet.count >= 8 + 24 + 16 + 12, Array(packet[0..<8]) == responseMagic, Array(packet[8..<20]) == clientNonce else { throw Failure.badReply }
        let plain = try XSecretBox.open(box: Array(packet[32...]), nonce: Array(packet[8..<32]), key: c.sharedKey, variant: c.cert.variant)
        // Strip ISO/IEC 7816-4 padding: trailing zeros, then 0x80.
        var end = plain.count
        while end > 0, plain[end - 1] == 0 { end -= 1 }
        guard end > 0, plain[end - 1] == 0x80 else { throw Failure.badReply }
        return Array(plain[0..<(end - 1)])
    }

    /// Anonymized DNSCrypt routing header: eight 0xff, two zero bytes, the server's IPv6 (or v4-mapped) address, and its port.
    static func relayPrefix(server: String, port: UInt16) -> [UInt8] {
        var out = [UInt8](repeating: 0xff, count: 8) + [0, 0]
        if let v4 = IPv4Address(server) { out += [UInt8](repeating: 0, count: 10) + [0xff, 0xff] + [UInt8](v4.rawValue) }
        else if let v6 = IPv6Address(server) { out += [UInt8](v6.rawValue) }
        else { out += [UInt8](repeating: 0, count: 16) }
        out += [UInt8(port >> 8), UInt8(port & 0xff)]
        return out
    }

    // MARK: Certificates

    /// The session for the current certificate, creating a key pair only when there is none for it (first use, after a network
    /// change, or after the certificate changed).
    private func currentSession(_ server: String) async throws -> Session {
        let c = try await currentCert(server)
        if let s = session, s.cert == c { return s }
        let fresh = try Session(cert: c)
        session = fresh
        return fresh
    }

    private func currentCert(_ server: String) async throws -> Cert {
        let now = UInt32(truncatingIfNeeded: Int(Date().timeIntervalSince1970))
        if let c = cert, c.validUntil > now + 60, Date().timeIntervalSince(c.fetched) < Self.maxCertAge { return c }
        let fresh = try await fetchCert(server)
        if cert != fresh { session = nil }
        cert = fresh
        return fresh
    }

    private func fetchCert(_ server: String) async throws -> Cert {
        guard let providerKey else { throw Failure.noCertificate }
        let q = Self.txtQuery(config.serverName)
        let reply: Data
        if let relay {
            reply = try await NetIO.udp(relay.host, relay.port, Data(Self.relayPrefix(server: server, port: config.port)) + q, timeout: .seconds(3))
        } else {
            reply = try await NetIO.udp(server, config.port, q, timeout: .seconds(3))
        }
        let now = UInt32(truncatingIfNeeded: Int(Date().timeIntervalSince1970))
        guard let c = try Self.pickCertificate(from: [UInt8](reply), queryID: [UInt8](q.prefix(2)), providerKey: providerKey, now: now) else { throw Failure.noCertificate }
        return c
    }

    static func txtQuery(_ name: String) -> Data {
        var d = Data((0..<2).map { _ in UInt8.random(in: 0...255) })
        d.append(contentsOf: [0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in name.split(separator: ".") { d.append(UInt8(min(label.utf8.count, 63))); d.append(contentsOf: label.utf8.prefix(63)) }
        d.append(0); d.append(contentsOf: [0, 16, 0, 1])
        return d
    }

    /// Validates every certificate in a TXT reply and returns the newest one that is signed correctly and valid now.
    static func pickCertificate(from reply: [UInt8], queryID: [UInt8], providerKey: Curve25519.Signing.PublicKey, now: UInt32) throws -> Cert? {
        guard reply.count >= 12, Array(reply[0..<2]) == queryID, let p = DNSWire.parse(reply), p.isResponse else { throw Failure.badCertificate }
        var best: Cert?
        for rec in p.records where rec.type == 16 && rec.section == 0 {
            var i = rec.rdataOffset
            let end = rec.rdataOffset + rec.rdataLength
            guard end <= reply.count else { continue }
            while i < end {
                let n = Int(reply[i]); i += 1
                guard i + n <= end else { break }
                let blob = Array(reply[i..<i + n]); i += n
                guard blob.count == 124, Array(blob[0..<4]) == certMagic else { continue }
                guard blob[4] == 0, blob[5] == 1 || blob[5] == 2 else { continue }
                let variant: XSecretBox.Variant = blob[5] == 2 ? .xchacha20 : .xsalsa20
                let signed = Array(blob[72..<124])
                guard providerKey.isValidSignature(Data(blob[8..<72]), for: Data(signed)) else { continue }
                func be32(_ o: Int) -> UInt32 { UInt32(signed[o]) << 24 | UInt32(signed[o + 1]) << 16 | UInt32(signed[o + 2]) << 8 | UInt32(signed[o + 3]) }
                let serial = be32(40), from = be32(44), until = be32(48)
                guard from <= now, now < until else { continue }
                // Prefer XChaCha20 (newer, faster) over XSalsa20; within one version the highest serial wins.
                if let b = best, (b.variant == .xchacha20 && variant == .xsalsa20) || (b.variant == variant && b.serial >= serial) { continue }
                let rpk = Array(signed[0..<32])
                guard (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(rpk))) != nil else { continue }
                // Only the certificate is chosen here; the client key pair is made separately (`Session`).
                best = Cert(resolverPublicKey: rpk, clientMagic: Array(signed[32..<40]), serial: serial, validUntil: until, fetched: Date(), variant: variant)
            }
        }
        return best
    }

    static func hexBytes(_ s: String) -> [UInt8] {
        let c = Array(s.utf8); guard c.count % 2 == 0 else { return [] }
        var out: [UInt8] = []
        for i in stride(from: 0, to: c.count, by: 2) {
            guard let b = UInt8(String(decoding: c[i..<i + 2], as: UTF8.self), radix: 16) else { return [] }
            out.append(b)
        }
        return out
    }
}

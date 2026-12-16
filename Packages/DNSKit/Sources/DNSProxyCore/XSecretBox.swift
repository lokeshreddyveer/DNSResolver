import Foundation

/// XChaCha20-Poly1305 in the NaCl "secretbox" layout used by DNSCrypt (es-version 0x0002):
/// `tag(16) || ciphertext`, the Poly1305 key is the first 32 bytes of the keystream, the message is encrypted with the rest.
/// Pure Swift, no dependencies. Verified against RFC 8439 / draft-irtf-cfrg-xchacha vectors in the test suite.
public enum XSecretBox {
    public static let keyLength = 32, nonceLength = 24, tagLength = 16

    /// Which stream cipher backs the secretbox: DNSCrypt es-version 0x0002 (XChaCha20) or the older 0x0001 (XSalsa20).
    public enum Variant: Sendable { case xchacha20, xsalsa20 }

    public enum Failure: Error, Equatable, Sendable { case badInput, authenticationFailed }

    // MARK: ChaCha core

    @inline(__always) private static func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 { (v << n) | (v >> (32 - n)) }

    @inline(__always) private static func quarter(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 7)
    }

    private static func le32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
    }

    private static let sigma: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]

    private static func rounds(_ s: inout [UInt32]) {
        for _ in 0..<10 {
            quarter(&s, 0, 4, 8, 12); quarter(&s, 1, 5, 9, 13); quarter(&s, 2, 6, 10, 14); quarter(&s, 3, 7, 11, 15)
            quarter(&s, 0, 5, 10, 15); quarter(&s, 1, 6, 11, 12); quarter(&s, 2, 7, 8, 13); quarter(&s, 3, 4, 9, 14)
        }
    }

    /// HChaCha20: derives a 32-byte subkey from a key and the first 16 bytes of an extended nonce.
    public static func hChaCha20(key: [UInt8], nonce16: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && nonce16.count == 16)
        var s = sigma
        for i in 0..<8 { s.append(le32(key, 4 * i)) }
        for i in 0..<4 { s.append(le32(nonce16, 4 * i)) }
        rounds(&s)
        var out = [UInt8](); out.reserveCapacity(32)
        for w in [s[0], s[1], s[2], s[3], s[12], s[13], s[14], s[15]] {
            out.append(UInt8(truncatingIfNeeded: w)); out.append(UInt8(truncatingIfNeeded: w >> 8))
            out.append(UInt8(truncatingIfNeeded: w >> 16)); out.append(UInt8(truncatingIfNeeded: w >> 24))
        }
        return out
    }

    /// One 64-byte ChaCha20 block (64-bit counter, 64-bit nonce — the original layout).
    static func block(key: [UInt8], counter: UInt64, nonce8: [UInt8]) -> [UInt8] {
        var s = sigma
        for i in 0..<8 { s.append(le32(key, 4 * i)) }
        s.append(UInt32(truncatingIfNeeded: counter)); s.append(UInt32(truncatingIfNeeded: counter >> 32))
        s.append(le32(nonce8, 0)); s.append(le32(nonce8, 4))
        let initial = s
        rounds(&s)
        var out = [UInt8](); out.reserveCapacity(64)
        for i in 0..<16 {
            let w = s[i] &+ initial[i]
            out.append(UInt8(truncatingIfNeeded: w)); out.append(UInt8(truncatingIfNeeded: w >> 8))
            out.append(UInt8(truncatingIfNeeded: w >> 16)); out.append(UInt8(truncatingIfNeeded: w >> 24))
        }
        return out
    }

    /// Keystream XOR starting at byte offset 32 of block 0 (the first 32 bytes became the Poly1305 key).
    private static func xorStream(_ v: Variant, key: [UInt8], nonce8: [UInt8], first: [UInt8], data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count)
        var i = 0
        var ks = Array(first[32..<64]); var used = 0
        var counter: UInt64 = 1
        while i < data.count {
            if used == ks.count { ks = streamBlock(v, key: key, counter: counter, nonce8: nonce8); counter &+= 1; used = 0 }
            out[i] = data[i] ^ ks[used]; i += 1; used += 1
        }
        return out
    }

    // MARK: Poly1305 (donna, 26-bit limbs)

    public static func poly1305(key: [UInt8], message: [UInt8]) -> [UInt8] {
        precondition(key.count == 32)
        func ld(_ o: Int) -> UInt32 { le32(key, o) }
        let r0 = ld(0) & 0x3ffffff, r1 = (ld(3) >> 2) & 0x3ffff03, r2 = (ld(6) >> 4) & 0x3ffc0ff
        let r3 = (ld(9) >> 6) & 0x3f03fff, r4 = (ld(12) >> 8) & 0x00fffff
        let s1 = r1 &* 5, s2 = r2 &* 5, s3 = r3 &* 5, s4 = r4 &* 5
        var h0: UInt32 = 0, h1: UInt32 = 0, h2: UInt32 = 0, h3: UInt32 = 0, h4: UInt32 = 0

        var off = 0
        while off < message.count {
            let n = min(16, message.count - off)
            var blk = [UInt8](repeating: 0, count: 16)
            for k in 0..<n { blk[k] = message[off + k] }
            if n < 16 { blk[n] = 1 }
            let hibit: UInt32 = n == 16 ? (1 << 24) : 0
            off += n
            let t0 = le32(blk, 0), t1 = le32(blk, 3), t2 = le32(blk, 6), t3 = le32(blk, 9), t4 = le32(blk, 12)
            h0 &+= t0 & 0x3ffffff
            h1 &+= (t1 >> 2) & 0x3ffffff
            h2 &+= (t2 >> 4) & 0x3ffffff
            h3 &+= (t3 >> 6) & 0x3ffffff
            h4 &+= (t4 >> 8) | hibit
            let d0 = UInt64(h0) * UInt64(r0) + UInt64(h1) * UInt64(s4) + UInt64(h2) * UInt64(s3) + UInt64(h3) * UInt64(s2) + UInt64(h4) * UInt64(s1)
            var d1 = UInt64(h0) * UInt64(r1) + UInt64(h1) * UInt64(r0) + UInt64(h2) * UInt64(s4) + UInt64(h3) * UInt64(s3) + UInt64(h4) * UInt64(s2)
            var d2 = UInt64(h0) * UInt64(r2) + UInt64(h1) * UInt64(r1) + UInt64(h2) * UInt64(r0) + UInt64(h3) * UInt64(s4) + UInt64(h4) * UInt64(s3)
            var d3 = UInt64(h0) * UInt64(r3) + UInt64(h1) * UInt64(r2) + UInt64(h2) * UInt64(r1) + UInt64(h3) * UInt64(r0) + UInt64(h4) * UInt64(s4)
            var d4 = UInt64(h0) * UInt64(r4) + UInt64(h1) * UInt64(r3) + UInt64(h2) * UInt64(r2) + UInt64(h3) * UInt64(r1) + UInt64(h4) * UInt64(r0)
            var c = d0 >> 26; h0 = UInt32(truncatingIfNeeded: d0) & 0x3ffffff
            d1 &+= c; c = d1 >> 26; h1 = UInt32(truncatingIfNeeded: d1) & 0x3ffffff
            d2 &+= c; c = d2 >> 26; h2 = UInt32(truncatingIfNeeded: d2) & 0x3ffffff
            d3 &+= c; c = d3 >> 26; h3 = UInt32(truncatingIfNeeded: d3) & 0x3ffffff
            d4 &+= c; c = d4 >> 26; h4 = UInt32(truncatingIfNeeded: d4) & 0x3ffffff
            h0 &+= UInt32(truncatingIfNeeded: c) &* 5; c = UInt64(h0 >> 26); h0 &= 0x3ffffff
            h1 &+= UInt32(truncatingIfNeeded: c)
        }
        // Full carry
        var c = h1 >> 26; h1 &= 0x3ffffff
        h2 &+= c; c = h2 >> 26; h2 &= 0x3ffffff
        h3 &+= c; c = h3 >> 26; h3 &= 0x3ffffff
        h4 &+= c; c = h4 >> 26; h4 &= 0x3ffffff
        h0 &+= c &* 5; c = h0 >> 26; h0 &= 0x3ffffff
        h1 &+= c
        // h + -p
        var g0 = h0 &+ 5; c = g0 >> 26; g0 &= 0x3ffffff
        var g1 = h1 &+ c; c = g1 >> 26; g1 &= 0x3ffffff
        var g2 = h2 &+ c; c = g2 >> 26; g2 &= 0x3ffffff
        var g3 = h3 &+ c; c = g3 >> 26; g3 &= 0x3ffffff
        let g4 = h4 &+ c &- (1 << 26)
        let mask = (g4 >> 31) &- 1          // all ones when h >= p
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask
        let nmask = ~mask
        h0 = (h0 & nmask) | g0; h1 = (h1 & nmask) | g1; h2 = (h2 & nmask) | g2; h3 = (h3 & nmask) | g3
        h4 = (h4 & nmask) | (g4 & mask & 0x3ffffff)
        // h mod 2^128
        let w0 = h0 | (h1 << 26)
        let w1 = (h1 >> 6) | (h2 << 20)
        let w2 = (h2 >> 12) | (h3 << 14)
        let w3 = (h3 >> 18) | (h4 << 8)
        // + s
        var f = UInt64(w0) + UInt64(ld(16)); let o0 = UInt32(truncatingIfNeeded: f)
        f = UInt64(w1) + UInt64(ld(20)) + (f >> 32); let o1 = UInt32(truncatingIfNeeded: f)
        f = UInt64(w2) + UInt64(ld(24)) + (f >> 32); let o2 = UInt32(truncatingIfNeeded: f)
        f = UInt64(w3) + UInt64(ld(28)) + (f >> 32); let o3 = UInt32(truncatingIfNeeded: f)
        var tag = [UInt8](); tag.reserveCapacity(16)
        for w in [o0, o1, o2, o3] { for k in 0..<4 { tag.append(UInt8(truncatingIfNeeded: w >> (8 * UInt32(k)))) } }
        return tag
    }

    private static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var d: UInt8 = 0
        for i in 0..<a.count { d |= a[i] ^ b[i] }
        return d == 0
    }


    // MARK: Salsa20 (for DNSCrypt es-version 0x0001)

    private static let salsaSigma: [UInt32] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]

    private static func salsaRounds(_ x: inout [UInt32]) {
        @inline(__always) func r(_ a: Int, _ b: Int, _ c: Int, _ n: UInt32) { x[a] ^= rotl(x[b] &+ x[c], n) }
        for _ in 0..<10 {
            r(4, 0, 12, 7); r(8, 4, 0, 9); r(12, 8, 4, 13); r(0, 12, 8, 18)
            r(9, 5, 1, 7); r(13, 9, 5, 9); r(1, 13, 9, 13); r(5, 1, 13, 18)
            r(14, 10, 6, 7); r(2, 14, 10, 9); r(6, 2, 14, 13); r(10, 6, 2, 18)
            r(3, 15, 11, 7); r(7, 3, 15, 9); r(11, 7, 3, 13); r(15, 11, 7, 18)
            r(1, 0, 3, 7); r(2, 1, 0, 9); r(3, 2, 1, 13); r(0, 3, 2, 18)
            r(6, 5, 4, 7); r(7, 6, 5, 9); r(4, 7, 6, 13); r(5, 4, 7, 18)
            r(11, 10, 9, 7); r(8, 11, 10, 9); r(9, 8, 11, 13); r(10, 9, 8, 18)
            r(12, 15, 14, 7); r(13, 12, 15, 9); r(14, 13, 12, 13); r(15, 14, 13, 18)
        }
    }

    private static func salsaState(key: [UInt8], words6to9: [UInt32]) -> [UInt32] {
        var x = [UInt32](repeating: 0, count: 16)
        x[0] = salsaSigma[0]; x[5] = salsaSigma[1]; x[10] = salsaSigma[2]; x[15] = salsaSigma[3]
        for i in 0..<4 { x[1 + i] = le32(key, 4 * i); x[11 + i] = le32(key, 16 + 4 * i) }
        for i in 0..<4 { x[6 + i] = words6to9[i] }
        return x
    }

    /// HSalsa20: derives the 32-byte key from an X25519 shared secret (zero nonce) or an extended nonce (XSalsa20).
    public static func hSalsa20(key: [UInt8], nonce16: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && nonce16.count == 16)
        var x = salsaState(key: key, words6to9: (0..<4).map { le32(nonce16, 4 * $0) })
        salsaRounds(&x)
        var out = [UInt8](); out.reserveCapacity(32)
        for w in [x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]] {
            for k in 0..<4 { out.append(UInt8(truncatingIfNeeded: w >> (8 * UInt32(k)))) }
        }
        return out
    }

    static func salsaBlock(key: [UInt8], counter: UInt64, nonce8: [UInt8]) -> [UInt8] {
        let ctr = [UInt32(truncatingIfNeeded: counter), UInt32(truncatingIfNeeded: counter >> 32)]
        let initial = salsaState(key: key, words6to9: [le32(nonce8, 0), le32(nonce8, 4), ctr[0], ctr[1]])
        var x = initial
        salsaRounds(&x)
        var out = [UInt8](); out.reserveCapacity(64)
        for i in 0..<16 { let w = x[i] &+ initial[i]; for k in 0..<4 { out.append(UInt8(truncatingIfNeeded: w >> (8 * UInt32(k)))) } }
        return out
    }

    private static func subkey(_ v: Variant, key: [UInt8], nonce16: [UInt8]) -> [UInt8] {
        v == .xchacha20 ? hChaCha20(key: key, nonce16: nonce16) : hSalsa20(key: key, nonce16: nonce16)
    }

    private static func streamBlock(_ v: Variant, key: [UInt8], counter: UInt64, nonce8: [UInt8]) -> [UInt8] {
        v == .xchacha20 ? block(key: key, counter: counter, nonce8: nonce8) : salsaBlock(key: key, counter: counter, nonce8: nonce8)
    }

    // MARK: Seal / open

    public static func seal(message: [UInt8], nonce: [UInt8], key: [UInt8], variant: Variant = .xchacha20) throws -> [UInt8] {
        guard key.count == keyLength, nonce.count == nonceLength else { throw Failure.badInput }
        let sub = subkey(variant, key: key, nonce16: Array(nonce[0..<16]))
        let n8 = Array(nonce[16..<24])
        let first = streamBlock(variant, key: sub, counter: 0, nonce8: n8)
        let ct = xorStream(variant, key: sub, nonce8: n8, first: first, data: message)
        let tag = poly1305(key: Array(first[0..<32]), message: ct)
        return tag + ct
    }

    public static func open(box: [UInt8], nonce: [UInt8], key: [UInt8], variant: Variant = .xchacha20) throws -> [UInt8] {
        guard key.count == keyLength, nonce.count == nonceLength, box.count >= tagLength else { throw Failure.badInput }
        let sub = subkey(variant, key: key, nonce16: Array(nonce[0..<16]))
        let n8 = Array(nonce[16..<24])
        let first = streamBlock(variant, key: sub, counter: 0, nonce8: n8)
        let ct = Array(box[tagLength...])
        let tag = poly1305(key: Array(first[0..<32]), message: ct)
        guard constantTimeEqual(tag, Array(box[0..<tagLength])) else { throw Failure.authenticationFailed }
        return xorStream(variant, key: sub, nonce8: n8, first: first, data: ct)
    }
}

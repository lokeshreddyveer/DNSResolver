import Foundation
import Testing
@testable import DNSProxyCore

/// Audit R07 (generation-aware, monotonic, never-extended cache) and R08 (unambiguous names, bounded RDATA, whole OPT options).
@Suite struct CacheAndNameTests {
    let q = makeQuery("www.example.org")
    var qp: DNSWire.Parsed { DNSWire.parse([UInt8](q))! }

    @Test func anEntryFromAnotherResolverGenerationIsNeverServed() {
        let c = DNSCache()
        let r = [UInt8](makeResponse(for: q, ttl: 300))
        c.store(qp, response: r, ttl: 300, epoch: 3)
        #expect(c.lookup(qp, id: 1, epoch: 3) != nil)
        #expect(c.lookup(qp, id: 1, epoch: 4) == nil)
        #expect(c.lookup(qp, id: 1, epoch: 2) == nil)
    }

    @Test func expiryAndDecrementFollowTheMonotonicClockAndNeverExtend() throws {
        let c = DNSCache()
        let t0 = ContinuousClock.now
        c.store(qp, response: [UInt8](makeResponse(for: q, ttl: 100)), ttl: 100, now: t0)
        let mid = try #require(c.lookup(qp, id: 1, now: t0 + .seconds(40)))
        let mp = DNSWire.parse(mid)!
        #expect(mp.records.allSatisfy { $0.ttl <= 60 && $0.ttl >= 1 }, "TTL must have counted down")
        #expect(c.lookup(qp, id: 1, now: t0 + .seconds(101)) == nil)
    }

    @Test func theEntryLivesNoLongerThanTheShortestRecordInTheMessage() {
        var r = [UInt8](makeResponse(for: q, ttl: 3600))
        // an additional-section A record with a 20 s TTL
        r[11] = 1
        r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 20, 0, 4, 9, 9, 9, 9]
        let rp = DNSWire.parse(r)!
        #expect(DNSWire.cacheTTL(r, rp) == 20)
    }

    @Test func aDotInsideALabelIsNotASeparator() {
        // one label "a.b" followed by "example" versus the two labels "a" and "b"
        let one: [UInt8] = [3, 0x61, 0x2E, 0x62, 7] + Array("example".utf8) + [0]
        let two: [UInt8] = [1, 0x61, 1, 0x62, 7] + Array("example".utf8) + [0]
        let n1 = DNSWire.name(one, at: 0)!.name, n2 = DNSWire.name(two, at: 0)!.name
        #expect(n1 != n2)
        #expect(String(decoding: n2, as: UTF8.self) == "a.b.example")
        let bs: [UInt8] = [2, 0x61, 0x5C, 7] + Array("example".utf8) + [0]
        #expect(DNSWire.name(bs, at: 0)!.name != DNSWire.name([1, 0x61, 7] + Array("example".utf8) + [0], at: 0)!.name)
    }

    @Test func aCNAMENameThatRunsPastItsRDataIsIgnored() {
        var r = [UInt8](makeResponse(for: q, cnames: ["alias.example.net"], ttl: 60))
        let p = DNSWire.parse(r)!
        let cname = p.records.first { $0.type == 5 }!
        #expect(DNSWire.cnameTargets(r, p).count == 1)
        // shrink the declared RDLENGTH so the name now ends beyond it
        let at = cname.rdataOffset - 2
        r[at] = 0; r[at + 1] = 3
        if let p2 = DNSWire.parse(r) { #expect(DNSWire.cnameTargets(r, p2).isEmpty) }
    }

    @Test func aMalformedOPTOptionTailRejectsTheMessage() {
        var m = [UInt8](q)
        m[11] = 1
        m += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 6, 0, 10, 0, 8, 1, 2]     // one option header declares 8 bytes, only 2 follow
        #expect(DNSWire.parse(m) == nil)
        var ok = [UInt8](q); ok[11] = 1
        ok += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 6, 0, 10, 0, 2, 1, 2]
        #expect(DNSWire.parse(ok) != nil)
    }

    @Test func aShortSOAIsNotUsedForNegativeCaching() {
        var r = [UInt8](makeResponse(for: q, a: nil, ttl: 300, rcode: 3, soaMin: 60))
        #expect(DNSWire.cacheTTL(r, DNSWire.parse(r)!) != nil)
        // cut the SOA RDLENGTH below the 20 fixed bytes that follow the two names
        let p = DNSWire.parse(r)!
        let soa = p.records.first { $0.type == 6 }!
        r[soa.rdataOffset - 2] = 0; r[soa.rdataOffset - 1] = UInt8(soa.rdataLength - 8)
        if let p2 = DNSWire.parse(r) { #expect(DNSWire.cacheTTL(r, p2) == nil) }
    }
}

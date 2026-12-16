import Foundation
import Testing
@testable import DNSProxyCore
import DNSFilterCore

/// Build-30 follow-up gate 5: a query answers from the state it captured, the cache key and policy are conservative, and the
/// negative TTL bounds every record.
@Suite(.serialized) struct Gate5CacheTests {
    func edns(_ q: Data, payload: UInt16 = 1232, version: UInt8 = 0, options: [UInt8] = [], flagsAD: Bool = false) -> Data {
        var m = [UInt8](q); m[11] = 1
        if flagsAD { m[3] |= 0x20 }
        m += [0, 0, 41, UInt8(payload >> 8), UInt8(payload & 0xff), 0, version, 0, 0, UInt8(options.count >> 8), UInt8(options.count & 0xff)] + options
        return Data(m)
    }
    func withOPT(_ r: Data, options: [UInt8] = []) -> [UInt8] {
        var m = [UInt8](r); m[11] = 1
        m += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, UInt8(options.count >> 8), UInt8(options.count & 0xff)] + options
        return m
    }

    @Test func aQueryNeverReadsTheCacheOfAResolverThatReplacedItWhileItWasRunning() async throws {
        let a = MockUpstream { makeResponse(for: $0, a: [10, 0, 0, 1], ttl: 300) }
        let b = MockUpstream { makeResponse(for: $0, a: [10, 0, 0, 2], ttl: 300) }
        let pipeline = DNSFilterPipeline(upstream: a)
        let q = makeQuery("barrier.example.org")
        let swapped = LockedFlag()
        let r = await pipeline.resolve(q, afterStateCapture: { @Sendable in
            guard !swapped.setOnce() else { return }
            pipeline.setUpstream(b, name: "B")
            _ = await pipeline.resolve(q)                      // B answers and fills the new epoch's cache
        })
        #expect(r.map { [UInt8]($0).last } == 1, "the query captured resolver A, so it is answered by A, never from B's cache")
    }

    @Test func theADBitAndTheEDNSVersionSelectDifferentCacheEntries() {
        let c = DNSCache()
        let base = makeQuery("flags.example.org")
        let plain = DNSWire.parse([UInt8](edns(base)))!
        let ad = DNSWire.parse([UInt8](edns(base, flagsAD: true)))!
        let v1 = DNSWire.parse([UInt8](edns(base, version: 1)))!
        c.store(plain, response: withOPT(makeResponse(for: edns(base))), ttl: 60)
        #expect(c.lookup(plain, id: 1) != nil)
        #expect(c.lookup(ad, id: 1) == nil, "a query asking for authenticated data is not answered from one that did not")
        #expect(c.lookup(v1, id: 1) == nil, "another EDNS version is another request")
    }

    @Test func anAnswerLargerThanTheAskersPayloadIsNotServedFromCache() {
        let c = DNSCache()
        let base = makeQuery("size.example.org")
        let big = DNSWire.parse([UInt8](edns(base, payload: 4096)))!
        // a 576-byte unknown-type record in the additional section, then the OPT record (which must be last)
        var r = [UInt8](makeResponse(for: edns(base, payload: 4096)))
        r[11] = 2
        r += [0xC0, 0x0C, 0xFF, 0x01, 0, 1, 0, 0, 0x0E, 0x10, 0x02, 0x40] + [UInt8](repeating: 7, count: 0x240)
        r += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]
        c.store(big, response: r, ttl: 60)
        #expect(c.lookup(big, id: 1) != nil, "this asker allows 4096 bytes")
        let small = DNSWire.parse([UInt8](edns(base, payload: 512)))!
        let none = DNSWire.parse([UInt8](base))!
        #expect(c.lookup(small, id: 1) == nil, "this asker allows only 512 bytes")
        #expect(c.lookup(none, id: 1) == nil, "a query without EDNS may only be sent 512 bytes: it must go to the resolver instead")
    }

    @Test func transactionSignedAndServerSpecificAnswersAreNotShared() {
        let c = DNSCache()
        let base = makeQuery("signed.example.org")
        let qp = DNSWire.parse([UInt8](edns(base)))!
        // TSIG (250) in the additional section
        var tsig = withOPT(makeResponse(for: edns(base)))
        tsig[11] = 2
        tsig += [0xC0, 0x0C, 0, 250, 0, 255, 0, 0, 0, 60, 0, 0]
        c.store(qp, response: tsig, ttl: 60)
        #expect(c.lookup(qp, id: 1) == nil, "a TSIG-signed message belongs to one transaction")
        // NSID (option 3) identifies one server
        c.store(qp, response: withOPT(makeResponse(for: edns(base)), options: [0, 3, 0, 2, 0x41, 0x42]), ttl: 60)
        #expect(c.lookup(qp, id: 1) == nil)
        // Extended DNS Error (option 15) is a normal part of an answer
        c.store(qp, response: withOPT(makeResponse(for: edns(base)), options: [0, 15, 0, 2, 0, 18]), ttl: 60)
        #expect(c.lookup(qp, id: 1) != nil)
    }

    @Test func aNegativeAnswerIsBoundedByEveryRecordInTheMessageNotOnlyTheSOA() {
        let q = makeQuery("neg.example.org")
        let r = [UInt8](makeResponse(for: q, cnames: ["alias.example.net"], a: nil, ttl: 10, rcode: 3, soaMin: 900))
        let p = DNSWire.parse(r)!
        #expect(p.records.contains { $0.type == 5 } && p.records.contains { $0.type == 6 })
        #expect(DNSWire.cacheTTL(r, p) ?? 999 <= 10, "the CNAME in front of the NXDOMAIN lives 10 s; so does the cached answer")
    }
}

/// Settable-once flag for hooks that must run only for the first query.
final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock(); private var v = false
    func setOnce() -> Bool { lock.withLock { let was = v; v = true; return was } }
}

/// Build-30 follow-up gate 5: rules match whole labels. A dot that is part of one label (written `\.` in the decoded name) is not a
/// boundary, so `a.blocked` followed by `com` is not a subdomain of `blocked.com`.
@Suite struct LabelAwareMatchingTests {
    func wireName(_ labels: [String]) -> [UInt8] {
        var q: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for l in labels { q.append(UInt8(l.utf8.count)); q += Array(l.utf8) }
        q += [0, 0, 1, 0, 1]
        return q
    }
    func verdict(_ f: CompiledFilter, labels: [String]) -> FilterVerdict {
        let p = DNSWire.parse(wireName(labels))!
        return f.verdict(name: p.qname, qtype: 1)
    }
    @Test func aDotInsideOneLabelDoesNotCreateASubdomain() {
        let f = compiled("||blocked.com^\n")
        #expect(verdict(f, labels: ["x", "blocked", "com"]) == .blocked, "a real subdomain is blocked")
        #expect(verdict(f, labels: ["a.blocked", "com"]) == .none, "one label 'a.blocked' under com is not under blocked.com")
        #expect(verdict(f, labels: ["blocked", "com"]) == .blocked)
    }
    @Test func anEscapedBackslashBeforeADotStillEndsTheLabel() {
        let f = compiled("||blocked.com^\n")
        // label "a\" (a backslash), then "blocked", then "com": the backslash is itself escaped, so the dot after it is a real boundary
        #expect(verdict(f, labels: ["a\\", "blocked", "com"]) == .blocked)
    }
}

@Suite struct MalformedQueryTests {
    @Test func aQueryWithTrailingBytesOrASecondOPTGetsFORMERRAndIsNeverForwarded() async {
        let up = MockUpstream { makeResponse(for: $0) }
        let pipeline = DNSFilterPipeline(upstream: up)
        var trailing = [UInt8](makeQuery("trail.example.org")); trailing += [1, 2, 3]
        var twoOPT = [UInt8](makeQuery("opt.example.org")); twoOPT[11] = 2
        twoOPT += [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]
        var nonRoot = [UInt8](makeQuery("root.example.org")); nonRoot[11] = 1
        nonRoot += [1, 0x78, 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]
        for bad in [trailing, twoOPT, nonRoot] {
            let r = await pipeline.resolve(Data(bad))
            let rp = r.flatMap { DNSWire.parse([UInt8]($0)) }
            #expect(rp?.rcode == 1, "FORMERR expected")
        }
        #expect(up.calls == 0, "nothing malformed reaches a resolver")
        // A well-formed query still works.
        let ok = await pipeline.resolve(makeQuery("fine.example.org"))
        #expect(ok != nil && up.calls == 1)
    }
}

/// Build-30 follow-up gate 5: filter and settings are one versioned bundle; both apply or neither does.
@Suite struct PolicyBundleTests {
    func rt() -> ProxyRuntime { ProxyRuntime(store: ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("bundle-\(UUID().uuidString)")), extensionBuild: "t") }
    func blob(_ rules: String) -> Data { FilterBlob.encode(compiled(rules)) }
    func settings(enabled: Bool) -> Data { try! JSONEncoder().encode(FilterSettings.Runtime(enabled: enabled, blockMode: .nullAddress, cacheEnabled: true)) }
    func apply(_ r: ProxyRuntime, _ f: Data, _ s: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in r.applyPolicy(filter: f, runtime: s, version: v) { c.resume(returning: $0) } }
    }

    @Test func bothHalvesApplyTogether() async {
        let r = rt()
        #expect(await apply(r, blob("||a.example^\n"), settings(enabled: true), 10) == nil)
        let st = r.pipeline.stats()
        #expect(st.filteringEnabled && st.filterRules == 1)
    }
    @Test func aBadHalfAppliesNeitherHalf() async {
        let r = rt()
        #expect(await apply(r, blob("||a.example^\n"), settings(enabled: true), 10) == nil)
        let bad = await apply(r, blob("||b.example^\n||c.example^\n"), Data("{".utf8), 11)
        #expect(bad != nil)
        #expect(r.pipeline.stats().filterRules == 1, "the new filter must not be live when its settings were rejected")
        let bad2 = await apply(r, Data(repeating: 7, count: 100), settings(enabled: false), 12)
        #expect(bad2 != nil && r.pipeline.stats().filteringEnabled, "settings must not be live when their filter was rejected")
    }
    @Test func anOlderBundleNeverReplacesANewerOne() async {
        let r = rt()
        #expect(await apply(r, blob("||new.example^\n||new2.example^\n"), settings(enabled: true), 50) == nil)
        let late = await apply(r, blob("||old.example^\n"), settings(enabled: true), 49)
        #expect(late != nil && r.pipeline.stats().filterRules == 2, "a stale publish (older version) is refused")
        #expect(await apply(r, blob("||old.example^\n"), settings(enabled: true), 51) == nil)
        #expect(r.pipeline.stats().filterRules == 1)
    }
}

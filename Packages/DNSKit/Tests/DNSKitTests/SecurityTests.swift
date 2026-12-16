import DNSFilterCore
import Foundation
import Security
import Testing
@testable import DNSProxyCore

@Suite struct XPCSecurityTests {
    @Test func codeSigningRequirementsAreValidAndPinTheTeam() {
        for req in [ProxyRuntime.appRequirement, ProxyRuntime.extensionRequirement] {
            var out: SecRequirement?
            #expect(SecRequirementCreateWithString(req as CFString, [], &out) == errSecSuccess && out != nil, "\(req)")
            #expect(req.contains("anchor apple generic") && req.contains("X4MH29QNRS") && req.contains("identifier"))
        }
        #expect(ProxyRuntime.appRequirement != ProxyRuntime.extensionRequirement)
    }

    @Test func thisUnsignedTestProcessDoesNotSatisfyTheRequirements() throws {
        // An unsigned (or differently signed) client must fail the same requirement the listener enforces.
        var me: SecCode?
        #expect(SecCodeCopySelf([], &me) == errSecSuccess)
        for req in [ProxyRuntime.appRequirement, ProxyRuntime.extensionRequirement] {
            var r: SecRequirement?
            SecRequirementCreateWithString(req as CFString, [], &r)
            #expect(SecCodeCheckValidity(me!, [], r) != errSecSuccess)
        }
    }

    func store() -> ProxyStore { ProxyStore(directory: FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-\(UUID().uuidString)")) }

    @Test func hostileControlMessagesAreRejectedAndChangeNothing() async throws {
        let rt = ProxyRuntime(store: store())
        let good = FilterBlob.encode(compiled("||ads.example^\n"))
        await withCheckedContinuation { c in rt.applyFilter(good) { #expect($0 == nil); c.resume() } }
        let before = rt.pipeline.stats().filterRules
        var hostile: [Data] = [Data(), Data(repeating: 0, count: 100), Data(repeating: 0xFF, count: 1 << 20), good.dropLast(1), Data(good.prefix(20))]
        var flipped = good; flipped[flipped.count / 2] ^= 1; hostile.append(flipped)
        for blob in hostile {
            await withCheckedContinuation { c in rt.applyFilter(blob) { #expect($0 != nil); c.resume() } }
        }
        #expect(rt.pipeline.stats().filterRules == before)
        for json in [Data(), Data("{".utf8), Data(repeating: 0x41, count: 5000), Data("[1,2]".utf8)] {
            await withCheckedContinuation { c in rt.applyRuntime(json) { #expect($0 != nil); c.resume() } }
        }
    }

    @Test func filterSwapsWhileQueriesAreRunningStayConsistent() async {
        let p = DNSFilterPipeline(upstream: MockUpstream { makeResponse(for: $0) }, upstreamName: "m", maxInFlight: 64, maxQueued: 8192)   // the default queue sheds load past 576 in flight
        p.setRuntime(.init(enabled: true, blockMode: .nxdomain, cacheEnabled: false))
        let a = compiled("||one.example^\n"), b = compiled("||two.example^\n")
        p.setFilter(a)
        await withTaskGroup(of: Void.self) { g in
            g.addTask { for i in 0..<400 { p.setFilter(i % 2 == 0 ? b : a); await Task.yield() } }
            for i in 0..<1500 {
                g.addTask {
                    // Names that no filter version blocks must always resolve; names in the filter must never crash or hang.
                    let r = await p.resolve(makeQuery("free\(i).example", id: UInt16(i)))
                    #expect(r.flatMap { DNSWire.parse([UInt8]($0)) }?.rcode == 0)
                    _ = await p.resolve(makeQuery(i % 2 == 0 ? "one.example" : "two.example", id: UInt16(i)))
                }
            }
        }
        p.setFilter(a)
        let r = await p.resolve(makeQuery("one.example"))
        #expect(DNSWire.parse([UInt8](r!))?.rcode == 3)
    }

    @Test func largeFilterLoadsWithinBoundsAndPersistsCanonically() throws {
        var lines = ""
        for i in 0..<200_000 { lines += "||host\(i).tracker\(i % 977).example^\n" }
        let f = compiled(lines)
        let blob = FilterBlob.encode(f)
        #expect(blob.count < 12_000_000)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("dnsproxy-\(UUID().uuidString)")
        let s = ProxyStore(directory: dir)
        try s.saveFilter(blob)
        let back = try #require(s.loadFilter())
        #expect(back == f && back.ruleCount == f.ruleCount)
        #expect(back.verdict(name: Array("a.host1234.tracker\(1234 % 977).example".utf8), qtype: 1) == .blocked)
        #expect(back.verdict(name: Array("host1234.tracker0.example".utf8), qtype: 1) == .none)
    }
}

@Suite struct StatsAccountingTests {
    /// Every counted query must land in exactly one outcome, whatever path it took.
    @Test func totalAlwaysEqualsTheSumOfOutcomes() async {
        let flaky = MockUpstream { q in
            let p = DNSWire.parse([UInt8](q))!
            switch String(decoding: p.qname.prefix(4), as: UTF8.self) {
            case "fail": return nil                                  // upstream error
            case "forg": var r = [UInt8](makeResponse(for: q)); r[0] ^= 0xFF; return Data(r)   // forged id
            case "cnam": return makeResponse(for: q, cnames: ["tracker.example"])
            default: return makeResponse(for: q)
            }
        }
        let p = DNSFilterPipeline(upstream: flaky, upstreamName: "m", maxInFlight: 64, maxQueued: 8192)
        p.setFilter(compiled("||ads.example^\n||tracker.example^\n||rw.example^$dnsrewrite=1.2.3.4\n"))
        p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        let names = ["ads.example", "fine.example", "fail1.example", "forg1.example", "cnam1.example", "rw.example",
                     "_dns.resolver.arpa", "use-application-dns.net", "x.ads.example", "fine.example"]
        await withTaskGroup(of: Void.self) { g in
            for i in 0..<600 { g.addTask { _ = await p.resolve(makeQuery(names[i % names.count], type: i % 7 == 0 ? 28 : 1, id: UInt16(i))) } }
        }
        // non-query opcode and a response packet must not unbalance anything
        var status = [UInt8](makeQuery("fine.example")); status[2] = 0x10        // opcode 2 (STATUS)
        _ = await p.resolve(Data(status))
        _ = await p.resolve(Data([1, 2, 3]))                                       // malformed: not counted
        let s = p.stats()
        #expect(s.total == 601)
        #expect(s.total == s.accounted, "total \(s.total) vs allowed \(s.allowed) blocked \(s.blocked) local \(s.rewritten) failed \(s.failed)")
        #expect(s.cached <= s.allowed && s.blocked > 0 && s.rewritten > 0 && s.failed > 0 && s.allowed > 0)
    }

    @Test func noUpstreamAndOverloadAreCountedAsFailed() async {
        let p = DNSFilterPipeline(upstream: nil)
        _ = await p.resolve(makeQuery("a.example"))
        let slow = MockUpstream { makeResponse(for: $0) }
        let q = DNSFilterPipeline(upstream: slow, upstreamName: "m", maxInFlight: 1, maxQueued: 0)
        await withTaskGroup(of: Void.self) { g in for i in 0..<50 { g.addTask { _ = await q.resolve(makeQuery("o\(i).example", id: UInt16(i))) } } }
        for s in [p.stats(), q.stats()] { #expect(s.total == s.accounted) }
        #expect(p.stats().failed == 1)
    }

    @Test func resetKeepsConfigurationFieldsAndZeroesCounters() async {
        let p = DNSFilterPipeline(upstream: MockUpstream { makeResponse(for: $0) }, upstreamName: "up")
        p.setFilter(compiled("||a.example^\n")); p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        _ = await p.resolve(makeQuery("a.example")); _ = await p.resolve(makeQuery("b.example"))
        p.resetStats()
        let s = p.stats()
        #expect(s.total == 0 && s.accounted == 0 && s.filterRules == 1 && s.filteringEnabled && s.upstream == "up")
    }
}

@Suite struct StatsScopeTests {
    @Test func countingStartsWhenFilteringIsSwitchedOn() async {
        let p = DNSFilterPipeline(upstream: MockUpstream { makeResponse(for: $0) }, upstreamName: "up")
        p.setFilter(compiled("||a.example^\n"))
        p.setRuntime(.init(enabled: false, blockMode: .nullAddress, cacheEnabled: true))
        _ = await p.resolve(makeQuery("x.example"))
        #expect(p.stats().total == 1)                       // still counted while off (internal only)
        p.setRuntime(.init(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        #expect(p.stats().total == 0)                       // fresh start when filtering turns on
        _ = await p.resolve(makeQuery("a.example")); _ = await p.resolve(makeQuery("b.example"))
        p.setRuntime(.init(enabled: true, blockMode: .nxdomain, cacheEnabled: true))   // same enabled state: no reset
        let s = p.stats()
        #expect(s.total == 2 && s.blocked == 1 && s.allowed == 1 && s.total == s.accounted)
    }
}

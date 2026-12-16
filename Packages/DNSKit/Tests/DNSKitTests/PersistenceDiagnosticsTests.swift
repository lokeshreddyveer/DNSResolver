import Testing
import Foundation
import DNSCore
@testable import Persistence
@testable import DNSDiagnostics

private func freshDefaults() -> UserDefaults {
    let name = "dnsresolver.tests.\(UUID().uuidString)"
    let d = UserDefaults(suiteName: name)!
    d.removePersistentDomain(forName: name)
    return d
}

@Suite struct PersistenceTests {
    @Test func profileRoundTripAndLegacyMigration() throws {
        let d = freshDefaults()
        let store = ProfileStore(defaults: d)
        #expect(store.load().isEmpty)
        let p = DNSProfile(name: "Home", endpoint: .doh("https://dns.google/dns-query"))
        store.save([p])
        #expect(ProfileStore(defaults: d).load() == [p])

        let d2 = freshDefaults()
        d2.set(try JSONEncoder().encode([p]), forKey: "profiles.custom")   // v0 bare array
        #expect(ProfileStore(defaults: d2).load() == [p])
        #expect(String(decoding: d2.data(forKey: "profiles.custom") ?? Data(), as: UTF8.self).contains("\"version\""))   // rewritten in the versioned format
    }

    @Test func appliedRecordRoundTrip() {
        let s = UserDefaultsAppliedStateStore(defaults: freshDefaults())
        #expect(s.load() == nil)
        let r = AppliedRecord(profileID: "x", endpoint: .dot("dns.test.example", bootstrap: ["1.1.1.1"]))
        s.save(r)
        #expect(s.load() == r)
        s.save(nil)
        #expect(s.load() == nil)
    }

    @Test func exportImportRoundTripAssignsFreshIDs() throws {
        let p = DNSProfile(id: "orig", name: "Work", providerID: "evil", endpoint: .dot("DNS.Google", bootstrap: ["8.8.8.8"]))
        let data = try ProfileArchive.export([p])
        let back = try ProfileArchive.importProfiles(from: data)
        #expect(back.count == 1)
        #expect(back[0].id != "orig")
        #expect(back[0].providerID == nil)
        #expect(back[0].endpoint.dotHostname == "dns.google")
    }

    @Test func importRejectsHostileInput() throws {
        #expect(throws: ProfileArchiveError.tooLarge) { try ProfileArchive.importProfiles(from: Data(count: ProfileArchive.maxBytes + 1)) }
        #expect(throws: ProfileArchiveError.malformed) { try ProfileArchive.importProfiles(from: Data("nope".utf8)) }
        #expect(throws: ProfileArchiveError.unsupportedVersion(9)) { try ProfileArchive.importProfiles(from: Data(#"{"version":9,"profiles":[]}"#.utf8)) }
        let bad = #"{"version":1,"profiles":[{"id":"1","name":"x","endpoint":{"transport":"https","addresses":[],"dohURL":"http://x.com/a"}}]}"#
        #expect(throws: ProfileArchiveError.self) { try ProfileArchive.importProfiles(from: Data(bad.utf8)) }
    }

    @Test func selectionRoundTrip() {
        let s = SelectionStore(defaults: freshDefaults())
        #expect(s.load() == SelectionState())
        var x = SelectionState(); x.providerID = "quad9"; x.transport = .tls
        s.save(x)
        #expect(s.load() == x)
    }
}

@Suite struct DiagnosticsTests {
    @Test func queryEncodesQuestion() {
        let q = ProbeWire.makeQuery(name: "example.com", id: 0xABCD)
        #expect([UInt8](q.prefix(4)) == [0xAB, 0xCD, 0x01, 0x00])
        #expect([UInt8](q[4..<6]) == [0, 1])
        #expect(q.last == 1)                       // class IN
        #expect([UInt8](q[12..<20]) == [7, 101, 120, 97, 109, 112, 108, 101]) // 7"example"
        #expect(ProbeWire.queryID(q) == 0xABCD)
    }

    @Test func responseValidation() throws {
        let q = ProbeWire.makeQuery(name: "example.com", id: 0xABCD)
        var r = [UInt8](q); r[2] = 0x81; r[3] = 0x80; r[7] = 1
        r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 1, 2, 3, 4]
        try ProbeWire.validateResponse(Data(r), query: q)
        var other = r; other[1] = 0x01
        #expect(throws: ProbeWire.ResponseError.idMismatch) { try ProbeWire.validateResponse(Data(other), query: q) }
        #expect(throws: ProbeWire.ResponseError.truncated) { try ProbeWire.validateResponse(Data([1, 2]), query: q) }
        var nx = [UInt8](q); nx[2] = 0x81; nx[3] = 0x83   // NXDOMAIN is acceptable
        try ProbeWire.validateResponse(Data(nx), query: q)
        var sf = nx; sf[3] = 0x82
        #expect(throws: ProbeWire.ResponseError.serverFailure(rcode: 2)) { try ProbeWire.validateResponse(Data(sf), query: q) }
        var notResp = nx; notResp[2] = 0x01
        #expect(throws: ProbeWire.ResponseError.notAResponse) { try ProbeWire.validateResponse(Data(notResp), query: q) }
        var absent = [UInt8](q); absent[2] = 0x81; absent[3] = 0x80; absent[7] = 1       // declares an answer that is not there
        #expect(throws: ProbeWire.ResponseError.malformed) { try ProbeWire.validateResponse(Data(absent), query: q) }
    }

    @Test func statistics() {
        #expect(Stats.median([]) == nil)
        #expect(Stats.median([3, 1, 2]) == 2)
        #expect(Stats.median([1, 2, 3, 4]) == 2.5)
        #expect(Stats.percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95) == 10)
        #expect(Stats.percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 50) == 5)
        #expect(Stats.percentile([7], 95) == 7)
    }

    @Test func probeWithoutTargetFailsFast() async {
        let probe = ResolverProbe(timeout: .milliseconds(200))
        await #expect(throws: ProbeError.noTarget) { _ = try await probe.measure(ResolverEndpoint(transport: .tls)) }
    }

    @Test func benchmarkIsBoundedAndOrdered() async {
        let cands = (0..<5).map { BenchmarkCandidate(id: "c\($0)", name: "C\($0)", endpoint: ResolverEndpoint(transport: .https)) }
        let r = await ResolverBenchmark.run(candidates: cands, warmSamples: 1, maxConcurrent: 2, probe: ResolverProbe(timeout: .milliseconds(100)))
        #expect(r.map(\.id) == cands.map(\.id))
        #expect(r.allSatisfy { $0.successRate == 0 && $0.coldMs == nil })
    }
}

@Suite struct SelectionMigrationTests {
    @Test func selectionSavedBeforeModesStillDecodes() throws {
        let old = #"{"providerID":"quad9","variantID":"recommended","transport":"https","nextDNSID":"","customProfileID":null}"#
        let s = try JSONDecoder().decode(SelectionState.self, from: Data(old.utf8))
        #expect(s.providerID == "quad9")
        #expect(s.mode == .encrypted)  // default; the app repairs it from the catalog at launch
    }

    @Test func modeRoundTrips() throws {
        let s = SelectionState(providerID: "adguard", variantID: "family", transport: .tls, mode: .filtering)
        let back = try JSONDecoder().decode(SelectionState.self, from: JSONEncoder().encode(s))
        #expect(back == s)
    }
}

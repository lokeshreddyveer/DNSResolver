import DNSFilterCore
import Foundation
import Testing

/// Real network: only with DNS_NET_TESTS=1. Downloads every built-in list and checks it parses.
@Suite(.enabled(if: ProcessInfo.processInfo.environment["DNS_NET_TESTS"] == "1")) struct RealListsTests {
    @Test func everyBuiltInListParsesAndBlocksKnownTrackers() async throws {
        var all: [FilterRule] = []
        for s in FilterCatalog.all {
            let (data, resp) = try await URLSession.shared.data(from: URL(string: s.url)!)
            #expect((resp as? HTTPURLResponse)?.statusCode == 200, "\(s.id)")
            var rep = ParseReport()
            let before = all.count
            RuleParser.parse(String(decoding: data, as: UTF8.self), into: &all, report: &rep)
            print("REALLIST \(s.id): rules=\(rep.rules) unsupported=\(rep.unsupported) bytes=\(data.count)")
            #expect(all.count > before, "\(s.id) produced no rules")
        }
        let f = FilterCompiler.compile(all).0
        print("REALLIST combined rules=\(f.ruleCount) blob=\(FilterBlob.encode(f).count / 1024)KB")
        for n in ["doubleclick.net", "googleadservices.com", "ads.example.doubleclick.net"] {
            print("REALLIST \(n): \(f.verdict(name: Array(n.utf8), qtype: 1))")
        }
        #expect(f.verdict(name: Array("doubleclick.net".utf8), qtype: 1) == .blocked)
        #expect(f.verdict(name: Array("www.apple.com".utf8), qtype: 1) != .blocked)
    }
}

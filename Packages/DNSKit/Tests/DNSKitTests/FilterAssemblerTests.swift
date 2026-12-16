import Foundation
import Testing
@testable import DNSFilterCore

/// Audit R13: a bounded, all-or-nothing filter build.
@Suite struct FilterAssemblerTests {
    func src(_ id: String) -> FilterListSource { .init(id: id, name: id, url: "https://l.example/\(id)", category: nil) }
    func list(_ n: Int, prefix: String) -> String { (0..<n).map { "||\(prefix)\($0).example^" }.joined(separator: "\n") }

    @Test func aHealthyBuildIsCompleteAndCountsPerList() {
        let r = FilterAssembler.assemble([.init(source: src("a"), text: list(100, prefix: "a"), cacheFileExists: true),
                                          .init(source: src("b"), text: list(50, prefix: "b"), cacheFileExists: true)], userRules: "||mine.example^")
        #expect(r.isComplete && r.rulesPerList["a"] == 100 && r.rulesPerList["b"] == 50)
        #expect(r.filter.verdict(name: Array("a5.example".utf8), qtype: 1) == .blocked)
        #expect(r.filter.verdict(name: Array("mine.example".utf8), qtype: 1) == .blocked)
    }

    @Test func aDamagedCachedListMakesTheBuildIncomplete() {
        let r = FilterAssembler.assemble([.init(source: src("a"), text: list(10, prefix: "a"), cacheFileExists: true),
                                          .init(source: src("b"), text: nil, cacheFileExists: true)], userRules: "")
        #expect(!r.isComplete && r.damaged == ["b"])
    }

    @Test func aListThatWasNeverDownloadedIsNotDamage() {
        let r = FilterAssembler.assemble([.init(source: src("a"), text: list(10, prefix: "a"), cacheFileExists: true),
                                          .init(source: src("b"), text: nil, cacheFileExists: false)], userRules: "")
        #expect(r.isComplete && r.damaged.isEmpty)
    }

    @Test func theTotalIsBoundedAcrossLists() {
        let big = list(FilterAssembler.maxTotalRules / 2 + 10, prefix: "x")
        let r = FilterAssembler.assemble([.init(source: src("a"), text: big, cacheFileExists: true),
                                          .init(source: src("b"), text: big.replacingOccurrences(of: "x", with: "y"), cacheFileExists: true)], userRules: "")
        #expect(r.overLimit && !r.isComplete)
        #expect(r.filter.ruleCount <= FilterAssembler.maxTotalRules)
    }

    @Test func oversizeUserRulesAreRefused() {
        let r = FilterAssembler.assemble([], userRules: String(repeating: "||a.example^\n", count: FilterAssembler.maxUserRuleBytes / 12 + 10))
        #expect(r.overLimit && !r.isComplete)
    }

    @Test func aLargeRealisticBundleCompilesWithinBounds() {
        let started = ContinuousClock.now
        let r = FilterAssembler.assemble([.init(source: src("big"), text: list(417_000, prefix: "t"), cacheFileExists: true)], userRules: "")
        #expect(r.isComplete && r.filter.ruleCount >= 417_000)
        #expect(ContinuousClock.now - started < .seconds(60))
    }

    @Test func aListThatWasInTheLastGoodFilterButIsNowGoneIsDamageNotAbsence() {
        // The owner had "b" protecting them; its cached copy vanished. A smaller filter must not silently replace the working one.
        let r = FilterAssembler.assemble([.init(source: src("a"), text: list(10, prefix: "a"), cacheFileExists: true),
                                          .init(source: src("b"), text: nil, cacheFileExists: false, lastGoodRules: 500)], userRules: "")
        #expect(!r.isComplete && r.damaged == ["b"])
    }

    @Test func aListThatNowParsesToNothingAfterHavingRulesIsDamage() {
        let r = FilterAssembler.assemble([.init(source: src("b"), text: "<html>maintenance page</html>\n# nothing here\n", cacheFileExists: true, lastGoodRules: 500)], userRules: "")
        #expect(r.rulesPerList["b"] == 0)
        #expect(!r.isComplete && r.damaged == ["b"], "an empty parse is not a valid update of a list that had 500 rules")
        // A list that never had rules (a brand-new empty one) is simply empty.
        let fresh = FilterAssembler.assemble([.init(source: src("c"), text: "# empty\n", cacheFileExists: true, lastGoodRules: 0)], userRules: "")
        #expect(fresh.isComplete)
    }

    @Test func theBytesParsedAreBoundedBeforeAnyRuleIsAllocated() {
        let chunk = String(repeating: "x", count: 1024)
        // text whose size alone exceeds the aggregate limit is refused without being parsed
        let huge = [FilterAssembler.Input](repeating: .init(source: src("h"), text: nil, cacheFileExists: true, textBytes: FilterAssembler.maxTotalBytes / 2 + 1), count: 2)
        let r = FilterAssembler.assemble(huge, userRules: "")
        #expect(r.overLimit && !r.isComplete)
        _ = chunk
    }
}

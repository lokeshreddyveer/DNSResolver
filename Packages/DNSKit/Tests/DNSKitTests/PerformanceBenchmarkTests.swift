import Darwin
import Foundation
import Testing
import DNSFilterCore
@testable import DNSProxyCore

/// B34-05 and performance evidence: compile time, resident memory and lookup speed for realistic large lists, plus pipeline latency.
/// Opt-in only (`DNS_BENCH_LISTS=<directory of cached .txt lists>`): it reads the lists read-only and never writes anywhere, so a
/// normal test run never depends on the owner's data. Results are printed as "BENCH>>>" lines for the verification ledger.
@Suite(.serialized) struct PerformanceBenchmarkTests {
    static func residentMB() -> Double {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count) } }
        return kr == KERN_SUCCESS ? Double(info.resident_size) / 1_048_576 : -1
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_LISTS"] != nil))
    func largeListsCompileWithinBoundsAndMatchFast() async throws {
        let dir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["DNS_BENCH_LISTS"]!)
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.fileSizeKey]).filter { $0.pathExtension == "txt" }.sorted { $0.lastPathComponent < $1.lastPathComponent }
        let bytes = try files.reduce(0) { $0 + (try $1.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0) }
        let rss0 = Self.residentMB()
        let t0 = ContinuousClock.now
        var rules: [FilterRule] = []; var report = ParseReport()
        for f in files { RuleParser.parse(try String(contentsOf: f, encoding: .utf8), into: &rules, report: &report) }
        let tParse = ContinuousClock.now - t0
        let rssParsed = Self.residentMB()
        let t1 = ContinuousClock.now
        let (filter, _) = FilterCompiler.compile(rules)
        let tCompile = ContinuousClock.now - t1
        let rssCompiled = Self.residentMB()
        let blob = FilterBlob.encode(filter)
        rules = []
        let rssAfterRelease = Self.residentMB()
        print("BENCH>>> lists \(files.count) input \(bytes / 1_048_576) MiB, rules parsed \(report.rules), unsupported \(report.unsupported), compiled \(filter.ruleCount), blob \(blob.count / 1_048_576) MiB")
        print("BENCH>>> parse \(tParse), compile \(tCompile); RSS MB start \(Int(rss0)) parsed \(Int(rssParsed)) compiled \(Int(rssCompiled)) after-release \(Int(rssAfterRelease))")

        // Lookup speed: a mix of listed names, their subdomains and unlisted names.
        let sample = (0..<2000).map { i in Array("n\(i).bench.example".utf8) } + (0..<2000).map { i in Array("x\(i).doubleclick.net".utf8) }
        let n = 1_000_000
        let t2 = ContinuousClock.now
        var blocked = 0
        for i in 0..<n { if case .blocked = filter.verdict(name: sample[i % sample.count], qtype: 1) { blocked += 1 } }
        let tLookup = ContinuousClock.now - t2
        let ns = Double(tLookup.components.attoseconds) / 1e9 / Double(n) + Double(tLookup.components.seconds) * 1e9 / Double(n)
        print("BENCH>>> \(n) lookups in \(tLookup) (\(String(format: "%.0f", ns)) ns each), blocked \(blocked)")

        // Pipeline latency for a locally blocked name (no network): the work the proxy adds per query.
        let p = DNSFilterPipeline(upstream: nil)
        p.setFilter(filter)
        p.setRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: false))
        var lat: [Duration] = []
        for i in 0..<20_000 {
            let s = ContinuousClock.now
            _ = await p.resolve(makeQuery("a\(i).doubleclick.net"))
            lat.append(ContinuousClock.now - s)
        }
        lat.sort()
        print("BENCH>>> pipeline blocked-answer latency p50 \(lat[lat.count / 2]) p99 \(lat[lat.count * 99 / 100]) max \(lat.last!)")
        #expect(filter.ruleCount > 0)
        #expect(rssCompiled - rss0 < 600, "memory growth while compiling realistic lists stays bounded (measured, not a ceiling)")
    }
}

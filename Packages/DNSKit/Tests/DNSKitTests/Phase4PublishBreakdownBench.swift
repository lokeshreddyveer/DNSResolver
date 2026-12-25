import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C_PUBLISH"] == "1")) struct Phase4PublishBreakdownBench {
    @Test func largestRoutingSteps() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p4c-pubx-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: true)
        r.routing = Phase4BatchCBenchmarkTests.policy(routes: 256, targets: 8, exceptions: 64, clock: .now())
        func ms(_ body: () throws -> Void) rethrows -> Double { let t = clock_gettime_nsec_np(CLOCK_UPTIME_RAW); try body(); return Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t) / 1e6 }
        var steps: [String: [Double]] = [:]
        let store = ProxyStore(directory: dir)
        for v in 1...11 {
            var json = Data(); var decoded: FilterSettings.Runtime?
            steps["encode", default: []].append(try ms { json = try JSONEncoder().encode(r) })
            steps["decode", default: []].append(try ms { decoded = try JSONDecoder().decode(FilterSettings.Runtime.self, from: json) })
            steps["validate", default: []].append(ms { _ = RouteValidator.issue(decoded!.routing!) })
            steps["compile", default: []].append(ms { _ = RouteCompiler.compile(decoded!.routing!, previous: .empty, make: { _ in CountingUpstream(1) }) })
            steps["save", default: []].append(try ms { try store.savePolicy(filter: Data(), runtime: json, version: UInt64(v)) })
            let first = RouteCompiler.compile(decoded!.routing!, previous: .empty, make: { _ in CountingUpstream(1) })
            steps["compile-against-in-force", default: []].append(ms { _ = RouteCompiler.compile(decoded!.routing!, previous: first.routes, make: { _ in CountingUpstream(1) }) })
            let c = Phase4BatchCBenchmarkTests.config(1)
            steps["identity-x1000", default: []].append(ms { for _ in 0..<1000 { _ = c.identity } })
            if v == 1 { print("P4CP json_bytes=\(json.count)") }
        }
        for (k, t) in steps.sorted(by: { $0.key < $1.key }) { let s = t.dropFirst().sorted(); print(String(format: "P4CP step %@ median_ms=%.3f max_ms=%.3f", k, s[s.count / 2], s.last!)) }
    }
}

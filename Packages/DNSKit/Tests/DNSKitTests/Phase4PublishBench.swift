import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Phase 4 Batch C: how long one settings commit takes (encode, validate, compile, save, swap), in Build 66 and now, identical
/// settings with no routes. Opt-in: DNS_BENCH_P4C_PUBLISH=1. Temporary store; nothing of the owner's is touched.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C_PUBLISH"] == "1")) struct Phase4PublishBench {
    @Test func settingsCommit() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p4c-pub-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        var times: [Double] = []
        for v in 1...21 {
            let r = FilterSettings.Runtime(enabled: true, blockMode: v % 2 == 0 ? .refused : .nxdomain, cacheEnabled: true)
            let json = try JSONEncoder().encode(r)
            let t0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
            let out = await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: UInt64(v)) { c.resume(returning: $0) } }
            times.append(Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t0) / 1e6)
            #expect(out == nil)
        }
        times.removeFirst(); times.sort()
        print(String(format: "P4CP settings-only-no-routes median_ms=%.2f min_ms=%.2f max_ms=%.2f", times[times.count / 2], times[0], times.last!))
    }
}

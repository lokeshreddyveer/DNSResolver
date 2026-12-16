import Darwin
@testable import DNSProxyCore
import DNSFilterCore
import Foundation
import Testing

/// A45-03 evidence: what one policy commit costs inside the extension (validate, persist, swap), for a full filter and for a
/// settings-only change. Opt-in (`DNS_BENCH_COMMIT=1`). Synthetic rules in a temporary directory only; never the owner's data.
@Suite struct PolicyCommitBenchmarkTests {
    static func cpuMs() -> Double {
        var u = rusage(); getrusage(RUSAGE_SELF, &u)
        return Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000 + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1000
    }
    static func writtenKB() -> UInt64 {
        var ri = rusage_info_v4()
        let ok = withUnsafeMutablePointer(to: &ri) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0) } }
        return ok == 0 ? ri.ri_diskio_byteswritten / 1024 : 0
    }
    static func apply(_ rt: ProxyRuntime, _ blob: Data, _ json: Data, _ v: UInt64) async -> String? {
        await withCheckedContinuation { c in rt.applyPolicy(filter: blob, runtime: json, version: v) { c.resume(returning: $0) } }
    }
    static func settings(_ rt: ProxyRuntime, _ json: Data) async -> String? {
        await withCheckedContinuation { c in rt.applyRuntime(json) { c.resume(returning: $0) } }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_COMMIT"] != nil))
    func commitCost() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("commit-bench-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var text = ""; text.reserveCapacity(192_000 * 32)
        for k in 0..<192_000 { text += "||d\(k).commit-bench.example^\n" }
        let src = FilterListSource(id: "commit", name: "Commit", url: "https://lists.example/commit.txt", category: nil)
        let r = FilterAssembler.assemble([.init(source: src, text: text, cacheFileExists: true, textBytes: text.utf8.count)], userRules: "")
        let blob = FilterBlob.encode(r.filter)
        let on = try JSONEncoder().encode(FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        let off = try JSONEncoder().encode(FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true))
        let rt = ProxyRuntime(store: ProxyStore(directory: dir))
        var version: UInt64 = 0
        #expect(await Self.apply(rt, blob, on, { version += 1; return version }()) == nil)      // warm-up, not measured

        var full: [Duration] = [], settingsOnly: [Duration] = []
        let c0 = Self.cpuMs(), w0 = Self.writtenKB()
        for _ in 0..<5 {
            version += 1
            let t0 = ContinuousClock.now
            #expect(await Self.apply(rt, blob, on, version) == nil)
            full.append(ContinuousClock.now - t0)
        }
        let c1 = Self.cpuMs(), w1 = Self.writtenKB()
        for i in 0..<5 {
            let t0 = ContinuousClock.now
            #expect(await Self.settings(rt, i % 2 == 0 ? off : on) == nil)
            settingsOnly.append(ContinuousClock.now - t0)
        }
        let c2 = Self.cpuMs(), w2 = Self.writtenKB()
        func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15 }
        func summary(_ xs: [Duration]) -> String {
            let v = xs.map(ms).sorted()
            return String(format: "min %.1f ms median %.1f ms max %.1f ms", v.first!, v[v.count / 2], v.last!)
        }
        var u = rusage(); getrusage(RUSAGE_SELF, &u)
        print(String(format: "BENCH>>> commit full (%d rules, blob %d bytes): %@; CPU %.0f ms per commit; written %llu KB per commit",
                     r.filter.ruleCount, blob.count, summary(full), (c1 - c0) / 5, (w1 - w0) / 5))
        print(String(format: "BENCH>>> commit settings-only: %@; CPU %.0f ms per commit; written %llu KB per commit; peak RSS %.0f MB",
                     summary(settingsOnly), (c2 - c1) / 5, (w2 - w1) / 5, Double(u.ru_maxrss) / 1_048_576))
    }
}

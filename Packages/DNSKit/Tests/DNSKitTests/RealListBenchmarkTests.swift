import Darwin
import DNSFilterCore
import Foundation
import Testing

/// Phase 2, batch C evidence: compile, load and lookup costs on real public lists (copies saved in a scratch directory, never the
/// owner's settings or saved lists). Uses only API that Build 61 also has, so the same file measures both builds. Opt-in:
///   DNS_BENCH_REAL=compile|load|lookup  DNS_BENCH_REAL_DIR=<dir with <name>.txt lists and names.txt>
///   DNS_BENCH_REAL_LISTS=a,b,c  DNS_BENCH_REAL_TAG=<name for the compiled policy file>
/// `compile` writes `<tag>.policy` (the bytes sent to the extension); `load` and `lookup` read it, as the extension does. Run each
/// mode in its own process so the memory figures belong to that mode alone.
@Suite struct RealListBenchmarkTests {
    static let env = ProcessInfo.processInfo.environment
    static let mode = env["DNS_BENCH_REAL"]

    static func cpuMs() -> Double {
        var u = rusage(); getrusage(RUSAGE_SELF, &u)
        return Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000 + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1000
    }
    static func peakMB() -> Double { var u = rusage(); getrusage(RUSAGE_SELF, &u); return Double(u.ru_maxrss) / 1_048_576 }
    /// The memory the system charges this process for now (what Activity Monitor shows as Memory).
    static func footprintMB() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) } }
        return kr == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : -1
    }

    @Test(.enabled(if: mode != nil && env["DNS_BENCH_REAL_DIR"] != nil && env["DNS_BENCH_REAL_TAG"] != nil))
    func realLists() throws {
        let dir = URL(fileURLWithPath: Self.env["DNS_BENCH_REAL_DIR"]!), tag = Self.env["DNS_BENCH_REAL_TAG"]!
        let policy = dir.appendingPathComponent("\(tag).policy")
        switch Self.mode {
        case "compile":
            let names = (Self.env["DNS_BENCH_REAL_LISTS"] ?? "").split(separator: ",").map(String.init)
            let c0 = Self.cpuMs(), t0 = ContinuousClock.now
            var inputs: [FilterAssembler.Input] = []
            for n in names {
                guard case .data(let d) = BoundedFile.readOutcome(dir.appendingPathComponent("\(n).txt"), limit: ListFetcher.sizeLimit) else { Issue.record("unreadable \(n)"); return }
                let s = FilterListSource(id: n, name: n, url: "https://lists.example/\(n).txt", category: nil)
                inputs.append(.init(source: s, text: FilterTextDecoder.decode(d), cacheFileExists: true, textBytes: d.count))
            }
            let r = FilterAssembler.assemble(inputs, userRules: "")
            let blob = FilterBlob.encode(r.filter)
            let t = ContinuousClock.now - t0, cpu = Self.cpuMs() - c0
            try blob.write(to: policy)
            let parsed = r.rulesPerList.values.reduce(0, +)
            print(String(format: "BENCH>>> real compile %@: %d rules parsed, %d in policy; %@; CPU %.0f ms; peak RSS %.0f MB; policy bytes %d",
                         tag, parsed, r.filter.ruleCount, "\(t)", cpu, Self.peakMB(), blob.count))
        case "load":
            let d = try Data(contentsOf: policy)
            let f0 = Self.footprintMB(), c0 = Self.cpuMs(), t0 = ContinuousClock.now
            let f = try FilterBlob.decode(d)
            let t = ContinuousClock.now - t0, cpu = Self.cpuMs() - c0, held = Self.footprintMB() - f0
            print(String(format: "BENCH>>> real load %@: %d rules; %@; CPU %.0f ms; memory held by the policy %.1f MB; peak RSS %.0f MB",
                         tag, f.ruleCount, "\(t)", cpu, held, Self.peakMB()))
            withExtendedLifetime(f) {}
        case "lookup":
            let f = try FilterBlob.decode(try Data(contentsOf: policy))
            let text = try String(contentsOf: dir.appendingPathComponent("names.txt"), encoding: .utf8)
            let names = text.split(separator: "\n").map { Array($0.utf8) }
            var blocked = 0
            for n in names.prefix(10_000) where f.verdict(name: n, qtype: 1) == .blocked { blocked += 1 }     // warm-up
            var passes: [Double] = []
            for _ in 0..<5 {
                blocked = 0
                let t0 = ContinuousClock.now
                for n in names where f.verdict(name: n, qtype: 1) == .blocked { blocked += 1 }
                let d = ContinuousClock.now - t0
                passes.append(Double(d.components.seconds) * 1e9 + Double(d.components.attoseconds) / 1e9)
            }
            passes.sort()
            print(String(format: "BENCH>>> real lookup %@: %d names, %d blocked; median %.0f ns per lookup (best %.0f, worst %.0f)",
                         tag, names.count, blocked, passes[2] / Double(names.count), passes[0] / Double(names.count), passes[4] / Double(names.count)))
        default: Issue.record("unknown mode")
        }
    }
}

import Darwin
import DNSFilterCore
import Foundation
import Testing

/// R4 evidence: what an update costs when the effective policy is unchanged (fingerprint and decision only) and when it changed
/// (read, decode, compile, encode: the bytes that would cross XPC). Opt-in: `DNS_BENCH_POLICY=generate|changed|unchanged` with
/// `DNS_BENCH_POLICY_DIR=<empty scratch directory>`. Synthetic lists only (768k rules in 8 files), never the owner's. Run each
/// mode in its own process so the peak resident size belongs to that mode alone.
@Suite struct PolicyRebuildBenchmarkTests {
    static let mode = ProcessInfo.processInfo.environment["DNS_BENCH_POLICY"]
    static let lists = (0..<8).map { FilterListSource(id: "bench\($0)", name: "Bench \($0)", url: "https://lists.example/bench\($0).txt", category: nil) }

    struct IO { var cpuMs: Double; var readBytes: UInt64; var writtenBytes: UInt64; var maxRSSMB: Double }
    static func sample() -> IO {
        var u = rusage(); getrusage(RUSAGE_SELF, &u)
        var ri = rusage_info_v4()
        let ok = withUnsafeMutablePointer(to: &ri) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0) } }
        return IO(cpuMs: Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000 + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1000,
                  readBytes: ok == 0 ? ri.ri_diskio_bytesread : 0, writtenBytes: ok == 0 ? ri.ri_diskio_byteswritten : 0,
                  maxRSSMB: Double(u.ru_maxrss) / 1_048_576)
    }

    @Test(.enabled(if: mode != nil && ProcessInfo.processInfo.environment["DNS_BENCH_POLICY_DIR"] != nil))
    func policyUpdate() async throws {
        let dir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["DNS_BENCH_POLICY_DIR"]!)
        switch Self.mode {
        case "generate":
            for (i, s) in Self.lists.enumerated() {
                var text = "! synthetic benchmark list \(i)\n"
                text.reserveCapacity(96_000 * 32)
                for k in 0..<96_000 { text += "||d\(k)-\(i).bench-example.com^\n" }
                try Data(text.utf8).write(to: dir.appendingPathComponent("\(s.id).txt"))
            }
            print("BENCH>>> policy generate: \(Self.lists.count) lists written")
        case "unchanged":
            let s0 = Self.sample(), t0 = ContinuousClock.now
            let fp = PolicyFingerprint.ofSavedLists(Self.lists, userRules: "", directory: dir)
            let record = AppliedPolicyRecord(fingerprint: fp ?? "", filterVersion: 5, rules: 768_000, rulesPerList: [:], unsupported: 0,
                                             runtime: .init(enabled: true, blockMode: .nullAddress, cacheEnabled: true), filterDigest: "held")
            let reuse = record.stillApplied(fingerprint: fp, extensionVersion: 5, extensionRules: 768_000, extensionDigest: "held", lastIssued: 5)
            let t = ContinuousClock.now - t0, s1 = Self.sample()
            #expect(reuse)
            print(String(format: "BENCH>>> policy unchanged: decision %@ in %@; CPU %.0f ms; disk read %llu KB written %llu KB; peak RSS %.0f MB; compiled 0 rules; filter bytes sent 0",
                         reuse ? "reuse" : "rebuild", "\(t)", s1.cpuMs - s0.cpuMs, (s1.readBytes - s0.readBytes) / 1024, (s1.writtenBytes - s0.writtenBytes) / 1024, s1.maxRSSMB))
        case "changed":
            let s0 = Self.sample(), t0 = ContinuousClock.now
            var inputs: [FilterAssembler.Input] = []
            var basis = PolicyFingerprint.Builder(userRules: "")
            for s in Self.lists {
                let f = dir.appendingPathComponent("\(s.id).txt")
                guard case .data(let d) = BoundedFile.readOutcome(f, limit: ListFetcher.sizeLimit) else { Issue.record("unreadable"); return }
                basis.add(source: s, contentDigest: PolicyFingerprint.digest(d))
                inputs.append(.init(source: s, text: FilterTextDecoder.decode(d), cacheFileExists: true, textBytes: d.count))
            }
            let r = FilterAssembler.assemble(inputs, userRules: "")
            let blob = FilterBlob.encode(r.filter)
            _ = PolicyFingerprint.blobDigest(blob)            // A45-03: the app records the digest of every full publication
            _ = basis.finalize()
            let t = ContinuousClock.now - t0, s1 = Self.sample()
            print(String(format: "BENCH>>> policy changed: compile path in %@; CPU %.0f ms; disk read %llu KB written %llu KB; peak RSS %.0f MB; compiled %d rules; filter bytes sent %d",
                         "\(t)", s1.cpuMs - s0.cpuMs, (s1.readBytes - s0.readBytes) / 1024, (s1.writtenBytes - s0.writtenBytes) / 1024, s1.maxRSSMB, r.filter.ruleCount, blob.count))
        case "content":
            // Phase 2, batch A: what deciding "same rules?" costs for a downloaded list whose bytes differ (a new header). This is the
            // work that replaces a compile, a publication and a cache flush when only the header changed.
            let s0 = Self.sample(), t0 = ContinuousClock.now
            var rules = 0
            for s in Self.lists {
                guard case .data(let d) = BoundedFile.readOutcome(dir.appendingPathComponent("\(s.id).txt"), limit: ListFetcher.sizeLimit),
                      let text = FilterTextDecoder.decode(d) else { Issue.record("unreadable"); return }
                rules += ListContent.analyze(text).rules
            }
            let t = ContinuousClock.now - t0, s1 = Self.sample()
            print(String(format: "BENCH>>> policy content: analyzed %d rules in %@; CPU %.0f ms; peak RSS %.0f MB; compiled 0 rules; filter bytes sent 0",
                         rules, "\(t)", s1.cpuMs - s0.cpuMs, s1.maxRSSMB))
        default: Issue.record("unknown mode")
        }
    }
}

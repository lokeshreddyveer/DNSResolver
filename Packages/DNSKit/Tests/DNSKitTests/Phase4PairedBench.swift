import Darwin
import Synchronization
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

/// Phase 4 Batch C: one file compiled into the Build 66 package snapshot and the current tree (only API both have: the filter, the
/// settings, the forwarder seam, `resolve`). Identical workloads, Release, one list size per process:
///   DNS_BENCH_P4C=1 DNS_BENCH_SIZE=0|100000|500000|1000000 swift test -c release -Xswiftc -enable-testing --filter Phase4PairedBench
/// Synthetic deterministic fixtures, mock resolvers; no network, no user data. Each workload prints its answers' digest (rcode and
/// every record's type and data, TTLs excluded) so the two builds can be shown to answer alike.
/// Workload "cached" runs with the cache on but uses 20,000 names, more than the cache holds (4,096), so most lookups miss: true
/// cache hits are measured by `Phase4RouteBenchmarkTests` (1,000 names).
/// Allocations counted through libmalloc's `malloc_logger` hook (the one MallocStackLogging uses), called for every allocation on
/// every thread while it is set. Test-only. P4-ABC-10: the count is one atomic add per allocation (relaxed ordering: only the total
/// matters), so allocations made at the same moment on different threads are all counted; the first version's plain `+= 1` could lose
/// some. Each count covers the whole process: run one benchmark per process.
@available(macOS 15.0, *) enum P4CAllocTotal { static let value = Atomic<Int>(0) }
enum P4CAllocs {
    typealias Logger = @convention(c) (UInt32, UInt, UInt, UInt, UInt, UInt32) -> Void
    nonisolated(unsafe) static let slot: UnsafeMutablePointer<Logger?>? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "malloc_logger").map { $0.assumingMemoryBound(to: Logger?.self) }
    static func start() {
        guard #available(macOS 15.0, *) else { return }
        P4CAllocTotal.value.store(0, ordering: .relaxed)          // initialised here, before the hook can run
        slot?.pointee = { type, _, _, _, _, _ in
            if type & 2 != 0 { P4CAllocTotal.value.add(1, ordering: .relaxed) }
        }
    }
    static func stop() -> Int {
        slot?.pointee = nil
        guard slot != nil, #available(macOS 15.0, *) else { return -1 }
        return P4CAllocTotal.value.load(ordering: .relaxed)
    }
}

/// P4-ABC-10: the counter checked against a known number of allocations made on 8 threads at once, next to the first version's
/// non-atomic counter. Its own process (`DNS_BENCH_P4C_ALLOC=1`): the hook sees every allocation in the process.
enum P4CPlainAllocs {
    nonisolated(unsafe) static var count = 0
    static func start() { count = 0; P4CAllocs.slot?.pointee = { type, _, _, _, _, _ in if type & 2 != 0 { P4CPlainAllocs.count &+= 1 } } }
    static func stop() -> Int { P4CAllocs.slot?.pointee = nil; return count }
}
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C_ALLOC"] == "1")) struct Phase4AllocCounterCheck {
    /// `threads` threads each make `per` allocations (kept, then freed, so none can be optimised away).
    static func burst(threads: Int, per: Int) {
        DispatchQueue.concurrentPerform(iterations: threads) { _ in
            let keep = UnsafeMutablePointer<UnsafeMutableRawPointer?>.allocate(capacity: 16)
            keep.initialize(repeating: nil, count: 16)
            for i in 0..<per { free(keep[i & 15]); keep[i & 15] = malloc(32) }
            for i in 0..<16 { free(keep[i]) }
            keep.deallocate()
        }
    }
    @Test func everyAllocationOnEveryThreadIsCounted() {
        let threads = 8, per = 250_000, expected = threads * per
        Self.burst(threads: threads, per: 1000)          // threads and the dispatch pool exist before anything is counted
        for round in 1...3 {
            P4CPlainAllocs.start(); Self.burst(threads: threads, per: per); let plain = P4CPlainAllocs.stop()
            P4CAllocs.start(); Self.burst(threads: threads, per: per); let atomic = P4CAllocs.stop()
            print("P4CALLOC round=\(round) expected=\(expected) atomic=\(atomic) (\(atomic - expected)) plain=\(plain) (\(plain - expected))")
            #expect(atomic >= expected, "no allocation is lost")
            #expect(atomic - expected < expected / 1000, "and almost nothing else in the process is counted")
        }
    }
}

@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C"] == "1")) struct Phase4PairedBench {
    static let size = Int(ProcessInfo.processInfo.environment["DNS_BENCH_SIZE"] ?? "") ?? 100_000

    /// An answer to `q`: one A record (TTL 300), header counts exact.
    static func reply(_ q: Data, last: UInt8) -> Data {
        let qb = [UInt8](q)
        let p = DNSWire.parse(qb)!
        var r = Array(qb[0..<p.questionEnd])
        r[2] = 0x80 | (qb[2] & 0x01); r[3] = 0x80 | (qb[3] & 0x10)
        r[6] = 0; r[7] = 1; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0
        r += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 192, 0, 2, last]
        return Data(r)
    }
    /// FNV-1a over the rcode and each record's type and data, in order (TTLs excluded: a cached answer's TTL counts down).
    static func digest(_ d: Data?, into h: inout UInt64) {
        func mix(_ b: UInt8) { h = (h ^ UInt64(b)) &* 0x100000001b3 }
        guard let d, let p = DNSWire.parse([UInt8](d)) else { mix(0xFF); return }
        let b = [UInt8](d)
        mix(UInt8(p.rcode & 0xFF))
        for r in p.records where r.type != 41 {
            mix(UInt8(r.type >> 8)); mix(UInt8(r.type & 0xFF))
            for i in r.rdataOffset..<(r.rdataOffset + r.rdataLength) { mix(b[i]) }
        }
    }
    /// P4-ABC audit: FNV-1a over the whole reply as sent (header flags and counts, every name, class, type, TTL and datum, the OPT
    /// record and its options), with only the ID left out, and the TTLs too when `ttls` is false (a cached answer's counts down).
    static func wireDigest(_ d: Data?, ttls: Bool, into h: inout UInt64) {
        func mix(_ b: UInt8) { h = (h ^ UInt64(b)) &* 0x100000001b3 }
        guard let d, let p = DNSWire.parse([UInt8](d)) else { mix(0xFF); return }
        var b = [UInt8](d)
        b[0] = 0; b[1] = 0
        if !ttls { for r in p.records where r.type != 41 { for i in (r.rdataOffset - 6)..<(r.rdataOffset - 2) { b[i] = 0 } } }
        for x in b { mix(x) }
    }

    @Test func paired() async throws {
        P4CAllocs.start()
        var keep: [[UInt8]] = []; keep.reserveCapacity(1000)
        for i in 0..<1000 { keep.append([UInt8](repeating: UInt8(i & 0xFF), count: 64 + i % 7)) }
        print("P4C calibration allocs=\(P4CAllocs.stop()) for 1000 arrays (+1 reserve)")
        withExtendedLifetime(keep) {}

        let n = Self.size
        let base = BenchProbe.footprintMB()
        let text = n == 0 ? "" : BenchProbe.list(n)
        let heapText = BenchProbe.heapInUse()
        let f: CompiledFilter = n == 0 ? .empty : compiled(text)
        let loaded = BenchProbe.footprintMB()
        let heapFilter = BenchProbe.heapInUse()
        withExtendedLifetime(text) {}
        print("P4C size=\(n) rules=\(f.ruleCount) footprintBase=\(String(format: "%.0f", base))MB footprintLoaded=\(String(format: "%.0f", loaded))MB "
              + "filterHeapMB=\(String(format: "%.1f", Double(heapFilter.bytes - heapText.bytes) / 1_048_576))")

        let names = BenchProbe.names(max(n, 100_000))
        let ordinary = names.map { Data(makeQuery(String(decoding: $0, as: UTF8.self))) }
        // Suffix-rule hits (`||d….trk….example^`): blocked, except where the list's own allow rule applies.
        let blocked = (0..<5_000).map { k -> Data in let j = ((k * 7919) % max(n, 10)) / 10 * 10; return makeQuery("a.b.d\(j).trk\(j % 997).example") }
        let forwarded = (0..<5_000).map { makeQuery("h\($0).d\($0 % 8).corp.example") }
        var mixed: [Data] = []
        for k in 0..<20_000 {
            switch k % 20 {
            case 0...11: mixed.append(ordinary[k % ordinary.count])
            case 12...14: mixed.append(blocked[k % blocked.count])
            default: mixed.append(forwarded[k % forwarded.count])
            }
        }
        var workloads: [(String, Bool, [Data])] = [("cached", true, ordinary), ("uncached", false, ordinary), ("forwarded", true, forwarded), ("mixed", true, mixed)]
        if n > 0 { workloads.insert(("blocked", true, blocked), at: 2) }
        // P4-ABC audit: one workload per process when `DNS_BENCH_WORKLOAD` names it, so its memory is its own.
        if let only = ProcessInfo.processInfo.environment["DNS_BENCH_WORKLOAD"] { workloads = workloads.filter { $0.0 == only } }
        for (label, cache, qs) in workloads {
            let heap0 = BenchProbe.heapInUse()
            let main = MockUpstream { Self.reply($0, last: 1) }
            let fwd = MockUpstream { Self.reply($0, last: 2) }
            let p = DNSFilterPipeline(upstream: main, upstreamName: "bench")
            p.setFilter(f); p.setRuntime(.init(enabled: n > 0, blockMode: .nxdomain, cacheEnabled: cache))
            p.setForwarders((0..<8).map { (domain: "d\($0).corp.example", upstream: fwd as any DNSUpstream, name: "F\($0)") })
            for q in qs { _ = await p.resolve(q) }                                    // warm-up
            var h: UInt64 = 0xcbf29ce484222325, w: UInt64 = 0xcbf29ce484222325
            var rc: [Int: Int] = [:]
            for q in qs {
                let r = await p.resolve(q)
                Self.digest(r, into: &h)
                Self.wireDigest(r, ttls: label != "cached" && label != "mixed", into: &w)
                rc[r.flatMap { DNSWire.parse([UInt8]($0)) }?.rcode ?? -1, default: 0] += 1
            }
            var samples: [UInt64] = []; samples.reserveCapacity(qs.count * 3)
            for _ in 0..<3 { for q in qs { let a = BenchProbe.now(); _ = await p.resolve(q); samples.append(BenchProbe.now() - a) } }
            samples.sort()
            P4CAllocs.start()
            for q in qs { _ = await p.resolve(q) }
            let allocs = P4CAllocs.stop()
            let total = 200_000, per = total / 8
            let c0 = BenchProbe.cpuMs(), t0 = BenchProbe.now()
            await withTaskGroup(of: Void.self) { g in
                for w in 0..<8 { g.addTask { for i in 0..<per { _ = await p.resolve(qs[(i &* 8 &+ w) % qs.count]) } } }
            }
            let dt = Double(BenchProbe.now() - t0) / 1e9, cpu = BenchProbe.cpuMs() - c0
            let codes = rc.sorted { $0.key < $1.key }.map { "\($0.key):\($0.value)" }.joined(separator: ",")
            print("P4C \(label) size=\(n) p50=\(BenchProbe.pct(samples, 0.5))ns p95=\(BenchProbe.pct(samples, 0.95))ns p99=\(BenchProbe.pct(samples, 0.99))ns "
                  + "p999=\(BenchProbe.pct(samples, 0.999))ns qps=\(Int(Double(total) / dt)) cpu/query=\(String(format: "%.2f", cpu * 1000 / Double(total)))us "
                  + "allocs/query=\(String(format: "%.2f", Double(allocs) / Double(qs.count))) footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB "
                  + "digest=\(String(h, radix: 16)) wire=\(String(w, radix: 16)) rcodes=\(codes) main=\(main.calls) fwd=\(fwd.calls)")
            let heapHeld = BenchProbe.heapInUse()
            withExtendedLifetime(p) {}
            print("P4CMEM \(label) size=\(n) heapBeforeMB=\(String(format: "%.1f", Double(heap0.bytes) / 1_048_576)) "
                  + "heapWithPipelineMB=\(String(format: "%.1f", Double(heapHeld.bytes) / 1_048_576)) "
                  + "pipelineHeldMB=\(String(format: "%.2f", Double(heapHeld.bytes - heap0.bytes) / 1_048_576)) blocksHeld=\(heapHeld.blocks - heap0.blocks) "
                  + "footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB")
        }
        print("P4C peak size=\(n) peakRSS=\(String(format: "%.0f", BenchProbe.peakRSSMB()))MB")
        withExtendedLifetime(f) {}
    }
}

/// P4-ABC audit: idle cost with only the API both builds have, one state per process (`DNS_BENCH_P4C_IDLE=nothing|loaded`), over
/// `DNS_BENCH_IDLE_SECONDS` (30 by default) after a 2 s settle: "loaded" is a 100,000-rule filter, the cache warm, eight private
/// forwarders used once.
@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4C_IDLE"] != nil)) struct Phase4PairedIdle {
    static func threads() -> Int {
        var list: thread_act_array_t?; var n: mach_msg_type_number_t = 0
        guard task_threads(mach_task_self_, &list, &n) == KERN_SUCCESS, let list else { return -1 }
        for i in 0..<Int(n) { mach_port_deallocate(mach_task_self_, list[i]) }
        vm_deallocate(mach_task_self_, vm_address_t(UInt(bitPattern: list)), vm_size_t(Int(n) * MemoryLayout<thread_act_t>.stride))
        return Int(n)
    }
    static func wakeups() -> UInt64 {
        var info = rusage_info_v4()
        let ok = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0) } }
        return ok == 0 ? info.ri_interrupt_wkups + info.ri_pkg_idle_wkups : 0
    }
    @Test func idle() async throws {
        let env = ProcessInfo.processInfo.environment
        let mode = env["DNS_BENCH_P4C_IDLE"] ?? "nothing", seconds = Int(env["DNS_BENCH_IDLE_SECONDS"] ?? "") ?? 30
        var keep: DNSFilterPipeline?
        if mode == "loaded" {
            let main = MockUpstream { Phase4PairedBench.reply($0, last: 1) }, fwd = MockUpstream { Phase4PairedBench.reply($0, last: 2) }
            let p = DNSFilterPipeline(upstream: main, upstreamName: "bench")
            p.setFilter(compiled(BenchProbe.list(100_000))); p.setRuntime(.init(enabled: true, blockMode: .nxdomain, cacheEnabled: true))
            p.setForwarders((0..<8).map { (domain: "d\($0).corp.example", upstream: fwd as any DNSUpstream, name: "F\($0)") })
            for i in 0..<1000 { _ = await p.resolve(makeQuery("w\(i).example.org")) }
            for i in 0..<8 { _ = await p.resolve(makeQuery("h.d\(i).corp.example")) }
            keep = p
        }
        try await Task.sleep(for: .seconds(2))
        let t0 = Self.threads(), w0 = Self.wakeups(), c0 = BenchProbe.cpuMs()
        try await Task.sleep(for: .seconds(seconds))
        print("P4CIDLE mode=\(mode) seconds=\(seconds) threads=\(t0)->\(Self.threads()) wakeups=\(Self.wakeups() - w0) cpu_ms=\(String(format: "%.1f", BenchProbe.cpuMs() - c0)) "
              + "footprint=\(String(format: "%.0f", BenchProbe.footprintMB()))MB")
        withExtendedLifetime(keep) {}
    }
}

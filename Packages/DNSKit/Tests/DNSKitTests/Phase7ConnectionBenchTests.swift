import Darwin
import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 7 Batch 7H: what the proxy holds open with many resolvers, measured against real DoT connections to loopback resolvers in this
// process. Opt-in and one resolver count per process, so memory belongs to that count alone:
//   DNS_BENCH_P7H=<resolvers> [DNS_BENCH_P7H_NOFILE=<soft limit>] Scripts/test-package.sh --filter Phase7ConnectionBench
// Uses only API that Build 83 also has, so the same file runs on the Build 83 package. Synthetic names; nothing leaves the machine.

@Suite(.serialized) struct Phase7ConnectionBench {
    typealias T = Phase4StabilizationTransportTests
    static var resolvers: Int? { ProcessInfo.processInfo.environment["DNS_BENCH_P7H"].flatMap(Int.init) }

    static func nofile() -> rlim_t { var l = rlimit(); getrlimit(RLIMIT_NOFILE, &l); return l.rlim_cur }
    static func ok(_ d: Data?) -> Bool { ReplyView(d)?.rcode == 0 }
    /// Descriptors open in this process by kind: "total/sockets/other" (the loopback servers' ends are in this process too).
    static func descriptors() -> String {
        let pid = getpid(), size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return "-" }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.stride)
        let got = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
        let list = fds.prefix(Int(got) / MemoryLayout<proc_fdinfo>.stride)
        var kinds: [UInt32: Int] = [:]; for f in list { kinds[f.proc_fdtype, default: 0] += 1 }
        return "\(list.count)[" + kinds.sorted { $0.key < $1.key }.map { "t\($0.key):\($0.value)" }.joined(separator: ",") + "]"
    }
    /// What the proxy holds: each loopback server counts the connections it still has open (one per proxy socket).
    static func held(_ s: [T.Server]) -> Int { s.map(\.openConnections).reduce(0, +) }
    static func handshakes(_ s: [T.Server]) -> Int { s.map(\.connections).reduce(0, +) }
    /// Server-side counts settle a little after the proxy closes its end.
    static func settle(_ s: [T.Server], to n: Int? = nil) async {
        for _ in 0..<100 { if let n, held(s) == n { return }; try? await Task.sleep(for: .milliseconds(10)) }
    }

    @Test(.enabled(if: Self.resolvers != nil)) func connectionsHeldWithManyResolvers() async throws {
        let n = Self.resolvers ?? 1
        // The loopback resolvers first: their fixture runs openssl through Foundation's Process, which raises this process's soft limit.
        var servers: [T.Server] = []
        for _ in 0..<n { let s = try T.Server(.answer); try await s.start(); servers.append(s) }
        defer { servers.forEach { $0.stop() } }
        var lim = rlimit(); getrlimit(RLIMIT_NOFILE, &lim)
        if let soft = ProcessInfo.processInfo.environment["DNS_BENCH_P7H_NOFILE"].flatMap(rlim_t.init) {
            lim.rlim_cur = soft; #expect(setrlimit(RLIMIT_NOFILE, &lim) == 0)
        } else if lim.rlim_cur < 4096 { lim.rlim_cur = min(4096, lim.rlim_max); setrlimit(RLIMIT_NOFILE, &lim) }
        getrlimit(RLIMIT_NOFILE, &lim)
        var probe: [Int32] = []
        while probe.count < 5000 { let s = socket(AF_INET, SOCK_STREAM, 0); if s < 0 { break }; probe.append(s) }
        let rawRoom = probe.count; probe.forEach { close($0) }
        let nofileAfterServers = Self.nofile()
        let makers = Dictionary(uniqueKeysWithValues: (0..<n).map { i in
            let port = servers[i].port, cert = servers[i].certificate
            return ("T\(i)", { @Sendable (c: DNSProxyConfiguration) -> any DNSUpstream in
                var l = c; l.addresses = ["127.0.0.1"]; l.port = port; l.serverName = "dot.test.local"
                return DoTClient(config: l, pacer: AdaptivePacer(), open: nil, pipelining: DoTClient.defaultPipelining, anchorsForTesting: [cert])
            })
        })
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p7h-bench-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        // DNS_BENCH_P7H_MIGRATED: the resolvers come from a Build 66 forwarders.json, migrated to private-domain routes at start;
        // otherwise from a published Phase 4 policy.
        let migrated = ProcessInfo.processInfo.environment["DNS_BENCH_P7H_MIGRATED"] != nil
        var targets: [String: DNSProxyConfiguration] = [:], routes: [DomainRoute] = [], forwarders: [ConditionalForwarder] = []
        for i in 0..<n {
            let t = DNSProxyConfiguration(displayName: "T\(i)", serverName: "t\(i).resolver.example", addresses: ["192.0.2.\(i % 200 + 1)"], port: 853, transport: .tls)
            targets["T\(i)"] = t
            routes.append(DomainRoute(domain: "r\(i).bench.example", network: .publicInternet, target: "T\(i)"))
            forwarders.append(ConditionalForwarder(domain: "r\(i).bench.example", resolver: t))
        }
        if migrated { try ProxyStore(directory: dir).saveForwarders(forwarders) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { cfg in makers[cfg.displayName]!(cfg) })
        rt.pipeline.drainGrace = .milliseconds(20)
        if migrated {
            _ = rt.start(options: nil)
            #expect(rt.pipeline.routesInForce().resolverKeys.count == n, "every forwarder migrated")
        }
        rt.pipeline.setUpstream(HeldUpstream(1, hold: false), name: "main")      // the routes carry every query here
        if !migrated {
            var r = FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false)
            r.routing = RoutingPolicy(routes: routes, targets: targets)
            let json = try JSONEncoder().encode(r)
            let refusal = await withCheckedContinuation { c in rt.applyPolicy(filter: Data(), runtime: json, version: 1) { c.resume(returning: $0) } }
            #expect(refusal == nil)
        }
        let nofileAfterPolicy = Self.nofile()
        _ = await rt.pipeline.resolve(makeQuery("first.r0.bench.example"))
        let nofileAfterFirstQuery = Self.nofile()
        let pipeline = rt.pipeline, fd0 = Self.descriptors(), (h0, f0) = (BenchProbe.heapInUse(), BenchProbe.footprintMB())
        var line = "P7HBENCH resolvers=\(n) config=\(migrated ? "migrated" : "published") nofile=\(lim.rlim_cur) rawSocketRoom=\(rawRoom) nofileAfterServers=\(nofileAfterServers) nofileAfterPolicy=\(nofileAfterPolicy) nofileAfterFirstQuery=\(nofileAfterFirstQuery) fdBase=\(fd0)"

        // 1. Each resolver in turn gets a burst of 16 different names at once (fills its pool), the way a page load does.
        var failed = 0
        let c0 = BenchProbe.cpuMs()
        for i in 0..<n {
            let ok = await withTaskGroup(of: Bool.self) { g in
                for k in 0..<16 { g.addTask { Self.ok(await pipeline.resolve(makeQuery("b\(k).r\(i).bench.example"))) } }
                return await g.reduce(0) { $0 + ($1 ? 1 : 0) }
            }
            failed += 16 - ok
        }
        await Self.settle(servers)
        let (h1, f1) = (BenchProbe.heapInUse(), BenchProbe.footprintMB())
        var mid = rlimit(); getrlimit(RLIMIT_NOFILE, &mid); line += " nofileAfterBursts=\(mid.rlim_cur)"
        line += String(format: " afterBursts{held=%d handshakes=%d failed=%d fd=%@ heapKB=%.0f footprintMB=%.1f cpuMs=%.0f}",
                       Self.held(servers), Self.handshakes(servers), failed, Self.descriptors(), Double(h1.bytes - h0.bytes) / 1024, f1 - f0, BenchProbe.cpuMs() - c0)

        // 1b. DNS_BENCH_P7H_CYCLE: the same bursts twice more straight away (within the 6 s a pooled connection stays usable), the
        // case where a shared budget would make a resolver reconnect what it would otherwise have reused.
        if ProcessInfo.processInfo.environment["DNS_BENCH_P7H_CYCLE"] != nil {
            let hsC = Self.handshakes(servers), cC = BenchProbe.cpuMs(), tC = BenchProbe.now()
            var failedC = 0
            for round in 1...2 {
                for i in 0..<n {
                    let ok = await withTaskGroup(of: Bool.self) { g in
                        for k in 0..<16 { g.addTask { Self.ok(await pipeline.resolve(makeQuery("c\(round)-\(k).r\(i).bench.example"))) } }
                        return await g.reduce(0) { $0 + ($1 ? 1 : 0) }
                    }
                    failedC += 16 - ok
                }
            }
            await Self.settle(servers)
            line += String(format: " repeatBursts{handshakes=%d failed=%d held=%d ms=%.0f cpuMs=%.0f}", Self.handshakes(servers) - hsC, failedC,
                           Self.held(servers), Double(BenchProbe.now() - tC) / 1e6, BenchProbe.cpuMs() - cC)
        }
        // 2. Idle past the pools' 6 s limit: nothing pooled can be used again.
        try await Task.sleep(for: .seconds(7))
        line += " idle7s{held=\(Self.held(servers)) fd=\(Self.descriptors())}"

        // 3. One resolver is needed again: it opens a connection.
        let hs3 = Self.handshakes(servers)
        _ = await pipeline.resolve(makeQuery("again.r0.bench.example"))
        await Self.settle(servers, to: 1)
        let (h3, f3) = (BenchProbe.heapInUse(), BenchProbe.footprintMB())
        line += String(format: " afterOneNewConnection{held=%d newHandshakes=%d fd=%@ heapKB=%.0f footprintMB=%.1f}",
                       Self.held(servers), Self.handshakes(servers) - hs3, Self.descriptors(), Double(h3.bytes - h0.bytes) / 1024, f3 - f0)

        // 4. Steady use: 400 queries, one at a time, round robin over the resolvers (2 s of pauses spread through it).
        let hs4 = Self.handshakes(servers), c4 = BenchProbe.cpuMs()
        var lat: [UInt64] = []; failed = 0
        for q in 0..<400 {
            let t = BenchProbe.now()
            if !Self.ok(await pipeline.resolve(makeQuery("s\(q).r\(q % n).bench.example"))) { failed += 1 }
            lat.append(BenchProbe.now() - t)
            if q % 40 == 39 { try await Task.sleep(for: .milliseconds(200)) }
        }
        lat.sort()
        line += String(format: " steady{p50us=%.0f p90us=%.0f p99us=%.0f handshakes=%d failed=%d held=%d cpuMs=%.0f}",
                       Double(BenchProbe.pct(lat, 0.5)) / 1000, Double(BenchProbe.pct(lat, 0.9)) / 1000, Double(BenchProbe.pct(lat, 0.99)) / 1000,
                       Self.handshakes(servers) - hs4, failed, Self.held(servers), BenchProbe.cpuMs() - c4)

        // 5. Every resolver at once (8 names each): the most the proxy can hold, and what fails when descriptors run out.
        let hs5 = Self.handshakes(servers)
        failed = 0
        let codes = await withTaskGroup(of: Int.self) { g in
            for i in 0..<n { for k in 0..<8 { g.addTask { ReplyView(await pipeline.resolve(makeQuery("x\(k).r\(i).bench.example")))?.rcode ?? -1 } } }
            return await g.reduce(into: [Int: Int]()) { $0[$1, default: 0] += 1 }
        }
        await Self.settle(servers)
        line += " allAtOnce{held=\(Self.held(servers)) handshakes=\(Self.handshakes(servers) - hs5) fd=\(Self.descriptors()) rcodes=\(codes.sorted { $0.key < $1.key }.map { "\($0.key):\($0.value)" }.joined(separator: ","))}"

        // 6. Recovery: one query per resolver, one at a time, after the burst.
        failed = 0
        for i in 0..<n { if !Self.ok(await pipeline.resolve(makeQuery("rec.r\(i).bench.example"))) { failed += 1 } }
        var end = rlimit(); getrlimit(RLIMIT_NOFILE, &end)
        line += " recovery{failed=\(failed)} nofileAtEnd=\(end.rlim_cur)"
        print(line)
        rt.stop()
        await Self.settle(servers, to: 0)
        #expect(Self.held(servers) == 0, "stopped: nothing left open")
    }
}

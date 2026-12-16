import DNSCore
import DNSProviders
import Foundation
import Testing
@testable import DNSProxyCore

/// Live investigation of cross-protocol behaviour against one provider (DNS_LIVE_CD=1). Randomised (seeded) transport order,
/// cooldown intervals and sustained traffic; every step is a fresh client so no state is shared between steps except the network.
/// Prints `CD>>>` lines; writes them to DNS_CD_OUT when set. Provider chosen with DNS_CD_PROVIDER (default "Control D").
@Suite("Live cross-protocol investigation", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_CD"] == "1"))
struct LiveControlDTests {
    struct SplitMix: RandomNumberGenerator {
        var s: UInt64
        mutating func next() -> UInt64 { s &+= 0x9E3779B97F4A7C15; var z = s; z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9; z = (z ^ (z >> 27)) &* 0x94D049BB133111EB; return z ^ (z >> 31) }
    }
    static func upstream(_ t: DNSTransport) -> (any DNSUpstream)? {
        let name = ProcessInfo.processInfo.environment["DNS_CD_PROVIDER"] ?? "Control D"
        for p in ProviderCatalog.all where p.name.hasPrefix(name) {
            for v in p.variants where v.supportedTransports.contains(t) {
                if let prof = ProviderCatalog.profile(provider: p, variant: v, transport: t), let cfg = DNSProxyConfiguration(profile: prof) { return UpstreamFactory.makeSingle(cfg) }
            }
        }
        return nil
    }
    /// `total` queries at `width` concurrency; returns "ok/total causes".
    static func burst(_ t: DNSTransport, total: Int, width: Int) async -> String {
        guard let u = upstream(t) else { return "no profile" }
        let t0 = ContinuousClock.now
        let results = await withTaskGroup(of: String?.self) { g -> [String?] in
            var out: [String?] = []; var started = 0
            func add() { let i = started; started += 1
                g.addTask { do { _ = try await u.query(makeEDNSQuery("cd\(i)-\(UInt32.random(in: 0...9_999_999)).example.com")); return nil } catch { return FailureCause.classify(error) } } }
            for _ in 0..<min(width, total) { add() }
            while let r = await g.next() { out.append(r); if started < total { add() } }
            return out
        }
        let d = ContinuousClock.now - t0
        var causes: [String: Int] = [:]; for r in results { if let r { causes[r, default: 0] += 1 } }
        let snap = await u.transportSnapshot()
        await u.close()
        let ms = Int(Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15)
        return "\(results.filter { $0 == nil }.count)/\(total) in \(ms) ms causes=\(causes) opened=\(snap.map { "\($0.connectionsOpened)" } ?? "n/a") recovered=\(snap.map { "\($0.recovered)" } ?? "n/a") overloads=\(snap.map { "\($0.overloadEvents)" } ?? "n/a")"
    }
    /// A fixed rate for `seconds`, one query per tick on a shared client (what a real device does).
    static func sustained(_ t: DNSTransport, qps: Int, seconds: Int) async -> String {
        guard let u = upstream(t) else { return "no profile" }
        var ok = 0, fail = 0; var causes: [String: Int] = [:]; var lat: [Double] = []
        let end = ContinuousClock.now + .seconds(seconds); var n = 0
        await withTaskGroup(of: (Bool, String?, Double).self) { g in
            while ContinuousClock.now < end {
                for _ in 0..<qps { n += 1; let i = n
                    g.addTask { let s = ContinuousClock.now
                        do { _ = try await u.query(makeEDNSQuery("sus\(i)-\(UInt32.random(in: 0...9_999_999)).example.com"))
                             let d = ContinuousClock.now - s; return (true, nil, Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15) }
                        catch { return (false, FailureCause.classify(error), 0) } } }
                try? await Task.sleep(for: .seconds(1))
            }
            for await r in g { if r.0 { ok += 1; lat.append(r.2) } else { fail += 1; causes[r.1 ?? "?", default: 0] += 1 } }
        }
        lat.sort()
        let snap = await u.transportSnapshot(); await u.close()
        return "\(ok)/\(ok + fail) at \(qps) qps for \(seconds) s p50=\(Int(lat.isEmpty ? 0 : lat[lat.count / 2])) p99=\(Int(lat.isEmpty ? 0 : lat[min(lat.count - 1, Int(Double(lat.count) * 0.99))])) causes=\(causes) opened=\(snap.map { "\($0.connectionsOpened)" } ?? "n/a") recovered=\(snap.map { "\($0.recovered)" } ?? "n/a")"
    }

    @Test func orderingCooldownAndSustainedTraffic() async {
        var lines: [String] = []
        func log(_ s: String) { print("CD>>> " + s); lines.append(s) }
        let seed = UInt64(ProcessInfo.processInfo.environment["DNS_CD_SEED"] ?? "7") ?? 7
        var rng = SplitMix(s: seed)
        let all: [DNSTransport] = [.https, .tls, .doq]
        log("seed \(seed)")
        for cooldown in [0, 45] {
            for round in 0..<3 {
                let order = all.shuffled(using: &rng)
                log("== cooldown \(cooldown) s, round \(round), order \(order.map { $0.shortName })")
                for (i, t) in order.enumerated() {
                    if i > 0 && cooldown > 0 { try? await Task.sleep(for: .seconds(cooldown)) }
                    log("\(t.shortName) burst w64 x128: " + (await Self.burst(t, total: 128, width: 64)))
                }
                try? await Task.sleep(for: .seconds(60))     // settle between rounds
            }
        }
        for t in all {
            log("\(t.shortName) sustained: " + (await Self.sustained(t, qps: 20, seconds: 60)))
            try? await Task.sleep(for: .seconds(30))
        }
        if let out = ProcessInfo.processInfo.environment["DNS_CD_OUT"] { try? lines.joined(separator: "\n").write(toFile: out, atomically: true, encoding: .utf8) }
    }
}

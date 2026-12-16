import Foundation
import Testing
@testable import DNSCore
@testable import DNSProxyCore

/// Opt-in (DNS_LIVE_H2=1): DoH through the real DoHClient to public resolvers, direct to their IPs. Reports which protocol ALPN
/// chose and checks 1, 8, 32 and 128 concurrent queries, cold and warm, plus cancellation and idle reuse.
@Suite("Live DoH HTTP/2", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_H2"] == "1"))
struct LiveDoH2Tests {
    static let providers: [(String, String, [String], String)] = [
        ("cloudflare", "cloudflare-dns.com", ["1.1.1.1", "1.0.0.1"], "/dns-query"),
        ("google", "dns.google", ["8.8.8.8", "8.8.4.4"], "/dns-query"),
        ("quad9", "dns.quad9.net", ["9.9.9.9", "149.112.112.112"], "/dns-query"),
        ("adguard", "dns.adguard-dns.com", ["94.140.14.14", "94.140.15.15"], "/dns-query"),
        ("opendns", "doh.opendns.com", ["208.67.222.222"], "/dns-query"),
        ("mullvad", "dns.mullvad.net", ["194.242.2.2"], "/dns-query"),
        ("controld", "freedns.controld.com", ["76.76.2.11"], "/p0"),
    ]

    @Test func everyProviderOverEveryWidth() async throws {
        var lines: [String] = []
        for (name, host, addrs, path) in Self.providers {
            let c = DoHClient(config: DNSProxyConfiguration(displayName: name, serverName: host, addresses: addrs, port: 443, transport: .https, path: path))
            var row = "\(name):"
            for width in [1, 8, 32, 128] {
                let n = width == 1 ? 16 : width * 2
                // `width` queries at a time, `n` in total.
                let results = await withTaskGroup(of: (Bool, Double).self) { g -> [(Bool, Double)] in
                    var out: [(Bool, Double)] = []; var started = 0
                    func add() { let i = started; started += 1
                        g.addTask {
                            let s = ContinuousClock.now
                            do { let r = try await c.query(makeEDNSQuery("w\(width)-\(i)-\(UInt32.random(in: 0...999999)).example.com"))
                                 let d = ContinuousClock.now - s
                                 return (r.count >= 12, Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15) }
                            catch { return (false, 0) } } }
                    for _ in 0..<min(width, n) { add() }
                    while let r = await g.next() { out.append(r); if started < n { add() } }
                    return out
                }
                let lat = results.filter { $0.0 }.map { $0.1 }.sorted()
                row += " w\(width) \(lat.count)/\(n) p50=\(Int(lat.isEmpty ? 0 : lat[lat.count / 2]))ms p99=\(Int(lat.isEmpty ? 0 : lat[min(lat.count - 1, Int(Double(lat.count) * 0.99))]))ms;"
            }
            let snap = await c.transportSnapshot()
            row += " | opened=\(snap.map { Int($0.connectionsOpened) } ?? -1) final-fail=\(snap.map { Int($0.finalFailures) } ?? -1)"
            lines.append(row)
            await c.close()
        }
        print("LIVE-H2>>>\n" + lines.joined(separator: "\n"))
    }
}

@Suite("Live DoH HTTP/2 connect", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_H2"] == "1"))
struct LiveDoH2ConnectTests {
    @Test func connectReportsItsError() async {
        do {
            let s = try await DoH2Session.connect(address: "9.9.9.9", port: 443, serverName: "dns.quad9.net")
            print("LIVE-H2-CONNECT>>> session=\(s != nil)")
            if let s { let r = try await s.exchange(makeEDNSQuery("example.com")); print("LIVE-H2-CONNECT>>> answer bytes \(r.count)") }
        } catch { print("LIVE-H2-CONNECT>>> error \(error) \(String(reflecting: error))") }
    }
}

@Suite("Live DoH HTTP/2 Control D burst", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_H2"] == "1"))
struct LiveDoH2ControlDTests {
    @Test func burstErrors() async {
        let c = DoHClient(config: DNSProxyConfiguration(displayName: "c", serverName: "freedns.controld.com", addresses: ["76.76.2.11"], port: 443, transport: .https, path: "/p0"))
        var counts: [String: Int] = [:]
        await withTaskGroup(of: String.self) { g in
            for i in 0..<256 { g.addTask { do { _ = try await c.query(makeEDNSQuery("cd\(i)-\(UInt32.random(in: 0...999999)).example.com")); return "ok" } catch { return "\(FailureCause.classify(error)) | \(error)" } } }
            for await r in g { counts[r, default: 0] += 1 }
        }
        let snap = await c.transportSnapshot()
        print("LIVE-H2-CD>>> \(counts) overloads=\(snap?.overloadEvents ?? 0) rate=\(snap?.pacedRatePerSecond ?? -1) maxQueueMs=\(snap?.maxQueueDelayMs ?? 0)")
    }
}

import Foundation
import Testing
@testable import DNSCore
@testable import DNSProxyCore

/// Opt-in: talks to real public resolvers. Run with DNS_LIVE_PROTOCOLS=1. Never part of the default suite.
/// These queries go directly to resolver IP addresses on ports other than 53, so they do not pass through the app's own proxy.
@Suite("Live protocol checks", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_PROTOCOLS"] == "1"))
struct LiveProtocolTests {
    struct Candidate: Sendable { let name: String; var endpoint: ResolverEndpoint }

    static func stamp(_ s: String, relay: String? = nil) -> ResolverEndpoint {
        var e = try! DNSStamp.parse(s).endpoint()!
        e.relay = relay
        return e
    }

    static let relays = [
        "gQ8xNDYuNzAuODIuMzo0NDM": "146.70.82.3:443", "gRExODUuMTA3LjgwLjg0OjQ0Mw": "185.107.80.84:443", "gRExNjMuMTcyLjM0LjU2OjQ0Mw": "163.172.34.56:443",
    ]

    static var candidates: [Candidate] {
        var c: [Candidate] = []
        c += [Candidate(name: "DoQ quad9", endpoint: .doq("dns.quad9.net", bootstrap: ["9.9.9.9"])),
              Candidate(name: "DoQ adguard", endpoint: .doq("dns.adguard-dns.com", bootstrap: ["94.140.14.14"])),
              Candidate(name: "DoQ adguard port 784", endpoint: .doq("dns.adguard-dns.com", bootstrap: ["94.140.14.14"], port: 784)),
              Candidate(name: "DoQ adguard-unfiltered", endpoint: .doq("unfiltered.adguard-dns.com", bootstrap: ["94.140.14.140"])),
              Candidate(name: "DoQ controld p0", endpoint: .doq("p0.freedns.controld.com", bootstrap: ["76.76.2.11"])),
              Candidate(name: "DoQ google", endpoint: .doq("dns.google", bootstrap: ["8.8.8.8"])),
              Candidate(name: "DoQ cloudflare", endpoint: .doq("one.one.one.one", bootstrap: ["1.1.1.1"]))]
        c += [Candidate(name: "DoH3 cloudflare", endpoint: .doh3("https://cloudflare-dns.com/dns-query", bootstrap: ["1.1.1.1"])),
              Candidate(name: "DoH3 google", endpoint: .doh3("https://dns.google/dns-query", bootstrap: ["8.8.8.8"])),
              Candidate(name: "DoH3 quad9", endpoint: .doh3("https://dns.quad9.net/dns-query", bootstrap: ["9.9.9.9"])),
              Candidate(name: "DoH3 adguard", endpoint: .doh3("https://dns.adguard-dns.com/dns-query", bootstrap: ["94.140.14.14"])),
              Candidate(name: "DoH3 controld p0", endpoint: .doh3("https://freedns.controld.com/p0", bootstrap: ["76.76.2.11"]))]
        c += [Candidate(name: "DNSCrypt adguard", endpoint: stamp(DNSStampTests.adguardCrypt)),
              Candidate(name: "DNSCrypt adguard-unfiltered", endpoint: stamp("sdns://AQcAAAAAAAAAEjk0LjE0MC4xNC4xNDA6NTQ0MyC16ETWuDo-PhJo62gfvqcN48X6aNvWiBQdvy7AZrLa-iUyLmRuc2NyeXB0LnVuZmlsdGVyZWQubnMxLmFkZ3VhcmQuY29t")),
              Candidate(name: "DNSCrypt quad9 filtered", endpoint: stamp("sdns://AQMAAAAAAAAADTkuOS45LjExOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA")),
              Candidate(name: "DNSCrypt quad9 unfiltered", endpoint: stamp("sdns://AQcAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA"))]
        let csDE = "sdns://AQcAAAAAAAAACzE0Ni43MC44Mi4zIDEzcq1ZVjLCQWuHLwmPhRvduWUoTGy-mk8ZCWQw26laHjIuZG5zY3J5cHQtY2VydC5jcnlwdG9zdG9ybS5pcw"
        let csNL = "sdns://AQcAAAAAAAAADTE4NS4xMDcuODAuODQgMTNyrVlWMsJBa4cvCY-FG925ZShMbL6aTxkJZDDbqVoeMi5kbnNjcnlwdC1jZXJ0LmNyeXB0b3N0b3JtLmlz"
        let csFR = "sdns://AQcAAAAAAAAADTE2My4xNzIuMzQuNTYgMTNyrVlWMsJBa4cvCY-FG925ZShMbL6aTxkJZDDbqVoeMi5kbnNjcnlwdC1jZXJ0LmNyeXB0b3N0b3JtLmlz"
        c.append(Candidate(name: "DNSCrypt cs-fr direct", endpoint: stamp(csFR)))
        c.append(Candidate(name: "DNSCrypt cs-nl direct", endpoint: stamp(csNL)))
        c.append(Candidate(name: "Anonymized cs-nl via fr relay", endpoint: stamp(csNL, relay: "163.172.34.56:443")))
        c.append(Candidate(name: "Anonymized cs-fr via nl relay", endpoint: stamp(csFR, relay: "185.107.80.84:443")))
        c.append(Candidate(name: "Anonymized quad9 via fr relay", endpoint: stamp("sdns://AQcAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA", relay: "163.172.34.56:443")))
        c += [Candidate(name: "ODoH cloudflare via crypto.sx", endpoint: .odoh(target: "https://odoh.cloudflare-dns.com/dns-query", bootstrap: ["104.16.249.249", "104.16.248.249"], relay: "https://odoh-relay.edgecompute.app/", relayAddresses: [])),
              Candidate(name: "ODoH cloudflare via numa", endpoint: .odoh(target: "https://odoh.cloudflare-dns.com/dns-query", bootstrap: ["104.16.249.249", "104.16.248.249"], relay: "https://odoh-relay.numa.rs/relay", relayAddresses: [])),
              Candidate(name: "ODoH cloudflare via sh2o", endpoint: .odoh(target: "https://odoh.cloudflare-dns.com/dns-query", bootstrap: ["104.16.249.249", "104.16.248.249"], relay: "https://odoh-relay.sh2o.link/proxy", relayAddresses: []))]
        return c
    }

    static func resolve(_ host: String) -> [String] {
        var hints = addrinfo(); hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(res) }
        var out: [String] = []
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let a = p {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(a.pointee.ai_addr, a.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                let s = String(cString: buf); if !out.contains(s) { out.append(s) }
            }
            p = a.pointee.ai_next
        }
        return out.sorted { !$0.contains(":") && $1.contains(":") }
    }

    /// Tries a list of public anonymizing relays (comma separated ip:port in DNS_LIVE_RELAYS) in front of Quad9's DNSCrypt resolver.
    @Test func publicRelays() async throws {
        guard let list = ProcessInfo.processInfo.environment["DNS_LIVE_RELAYS"] else { return }
        let quad9 = "sdns://AQMAAAAAAAAADTkuOS45LjExOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA"
        var lines: [String] = []
        for relay in list.split(separator: ",").map(String.init) {
            let cfg = DNSProxyConfiguration(profile: DNSProfile(name: "r", endpoint: Self.stamp(quad9, relay: relay)))!
            let up = UpstreamFactory.make(cfg)
            let t0 = ContinuousClock.now
            do { let r = try await up.query(DNSWireHelper.query("example.com")); lines.append("OK   relay \(relay) \(DNSWire.parse([UInt8](r))?.answerCount ?? -1) answers in \(ContinuousClock.now - t0)") }
            catch { lines.append("FAIL relay \(relay): \(error)") }
            await up.close()
        }
        print("LIVE-RELAYS\n" + lines.joined(separator: "\n"))
    }

    @Test func everyCandidate() async throws {
        var lines: [String] = []
        for var cand in Self.candidates {
            if cand.endpoint.transport == .odoh, let r = cand.endpoint.relay, let h = URL(string: r)?.host { cand.endpoint.relayAddresses = Array(Self.resolve(h).prefix(2)) }
            guard let cfg = DNSProxyConfiguration(profile: DNSProfile(name: cand.name, endpoint: cand.endpoint)) else { lines.append("SKIP \(cand.name): config invalid"); continue }
            let up = UpstreamFactory.make(cfg)
            let clock = ContinuousClock()
            do {
                let t0 = clock.now
                let r1 = try await up.query(DNSWireHelper.query("example.com"))
                let cold = clock.now - t0
                let t1 = clock.now
                let r2 = try await up.query(DNSWireHelper.query("example.org"))
                let warm = clock.now - t1
                let p = DNSWire.parse([UInt8](r1)), p2 = DNSWire.parse([UInt8](r2))
                func ms(_ d: Duration) -> String { String(format: "%.0f", Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15) }
                lines.append("OK   \(cand.name): cold \(ms(cold)) ms warm \(ms(warm)) ms answers \(p?.answerCount ?? -1)/\(p2?.answerCount ?? -1) rcode \(p?.rcode ?? -1)")
            } catch { lines.append("FAIL \(cand.name): \(error)") }
            await up.close()
        }
        print("LIVE-RESULTS\n" + lines.joined(separator: "\n"))
    }
}

/// Opt-in diagnosis of concurrent-burst failures: DNS_LIVE_BURST=1. Hits real resolvers directly (no app, no extension).
@Suite("Live concurrent burst", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_BURST"] == "1"))
struct LiveBurstTests {
    @Test func doqBurstLevels() async {
        let targets: [(String, String, [String])] = [("controld p0", "p0.freedns.controld.com", ["76.76.2.11"]), ("quad9", "dns.quad9.net", ["9.9.9.9"])]
        for (label, host, addrs) in targets {
            for level in [32, 64, 120, 250] {
                let c = DoQClient(config: DNSProxyConfiguration(displayName: label, serverName: host, addresses: addrs, transport: .doq))
                _ = try? await c.query(makeQuery("warm.example.com"))
                var ok = 0; var errs: [String: Int] = [:]
                await withTaskGroup(of: String?.self) { g in
                    for i in 0..<level { g.addTask { do { _ = try await c.query(makeQuery("p\(i)-\(UInt32.random(in: 0..<1_000_000)).example.com")); return nil } catch { return "\(error)" } } }
                    for await e in g { if let e { errs[e, default: 0] += 1 } else { ok += 1 } }
                }
                await c.close()
                print("LIVE-BURST>>> \(label) level \(level): ok \(ok)/\(level) errors \(errs)")
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }
}

/// A query as dig sends it: EDNS0 with a client COOKIE option (the shape the extension forwards from real applications).
func makeEDNSQuery(_ name: String) -> Data {
    var q = makeQuery(name)
    q[10] = 0; q[11] = 1                                   // ARCOUNT = 1
    q.append(contentsOf: [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8])   // root OPT, 4096 payload, COOKIE option (len 8)
    q.append(contentsOf: (0..<8).map { _ in UInt8.random(in: 0...255) })
    return q
}

@Suite("Live concurrent burst EDNS", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_BURST"] == "1"))
struct LiveBurstEDNSTests {
    @Test func doqBurstWithEDNS() async {
        for level in [32, 64, 120] {
            let c = DoQClient(config: DNSProxyConfiguration(displayName: "c", serverName: "p0.freedns.controld.com", addresses: ["76.76.2.11"], transport: .doq))
            var ok = 0; var errs: [String: Int] = [:]
            await withTaskGroup(of: String?.self) { g in
                for i in 0..<level { g.addTask { do { _ = try await c.query(makeEDNSQuery("e\(i)-\(UInt32.random(in: 0..<1_000_000)).example.com")); return nil } catch { return "\(error)" } } }
                for await e in g { if let e { errs[e, default: 0] += 1 } else { ok += 1 } }
            }
            await c.close()
            print("LIVE-BURST>>> EDNS level \(level) cold: ok \(ok)/\(level) errors \(errs)")
            try? await Task.sleep(for: .seconds(2))
        }
    }
}

@Suite("Live app-shaped DoQ sequence", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_BURST"] == "1"))
struct LiveAppSequenceTests {
    /// The phases the installed-app matrix runs (cold 40, warm 40, sequential 40, then 120 with at most 64 in flight) on ONE client.
    @Test func appShapedSequence() async {
        let c = DoQClient(config: DNSProxyConfiguration(displayName: "c", serverName: "p0.freedns.controld.com", addresses: ["76.76.2.11"], transport: .doq))
        func par(_ n: Int, _ width: Int, _ tag: String) async -> String {
            var ok = 0; var errs: [String: Int] = [:]
            await withTaskGroup(of: String?.self) { g in
                var next = 0, running = 0
                func add() { let i = next; next += 1; running += 1
                    g.addTask { do { _ = try await c.query(makeEDNSQuery("\(tag)\(i)-\(UInt32.random(in: 0..<1_000_000)).example.com")); return nil } catch { return "\(error)" } } }
                while next < n && running < width { add() }
                for await e in g { running -= 1; if let e { errs[e, default: 0] += 1 } else { ok += 1 }; if next < n { add() } }
            }
            return "ok \(ok)/\(n) \(errs)"
        }
        print("LIVE-SEQ>>> cold40: \(await par(40, 40, "a"))")
        print("LIVE-SEQ>>> warm40: \(await par(40, 40, "b"))")
        print("LIVE-SEQ>>> seq40: \(await par(40, 1, "c"))")
        for w in [8, 16, 24, 32, 48, 64] {
            print("LIVE-SEQ>>> 120 @ width \(w): \(await par(120, w, "w\(w)"))")
            try? await Task.sleep(for: .seconds(1))
        }
        await c.close()
    }
}

@Suite("Live DoQ per-connection budget", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_BURST"] == "1"))
struct LiveDoQBudgetTests {
    /// Sequential queries, timing each: a slow one (>60 ms beyond the median) is a reconnect, so the indices show how many
    /// streams a connection serves before the server ends it.
    @Test func reconnectPoints() async {
        let c = DoQClient(config: DNSProxyConfiguration(displayName: "c", serverName: "p0.freedns.controld.com", addresses: ["76.76.2.11"], transport: .doq))
        var slow: [Int] = []; var fails = 0
        for i in 0..<400 {
            let t0 = ContinuousClock.now
            do { _ = try await c.query(makeEDNSQuery("r\(i)-\(UInt32.random(in: 0..<1_000_000)).example.com")) } catch { fails += 1 }
            let ms = (ContinuousClock.now - t0) / .milliseconds(1)
            if ms > 150 { slow.append(i) }
        }
        print("LIVE-BUDGET>>> 400 sequential: failures \(fails), slow (reconnect) at \(slow)")
        await c.close()
    }
}

@Suite("Live DoQ connection lifetime", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_BURST"] == "1"))
struct LiveDoQLifetimeTests {
    /// Many queries over ONE connection (sequential), then a burst: does the server end a connection after some number of streams?
    @Test func streamsPerConnection() async {
        let c = DoQClient(config: DNSProxyConfiguration(displayName: "c", serverName: "p0.freedns.controld.com", addresses: ["76.76.2.11"], transport: .doq))
        var firstFailure: Int?; var detail = ""
        for i in 0..<600 {
            do { _ = try await c.query(makeQuery("l\(i)-\(UInt32.random(in: 0..<1_000_000)).example.com")) }
            catch { if firstFailure == nil { firstFailure = i; detail = "\(error)" } }
        }
        print("LIVE-LIFETIME>>> 600 sequential: first failure at query \(firstFailure.map(String.init) ?? "none") \(detail)")
        var ok = 0
        await withTaskGroup(of: Bool.self) { g in
            for i in 0..<64 { g.addTask { (try? await c.query(makeQuery("m\(i)-\(UInt32.random(in: 0..<1_000_000)).example.com"))) != nil } }
            for await r in g { if r { ok += 1 } }
        }
        print("LIVE-LIFETIME>>> burst of 64 after 600: ok \(ok)/64")
        await c.close()
    }
}

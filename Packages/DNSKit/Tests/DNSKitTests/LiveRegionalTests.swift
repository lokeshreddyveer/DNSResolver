import Foundation
import Testing
@testable import DNSCore
@testable import DNSProviders
@testable import DNSProxyCore

/// Opt-in (DNS_LIVE_REGIONAL=1): the Batch E regional resolvers, one published address at a time, through the real clients.
/// Gentle on purpose: one connection per row, queries sent one after another with a pause, about 30 per row, never a burst;
/// several of these resolvers are run by volunteers. Every address is an IP literal from the operator's own page, so no name is
/// resolved to reach them and nothing is sent in cleartext. Results are evidence for the provider verification matrix, not a gate:
/// a provider that fails here is reported, not hidden.
@Suite("Live regional resolvers", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_REGIONAL"] == "1"))
struct LiveRegionalTests {
    struct Target: Sendable {
        var provider: String, location: String, serverName: String, path = "/dns-query"
        var addresses: [String]
        var claimed: [DNSTransport]                 // what the operator documents
        var probeUnclaimed: [DNSTransport] = []     // tried with one query only, to see whether an undocumented transport answers
        var baseline = false
    }

    struct Row: Codable {
        var provider: String, location: String, transport: String, family: String, address: String, claimed: Bool
        var status: String                          // PASS, FAIL, UNSUPPORTED (unclaimed and not answering)
        var client: String? = nil, negotiated: String? = nil, connections: UInt64? = nil
        var coldMs: Int? = nil, warmP50: Int? = nil, warmP95: Int? = nil, warmMax: Int? = nil, warmSent = 0, warmValid = 0, failures: [String: Int] = [:]
        var dnssecSignedAD: Bool? = nil, dnssecBogusServfail: Bool? = nil, ednsErrorOnBogus: Int? = nil
        var egress: [String]? = nil, egressAkamai: [String]? = nil, ecsForwarded: Bool? = nil, ecsToAkamaiDebug: Bool? = nil
        var nxdomainIntact: Bool? = nil, rootServerIntact: Bool? = nil
        var adsBlocked: Bool? = nil, adultBlocked: Bool? = nil, blockStyle: String? = nil
        var note: String? = nil
    }

    // MARK: - Targets (published addresses only; Batch E sources in the crosswalk §19)

    static let dns4euVariants: [(String, String, String, String)] = [
        ("Protective", "protective", "1", "201"), ("Child protection", "child", "12", "212"), ("Ad blocking", "noads", "13", "213"),
        ("Child protection and ad blocking", "child-noads", "11", "211"), ("Unfiltered", "unfiltered", "100", "200"),
    ]

    static var targets: [Target] {
        var t: [Target] = []
        for (name, host, a, b) in dns4euVariants {
            t.append(Target(provider: "DNS4EU", location: name, serverName: "\(host).joindns4.eu",
                            addresses: ["86.54.11.\(a)", "86.54.11.\(b)", "2a13:1001::86:54:11:\(a)", "2a13:1001::86:54:11:\(b)"],
                            claimed: [.https, .tls], probeUnclaimed: [.doq, .doh3]))
        }
        t.append(Target(provider: "Digitale Gesellschaft", location: "Zurich", serverName: "dns.digitale-gesellschaft.ch",
                        addresses: ["185.95.218.42", "185.95.218.43", "2a05:fc84::42", "2a05:fc84::43"], claimed: [.https, .tls, .doq, .doh3]))
        // FFMUC publishes one name per transport, all on the same four addresses.
        let ffmuc = ["5.1.66.255", "185.150.99.255", "2001:678:e68:f000::", "2001:678:ed0:f000::"]
        t.append(Target(provider: "FFMUC", location: "Munich/Vienna", serverName: "doh.ffmuc.net", addresses: ffmuc, claimed: [.https, .doh3]))
        t.append(Target(provider: "FFMUC", location: "Munich/Vienna", serverName: "dot.ffmuc.net", addresses: ffmuc, claimed: [.tls]))
        t.append(Target(provider: "FFMUC", location: "Munich/Vienna", serverName: "doq.ffmuc.net", addresses: ffmuc, claimed: [.doq]))
        t.append(Target(provider: "UncensoredDNS", location: "Copenhagen (unicast)", serverName: "unicast.uncensoreddns.org",
                        addresses: ["89.233.43.71", "2a01:3a0:53:53::"], claimed: [.https, .tls, .doq, .doh3]))
        t.append(Target(provider: "UncensoredDNS", location: "Anycast", serverName: "anycast.uncensoreddns.org",
                        addresses: ["91.239.100.100", "2001:67c:28a4::"], claimed: [.https, .tls, .doq, .doh3]))
        // DNS.SB global (xTom, Germany): published anycast addresses; doh.sb and dot.sb are its own names on those addresses.
        let dnssb = ["185.222.222.222", "45.11.45.11", "2a09::", "2a11::"]
        t.append(Target(provider: "DNS.SB", location: "Global anycast", serverName: "doh.sb", addresses: dnssb, claimed: [.https, .doh3]))
        t.append(Target(provider: "DNS.SB", location: "Global anycast", serverName: "dot.sb", addresses: dnssb, claimed: [.tls], probeUnclaimed: [.doq]))
        // LibreDNS (LibreOps, Greece; one server at Hetzner, Germany): investigated, its configuration says DNSSEC is not validated.
        let libre = ["116.202.176.26", "2a01:4f8:1c0c:8274::1"]
        t.append(Target(provider: "LibreDNS", location: "Germany (one server)", serverName: "doh.libredns.gr", addresses: libre,
                        claimed: [.https], probeUnclaimed: [.doh3]))
        t.append(Target(provider: "LibreDNS", location: "Germany (one server)", serverName: "dot.libredns.gr", addresses: libre,
                        claimed: [.tls], probeUnclaimed: [.doq]))
        // Baselines from the shipped catalog values.
        t.append(Target(provider: "Cloudflare", location: "Anycast", serverName: "cloudflare-dns.com", addresses: ["1.1.1.1", "2606:4700:4700::1111"],
                        claimed: [.https, .doh3], baseline: true))
        t.append(Target(provider: "Cloudflare", location: "Anycast", serverName: "one.one.one.one", addresses: ["1.1.1.1", "2606:4700:4700::1111"],
                        claimed: [.tls], baseline: true))
        t.append(Target(provider: "Quad9", location: "Anycast", serverName: "dns.quad9.net", addresses: ["9.9.9.9", "2620:fe::fe"],
                        claimed: [.https, .tls], baseline: true))
        t.append(Target(provider: "Control D", location: "Anycast (free, unfiltered)", serverName: "freedns.controld.com", path: "/p0",
                        addresses: ["76.76.2.11", "2606:1a40::11"], claimed: [.https], baseline: true))
        t.append(Target(provider: "Control D", location: "Anycast (free, unfiltered)", serverName: "p0.freedns.controld.com",
                        addresses: ["76.76.2.11", "2606:1a40::11"], claimed: [.tls, .doq], baseline: true))
        return t
    }

    /// Real names for the warm phase: Swiss, German, Danish, Austrian, EU, UK, US and Asian sites; DNSSEC-signed (.ch admin, .se,
    /// cloudflare.com, ietf.org) and unsigned; CDN-fronted and self-hosted.
    static let realWorld = [
        "www.admin.ch", "www.srf.ch", "www.bund.de", "www.spiegel.de", "www.dr.dk", "www.borger.dk", "www.orf.at", "europa.eu",
        "www.gov.uk", "www.bbc.co.uk", "www.wikipedia.org", "github.com", "www.apple.com", "www.ietf.org", "cloudflare.com",
        "www.nic.cz", "www.iis.se", "www.amazon.de", "www.nhk.or.jp", "www.ndtv.com",
    ]

    // MARK: - Wire helpers

    /// A recursive query with EDNS (1232) and the DO bit; `cd` sets Checking Disabled.
    static func query(_ name: String, type: UInt16 = 1, cd: Bool = false) -> [UInt8] {
        let id = UInt16.random(in: 1...65_535)
        var b: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, cd ? 0x10 : 0x00, 0, 1, 0, 0, 0, 0, 0, 1]
        for label in name.split(separator: ".") { b.append(UInt8(label.utf8.count)); b += Array(label.utf8) }
        b += [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
        b += [0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]   // root OPT: payload 1232, DO=1, no options
        return b
    }

    struct Answer { var rcode: Int; var ad: Bool; var a: [String]; var txt: [String]; var ede: Int?; var ms: Double }

    static func ask(_ u: any DNSUpstream, _ name: String, type: UInt16 = 1, cd: Bool = false) async -> Result<Answer, Error> {
        let q = query(name, type: type, cd: cd)
        guard let qp = DNSWire.parse(q) else { return .failure(DNSProxyError.badResponse) }
        let t0 = ContinuousClock.now
        do {
            let r = [UInt8](try await u.query(Data(q)))
            let d = ContinuousClock.now - t0
            let ms = Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15
            let p: DNSWire.Parsed
            switch DNSWire.verify(query: qp, reply: r) {
            case .answer(let x): p = x
            case .resolverError(_, let x): p = x
            case .invalid: return .failure(DNSProxyError.badResponse)
            }
            var a: [String] = [], txt: [String] = [], ede: Int? = nil
            for rec in p.records {
                let rd = Array(r[rec.rdataOffset..<(rec.rdataOffset + rec.rdataLength)])
                if rec.section == 0, rec.type == 1, rd.count == 4 { a.append(rd.map(String.init).joined(separator: ".")) }
                if rec.section == 0, rec.type == 28, rd.count == 16 {
                    a.append(stride(from: 0, to: 16, by: 2).map { String(UInt16(rd[$0]) << 8 | UInt16(rd[$0 + 1]), radix: 16) }.joined(separator: ":"))
                }
                if rec.section == 0, rec.type == 16 {
                    var i = 0, s = ""
                    while i < rd.count { let l = Int(rd[i]); s += String(decoding: rd[(i + 1)..<min(rd.count, i + 1 + l)], as: UTF8.self); i += 1 + l }
                    txt.append(s)
                }
                if rec.type == 41 {
                    var i = 0
                    while i + 4 <= rd.count {
                        let code = Int(rd[i]) << 8 | Int(rd[i + 1]), len = Int(rd[i + 2]) << 8 | Int(rd[i + 3])
                        if code == 15, len >= 2, i + 6 <= rd.count { ede = Int(rd[i + 4]) << 8 | Int(rd[i + 5]) }
                        i += 4 + len
                    }
                }
            }
            return .success(Answer(rcode: p.fullRcode, ad: p.flags & 0x0020 != 0, a: a, txt: txt, ede: ede, ms: ms))
        } catch { return .failure(error) }
    }

    static func config(_ t: Target, _ transport: DNSTransport, _ address: String) -> DNSProxyConfiguration {
        let port: UInt16 = (transport == .https || transport == .doh3) ? 443 : 853
        return DNSProxyConfiguration(displayName: t.provider, serverName: t.serverName, addresses: [address], port: port,
                                     transport: transport, path: t.path)
    }

    /// Clients that negotiate nothing at run time: what they can only have spoken if they answered at all.
    static func fixedProtocol(_ t: DNSTransport) -> String? {
        switch t {
        case .doh3: "HTTP/3 (QUIC, ALPN h3; the client has no TCP path)"
        case .doq: "DoQ (QUIC, ALPN doq)"
        case .tls: "DoT (TLS over TCP, no ALPN)"
        default: nil
        }
    }

    static func pause() async { try? await Task.sleep(for: .milliseconds(250)) }

    static func run(_ t: Target, _ transport: DNSTransport, _ address: String, claimed: Bool, warm: Int) async -> Row {
        var row = Row(provider: t.provider, location: t.location, transport: transport.shortName, family: address.contains(":") ? "IPv6" : "IPv4",
                      address: address, claimed: claimed, status: "FAIL")
        let u = UpstreamFactory.makeSingle(config(t, transport, address))
        row.client = String(describing: type(of: u))
        // Cold: the first query pays for the connection and handshake.
        switch await ask(u, "example.com") {
        case .success(let a) where a.rcode == 0 && !a.a.isEmpty: row.coldMs = Int(a.ms)
        case .success(let a): row.note = "cold rcode \(a.rcode)"
        case .failure(let e): row.failures[FailureCause.classify(e), default: 0] += 1
        }
        if row.coldMs == nil {
            await u.close()
            row.status = claimed ? "FAIL" : "UNSUPPORTED"
            return row
        }
        if !claimed { row.status = "ANSWERS-UNDOCUMENTED"; row.negotiated = await u.negotiatedDetail() ?? Self.fixedProtocol(transport); await u.close(); return row }
        // Warm: same connection, one at a time, through a fixed mix of real names from several countries, signed and unsigned zones,
        // CDNs and government sites (the same list, in the same order, for every row so rows compare).
        var ms: [Double] = []
        for i in 0..<warm {
            await pause(); row.warmSent += 1
            let name = Self.realWorld[i % Self.realWorld.count]
            switch await ask(u, name) {
            case .success(let a) where a.rcode == 0 && !a.a.isEmpty: row.warmValid += 1; ms.append(a.ms)
            case .success(let a): row.failures["\(name): rcode \(a.rcode)\(a.a.isEmpty && a.rcode == 0 ? " no address" : "")", default: 0] += 1
            case .failure(let e): row.failures[FailureCause.classify(e), default: 0] += 1
            }
        }
        ms.sort()
        if !ms.isEmpty {
            row.warmP50 = Int(ms[ms.count / 2]); row.warmP95 = Int(ms[min(ms.count - 1, Int(Double(ms.count) * 0.95))]); row.warmMax = Int(ms.last!)
        }
        // DNSSEC: a signed zone must come back authenticated; a deliberately broken one must fail.
        func check(_ name: String, type: UInt16 = 1, _ label: String) async -> Answer? {
            await pause()
            switch await ask(u, name, type: type) {
            case .success(let a): return a
            case .failure(let e): row.failures["check \(label): \(FailureCause.classify(e))", default: 0] += 1; return nil
            }
        }
        if let a = await check("cloudflare.com", "signed") { row.dnssecSignedAD = a.ad }
        if let a = await check("dnssec-failed.org", "bogus") { row.dnssecBogusServfail = a.rcode == 2; row.ednsErrorOnBogus = a.ede }
        // Egress and ECS: Google's echo name reports the resolver's address and any client subnet the resolver forwarded.
        if let a = await check("o-o.myaddr.l.google.com", type: 16, "egress") {
            row.egress = a.txt.filter { !$0.hasPrefix("edns0-client-subnet") }
            row.ecsForwarded = a.txt.contains { $0.hasPrefix("edns0-client-subnet") }
        }
        // A second witness: Akamai's debug echo name reports the client subnet it received, if any. Kept apart from `ecsForwarded`:
        // Cloudflare documents sending ECS to this one debug name only (developers.cloudflare.com/1.1.1.1/faq), not to real sites.
        if let a = await check("whoami.ds.akahelp.net", type: 16, "akamai-echo") {
            row.ecsToAkamaiDebug = a.txt.contains(where: { $0.hasPrefix("ecs") })
            row.egressAkamai = a.txt.filter { $0.hasPrefix("ns") || $0.hasPrefix("ip") }
        }
        // Integrity: an unregistered .com name stays NXDOMAIN (not redirected to a search or block page; example.com is not used
        // because its operator now answers NOERROR with no data for every name); a fixed, well-known address is not rewritten.
        let nx = "dnsresolver-nx-" + String((0..<16).map { _ in "abcdefghijklmnopqrstuvwxyz0123456789".randomElement()! }) + ".com"
        if let a = await check(nx, "nxdomain") { row.nxdomainIntact = a.rcode == 3 && a.a.isEmpty }
        if let a = await check("a.root-servers.net", "root") { row.rootServerIntact = a.a == ["198.41.0.4"] }
        // Filtering: an ad name and an adult name; how a block is expressed (NXDOMAIN, null address, or a block page address).
        func blocked(_ a: Answer) -> (Bool, String?) {
            if a.rcode == 3 { return (true, "NXDOMAIN") }
            if a.rcode == 5 { return (true, "REFUSED") }
            if a.a.contains("0.0.0.0") || a.a.contains("0:0:0:0:0:0:0:0") { return (true, "null address") }
            return (false, nil)
        }
        // pagead2.googlesyndication.com resolves on unfiltered resolvers (checked against the baselines in the same run) and is on
        // the common ad lists; ads.doubleclick.net is not used because it is NXDOMAIN everywhere now.
        if let a = await check("pagead2.googlesyndication.com", "ads") { let b = blocked(a); row.adsBlocked = b.0; row.blockStyle = b.1 ?? row.blockStyle }
        if let a = await check("pornhub.com", "adult") {
            let b = blocked(a); row.adultBlocked = b.0
            // A filter that answers with its own block page address rather than a null answer: report the address as a note.
            if !b.0, t.provider == "DNS4EU", t.location.contains("Child"), let first = a.a.first { row.note = "adult answer \(first)" }
            row.blockStyle = b.1 ?? row.blockStyle
        }
        row.negotiated = await u.negotiatedDetail() ?? Self.fixedProtocol(transport)
        row.connections = await u.transportSnapshot()?.connectionsOpened
        await u.close()
        row.status = row.warmValid == row.warmSent && row.dnssecBogusServfail == true ? "PASS" : "FAIL"
        return row
    }

    /// DNS_REGIONAL_COLD=N: N fresh connections per selected row, DNS_REGIONAL_COLD_GAP seconds apart (default 30), one query
    /// each. Separates a resolver that is flaky on new connections from one that failed once.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_REGIONAL_COLD"] != nil)) func coldConnectionReliability() async throws {
        let env = ProcessInfo.processInfo.environment
        let n = Int(env["DNS_REGIONAL_COLD"] ?? "") ?? 5, gap = Int(env["DNS_REGIONAL_COLD_GAP"] ?? "") ?? 30
        let only = env["DNS_REGIONAL_ONLY"], onlyT = env["DNS_REGIONAL_TRANSPORT"], onlyFamily = env["DNS_REGIONAL_FAMILY"]
        var lines: [String] = []
        for t in Self.targets where only == nil || t.provider.hasPrefix(only!) {
            for address in t.addresses where onlyFamily == nil || (onlyFamily == "IPv6") == address.contains(":") {
                for transport in t.claimed where onlyT == nil || transport.shortName == onlyT {
                    var ok = 0, ms: [Int] = [], why: [String: Int] = [:]
                    for i in 0..<n {
                        if i > 0 { try? await Task.sleep(for: .seconds(gap)) }
                        let u = UpstreamFactory.makeSingle(Self.config(t, transport, address))
                        switch await Self.ask(u, "example.com") {
                        case .success(let a) where a.rcode == 0 && !a.a.isEmpty: ok += 1; ms.append(Int(a.ms))
                        case .success(let a): why["rcode \(a.rcode)", default: 0] += 1
                        case .failure(let e): why[FailureCause.classify(e), default: 0] += 1
                        }
                        await u.close()
                    }
                    lines.append("\(t.provider) | \(t.location) | \(transport.shortName) | \(address.contains(":") ? "IPv6" : "IPv4") | cold ok \(ok)/\(n) | ms \(ms) | \(why)")
                }
            }
        }
        print("LIVE-REGIONAL-COLD>>>\n" + lines.joined(separator: "\n"))
        if let out = env["DNS_REGIONAL_OUT"] { try (lines.joined(separator: "\n") + "\n").write(toFile: out, atomically: true, encoding: .utf8) }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_REGIONAL_COLD"] == nil)) func regionalResolvers() async throws {
        let env = ProcessInfo.processInfo.environment
        let only = env["DNS_REGIONAL_ONLY"]                       // optional provider-name prefix
        let warm = Int(env["DNS_REGIONAL_WARM"] ?? "") ?? 20
        let started = Date()
        var rows: [Row] = []
        let onlyT = env["DNS_REGIONAL_TRANSPORT"]                 // optional transport short name, e.g. DoT
        let onlyFamily = env["DNS_REGIONAL_FAMILY"]               // optional IPv4 or IPv6
        let baselines = env["DNS_REGIONAL_BASELINES"] != "0"      // 0: skip the Cloudflare, Quad9 and Control D comparison rows
        for t in Self.targets where (only == nil || t.provider.hasPrefix(only!)) && (baselines || !t.baseline) {
            for address in t.addresses where onlyFamily == nil || (onlyFamily == "IPv6") == address.contains(":") {
                for transport in t.claimed where onlyT == nil || transport.shortName == onlyT {
                    rows.append(await Self.run(t, transport, address, claimed: true, warm: warm))
                }
                for transport in t.probeUnclaimed where onlyT == nil || transport.shortName == onlyT {
                    rows.append(await Self.run(t, transport, address, claimed: false, warm: 0))
                }
            }
        }
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let lines = rows.compactMap { (try? enc.encode($0)).flatMap { String(data: $0, encoding: .utf8) } }
        print("LIVE-REGIONAL>>>\n" + lines.joined(separator: "\n"))
        let summary = "LIVE-REGIONAL-SUMMARY>>> rows=\(rows.count) PASS=\(rows.filter { $0.status == "PASS" }.count) "
            + "FAIL=\(rows.filter { $0.status == "FAIL" }.count) UNSUPPORTED=\(rows.filter { $0.status == "UNSUPPORTED" }.count) "
            + "UNDOCUMENTED-ANSWERS=\(rows.filter { $0.status == "ANSWERS-UNDOCUMENTED" }.count) seconds=\(Int(Date().timeIntervalSince(started)))"
        print(summary)
        if let out = env["DNS_REGIONAL_OUT"] {
            try (lines.joined(separator: "\n") + "\n").write(toFile: out, atomically: true, encoding: .utf8)
            try (summary + "\n").write(toFile: out + ".summary", atomically: true, encoding: .utf8)
        }
        #expect(!rows.isEmpty, "the filter matched no provider")
        #expect(rows.contains { $0.status == "PASS" }, "no resolver answered validly over any transport")
    }
}

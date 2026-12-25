import DNSCore
import DNSFilterCore
import Foundation
import Persistence
import Testing
@testable import DNSProxyCore

/// Phase 4 Batch F, live (DNS_LIVE_ROUTING=1): domain routes, exceptions, filtering and private-domain isolation in the real pipeline,
/// with real encrypted resolvers run by large operators (Quad9 as the main resolver, Cloudflare and Google as route targets), and,
/// when DNS_LIVE_OWNER_PROFILE=1, the owner's saved custom DoH profile as one more target (read from the app's preferences, never
/// written; its URL is never printed or stored).
///
/// The question is not whether a lookup answers but which resolver handled it. Three witnesses:
/// 1. each route target's client is wrapped by a recorder that notes every query name handed to it (memory only);
/// 2. nettop of this process: the remote endpoints that carried bytes, and no port-53 flow;
/// 3. the operators' own echo names (Google `o-o.myaddr.l.google.com`, Akamai `whoami.ds.akahelp.net`) report the egress address of
///    whichever resolver asked them; routed through the pipeline and checked against the operators' published address lists
///    (Cloudflare, Google) or, for Quad9, which publishes none, the registry blocks holding its egress (ARIN RDAP, saved with them).
///    Client-subnet values in those answers are dropped (they would describe this Mac's network).
///
/// Gentle: one query at a time, 250 ms apart, about 120 queries in all, the cache off so each name really goes upstream once.
@Suite("Live routing", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_ROUTING"] == "1"), .serialized)
struct LiveRoutingTests {
    // MARK: Resolvers

    static let quad9 = DNSProxyConfiguration(displayName: "Quad9", serverName: "dns.quad9.net", addresses: ["9.9.9.9"], port: 443,
                                             transport: .https, path: "/dns-query")
    static let cloudflare = DNSProxyConfiguration(displayName: "Cloudflare", serverName: "one.one.one.one", addresses: ["1.1.1.1"], port: 853,
                                                  transport: .tls)
    static let google = DNSProxyConfiguration(displayName: "Google", serverName: "dns.google", addresses: ["8.8.8.8"], port: 443,
                                              transport: .https, path: "/dns-query")

    /// Where `ProfileStore` keeps custom profiles (`LiveRoutingIsolationTests` checks it).
    static let profilesKey = "profiles.custom"

    /// The owner's saved custom DoH profile, read-only. nil unless asked for, or when none is saved.
    static func ownerProfile() -> DNSProxyConfiguration? {
        guard ProcessInfo.processInfo.environment["DNS_LIVE_OWNER_PROFILE"] == "1" else { return nil }
        return firstCustomDoH(readingOnly: "com.dnsresolver.app")
    }

    /// `ProfileStore.load()` can write: it keeps an `.unreadable-backup` of data it cannot fully read and rewrites a legacy
    /// array in the current format. So it never runs on the source domain: the stored bytes are decoded with
    /// `ProfileStore.profiles(in:)`, which writes nowhere. (Build 68 re-audit: the earlier copy into a throwaway suite's registration
    /// domain was not private to that suite: the registration domain is shared by every `UserDefaults` in the process, so the bytes
    /// showed through every other suite and `.standard` for the rest of the run, and a later test's fresh store read them.)
    static func firstCustomDoH(readingOnly domain: String) -> DNSProxyConfiguration? {
        guard let stored = UserDefaults(suiteName: domain)?.data(forKey: profilesKey) else { return nil }
        for p in ProfileStore.profiles(in: stored) where p.providerID == nil && p.endpoint.transport == .https {
            guard let v = try? DNSValidator.validate(p), var c = DNSProxyConfiguration(profile: v) else { continue }
            c.displayName = "Owner"
            return c
        }
        return nil
    }

    // MARK: Recorder

    final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [String: [String]] = [:]
        func add(_ upstream: String, _ name: String) { lock.withLock { seen[name, default: []].append(upstream) } }
        func upstreams(_ name: String) -> [String] { lock.withLock { seen[name] ?? [] } }
        func reset() { lock.withLock { seen = [:] } }
    }

    struct Recorded: DNSUpstream {
        let name: String, inner: any DNSUpstream, log: Recorder
        func query(_ message: Data) async throws -> Data {
            log.add(name, LiveRoutingTests.qname(message))
            return try await inner.query(message)
        }
        func close() async { await inner.close() }
        func negotiatedDetail() async -> String? { await inner.negotiatedDetail() }
        func networkPathChanged() async { await inner.networkPathChanged() }
        var zeroesMessageID: Bool { inner.zeroesMessageID }
    }

    /// The pipeline seen as an upstream, so the shared wire helpers ask through it.
    struct Through: DNSUpstream {
        let p: DNSFilterPipeline
        func query(_ message: Data) async throws -> Data {
            guard let r = await p.resolve(message) else { throw DNSProxyError.badResponse }
            return r
        }
        func close() async {}
    }

    static func qname(_ m: Data) -> String {
        let b = [UInt8](m)
        var i = 12, labels: [String] = []
        while i < b.count, b[i] != 0, b[i] < 64, labels.count < 128 {
            let l = Int(b[i]); guard i + 1 + l <= b.count else { break }
            labels.append(String(decoding: b[(i + 1)..<(i + 1 + l)], as: UTF8.self).lowercased()); i += 1 + l
        }
        return labels.joined(separator: ".")
    }

    // MARK: Domains

    /// 66 public sites, 22 per resolver, from many countries and kinds (news, government, standards bodies, software, commerce,
    /// CDN-fronted and self-hosted, DNSSEC-signed and unsigned). Odd positions are asked with "www.", even ones at the apex.
    static let viaCloudflare = ["wikipedia.org", "github.com", "bbc.co.uk", "spiegel.de", "lemonde.fr", "corriere.it", "elpais.com", "nos.nl",
                                "nrk.no", "yle.fi", "svt.se", "dr.dk", "orf.at", "srf.ch", "rte.ie", "publico.pt", "onet.pl", "idnes.cz",
                                "index.hu", "hurriyet.com.tr", "ynet.co.il", "aljazeera.com"]
    static let viaGoogle = ["yahoo.co.jp", "nhk.or.jp", "naver.com", "daum.net", "qq.com", "baidu.com", "sina.com.cn", "ndtv.com",
                            "thehindu.com", "dawn.com", "abc.net.au", "stuff.co.nz", "cbc.ca", "globo.com", "clarin.com", "eltiempo.com",
                            "elcomercio.pe", "emol.com", "news24.com", "nation.africa", "straitstimes.com", "kompas.com"]
    static let viaMain = ["apple.com", "microsoft.com", "amazon.com", "mozilla.org", "ietf.org", "iana.org", "w3.org", "debian.org",
                          "kernel.org", "python.org", "nasa.gov", "usa.gov", "europa.eu", "gov.uk", "admin.ch", "bund.de", "gouv.fr",
                          "nic.cz", "iis.se", "cloudflare.com", "ripe.net", "arin.net"]
    /// Sites routed to the owner's profile, when it is used (taken from the main list's end, so they are not asked twice).
    static let viaOwner = ["ripe.net", "arin.net", "iis.se", "nic.cz"]

    static func asked(_ list: [String]) -> [String] { list.enumerated().map { $0.offset % 2 == 1 ? "www." + $0.element : $0.element } }

    /// Controlled names: (name, query type, who must handle it). "local" means no resolver at all.
    static let controlled: [(String, UInt16, String)] = [
        ("example.org", 1, "Cloudflare"),                 // broad route
        ("www.example.org", 1, "Google"),                 // exact route inside it
        ("a.www.example.org", 1, "Cloudflare"),           // an exact route does not take the names below it
        ("vpn.example.org", 1, "local"),                  // declared private domain inside a public route: refused, never sent
        ("host.vpn.example.org", 1, "local"),
        ("example.net", 1, "Quad9"),                      // subdomains-only route: the apex stays with the main resolver
        ("www.example.net", 1, "Google"),
        ("example.com", 1, "Cloudflare"),
        ("www.example.com", 1, "Google"),                 // an exception that uses another resolver outranks the route
        ("doubleclick.net", 1, "local"),                  // blocked by the filter
        ("ad.doubleclick.net", 1, "Quad9"),               // allowed past the filter by a local exception; no route
        ("pagead2.googlesyndication.com", 1, "local"),    // blocked although routed: a route never bypasses filtering
        ("localhost", 1, "local"),
        ("nas.home.arpa", 1, "local"),
    ]

    // MARK: Pipeline

    static func pipeline(_ log: Recorder, owner: DNSProxyConfiguration?, extraRoutes: [DomainRoute] = [], main: Bool = true) -> (DNSFilterPipeline, CompiledRoutes) {
        var routes: [DomainRoute] = []
        if main {
            routes += viaCloudflare.map { DomainRoute(domain: $0, network: .publicInternet, target: "Cloudflare") }
            routes += viaGoogle.map { DomainRoute(domain: $0, network: .publicInternet, target: "Google") }
            if owner != nil { routes += viaOwner.map { DomainRoute(domain: $0, network: .publicInternet, target: "Owner") } }
            routes += [DomainRoute(domain: "example.org", network: .publicInternet, target: "Cloudflare"),
                       DomainRoute(domain: "www.example.org", match: .exact, network: .publicInternet, target: "Google"),
                       DomainRoute(domain: "example.net", match: .subdomainsOnly, network: .publicInternet, target: "Google"),
                       DomainRoute(domain: "example.com", network: .publicInternet, target: "Cloudflare"),
                       DomainRoute(domain: "googlesyndication.com", network: .publicInternet, target: "Cloudflare")]
        }
        routes += extraRoutes
        var targets = ["Cloudflare": cloudflare, "Google": google]
        if let owner { targets["Owner"] = owner }
        let exceptions = main ? [DomainException(id: "U", domain: "www.example.com", kind: .upstream, target: "Google", expiry: nil),
                                 DomainException(id: "L", domain: "ad.doubleclick.net", kind: .local, expiry: nil)] : []
        let policy = RoutingPolicy(routes: routes, targets: targets, exceptions: exceptions)
        let built = RouteCompiler.compile(policy, previous: .empty, make: { c in
            Recorded(name: c.displayName, inner: UpstreamFactory.makeSingle(c), log: log)
        })
        let p = DNSFilterPipeline(upstream: Recorded(name: "Quad9", inner: UpstreamFactory.makeSingle(quad9), log: log))
        p.setPolicy(filter: compiled("||doubleclick.net^\n||googlesyndication.com^\n"),
                    runtime: FilterSettings.Runtime(enabled: true, blockMode: .nxdomain, cacheEnabled: false), routes: built.routes)
        if main { p.setDiscoveredPrivateDomains(["vpn.example.org"]) }
        return (p, built.routes)
    }

    // MARK: nettop

    struct Flow { var proto: String, remote: String, port: Int, bytesIn: Int, bytesOut: Int }

    /// This process's flows with their remote endpoint and byte counts (`nettop -L 1 -n -x -p <pid>`).
    /// nettop writes an IPv4 endpoint as `address:port` and an IPv6 one as `address.port`; `*.*` is a socket with no peer.
    static func endpoint(_ s: Substring, v6: Bool) -> (String, Int)? {
        guard let cut = s.lastIndex(of: v6 ? "." : ":"), let port = Int(s[s.index(after: cut)...]) else { return nil }
        return (String(s[..<cut]), port)
    }

    static func flows(saveTo path: String?) -> (flows: [Flow], raw: String, unread: [String]) {
        let t = Process(); t.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        t.arguments = ["-L", "1", "-n", "-x", "-p", String(ProcessInfo.processInfo.processIdentifier), "-J", "bytes_in,bytes_out"]
        let out = Pipe(); t.standardOutput = out; t.standardError = Pipe()
        guard (try? t.run()) != nil else { return ([], "nettop did not start", []) }
        let data = out.fileHandleForReading.readDataToEndOfFile(); t.waitUntilExit()
        let raw = String(decoding: data, as: UTF8.self)
        if let path { try? raw.write(toFile: path, atomically: true, encoding: .utf8) }
        var list: [Flow] = [], unread: [String] = []
        for line in raw.split(separator: "\n") {
            let cols = line.split(separator: ",", omittingEmptySubsequences: false)
            guard cols.count >= 3, let sep = cols[0].range(of: "<->") else { continue }
            let proto = String(cols[0].prefix(4))
            let remote = cols[0][sep.upperBound...]
            if remote == "*.*" { continue }
            guard let (address, port) = endpoint(remote, v6: proto.hasSuffix("6")) else { unread.append(String(line)); continue }
            list.append(Flow(proto: proto, remote: address, port: port, bytesIn: Int(cols[1]) ?? 0, bytesOut: Int(cols[2]) ?? 0))
        }
        return (list, raw, unread)
    }

    // MARK: Published ranges

    struct CIDR {
        let bytes: [UInt8], bits: Int
        init?(_ s: String) {
            let parts = s.trimmingCharacters(in: .whitespaces).split(separator: "/")
            guard parts.count == 2, let b = CIDR.address(String(parts[0])), let n = Int(parts[1]), n >= 0, n <= b.count * 8 else { return nil }
            bytes = b; bits = n
        }
        static func address(_ s: String) -> [UInt8]? {
            var v4 = in_addr(), v6 = in6_addr()
            if inet_pton(AF_INET, s, &v4) == 1 { return withUnsafeBytes(of: &v4) { Array($0) } }
            if inet_pton(AF_INET6, s, &v6) == 1 { return withUnsafeBytes(of: &v6) { Array($0) } }
            return nil
        }
        func contains(_ ip: String) -> Bool {
            guard let a = CIDR.address(ip), a.count == bytes.count else { return false }
            var left = bits, i = 0
            while left > 0 {
                let mask: UInt8 = left >= 8 ? 0xFF : ~(0xFF >> UInt8(left))
                if a[i] & mask != bytes[i] & mask { return false }
                left -= 8; i += 1
            }
            return true
        }
    }

    static func publishedRanges(_ folder: String?) -> [String: [CIDR]] {
        guard let folder else { return [:] }
        var out: [String: [CIDR]] = [:]
        let cf = ["cloudflare-v4.txt", "cloudflare-v6.txt"].compactMap { try? String(contentsOfFile: folder + "/" + $0, encoding: .utf8) }
        out["Cloudflare"] = cf.flatMap { $0.split(separator: "\n").compactMap { CIDR(String($0)) } }
        // Quad9 publishes no list: the registry blocks (ARIN RDAP) holding the egress addresses it showed, saved with the records.
        if let q = try? String(contentsOfFile: folder + "/quad9-registry.txt", encoding: .utf8) {
            out["Quad9"] = q.split(separator: "\n").filter { !$0.hasPrefix("#") }.compactMap { CIDR(String($0)) }
        }
        struct Google: Decodable { struct P: Decodable { let ipv4Prefix: String?; let ipv6Prefix: String? }; let prefixes: [P] }
        if let d = FileManager.default.contents(atPath: folder + "/google-publicdns.json"), let g = try? JSONDecoder().decode(Google.self, from: d) {
            out["Google"] = g.prefixes.compactMap { ($0.ipv4Prefix ?? $0.ipv6Prefix).flatMap(CIDR.init) }
        }
        return out.filter { !$0.value.isEmpty }
    }

    // MARK: The round

    struct Row: Codable { var name: String; var expected: String; var handledBy: [String]; var rcode: Int?; var addresses: Int; var ms: Int?; var cause: String? }

    @Test func eachNameIsHandledByTheResolverItIsRoutedTo() async throws {
        let env = ProcessInfo.processInfo.environment
        let out = env["DNS_LIVE_ROUTING_OUT"]
        var lines: [String] = []
        func log(_ s: String) { print("LR>>> " + s); lines.append(s) }
        let owner = Self.ownerProfile()
        log("owner profile: \(owner.map { "used (\($0.serverName), \($0.addresses.joined(separator: " ")))" } ?? "not used")")

        let rec = Recorder()
        let (p, _) = Self.pipeline(rec, owner: owner)
        let through = Through(p: p)
        var plan: [(String, UInt16, String)] = []
        let mainList = owner == nil ? Self.viaMain : Self.viaMain.filter { !Self.viaOwner.contains($0) }
        plan += Self.asked(Self.viaCloudflare).map { ($0, 1, "Cloudflare") }
        plan += Self.asked(Self.viaGoogle).map { ($0, 1, "Google") }
        plan += Self.asked(mainList).map { ($0, 1, "Quad9") }
        if owner != nil { plan += Self.asked(Self.viaOwner).map { ($0, 1, "Owner") } }
        plan += Self.controlled

        var rows: [Row] = []
        for (name, type, expected) in plan {
            await LiveRegionalTests.pause()
            var row = Row(name: name, expected: expected, handledBy: [], rcode: nil, addresses: 0, ms: nil, cause: nil)
            switch await LiveRegionalTests.ask(through, name, type: type) {
            case .success(let a): row.rcode = a.rcode; row.addresses = a.a.count; row.ms = Int(a.ms)
            case .failure(let e): row.cause = FailureCause.classify(e)
            }
            row.handledBy = rec.upstreams(name)
            rows.append(row)
        }
        let net = Self.flows(saveTo: out.map { $0 + ".nettop.txt" })

        // Attribution: each name reached its own resolver and no other; local names reached none.
        var wrong: [String] = []
        for r in rows {
            let ok = r.expected == "local" ? r.handledBy.isEmpty : (!r.handledBy.isEmpty && r.handledBy.allSatisfy { $0 == r.expected })
            if !ok { wrong.append("\(r.name): expected \(r.expected), handled by \(r.handledBy)") }
            log("\(ok ? "OK  " : "FAIL") \(r.name) → \(r.handledBy.isEmpty ? "none" : r.handledBy.joined(separator: ",")) (expected \(r.expected)) rcode=\(r.rcode.map(String.init) ?? "-") addrs=\(r.addresses) ms=\(r.ms.map(String.init) ?? "-")\(r.cause.map { " cause=\($0)" } ?? "")")
        }
        #expect(wrong.isEmpty, "\(wrong)")
        let publicRows = rows.filter { $0.expected != "local" && !Self.controlled.map(\.0).contains($0.name) }
        let answered = publicRows.filter { $0.rcode == 0 && $0.addresses > 0 }.count
        log("public names: \(publicRows.count), answered with an address: \(answered), other: \(publicRows.filter { !($0.rcode == 0 && $0.addresses > 0) }.map { "\($0.name) rcode=\($0.rcode.map(String.init) ?? "-")\($0.cause.map { " " + $0 } ?? "")" })")
        #expect(publicRows.count >= 60)
        #expect(answered >= 60, "at least 60 public names must really be answered")
        // Local outcomes as the security boundaries require.
        func rc(_ n: String) -> Int? { rows.first { $0.name == n }?.rcode }
        #expect(rc("doubleclick.net") == 3 && rc("pagead2.googlesyndication.com") == 3, "blocked names are answered locally (NXDOMAIN)")
        #expect(rc("vpn.example.org") == 5 && rc("host.vpn.example.org") == 5, "a declared private domain is refused, not sent")

        // nettop: bytes went to exactly the configured resolvers; nothing on port 53.
        let carrying = net.flows.filter { $0.bytesIn > 0 || $0.bytesOut > 0 }
        for f in carrying { log("flow \(f.proto) \(f.remote):\(f.port) in=\(f.bytesIn) out=\(f.bytesOut)") }
        var expectedEndpoints: Set<String> = ["9.9.9.9:443", "1.1.1.1:853", "8.8.8.8:443"]
        if let owner { expectedEndpoints.formUnion(owner.addresses.map { "\($0):\(owner.port)" }) }
        let seen = Set(carrying.map { "\($0.remote):\($0.port)" })
        #expect(!net.flows.isEmpty, "nettop listed this process's flows")
        #expect(net.unread.isEmpty, "every nettop flow line was read: \(net.unread)")
        #expect(net.flows.allSatisfy { $0.port != 53 }, "no port-53 flow")
        #expect(seen.isSubset(of: expectedEndpoints), "unexpected endpoints: \(seen.subtracting(expectedEndpoints))")
        for e in ["9.9.9.9:443", "1.1.1.1:853", "8.8.8.8:443"] { #expect(seen.contains(e), "\(e) carried the routed queries") }
        if let owner { #expect(owner.addresses.contains { seen.contains("\($0):\(owner.port)") }, "the owner's profile carried its routed queries") }
        p.stop()

        // Echo names: the egress each resolver uses, asked directly and through a route to it.
        let echoes: [(String, UInt16)] = [("o-o.myaddr.l.google.com", 16), ("whoami.ds.akahelp.net", 16)]
        func egress(_ a: LiveRegionalTests.Answer) -> [String] {
            a.txt.filter { !$0.hasPrefix("edns0-client-subnet") && !$0.hasPrefix("ecs") && !$0.hasPrefix("ip") }
                 .map { $0.hasPrefix("ns") ? String($0.dropFirst(2)).trimmingCharacters(in: .whitespaces) : $0 }
        }
        // The operators' published address lists (DNS_LIVE_RANGES: a folder holding cloudflare-v4.txt and cloudflare-v6.txt from
        // cloudflare.com/ips, and google-publicdns.json from gstatic.com/ipranges, the list Google's Public DNS FAQ names for the
        // addresses its resolvers query from); for Quad9, which publishes none, quad9-registry.txt (ARIN RDAP blocks, records alongside).
        let ranges = Self.publishedRanges(env["DNS_LIVE_RANGES"])
        log("published ranges: Cloudflare \(ranges["Cloudflare"]?.count ?? 0), Google \(ranges["Google"]?.count ?? 0), Quad9 registry \(ranges["Quad9"]?.count ?? 0)")
        func publishedOwner(_ ip: String) -> String? { ranges.first { $0.value.contains { $0.contains(ip) } }?.key }
        var direct: [String: Set<String>] = [:]
        for (label, cfg) in [("Quad9", Self.quad9), ("Cloudflare", Self.cloudflare), ("Google", Self.google)] {
            let u = UpstreamFactory.makeSingle(cfg)
            for (n, t) in echoes {
                await LiveRegionalTests.pause()
                if case .success(let a) = await LiveRegionalTests.ask(u, n, type: t) { direct[label, default: []].formUnion(egress(a)) }
            }
            await u.close()
            log("echo direct \(label): \(direct[label, default: []].sorted())")
        }
        for target in ["Cloudflare", "Google", "Quad9"] {
            let echoRec = Recorder()
            let extra = target == "Quad9" ? [] : echoes.map { DomainRoute(domain: $0.0, match: .exact, network: .publicInternet, target: target) }
            let (ep, _) = Self.pipeline(echoRec, owner: nil, extraRoutes: extra, main: false)
            var got: Set<String> = []
            for (n, t) in echoes {
                await LiveRegionalTests.pause()
                if case .success(let a) = await LiveRegionalTests.ask(Through(p: ep), n, type: t) { got.formUnion(egress(a)) }
                #expect(echoRec.upstreams(n) == [target], "\(n) routed to \(target): handled by \(echoRec.upstreams(n))")
            }
            ep.stop()
            let owners = got.map { publishedOwner($0) ?? "unlisted" }
            log("echo via route to \(target): \(zip(got.sorted(), got.sorted().map { publishedOwner($0) ?? "unlisted" }).map { "\($0) (\($1))" })")
            #expect(!got.isEmpty, "\(target): the echo names answered")
            guard !ranges.isEmpty else { continue }
            #expect(owners.allSatisfy { $0 == target }, "\(target): every egress address through the route is in \(target)'s ranges")
            #expect(direct[target, default: []].allSatisfy { publishedOwner($0) == target }, "\(target) asked directly: its own ranges")
        }

        if let out { try? lines.joined(separator: "\n").write(toFile: out, atomically: true, encoding: .utf8) }
    }
}

/// The live suite reads the owner's saved profiles; these checks (not gated) make sure that read can never write.
@Suite struct LiveRoutingIsolationTests {
    /// A stored profile list with one entry this build cannot read: the case in which `ProfileStore.load()` writes.
    func lossyStore() throws -> (UserDefaults, String, Data) {
        let name = TestPreferences.name("live-iso")
        let d = try #require(UserDefaults(suiteName: name))
        let good = DNSProfile(name: "Mine", endpoint: .doh("https://dns.example.net/dns-query", bootstrap: ["192.0.2.1"]))
        let json = "{\"version\":1,\"profiles\":[\(String(decoding: try JSONEncoder().encode(good), as: UTF8.self)),{\"name\":\"Broken\",\"id\":\"x\",\"endpoint\":{\"transport\":\"future-protocol\"}}]}"
        let data = Data(json.utf8)
        d.set(data, forKey: LiveRoutingTests.profilesKey)
        return (d, name, data)
    }

    @Test func theKeyIsTheOneProfileStoreWrites() throws {
        let name = TestPreferences.name("live-iso")
        let d = try #require(UserDefaults(suiteName: name)); defer { d.removePersistentDomain(forName: name) }
        ProfileStore(defaults: d).save([DNSProfile(name: "Mine", endpoint: .doh("https://dns.example.net/dns-query", bootstrap: ["192.0.2.1"]))])
        #expect(d.data(forKey: LiveRoutingTests.profilesKey) != nil)
    }

    @Test func loadingTheSourceDirectlyWouldWriteToIt() throws {
        let (d, name, _) = try lossyStore(); defer { d.removePersistentDomain(forName: name) }
        _ = ProfileStore(defaults: d).load()
        #expect(d.data(forKey: LiveRoutingTests.profilesKey + ".unreadable-backup") != nil, "the reason the live suite reads a copy")
    }

    @Test func readingTheOwnerProfileLeavesTheSourceUntouched() throws {
        let (d, name, data) = try lossyStore(); defer { d.removePersistentDomain(forName: name) }
        let before = UserDefaults().persistentDomain(forName: name) ?? [:]
        let found = LiveRoutingTests.firstCustomDoH(readingOnly: name)
        #expect(found?.serverName == "dns.example.net")
        let after = UserDefaults().persistentDomain(forName: name) ?? [:]
        #expect(Set(after.keys) == Set(before.keys) && Set(after.keys) == [LiveRoutingTests.profilesKey])
        #expect(after[LiveRoutingTests.profilesKey] as? Data == data)
    }

    /// Build 68 re-audit: reading the owner's profile leaves nothing visible anywhere else in the process (another suite, `.standard`).
    @Test func readingTheOwnerProfileLeavesNothingInTheProcess() throws {
        let (d, name, _) = try lossyStore(); defer { d.removePersistentDomain(forName: name) }
        #expect(LiveRoutingTests.firstCustomDoH(readingOnly: name) != nil)
        let otherName = TestPreferences.name("live-iso-other")
        let other = try #require(UserDefaults(suiteName: otherName)); defer { other.removePersistentDomain(forName: otherName) }
        #expect(other.data(forKey: LiveRoutingTests.profilesKey) == nil && ProfileStore(defaults: other).load().isEmpty)
        #expect(UserDefaults.standard.data(forKey: LiveRoutingTests.profilesKey) == nil)
    }
}

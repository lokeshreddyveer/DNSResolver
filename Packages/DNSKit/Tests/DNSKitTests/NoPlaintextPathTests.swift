import Foundation
import Testing

/// A structural guard: shipping code must not contain a way to send DNS in the clear or to resolve a name through the system.
/// It scans the sources, so a future change that reintroduces one fails here.
@Suite struct NoPlaintextPathTests {
    static let sources: URL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Sources")
    static let app: URL = sources.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Apps/macOS")

    static func swiftFiles(_ root: URL) -> [URL] {
        let e = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil)
        return (e?.allObjects as? [URL] ?? []).filter { $0.pathExtension == "swift" && !$0.path.contains("/UITests/") }
    }
    static func code(_ url: URL) -> String {      // comments removed, so explanations may mention the forbidden words
        let text = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        return text.split(separator: "\n", omittingEmptySubsequences: false).map { line -> Substring in
            if let r = line.range(of: "//") { return line[..<r.lowerBound] }; return line
        }.joined(separator: "\n")
    }

    @Test func scansRealFiles() {
        #expect(Self.swiftFiles(Self.sources).count > 30 && Self.swiftFiles(Self.app).count > 8, "the scan found no sources, so the guards below would pass vacuously")
    }

    @Test func noSystemNameLookupAnywhere() {
        let banned = ["getaddrinfo", "gethostbyname", "CFHostCreateWithName", "NWEndpoint.Host(config.serverName", "NWEndpoint.Host(c.serverName"]
        for url in Self.swiftFiles(Self.sources) + Self.swiftFiles(Self.app) {
            let c = Self.code(url)
            for b in banned { #expect(!c.contains(b), "\(url.lastPathComponent) uses \(b)") }
        }
    }

    @Test func urlSessionOnlyFetchesFilterLists() {
        for url in Self.swiftFiles(Self.sources) + Self.swiftFiles(Self.app) where !["FilterManager.swift", "ListFetcher.swift"].contains(url.lastPathComponent) {
            #expect(!Self.code(url).contains("URLSession"), "\(url.lastPathComponent) uses URLSession")
        }
    }

    @Test func rawUDPIsConfinedToQUICAndTheGatedDNSCryptClient() {
        // UDP is the carrier of QUIC (DoQ, DoH3), which is encrypted; the only other user is the DNSCrypt client, which the
        // factory refuses while its certificate discovery is unverified.
        let allowed: Set<String> = ["NetIO.swift", "DNSCryptClient.swift", "DoQClient.swift", "DoH3Client.swift"]
        for url in Self.swiftFiles(Self.sources) where !allowed.contains(url.lastPathComponent) {
            let c = Self.code(url)
            #expect(!c.contains("using: .udp") && !c.contains("NWProtocolUDP") && !c.contains("NetIO.udp"), "\(url.lastPathComponent) opens UDP")
        }
    }

    @Test func noPlainDNSClientOrCleartextTransportInTheProxy() {
        for url in Self.swiftFiles(Self.sources.appendingPathComponent("DNSProxyCore")) {
            let c = Self.code(url)
            #expect(!c.contains("PlainClient"), "\(url.lastPathComponent) has a plain client")
            #expect(!c.contains("port: 53") && !c.contains("rawValue: 53"), "\(url.lastPathComponent) talks to port 53")
        }
        let factory = Self.code(Self.sources.appendingPathComponent("DNSProxyCore/Upstream.swift"))
        #expect(factory.contains("case .cleartext: return RefusedUpstream"))
    }

    @Test func theProxyNeverFallsBackToTheSystemResolver() {
        let provider = Self.code(Self.app.appendingPathComponent("ProxyExtension/DNSProxyProvider.swift"))
        #expect(!provider.contains("systemResolver") && !provider.contains("NWPathMonitor"))
    }
}

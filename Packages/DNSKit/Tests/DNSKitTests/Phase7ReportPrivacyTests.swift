import CryptoKit
import DNSCore
import Foundation
import Testing
@testable import DNSDiagnostics

/// Phase 7 Batch 7F privacy correction. P7F-01: a name whose first label the activity log replaced ("‹id›.corp.example") kept the
/// rest of the name in the report. The audit that followed found more shapes that kept part of a name, and the Diagnostics screen's
/// Copy and Export, which applied only the activity log's own rules. Every value below is synthetic: reserved names, documentation
/// addresses, made-up identifiers. Each case names the part that must not survive.
@Suite(.serialized) struct Phase7ReportPrivacyTests {
    static let words = ["corp-secret.example", "Kestrel Home", "intranet-zq"]      // a route, a custom profile name, a single-label route

    static let cases: [(name: String, text: String, secret: String, kept: String)] = [
        ("P7F-01, identifier label", "Exchange failed for host12.other-zq.test", "other-zq", "Exchange failed for"),
        ("P7F-01, the fixture's shape", "for host12.example.net failed", "example.net", "failed"),
        ("identifier label, upper case", "Exchange failed for HOST12.OTHER-ZQ.TEST", "OTHER-ZQ", "Exchange failed for"),
        ("identifier label, trailing dot", "Exchange failed for host12.other-zq.test.", "other-zq", "Exchange failed for"),
        ("token label", "Using tok0123456789abcdefghijklmn.other-zq.test", "other-zq", "Using"),
        ("registered value as a label", "Using zq9secret.other-zq.test", "other-zq", "Using"),
        ("registered value inside a label", "Using xzq9secretx.other-zq.test", "other-zq", "Using"),
        ("subdomain of a private route", "No answer for deep-secret.corp-secret.example", "deep-secret", "No answer for"),
        ("private route with more labels", "No answer for corp-secret.example.evil-zq.test", "evil-zq", "No answer for"),
        ("leading dot", "Suffix .other-zq.test matched", "other-zq", "matched"),
        ("wildcard", "Rule *.other-zq.test matched", "other-zq", "matched"),
        ("IDN, combining marks", "No answer for उदाहरण.परीक्षा", "दा", "No answer for"),
        ("IDN, ideographic dot", "No answer for other-zq。test", "other-zq", "No answer for"),
        ("IDN, full-width dot", "No answer for other-zq．test", "other-zq", "No answer for"),
        ("IDN, punycode", "No answer for xn--secrt-bsa.example", "secrt", "No answer for"),
        ("zero-width space inside a name", "No answer for other-zq\u{200B}.example.com", "other-zq", "No answer for"),
        ("bidirectional override inside a name", "No answer for other\u{202E}-zq.example.com", "zq.example", "No answer for"),
        ("host and path without a scheme", "Fetching dns.provider.test/zq8profile", "zq8profile", "Fetching"),
        ("host, port and path without a scheme", "Fetching dns.provider.test:443/zq8profile", "zq8profile", "Fetching"),
        ("host and query without a scheme", "Fetching dns.provider.test?key=zq8profile", "zq8profile", "Fetching"),
        ("e-mail without a top-level label", "Contact alice.zq@intranet", "alice.zq", "Contact"),
        ("e-mail at a private route", "Contact alice.zq@corp-secret.example", "alice.zq", "Contact"),
        ("custom profile name", "Switch requested to Kestrel Home over DoH.", "Kestrel", "Switch requested to"),
        ("host in an error's text", "Switch failed: certificate is not valid for “dns.other-zq.test”", "other-zq", "Switch failed: certificate is not valid for"),
        ("address in an error's text", "Could not reach 192.0.2.44:853", "192.0.2.44", "Could not reach"),
        ("resolver identity from an extension up to build 80", "Change requested: resolver 1a2b3c4d over DoH.", "1a2b3c4d", "Change requested: resolver"),
        ("single-label private route", "No answer for intranet-zq", "intranet-zq", "No answer for"),
    ]

    static func entry(_ m: String, op: String? = nil) -> DiagnosticEntry {
        DiagnosticEntry(id: 1, time: Date(timeIntervalSince1970: 1_798_000_000), severity: .warning, category: "ui", operation: op,
                        generation: 3, source: "app", message: m)
    }

    @Test func everyShapeIsRemovedWholeInTheReportAndTheCopiedLog() throws {
        DiagnosticLog.registerSensitive(["zq9secret"])
        let scrub = ReportScrubber(privateWords: Self.words)
        for c in Self.cases {
            let line = scrub.line(c.text)
            #expect(!line.contains(c.secret), "\(c.name): \(line)")
            #expect(line.contains(c.kept), "\(c.name): the fixed wording stays readable: \(line)")
            #expect(line.firstMatch(of: /[\p{L}\p{N}]‹|›[\p{L}\p{N}]/) == nil, "\(c.name): nothing of a name is left beside a marker: \(line)")
            let copied = SanitizedLog.text([Self.entry(c.text)], privateWords: Self.words)
            #expect(!copied.contains(c.secret), "\(c.name), copied log: \(copied)")
            var i = DiagnosticReport.Input()
            i.log = [Self.entry(c.text)]
            i.checks = [.init(title: "Check", status: .warn, text: c.text)]
            i.privateWords = Self.words
            #expect(!DiagnosticReport(i).text.contains(c.secret), "\(c.name), report")
        }
    }

    /// The activity log's own rule now takes the whole name, wherever its text goes (the screen, the unified log, an older export path).
    @Test func activityLogRemovesTheWholeNameAroundAReplacedPart() {
        #expect(DiagnosticLog.sanitize("Exchange failed for host12.corp.example") == "Exchange failed for ‹name›")
        #expect(DiagnosticLog.sanitize("host a1b2c3d4e5.dns.example.com answered") == "host ‹name› answered")
        #expect(DiagnosticLog.sanitize("Using tok0123456789abcdefghijklmn.corp.example") == "Using ‹name›")
        #expect(DiagnosticLog.sanitize("Contact alice@tok0123456789abcdefghijklmn.corp") == "Contact ‹email›")
        // A combining mark after "@" makes "@\u{301}" one Character; the address still goes whole.
        #expect(DiagnosticLog.sanitize("Contact zq@\u{301}a1b2c3d4e5.dns.example") == "Contact ‹email›")
        #expect(DiagnosticLog.sanitize("ab\u{301}‹token›.corp-zq.test") == "‹name›")
        #expect(DiagnosticLog.sanitize("via tok0123456789abcdefghijklmn\u{3002}corp-zq\u{FF0E}test now") == "via ‹name› now")
        // A marker standing alone stays as it is.
        #expect(DiagnosticLog.sanitize("id 123e4567-e89b-12d3-a456-426614174000; done") == "id ‹token›; done")
        // Unchanged: public names and the readable host of a URL, plain words, a path or URL scheme beside a replaced part.
        #expect(DiagnosticLog.sanitize("Requesting dns.quad9.net over DoH") == "Requesting dns.quad9.net over DoH")
        #expect(DiagnosticLog.sanitize("Using https://dns.example.net/dns-query/x") == "Using https://dns.example.net/…")
        #expect(DiagnosticLog.sanitize("Control D over DNS over QUIC: verification failed after 120 ms") == "Control D over DNS over QUIC: verification failed after 120 ms")
    }

    /// Text that has been through the scrubber does not change when it goes through again: nothing is left half replaced. (Not
    /// asked of the generated lines, which glue values together without spaces; there a second pass can join leftover punctuation
    /// such as "https://‹name›" into one marker.)
    @Test func scrubbingTwiceChangesNothing() {
        let scrub = ReportScrubber(privateWords: Self.words + Phase7ReportExportTests.words)
        for s in Self.cases.map(\.text) + Phase7ReportExportTests.crafted {
            let once = scrub.line(s)
            #expect(scrub.line(once) == once, "\(s.debugDescription)")
        }
    }

    /// Copy and Export on the Diagnostics screen: the report's line format and scrubber, with a header that says what was removed.
    @Test func copiedLogHasTheReportsFormatAndRules() {
        let entries = [Self.entry("Switch requested to Kestrel Home over DoH.", op: "a1b2c3"), Self.entry("Reached 2001:db8::7 for dns.other-zq.test")]
        let text = SanitizedLog.text(entries, privateWords: Self.words)
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        #expect(lines.first.map(String.init) == SanitizedLog.header)
        #expect(lines.count == entries.count + 2 && lines.last == "")
        #expect(lines[1] == "2026-12-23T04:26:40.000Z WARNING app/ui op=a1b2c3 gen=3 Switch requested to ‹private› over DoH.")
        #expect(lines[2] == "2026-12-23T04:26:40.000Z WARNING app/ui op=- gen=3 Reached ‹address› for ‹name›")
        #expect(SanitizedLog.text([], privateWords: []) == SanitizedLog.header + "\n")
    }

    /// The short resolver identity in the DNS proxy's log is keyed per run: the value logged for a configuration is not what anyone
    /// gets by hashing a guess of it (Build 80 logged the first eight characters of the plain SHA-256, which a guess reproduces).
    @Test func resolverIdentityInTheLogCannotBeRecomputedFromAGuess() {
        func config(_ id: String) -> DNSProxyConfiguration {
            DNSProxyConfiguration(displayName: "Custom", serverName: "resolver.provider.test", addresses: ["192.0.2.10", "198.51.100.10"],
                                  port: 443, transport: .https, path: "/" + id)
        }
        let target = config("c0ffee")
        #expect(target.logIdentity != String(target.identity.prefix(8)))
        #expect(config("c0ffee").logIdentity == target.logIdentity, "stable within the run, so records still correlate")
        let others = Set((0..<256).map { config(String(format: "%06x", 0xc0ff00 + $0)).logIdentity })
        #expect(others.count == 256, "different resolvers stay apart")
        #expect(!(0..<256).contains { String(config(String(format: "%06x", 0xc0ff00 + $0)).identity.prefix(8)) == target.logIdentity })
    }

    /// The report removes the identity whatever extension wrote it, and the extension's wording is still the one the rule expects.
    @Test func resolverIdentityRuleMatchesTheExtensionsWording() throws {
        let source = try String(contentsOf: Phase7TestIdentityTests.root.appendingPathComponent("Packages/DNSKit/Sources/DNSProxyCore/ProxyRuntime.swift"), encoding: .utf8)
        #expect(source.contains("resolver \\(c.logIdentity) over"))
        let scrub = ReportScrubber(privateWords: [])
        #expect(scrub.line("Applied: resolver 0f1e2d3c over DoH, negotiated h2.") == "Applied: resolver ‹id› over DoH, negotiated h2.")
        #expect(scrub.line("op=a1b2c3 gen=2") == "op=a1b2c3 gen=2", "operation identifiers are random and stay")
    }

    /// The preview and the file still hold the same text after the correction, and the file is readable by this account only.
    @Test func previewEqualsTheSavedFileAndTheFileIsPrivate() throws {
        var i = DiagnosticReport.Input()
        i.log = Self.cases.map { Self.entry($0.text) }
        i.privateWords = Self.words
        let r = DiagnosticReport(i)
        #expect(r.text == r.sections.map { "== \($0.title) ==\n\($0.body)\n" }.joined(separator: "\n"))
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p7f-privacy-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent(DiagnosticReport.suggestedFileName)
        try ReportFile.write(r.text, to: url)
        #expect(try String(contentsOf: url, encoding: .utf8) == r.text)
        let mode = try #require(FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int)
        #expect(mode & 0o777 == 0o600)
    }
}

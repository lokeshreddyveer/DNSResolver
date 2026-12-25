import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSDiagnostics
@testable import DNSProxyCore

// Phase 6 Batch E: the sanitized diagnostic report. Synthetic values only (documentation addresses, reserved names, made-up paths and
// identifiers); in-process resolvers; files only in fresh temporary folders, removed afterwards. The clipboard is never used.

func p6eEntry(_ n: Int, _ message: String, severity: DiagnosticEntry.Severity = .info) -> DiagnosticEntry {
    DiagnosticEntry(id: UInt64(n), time: Date(timeIntervalSince1970: 1_800_000_000 + Double(n)), severity: severity, category: "network",
                    operation: "a1b2c3", generation: 2, source: "app", message: message)
}

/// Values that must never appear in a report, planted in every free-text field the report reads.
let p6ePlanted: [String] = [
    "192.0.2.10", "192.0.2.11", "10.20.0.0", "192.168.1/24", "2001:db8::42", "2001:0db8:0000:0000:0000:0000:0000:0042", "fe80::1",
    "2001:db8::43", "fd12:3456", "::ffff:192.0.2.12", "a4:83:e7:12:34:56", "doh.example-secret.net", "abcdef123456", "sdns://",
    "tls://private", "x9k2p7", "intranet.corp.example", "fileserver", "/Users/alex", "~/Documents", "/private/var/folders", "alexsmith",
    "Alex's MacBook Pro", "123e4567-e89b-12d3-a456-426614174000", "alex@example.com", "Alex Home Resolver", "doh.secret-host.example",
    "relay.example", "198.51.100.7", "192.0.2.99", "vpn.corp.example", "203.0.113.5", "abc123cfg", "Office Resolver",
]

let p6ePlantedLog: [String] = [
    "Connected to 192.0.2.10 and 192.0.2.11:853, routes 10.20.0.0/16 and 192.168.1/24",
    "IPv6 2001:db8::42 or 2001:0db8:0000:0000:0000:0000:0000:0042 or fe80::1%en0 or [2001:db8::43]:853 or fd12:3456::/48 or ::ffff:192.0.2.12",
    "Wi-Fi a4:83:e7:12:34:56 used https://doh.example-secret.net/dns-query/abcdef123456 and sdns://AgcAAAAAAAAAAAAQ and tls://private.dot.example",
    "Profile x9k2p7 for intranet.corp.example and fileserver failed",
    "Read /Users/alex/Library/Preferences/x.plist, ~/Documents/secret.txt and /private/var/folders/ab/cd/T/file",
    "User alexsmith on Alex's MacBook Pro, device 123e4567-e89b-12d3-a456-426614174000, mail alex@example.com",
    "line one\nline two\rline three\u{2028}four\tfive \u{202E}evil",
]

func p6eReport(_ build: (inout DiagnosticReport.Input) -> Void) -> DiagnosticReport {
    var i = DiagnosticReport.Input()
    i.generatedAt = Date(timeIntervalSince1970: 1_800_000_100)
    i.appVersion = "0.1.0"; i.appBuild = "79"; i.embeddedExtensionBuild = "77"
    i.os = OperatingSystemVersion(majorVersion: 26, minorVersion: 2, patchVersion: 0)
    i.architecture = "Apple silicon (arm64)"
    build(&i)
    return DiagnosticReport(i)
}

/// A real status report from an in-process runtime that served synthetic traffic under a resolver with a private-looking name, then
/// changed resolver (so an earlier session carries that name), with every free-text field the report could read planted.
func p6eStatusReport() async -> ProxyStatusReport {
    let rt = p6cRuntime(MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 10]) })
    rt.pipeline.setUpstream(MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 11]) }, name: "Alex Home Resolver · DNS over HTTPS")
    for n in ["intranet.corp.example", "fileserver.example", "www.example", "www.example"] { _ = await rt.pipeline.resolve(stabQuery(n)) }
    rt.pipeline.setUpstream(MockUpstream { makeResponse(for: $0) }, name: "Office Resolver · DNS over TLS")
    _ = await rt.pipeline.resolve(stabQuery("vpn.corp.example"))
    var r = await rt.statusReport()
    r.applied = AppliedUpstream(generation: 3, displayName: "Alex Home Resolver", serverName: "doh.secret-host.example", protocolName: "DNS over HTTPS",
                                negotiated: "HTTP/2 to 203.0.113.5", relay: "https://relay.example/xyz", target: "doh.secret-host.example",
                                verifiedAt: Date(timeIntervalSince1970: 1_800_000_050), hasFallback: true, configID: "abc123cfg")
    r.failClosedReason = "resolver 198.51.100.7 refused"
    r.routeCheck = RouteCheck(changedAt: Date(timeIntervalSince1970: 1_800_000_060), failure: "timed out reaching 192.0.2.99")
    r.routingNote = "routes for intranet.corp.example could not be restored"
    r.privateDomains = PrivateDomainsReport(discovered: ["vpn.corp.example"], forwarders: ["vpn.corp.example": "Office Resolver"])
    return r
}

@Suite(.serialized) struct Phase6DiagnosticReportTests {
    @Test func plantedValuesNeverReachTheReport() async {
        let status = await p6eStatusReport()
        #expect(status.history?.contains { $0.name.contains("Alex Home Resolver") } == true, "the fixture has a named earlier session")
        let report = p6eReport { i in
            i.engine = .proxy; i.proxyRunning = true; i.health = .degraded
            i.resolver = .custom; i.transport = .https
            i.report = status
            i.checks = [.init(title: "Effective resolvers", status: .warn, text: "macOS lists 192.0.2.10 and 2001:db8::42 for intranet.corp.example")]
            i.checksRunAt = Date(timeIntervalSince1970: 1_800_000_070)
            i.log = p6ePlantedLog.enumerated().map { p6eEntry($0.offset, $0.element) }
            i.inspectionRunning = true
            i.privateWords = ["x9k2p7", "fileserver", "alexsmith", "Alex's MacBook Pro", "Alex Home Resolver", "Office Resolver"]
        }
        for p in p6ePlanted { #expect(!report.text.contains(p), "planted value \(p) is in the report") }
        for bad in ["\r", "\t", "\u{2028}", "\u{202E}"] { #expect(!report.text.contains(bad)) }
        let log = report.sections.first { $0.id == "log" }
        #expect(log?.lines.count == p6ePlantedLog.count + 1, "each record is one line")
        #expect(log?.lines.last?.contains("line one line two line three four five evil") == true, "\(log?.lines.last ?? "")")
        #expect(log?.lines.contains { $0.contains("‹address›") && $0.contains("‹url›") } == true)
        #expect(report.text.contains("Selected: a custom resolver"))
        #expect(report.text.contains("Refusing every lookup: resolver ‹address› refused"))
        #expect(report.text.contains("[Warning] Effective resolvers: macOS lists ‹address› and ‹address› for ‹name›"))
        #expect(report.text.contains("Earlier resolver 1"), "an earlier session is listed without its name")
        #expect(report.text.contains("Running. Its entries are never included"))
    }

    @Test func inspectionEntriesAndLookupResultsAreNeverInTheReportEvenWhileCapturing() async {
        let rt = p6cRuntime(MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 44]) })
        rt.pipeline.inspector.start()
        _ = await rt.pipeline.resolve(stabQuery("p6e-planted-inspect.example"))
        let looked = await p6cAsk(rt, "p6e-planted-lookup.example", 1, id: 9)
        #expect(looked?.records.first?.value == "192.0.2.44", "the lookup tool answered")
        #expect(rt.pipeline.inspector.snapshot().entries.count == 2, "both are captured")
        let status = await rt.statusReport()
        let report = p6eReport { i in
            i.proxyRunning = true; i.report = status; i.inspectionRunning = status.inspection != nil
            i.log = rt.diagnostics.recent(400) + DiagnosticLog.shared.entries(DiagnosticFilter())
        }
        #expect(!report.text.contains("p6e-planted") && !report.text.contains("192.0.2.44"))
        #expect(report.sections.first { $0.id == "inspection" }?.lines == ["Running. Its entries are never included in this report."])
        rt.pipeline.inspector.stop()
    }

    /// Build 79 freeze: names seen by query inspection and the lookup tool reach no log, no file the extension keeps and no saved
    /// preference. Dynamic part: a capture and a lookup with planted names write no file to the runtime's store, and no log holds them. Static
    /// part: the inspection and lookup sources use no logging, preference, file or clipboard API (the one clipboard use is the
    /// lookup tool's explicit Copy button, which the user presses).
    @Test func inspectedAndLookedUpNamesReachNoLogFileOrPreference() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p6e-store-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let up = MockUpstream { makeResponse(for: $0, a: [192, 0, 2, 45]) }
        let rt = ProxyRuntime(store: ProxyStore(directory: dir), makeUpstream: { _ in up }, extensionBuild: "test")
        rt.pipeline.setUpstream(up, name: "Witness · DNS over TLS")
        rt.pipeline.setPolicy(filter: compiled(""), runtime: .init(enabled: false, blockMode: .nxdomain, cacheEnabled: true))
        rt.pipeline.inspector.start()
        _ = await rt.pipeline.resolve(stabQuery("p6e-stored-inspect.example"))
        _ = await p6cAsk(rt, "p6e-stored-lookup.example", 1, id: 11)
        #expect(rt.pipeline.inspector.snapshot().entries.count == 2, "both are captured")
        rt.pipeline.inspector.stop()
        let logged = (rt.diagnostics.recent(400) + DiagnosticLog.shared.entries(DiagnosticFilter())).map { "\($0)" }.joined()
        #expect(!logged.contains("p6e-stored"))
        // The store's only writers take configuration types and run when settings are applied, so a capture and a lookup write
        // nothing at all; any file a later change makes here must still hold no inspected or looked-up name.
        let files = (FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil)?.allObjects ?? []).compactMap { $0 as? URL }
        #expect(files.isEmpty, "a capture and a lookup write no file: \(files.map(\.lastPathComponent))")
        for f in files where !f.hasDirectoryPath {
            let d = try Data(contentsOf: f)
            #expect(d.range(of: Data("p6e-stored".utf8)) == nil, "\(f.lastPathComponent) holds no inspected or looked-up name")
        }

        let sources = NoPlaintextPathTests.sources, app = NoPlaintextPathTests.app
        let checked = [sources.appendingPathComponent("DNSProxyCore/QueryInspection.swift"), sources.appendingPathComponent("DNSProxyCore/DiagnosticLookup.swift"),
                       sources.appendingPathComponent("DNSDiagnostics/InspectionPresentation.swift"), sources.appendingPathComponent("DNSDiagnostics/LookupPresentation.swift"),
                       app.appendingPathComponent("Sources/QueryInspectionView.swift"), app.appendingPathComponent("Sources/LookupInspector.swift")]
        let forbidden = ["DiagnosticLog", "Logger(", "os_log", "UserDefaults", "@AppStorage", "@SceneStorage", "appDefaults", "write(to", "FileManager",
                         "FileHandle", "print("]
        for f in checked {
            let text = try String(contentsOf: f, encoding: .utf8)
            for word in forbidden { #expect(!text.contains(word), "\(f.lastPathComponent) uses \(word)") }
            let boards = text.components(separatedBy: "NSPasteboard.general").count - 1
            #expect(boards == (f.lastPathComponent == "LookupInspector.swift" ? 1 : 0), "\(f.lastPathComponent): clipboard only on Copy")
        }
    }

    @Test func nativeOffMissingOutdatedAndFilteringOff() async {
        let native = p6eReport { $0.engine = .native; $0.proxyRunning = false }
        #expect(native.text.contains("Engine: Native") && native.text.contains("The Native engine is in use"))
        #expect(native.text.contains("With the Native engine, macOS sends lookups itself"))
        #expect(!native.text.contains("Control channel"))

        let off = p6eReport { $0.engine = .proxy; $0.proxyRunning = false }
        #expect(off.text.contains("DNS proxy: not running") && off.text.contains("The DNS proxy is not running."))

        let missing = p6eReport { $0.proxyRunning = true; $0.link = .timedOut; $0.health = .notVerified }
        #expect(missing.text.contains("Control channel: not answering (no reply in time)"))
        #expect(missing.text.contains("not answering status requests") && missing.text.contains("Resolver status: not verified"))

        let stale = p6eReport { $0.proxyRunning = true; $0.link = .staleExtension(running: "75", expected: "77") }
        #expect(stale.text.contains("build 75 still answering (its numbers are not used)") && stale.text.contains("waiting for DNS proxy build 77"))

        var older = await p6eStatusReport()
        older.session = nil; older.outcomes = nil; older.history = nil; older.cache = nil
        let outdated = p6eReport { $0.proxyRunning = true; $0.report = older }
        #expect(outdated.text.contains("an older build that does not report these numbers"))
        #expect(outdated.sections.first { $0.id == "transport" } == nil)

        var unfiltered = await p6eStatusReport()
        unfiltered.filteringEnabled = false
        let noFilter = p6eReport { $0.proxyRunning = true; $0.report = unfiltered; $0.filteringOn = false }
        #expect(noFilter.text.contains("Local filtering: off") && noFilter.text.contains("DNS proxy reports filtering: off"))
        #expect(noFilter.text.contains("Filter in force matches the one built here: unknown"))
    }

    @Test func veryLargeCountersAreWrittenInFull() async {
        var r = await p6eStatusReport()
        let big = UInt64.max / 4
        var st = DNSProxyStats(); st.since = Date(timeIntervalSince1970: 1_800_000_000); st.filteringEnabled = true
        st.total = big; st.allowed = big; st.blocked = big; st.cached = big; st.failed = 3
        let lat = TrafficSummary.Latency(count: big, p50Micros: 14_336, p95Micros: 49_152, maxMicros: 98_304)
        var session = QueryOutcomes(st)
        session.traffic = TrafficSummary(upstream: lat, cached: lat, total: lat, exchanges: big, sharedLookups: big, positive: big, nodata: big,
                                         nxdomain: big, providerFiltered: big, prohibited: big, suspectedBlocked: big, rcodes: ["0": big, "3": big],
                                         ede: ["15": big, "18": big], edeReplies: big, cacheMisses: big)
        r.session = session; r.outcomes = session
        r.cache = CacheSummary(entries: 4096, capacity: 4096, stored: big, evicted: big, expired: big)
        let report = p6eReport { $0.proxyRunning = true; $0.report = r; $0.filteringOn = true }
        #expect(report.text.contains(TrafficPresentation.number(big)), "full figures, no overflow")
        #expect(report.text.contains("Blocked (15)") && report.text.contains("Prohibited (18)") && report.text.contains("NXDOMAIN (3)"))
    }

    @Test func theSavedFileIsThePreviewAndOwnerOnly() throws {
        let report = p6eReport { $0.log = (0..<450).map { p6eEntry($0, "record \($0)") } }
        #expect(report.text == report.sections.map { "== \($0.title) ==\n\($0.body)\n" }.joined(separator: "\n"))
        #expect(report.sections.first { $0.id == "log" }?.lines.count == DiagnosticReport.maxLogEntries + 1, "at most 200 records")
        #expect(report.text.contains("(the newest 200 of 450)") && report.text.contains("record 250\n") && !report.text.contains("record 249\n"))

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("p6e-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent(DiagnosticReport.suggestedFileName)
        try ReportFile.write(report.text, to: file)
        #expect(try String(contentsOf: file, encoding: .utf8) == report.text, "byte for byte what the preview showed")
        func mode(_ u: URL) throws -> Int { (try FileManager.default.attributesOfItem(atPath: u.path)[.posixPermissions] as? NSNumber)?.intValue ?? -1 }
        #expect(try mode(file) == 0o600)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == [file.lastPathComponent], "no other file is left")

        // Replacing an existing, wider-open file: the new one is owner-only.
        try Data("old".utf8).write(to: file); chmod(file.path, 0o644)
        try ReportFile.write("new", to: file)
        #expect(try String(contentsOf: file, encoding: .utf8) == "new")
        #expect(try mode(file) == 0o600)

        // A place that cannot be written: an error, and nothing left behind.
        #expect(throws: ReportFile.Failure.self) { try ReportFile.write("x", to: dir.appendingPathComponent("missing/report.txt")) }
        let blocker = dir.appendingPathComponent("a folder")
        try FileManager.default.createDirectory(at: blocker, withIntermediateDirectories: true)
        try Data("keep".utf8).write(to: blocker.appendingPathComponent("inside"))
        #expect(throws: ReportFile.Failure.self) { try ReportFile.write("x", to: blocker) }
        let left = try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted()
        #expect(left == ["DNS Resolver diagnostic report.txt", "a folder"], "the temporary file was removed: \(left)")
    }

    @Test func theScrubberKeepsOrdinaryWordsAndTimes() {
        let s = ReportScrubber(privateWords: [])
        for keep in ["12:30:45 resolver timeout", "DNS over HTTPS", "TLS/QUIC security error", "build 0.1.0 (79)", "HTTP/2 and DoH3",
                     "rate limited by resolver", "3 lookups recovered after a failed try", "gen=4 op=a1b2c3"] {
            #expect(s.line(keep) == keep, "kept as written: \(keep)")
        }
        #expect(s.line(String(repeating: "word ", count: 120)).count == ReportScrubber.maxLine)
        #expect(ReportScrubber(privateWords: ["Office"]).line("Office resolver; officers stay") == "‹private› resolver; officers stay")
        #expect(s.line("router.example.") == "‹name›" && s.line("_dns.resolver.arpa") == "‹name›" && s.line("bücher.example") == "‹name›")
    }
}

import DNSCore
import Foundation
import Testing
@testable import DNSDiagnostics

/// Phase 7 Batch 7F: the report is built off the main thread from a snapshot, and the scrubber skips work it can prove is not
/// needed. Neither may change the report: a report built on another thread equals one built here from the same snapshot, and the
/// scrubber is compared with the Build 83 implementation (kept here verbatim) over crafted and generated lines. The 7F privacy
/// correction (P7F-01 and the shapes found with it) removes more than Build 83 did; every difference must be a removal only.
@Suite(.serialized) struct Phase7ReportExportTests {
    /// Build 83's `ReportScrubber.line`, unchanged, as the reference.
    struct Build83Scrubber {
        let known: NSRegularExpression?
        init(privateWords: [String]) {
            let words = Set(privateWords.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { $0.count >= 2 })
                .sorted { $0.count > $1.count }
            known = words.isEmpty ? nil : try? NSRegularExpression(
                pattern: #"(?<![\p{L}\p{N}])(?:"# + words.map(NSRegularExpression.escapedPattern(for:)).joined(separator: "|") + #")(?![\p{L}\p{N}])"#,
                options: [.caseInsensitive])
        }
        static let url = try! NSRegularExpression(pattern: #"\b[A-Za-z][A-Za-z0-9+.-]{1,15}:/{1,3}[^\s]*"#)
        static let uuid = try! NSRegularExpression(pattern: #"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"#)
        static let mac = try! NSRegularExpression(pattern: #"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"#)
        static let ipv6 = try! NSRegularExpression(
            pattern: #"(?<![0-9A-Za-z:.])\[?(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})?(?:%[0-9A-Za-z._-]+)?\]?(?:/\d{1,3})?(?::\d{1,5})?(?![0-9A-Za-z:])"#)
        static let ipv4 = try! NSRegularExpression(
            pattern: #"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?::\d{1,5})?(?![0-9.])|(?<![0-9.])(?:\d{1,3}\.){1,2}\d{1,3}/\d{1,2}(?![0-9])"#)
        static let path = try! NSRegularExpression(pattern: #"(?<![\p{L}\p{N}_./-])~?/(?:[^\s/]+/)*[^\s/]+/?"#)
        static let host = try! NSRegularExpression(
            pattern: #"(?<![\p{L}\p{N}_.@-])(?:[\p{L}\p{N}_][\p{L}\p{N}_-]{0,62}\.)+\p{L}[\p{L}\p{N}-]{1,62}\.?(?![\p{L}\p{N}_-])"#)

        func line(_ s: String) -> String {
            var t = String(String.UnicodeScalarView(s.unicodeScalars.map { u -> Unicode.Scalar in
                switch u.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator: return " "
                default: return u
                }
            }))
            t = Build83Scrubber.sanitize(t)
            let m = NSMutableString(string: t)
            if let known { Self.replace(known, in: m, with: "‹private›") }
            Self.replace(Self.url, in: m, with: "‹url›", needs: ":")
            Self.replace(Self.uuid, in: m, with: "‹id›", needs: "-")
            Self.replace(Self.mac, in: m, with: "‹address›", needs: ":", or: "-")
            Self.replace(Self.ipv6, in: m, with: "‹address›", needs: ":") { m in
                let colons = m.filter { $0 == ":" }.count
                return m.contains("::") || colons >= 3 || m.contains(where: { "abcdefABCDEF".contains($0) })
            }
            Self.replace(Self.ipv4, in: m, with: "‹address›", needs: ".")
            Self.replace(Self.path, in: m, with: "‹path›", needs: "/")
            Self.replace(Self.host, in: m, with: "‹name›", needs: ".")
            t = (m as String).split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
            if t.count > ReportScrubber.maxLine { t = String(t.prefix(ReportScrubber.maxLine - 1)) + "…" }
            return t
        }
        /// Build 83's `DiagnosticLog.sanitize` without its registered values (applied by `build83LogLines` to the fields).
        static func sanitize(_ s: String) -> String {
            var t = s
            t = t.replacingOccurrences(of: #"(https?://[^/\s"')]+)[^\s"')]*"#, with: "$1/…", options: .regularExpression)
            t = t.replacingOccurrences(of: #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#, with: "‹email›", options: .regularExpression)
            t = t.replacingOccurrences(of: #"\b[A-Za-z0-9_-]{24,}\b"#, with: "‹token›", options: .regularExpression)
            t = t.replacingOccurrences(of: #"\b(?=[a-z0-9]*[0-9])(?=[a-z0-9]*[a-z])[a-z0-9]{6,16}\.(?=[a-z0-9-]+\.[a-z]{2,})"#, with: "‹id›.", options: .regularExpression)
            return t
        }

        static func replace(_ re: NSRegularExpression, in m: NSMutableString, with token: String, needs a: String? = nil, or b: String? = nil,
                            accept: ((String) -> Bool)? = nil) {
            if let a, m.range(of: a).location == NSNotFound, b.map({ m.range(of: $0).location == NSNotFound }) ?? true { return }
            let matches = re.matches(in: m as String, range: NSRange(location: 0, length: m.length))
            for r in matches.reversed() where accept?(m.substring(with: r.range)) ?? true { m.replaceCharacters(in: r.range, with: token) }
        }
    }

    static let words = ["Private Name", "corp.example", "someone", "Office Mac", "x", "Résolveur Maison"]

    /// Lines that sit on the edge of every pass's prefilter: one character short of a match, exactly enough, mixed separators.
    static let crafted: [String] = [
        "", " ", "  ", "a  b", " lead", "trail ", "\tTab\nnew\u{2028}line\u{202E}rtl\u{200B}zw", "plain words only", "Status refreshed (12)",
        "https://doh.example/dns-query/abc123secret?x=1", "h:/x", "ftp:/a", "x:/", "a:b/c", ":/", "mailto:someone@corp.example",
        "123e4567-e89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456", "a-b-c-d", "a-b-c-d-e", "aa:bb:cc:dd:ee:ff", "aa-bb-cc-dd-ee-ff",
        "aa:bb-cc:dd-ee:ff", "aa:bb:cc:dd:ee", "2001:db8::1", "fe80::1%en0", "[2001:db8::1]:853", "::", "::1", "12:30:45", "1:2", "a:b",
        "2001:0db8:0000:0000:0000:0000:0000:0077", "::ffff:192.0.2.1", "fd00:abcd::77/64", "192.0.2.1", "192.0.2.1:853", "10.0.0.0/8",
        "192.168.1/24", "1.2/3", "1.2.3", "1.2.3.4.5", "v1.2.3", "/Users/someone/Library/Secret", "~/x", "a/b", "/", "./rel/path", "x/y/z.txt",
        "host.example.net", "a.b", "trailing.dot.example.", "_srv.example.org", "e.g. this", "Private Name 3 at corp.example via Office Mac",
        "PRIVATE NAME", "private names", "Résolveur Maison", "x marks", "٣.٤.٥.٦", "１９２.０.２.１", "emoji 🙂 192.0.2.9 🙂",
        String(repeating: "a", count: 299), String(repeating: "a", count: 300), String(repeating: "a", count: 301), String(repeating: "é", count: 400),
        String(repeating: "192.0.2.1 ", count: 60), "abcdefghijklmnopqrstuvwxyz0123456789", "id a1b2c3d4e5.dns.example.com",
    ]

    static func generated(_ count: Int) -> [String] {
        let parts = ["192.0.2.7", "2001:db8::5", "fe80::%en1", "aa:bb:cc:dd:ee:0f", "11-22-33-44-55-66", "123e4567-e89b-12d3-a456-426614174000",
                     "https://dns.example/abc", "tls://x.example", "/var/tmp/x", "~/Library", "corp.example", "Private Name 7", "someone",
                     "host-1.example.org", "12:30:45", "1.2", "3/4", "a-b", "x:y", ":", "-", ".", "/", "  ", "\t", "\n", "\u{202E}", "é", "🙂",
                     "word", "Word", "x", "10.1.0.0/16", "ok", "op=a1b2c3", "gen=2", "[proxy]", "(13 ms)", "…"]
        var rng = SplitMix64(seed: 0x7F)
        return (0..<count).map { _ in
            (0..<Int.random(in: 1...14, using: &rng)).map { _ in parts.randomElement(using: &rng)! }
                .joined(separator: Bool.random(using: &rng) ? " " : "")
        }
    }

    struct SplitMix64: RandomNumberGenerator {
        var state: UInt64
        init(seed: UInt64) { state = seed }
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    /// True when `now` is `before` with more of it replaced by markers: every piece of text `now` keeps between markers appears in
    /// `before`, in the same order. A fix that let anything new through, or reworded anything, fails this.
    static func onlyRemoves(_ now: String, from before: String) -> Bool {
        var at = before.startIndex
        for piece in now.split(separator: /‹[a-z]+›/, omittingEmptySubsequences: true) {
            guard let r = before.range(of: piece, range: at..<before.endIndex) else { return false }
            at = r.upperBound
        }
        return true
    }

    /// Invisible formatting characters are dropped before scrubbing since 7F (Build 83 made them spaces); Build 83 is given the same
    /// text, so the comparison is about what each removes.
    static func withoutFormatCharacters(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { $0.properties.generalCategory != .format }))
    }

    @Test func scrubberChangesBuild83OutputOnlyByRemoving() {
        // Of the crafted lines only this one is a shape the correction covers: an identifier label left the rest of its name.
        let intended = ["id a1b2c3d4e5.dns.example.com": "id ‹name›"]
        for words in [Self.words, []] {
            let now = ReportScrubber(privateWords: words), before = Build83Scrubber(privateWords: words)
            for s in Self.crafted {
                let n = now.line(s), b = before.line(Self.withoutFormatCharacters(s))
                #expect(n == (intended[s] ?? b), "\(s.debugDescription)")
            }
            for s in Self.generated(4_000) {
                let n = now.line(s), b = before.line(Self.withoutFormatCharacters(s))
                #expect(Self.onlyRemoves(n, from: b), "\(s.debugDescription): \(b.debugDescription) became \(n.debugDescription)")
            }
        }
    }

    static func input(log: Int) -> DiagnosticReport.Input {
        var i = DiagnosticReport.Input()
        i.generatedAt = Date(timeIntervalSince1970: 1_798_000_000)
        i.appVersion = "0.1.0"; i.appBuild = "83"; i.embeddedExtensionBuild = "80"
        i.proxyRunning = true; i.health = .verified; i.resolver = .catalogue("Quad9"); i.transport = .https
        i.checks = (0..<6).map { .init(title: "Check \($0)", status: .ok, text: "Answered by 192.0.2.\($0) for probe\($0).example.org") }
        i.checksRunAt = i.generatedAt
        let messages = Self.crafted + Self.generated(log)
        i.log = (0..<log).map { k in
            DiagnosticEntry(id: UInt64(k), time: i.generatedAt.addingTimeInterval(Double(k) - Double(log)), severity: .warning,
                            category: ["network", "proxy", "filter"][k % 3], operation: k % 2 == 0 ? nil : "a1b2c\(k % 4)", generation: UInt64(k % 3),
                            source: k % 2 == 0 ? "app" : "extension", message: messages[k % messages.count])
        }
        i.privateWords = Self.words
        return i
    }

    /// The report's log lines, made with the Build 83 scrubber for every field, as Build 83 wrote them.
    static func build83LogLines(_ i: DiagnosticReport.Input) -> [String] {
        let scrub = Build83Scrubber(privateWords: i.privateWords), iso = ISO8601DateFormatter()
        // Build 83's DiagnosticLog.sanitize first replaced the values registered in this process (resolver paths, relays, profile
        // IDs). Other suites in the same run register some: an ODoH relay's path makes "proxy" one. For these one-word fields that
        // step is all the call does, in Build 83 and now alike, so the current call stands for it (Phase 7 Batch 7G: without it the
        // comparison failed whenever such a suite ran first). Messages are compared by removal, which a registered value only adds to.
        let field = { (s: String) in scrub.line(DiagnosticLog.sanitize(s)) }
        return i.log.suffix(DiagnosticReport.maxLogEntries).map { e in
            "\(iso.string(from: e.time)) \(e.severity.label.uppercased()) \(field(e.source))/\(field(e.category)) op=\(e.operation.map(field) ?? "-") gen=\(e.generation.map(String.init) ?? "-") \(scrub.line(e.message))"
        }
    }

    @Test func logSectionChangesBuild83OutputOnlyByRemoving() throws {
        for n in [0, 1, 200, 600] {
            var i = Self.input(log: n)
            i.log = i.log.map { var e = $0; e.message = Self.withoutFormatCharacters(e.message); return e }
            let section = try #require(DiagnosticReport(i).sections.first { $0.id == "log" })
            let now = Array(section.lines.dropFirst()), before = Self.build83LogLines(i)
            #expect(now.count == before.count, "\(n) records")
            for (a, b) in zip(now, before) {
                // Time, severity, source, category, operation and generation are unchanged; the message may only lose more.
                let fields = { (l: String) in l.split(separator: " ", maxSplits: 5).prefix(5).joined(separator: " ") }
                #expect(fields(a) == fields(b))
                #expect(Self.onlyRemoves(a, from: b), "\(b.debugDescription) became \(a.debugDescription)")
            }
        }
    }

    @Test func reportMadeOnAnotherThreadEqualsOneMadeHere() async {
        let snapshot = Self.input(log: 400)
        let here = DiagnosticReport(snapshot)
        let there = await Task.detached(priority: .userInitiated) { DiagnosticReport(snapshot) }.value
        #expect(there == here)
        #expect(there.text == here.sections.map { "== \($0.title) ==\n\($0.body)\n" }.joined(separator: "\n"), "the file holds what the preview shows")
    }

    @Test func snapshotIsAValueLaterChangesDoNotReach() async {
        var source = Self.input(log: 50)
        let snapshot = source
        let work = Task.detached { DiagnosticReport(snapshot) }
        source.resolver = .custom; source.routes = 99; source.log.removeAll(); source.privateWords = []
        let made = await work.value
        #expect(made == DiagnosticReport(snapshot))
        #expect(made != DiagnosticReport(source))
    }

    @Test func madeAwayFromTheCallerItEqualsTheDirectBuild() async {
        let snapshot = Self.input(log: 300)
        #expect(await DiagnosticReport.make(from: snapshot) { _ in } == DiagnosticReport(snapshot))
    }

    @Test func whatIsReadOffTheMainThreadIsInTheReport() async throws {
        var snapshot = Self.input(log: 0)
        snapshot.privateWords = []
        let made = try #require(await DiagnosticReport.make(from: snapshot) { i in
            i.log = [DiagnosticEntry(id: 1, time: i.generatedAt, severity: .warning, category: "network", operation: nil, generation: nil,
                                     source: "app", message: "read later from Office Mac")]
            i.privateWords = ["Office Mac"]
        })
        let log = try #require(made.sections.first { $0.id == "log" })
        #expect(log.lines.last?.hasSuffix("read later from ‹private›") == true, "\(log.lines)")
    }

    /// Cancelling the caller (leaving the screen, closing the window) stops the work before the report is built: nil, and the wait
    /// inside the work ends with the cancellation instead of running its full ten seconds.
    @Test func cancellingStopsTheWorkBeforeTheReportIsBuilt() async {
        let snapshot = Self.input(log: 600)
        let started = ContinuousClock.now
        let caller = Task { await DiagnosticReport.make(from: snapshot) { _ in try? await Task.sleep(for: .seconds(10)) } }
        try? await Task.sleep(for: .milliseconds(100))
        caller.cancel()
        let made = await caller.value
        #expect(made == nil, "a cancelled report is never built")
        #expect(ContinuousClock.now - started < .seconds(5), "the work stopped when it was cancelled")
    }

    /// The largest report: the newest 200 records, each line at most the scrubber's limit plus its fixed prefix, whatever the log holds.
    @Test func largestReportIsBounded() {
        var i = Self.input(log: 2_000)
        i.log = i.log.map { var e = $0; e.message = String(repeating: "192.0.2.1 host.example ", count: 200); return e }
        let r = DiagnosticReport(i)
        let log = r.sections.first { $0.id == "log" }!
        #expect(log.lines.count == DiagnosticReport.maxLogEntries + 1)
        #expect(log.lines.dropFirst().allSatisfy { $0.count <= 120 + ReportScrubber.maxLine })
        #expect(r.text.utf8.count < 120_000)
        #expect(!r.text.contains("192.0.2.1") && !r.text.contains("host.example"))
    }
}

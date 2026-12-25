import DNSCore
import DNSProxyCore
import Foundation

/// Phase 6 Batch E: one sanitized diagnostic report, made on demand from what the app already holds. Nothing is looked up and no
/// request is sent to make it.
///
/// Built from an explicit list of fields (`Input`), each written out by name; no configuration object is serialized whole. Text that
/// can vary (activity log messages, reasons the DNS proxy reports, verification lines) also passes `ReportScrubber`, which removes
/// addresses, prefixes, URLs, host names, paths and identifiers, and the values the app knows to be private, and keeps each record on
/// one line. Never an input: names looked up on this Mac, query inspection entries, lookup tool results, route or exception names,
/// resolver URLs and addresses, profile or account identifiers, user or computer names, raw DNS messages.
public struct DiagnosticReport: Equatable, Sendable {
    public struct Section: Equatable, Sendable, Identifiable {
        public let id: String
        public let title: String
        public let lines: [String]
        public var body: String { lines.joined(separator: "\n") }
    }

    public let sections: [Section]
    /// Exactly what is saved: the preview shows `sections`, and the file holds this text's UTF-8 bytes.
    public let text: String

    public static let maxLogEntries = 200
    public static let suggestedFileName = "DNS Resolver diagnostic report.txt"

    public struct Input: Sendable {
        /// The selected resolver, by catalogue name only; any resolver the user configured is "Custom resolver".
        public enum Resolver: Equatable, Sendable { case none, catalogue(String), custom }
        public enum Health: Equatable, Sendable { case verified, notVerified, degraded }
        /// Why the app could not ask the DNS proxy, as a category (never the underlying error text).
        public enum Link: Equatable, Sendable {
            case answering, notRegistered, refused, peerRejected, timedOut, unreadableReply, misconfigured
            case versionMismatch(extensionVersion: Int)
            case staleExtension(running: String, expected: String)
        }
        /// One line of the connection check, already written in fixed words by the app (no addresses, interfaces or profile names).
        public struct Check: Equatable, Sendable {
            public enum Status: String, Sendable { case ok = "OK", warn = "Warning", fail = "Failed", info = "Info" }
            public var title: String
            public var status: Status
            public var text: String
            public init(title: String, status: Status, text: String) { self.title = title; self.status = status; self.text = text }
        }

        public var generatedAt = Date()
        public var appVersion = ""
        public var appBuild = ""
        public var embeddedExtensionBuild: String?
        public var os = ProcessInfo.processInfo.operatingSystemVersion
        public var architecture = DiagnosticReport.architecture()
        public var engine: DNSEngine = .proxy
        public var proxyAvailable = true
        public var proxyRunning = false
        public var link: Link = .answering
        public var health: Health?
        public var resolver: Resolver = .none
        public var transport: DNSTransport?
        /// The DNS proxy's own status report, read field by field (allowlist) below; nil when it could not be asked.
        public var report: ProxyStatusReport?
        public var checks: [Check] = []
        public var checksRunAt: Date?
        public var filteringOn = false
        public var listsEnabled = 0
        public var rulesBuilt = 0
        public var filterInSync: Bool?
        public var routes = 0
        public var exceptions = 0
        public var routingConfirmed = false
        public var inspectionRunning = false
        /// The activity log, already sanitized by `DiagnosticLog`; the newest `maxLogEntries` are kept.
        public var log: [DiagnosticEntry] = []
        /// Values known to be private wherever they appear: route and exception domains, custom resolver hosts and profile names,
        /// the account and computer names.
        public var privateWords: [String] = []
        public init() {}
    }

    public init(_ i: Input) {
        let scrub = ReportScrubber(privateWords: i.privateWords)
        let iso = ISO8601DateFormatter()
        func time(_ d: Date) -> String { iso.string(from: d) }
        func yes(_ b: Bool) -> String { b ? "yes" : "no" }
        var out: [Section] = []

        out.append(Section(id: "about", title: "DNS Resolver diagnostic report", lines: [
            "Created \(time(i.generatedAt)) (UTC).",
            "Made on this Mac when you chose Export, from information the app already had. No lookups or network requests were made to create it.",
            "Not included: names looked up on this Mac, query inspection, lookup tool results, route and exception names, resolver addresses and URLs, profile and account identifiers, IP addresses and network prefixes, user and computer names, file paths, raw DNS messages and text supplied by resolvers.",
        ]))

        // Versions and system
        var versions = ["DNS Resolver: \(scrub.line(i.appVersion)) (\(scrub.line(i.appBuild)))"]
        var ext = "DNS proxy extension: build \(i.embeddedExtensionBuild.map(scrub.line) ?? "unknown") in this app"
        if let r = i.report { ext += "; build \(scrub.line(r.hello.extensionBuild)) running, control protocol \(r.hello.protocolVersion)" }
        if case .staleExtension(let running, _) = i.link { ext += "; build \(scrub.line(running)) still answering (its numbers are not used)" }
        versions.append(ext)
        versions.append("macOS: \(i.os.majorVersion).\(i.os.minorVersion).\(i.os.patchVersion)")
        versions.append("Processor: \(i.architecture)")
        out.append(Section(id: "versions", title: "Versions and system", lines: versions))

        // Engine and health
        var engine = ["Engine: \(i.engine == .native ? "Native (macOS resolves names itself)" : "DNS proxy")"]
        if i.engine == .proxy {
            engine.append("DNS proxy: \(!i.proxyAvailable ? "not available on this Mac" : i.proxyRunning ? "running" : "not running")")
            if i.proxyRunning { engine.append("Control channel: \(Self.describe(i.link))") }
            if let h = i.health { engine.append("Resolver status: \(h == .verified ? "verified" : h == .degraded ? "degraded" : "not verified")") }
            if let r = i.report {
                if r.awaitingConfiguration == true { engine.append("Waiting for the app to apply a resolver (every lookup is refused until then)") }
                if let why = r.failClosedReason { engine.append("Refusing every lookup: \(scrub.line(why))") }
                if let s = r.switching { engine.append("Resolver change in progress: \(s.phase == "verifying" ? "verifying" : "connecting")") }
                if let rc = r.routeCheck {
                    let state = rc.verifiedAt != nil ? "verified\(rc.verifiedByLookup == true ? " by a lookup" : "")"
                        : rc.failure.map { "failed: \(scrub.line($0))" } ?? "pending"
                    engine.append("Check after the last network change: \(state)")
                }
                engine.append("Failures in a row: \(r.consecutiveFailures)" + (r.consecutiveResolverErrors.map { "; resolver errors in a row: \($0)" } ?? "")
                              + (r.consecutiveAnswers.map { "; answers since the last failure: \($0)" } ?? ""))
                engine.append("Last answer from the resolver: \(r.lastUpstreamSuccess.map(time) ?? "none yet"); last failure: \(r.lastUpstreamFailure.map(time) ?? "none")")
            }
        }
        out.append(Section(id: "engine", title: "DNS engine", lines: engine))

        // Resolver (no host, address, URL, relay, target or identifier)
        var resolver: [String] = []
        switch i.resolver {
        case .none: resolver.append("Selected: none")
        case .catalogue(let name): resolver.append("Selected: \(name) (from the built-in list)")
        case .custom: resolver.append("Selected: a custom resolver (its name, address and settings are not included)")
        }
        if let t = i.transport { resolver.append("Selected transport: \(t.longName)") }
        if let a = i.report?.applied {
            resolver.append("In use: \(scrub.line(a.protocolName)), negotiated \(scrub.line(a.negotiated))")
            resolver.append("Verified: \(time(a.verifiedAt))")
            resolver.append("Encrypted fallback configured: \(yes(a.hasFallback)); answering now: \(yes(i.report?.servingFromFallback == true))")
        } else if i.engine == .proxy, i.proxyRunning {
            resolver.append("In use: not verified yet")
        }
        out.append(Section(id: "resolver", title: "Resolver", lines: resolver))

        // Connection check (only the last one the user ran; this report never runs it)
        var checks: [String] = []
        if i.checks.isEmpty {
            checks.append("Not run since DNS Resolver started. This report does not run it; use Run check on the Diagnostics screen.")
        } else {
            if let at = i.checksRunAt { checks.append("Run at \(time(at)).") }
            for c in i.checks { checks.append("[\(c.status.rawValue)] \(scrub.line(c.title)): \(scrub.line(c.text))") }
        }
        out.append(Section(id: "checks", title: "Connection check", lines: checks))

        // Traffic, cache, latency, response codes, EDE and failure categories: the Diagnostics screen's own presentation.
        let t = TrafficPresentation(.init(nativeEngine: i.engine == .native, proxyRunning: i.proxyRunning, linkIssue: i.link != .answering,
                                          report: i.report, now: i.generatedAt))
        var traffic: [String] = []
        if let m = t.message {
            traffic.append(m)
        } else {
            if let p = t.period { traffic.append("Counting \(p)") }
            for tile in t.tiles { traffic.append("\(tile.title): \(tile.value)" + (tile.note.map { " (\($0))" } ?? "")) }
            if let b = t.breakdown { traffic.append(b) }
            for s in t.sections {
                traffic.append("")
                traffic.append(s.title)
                for r in s.rows { traffic.append("  \(r.label): \(r.value)" + (r.note.map { " (\($0))" } ?? "")) }
                if let f = s.footnote { traffic.append("  \(f)") }
            }
            if !t.resolvers.isEmpty {
                traffic.append("")
                traffic.append("Resolver sessions (names not included)")
                var earlier = 0
                for e in t.resolvers {
                    if e.current { traffic.append("  Current resolver, \(e.period): \(e.summary)") } else {
                        earlier += 1
                        traffic.append("  Earlier resolver \(earlier), \(e.period): \(e.summary)")
                    }
                }
            }
        }
        out.append(Section(id: "traffic", title: "Traffic (aggregate counts, no names)", lines: traffic))

        if let o = i.report?.outcomes ?? i.report?.session {
            out.append(Section(id: "transport", title: "Transport", lines: [o.transportSummary.map(scrub.line) ?? "Nothing unusual reported."]))
        }

        // Filtering and routing: states and counts, never a domain.
        var policy = ["Local filtering: \(i.filteringOn ? "on" : "off") (set in this app)"]
        if let r = i.report {
            policy.append("DNS proxy reports filtering: \(r.filteringEnabled ? "on, \(r.filterRules) rules" : "off")")
            if let v = r.policyVersion { policy.append("Policy version in force: \(v)") }
        }
        policy.append("Lists enabled: \(i.listsEnabled); rules in the filter built here: \(i.rulesBuilt)")
        policy.append("Filter in force matches the one built here: \(i.filterInSync.map(yes) ?? "unknown")")
        policy.append("Domain routes: \(i.routes); exceptions: \(i.exceptions); confirmed by the DNS proxy: \(yes(i.routingConfirmed))")
        if let note = i.report?.routingNote { policy.append("Routing note: \(scrub.line(note))") }
        if let pd = i.report?.privateDomains {
            policy.append("Private domains declared by macOS (VPN or network): \(pd.discovered.count); encrypted forwarders in use: \(pd.forwarders.count)")
        }
        if let rr = i.report?.routeResolvers, !rr.isEmpty {
            let failing = rr.values.filter { $0.consecutiveFailures > 0 }.count
            policy.append("Resolvers used by routes and exceptions: \(rr.count); failing now: \(failing)")
        }
        out.append(Section(id: "policy", title: "Filtering and routing", lines: policy))

        out.append(Section(id: "inspection", title: "Query inspection", lines: [
            i.inspectionRunning ? "Running. Its entries are never included in this report." : "Not running.",
        ]))

        var limits = [
            "Whether every app uses DNS Resolver cannot be proven from inside the app: apps with their own DNS (such as a browser's secure DNS), VPNs and scoped resolvers can bypass the system setting.",
            "Encrypted DNS only: there is no plaintext fallback. A lookup that cannot be answered over the encrypted connection fails with an error.",
            "DNS Resolver does not validate DNSSEC itself; it reports what the resolver says.",
            "The numbers above are kept in memory and start again when the DNS proxy restarts.",
        ]
        if i.engine == .native { limits.append("With the Native engine, macOS sends lookups itself and the DNS proxy sees none of them.") }
        out.append(Section(id: "limits", title: "Platform limits", lines: limits))

        // Activity log: the newest records, oldest first, each on one line.
        let log = i.log.suffix(Self.maxLogEntries)
        var lines = ["\(log.count) \(log.count == 1 ? "record" : "records")" + (i.log.count > log.count ? " (the newest \(log.count) of \(i.log.count))" : "") + "."]
        // Source, category and operation repeat from record to record: each distinct value is sanitized once per report.
        var short: [String: String] = [:]
        func once(_ s: String) -> String {
            if let v = short[s] { return v }
            let v = scrub.line(s); short[s] = v; return v
        }
        for e in log {
            let op = e.operation.map(once) ?? "-", gen = e.generation.map(String.init) ?? "-"
            lines.append("\(time(e.time)) \(e.severity.label.uppercased()) \(once(e.source))/\(once(e.category)) op=\(op) gen=\(gen) \(scrub.line(e.message))")
        }
        out.append(Section(id: "log", title: "Activity log (sanitized)", lines: lines))

        sections = out
        text = out.map { "== \($0.title) ==\n\($0.body)\n" }.joined(separator: "\n")
    }

    static func describe(_ l: Input.Link) -> String {
        switch l {
        case .answering: "answering"
        case .notRegistered: "not answering (the DNS proxy is not registered with macOS)"
        case .refused: "not answering (the connection was refused or dropped)"
        case .peerRejected: "not answering (macOS rejected the DNS proxy's signature)"
        case .timedOut: "not answering (no reply in time)"
        case .unreadableReply: "not answering (a reply this version cannot read)"
        case .misconfigured: "not available (this copy of the app cannot locate its DNS proxy)"
        case .versionMismatch(let v): "not used (the DNS proxy speaks control protocol \(v), this app needs \(ProxyControl.protocolVersion))"
        case .staleExtension(_, let expected): "waiting for DNS proxy build \(expected)"
        }
    }

    /// The processor architecture, and whether this app runs translated.
    public static func architecture() -> String {
        #if arch(arm64)
        return "Apple silicon (arm64)"
        #else
        var translated: Int32 = 0
        var size = MemoryLayout<Int32>.size
        if sysctlbyname("sysctl.proc_translated", &translated, &size, nil, 0) == 0, translated == 1 {
            return "Apple silicon, this app running under Rosetta (x86_64)"
        }
        return "Intel (x86_64)"
        #endif
    }
}

extension DiagnosticReport {
    /// Makes a report away from the caller's actor. `complete` first adds to the snapshot what is read there rather than taken with it
    /// (the app reads its activity log and the account and computer names), then the report is built and sanitized. Cancelling the
    /// caller cancels the work; once cancelled it stops before the report is built and returns nil, keeping nothing.
    public static func make(from snapshot: Input, completing complete: @escaping @Sendable (inout Input) async -> Void) async -> DiagnosticReport? {
        let work = Task.detached(priority: .userInitiated) { () -> DiagnosticReport? in
            var i = snapshot
            await complete(&i)
            if Task.isCancelled { return nil }
            return DiagnosticReport(i)
        }
        return await withTaskCancellationHandler { await work.value } onCancel: { work.cancel() }
    }
}

/// The activity log as the Diagnostics screen copies and exports it: one line per record, cleaned by the report's scrubber with the
/// same private values, so nothing leaves the app by that route that the report would remove.
public enum SanitizedLog {
    public static let header = "DNS Resolver diagnostic log (sanitized: no looked-up names, host names, addresses, profile or configuration identifiers, tokens, paths or URLs)"

    public static func text(_ entries: [DiagnosticEntry], privateWords: [String]) -> String {
        let scrub = ReportScrubber(privateWords: privateWords)
        let df = ISO8601DateFormatter(); df.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        var short: [String: String] = [:]
        func once(_ s: String) -> String {
            if let v = short[s] { return v }
            let v = scrub.line(s); short[s] = v; return v
        }
        var out = header + "\n"
        for e in entries {
            out += "\(df.string(from: e.time)) \(e.severity.label.uppercased()) \(once(e.source))/\(once(e.category)) op=\(e.operation.map(once) ?? "-") gen=\(e.generation.map(String.init) ?? "-") \(scrub.line(e.message))\n"
        }
        return out
    }
}

/// Removes from one line of text whatever could identify this Mac, its network or its user, and keeps it on one line. Applied to
/// every piece of text in the report that is not fixed wording.
public struct ReportScrubber {
    public static let maxLine = 300
    private let known: NSRegularExpression?

    public init(privateWords: [String]) {
        let words = Set(privateWords.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { $0.count >= 2 })
            .sorted { $0.count > $1.count }            // the longest first, so "corp.example" goes before "corp"
        known = words.isEmpty ? nil : try? NSRegularExpression(
            pattern: #"(?<![\p{L}\p{N}\p{M}])(?:"# + words.map(NSRegularExpression.escapedPattern(for:)).joined(separator: "|") + #")(?![\p{L}\p{N}\p{M}])"#,
            options: [.caseInsensitive])
    }

    private static let url = try! NSRegularExpression(pattern: #"\b[A-Za-z][A-Za-z0-9+.-]{1,15}:/{1,3}[^\s]*"#)
    private static let uuid = try! NSRegularExpression(pattern: #"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"#)
    private static let mac = try! NSRegularExpression(pattern: #"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"#)
    /// IPv6 in any form: compressed, expanded, with an embedded IPv4 address, a zone, brackets, a prefix length or a port.
    private static let ipv6 = try! NSRegularExpression(
        pattern: #"(?<![0-9A-Za-z:.])\[?(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})?(?:%[0-9A-Za-z._-]+)?\]?(?:/\d{1,3})?(?::\d{1,5})?(?![0-9A-Za-z:])"#)
    /// IPv4 addresses and prefixes ("192.0.2.1", "192.0.2.1:853", "10.0.0.0/8", "192.168.1/24").
    private static let ipv4 = try! NSRegularExpression(
        pattern: #"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?::\d{1,5})?(?![0-9.])|(?<![0-9.])(?:\d{1,3}\.){1,2}\d{1,3}/\d{1,2}(?![0-9])"#)
    private static let path = try! NSRegularExpression(pattern: #"(?<![\p{L}\p{N}_./-])~?/(?:[^\s/]+/)*[^\s/]+/?"#)
    // Host names. A label may hold a marker an earlier pass wrote ("‹id›.corp.example", "x.‹private›"): what is left of a name beside a
    // replaced part is removed with it. Also a leading dot or wildcard (".corp.example", "*.corp.example"), letters with combining marks,
    // the dots IDNA reads as separators, and a port and path or query written straight after the name.
    private static let c = #"[\p{L}\p{N}\p{M}_-]"#, k = #"‹[a-z]{2,8}›"#, d = #"[.\x{3002}\x{FF0E}\x{FF61}]"#
    private static let host = try! NSRegularExpression(
        pattern: #"(?<![\p{L}\p{N}\p{M}_@›-])(?:\*?"# + d + ")?(?:(?:" + c + "|" + k + "){1,63}" + d + ")+(?:" + #"\p{L}[\p{L}\p{N}\p{M}-]{1,62}|"#
            + c + "*" + k + "(?:" + c + "|" + k + ")*)" + d + #"?(?:(?::\d{1,5})?[/?#][^\s]*)?(?![\p{L}\p{N}\p{M}_-])"#)
    /// An e-mail address the activity log's own rule did not take whole (a domain without a top-level label, or one an earlier pass
    /// partly replaced).
    private static let email = try! NSRegularExpression(
        pattern: #"(?<![\p{L}\p{N}\p{M}._%+-])[\p{L}\p{N}\p{M}._%+-]+@(?:"# + c + "|" + k + "|" + d + ")+")
    /// The DNS proxy's short resolver identity in "resolver 1a2b3c4d over …". Extension builds up to 80 wrote a plain hash prefix that
    /// can be matched against guessed profiles; later builds key it per run, but a report cannot tell which wrote a record.
    private static let resolverIdentity = try! NSRegularExpression(pattern: #"\bresolver [0-9a-f]{8}\b"#)

    private static func breaksLine(_ u: Unicode.Scalar) -> Bool {
        switch u.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator: true
        default: false
        }
    }
    private static let idnaDots: Set<UInt16> = [0x3002, 0xFF0E, 0xFF61]

    public func line(_ s: String) -> String {
        // One line: line breaks, tabs and other control characters become spaces. Invisible formatting characters (zero-width
        // spaces and joiners, bidirectional overrides) are dropped, so none can split a name and hide it from the passes below.
        var t = s
        if s.unicodeScalars.contains(where: Self.breaksLine) {
            t = ""
            t.reserveCapacity(s.utf8.count)            // one allocation; building the view from an array took about two per character
            for u in s.unicodeScalars where u.properties.generalCategory != .format { t.unicodeScalars.append(Self.breaksLine(u) ? " " : u) }
        }
        t = DiagnosticLog.sanitize(t)
        // Every pattern below needs some of these characters in every match. They are counted once: replacements only ever remove
        // them, so a pass is skipped when there are too few to make even one match.
        var colon = 0, hyphen = 0, dot = 0, slash = 0, at = 0, idnaDot = 0
        for u in t.utf16 {
            switch u {
            case 0x3A: colon += 1
            case 0x2D: hyphen += 1
            case 0x2E: dot += 1
            case 0x2F: slash += 1
            case 0x40: at += 1
            case _ where u >= 0x3002 && Self.idnaDots.contains(u): idnaDot += 1
            default: break
            }
        }
        // Every pass works on one mutable string in place (no conversion between String and NSString per pass).
        let m = NSMutableString(string: t)
        if let known { Self.replace(known, in: m, with: "‹private›") }
        if t.contains(":/") { Self.replace(Self.url, in: m, with: "‹url›", needs: ":/") }
        if hyphen >= 4 { Self.replace(Self.uuid, in: m, with: "‹id›", needs: "-") }
        if colon + hyphen >= 5 { Self.replace(Self.mac, in: m, with: "‹address›", needs: ":", or: "-") }
        if colon >= 2 {
            Self.replace(Self.ipv6, in: m, with: "‹address›", needs: ":") { m in
                // Not a time of day ("12:30:45"): two colons count only with a hex letter.
                let colons = m.filter { $0 == ":" }.count
                return m.contains("::") || colons >= 3 || m.contains(where: { "abcdefABCDEF".contains($0) })
            }
        }
        if dot >= 3 || (dot >= 1 && slash >= 1) { Self.replace(Self.ipv4, in: m, with: "‹address›", needs: ".") }
        if slash >= 1 { Self.replace(Self.path, in: m, with: "‹path›", needs: "/") }
        if at >= 1 { Self.replace(Self.email, in: m, with: "‹email›", needs: "@") }
        if dot + idnaDot >= 1 { Self.replace(Self.host, in: m, with: "‹name›") }
        if t.contains("resolver ") { Self.replace(Self.resolverIdentity, in: m, with: "resolver ‹id›", needs: "resolver ") }
        t = m as String
        if t.hasPrefix(" ") || t.hasSuffix(" ") || t.contains("  ") {
            t = t.split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
        }
        if t.count > Self.maxLine { t = String(t.prefix(Self.maxLine - 1)) + "…" }
        return t
    }

    private static func replace(_ re: NSRegularExpression, in m: NSMutableString, with token: String, needs a: String? = nil, or b: String? = nil,
                                accept: ((String) -> Bool)? = nil) {
        if let a, m.range(of: a).location == NSNotFound, b.map({ m.range(of: $0).location == NSNotFound }) ?? true { return }
        let matches = re.matches(in: m as String, range: NSRange(location: 0, length: m.length))
        for r in matches.reversed() where accept?(m.substring(with: r.range)) ?? true { m.replaceCharacters(in: r.range, with: token) }
    }
}

/// Saves a report readable by this account only (0600 from the moment it exists), without leaving a partial file behind: the text is
/// written to a new owner-only file next to the destination, flushed, then renamed over it. On failure that file is removed.
public enum ReportFile {
    public enum Failure: Error, Equatable, CustomStringConvertible {
        case create(Int32), write(Int32), replace(Int32)
        public var description: String {
            switch self {
            case .create(let e): "The file could not be created (\(String(cString: strerror(e))))."
            case .write(let e): "The file could not be written (\(String(cString: strerror(e))))."
            case .replace(let e): "The file could not be saved in that place (\(String(cString: strerror(e))))."
            }
        }
    }

    public static func write(_ text: String, to url: URL) throws(Failure) {
        let dir = url.deletingLastPathComponent().path
        var template = Array((dir + "/.dns-resolver-report-XXXXXX").utf8CString)
        let fd = template.withUnsafeMutableBufferPointer { mkstemp($0.baseAddress!) }      // created 0600
        guard fd >= 0 else { throw .create(errno) }
        let temp = String(decoding: template.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        var ok = false
        defer { if !ok { unlink(temp) } }
        let bytes = Array(text.utf8)
        var done = 0
        while done < bytes.count {
            let n = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + done, bytes.count - done) }
            if n < 0 { if errno == EINTR { continue }; let e = errno; close(fd); throw .write(e) }
            done += n
        }
        if fsync(fd) != 0 { let e = errno; close(fd); throw .write(e) }
        if fchmod(fd, 0o600) != 0 { let e = errno; close(fd); throw .write(e) }
        close(fd)
        guard rename(temp, url.path) == 0 else { throw .replace(errno) }
        ok = true
    }
}

import AppKit
import DNSCore
import DNSDiagnostics
import DNSProxyCore
import DesignSystem
import PlatformMacOS
import SwiftUI
import SystemConfiguration
import UniformTypeIdentifiers

// Phase 6 Batch E: the sanitized diagnostic report. Made when the user asks, from what the app already holds (no lookup, no request),
// shown in full before anything is saved, and saved only where the user chooses, readable by this account only.

extension AppModel {
    /// The report's input as the app holds it now, field by field, read in one main-actor turn: states, counts, fixed wording, the last
    /// check and the private values the app knows (profiles, routes, exceptions, lists). An immutable value; later changes to the app
    /// do not reach it. What is not app state (the activity log and its sanitizing, the account and computer names, the embedded
    /// extension's build) is read by `makeDiagnosticReport`, off the main thread.
    func diagnosticReportSnapshot(now: Date = Date()) -> DiagnosticReport.Input {
        var i = DiagnosticReport.Input()
        i.generatedAt = now
        let info = Bundle.main.infoDictionary ?? [:]
        i.appVersion = info["CFBundleShortVersionString"] as? String ?? "unknown"
        i.appBuild = info["CFBundleVersion"] as? String ?? "unknown"
        i.engine = effectiveEngine
        i.proxyAvailable = proxyAvailable || isSimulated
        i.proxyRunning = proxyActive
        i.link = proxyLinkIssue.map(Self.reportLink) ?? .answering
        switch proxyTruth {
        case .verified?: i.health = .verified
        case .unverified?: i.health = .notVerified
        case .degraded?: i.health = .degraded
        case nil: i.health = nil
        }
        if selectedCustom != nil { i.resolver = .custom } else if let p = selectedProvider { i.resolver = .catalogue(p.name) }
        i.transport = selectedProfile?.endpoint.transport
        i.report = proxyActive ? proxyReport : nil
        i.checks = verification.map { .init(title: $0.title, status: Self.reportStatus($0.status), text: $0.report) }
        i.checksRunAt = verification.isEmpty ? nil : verificationRunAt
        let f = filter.settings
        i.filteringOn = f.enabled
        i.listsEnabled = f.catalogLists.count + f.customLists.filter { !f.disabledCustomLists.contains($0.id) }.count
        i.rulesBuilt = filter.ruleCount
        i.filterInSync = proxyActive && f.enabled ? filter.activeMatchesBuilt : nil
        i.routes = routes.count
        i.exceptions = exceptions.count
        i.routingConfirmed = routingApplied
        i.inspectionRunning = inspectionRecording
        // `log` holds only records to put after the activity log (the Debug fixture below); the log itself is read when the report is made.
        i.privateWords = reportPrivateWords()
        #if DEBUG
        // UI-test hook (DNSRESOLVER_MOCK_REPORT=planted, Debug only): synthetic records and a check line carrying documentation addresses,
        // reserved names and a made-up path, which the report must remove. Nothing of the user's. "full" also fills the activity log
        // to its capacity once, with synthetic records of the same kind, for the largest report.
        let mockReport = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_REPORT"]
        Self.plantFixtureLogIfAsked()
        if mockReport == "planted" || mockReport == "full" {
            let planted = ["Connected to 192.0.2.77 and fd00:abcd::77 for corp-secret.example via /Users/someone/Library/Secret",
                           "Profile https://dns.example/abc123secret failed\nsecond line 198.51.100.0/24 and 2001:0db8:0000:0000:0000:0000:0000:0077"]
            i.log += planted.enumerated().map {
                DiagnosticEntry(id: UInt64(900 + $0.offset), time: now, severity: .warning, category: "network", operation: nil, generation: nil,
                                source: "app", message: $0.element)
            }
            i.checks.append(.init(title: "Planted", status: .warn, text: "Server 203.0.113.9 for secret-route.example"))
            i.checksRunAt = now
        }
        #endif
        return i
    }

    /// Makes the report from a snapshot off the main thread: reads the activity log (sanitized again as it is read), the account and
    /// computer names and the embedded extension's build, then builds and sanitizes the text. Cancelling the caller stops it before
    /// the report is built; nil then, and nothing is kept.
    nonisolated static func makeDiagnosticReport(_ snapshot: DiagnosticReport.Input) async -> DiagnosticReport? {
        await DiagnosticReport.make(from: snapshot) { i in
            i.embeddedExtensionBuild = try? ControlEndpoint.embedded().get().extensionBuild
            i.log = DiagnosticLog.shared.entries(DiagnosticFilter()) + i.log
            i.privateWords = usablePrivateWords(systemPrivateWords() + i.privateWords)
            #if DEBUG
            // UI-test hook: holds the report back so a test can leave the screen or press again while one is being made.
            if let d = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_REPORT_DELAY"].flatMap(Double.init) { try? await Task.sleep(for: .seconds(d)) }
            #endif
        }
    }

    /// UI-test hook (Debug only). DNSRESOLVER_MOCK_REPORT=full fills the activity log to its capacity once with synthetic records, for
    /// the largest report; "planted" and "full" also log, once, synthetic names in every shape the 7F privacy correction covers, for
    /// the report and for Copy and Export of the log. Nothing of the user's.
    static func plantFixtureLogIfAsked() {
        #if DEBUG
        let mode = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_REPORT"]
        guard mode == "planted" || mode == "full", !fixtureLogFilled else { return }
        fixtureLogFilled = true
        if mode == "full" {
            for k in 0..<2_000 {
                DiagnosticLog.shared.log(k % 5 == 0 ? .warning : .info, ["network", "proxy", "filter"][k % 3],
                                         "Exchange with 192.0.2.\(k % 250) and 2001:db8::\(k) for host\(k).example.net failed: https://dns.example/q\(k) timed out; route 10.\(k % 250).0.0/16; read /Users/someone/Library/x\(k).plist " + String(repeating: "detail ", count: 30),
                                         operation: String(format: "%06x", 0xa1b2c3 + k % 9), generation: UInt64(k % 4))
            }
        }
        for m in Self.plantedShapes { DiagnosticLog.shared.log(.warning, "network", m, operation: "f7f7f7") }
        #endif
    }

    #if DEBUG
    private static var fixtureLogFilled = false
    static let plantedShapes = [
        "Exchange failed for host12.corp-zq.test", "Suffix .corp-zq.test matched", "Rule *.corp-zq.test matched",
        "No answer for उदाहरण.परीक्षा", "No answer for corp-zq。test", "No answer for corp-zq\u{200B}.example.com",
        "Fetching dns.provider.test:443/zq8profile", "Contact alice.zq@intranet", "Could not reach 192.0.2.44:853",
        "Change requested: resolver 1a2b3c4d over DoH.",
    ]
    #endif

    /// The activity log as Copy and Export on the Diagnostics screen share it: the same scrubber and private values as the report,
    /// so that route never lets out what the report removes. Reads and sanitizes the log; call it off the main thread.
    nonisolated static func sanitizedLogText(_ filter: DiagnosticFilter, privateWords: [String]) -> String {
        SanitizedLog.text(DiagnosticLog.shared.entries(filter), privateWords: usablePrivateWords(systemPrivateWords() + privateWords))
    }

    /// Protocol words that name no one and appear in every report; matching them as private would blank ordinary text.
    private nonisolated static func usablePrivateWords(_ w: [String]) -> [String] {
        w.filter { !["dns", "doh", "dot", "doq", "query", "dns-query"].contains($0.lowercased()) }
    }

    private nonisolated static func systemPrivateWords() -> [String] {
        var w: [String] = [NSUserName(), NSFullUserName()]
        if let n = SCDynamicStoreCopyComputerName(nil, nil) as String? { w.append(n) }
        if let n = SCDynamicStoreCopyLocalHostName(nil) as String? { w.append(n) }
        var host = [CChar](repeating: 0, count: 256)
        if gethostname(&host, host.count) == 0 { w.append(String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)) }
        return w
    }

    func reportPrivateWords() -> [String] {
        var w: [String] = []
        for p in customProfiles {
            w.append(p.name)
            let e = p.endpoint
            w += e.addresses + (e.relayAddresses ?? [])
            w += [e.dotHostname, e.providerName, e.relay].compactMap { $0 }
            if let u = e.dohURL.flatMap(URLComponents.init(string:)) {
                w += [u.host].compactMap { $0 } + u.path.split(separator: "/").map(String.init) + (u.queryItems ?? []).compactMap(\.value)
            }
        }
        w += routes.map(\.domain) + exceptions.map(\.domain)
        if let pd = proxyReport?.privateDomains { w += pd.discovered + Array(pd.forwarders.keys) }
        let f = filter.settings
        for l in f.customLists {
            w.append(l.name)
            if let u = URLComponents(string: l.url) {
                w += [u.host].compactMap { $0 } + u.path.split(separator: "/").map(String.init) + (u.queryItems ?? []).compactMap(\.value)
            }
        }
        // Names the user chose and domains held for a while. Domains inside rules are not listed one by one (there can be thousands);
        // the host name pass removes every dotted name whatever its source.
        w += f.ruleGroups.map(\.name) + f.schedules.map(\.name) + f.rebindingExceptions + f.temporaryExceptions.map(\.domain)
        return w
    }

    static func reportLink(_ e: ProxyLinkIssue) -> DiagnosticReport.Input.Link {
        switch e {
        case .notRegistered: .notRegistered
        case .refused: .refused
        case .peerRejected: .peerRejected
        case .timedOut: .timedOut
        case .unreadableReply: .unreadableReply
        case .misconfigured: .misconfigured
        case .versionMismatch(let v): .versionMismatch(extensionVersion: v)
        case .staleExtension(let r, let x): .staleExtension(running: r, expected: x)
        }
    }

    static func reportStatus(_ s: VerificationRow.Status) -> DiagnosticReport.Input.Check.Status {
        switch s { case .ok: .ok; case .warn: .warn; case .fail: .fail; case .info: .info }
    }
}

/// A report made for one preview; saving writes exactly its text.
struct PreparedReport: Identifiable {
    let id = UUID()
    let report: DiagnosticReport
}

/// The preview: every section as it will be saved, then Save… (a place the user chooses) or Cancel. Plain panel, no glass material.
struct DiagnosticReportPreview: View {
    let prepared: PreparedReport
    @Environment(\.dismiss) private var dismiss
    @State private var outcome: Outcome?
    @State private var saving = false

    enum Outcome: Equatable {
        case saved(String), cancelled, failed(String)
        var text: String {
            switch self {
            case .saved(let name): "Saved as “\(name)”, readable only by your account."
            case .cancelled: "Not saved."
            case .failed(let why): "Could not save: \(why) Nothing was left behind."
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Diagnostic report").font(.system(size: 18, weight: .semibold)).accessibilityAddTraits(.isHeader)
            Text("This is the whole report, exactly as it will be saved. It holds states, counts and the sanitized activity log; it leaves out looked-up names, query inspection, lookup results, route and exception names, addresses, URLs, identifiers, user and computer names and file paths. Nothing is sent anywhere.")
                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("report.summary")
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(prepared.report.sections) { s in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(s.title).font(.system(size: 12, weight: .semibold)).accessibilityAddTraits(.isHeader)
                            Text(s.body).font(.system(size: 11, design: .monospaced)).foregroundStyle(.primary.opacity(0.85))
                                .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
                                .accessibilityIdentifier("report.section.\(s.id)")
                        }
                        .accessibilityElement(children: .contain)
                        .accessibilityLabel(s.title)
                    }
                }
                .padding(12)
            }
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.primary.opacity(0.12), lineWidth: 0.8))
            .accessibilityLabel("Report preview")
            .accessibilityIdentifier("report.preview")
            HStack(spacing: 10) {
                if let o = outcome {
                    Text(o.text).font(.system(size: 12)).foregroundStyle(o.isFailure ? Tone.bad.color : Color.secondary)
                        .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("report.outcome")
                }
                Spacer(minLength: 8)
                Button(outcome?.isSaved == true ? "Done" : "Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction).accessibilityIdentifier("report.cancel")
                Button("Save…") { save() }
                    .keyboardShortcut(.defaultAction).accessibilityIdentifier("report.save")
            }
        }
        .padding(18)
        .frame(minWidth: 560, idealWidth: 680, maxWidth: 900, minHeight: 380, idealHeight: 470, maxHeight: 700)
        .background(SheetWindowName(name: "Diagnostic report"))
        // One labelled container: without it SwiftUI hands the identifier down to every child, hiding the buttons' own identifiers.
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Diagnostic report")
        .accessibilityIdentifier("reportSheet")
    }

    /// The file is written off the main thread (it is flushed to disk before it replaces anything). A second press while one is
    /// being written does nothing; closing the preview lets the write finish, so no partial file is left.
    private func save() {
        guard !saving else { return }
        guard let url = ReportSaveTarget.choose() else { outcome = .cancelled; return }
        saving = true
        let text = prepared.report.text
        Task {
            let failure = await Task.detached(priority: .userInitiated) { () -> ReportFile.Failure? in
                do throws(ReportFile.Failure) { try ReportFile.write(text, to: url); return nil } catch { return error }
            }.value
            saving = false
            outcome = failure.map { .failed($0.description) } ?? .saved(url.lastPathComponent)
        }
    }
}

/// Names the sheet's window for assistive technology. A sheet shows no title, so its window and the hosting view that SwiftUI
/// puts around the content are otherwise unnamed, and VoiceOver announces an unlabelled group. Set once, when the sheet appears.
private struct SheetWindowName: NSViewRepresentable {
    let name: String
    func makeNSView(context: Context) -> NSView { Namer(name: name) }
    func updateNSView(_ nsView: NSView, context: Context) {}
    final class Namer: NSView {
        let name: String
        init(name: String) { self.name = name; super.init(frame: .zero) }
        required init?(coder: NSCoder) { nil }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let w = window else { return }
            w.title = name
            w.contentView?.setAccessibilityLabel(name)
        }
    }
}

private extension DiagnosticReportPreview.Outcome {
    var isFailure: Bool { if case .failed = self { true } else { false } }
    var isSaved: Bool { if case .saved = self { true } else { false } }
}

/// Where to save: the standard save panel (the user picks the place). In a Debug UI test, DNSRESOLVER_MOCK_EXPORT stands in for the
/// panel: a folder to save into, "cancel", or "fail" (a place that cannot be written).
enum ReportSaveTarget {
    @MainActor static func choose(fileName: String = DiagnosticReport.suggestedFileName) -> URL? {
        #if DEBUG
        if let mock = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_EXPORT"] {
            switch mock {
            case "cancel": return nil
            case "fail": return URL(fileURLWithPath: "/nonexistent-dns-resolver-test/\(fileName)")
            default: return URL(fileURLWithPath: mock).appendingPathComponent(fileName)
            }
        }
        #endif
        let panel = NSSavePanel()
        panel.nameFieldStringValue = fileName
        panel.allowedContentTypes = [.plainText]
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        return panel.runModal() == .OK ? panel.url : nil
    }
}

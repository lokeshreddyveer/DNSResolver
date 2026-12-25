import DNSDiagnostics
import DNSFilterCore
import DNSProxyCore
import DesignSystem
import PlatformMacOS
import AppKit
import SwiftUI

/// Phase 6 Batch C: one diagnostic lookup at a time, sent to the running DNS proxy and answered through its own pipeline. Nothing about a
/// lookup is kept: the result lives in this screen's state and goes when the screen does. No lookup runs while typing.
@MainActor @Observable
final class LookupTool {
    enum Phase: Equatable {
        case idle
        case running(id: UInt64, asked: String)
        case done(LookupPresentation)
        /// The app could not ask (the control channel failed, or the input is not a name).
        case problem(String)
    }
    private(set) var phase: Phase = .idle
    private(set) var copied = false
    /// UI-test fixture in use (Debug builds only).
    let isFixture: Bool
    @ObservationIgnored private let send: @Sendable (DiagnosticLookupRequest) async -> Result<DiagnosticLookupResult, ProxyLinkIssue>
    @ObservationIgnored private let sendCancel: @Sendable (UInt64) async -> Bool
    @ObservationIgnored private var task: Task<Void, Never>?

    init(isFixture: Bool = false, send: @escaping @Sendable (DiagnosticLookupRequest) async -> Result<DiagnosticLookupResult, ProxyLinkIssue>,
         cancel: @escaping @Sendable (UInt64) async -> Bool) {
        self.isFixture = isFixture; self.send = send; self.sendCancel = cancel
    }

    static func make() -> LookupTool {
        #if DEBUG
        if ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_LOOKUP"] != nil {
            let fixture = LookupFixture()
            return LookupTool(isFixture: true, send: { await fixture.lookup($0) }, cancel: { await fixture.cancel($0) })
        }
        #endif
        // Cheap to build: SwiftUI evaluates a state's initial value each time the view is made. Each call opens its own connection anyway.
        return LookupTool(send: { await ProxyControlClient().lookup($0) }, cancel: { await ProxyControlClient().cancelLookup($0) })
    }

    var isRunning: Bool { if case .running = phase { true } else { false } }

    func start(name: String, qtype: UInt16, fresh: Bool = false) {
        guard !isRunning else { return }
        var text = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if qtype == 12, let reverse = DiagnosticLookupRequest.reverseName(for: text) { text = reverse }    // an address typed for PTR
        let request = DiagnosticLookupRequest(id: UInt64.random(in: 1...UInt64.max), name: text, qtype: qtype, fresh: fresh)
        guard let normalized = request.normalizedName() else {
            phase = .problem("Enter a host name such as example.com: letters, digits, hyphens and underscores, at most 253 characters.")
            return
        }
        copied = false
        phase = .running(id: request.id, asked: "\(String(decoding: normalized, as: UTF8.self)) · \(DiagnosticRecordTypes.name(qtype))")
        let send = self.send
        task = Task { [weak self] in
            let r = await send(request)
            guard let self, case .running(let id, _) = self.phase, id == request.id else { return }     // cancelled or replaced meanwhile
            switch r {
            case .success(let result): self.phase = .done(LookupPresentation(result))
            case .failure(let issue): self.phase = .problem("The DNS proxy could not be asked: \(issue.description)")
            }
            self.task = nil
        }
    }

    /// Stops the running lookup: the extension cancels it (its connection attempt and exchange end with it) and the result is dropped.
    func cancel() {
        guard case .running(let id, let asked) = phase else { return }
        var r = DiagnosticLookupResult(id: id, status: .cancelled, qtype: 0)
        r.name = nil
        var p = LookupPresentation(r)
        p.asked = asked
        phase = .done(p)
        task?.cancel(); task = nil
        let sendCancel = self.sendCancel
        Task { _ = await sendCancel(id) }
    }

    func clear() { cancel(); phase = .idle; copied = false }

    /// Under the UI-test fixture the text goes to a private pasteboard, so a test run never reads or replaces the user's clipboard.
    static let fixturePasteboard = NSPasteboard.Name("com.dnsresolver.uitest.lookup")

    func copy(_ p: LookupPresentation) {
        let board = isFixture ? NSPasteboard(name: Self.fixturePasteboard) : NSPasteboard.general
        board.clearContents()
        board.setString(p.copyText, forType: .string)
        copied = true
    }
}

/// The lookup tool on the Diagnostics screen: a compact row of controls; the result's details open below it in a plain panel (no glass
/// material, which costs memory in proportion to the area it covers). No animation and no automatic lookups.
struct LookupSection: View {
    @Environment(AppModel.self) private var model
    @State private var tool = LookupTool.make()
    @State private var name = ""
    @State private var qtype: UInt16 = 1
    /// Off for every new visit: a Fresh answer is asked for explicitly, one lookup at a time.
    @State private var fresh = false
    @FocusState private var nameFocused: Bool

    /// Why the tool cannot run now, or nil. It never turns the DNS proxy on.
    private var unavailable: String? {
        if model.effectiveEngine == .native {
            return "Lookups go through the DNS proxy. With the Native engine macOS resolves names itself, so this tool is not available. Choose the DNS proxy engine to use it; this tool never switches engines."
        }
        if !model.proxyActive { return "The DNS proxy is not running, so there is nothing to ask. Turn protection on to use this tool." }
        if model.proxyPlatform == nil, !tool.isFixture { return "Not available in a simulated session." }
        if model.proxyLinkIssue != nil { return "The DNS proxy is not answering right now, so lookups cannot run." }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            controls
            if case .done(let p) = tool.phase, p.hasDetails { LookupDetails(p: p).equatable() }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("lookupCard")
        .onDisappear { tool.cancel() }
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionTitle("Look up a name")
            if let why = unavailable {
                Text(why).font(.system(size: 12)).foregroundStyle(.white.opacity(0.62)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("lookup.unavailable")
            } else {
                Text("Asked through the DNS proxy with your filtering, exceptions, routes and resolver, as an app's lookup would be. Not counted in Traffic; nothing is kept. Up to \(DiagnosticLookupGate.perMinute) a minute.")
                    .font(.system(size: 12)).foregroundStyle(.white.opacity(0.55)).fixedSize(horizontal: false, vertical: true)
                inputRow
                Toggle(isOn: $fresh) {
                    Text("Fresh answer: ask the resolver again without using or changing the cache").font(.system(size: 12))
                }
                .toggleStyle(.checkbox)
                .foregroundStyle(.white.opacity(0.75))
                .accessibilityIdentifier("lookup.fresh")
                status
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
    }

    private var inputRow: some View {
        HStack(spacing: 8) {
            TextField("example.com", text: $name).textFieldStyle(CinematicFieldStyle())
                .focused($nameFocused).technicalTextInput()
                .accessibilityLabel("Name to look up").accessibilityIdentifier("lookup.name")
                .onSubmit(run)
                .onExitCommand { if tool.isRunning { tool.cancel() } }      // Escape while typing cancels a running lookup
                .onChange(of: name) { _, new in if new.count > DiagnosticLookupRequest.maxNameInput { name = String(new.prefix(DiagnosticLookupRequest.maxNameInput)) } }
            Picker("Record type", selection: $qtype) {
                ForEach(Self.typeGroups) { g in
                    SwiftUI.Section { ForEach(g.types, id: \.self) { t in Text(DiagnosticRecordTypes.name(t)).tag(t) } } header: { Text(g.title) }
                }
            }
            .pickerStyle(.menu).labelsHidden().frame(width: 100)
            .accessibilityLabel("Record type").accessibilityIdentifier("lookup.type")
            if tool.isRunning {
                Button("Cancel") { tool.cancel() }.buttonStyle(QuietButtonStyle())
                    .keyboardShortcut(.cancelAction).accessibilityIdentifier("lookup.cancel")
            } else {
                Button("Look up", action: run).buttonStyle(PrimaryButtonStyle())
                    .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
                    .accessibilityIdentifier("lookup.run")
            }
        }
    }

    @ViewBuilder private var status: some View {
        switch tool.phase {
        case .idle:
            if qtype == 12 { note("For PTR, an IPv4 or IPv6 address is turned into its reverse name.") }
        case .running(_, let asked):
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Looking up \(asked)…").font(.system(size: 12)).foregroundStyle(.white.opacity(0.7))
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("lookup.status")
        case .problem(let why):
            Text(why).font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("lookup.problem")
        case .done(let p):
            outcome(p)
        }
    }

    private func outcome(_ p: LookupPresentation) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: Self.symbol(p.tone)).foregroundStyle(Self.tone(p.tone).color).font(.system(size: 15)).frame(width: 18)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(p.headline).font(.system(size: 13, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("lookup.headline")
                if let b = p.badge {
                    Text(b).font(.system(size: 10, weight: .semibold)).foregroundStyle(.white.opacity(0.85))
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .background(Color.white.opacity(0.1), in: Capsule())
                        .accessibilityIdentifier("lookup.badge")
                }
                if let a = p.asked {
                    // Not selectable: it repeats the typed name, and it is the first line of Copy results.
                    Text(a).font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.55))
                        .accessibilityIdentifier("lookup.asked")
                }
                Text(p.detail).font(.system(size: 12)).foregroundStyle(.white.opacity(0.65)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("lookup.detail")
            }
            Spacer(minLength: 8)
            if !p.copyText.isEmpty {
                Button(tool.copied ? "Copied" : "Copy results") { tool.copy(p) }.buttonStyle(QuietButtonStyle())
                    .accessibilityIdentifier("lookup.copy")
            }
            Button("Clear") { tool.clear(); nameFocused = true }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("lookup.clear")
        }
    }

    private func note(_ s: String) -> some View {
        Text(s).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).fixedSize(horizontal: false, vertical: true)
    }

    private func run() {
        guard unavailable == nil, !name.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        tool.start(name: name, qtype: qtype, fresh: fresh)
    }

    struct TypeGroup: Identifiable { let title: String; let types: [UInt16]; var id: String { title } }
    static let typeGroups = DiagnosticRecordTypes.groups.map { TypeGroup(title: $0.title, types: $0.types) }

    static func symbol(_ t: LookupPresentation.Tone) -> String {
        switch t { case .good: "checkmark.circle.fill"; case .neutral: "info.circle.fill"; case .warning: "exclamationmark.triangle.fill"; case .bad: "xmark.octagon.fill" }
    }
    static func tone(_ t: LookupPresentation.Tone) -> Tone {
        switch t { case .good: .good; case .neutral: .neutral; case .warning: .warn; case .bad: .bad }
    }
}

/// The facts, resolver notices and records of one result. Each fact is one spoken element (all of them are in Copy results); each record
/// speaks as a whole and keeps its owner name and value selectable. Not lazy, so VoiceOver reaches every row.
private struct LookupDetails: View, Equatable {
    let p: LookupPresentation
    nonisolated static func == (a: LookupDetails, b: LookupDetails) -> Bool { a.p == b.p }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            block("What happened", id: "facts") { ForEach(p.rows) { row($0) } }
            if !p.notices.isEmpty {
                block("Resolver notices", id: "notices") {
                    ForEach(p.notices) { row($0) }
                    if let f = p.noticesFootnote { footnote(f) }
                }
            }
            if !p.records.isEmpty || p.recordsNote != nil {
                block(p.records.isEmpty ? "Records" : "Records (\(p.records.count))", id: "records") {
                    ForEach(p.records) { record($0) }
                    if let n = p.recordsNote { footnote(n).accessibilityIdentifier("lookup.recordsNote") }
                }
            }
            ForEach(p.notes, id: \.self) { footnote($0) }
        }
        .padding(Metrics.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.white.opacity(0.045), in: RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous).strokeBorder(Color.white.opacity(0.12), lineWidth: 0.8))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("lookup.panel")
    }

    private func block<Content: View>(_ title: String, id: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.system(size: 12, weight: .semibold)).accessibilityAddTraits(.isHeader)
            content()
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("lookup.section.\(id)")
    }

    private func row(_ r: LookupPresentation.Row) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(r.label).font(.system(size: 12)).foregroundStyle(.white.opacity(0.62)).frame(width: 130, alignment: .leading)
            VStack(alignment: .leading, spacing: 1) {
                Text(r.value).font(.system(size: 12)).foregroundStyle(.white.opacity(0.88))
                    .fixedSize(horizontal: false, vertical: true)
                if let n = r.note { Text(n).font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(r.label): \(r.value)" + (r.note.map { ". \($0)" } ?? ""))
        .accessibilityIdentifier(r.id)
    }

    private func record(_ r: LookupPresentation.RecordRow) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(r.type).font(.system(size: 11, weight: .semibold, design: .monospaced)).foregroundStyle(.white.opacity(0.8))
                    .accessibilityHidden(true)
                Text(r.name).font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.6)).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Text(r.section == "Answer" ? r.ttl : "\(r.section) · \(r.ttl)").font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).monospacedDigit()
                    .accessibilityHidden(true)
            }
            Text(r.value).font(.system(size: 12, design: .monospaced)).foregroundStyle(.white.opacity(0.9)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if let n = r.note {
                Text(n).font(.system(size: 10)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true).accessibilityHidden(true)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(r.spoken)
        .accessibilityIdentifier(r.id)
    }

    private func footnote(_ s: String) -> some View {
        Text(s).font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).fixedSize(horizontal: false, vertical: true)
    }
}

#if DEBUG
/// UI-test fixture (DNSRESOLVER_MOCK_LOOKUP, Debug builds only): synthetic results for reserved example names, with the extension's own
/// gate, so one-at-a-time, the per-minute limit and cancellation behave as they do in the extension. No network traffic.
actor LookupFixture {
    private let gate = DiagnosticLookupGate()
    private var cancelled: Set<UInt64> = []
    private var seen: Set<String> = []

    func cancel(_ id: UInt64) -> Bool { cancelled.insert(id); return gate.cancel(id: id) }

    func lookup(_ req: DiagnosticLookupRequest) async -> Result<DiagnosticLookupResult, ProxyLinkIssue> {
        guard let name = req.normalizedName().map({ String(decoding: $0, as: UTF8.self) }) else {
            return .success(DiagnosticLookupResult(id: req.id, status: .invalidRequest, qtype: req.qtype))
        }
        switch gate.admit(id: req.id) {
        case .busy: return .success(DiagnosticLookupResult(id: req.id, status: .busy, qtype: req.qtype))
        case .rateLimited(let after):
            var r = DiagnosticLookupResult(id: req.id, status: .rateLimited, qtype: req.qtype)
            r.retryAfterSeconds = max(1, Int(after.components.seconds) + 1)
            return .success(r)
        case .admitted: break
        }
        defer { gate.finish(id: req.id) }
        // The fixture's own small cache, so a repeated name shows the cache, and Fresh answer shows that it was skipped and left alone.
        let cachedBefore = seen.contains(name)
        if name.hasPrefix("slow.") {
            for _ in 0..<60 where !cancelled.contains(req.id) { try? await Task.sleep(for: .milliseconds(100)) }
            if cancelled.contains(req.id) { return .success(DiagnosticLookupResult(id: req.id, status: .cancelled, qtype: req.qtype)) }
        }
        var r = Self.result(req, name: name)
        r.fresh = req.fresh
        if r.decision == .resolverAnswer || (r.decision == .failed && r.source == .exchange) {
            if req.fresh { r.cache = .bypassed; r.source = .exchange }
            else if cachedBefore, r.source == .exchange, r.decision == .resolverAnswer { r.cache = .hit; r.source = .cache; r.micros = 120 }
            else if r.decision == .resolverAnswer { seen.insert(name) }
        }
        return .success(r)
    }

    static func result(_ req: DiagnosticLookupRequest, name: String) -> DiagnosticLookupResult {
        var r = DiagnosticLookupResult(id: req.id, status: .completed, qtype: req.qtype)
        r.name = name; r.micros = 18_400; r.route = .mainResolver; r.resolverName = "Example Resolver · DNS over HTTPS"
        r.cache = .miss; r.source = .exchange; r.decision = .resolverAnswer; r.answer = .positive; r.rcode = 0; r.resolverRcode = 0
        r.flags = .init(aa: false, tc: false, ra: true, ad: false, cd: false)
        r.rule = RuleInspection(name: name, qtype: req.qtype, decision: .notMatched, reason: "", filteringEnabled: true, source: .activePolicy)
        func rec(_ t: UInt16, _ v: String, ttl: UInt32 = 300, section: Int = 0, owner: String? = nil) -> DiagnosticLookupResult.Record {
            .init(section: section, name: owner ?? name, type: t, ttl: ttl, value: v)
        }
        let soa = rec(6, "ns.example. hostmaster.example. 2026121801 7200 3600 1209600 300", ttl: 300, section: 1, owner: "example")
        switch name.split(separator: ".").first.map(String.init) ?? "" {
        case "blocked":
            r.decision = .blockedByRule; r.source = .local; r.answer = nil; r.resolverRcode = nil; r.cache = nil
            r.records = [rec(1, "0.0.0.0", ttl: 10)]
            r.rule?.decision = .blocked; r.rule?.decidingRule = RuleMatch(tier: .block, rule: "||blocked.example^")
        case "nx": r.answer = .nxdomain; r.rcode = 3; r.resolverRcode = 3; r.records = [soa]
        case "nodata": r.answer = .nodata; r.records = [soa]
        case "filtered": r.answer = .providerFiltered; r.resolverEDE = [15, 17]; r.records = [rec(1, "0.0.0.0", ttl: 60)]
        case "prohibited": r.answer = .prohibited; r.rcode = 5; r.resolverRcode = 5; r.resolverEDE = [18]
        case "zero": r.answer = .suspectedBlocked; r.records = [rec(1, "0.0.0.0"), rec(28, "::")]
        case "servfail": r.answer = .other; r.rcode = 2; r.resolverRcode = 2; r.resolverEDE = [22]
        case "fail":
            r.decision = .failed; r.answer = nil; r.resolverRcode = nil; r.failure = FailureCause.timeout; r.failureIsTransport = true; r.rcode = 2
            r.localEDE = [23]; r.micros = 7_000_000
        case "malformed":
            r.decision = .failed; r.answer = nil; r.resolverRcode = nil; r.failure = FailureCause.invalidReply; r.failureIsTransport = true; r.rcode = 2
        case "rebind":
            r.decision = .blockedByRebindingProtection; r.records = [soa]; r.localEDE = [15]
        case "cached": r.source = .cache; r.cache = .hit; r.micros = 90; r.records = [rec(1, "192.0.2.10", ttl: 211)]
        case "routed":
            r.route = .privateNetwork; r.routeDomain = "corp.example"; r.resolverName = "Office Resolver · DNS over TLS"
            r.records = [rec(1, "192.0.2.20")]
        case "signed":
            r.dnssecRequested = true; r.flags?.ad = true
            r.records = [rec(43, "2371 13 2 1F987CC6583E92DF0890718C42C5B8B19B5D1A5B2D6E8F3A9C0E1F2A3B4C5D6E"),
                         rec(46, "DS 13 1 86400 20270101000000 20261201000000 12345 example. aGVsbG8gd29ybGQgc2lnbmF0dXJlIGJ5dGVzIGZvciB0ZXN0aW5nIG9ubHk=")]
        case "long":
            let long = String(repeating: "v=spf1 include:_spf.mail.example ", count: 40)
            var list = [rec(16, "\"" + String(long.prefix(1022)) + "\"")]
            list[0].truncated = true
            for i in 0..<49 { list.append(rec(1, "192.0.2.\(i + 1)")) }
            r.records = list; r.recordsOmitted = 11
        default:
            r.records = [rec(1, "192.0.2.1"), rec(1, "192.0.2.2")]
        }
        return r
    }
}
#endif

import DNSCore
import DNSDiagnostics
import DNSProviders
import DNSProxyCore
import DesignSystem
import PlatformMacOS
import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct DiagnosticsView: View {
    @Environment(AppModel.self) private var model
    @State private var picked: Set<String> = ["cloudflare", "google", "quad9"]
    @State private var logSeverity: DiagnosticEntry.Severity = .info
    @State private var logCategory = "All"
    @State private var logSearch = ""
    @State private var logOperation: String?
    @State private var logLimit = 60
    @State private var logTick = 0
    /// Phase 6 Batch B: the window is on screen (not closed, minimised, hidden or covered).
    @State private var windowVisible = true
    /// Phase 6 Batch D: query inspection's copy of the entries lives only as long as this screen.
    @State private var inspection = InspectionTool.make()
    /// Phase 6 Batch E: the report being previewed (made when Export is chosen; gone when the preview closes).
    @State private var report: PreparedReport?
    /// The report being made off the main thread, one at a time. Leaving the screen or closing the window cancels it.
    @State private var reportWork: Task<Void, Never>?

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Diagnostics").font(.system(size: 28, weight: .semibold, design: .rounded))
                    Spacer(minLength: 12)
                    Button("Export diagnostic report…") { exportReport() }
                        .buttonStyle(QuietButtonStyle())
                        .help("Shows a sanitized report to review, then saves it where you choose. Nothing is sent anywhere.")
                        .accessibilityIdentifier("report.export")
                }
                Text("Checks run only when you ask. Traffic shows the DNS proxy's own counts, kept in memory and read while this screen is open.")
                    .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6)).fixedSize(horizontal: false, vertical: true)
                verification
                observed
                TrafficSection()
                LookupSection()
                InspectionSection(tool: inspection)
                network
                benchmark
                activityLog
            }
            .padding(.horizontal, 32).padding(.vertical, 16)
        }
        .scrollEdgeFade()
        .background(WindowVisibilityReader(visible: $windowVisible))
        // Phase 6 Batch B: the existing status report, read every 5 s only while this screen is showing in a visible window and the DNS
        // proxy is in use. Leaving the screen, closing or minimising the window, or hiding the app cancels it. It never starts a
        // verification lookup, so reading statistics sends no DNS traffic.
        .task(id: model.proxyActive && windowVisible) {
            let owner = model           // a local, so the callback holds the model weakly (not through this task's capture)
            inspection.onState = { [weak owner] ends in owner?.inspectionEndsAt = ends }
            while !Task.isCancelled && model.proxyActive && windowVisible {
                await model.refreshProxyReport(verifying: false)
                // Batch D: entries are read in the same pass, and only while a capture runs (the report says so without any entry).
                await inspection.refresh(status: model.proxyReport?.inspection, statusKnown: model.proxyReport != nil)
                try? await Task.sleep(for: .seconds(5))
            }
        }
        .onDisappear { inspection.leave(); reportWork?.cancel(); reportWork = nil }
        .sheet(item: $report) { DiagnosticReportPreview(prepared: $0) }
    }

    /// Takes the snapshot here (the only part on the main thread) and makes the report from it in the background; the preview opens
    /// when it is ready. A press while one is being made does nothing.
    private func exportReport() {
        guard reportWork == nil else { return }
        let snapshot = model.diagnosticReportSnapshot()
        reportWork = Task {
            let made = await AppModel.makeDiagnosticReport(snapshot)
            guard !Task.isCancelled else { return }
            reportWork = nil
            if let made { report = PreparedReport(report: made) }
        }
    }

    private var verification: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                SectionTitle("Verification")
                Spacer()
                Button("Run check") { Task { await model.runVerification() } }
                    .buttonStyle(PrimaryButtonStyle()).accessibilityIdentifier("runCheck")
            }
            if model.verification.isEmpty {
                Text("Checks what is selected, saved, enabled, effective and reachable — as separate facts.")
                    .font(.system(size: 12)).foregroundStyle(.white.opacity(0.55))
            }
            ForEach(model.verification) { r in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: icon(r.status)).foregroundStyle(color(r.status)).frame(width: 18)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(r.title).font(.system(size: 13, weight: .semibold))
                        Text(r.detail).font(.system(size: 12)).foregroundStyle(.white.opacity(0.62))
                    }
                }
                .accessibilityElement(children: .combine)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
    }

    /// Batch F: shown only when the configured chain gave something to report on this network.
    @ViewBuilder private var observed: some View {
        if let advice = model.chainAdvice {
            VStack(alignment: .leading, spacing: 8) {
                SectionTitle("Observed on this network")
                Text(advice).font(.system(size: 12)).foregroundStyle(.white.opacity(0.72)).fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassCard()
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("chainAdvice")
        }
    }

    private var network: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle("Network")
            if let p = model.path {
                HStack(spacing: 16) {
                    badge("IPv4", p.supportsIPv4)
                    badge("IPv6", p.supportsIPv6)
                    badge("Online", p.isSatisfied)
                }
            } else {
                Text("Run the check to read the current network.").font(.system(size: 12)).foregroundStyle(.white.opacity(0.55))
            }
            ForEach(model.services) { s in
                HStack(alignment: .firstTextBaseline) {
                    Text(s.name).font(.system(size: 12, weight: .medium)).frame(width: 150, alignment: .leading)
                    Text(s.servers.joined(separator: "  ")).font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.6)).lineLimit(2)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
    }

    private var benchmark: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                SectionTitle("Resolver benchmark")
                Spacer()
                if model.isBenchmarking {
                    ProgressView().controlSize(.small)
                    Button("Cancel") { model.cancelBenchmark() }.buttonStyle(QuietButtonStyle())
                } else {
                    Button("Run benchmark") { model.runBenchmark(ids: picked) }
                        .buttonStyle(PrimaryButtonStyle()).disabled(picked.isEmpty)
                        .accessibilityIdentifier("runBenchmark")
                }
            }
            FlowPills(providers: model.providers.filter { !$0.requiresConfigurationID }, picked: $picked)
            Text("Uses \(model.selection.transport.shortName) where offered. Cold = unique name; warm = repeated name. At most 2 resolvers at a time.")
                .font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
            if !model.benchmark.isEmpty {
                Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 6) {
                    GridRow {
                        ForEach(["Resolver", "Cold", "Median", "p95", "Success"], id: \.self) {
                            Text($0).font(.system(size: 11, weight: .semibold)).foregroundStyle(.white.opacity(0.5))
                        }
                    }
                    ForEach(model.benchmark) { r in
                        GridRow {
                            Text(r.name).font(.system(size: 12))
                            Text(fmt(r.coldMs)); Text(fmt(r.warmMedianMs)); Text(fmt(r.warmP95Ms))
                            Text("\(Int(r.successRate * 100))%").foregroundStyle(r.successRate == 1 ? Tone.good.color : Tone.warn.color)
                        }
                        .font(.system(size: 12, design: .monospaced))
                        .accessibilityElement(children: .combine)
                        .accessibilityLabel("\(DNSProvider.spoken(r.name)): cold \(fmt(r.coldMs)), median \(fmt(r.warmMedianMs)), p95 \(fmt(r.warmP95Ms)), success \(Int(r.successRate * 100))%")
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
    }

    private func fmt(_ v: Double?) -> String { v.map { String(format: "%.0f ms", $0) } ?? "—" }
    private func badge(_ t: String, _ on: Bool) -> some View {
        Label(t, systemImage: on ? "checkmark.circle.fill" : "xmark.circle").font(.system(size: 12))
            .foregroundStyle(on ? Tone.good.color : .white.opacity(0.4))
    }
    private func icon(_ s: VerificationRow.Status) -> String {
        switch s { case .ok: "checkmark.circle.fill"; case .warn: "exclamationmark.triangle.fill"; case .fail: "xmark.octagon.fill"; case .info: "info.circle" }
    }
    private func color(_ s: VerificationRow.Status) -> Color {
        switch s { case .ok: Tone.good.color; case .warn: Tone.warn.color; case .fail: Tone.bad.color; case .info: .white.opacity(0.5) }
    }

    // MARK: Activity log

    private var logFilter: DiagnosticFilter {
        var f = DiagnosticFilter()
        f.minimumSeverity = logSeverity
        if logCategory != "All" { f.categories = [logCategory] }
        f.text = logSearch
        f.operation = logOperation
        return f
    }

    private var activityLog: some View {
        let _ = logTick
        let all = DiagnosticLog.shared.entries(logFilter)
        let shown = Array(all.suffix(logLimit).reversed())
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionTitle("Activity log")
                Spacer()
                IconButton("arrow.clockwise", label: "Refresh log") { Task { await model.refreshProxyReport(); logTick += 1 } }
                CopyButton("Copy sanitized log", preparing: {
                    AppModel.plantFixtureLogIfAsked()
                    let filter = logFilter, words = model.reportPrivateWords()
                    return { AppModel.sanitizedLogText(filter, privateWords: words) }
                })
                IconButton("square.and.arrow.up", label: "Export sanitized log") { exportLog() }
            }
            Text("What this app and the DNS proxy did, with the time, an operation ID and the resolver generation. Looked-up names, profile IDs, URLs and tokens are never recorded.")
                .font(.system(size: 12)).foregroundStyle(.white.opacity(0.55)).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Picker("Severity", selection: $logSeverity) {
                    ForEach(DiagnosticEntry.Severity.allCases, id: \.self) { Text($0.label.capitalized).tag($0) }
                }.labelsHidden().frame(width: 110).accessibilityIdentifier("logSeverity")
                Picker("Category", selection: $logCategory) {
                    ForEach(["All", "switch", "verify", "xpc", "transport", "extension", "policy", "ui", "network"], id: \.self) { Text($0.capitalized).tag($0) }
                }.labelsHidden().frame(width: 120).accessibilityIdentifier("logCategory")
                TextField("Search", text: $logSearch).textFieldStyle(.roundedBorder).accessibilityIdentifier("logSearch").technicalTextInput()
                if let op = logOperation {
                    Button("Operation \(op) ✕") { logOperation = nil }.buttonStyle(QuietButtonStyle())
                }
            }
            if shown.isEmpty {
                Text("Nothing recorded yet for this filter.").font(.system(size: 12)).foregroundStyle(.white.opacity(0.5))
            }
            ForEach(shown) { e in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(e.time.formatted(.dateTime.hour().minute().second())).font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.45))
                    Image(systemName: e.severity >= .error ? "xmark.octagon.fill" : e.severity == .warning ? "exclamationmark.triangle.fill" : "circle.fill")
                        .font(.system(size: e.severity >= .warning ? 11 : 6))
                        .foregroundStyle(e.severity >= .error ? Tone.bad.color : e.severity == .warning ? Tone.warn.color : .white.opacity(0.35))
                        .frame(width: 14)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(e.message).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                        Text("\(e.source)/\(e.category)" + (e.generation.map { " · gen \($0)" } ?? "")).font(.system(size: 10)).foregroundStyle(.white.opacity(0.4))
                    }
                    Spacer(minLength: 0)
                    if let op = e.operation {
                        Button(op) { logOperation = op }.buttonStyle(.plain).font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.5)).help("Show only this operation")
                    }
                }
                .accessibilityElement(children: .combine)
            }
            if all.count > logLimit { Button("Show 60 more") { logLimit += 60 }.buttonStyle(QuietButtonStyle()) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
        .accessibilityIdentifier("activityLog")
    }

    private func exportLog() {
        AppModel.plantFixtureLogIfAsked()
        guard let url = ReportSaveTarget.choose(fileName: "dns-resolver-log.txt") else { return }
        let filter = logFilter, words = model.reportPrivateWords()
        Task.detached(priority: .userInitiated) {     // made and written off the main thread; readable by this account only
            _ = try? PrivateFiles.write(Data(AppModel.sanitizedLogText(filter, privateWords: words).utf8), to: url)
        }
    }
}

struct FlowPills: View {
    let providers: [DNSProvider]
    @Binding var picked: Set<String>
    var body: some View {
        WrapLayout(spacing: 8) {
            ForEach(providers) { p in
                let on = picked.contains(p.id)
                Button {
                    if on { picked.remove(p.id) } else { picked.insert(p.id) }
                } label: {
                    Text(p.name)
                }
                .buttonStyle(PillToggleStyle(on: on))
                .accessibilityLabel(p.spokenName)
                .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
    }
}

// MARK: Traffic (Phase 6 Batch B)

/// Reads the model and hands the card a plain value: the card redraws only when what it shows has changed.
private struct TrafficSection: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        TrafficCard(p: TrafficPresentation(.init(nativeEngine: model.effectiveEngine == .native, proxyRunning: model.proxyActive,
                                                  linkIssue: model.proxyLinkIssue != nil, report: model.proxyReport, now: Date())))
            .equatable()
    }
}

/// The DNS proxy's aggregate traffic: four figures and one line of counts, with the detail and the resolver sessions one click away.
/// No charts and no animation; numbers change only when the report does.
private struct TrafficCard: View, Equatable {
    let p: TrafficPresentation
    @State private var showDetails = false
    @State private var showSessions = false
    nonisolated static func == (a: TrafficCard, b: TrafficCard) -> Bool { a.p == b.p }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) { summary }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("trafficCard")
    }

    @ViewBuilder private var summary: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                SectionTitle("Traffic")
                Spacer(minLength: 12)
                if let period = p.period {
                    Text(period).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).monospacedDigit()
                        .lineLimit(1).minimumScaleFactor(0.85).accessibilityIdentifier("traffic.period")
                        .accessibilityLabel("Counting \(period)")
                }
            }
            if let m = p.message {
                Text(m).font(.system(size: 12)).foregroundStyle(.white.opacity(0.62)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("traffic.message")
            } else {
                HStack(alignment: .top, spacing: 12) { ForEach(p.tiles) { tile($0) } }
                if let b = p.breakdown {
                    Text(b).font(.system(size: 11)).foregroundStyle(.white.opacity(0.6)).fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("traffic.breakdown")
                }
                if !p.resolvers.isEmpty {
                    disclosure(p.resolvers.count == 1 ? "Resolver session" : "Resolver sessions (\(p.resolvers.count))", expanded: $showSessions, id: "traffic.sessions")
                    if showSessions { ForEach(p.resolvers) { session($0) } }
                }
                disclosure("Details", expanded: $showDetails, id: "traffic.details")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
        if showDetails, p.message == nil { details }
    }

    /// The detail sections, in a panel attached below the card. Measured: the glass material keeps backing surfaces the size of what it
    /// covers, about 40 MB more for this much text; a plain translucent fill with the same edge costs nothing extra.
    /// Not lazy, so every section is in the accessibility tree (VoiceOver, UI tests) whether or not it is scrolled into view. Two
    /// columns where they fit, one at the narrowest window.
    private var details: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .top, spacing: 22) {
                column(stride(from: 0, to: p.sections.count, by: 2).map { p.sections[$0] }).frame(minWidth: 290)
                column(stride(from: 1, to: p.sections.count, by: 2).map { p.sections[$0] }).frame(minWidth: 290)
            }
            column(p.sections)
        }
        .padding(Metrics.cardPadding)
        .background(Color.white.opacity(0.045), in: RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous).strokeBorder(Color.white.opacity(0.12), lineWidth: 0.8))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("traffic.detailsPanel")
    }

    private func tile(_ t: TrafficPresentation.Tile) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(t.value).font(.system(size: 20, weight: .semibold, design: .rounded)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
            Text(t.title).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).fixedSize(horizontal: false, vertical: true)
            if let n = t.note {
                Text(n).font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityRepresentation { Text(t.spoken) }      // one text element, read as a whole
        .accessibilityIdentifier(t.id)
    }

    /// A plain disclosure row drawn in the card's own colours, so it reads the same in light and dark system appearance.
    private func disclosure(_ title: String, expanded: Binding<Bool>, id: String) -> some View {
        Button { expanded.wrappedValue.toggle() } label: {
            HStack(spacing: 6) {
                Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold))
                    .rotationEffect(.degrees(expanded.wrappedValue ? 90 : 0))
                Text(title).font(.system(size: 12, weight: .medium))
            }
            .foregroundStyle(.white.opacity(0.75)).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityValue(expanded.wrappedValue ? "Expanded" : "Collapsed")
        .accessibilityHint(expanded.wrappedValue ? "Hides the \(title.lowercased())" : "Shows the \(title.lowercased())")
        .accessibilityIdentifier(id)
    }

    private func column(_ sections: [TrafficPresentation.Section]) -> some View {
        VStack(alignment: .leading, spacing: 18) { ForEach(sections) { section($0) } }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private func section(_ s: TrafficPresentation.Section) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(s.title).font(.system(size: 12, weight: .semibold)).accessibilityAddTraits(.isHeader)
            ForEach(s.rows) { r in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(r.label).font(.system(size: 12)).foregroundStyle(.white.opacity(0.8)).fixedSize(horizontal: false, vertical: true)
                        if let n = r.note {
                            Text(n).font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer(minLength: 8)
                    Text(r.value).font(.system(size: 12, design: .rounded)).monospacedDigit().multilineTextAlignment(.trailing)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityRepresentation { Text("\(r.label): \(r.value)" + (r.note.map { ". \($0)" } ?? "")) }
                .accessibilityIdentifier(r.id)
            }
            if let f = s.footnote {
                Text(f).font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("traffic.section.\(s.id)")
    }

    private func session(_ e: TrafficPresentation.ResolverSession) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text(e.name + (e.current ? " · in use" : "")).font(.system(size: 12, weight: e.current ? .semibold : .regular))
                Text(e.period).font(.system(size: 10)).foregroundStyle(.white.opacity(0.45)).monospacedDigit()
            }
            Spacer(minLength: 8)
            Text(e.summary).font(.system(size: 11)).foregroundStyle(.white.opacity(0.65)).monospacedDigit()
                .multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityRepresentation { Text("\(DNSProvider.spoken(e.name))\(e.current ? ", in use" : ""), \(e.period): \(e.summary)") }
        .accessibilityIdentifier(e.id)
    }
}

#if DEBUG
// UI-test fixtures for the Traffic card (DNSRESOLVER_MOCK_TRAFFIC, simulation only). Synthetic numbers; no names, no addresses.
extension AppModel {
    func publishSimulatedTraffic(_ mode: String) {
        if mode == "unreachable" { proxyReport = nil; proxyLinkIssue = .timedOut; return }
        proxyLinkIssue = nil
        proxyReport = Self.simulatedTrafficReport(mode)
    }

    static func simulatedTrafficReport(_ mode: String) -> ProxyStatusReport? {
        let start = Date().addingTimeInterval(-(2 * 3600 + 13 * 60))
        let base = #"{"hello":{"protocolVersion":\#(ProxyControl.protocolVersion),"extensionBuild":"0","processID":1,"generation":2},"consecutiveFailures":0,"filteringEnabled":true,"filterRules":120000,"servingFromFallback":false}"#
        guard var r = try? JSONDecoder().decode(ProxyStatusReport.self, from: Data(base.utf8)) else { return nil }
        func latency(_ n: UInt64, _ p50: UInt64, _ p95: UInt64) -> TrafficSummary.Latency {
            .init(count: n, p50Micros: n > 0 ? p50 : nil, p95Micros: n > 0 ? p95 : nil, maxMicros: n > 0 ? p95 * 2 : nil)
        }
        var st = DNSProxyStats(); st.since = start; st.filteringEnabled = true; st.upstream = "Simulated resolver"
        var t = TrafficSummary(upstream: latency(0, 0, 0), cached: latency(0, 0, 0), total: latency(0, 0, 0))
        switch mode {
        case "empty": break
        case "few":
            st.total = 4; st.allowed = 4
            t = TrafficSummary(upstream: latency(4, 16_000, 16_000), cached: latency(0, 0, 0), total: latency(4, 17_000, 17_000), exchanges: 4,
                               positive: 4, rcodes: ["0": 4], cacheMisses: 4)
        default:
            let big: UInt64 = mode == "large" ? 9_876_543_210_123 : 1
            st.total = 12_480 * big; st.allowed = 11_020 * big; st.blocked = 1_206 * big; st.rewritten = 31 * big; st.cached = 6_410 * big
            st.failed = 14 * big; st.upstreamServfail = 3 * big; st.upstreamRefused = 1 * big
            st.failedBy = ["resolver timeout": 9 * big, "connection reset": 3 * big, "cancelled": 2 * big]
            t = TrafficSummary(upstream: latency(4_390 * big, 14_336, 49_152), cached: latency(6_410 * big, 96, 320), total: latency(11_024 * big, 2_048, 28_672),
                               exchanges: 4_404 * big, sharedLookups: 224 * big, positive: 9_870 * big, nodata: 610 * big, nxdomain: 512 * big,
                               providerFiltered: 18 * big, prohibited: 2 * big, suspectedBlocked: 8 * big,
                               rcodes: ["0": 10_508 * big, "3": 514 * big, "2": 3 * big, "5": 1 * big], ede: ["17": 18 * big, "18": 2 * big, "3": 5 * big],
                               edeReplies: 25 * big, cacheMisses: 4_614 * big)
        }
        var session = QueryOutcomes(st); session.traffic = mode == "unsupported" ? nil : t
        var era = session; era.resolver = "Simulated resolver"; era.generation = 2; era.since = start.addingTimeInterval(1800)
        r.session = session; r.outcomes = era
        var cache = CacheSummary(entries: mode == "empty" ? 0 : 3_870, capacity: 4096, stored: mode == "empty" ? 0 : 5_120,
                                 evicted: mode == "empty" ? 0 : 410, expired: mode == "empty" ? 0 : 840)
        cache.enabled = true
        r.cache = cache
        if mode != "empty", let prev = try? JSONEncoder().encode(era), var o = try? JSONSerialization.jsonObject(with: prev) as? [String: Any] {
            o["resolver"] = "Previous resolver"
            let h: [String: Any] = ["name": "Previous resolver", "generation": 1, "started": start.timeIntervalSinceReferenceDate,
                                    "ended": start.addingTimeInterval(1800).timeIntervalSinceReferenceDate, "outcomes": o]
            if let d = try? JSONSerialization.data(withJSONObject: [h]) { r.history = try? JSONDecoder().decode([ResolverEraOutcomes].self, from: d) }
        }
        return r
    }
}
#endif

import DNSCore
import DNSDiagnostics
import DNSProviders
import DesignSystem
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

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Diagnostics").font(.system(size: 28, weight: .semibold, design: .rounded))
                Text("Runs only when you ask. Nothing is measured in the background.")
                    .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                verification
                observed
                network
                benchmark
                activityLog
            }
            .padding(.horizontal, 32).padding(.vertical, 16)
        }
        .scrollEdgeFade()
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
                CopyButton("Copy sanitized log") { DiagnosticLog.shared.export(logFilter) }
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
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "dns-resolver-log.txt"
        panel.allowedContentTypes = [.plainText]
        if panel.runModal() == .OK, let url = panel.url {
            try? DiagnosticLog.shared.export(logFilter).write(to: url, atomically: true, encoding: .utf8)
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
                .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
    }
}

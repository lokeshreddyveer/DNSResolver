import DNSCore
import DNSDiagnostics
import DNSProviders
import DesignSystem
import PlatformMacOS
import SwiftUI

struct OverviewView: View {
    @Environment(AppModel.self) private var model
    /// Phase 7 Batch 7B: whether this screen's window can be seen (closed, minimised, hidden, on another Space or covered: false).
    @State private var windowVisible = true

    var body: some View {
        let p = model.presentation
        // The status and the Resolver panel are one composition: on a larger window it stays together, centred, and the window
        // gains margin around it instead of pulling the two apart.
        HStack(alignment: .center, spacing: 28) {
            hero(p).frame(minWidth: 300, maxWidth: .infinity)
            ResolverInspector().frame(minWidth: 330, idealWidth: 350, maxWidth: 400)
        }
        .frame(maxWidth: 940)
        .padding(.horizontal, 32).padding(.vertical, 16)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(WindowVisibilityReader(visible: $windowVisible))
        // Phase 7 Batch 7B: one small XPC call every few seconds, only while this screen shows in a window someone can see. Becoming
        // visible again refreshes at once (a new task replaces the old one: never two). Work that must finish without a visible
        // window is done by the model itself (AppModel.settleUntilDone).
        .task(id: model.proxyActive && windowVisible) {
            while !Task.isCancelled && model.proxyActive && windowVisible {
                await model.refreshProxyReport()
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    private func hero(_ p: StatusPresentation) -> some View {
        VStack(spacing: 10) {
            // The orb shrinks when there is a problem to explain, so the explanation always has room.
            let compact = model.lastError != nil || model.recoveryAdvice != nil || model.legacyConfiguration != nil || model.repairAvailable
            StatusOrb(p).scaleEffect(compact ? 0.6 : 1).frame(width: compact ? 110 : 180, height: compact ? 110 : 180)
            Text(displayTitle(p)).font(.system(size: 34, weight: .semibold, design: .rounded))
                .accessibilityIdentifier("statusTitle")
            if let name = model.appliedName, model.proxyActive || model.state.profileID != nil {
                Text("\(name)\(model.appliedTransport.map { " · \($0.shortName)" } ?? "")")
                    .font(.system(size: 15, weight: .medium)).foregroundStyle(p.tone.color)
                    .accessibilityIdentifier("appliedName")
            }
            // The proxy's own state is explained once, by the truth line below; this line is for the native engine only.
            if model.proxyTruth == nil, !p.detail.isEmpty, !model.lifecycle.isTransitional {
                DiagnosticText(p.detail, size: 13, color: .white.opacity(0.62), id: "statusDetail")
            }

            truthLine
            capabilityNotice
            if model.repairAvailable {
                Button("Restart the DNS proxy") { Task { await model.repairProxy() } }
                    .buttonStyle(QuietButtonStyle()).disabled(model.isWorking)
                    .accessibilityIdentifier("repairButton")
            }
            if let e = model.lastError, !model.lifecycle.isTransitional {
                DiagnosticText(e, size: 12, color: Tone.bad.color, id: "errorText")
            }
            if let advice = model.recoveryAdvice, !model.lifecycle.isTransitional {
                DiagnosticText("What to do: " + advice, size: 12, color: .white.opacity(0.78), id: "recoveryAdvice")
            }
            migrationChoices
            actions.padding(.top, 6)
        }
    }

    @State private var pendingMigration: ResolverMigration.Option?

    /// Shown only for a saved resolver the policy refuses. Each button is the user's explicit choice; none is preselected.
    @ViewBuilder private var migrationChoices: some View {
        if let legacy = model.legacyConfiguration {
            VStack(spacing: 6) {
                Text("Choose an encrypted replacement for \(legacy.displayName)").font(.system(size: 12, weight: .semibold))
                    .multilineTextAlignment(.center)
                let options = model.migrationOptions
                if options.isEmpty {
                    Button("Choose a provider") { model.section = .providers }.buttonStyle(QuietButtonStyle())
                        .accessibilityIdentifier("migrateChooseProvider")
                } else {
                    HStack(spacing: 6) {
                        ForEach(options) { o in
                            Button(o.transport.shortName) { pendingMigration = o }
                                .buttonStyle(QuietButtonStyle()).disabled(model.isWorking)
                                .accessibilityIdentifier("migrate.\(o.transport.shortName)")
                        }
                    }
                    Button("Choose a different provider") { model.section = .providers }.buttonStyle(QuietButtonStyle())
                }
            }
            .alert("Switch to \(pendingMigration?.profile.name ?? "") over \(pendingMigration?.transport.shortName ?? "")?",
                   isPresented: Binding(get: { pendingMigration != nil }, set: { if !$0 { pendingMigration = nil } })) {
                Button("Switch") { if let o = pendingMigration { pendingMigration = nil; Task { await model.migrate(to: o) } } }
                    .accessibilityIdentifier("confirmMigration")
                Button("Cancel", role: .cancel) { pendingMigration = nil }
            } message: {
                Text("Your saved \(legacy.displayName) resolver (\(legacy.displayProtocol)) is not supported and will not be started. The DNS proxy will be restarted with this encrypted resolver. While it restarts, for about a second, macOS may send DNS lookups to your network's DNS without encryption. No other provider is used and plain DNS is never used as a fallback.")
            }
        }
    }

    /// "Active" appears only when the extension itself has proven the resolver; otherwise the title says what is unproven.
    private func displayTitle(_ p: StatusPresentation) -> String {
        // Switching, connecting and verifying are normal steps: named as such, never as "Unverified" or "Degraded".
        switch model.lifecycle.phase {
        case .switching: return "Switching"
        case .connecting: return "Connecting"
        case .verifying: return "Verifying"
        default: break
        }
        switch model.proxyTruth {
        case .unverified: return "Unverified"
        case .degraded: return "Degraded"
        default: return p.title
        }
    }

    /// Batch D: what the owner configured that does not apply now: not with this engine, or limited by a fault (a resolver unavailable,
    /// so its names are refused, or routes the extension could not restore). The intended order of precedence (a more specific route,
    /// a private network or VPN domain deciding) is in force and not a warning. Waiting states are left to the truth line; Settings ›
    /// What applies now has every row and the names.
    @ViewBuilder private var capabilityNotice: some View {
        let rows = model.capabilities.filter { $0.id != "private" }
        let off = rows.filter { if case .unavailable = $0.state { true } else { false } }.map { $0.title.lowercased() }
        let held = rows.filter { if case .limited = $0.state { true } else { false } }.map { $0.title.lowercased() }
        if !off.isEmpty || !held.isEmpty {
            VStack(spacing: 4) {
                if !off.isEmpty {
                    Text(model.effectiveEngine == .native ? "Not applied with the Native engine: \(off.joined(separator: ", "))."
                                                          : "Not available in this build: \(off.joined(separator: ", ")).")
                }
                if !held.isEmpty { Text("Limited: \(held.joined(separator: ", ")). Not every name is answered as configured.") }
                Button("Details") { model.section = .settings }.buttonStyle(.link).accessibilityIdentifier("capabilityDetails")
            }
            .font(.system(size: 12)).foregroundStyle(Tone.warn.color)
            .multilineTextAlignment(.center).frame(maxWidth: 320)
            .accessibilityElement(children: .contain).accessibilityIdentifier("capabilityNotice")
        }
    }

    @ViewBuilder private var truthLine: some View {
        if let line = model.switchStatusLine {
            Text(line).font(.system(size: 12)).foregroundStyle(.white.opacity(0.75))
                .multilineTextAlignment(.center).frame(maxWidth: 300).accessibilityIdentifier("truthLine")
        } else { truthLineSettled }
    }

    @ViewBuilder private var truthLineSettled: some View {
        switch model.proxyTruth {
        case .verified:
            Text("Encrypted connection verified.").font(.system(size: 12)).foregroundStyle(Tone.good.color)
                .multilineTextAlignment(.center).frame(maxWidth: 300).accessibilityIdentifier("truthLine")
        case .unverified(let why), .degraded(let why):
            Text(why).font(.system(size: 12)).foregroundStyle(Tone.warn.color)
                .multilineTextAlignment(.center).frame(maxWidth: 300).accessibilityIdentifier("truthLine")
        case nil: EmptyView()
        }
    }

    /// Approval pending, or the configuration switched off in System Settings: both are fixed there.
    private var needsSystemSettings: Bool {
        switch model.state { case .awaitingApproval, .inactive: true; default: false }
    }

    /// Contextual Help for the states a new user is most likely to meet; nil when nothing needs explaining.
    private var helpTopic: HelpTopic? {
        switch model.state {
        case .awaitingApproval, .inactive: return model.proxyActive ? nil : .troubleshooting
        case .overriddenByVPN: return model.proxyActive ? nil : .vpn
        case .systemDefault: return model.proxyActive ? nil : .start
        default: return model.lastError != nil && !model.lifecycle.isTransitional ? .troubleshooting : nil
        }
    }

    @ViewBuilder private var actions: some View {
        VStack(spacing: 10) {
            let needsUse = model.selectedProfile != nil && !model.selectionIsApplied
            if needsUse {
                Button { Task { await model.apply() } } label: {
                    Text(model.isWorking ? "Applying…" : "Use \(model.selectedProfile?.name ?? "")")
                        .lineLimit(1).minimumScaleFactor(0.75).truncationMode(.tail)
                        .frame(maxWidth: 290)
                }
                    .buttonStyle(PrimaryButtonStyle(tone: model.presentation.tone))
                    .disabled(model.isWorking || model.selectionNeedsConfigurationID)
                    .accessibilityIdentifier("applyButton")
            }
            if needsSystemSettings, !model.proxyActive {
                if needsUse {
                    Button("Open System Settings") { model.openSystemSettings() }.buttonStyle(QuietButtonStyle())
                } else {
                    Button("Open System Settings") { model.openSystemSettings() }.buttonStyle(PrimaryButtonStyle(tone: .warn))
                }
            }
            // Native engine overridden by a VPN: the one-step way out is the DNS proxy engine (then Use appears above).
            if case .overriddenByVPN = model.state, !model.proxyActive, model.proxyAvailable, model.selection.engine == .native {
                Button("Use DNS proxy") { model.setEngine(.proxy) }
                    .buttonStyle(QuietButtonStyle()).disabled(model.isWorking).accessibilityIdentifier("overviewUseProxy")
            }
            if let topic = helpTopic { HelpLink(topic: topic, title: topic == .start ? "How to set up" : "How to fix this") }
            if model.state != .systemDefault || model.proxyActive {
                Button("Restore system DNS") { model.requestRestore() }
                    .buttonStyle(QuietButtonStyle())
                    .disabled(model.isWorking)
                    .accessibilityIdentifier("restoreButton")
            }
        }
    }
}


/// Diagnostics are never cut off and never need a scroll bar: the full text wraps, and the full text is what VoiceOver reads.
struct DiagnosticText: View {
    let text: String, size: CGFloat, color: Color, id: String
    init(_ text: String, size: CGFloat, color: Color, id: String) { self.text = text; self.size = size; self.color = color; self.id = id }
    var body: some View {
        Text(text).font(.system(size: size)).foregroundStyle(color)
            .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: 340).accessibilityIdentifier(id)
    }
}

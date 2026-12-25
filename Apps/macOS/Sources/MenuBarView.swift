import DNSCore
import DNSProviders
import DesignSystem
import SwiftUI

struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    /// Phase 7 Batch 7B: whether this panel is open on screen.
    @State private var panelVisible = false

    var body: some View {
        let p = model.presentation
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: p.symbol).font(.system(size: 22)).foregroundStyle(p.tone.color)
                VStack(alignment: .leading, spacing: 2) {
                    Text({ switch model.proxyTruth { case .unverified: "Unverified"; case .degraded: "Degraded"; default: p.title } }()).font(.system(size: 14, weight: .semibold))
                    Text(model.proxyActive || model.state.profileID != nil ? "\(model.appliedName ?? "Profile")\(model.appliedTransport.map { " · \($0.shortName)" } ?? "")" : "Network-provided DNS")
                        .font(.system(size: 11)).foregroundStyle(.white.opacity(0.6))
                }
            }
            if model.isSimulated { Text("Simulated").font(.system(size: 10, weight: .semibold)).foregroundStyle(Tone.warn.color) }
            Divider().overlay(.white.opacity(0.12))
            Text("Switch").font(.system(size: 10, weight: .semibold)).foregroundStyle(.white.opacity(0.45))
            ForEach(quickProfiles, id: \.id) { prof in
                Button { Task { await model.apply(prof) } } label: {
                    HStack {
                        Text(prof.name).lineLimit(1)
                        Spacer()
                        Text(prof.endpoint.transport.shortName).font(.system(size: 10)).foregroundStyle(.white.opacity(0.5))
                        if model.isApplied(profileID: prof.id) { Image(systemName: "checkmark") }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(RowButtonStyle()).disabled(model.isWorking)
            }
            Divider().overlay(.white.opacity(0.12))
            Button("Restore system DNS") { model.requestRestore(); openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
                .disabled((model.state == .systemDefault && !model.proxyActive) || model.isWorking).buttonStyle(RowButtonStyle())
            Button("Open DNS Resolver") {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }.buttonStyle(RowButtonStyle())
            Button("Settings…") {
                model.section = .settings
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }.buttonStyle(RowButtonStyle())
            Button("Help") {
                model.showHelp(nil)
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }.buttonStyle(RowButtonStyle())
            Button("Quit") { NSApplication.shared.terminate(nil) }.buttonStyle(RowButtonStyle())
        }
        .font(.system(size: 13))
        .padding(14).frame(width: 290)
        .background { CinematicBackdrop(tone: p.tone) }
        .background(WindowVisibilityReader(visible: $panelVisible))
        // Phase 7 Batch 7B: nothing refreshes the status while no window is visible, so the panel reads it once each time it opens
        // (the same verified refresh the Overview makes), never while it is closed.
        .task(id: panelVisible) { if panelVisible { await model.refreshProxyReport() } }
        .preferredColorScheme(.dark)
    }

    private var quickProfiles: [DNSProfile] {
        var out = model.customProfiles
        let t = model.selection.transport
        for p in model.providers where !p.requiresConfigurationID {
            guard let v = p.variants.first else { continue }
            let use = v.supportedTransports.contains(t) ? t : .https
            if let pr = ProviderCatalog.profile(provider: p, variant: v, transport: use) { out.append(pr) }
        }
        return out
    }
}

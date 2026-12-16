import DNSCore
import DesignSystem
import SwiftUI

struct RootView: View {
    /// Fixed outer window size (points).
    static let windowSize = CGSize(width: 760, height: 540)
    @Environment(AppModel.self) private var model

    var body: some View {
        let presentation = model.presentation
        ZStack {
            CinematicBackdrop(tone: presentation.tone)
            VStack(spacing: 0) {
                header
                Group {
                    switch model.section {
                    case .overview: OverviewView()
                    case .providers: ProvidersView()
                    case .profiles: ProfilesView()
                    case .filtering: FilteringView()
                    case .diagnostics: DiagnosticsView()
                    case .settings: SettingsView()
                    case .help: HelpView()
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .overlay(alignment: .topTrailing) {
            HStack(spacing: 8) { helpButton; settingsButton }.padding(.top, 12).padding(.trailing, 16)
        }
        .tint(Color.controlTint)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("DNS Resolver")
        .alert("Turn off encrypted-only protection?", isPresented: Bindable(model).confirmingRestore) {
            Button("Restore system DNS", role: .destructive) { Task { await model.restore(); model.section = .overview } }
                .accessibilityIdentifier("confirmRestore")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes DNS Resolver's configuration and stops its DNS proxy. Your Mac then uses the DNS servers from your network, a VPN or manual settings exactly as before, and those may be unencrypted. Encrypted-only protection and local filtering stop until you choose a resolver again.")
        }
    }

    private var settingsButton: some View {
        let on = model.section == .settings
        return Button { model.toggleSettings() } label: {
            Image(systemName: on ? "gearshape.fill" : "gearshape")
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(on ? .white : .white.opacity(0.7))
                .frame(width: 34, height: 34)
                .background(.white.opacity(on ? 0.16 : 0.07), in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(0.12), lineWidth: 0.6))
        }
        .buttonStyle(.plain)
        .keyboardShortcut(",", modifiers: .command)
        .help("Settings (⌘,)")
        .accessibilityLabel("Settings")
        .accessibilityIdentifier("nav.Settings")
        .accessibilityAddTraits(on ? .isSelected : [])
    }

    private var helpButton: some View {
        let on = model.section == .help
        return Button { model.toggleHelp() } label: {
            Image(systemName: on ? "questionmark.circle.fill" : "questionmark.circle")
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(on ? .white : .white.opacity(0.7))
                .frame(width: 34, height: 34)
                .background(.white.opacity(on ? 0.16 : 0.07), in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(0.12), lineWidth: 0.6))
        }
        .buttonStyle(.plain)
        .help("Setup & Help")
        .accessibilityLabel("Setup and Help")
        .accessibilityIdentifier("nav.Help")
        .accessibilityAddTraits(on ? .isSelected : [])
    }

    private var header: some View {
        VStack(spacing: 10) {
            if model.isSimulated {
                Label("Development mode — changes are simulated. Your Mac’s DNS is not modified.", systemImage: "testtube.2")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Tone.warn.color)
                    .padding(.horizontal, 12).padding(.vertical, 5)
                    .background(Tone.warn.color.opacity(0.12), in: Capsule())
                    .accessibilityIdentifier("simulationBanner")
            }
            HStack(spacing: 4) {
                ForEach(Section.tabs) { s in
                    Button {
                        model.section = s
                    } label: {
                        Label(s.rawValue, systemImage: s.symbol)
                            .font(.system(size: 13, weight: model.section == s ? .semibold : .regular))
                            .padding(.horizontal, 14).padding(.vertical, 7)
                            .background(model.section == s ? Color.white.opacity(0.12) : .clear, in: Capsule())
                            .foregroundStyle(model.section == s ? .white : .white.opacity(0.6))
                            // A plain button takes clicks only where something is drawn; an unselected tab's background is clear,
                            // so without this only the glyphs and the text respond. The whole pill is the target.
                            .contentShape(Capsule())
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("nav.\(s.rawValue)")
                    .accessibilityAddTraits(model.section == s ? .isSelected : [])
                }
            }
            .padding(4)
            .background(.white.opacity(0.05), in: Capsule())
        }
        .padding(.top, 14).padding(.bottom, 6)
    }
}

struct SectionTitle: View {
    let text: String
    init(_ t: String) { text = t }
    var body: some View {
        Text(text.uppercased())
            .font(.system(size: 11, weight: .semibold)).tracking(1.2)
            .foregroundStyle(.white.opacity(0.45))
            .accessibilityAddTraits(.isHeader)
    }
}

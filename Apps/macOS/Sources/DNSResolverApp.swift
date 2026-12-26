import DesignSystem
import SwiftUI

@main
struct DNSResolverApp: App {
    @State private var model = AppModel()
    // Created at launch so Sparkle's daily check is scheduled; inert in a test build.
    private let updater = AppUpdater.shared

    init() { TechnicalTextInput.install() }

    var body: some Scene {
        Window("DNS Resolver", id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: RootView.minimumWindowSize.width, idealWidth: RootView.openingWindowSize.width,
                       minHeight: RootView.minimumWindowSize.height, idealHeight: RootView.openingWindowSize.height)
                .background(WindowConfigurator())
                .preferredColorScheme(.dark)
        }
        .windowStyle(.hiddenTitleBar)
        .commands {
            HelpCommands(model: model)
            UpdateCommands(updater: updater)
        }
        .windowResizability(.contentMinSize)
        .defaultLaunchBehavior(.presented)
        .restorationBehavior(.disabled)

        MenuBarExtra {
            MenuBarView().environment(model).preferredColorScheme(.dark)
        } label: {
            MenuBarLabel(model: model)
        }
        .menuBarExtraStyle(.window)
    }
}

/// Phase 7 Batch 7B: the menu-bar icon reads only the icon and title it shows (`AppModel.menuBarStatus`), never the status report
/// itself, so it is drawn again only when what it shows changes, and the app's scenes are not rebuilt for a report.
private struct MenuBarLabel: View {
    let model: AppModel
    var body: some View {
        let s = model.menuBarStatus
        Image(systemName: s.symbol).accessibilityLabel("DNS Resolver: \(s.title)")
    }
}

/// DNS Resolver menu: Check for Updates… below About, in the shipped app only.
private struct UpdateCommands: Commands {
    let updater: AppUpdater

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            if updater.isAvailable {
                Button("Check for Updates…") { updater.checkForUpdates() }
                    .disabled(!updater.canCheck)
            }
        }
    }
}

/// Help menu: replaces the standard item (which looks for a Help Book this app doesn't ship) with the in-app Setup & Help.
/// No key equivalent: macOS reserves Shift-Command-/ for "Show Help menu", which opens this menu.
private struct HelpCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .help) {
            Button("DNS Resolver Help") {
                model.showHelp(nil)
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }
}

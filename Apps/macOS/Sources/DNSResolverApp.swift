import DesignSystem
import SwiftUI

@main
struct DNSResolverApp: App {
    @State private var model = AppModel()

    init() { TechnicalTextInput.install() }

    var body: some Scene {
        Window("DNS Resolver", id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: RootView.windowSize.width, idealWidth: RootView.windowSize.width, minHeight: RootView.windowSize.height, idealHeight: RootView.windowSize.height)
                .background(WindowConfigurator())
                .preferredColorScheme(.dark)
        }
        .windowStyle(.hiddenTitleBar)
        .commands { HelpCommands(model: model) }
        .windowResizability(.contentMinSize)
        .defaultLaunchBehavior(.presented)
        .restorationBehavior(.disabled)

        MenuBarExtra {
            MenuBarView().environment(model).preferredColorScheme(.dark)
        } label: {
            Image(systemName: model.presentation.symbol)
                .accessibilityLabel("DNS Resolver: \(model.presentation.title)")
        }
        .menuBarExtraStyle(.window)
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

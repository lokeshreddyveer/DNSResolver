import Combine
import Foundation
import PlatformMacOS
import Sparkle

/// App updates through Sparkle, for the shipped app only.
///
/// The feed, its signature and each update's EdDSA signature are checked by Sparkle against the public key in Info.plist before
/// anything is opened; a feed or archive that fails is reported and nothing is installed. A test build never starts the updater,
/// so simulation runs and UI tests never check, download or show an update window.
@MainActor @Observable
final class AppUpdater {
    static let shared = AppUpdater()

    private(set) var canCheck = false
    private(set) var checksAutomatically = false
    private(set) var installsAutomatically = false
    private(set) var lastCheck: Date?

    var isAvailable: Bool { controller != nil }

    @ObservationIgnored private let controller: SPUStandardUpdaterController?
    @ObservationIgnored private var observers: [AnyCancellable] = []

    private init() {
        guard AppIdentity.isProductionBuild else { controller = nil; return }
        let controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
        self.controller = controller
        let updater = controller.updater
        func watch<V>(_ key: KeyPath<SPUUpdater, V>, _ apply: @escaping @MainActor (AppUpdater, V) -> Void) -> AnyCancellable {
            updater.publisher(for: key).receive(on: DispatchQueue.main).sink { [weak self] value in
                MainActor.assumeIsolated { if let self { apply(self, value) } }
            }
        }
        observers = [
            watch(\.canCheckForUpdates) { $0.canCheck = $1 },
            watch(\.automaticallyChecksForUpdates) { $0.checksAutomatically = $1 },
            watch(\.automaticallyDownloadsUpdates) { $0.installsAutomatically = $1 },
            watch(\.lastUpdateCheckDate) { $0.lastCheck = $1 },
        ]
    }

    func checkForUpdates() { controller?.updater.checkForUpdates() }

    /// Sparkle keeps these in the app's preferences; they are written only when the user changes them.
    func setChecksAutomatically(_ on: Bool) {
        guard let updater = controller?.updater, updater.automaticallyChecksForUpdates != on else { return }
        updater.automaticallyChecksForUpdates = on
        refresh()
    }

    func setInstallsAutomatically(_ on: Bool) {
        guard let updater = controller?.updater, updater.automaticallyDownloadsUpdates != on else { return }
        updater.automaticallyDownloadsUpdates = on
        refresh()
    }

    /// Reads the current values (the first-launch choice and Sparkle's own prompts can change them without a notification).
    func refresh() {
        guard let updater = controller?.updater else { return }
        canCheck = updater.canCheckForUpdates
        checksAutomatically = updater.automaticallyChecksForUpdates
        installsAutomatically = updater.automaticallyDownloadsUpdates
        lastCheck = updater.lastUpdateCheckDate
    }
}

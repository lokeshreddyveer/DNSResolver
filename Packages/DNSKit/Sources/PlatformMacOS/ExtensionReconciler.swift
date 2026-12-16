import DNSCore
import DNSProxyCore
import Foundation
import SystemExtensions

/// One installed copy of the DNS proxy system extension, as macOS reports it (OSSystemExtensionProperties).
public struct InstalledExtension: Equatable, Sendable {
    public var version: String                 // CFBundleVersion
    public var shortVersion: String
    public var isEnabled: Bool
    public var isAwaitingUserApproval: Bool
    public var isUninstalling: Bool            // replaced, waiting for a restart of the Mac to be removed
    public init(version: String, shortVersion: String = "", isEnabled: Bool, isAwaitingUserApproval: Bool = false, isUninstalling: Bool = false) {
        self.version = version; self.shortVersion = shortVersion; self.isEnabled = isEnabled
        self.isAwaitingUserApproval = isAwaitingUserApproval; self.isUninstalling = isUninstalling
    }
}

/// What the app should do about the system extension right now. Decided from facts only (see `ExtensionReconcile.plan`).
public enum ExtensionPlan: Equatable, Sendable {
    /// Installed, enabled and the same build as the one inside the app. Nothing to do.
    case compatible(build: String)
    /// Never installed. Installing needs the user's approval, so it waits for the user to choose a resolver (Use).
    case notInstalled
    /// Installed, but an older or different build than the app carries, and the proxy is not in use: replaced on the next Use.
    case updateDeferred(installed: String, embedded: String)
    /// A genuine update is available and the proxy is in use: submit one activation request.
    case replace(from: String, to: String)
    /// macOS is waiting for the user to approve it in System Settings.
    case needsApproval
    /// macOS said the replacement completes after a restart of the Mac.
    case rebootRequired(embedded: String)
    /// A replacement for this exact pair was submitted a moment ago; wait for it.
    case inProgress(from: String, to: String)
    /// The same replacement was already tried the allowed number of times without the installed build changing: stop (no loop).
    case stuck(from: String, to: String, attempts: Int)
}

public struct ActivationAttempt: Codable, Equatable, Sendable {
    public var installed: String, embedded: String, at: Date
    public var outcome: String          // "submitted", "completed", "reboot", "approval", "failed"
    public init(installed: String, embedded: String, at: Date, outcome: String) { self.installed = installed; self.embedded = embedded; self.at = at; self.outcome = outcome }
}

public enum ExtensionReconcile {
    /// A second request for the same pair inside this window is treated as "still in progress".
    public static let inProgressWindow: TimeInterval = 90
    /// Attempts for one (installed, embedded) pair before giving up until the pair changes.
    public static let maxAttempts = 2

    public static func plan(embedded: String, installed: [InstalledExtension], proxyInUse: Bool,
                            history: [ActivationAttempt], now: Date = Date()) -> ExtensionPlan {
        let live = installed.filter { !$0.isUninstalling }
        if live.contains(where: \.isAwaitingUserApproval) { return .needsApproval }
        guard let current = live.first(where: \.isEnabled) ?? live.first else { return .notInstalled }
        if current.version == embedded && current.isEnabled { return .compatible(build: embedded) }
        guard proxyInUse else { return .updateDeferred(installed: current.version, embedded: embedded) }
        let same = history.filter { $0.installed == current.version && $0.embedded == embedded }
        if same.contains(where: { $0.outcome == "reboot" }) { return .rebootRequired(embedded: embedded) }
        if let last = same.max(by: { $0.at < $1.at }), last.outcome == "submitted", now.timeIntervalSince(last.at) < inProgressWindow {
            return .inProgress(from: current.version, to: embedded)
        }
        // Each attempt is recorded as one "submitted" entry followed by its result, so attempts are counted by the first.
        let tried = same.filter { $0.outcome == "submitted" }.count
        if tried >= maxAttempts { return .stuck(from: current.version, to: embedded, attempts: tried) }
        return .replace(from: current.version, to: embedded)
    }
}

/// Where activation attempts are remembered so a relaunch does not retry in a loop. Small, local, no personal data.
public protocol ActivationHistoryStore: Sendable {
    func load() -> [ActivationAttempt]
    func save(_ attempts: [ActivationAttempt])
}

public final class UserDefaultsActivationHistory: ActivationHistoryStore, @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "extensionActivationHistory"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    public func load() -> [ActivationAttempt] {
        guard let d = defaults.data(forKey: key) else { return [] }
        return (try? JSONDecoder().decode([ActivationAttempt].self, from: d)) ?? []
    }
    public func save(_ a: [ActivationAttempt]) { defaults.set(try? JSONEncoder().encode(Array(a.suffix(20))), forKey: key) }
}

/// What the user sees, in order of how much attention it needs.
public enum ExtensionStatus: Equatable, Sendable {
    case unknown
    case upToDate(build: String)
    case updating(from: String, to: String)
    case needsApproval
    case rebootRequired
    case failed(String)
    case incompatible(String)
}

/// Reads macOS's record of installed copies (OSSystemExtensionRequest.propertiesRequest: a supported API, no private calls).
final class ExtensionPropertiesFetcher: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<[InstalledExtension]?, Never>?

    func fetch(identifier: String, timeout: TimeInterval = 10) async -> [InstalledExtension]? {
        await withCheckedContinuation { (c: CheckedContinuation<[InstalledExtension]?, Never>) in
            lock.lock(); continuation = c; lock.unlock()
            let req = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: identifier, queue: .main)
            req.delegate = self
            OSSystemExtensionManager.shared.submitRequest(req)
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { [weak self] in self?.finish(nil) }
        }
    }
    private func finish(_ v: [InstalledExtension]?) {
        lock.lock(); let c = continuation; continuation = nil; lock.unlock(); c?.resume(returning: v)
    }
    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        finish(properties.map { InstalledExtension(version: $0.bundleVersion, shortVersion: $0.bundleShortVersion, isEnabled: $0.isEnabled,
                                                    isAwaitingUserApproval: $0.isAwaitingUserApproval, isUninstalling: $0.isUninstalling) })
    }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) { finish([]) }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) { finish(nil) }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .cancel }   // a properties request never replaces anything
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}
}

/// Brings the installed and running extension in line with the one bundled in the app, once, at launch.
/// Idempotent (one in-flight reconcile at a time, bounded attempts per version pair), and never installs for the first time on its own.
public actor ExtensionReconciler {
    public struct Report: Equatable, Sendable {
        public var status: ExtensionStatus
        public var embeddedBuild: String
        public var installedBuilds: [String]
        public var runningBuild: String?
        public var pendingRemovals: Int
        /// After a replacement: the running build matched, the control handshake worked and the resolver was verified.
        public var verifiedAfterReplacement: Bool?
    }

    private let controller: DNSProxyController
    private let control: ProxyControlClient
    private let history: ActivationHistoryStore
    private var running = false
    private let fetch: @Sendable () async -> [InstalledExtension]?

    public init(controller: DNSProxyController, control: ProxyControlClient, history: ActivationHistoryStore = UserDefaultsActivationHistory(),
                fetch: (@Sendable () async -> [InstalledExtension]?)? = nil) {
        self.controller = controller; self.control = control; self.history = history
        self.fetch = fetch ?? { await ExtensionPropertiesFetcher().fetch(identifier: DNSProxyController.extensionBundleID) }
    }

    /// The build number inside this app's bundle (the one macOS would install).
    public static func embeddedBuild(in bundle: Bundle = .main) -> String? {
        let url = bundle.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/\(DNSProxyController.extensionBundleID).systemextension")
        return Bundle(url: url)?.object(forInfoDictionaryKey: "CFBundleVersion") as? String
    }

    public func reconcile(embedded: String, proxyInUse: Bool, now: @Sendable () -> Date = { Date() }) async -> Report {
        guard !running else { return Report(status: .unknown, embeddedBuild: embedded, installedBuilds: [], runningBuild: nil, pendingRemovals: 0, verifiedAfterReplacement: nil) }
        running = true; defer { running = false }
        let installed = await fetch() ?? []
        var attempts = history.load()
        let plan = ExtensionReconcile.plan(embedded: embedded, installed: installed, proxyInUse: proxyInUse, history: attempts, now: now())
        let pending = installed.filter(\.isUninstalling).count
        var report = Report(status: .unknown, embeddedBuild: embedded, installedBuilds: installed.filter { !$0.isUninstalling }.map(\.version),
                            runningBuild: nil, pendingRemovals: pending, verifiedAfterReplacement: nil)
        switch plan {
        case .compatible(let b):
            report.status = .upToDate(build: b)
            if proxyInUse {
                switch await control.handshake(attempts: 2) {
                case .success(let h):
                    report.runningBuild = h.extensionBuild
                    if h.extensionBuild != b { report.status = .incompatible("The running DNS proxy is build \(h.extensionBuild) but build \(b) is installed. It is replaced when macOS next restarts the proxy; restarting the Mac applies it now.") }
                case .failure(.staleExtension(let running, let expected)):
                    // Installed says current, but another build answered: say so, do not loop and do not use its replies.
                    report.runningBuild = running
                    report.status = .incompatible("The running DNS proxy is build \(running) but build \(expected) is installed. It is replaced when macOS next restarts the proxy; restarting the Mac applies it now.")
                case .failure(.versionMismatch(let v)):
                    report.status = .incompatible("The running DNS proxy speaks control protocol \(v), which this app does not. Restart the Mac so macOS replaces it.")
                case .failure(.misconfigured(let why)): report.status = .failed(why)
                case .failure: break
                }
            }
        case .notInstalled: report.status = .unknown
        case .updateDeferred: report.status = .unknown
        case .needsApproval: report.status = .needsApproval
        case .rebootRequired: report.status = .rebootRequired
        case .inProgress(let f, let t): report.status = .updating(from: f, to: t)
        case .stuck(let f, let t, let n): report.status = .failed("The DNS proxy update from build \(f) to \(t) was tried \(n) times and did not take effect. Choose a resolver (Use) to retry, or restart the Mac.")
        case .replace(let f, let t):
            report.status = .updating(from: f, to: t)
            attempts.append(ActivationAttempt(installed: f, embedded: t, at: now(), outcome: "submitted")); history.save(attempts)
            do {
                try await controller.activateExtension()
                attempts.append(ActivationAttempt(installed: f, embedded: t, at: now(), outcome: "completed")); history.save(attempts)
            } catch DNSPlatformError.approvalRequired {
                report.status = .needsApproval; mark(&attempts, f, t, "approval", now()); return report
            } catch {
                report.status = .failed(error.localizedDescription); mark(&attempts, f, t, "failed", now()); return report
            }
            // Success is only reported after the new build answers, over the authenticated channel.
            // Each build has its own control service name (D37-01), so the old build cannot answer here; the new one appears once
            // macOS has started it. Bounded wait (about 25 s), then the honest state below.
            var seen: String?
            for i in 0..<8 {
                switch await control.handshake(attempts: 1) {
                case .success(let h): seen = h.extensionBuild
                case .failure(.staleExtension(let running, _)): seen = running
                default: break
                }
                if seen == t { break }
                try? await Task.sleep(for: .milliseconds(500 << min(i, 3)))
            }
            report.runningBuild = seen
            let after = await fetch() ?? []
            report.installedBuilds = after.filter { !$0.isUninstalling }.map(\.version)
            report.pendingRemovals = after.filter(\.isUninstalling).count
            if seen == t { report.status = .upToDate(build: t); report.verifiedAfterReplacement = true }
            else if after.contains(where: { $0.version == t && !$0.isUninstalling && $0.isEnabled }) {
                report.status = .rebootRequired; mark(&attempts, f, t, "reboot", now())
            } else { report.status = .failed("macOS accepted the update but build \(t) is not running yet.") }
        }
        return report
    }

    private func mark(_ a: inout [ActivationAttempt], _ f: String, _ t: String, _ outcome: String, _ at: Date) {
        a.append(ActivationAttempt(installed: f, embedded: t, at: at, outcome: outcome)); history.save(a)
    }
}

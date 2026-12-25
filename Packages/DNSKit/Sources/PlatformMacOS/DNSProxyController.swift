import DNSCore
import DNSProxyCore
import Foundation
import NetworkExtension
import Security
import SystemExtensions

/// Installs the DNS proxy system extension and switches the system DNS proxy on or off.
/// Requires the system-extension install entitlement and a Developer ID build running from /Applications.
public final class DNSProxyController: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    public static let extensionBundleID = "com.dnsresolver.app.dnsproxy"

    public enum Event: Sendable, Equatable {
        case needsApproval
        case activated
        case willCompleteAfterReboot
        case failed(String)
    }

    private let lock = NSLock()
    private var continuations: [CheckedContinuation<Void, Error>] = []
    private var eventHandler: (@Sendable (Event) -> Void)?

    public override init() { super.init() }

    public static var isAvailable: Bool {
        guard let task = SecTaskCreateFromSelf(nil),
              let v = SecTaskCopyValueForEntitlement(task, "com.apple.developer.system-extension.install" as CFString, nil)
        else { return false }
        return (v as? Bool) ?? false
    }

    public func setEventHandler(_ h: (@Sendable (Event) -> Void)?) { lock.lock(); eventHandler = h; lock.unlock() }
    private func emit(_ e: Event) { lock.lock(); let h = eventHandler; lock.unlock(); h?(e) }

    // MARK: Extension lifecycle

    /// Submits the activation request. Returns when the extension is installed; `.needsApproval` is reported
    /// through the event handler while the user approves it in System Settings.
    public func activateExtension() async throws {
        guard AppIdentity.isProductionBuild else { throw DNSPlatformError.failed(AppIdentity.testBuildRefusal) }
        // One activation request at a time. A second caller joins the one in flight and gets its result; it neither replaces it
        // (the first caller used to be cancelled while macOS went on with the request) nor submits a duplicate.
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            lock.lock()
            let inFlight = !continuations.isEmpty
            continuations.append(c)
            lock.unlock()
            guard !inFlight else { return }
            let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Self.extensionBundleID, queue: .main)
            req.delegate = self
            OSSystemExtensionManager.shared.submitRequest(req)
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        lock.lock(); let all = continuations; continuations = []; lock.unlock()
        for c in all {
            switch result {
            case .success: c.resume()
            case .failure(let e): c.resume(throwing: e)
            }
        }
    }

    public func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                        withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .replace }

    /// Approval happens in System Settings and can take any time, so the caller is released now (the app shows "awaiting
    /// approval" and stays usable); pressing Use again after approving continues.
    public func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        emit(.needsApproval)
        finish(.failure(DNSPlatformError.approvalRequired))
    }

    public func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        emit(result == .willCompleteAfterReboot ? .willCompleteAfterReboot : .activated)
        finish(.success(()))
    }

    public func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let ns = error as NSError
        emit(.failed("\(ns.localizedDescription) (\(ns.domain) \(ns.code))"))
        finish(.failure(error))
    }

    // MARK: Proxy configuration

    /// The only proxy protocol the app saves (P5-15): the extension's identifier and the allowlisted values, never a resolver.
    /// macOS keeps it in a file every local account can read; the resolver lives in the extension's root-only store.
    public static func makeProtocol() -> NEDNSProxyProviderProtocol {
        let p = NEDNSProxyProviderProtocol()
        p.providerBundleIdentifier = extensionBundleID
        p.providerConfiguration = SystemProxyConfiguration.values
        return p
    }

    /// Starts the proxy with `config`. Returns false, changing nothing, when the proxy turns out to be running already and no
    /// restart was asked for: a running proxy is never stopped here except by the explicit Repair (`forceRestart`), because a stop
    /// is a window in which macOS sends DNS around the proxy. The caller then changes the resolver in place over the control channel.
    @discardableResult
    public func enable(_ config: DNSProxyConfiguration, forceRestart: Bool = false) async throws -> Bool {
        // Never save or start a resolver the policy refuses: a start with one is refused by the extension anyway.
        guard config.isPermitted else { throw DNSPlatformError.invalid(StrictPolicy.refusal(for: config.transport) ?? "This resolver is not supported.") }
        guard AppIdentity.isProductionBuild else { throw DNSPlatformError.failed(AppIdentity.testBuildRefusal) }
        let m = NEDNSProxyManager.shared()
        try await m.loadFromPreferences()
        switch ProxyRecovery.startDecision(enabledNow: m.isEnabled && m.providerProtocol != nil, forceRestart: forceRestart) {
        case .alreadyRunning: return false
        case .start, .restart: break
        }
        // A restart (Repair only): macOS hands the configuration to the provider only when it starts. The new start must wait until
        // the old stop has finished: a start that arrives while the session is still stopping is merged into it ("update
        // configuration"), and the provider keeps the old resolver.
        var restarts = false
        if m.isEnabled, forceRestart {
            restarts = true
            let stopped = ProxySignal(ProxyLifecycle.stopped)
            m.isEnabled = false
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            // A start that arrives while the old session is still stopping is merged into it and the provider keeps the OLD resolver, so
            // a stop that did not finish is an error, never something to start on top of and then call a success.
            guard await stopped.wait(seconds: 4) else {
                throw DNSPlatformError.failed("The DNS proxy did not stop in time, so the new resolver was not started. The previous one may still be serving; try again.")
            }
        }
        let started = ProxySignal(ProxyLifecycle.started)
        let wasRunning = m.isEnabled
        // No resolver goes to macOS: the extension starts from its own saved resolver, or waits (refusing lookups) for the
        // verified switch the caller sends over the control channel right after this start.
        m.providerProtocol = Self.makeProtocol()
        m.localizedDescription = SystemProxyConfiguration.description
        m.isEnabled = true
        try await m.saveToPreferences()
        // A start is expected whenever the proxy was off or was just switched off; wait for it so the caller knows the new
        // resolver is live. A missing signal is not fatal (the app also pushes the resolver over XPC), but it is logged.
        if restarts || !wasRunning { _ = await started.wait(seconds: 8) }
        return true
    }

    /// Replaces a saved configuration that still holds more than the allowlist (one saved by Build 74 or earlier carries the
    /// whole resolver) with the minimal one, through the supported API: the system rewrites its copy. The proxy is not switched off
    /// or on; a running session only receives an "update configuration" and keeps running. Called only once the extension has
    /// confirmed that its own store holds the resolver, so the next start does not depend on the copy being removed.
    /// Returns true when something was rewritten.
    @discardableResult
    public func minimizeSavedConfiguration() async throws -> Bool {
        guard AppIdentity.isProductionBuild else { return false }
        let m = NEDNSProxyManager.shared()
        try await m.loadFromPreferences()
        guard let p = m.providerProtocol else { return false }
        guard SystemProxyConfiguration.needsMinimizing(p.providerConfiguration, savedDescription: m.localizedDescription) else { return false }
        m.providerProtocol = Self.makeProtocol()
        m.localizedDescription = SystemProxyConfiguration.description
        try await m.saveToPreferences()
        return true
    }

    public func disable() async throws {
        guard AppIdentity.isProductionBuild else { throw DNSPlatformError.failed(AppIdentity.testBuildRefusal) }
        let m = NEDNSProxyManager.shared()
        try await m.loadFromPreferences()
        guard m.providerProtocol != nil else { return }
        m.isEnabled = false
        try await m.saveToPreferences()
    }

    /// nil when no proxy configuration exists; otherwise whether it is enabled.
    public func isEnabled() async -> Bool? {
        guard AppIdentity.isProductionBuild else { return nil }
        let m = NEDNSProxyManager.shared()
        guard (try? await m.loadFromPreferences()) != nil, m.providerProtocol != nil else { return nil }
        return m.isEnabled
    }
}


/// Waits for one Darwin notification posted by the extension. Register before triggering the action, then `wait`.
final class ProxySignal: @unchecked Sendable {
    private let name: String
    private let lock = NSLock()
    private var seen = false
    private var waiter: CheckedContinuation<Bool, Never>?

    init(_ name: String) {
        self.name = name
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), Unmanaged.passUnretained(self).toOpaque(), { _, observer, _, _, _ in
            guard let observer else { return }
            Unmanaged<ProxySignal>.fromOpaque(observer).takeUnretainedValue().fire()
        }, name as CFString, nil, .deliverImmediately)
    }
    deinit { CFNotificationCenterRemoveEveryObserver(CFNotificationCenterGetDarwinNotifyCenter(), Unmanaged.passUnretained(self).toOpaque()) }

    private func fire() {
        lock.lock(); seen = true; let w = waiter; waiter = nil; lock.unlock()
        w?.resume(returning: true)
    }

    /// true if the signal arrived (before or during the wait), false on timeout.
    func wait(seconds: Double) async -> Bool {
        await withCheckedContinuation { (c: CheckedContinuation<Bool, Never>) in
            lock.lock()
            if seen { lock.unlock(); c.resume(returning: true); return }
            waiter = c
            lock.unlock()
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { [weak self] in
                guard let self else { return }
                self.lock.lock(); let w = self.waiter; self.waiter = nil; self.lock.unlock()
                w?.resume(returning: false)
            }
        }
    }
}

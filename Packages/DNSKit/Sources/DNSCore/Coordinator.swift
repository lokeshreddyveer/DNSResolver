import Foundation

/// Lifecycle of the app-owned DNS configuration.
public enum DNSState: Equatable, Sendable {
    case systemDefault
    case applying(profileID: String)
    case awaitingApproval(profileID: String)
    /// Saved and enabled, but the effective resolver list could not confirm it.
    case configuredUnverified(profileID: String)
    /// Saved, enabled, and the system reports the selected resolver addresses as effective.
    /// This does NOT prove that every app's DNS traffic uses it, or that transport encryption is in force.
    case activeVerified(profileID: String)
    case inactive(profileID: String)
    case degraded(profileID: String, reason: String)
    case conflicting(reason: String)
    /// Saved and enabled, but a VPN that owns the primary route is answering DNS with its own servers.
    case overriddenByVPN(profileID: String, interface: String, servers: [String])
    /// The DNS proxy engine carries DNS (works alongside a VPN, enables local filtering).
    case protectedByProxy(name: String)
    case restoring
    case failed(reason: String)

    public var profileID: String? {
        switch self {
        case .applying(let id), .awaitingApproval(let id), .configuredUnverified(let id),
             .activeVerified(let id), .inactive(let id), .degraded(let id, _), .overriddenByVPN(let id, _, _):
            id
        default: nil
        }
    }

    public var isBusy: Bool {
        switch self {
        case .applying, .restoring: true
        default: false
        }
    }
}

public enum DNSCoordinatorError: Error, Equatable, LocalizedError, Sendable {
    case busy
    case validation(DNSValidationError)
    case platform(DNSPlatformError)

    public var errorDescription: String? {
        switch self {
        case .busy: "Another change is in progress."
        case .validation(let e): e.errorDescription
        case .platform(let e): e.errorDescription
        }
    }
}

/// Serialises every mutation of the system configuration and owns the state machine.
/// Transaction: validate → snapshot → apply → reload → verify → commit or roll back.
public actor DNSCoordinator {
    private let platform: DNSPlatform
    private let store: AppliedStateStore
    private let proxy: DNSProxyPlatform?
    private let proxyStore: ProxyRecordStore?
    public private(set) var state: DNSState = .systemDefault
    /// Set when a resolver is serving but could not be saved for the next start (either side), until a later change saves cleanly.
    public private(set) var persistenceIssue: String?
    private var busy = false
    /// Bumped when an apply or restore starts and when it ends. A refresh that began earlier and was suspended on a platform read
    /// holds a stale picture of the system: it must not write state or stores after the operation it overlapped.
    private var operationEpoch = 0
    private var refreshPending = false
    private func beginOperation() { busy = true; operationEpoch += 1 }
    private func endOperation() {
        busy = false; operationEpoch += 1
        if refreshPending { refreshPending = false; Task { await self.refresh() } }     // changes seen during the operation: look once, afterwards
    }
    /// True while nothing has started since `epoch` was read.
    private func isCurrent(_ epoch: Int) -> Bool { !busy && epoch == operationEpoch }
    public let log = DiagnosticLog.shared
    private var subscribers: [UUID: AsyncStream<DNSState>.Continuation] = [:]
    private var observer: Task<Void, Never>?

    public init(platform: DNSPlatform, store: AppliedStateStore, proxy: DNSProxyPlatform? = nil, proxyStore: ProxyRecordStore? = nil) {
        self.platform = platform
        self.store = store
        self.proxy = proxy
        self.proxyStore = proxyStore
    }

    /// What the proxy engine is currently set to forward to, if it is the active engine.
    public nonisolated var proxyRecord: DNSProxyConfiguration? { proxyStore?.load() }
    /// A saved proxy resolver that the encrypted-only policy refuses (for example DNSCrypt from an older version). It is never
    /// started again and never replaced automatically; the app offers a migration the user confirms.
    public nonisolated var legacyProxyConfiguration: DNSProxyConfiguration? { proxyStore?.load().flatMap { $0.isPermitted ? nil : $0 } }

    deinit { observer?.cancel() }

    public nonisolated var isSimulated: Bool { platform.isSimulated }

    public func states() -> AsyncStream<DNSState> {
        let (stream, continuation) = AsyncStream<DNSState>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let id = UUID()
        subscribers[id] = continuation
        continuation.yield(state)
        continuation.onTermination = { [weak self] _ in
            Task { await self?.dropSubscriber(id) }
        }
        return stream
    }

    private func dropSubscriber(_ id: UUID) { subscribers[id] = nil }

    private func setState(_ new: DNSState) {
        guard new != state else { return }
        state = new
        for c in subscribers.values { c.yield(new) }
    }

    /// Re-reads the system whenever it reports a change (no polling).
    public func startObserving() {
        guard observer == nil else { return }
        let changes = platform.changeNotifications()
        observer = Task { [weak self] in
            for await _ in changes {
                if Task.isCancelled { break }
                await self?.refresh()
            }
        }
    }

    public func stopObserving() {
        observer?.cancel()
        observer = nil
    }

    // MARK: Apply

    public func apply(_ profile: DNSProfile) async throws {
        // DoQ, DoH3, DNSCrypt and ODoH exist only in the DNS proxy engine; the native engine cannot carry them.
        if profile.endpoint.needsProxy { try await applyViaProxy(profile); return }
        guard !busy else { throw DNSCoordinatorError.busy }
        beginOperation()
        defer { endOperation() }

        let valid: DNSProfile
        do { valid = try DNSValidator.validate(profile) } catch let e as DNSValidationError {
            throw DNSCoordinatorError.validation(e)
        }

        let previousState = state
        let previousRecord = store.load()
        setState(.applying(profileID: valid.id))

        let snapshot: InstalledConfiguration?
        do { snapshot = try await platform.load() } catch {
            let e = Self.platformError(error)
            setState(previousState)
            throw DNSCoordinatorError.platform(e)
        }

        do {
            try await platform.save(valid.endpoint, name: valid.name)
        } catch {
            let e = Self.platformError(error)
            if e == .approvalRequired {
                // The proxy keeps carrying DNS until the native configuration is approved; `refresh` retires it then.
                store.save(AppliedRecord(profileID: valid.id, endpoint: valid.endpoint))
                setState(.awaitingApproval(profileID: valid.id))
                return
            }
            await rollback(to: snapshot, previousState: previousState)
            store.save(previousRecord)
            throw DNSCoordinatorError.platform(e)
        }

        store.save(AppliedRecord(profileID: valid.id, endpoint: valid.endpoint))
        // macOS accepts the save but keeps new native settings switched off until the user enables them in System Settings,
        // and enabling them there is what switches the proxy off (macOS allows one of the two per app). Retiring the proxy
        // before that would leave DNS on the system default, unencrypted and unfiltered, for as long as approval takes.
        // So the proxy keeps carrying DNS until the native configuration is enabled; `refresh` retires it then.
        if proxyStore?.load() != nil, (try? await platform.load())?.isEnabled != true {
            setState(.awaitingApproval(profileID: valid.id))
            return
        }
        if let why = await retireProxy() { setState(.conflicting(reason: why)); return }
        await reconcile(profileID: valid.id, desired: valid.endpoint, justApplied: true)
    }

    // MARK: Proxy engine

    /// Switches to (or re-targets) the DNS proxy engine. The native configuration is removed only after the proxy is
    /// running, so there is never a moment without DNS, and never two app-owned mechanisms at once.
    public func applyViaProxy(_ profile: DNSProfile, fallback: DNSProfile? = nil) async throws {
        guard let proxy, let proxyStore else { throw DNSCoordinatorError.platform(.failed("The DNS proxy engine is not available in this build.")) }
        guard !busy else { throw DNSCoordinatorError.busy }
        beginOperation()
        defer { endOperation() }
        let valid: DNSProfile
        do { valid = try DNSValidator.validate(profile) } catch let e as DNSValidationError { throw DNSCoordinatorError.validation(e) }
        guard var config = DNSProxyConfiguration(profile: valid) else {
            throw DNSCoordinatorError.platform(.failed("This resolver cannot be used through the DNS proxy: it needs a hostname and at least one IP address."))
        }
        if let fallback, let fb = try? DNSValidator.validate(fallback), fb.endpoint.transport.isEncrypted,
           var second = DNSProxyConfiguration(profile: fb) {
            second.fallback = []
            config.fallback = [second]
        }
        let previous = state
        setState(.applying(profileID: valid.id))
        do {
            // Always ask: macOS ignores the request when the installed extension is current and upgrades it when it is not,
            // so a new app version never leaves an old extension running behind it.
            // The extension is installed and upgraded by the launch-time reconciler (one owner of activation requests). A normal
            // switch asks only when the proxy is not running yet, which is the first-time install/approval path.
            if !(await proxy.isEnabled()) { try await proxy.activate() }
            try await proxy.enable(config)
        } catch {
            if Self.platformError(error) == .approvalRequired { setState(.awaitingApproval(profileID: valid.id)); return }
            setState(previous)
            throw DNSCoordinatorError.platform(Self.platformError(error))
        }
        proxyStore.save(config)
        persistenceIssue = proxy.persistenceIssue
        do { if try await platform.load() != nil { try await platform.remove() } } catch {
            // The proxy is already carrying DNS; a leftover native entry is reported, not hidden. The native record is cleared
            // because a native record beside a running proxy means "native chosen, awaiting approval" to `refresh`.
            store.save(nil)
            setState(.conflicting(reason: "The previous DNS configuration could not be removed: \(Self.platformError(error).localizedDescription)"))
            return
        }
        store.save(nil)
        setState(.protectedByProxy(name: config.displayName))
    }

    /// Turns the proxy engine off and forgets it.
    /// Returns nil once the proxy is off and forgotten; otherwise why it is not. A proxy that could not be switched off is still
    /// carrying DNS, so its record is kept and nothing may claim the system is back to its own DNS.
    private func retireProxy() async -> String? {
        guard let proxy, proxyStore?.load() != nil else { return nil }
        do { try await proxy.disable() } catch {
            return "The DNS proxy could not be switched off (\(Self.platformError(error).localizedDescription)); it is still carrying DNS."
        }
        proxyStore?.save(nil)
        return nil
    }

    // MARK: Restore

    /// Removes this app's configuration only. macOS continues with whatever DHCP, manual,
    /// VPN or MDM DNS it had; none of that is read or modified here.
    public func restore() async throws {
        guard !busy else { throw DNSCoordinatorError.busy }
        beginOperation()
        defer { endOperation() }
        let previousState = state
        setState(.restoring)
        if let why = await retireProxy() {
            setState(.failed(reason: why))
            throw DNSCoordinatorError.platform(.failed(why))
        }
        do {
            if try await platform.load() != nil { try await platform.remove() }
            if try await platform.load() != nil {
                setState(.failed(reason: "The configuration is still installed. Remove it in System Settings."))
                throw DNSCoordinatorError.platform(.failed("The configuration could not be removed."))
            }
            store.save(nil)
            setState(.systemDefault)
        } catch let e as DNSCoordinatorError {
            throw e
        } catch {
            let e = Self.platformError(error)
            setState(.failed(reason: e.localizedDescription))
            throw DNSCoordinatorError.platform(e)
        }
    }

    // MARK: Refresh

    /// Reloads the system state after a notification, wake, or network change.

    public func refresh() async {
        guard !busy else { refreshPending = true; return }
        let epoch = operationEpoch
        if let c = proxyStore?.load(), !c.isPermitted {
            // A resolver saved by an older version uses a transport the encrypted-only policy refuses. It is neither used nor
            // replaced by another resolver: the user chooses one.
            setState(.conflicting(reason: StrictPolicy.refusal(for: c.transport) ?? "The saved resolver is not supported.")); return
        }
        if let c = proxyStore?.load() {
            if store.load() != nil, let installed = try? await platform.load(), installed.isEnabled {
                guard isCurrent(epoch) else { return }
                if let why = await retireProxy() { setState(.conflicting(reason: why)); return }   // the native configuration the user approved takes over
            } else if let proxy, await Self.stillEnabled(proxy) {
                guard isCurrent(epoch) else { return }
                // A native configuration chosen but not yet enabled: the proxy is only bridging until the user approves it.
                if let r = store.load() { setState(.awaitingApproval(profileID: r.profileID)); return }
                setState(.protectedByProxy(name: c.displayName)); return
            } else {
                // Only forget the saved proxy if nothing changed while we were asking: a switch in progress also looks like "not enabled".
                guard isCurrent(epoch) else { return }
                log.log(.warning, "policy", "The DNS proxy is no longer enabled in macOS; the saved proxy resolver was forgotten.")
                proxyStore?.save(nil)   // the proxy was removed outside the app
            }
        }
        let record = store.load()
        do {
            let installed = try await platform.load()
            guard isCurrent(epoch) else { return }      // an apply started while the system was being read: its result is the truth
            if let i = installed, !i.endpoint.transport.isAllowed {
                setState(.conflicting(reason: StrictPolicy.refusal(for: i.endpoint.transport) ?? "The installed resolver is not supported.")); return
            }
            switch (record, installed) {
            case (nil, nil):
                setState(.systemDefault)
            case (nil, .some):
                setState(.conflicting(reason: "A DNS configuration that this app did not create is installed."))
            case (.some, nil):
                store.save(nil)
                setState(.systemDefault)
            case (.some(let r), .some):
                await reconcile(profileID: r.profileID, desired: r.endpoint, justApplied: false, epoch: epoch)
            }
        } catch {
            if case .entitlementMissing = Self.platformError(error) {
                setState(.systemDefault)
            } else {
                setState(.failed(reason: Self.platformError(error).localizedDescription))
            }
        }
    }

    /// Records the outcome of an on-demand reachability probe. Never changes a saved configuration.
    public func noteProbe(success: Bool, detail: String) {
        switch (state, success) {
        case (.activeVerified(let id), false), (.configuredUnverified(let id), false):
            setState(.degraded(profileID: id, reason: detail))
        case (.degraded(let id, _), true):
            setState(.configuredUnverified(profileID: id))
            Task { await self.refresh() }
        default: break
        }
    }

    // MARK: Internals

    private func reconcile(profileID: String, desired: ResolverEndpoint, justApplied: Bool, epoch: Int? = nil) async {
        func stale() -> Bool { if let e = epoch { return !isCurrent(e) } else { return false } }
        let installed: InstalledConfiguration?
        do { installed = try await platform.load() } catch {
            if stale() { return }
            setState(.failed(reason: Self.platformError(error).localizedDescription))
            return
        }
        if stale() { return }
        guard let installed else {
            setState(.failed(reason: "The system did not keep the configuration."))
            return
        }
        guard installed.endpoint == desired else {
            setState(.conflicting(reason: "Another app, profile, or administrator changed the DNS configuration."))
            return
        }
        guard installed.isEnabled else {
            if justApplied || state == .awaitingApproval(profileID: profileID) {
                setState(.awaitingApproval(profileID: profileID))
            } else {
                setState(.inactive(profileID: profileID))
            }
            return
        }
        if let o = await platform.dnsOverride(), !stale(), Set(o.servers.compactMap(DNSValidator.canonicalAddress)).isDisjoint(with: desired.addresses) {
            setState(.overriddenByVPN(profileID: profileID, interface: o.interface, servers: o.servers))
            return
        }
        let effective = Set(await platform.effectiveResolverAddresses().compactMap(DNSValidator.canonicalAddress))
        if stale() { return }
        if !desired.addresses.isEmpty, desired.addresses.contains(where: effective.contains) {
            setState(.activeVerified(profileID: profileID))
        } else {
            setState(.configuredUnverified(profileID: profileID))
        }
    }

    private func rollback(to snapshot: InstalledConfiguration?, previousState: DNSState) async {
        do {
            let now = try await platform.load()
            if now == snapshot {
                setState(previousState)
                return
            }
            if let snapshot {
                try await platform.save(snapshot.endpoint, name: snapshot.name)
            } else {
                try await platform.remove()
            }
            setState(previousState)
        } catch {
            setState(.failed(reason: "Could not restore the previous configuration: \(Self.platformError(error).localizedDescription)"))
        }
    }

    /// A single "not enabled" read can be transient (an extension upgrade, a preferences reload), so ask twice before believing it.
    private static func stillEnabled(_ proxy: DNSProxyPlatform) async -> Bool {
        if await proxy.isEnabled() { return true }
        try? await Task.sleep(for: .milliseconds(400))
        return await proxy.isEnabled()
    }

    static func platformError(_ error: Error) -> DNSPlatformError {
        if let e = error as? DNSPlatformError { return e }
        return .failed(error.localizedDescription)
    }
}

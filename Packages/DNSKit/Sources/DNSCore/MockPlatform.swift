import Foundation

/// Deterministic in-memory platform. Used by tests and by unsigned development builds.
/// Nothing it reports is evidence of real system behaviour.
public actor MockDNSPlatform: DNSPlatform {
    public nonisolated let isSimulated = true

    public private(set) var installed: InstalledConfiguration?
    public var requiresApproval = false
    public var saveError: DNSPlatformError?
    public var removeError: DNSPlatformError?
    public var loadError: DNSPlatformError?
    /// If true, effective resolvers mirror the installed addresses (when enabled).
    public var reportsEffective = true
    public private(set) var saveCount = 0
    public private(set) var removeCount = 0
    /// Artificial latency to exercise concurrency.
    public var delay: Duration = .zero
    /// Simulates a platform that changes state and then reports an error.
    public var mutatesBeforeSaveError = false
    /// Number of saves that fail while `saveError` is set.
    public var failingSaves = Int.max
    /// Simulates a VPN that owns the primary route and its own DNS servers.
    public var override: DNSOverride?

    private nonisolated let stream: AsyncStream<Void>
    private nonisolated let continuation: AsyncStream<Void>.Continuation

    public init(installed: InstalledConfiguration? = nil) {
        self.installed = installed
        (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
    }

    public func configure(
        requiresApproval: Bool? = nil,
        saveError: DNSPlatformError?? = nil,
        removeError: DNSPlatformError?? = nil,
        loadError: DNSPlatformError?? = nil,
        reportsEffective: Bool? = nil,
        delay: Duration? = nil,
        mutatesBeforeSaveError: Bool? = nil,
        failingSaves: Int? = nil,
        override: DNSOverride?? = nil
    ) {
        if let override { self.override = override }
        if let requiresApproval { self.requiresApproval = requiresApproval }
        if let saveError { self.saveError = saveError }
        if let removeError { self.removeError = removeError }
        if let loadError { self.loadError = loadError }
        if let reportsEffective { self.reportsEffective = reportsEffective }
        if let delay { self.delay = delay }
        if let mutatesBeforeSaveError { self.mutatesBeforeSaveError = mutatesBeforeSaveError }
        if let failingSaves { self.failingSaves = failingSaves }
    }

    /// Simulates the user enabling the configuration in System Settings.
    public func simulateUserApproval() {
        installed?.isEnabled = true
        continuation.yield()
    }

    /// Simulates another app / MDM / the user replacing or removing the configuration.
    public func simulateExternalChange(_ config: InstalledConfiguration?) {
        installed = config
        continuation.yield()
    }

    public func load() async throws -> InstalledConfiguration? {
        try await pause()
        if let loadError { throw loadError }
        return installed
    }

    public func save(_ endpoint: ResolverEndpoint, name: String) async throws {
        try await pause()
        saveCount += 1
        let enabled = installed?.isEnabled ?? !requiresApproval
        if let saveError, failingSaves > 0 {
            failingSaves -= 1
            if mutatesBeforeSaveError { installed = InstalledConfiguration(endpoint: endpoint, isEnabled: enabled, name: name) }
            throw saveError
        }
        installed = InstalledConfiguration(endpoint: endpoint, isEnabled: enabled, name: name)
        continuation.yield()
    }

    public func remove() async throws {
        try await pause()
        removeCount += 1
        if let removeError { throw removeError }
        installed = nil
        continuation.yield()
    }

    public func dnsOverride() async -> DNSOverride? { override }

    public func effectiveResolverAddresses() async -> [String] {
        guard reportsEffective, let installed, installed.isEnabled else { return [] }
        return installed.endpoint.addresses
    }

    public nonisolated func changeNotifications() -> AsyncStream<Void> { stream }

    private func pause() async throws {
        if delay > .zero { try await Task.sleep(for: delay) }
    }
}

/// In-memory applied-state store for tests.
public final class InMemoryAppliedStateStore: AppliedStateStore, @unchecked Sendable {
    private let lock = NSLock()
    private var record: AppliedRecord?
    public init(_ record: AppliedRecord? = nil) { self.record = record }
    public func load() -> AppliedRecord? { lock.withLock { record } }
    public func save(_ record: AppliedRecord?) { lock.withLock { self.record = record } }
}

public final class MockDNSProxyPlatform: DNSProxyPlatform, @unchecked Sendable {
    private let lock = NSLock()
    private var _enabled = false
    private var _config: DNSProxyConfiguration?
    private var _fail = false
    private var _activations = 0
    private var _failDisable = false
    public var failDisable: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _failDisable }
        set { lock.lock(); _failDisable = newValue; lock.unlock() }
    }
    private var _issue: String?
    public var persistenceIssue: String? {
        get { lock.lock(); defer { lock.unlock() }; return _issue }
        set { lock.lock(); _issue = newValue; lock.unlock() }
    }
    public init() {}
    public var activations: Int { lock.lock(); defer { lock.unlock() }; return _activations }
    public var current: DNSProxyConfiguration? { lock.lock(); defer { lock.unlock() }; return _config }
    public var failActivation: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _fail }
        set { lock.lock(); _fail = newValue; lock.unlock() }
    }
    private func countActivation() { lock.lock(); _activations += 1; lock.unlock() }
    private func set(enabled: Bool, config: DNSProxyConfiguration?) {
        lock.lock(); _enabled = enabled; if let config { _config = config }; lock.unlock()
    }
    private var enabledNow: Bool { lock.lock(); defer { lock.unlock() }; return _enabled }
    public func activate() async throws { countActivation(); if failActivation { throw DNSPlatformError.failed("Extension activation failed.") } }
    public func enable(_ config: DNSProxyConfiguration) async throws { set(enabled: true, config: config) }
    public func disable() async throws { if failDisable { throw DNSPlatformError.failed("disable refused") }; set(enabled: false, config: nil) }
    public func isEnabled() async -> Bool { enabledNow }
}

public final class InMemoryProxyRecordStore: ProxyRecordStore, @unchecked Sendable {
    private let lock = NSLock()
    private var c: DNSProxyConfiguration?
    public init() {}
    public func load() -> DNSProxyConfiguration? { lock.lock(); defer { lock.unlock() }; return c }
    public func save(_ config: DNSProxyConfiguration?) { lock.lock(); c = config; lock.unlock() }
}

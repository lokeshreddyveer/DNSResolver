import CryptoKit
import DNSCore
import DNSFilterCore
import Foundation
import Network
#if os(macOS)
import SystemConfiguration
#endif

/// The app ⇄ extension control surface (XPC). Every call is validated; nothing here carries query data.
@objc public protocol DNSProxyControlProtocol {
    func fetchStats(reply: @escaping (Data?) -> Void)
    /// JSON-encoded `FilterSettings.Runtime`.
    func applyRuntime(_ json: Data, reply: @escaping (String?) -> Void)
    /// A `FilterBlob`. Replies nil on success, otherwise why it was rejected (the previous filter stays active).
    func applyFilter(_ blob: Data, reply: @escaping (String?) -> Void)
    func resetStats(reply: @escaping () -> Void)
    /// Protocol version 3. A `FilterBlob` and the JSON `FilterSettings.Runtime` that belong with it, applied together or not at all.
    /// `version` only grows (the app takes it from a monotonic clock): an older bundle than the one in force is refused, so a slow
    /// publish that finishes late can never replace a newer one. Replies nil on success, otherwise why not.
    func applyPolicy(filter: Data, runtime: Data, version: UInt64, reply: @escaping (String?) -> Void)
    /// JSON-encoded `DNSProxyConfiguration`: the resolver to send queries to. NetworkExtension does not restart a running proxy
    /// when its saved configuration changes, so the app pushes the new upstream here.
    func applyUpstream(_ json: Data, reply: @escaping (String?) -> Void)

    // Protocol version 2.
    /// Handshake. The app sends its protocol version; the extension replies with a JSON `ProxyHello` (always), and the app
    /// refuses to continue when the versions differ.
    func hello(clientVersion: Int, reply: @escaping (Data?) -> Void)
    /// Verifies the new resolver over its own encrypted transport, then replaces the running one atomically. The reply is a JSON
    /// `UpstreamSwitchAck` echoing `generation`. A failed switch leaves the previous resolver untouched.
    func switchUpstream(_ json: Data, generation: UInt64, reply: @escaping (Data?) -> Void)
    /// JSON `ProxyStatusReport`.
    func fetchStatus(reply: @escaping (Data?) -> Void)

    // Protocol version 4.
    /// JSON `[ConditionalForwarder]`: encrypted resolvers for private domains (split DNS without plaintext). Each is checked
    /// against the strict policy and verified over its own transport; all are applied together, or none. Reply: JSON `ForwardersAck`.
    func setForwarders(_ json: Data, reply: @escaping (Data?) -> Void)

    // Protocol version 5 (Phase 1).
    /// The rule tester: a JSON `RuleInspectionRequest`, decided against the filter, settings and routing in force now. Reply: JSON
    /// `RuleInspection` with the policy version and digest it was decided under. On demand only; nothing is recorded.
    func inspect(_ request: Data, reply: @escaping (Data?) -> Void)
}

/// Persists the last good filter and runtime settings so protection survives reboots without the app running.
/// Writes happen only when the app pushes a change, never per query.
public final class ProxyStore: @unchecked Sendable {
    private let dir: URL
    private let writer: (@Sendable (Data, URL) throws -> Void)?
    /// `writer` is a test seam for disk failures; production writes atomically (a temporary file, then a rename).
    public init(directory: URL, writer: (@Sendable (Data, URL) throws -> Void)? = nil) { dir = directory; self.writer = writer }

    public static var systemDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .localDomainMask)[0].appendingPathComponent("DNS Resolver Proxy", isDirectory: true)
    }

    private func ensure() throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)   // also tightens a directory made by an older build
    }
    /// Private files: the filter holds the user's own rules and upstream.json may hold a profile identifier.
    private func put(_ data: Data, to url: URL) throws {
        if let writer { try writer(data, url) } else { try data.write(to: url, options: .atomic) }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
    private var filterURL: URL { dir.appendingPathComponent("filter.bin") }
    private var previousURL: URL { dir.appendingPathComponent("filter.prev.bin") }
    private var runtimeURL: URL { dir.appendingPathComponent("runtime.json") }

    public func saveFilter(_ blob: Data) throws {
        try ensure()
        if FileManager.default.fileExists(atPath: filterURL.path) {
            try? FileManager.default.removeItem(at: previousURL)
            try? FileManager.default.copyItem(at: filterURL, to: previousURL)
        }
        try put(blob, to: filterURL)
    }

    /// The saved filter, falling back to the previous good copy if the latest is damaged.
    public func loadFilter() -> CompiledFilter? {
        for url in [filterURL, previousURL] {
            if let d = try? Data(contentsOf: url), let f = try? FilterBlob.decode(d) { return f }
        }
        return nil
    }


    // MARK: One persisted policy generation

    /// A filter, its settings and the version they were published under, saved and loaded as one unit.
    public struct PersistedPolicy: Equatable, Sendable {
        public var version: UInt64
        /// A `FilterBlob`, or empty when no filter was ever published.
        public var filter: Data
        /// JSON `FilterSettings.Runtime`; empty only for a policy migrated from the two separate files of an older build.
        public var runtime: Data
    }
    /// The largest envelope ever read: the filter bound plus its header, settings and checksum. A bigger file is damage, not data.
    static let maxEnvelope = (512 << 20) + FilterSettings.Runtime.maxEncodedBytes + 64
    private func readEnvelope(_ url: URL) -> Data? { BoundedFile.read(url, limit: Self.maxEnvelope) }
    private var policyURL: URL { dir.appendingPathComponent("policy.bin") }
    private var previousPolicyURL: URL { dir.appendingPathComponent("policy.prev.bin") }
    private static let magic = Data("DNSPOL01".utf8)

    /// magic (8) | version (8) | filter length (4) | settings length (4) | filter | settings | SHA-256 of everything before it (32).
    static func encodePolicy(_ p: PersistedPolicy) -> Data {
        var d = magic
        func be(_ v: UInt64, _ n: Int) { for i in stride(from: n - 1, through: 0, by: -1) { d.append(UInt8((v >> (8 * UInt64(i))) & 0xFF)) } }
        be(p.version, 8); be(UInt64(p.filter.count), 4); be(UInt64(p.runtime.count), 4)
        d.append(p.filter); d.append(p.runtime)
        d.append(Data(SHA256.hash(data: d)))
        return d
    }

    /// The generation in `data`, only if it is complete: the checksum holds, both parts are valid, and nothing is left over.
    static func decodePolicy(_ data: Data, validateFilter: Bool = true) -> PersistedPolicy? {
        let d = Data(data)                                   // a fresh base index
        guard d.count >= 8 + 8 + 4 + 4 + 32, d.prefix(8) == magic else { return nil }
        func be(_ at: Int, _ n: Int) -> UInt64 { d[at..<at + n].reduce(0) { $0 << 8 | UInt64($1) } }
        let version = be(8, 8), fl = Int(be(16, 4)), rl = Int(be(20, 4))
        guard fl >= 0, rl >= 0, fl <= 512 << 20, rl < FilterSettings.Runtime.maxEncodedBytes, d.count == 24 + fl + rl + 32 else { return nil }
        guard Data(SHA256.hash(data: d.prefix(d.count - 32))) == d.suffix(32) else { return nil }
        let filter = Data(d[24..<24 + fl]), runtime = Data(d[24 + fl..<24 + fl + rl])
        if validateFilter, !filter.isEmpty, (try? FilterBlob.decode(filter)) == nil { return nil }
        guard (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: runtime)) != nil else { return nil }
        return PersistedPolicy(version: version, filter: filter, runtime: runtime)
    }

    /// Why a policy change was not saved (nothing was written and the policy in force is unchanged).
    public enum PolicyStoreError: Error, Equatable, LocalizedError {
        /// A change that keeps part of the policy (settings only, or filter only) found no sound saved copy of the generation in force to
        /// keep that part from: the latest file is damaged or missing, or it is not the generation in force. The whole policy is needed.
        case baselineUnavailable
        public var errorDescription: String? { "the saved policy it would keep is damaged or is not the one in force" }
    }

    /// Saves one generation in a single atomic write. A nil `filter` or `runtime` keeps the stored one (a settings-only or filter-only
    /// change), so a toggle never recompiles or rewrites the lists. The previous complete generation is kept next to it as the fallback.
    ///
    /// A45-03: the part that is kept comes only from the latest saved generation, read and checksum-verified once, and, when
    /// `expectedVersion` is given, only if that generation is the one in force. If the latest file is damaged or missing, the older
    /// fallback is never used to fill in the kept part (it may hold another filter, or none): the change is refused with
    /// `baselineUnavailable` and the caller asks for the whole policy. Only when no envelope was ever saved (a fresh install, or the
    /// separate files of an older build) does a partial change start from those files or from nothing.
    public func savePolicy(filter: Data?, runtime: Data?, version: UInt64, expectedVersion: UInt64? = nil) throws {
        try ensure()
        let fm = FileManager.default
        let latest = readEnvelope(policyURL).flatMap { Self.decodePolicy($0, validateFilter: false) }
        var stored: PersistedPolicy? = nil
        if filter == nil || runtime == nil {
            if let latest { stored = latest }
            else if fm.fileExists(atPath: policyURL.path) || fm.fileExists(atPath: previousPolicyURL.path) { throw PolicyStoreError.baselineUnavailable }
            else { stored = loadPolicy() }
            if let expectedVersion, (stored?.version ?? 0) != expectedVersion { throw PolicyStoreError.baselineUnavailable }
        }
        let keptRuntime = stored.map(\.runtime).flatMap { $0.isEmpty ? nil : $0 }
        let defaultRuntime = (try? JSONEncoder().encode(FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true))) ?? Data()
        let bytes = Self.encodePolicy(PersistedPolicy(version: version, filter: filter ?? stored?.filter ?? Data(), runtime: runtime ?? keptRuntime ?? defaultRuntime))
        if latest != nil { keepLatestAsFallback() }           // never replace a good fallback with a damaged file
        try put(bytes, to: policyURL)
    }

    /// Copies the sound latest generation to the fallback name with one atomic rename, so an interruption leaves either the old
    /// fallback or the new one, never a partial copy and never none.
    private func keepLatestAsFallback() {
        let fm = FileManager.default
        let tmp = dir.appendingPathComponent("policy.prev.tmp")
        try? fm.removeItem(at: tmp)
        guard (try? fm.copyItem(at: policyURL, to: tmp)) != nil else { return }
        if rename(tmp.path, previousPolicyURL.path) != 0 { try? fm.removeItem(at: tmp) }
    }

    /// The newest complete generation: the latest file, else the previous one. The two separate files an older build wrote are used
    /// only when no envelope has ever been written (an upgrade); once one exists they are never trusted again, so a damaged envelope
    /// cannot resurrect a half-old, half-new state.
    public func loadPolicy() -> PersistedPolicy? {
        let fm = FileManager.default
        var sawEnvelope = false
        for url in [policyURL, previousPolicyURL] where fm.fileExists(atPath: url.path) {
            sawEnvelope = true
            if let d = readEnvelope(url), let p = Self.decodePolicy(d) { return p }
        }
        guard !sawEnvelope else { return nil }
        let filter = (try? Data(contentsOf: filterURL)).flatMap { (try? FilterBlob.decode($0)) != nil ? $0 : nil }
        let rawRuntime = (try? Data(contentsOf: runtimeURL)).flatMap { (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: $0)) != nil ? $0 : nil }
        if let f = filter ?? (try? Data(contentsOf: previousURL)).flatMap({ (try? FilterBlob.decode($0)) != nil ? $0 : nil }) {
            return PersistedPolicy(version: 0, filter: f, runtime: rawRuntime ?? Data())
        }
        if let r = rawRuntime { return PersistedPolicy(version: 0, filter: Data(), runtime: r) }
        return nil
    }

    private var upstreamURL: URL { dir.appendingPathComponent("upstream.json") }
    public func saveUpstream(_ c: DNSProxyConfiguration) throws {
        try ensure()
        try put(JSONEncoder().encode(c), to: upstreamURL)
    }
    /// The resolver last given to the proxy, so it can start after a reboot without the app.
    public func loadUpstream() -> DNSProxyConfiguration? {
        (try? Data(contentsOf: upstreamURL)).flatMap { try? JSONDecoder().decode(DNSProxyConfiguration.self, from: $0) }.flatMap { $0.isPermitted ? $0 : nil }
    }

    public func saveRuntime(_ r: FilterSettings.Runtime) throws {
        try ensure()
        try put(JSONEncoder().encode(r), to: runtimeURL)
    }
    public func loadRuntime() -> FilterSettings.Runtime? {
        (try? Data(contentsOf: runtimeURL)).flatMap { try? JSONDecoder().decode(FilterSettings.Runtime.self, from: $0) }
    }

    private var forwardersURL: URL { dir.appendingPathComponent("forwarders.json") }
    public func saveForwarders(_ list: [ConditionalForwarder]) throws {
        try ensure()
        try put(JSONEncoder().encode(list), to: forwardersURL)
    }
    /// The encrypted forwarders last applied (each still subject to the strict policy), so split DNS works after a reboot without the app.
    public func loadForwarders() -> [ConditionalForwarder] {
        ((try? Data(contentsOf: forwardersURL)).flatMap { try? JSONDecoder().decode([ConditionalForwarder].self, from: $0) } ?? [])
            .filter { $0.resolver.isPermitted && PrivateDomains.normalize($0.domain) != nil }
    }
}

public final class ProxyRuntime: NSObject, NSXPCListenerDelegate, DNSProxyControlProtocol, @unchecked Sendable {
    /// Code-signing requirements for the two ends of the XPC channel (Apple-issued certificate, our identifiers, our team).
    public static let appRequirement = "anchor apple generic and identifier \"com.dnsresolver.app\" and certificate leaf[subject.OU] = \"X4MH29QNRS\""
    public static let extensionRequirement = "anchor apple generic and identifier \"com.dnsresolver.app.dnsproxy\" and certificate leaf[subject.OU] = \"X4MH29QNRS\""
    public static let shared = ProxyRuntime(store: ProxyStore(directory: ProxyStore.systemDirectory))

    public let pipeline = DNSFilterPipeline(upstream: nil)
    private let store: ProxyStore
    private let lock = NSLock()
    /// Structured records of what the extension did (resolver changes, verification, failures); sanitized, bounded, in memory.
    public let diagnostics = DiagnosticLog(source: "extension", capacity: 400)
    private var switchProgress: SwitchProgress?
    private func setProgress(_ g: UInt64?, _ phase: String = "") { lock.withLock { switchProgress = g.map { SwitchProgress(generation: $0, phase: phase, since: Date()) } } }
    private var listener: NSXPCListener?
    var hasListenerForTesting: Bool { lock.withLock { listener != nil } }
    private var loaded = false

    private var generation: UInt64 = 0
    /// Bumped by every start and stop. A resolver change that began in one lifecycle can never commit in another.
    private var lifecycle = 0
    private var stopped = false
    private var switching = false
    private var applied: AppliedUpstream?
    private let makeUpstream: @Sendable (DNSProxyConfiguration) -> any DNSUpstream
    private let verificationTimeout: Duration
    private let extensionBuild: String

    public init(store: ProxyStore, makeUpstream: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream = { UpstreamFactory.makeSingle($0) },
                verificationTimeout: Duration = .seconds(8),
                extensionBuild: String = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "unknown") {
        self.store = store; self.makeUpstream = makeUpstream; self.verificationTimeout = verificationTimeout
        self.extensionBuild = extensionBuild; super.init()
    }

    /// Loads persisted state once. Safe to call on every start.
    public func loadPersisted() {
        lock.lock(); let already = loaded; loaded = true; lock.unlock()
        guard !already else { return }
        // One complete generation, or nothing: the filter and the settings it was published with never come from different ones.
        guard let p = store.loadPolicy() else { return }
        let f = p.filter.isEmpty ? nil : try? FilterBlob.decode(p.filter)
        let r = p.runtime.isEmpty ? nil : try? JSONDecoder().decode(FilterSettings.Runtime.self, from: p.runtime)
        let digest = f == nil ? nil : PolicyFingerprint.blobDigest(p.filter)
        lock.withLock {
            policyVersion = max(policyVersion, p.version)
            policyDigest = digest
            if let f, let r { pipeline.setPolicy(filter: f, runtime: r) } else if let f { pipeline.setFilter(f) } else if let r { pipeline.setRuntime(r) }
        }
    }

    /// The resolver saved by the last `applyUpstream`, for a start that carries no configuration of its own.
    public func persistedUpstream() -> DNSProxyConfiguration? { store.loadUpstream() }

    /// Start-time configuration (the saved resolver). Not verified here: the start must not wait on the network. The status
    /// report therefore shows no verified resolver until the first switch or the first successful query.
    /// How the proxy came up. It always comes up: a start that fails leaves macOS with no proxy at all (and no control channel
    /// for the app to repair it), so an unusable configuration starts a fail-closed proxy instead.
    public enum StartOutcome: Equatable, Sendable {
        case resolver(DNSProxyConfiguration)
        /// No supported resolver: every query is answered SERVFAIL (nothing is forwarded anywhere) until the app, over XPC,
        /// switches to one the user chose. `rejected` is the unsupported resolver that was saved, if any.
        case failClosed(rejected: DNSProxyConfiguration?, reason: String)
    }

    /// Decides what to run from the start options, else the last verified resolver. Never forwards to a resolver the policy refuses.
    public func start(options: [String: Any]?) -> StartOutcome {
        loadPersisted()
        lock.withLock { lifecycle += 1; stopped = false }
        let outcome: StartOutcome
        switch DNSProxyConfiguration.inspect(providerConfiguration: options) {
        // What the extension last verified and saved itself is newer than the preference the system hands back whenever that
        // preference failed to save, so it wins; the options are used when nothing was ever verified here.
        case .valid(let c): outcome = .resolver(persistedUpstream() ?? c)
        case .rejected(let c):
            outcome = persistedUpstream().map { .resolver($0) } ?? .failClosed(rejected: c, reason: StrictPolicy.refusal(for: c.transport) ?? "The saved resolver is not supported.")
        case .none:
            outcome = persistedUpstream().map { .resolver($0) } ?? .failClosed(rejected: nil, reason: "No resolver is configured.")
        }
        switch outcome {
        case .resolver(let c): configure(c)
        case .failClosed(_, let reason):
            lock.withLock { generation += 1; applied = nil; servingPrimary = nil; servingConfig = nil; routeCheck = nil }
            pipeline.setUpstream(RefusedUpstream(reason: reason), name: "none (fail-closed)")
            lock.withLock { failClosedReason = reason }
        }
        if case .resolver = outcome { lock.withLock { failClosedReason = nil } }
        installForwarders(store.loadForwarders())
        startPrivateDomainWatch()
        startPathMonitor()
        return outcome
    }
    private var failClosedReason: String?
    public var currentFailClosedReason: String? { lock.withLock { failClosedReason } }

    // MARK: Network path (D36-08)
    //
    // An upstream connection stays on the route it was opened on. When a VPN comes up, a connection opened directly keeps being
    // reused outside the tunnel; when it goes down, connections through the vanished tunnel hang until they time out. The system's
    // own path monitor (supported API, no interface names) tells the proxy when the set of usable interfaces or the path status
    // changes; the resolver's connections are then retired and the next query connects on the current route. Nothing is forced
    // around or into any VPN: routing stays the system's.
    private var pathMonitor: NWPathMonitor?
    private var lastPathSignature: String?
    /// The resolver now serving (its primary, without any fallback) and its configuration, for re-verification after a path change.
    private var servingPrimary: (any DNSUpstream)?
    private var servingConfig: DNSProxyConfiguration?
    private var routeCheck: RouteCheck?
    private var pathEpoch: UInt64 = 0
    /// The families are part of the path (P3-03): IPv6 appearing or going on the same interfaces changes which addresses connect.
    static func pathSignature(status: String, interfaces: [String], ipv4: Bool = true, ipv6: Bool = true) -> String {
        status + "|" + interfaces.joined(separator: ",") + "|" + (ipv4 ? "4" : "-") + (ipv6 ? "6" : "-")
    }
    /// True when this path differs from the last one seen (the first one only sets the baseline).
    func notePath(_ signature: String) -> Bool {
        lock.withLock { defer { lastPathSignature = signature }; return lastPathSignature != nil && lastPathSignature != signature }
    }
    private func startPathMonitor() {
        lock.withLock {
            guard pathMonitor == nil else { return }
            let m = NWPathMonitor()
            m.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                let sig = Self.pathSignature(status: "\(path.status)", interfaces: path.availableInterfaces.map { "\($0.name):\($0.type)" },
                                             ipv4: path.supportsIPv4, ipv6: path.supportsIPv6)
                let changed = self.notePath(sig)
                // Before the connections are retired, so the next connection is planned for this path (P3-03, P3-10).
                NetworkPath.shared.update(supportsIPv4: path.supportsIPv4, supportsIPv6: path.supportsIPv6, changed: changed)
                guard changed else { return }
                self.schedulePathChange()
            }
            m.start(queue: DispatchQueue(label: "dnsresolver.path"))
            pathMonitor = m
        }
    }
    /// Retires every connection opened on the old route, then proves the resolver again on the new one. Only the newest change's
    /// result is kept, so rapid connect/disconnect cycles cannot leave an older answer describing the current route. Nothing is
    /// restarted, nothing falls back, and no traffic is steered: the next connection simply follows the system's routing.
    func handlePathChange() async {
        let (epoch, primary, config): (UInt64, (any DNSUpstream)?, DNSProxyConfiguration?) = lock.withLock {
            pathEpoch += 1
            routeCheck = applied == nil ? nil : RouteCheck(changedAt: Date())
            return (pathEpoch, applied == nil ? nil : servingPrimary, servingConfig)
        }
        refreshPrivateDomains()
        await pipeline.networkPathChanged()
        guard let primary, let config else { return }
        // P3-01: passive first. The old route's connections are retired by now; the first sound reply the chosen resolver gives a
        // real lookup on this route counts as verification too, so one failed check below no longer latches until the next change.
        pipeline.watchRecovery { [weak self] in self?.verifiedByLookup(pathEpoch: epoch) }
        do {
            _ = try await Self.verify(primary, config: config, timeout: verificationTimeout)
            let current: Bool = lock.withLock {
                guard pathEpoch == epoch, routeCheck != nil else { return false }
                let now = Date()
                routeCheck?.verifiedAt = now; routeCheck?.failure = nil
                applied?.verifiedAt = now
                return true
            }
            if current { pipeline.stopWatchingRecovery() }
            diagnostics.log(.info, "network", "Resolver verified again on the new route.")
        } catch {
            let cause = FailureCause.classify(error)
            // A lookup may already have proved the route while this check ran: its result stands.
            let set: Bool = lock.withLock {
                guard pathEpoch == epoch, routeCheck != nil, routeCheck?.verifiedAt == nil else { return false }
                routeCheck?.failure = FailureCause.reason(cause, serverName: config.serverName); return true
            }
            if set { diagnostics.log(.warning, "network", "The resolver could not be verified on the new route: \(cause). Lookups fail rather than going anywhere else; the first lookup it answers on this route clears this.") }
        }
    }

    /// P3-01: the chosen resolver answered a real lookup soundly on the current route (see `DNSFilterPipeline.watchRecovery`).
    func verifiedByLookup(pathEpoch e: UInt64) {
        let cleared: Bool = lock.withLock {
            guard pathEpoch == e, routeCheck != nil, routeCheck?.verifiedAt == nil else { return false }
            let now = Date()
            let wasFailed = routeCheck?.failure != nil
            routeCheck?.verifiedAt = now; routeCheck?.failure = nil; routeCheck?.verifiedByLookup = true
            applied?.verifiedAt = now
            return wasFailed
        }
        if cleared { diagnostics.log(.info, "network", "Resolver verified again on the new route by a lookup it answered.") }
    }
    func routeCheckForTesting() -> RouteCheck? { lock.withLock { routeCheck } }

    /// Path updates can arrive in bursts or flap (Apple DTS recommends debouncing them). A change is handled once the path has been
    /// quiet for `pathDebounce`, and at the latest `pathDebounceLimit` after the first pending change, so a flapping path cannot defer
    /// the renewal forever and a VPN coming up still moves the connections within a fraction of a second.
    static let pathDebounce: Duration = .milliseconds(300)
    static let pathDebounceLimit: Duration = .seconds(2)
    private var pathChangeTask: Task<Void, Never>?
    private var pathChangePendingSince: ContinuousClock.Instant?
    func schedulePathChange() {
        lock.withLock {
            let now = ContinuousClock.now
            let first = pathChangePendingSince ?? now
            pathChangePendingSince = first
            let delay = max(.zero, min(Self.pathDebounce, (first + Self.pathDebounceLimit) - now))
            pathChangeTask?.cancel()
            pathChangeTask = Task { [weak self] in
                try? await Task.sleep(for: delay)
                guard !Task.isCancelled, let self else { return }
                self.lock.withLock { self.pathChangePendingSince = nil }
                self.diagnostics.log(.info, "network", "Network path changed: the resolver's connections are renewed on the current route.")
                await self.handlePathChange()
            }
        }
    }

    // MARK: Private domains (split DNS without plaintext)

    /// Reads the system's private (supplemental match) domains now. Overridable so tests never read the machine's configuration.
    var discoverPrivateDomains: @Sendable () -> [String] = { PrivateDomains.systemMatchDomains() }
    func refreshPrivateDomains() {
        let d = discoverPrivateDomains()
        pipeline.setDiscoveredPrivateDomains(d)
    }
    #if os(macOS)
    private var dnsStore: SCDynamicStore?
    #endif
    /// What the SystemConfiguration callback holds: a box the store retains (through the context's retain/release), pointing weakly
    /// at the runtime. A notification that arrives after the runtime is gone finds nil and does nothing; before this, the callback
    /// held an unretained pointer to the runtime itself and a DNS configuration change after it was freed crashed the process
    /// (found by the 2026-12-13 full test run: SIGSEGV in refreshPrivateDomains from a test's released runtime).
    final class PrivateDomainWatchTarget: @unchecked Sendable {
        weak var runtime: ProxyRuntime?
        init(_ r: ProxyRuntime) { runtime = r }
        func fire() { runtime?.refreshPrivateDomains() }
    }
    /// Watches the system DNS configuration (supported SystemConfiguration API) so a VPN's private domains are known as soon as it
    /// installs them, which can be a moment after its interface appears.
    private func startPrivateDomainWatch() {
        refreshPrivateDomains()
        #if os(macOS)
        lock.withLock {
            guard dnsStore == nil else { return }
            let target = Unmanaged.passRetained(PrivateDomainWatchTarget(self))
            var ctx = SCDynamicStoreContext(version: 0, info: target.toOpaque(),
                                            retain: { info in
                                                _ = Unmanaged<PrivateDomainWatchTarget>.fromOpaque(info).retain()
                                                return info
                                            },
                                            release: { info in Unmanaged<PrivateDomainWatchTarget>.fromOpaque(info).release() },
                                            copyDescription: nil)
            defer { target.release() }          // the store took its own reference through `retain` (or there is no store)
            guard let s = SCDynamicStoreCreate(nil, "DNSResolver.privateDomains" as CFString, { _, _, info in
                guard let info else { return }
                Unmanaged<PrivateDomainWatchTarget>.fromOpaque(info).takeUnretainedValue().fire()
            }, &ctx) else { return }
            SCDynamicStoreSetNotificationKeys(s, nil, ["State:/Network/Service/[^/]+/DNS", "State:/Network/Global/DNS"] as CFArray)
            SCDynamicStoreSetDispatchQueue(s, DispatchQueue(label: "dnsresolver.privatedomains"))
            dnsStore = s
        }
        #endif
    }
    private func stopPrivateDomainWatch() {
        #if os(macOS)
        lock.withLock { if let s = dnsStore { SCDynamicStoreSetDispatchQueue(s, nil) }; dnsStore = nil }
        #endif
    }
    deinit {
        #if os(macOS)
        if let s = dnsStore { SCDynamicStoreSetDispatchQueue(s, nil) }       // no notification is delivered for a runtime that is gone
        #endif
    }

    private func installForwarders(_ list: [ConditionalForwarder]) {
        pipeline.setForwarders(list.compactMap { f in
            guard let d = PrivateDomains.normalize(f.domain), f.resolver.isPermitted else { return nil }
            return (d, makeUpstream(f.resolver), f.resolver.displayName)
        })
    }

    /// Verifies that `upstream` answers for `domain` (an SOA query for the domain itself: NOERROR or NXDOMAIN proves the encrypted
    /// resolver is reachable and speaking DNS; an internal resolver need not answer public names).
    static func verifyForwarder(_ upstream: any DNSUpstream, domain: String, timeout: Duration) async throws {
        guard let q = EncryptedNameResolver.makeQuery(domain, type: 6), let p = DNSWire.parse([UInt8](q)) else { throw DNSProxyError.badResponse }
        let reply = try await withTimeout(timeout) { try await upstream.query(q) }
        guard let rp = DNSWire.validateReply(query: p, reply: [UInt8](reply)), rp.rcode == 0 || rp.rcode == 3 else { throw DNSProxyError.badResponse }
    }

    public func setForwarders(_ json: Data, reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task {
            let ack = await applyForwarders(json)
            reply(try? JSONEncoder().encode(ack))
        }
    }

    public func applyForwarders(_ json: Data) async -> ForwardersAck {
        guard let list = try? JSONDecoder().decode([ConditionalForwarder].self, from: json) else { return ForwardersAck(applied: false, error: "The forwarder list could not be read.", domains: []) }
        var built: [(domain: String, upstream: any DNSUpstream, name: String)] = []
        var seen: Set<String> = []
        for f in list {
            guard let d = PrivateDomains.normalize(f.domain) else {
                for b in built { await b.upstream.close() }
                return ForwardersAck(applied: false, error: "“\(f.domain)” is not a domain name.", domains: [])
            }
            guard seen.insert(d).inserted else { continue }
            guard f.resolver.isPermitted else {
                for b in built { await b.upstream.close() }
                return ForwardersAck(applied: false, error: "The resolver for \(d) is not allowed: \(f.resolver.validationIssue ?? "only encrypted resolvers at IP addresses are allowed").", domains: [])
            }
            let u = makeUpstream(f.resolver)
            do { try await Self.verifyForwarder(u, domain: d, timeout: verificationTimeout) } catch {
                await u.close()
                for b in built { await b.upstream.close() }
                let cause = FailureCause.classify(error)
                diagnostics.log(.warning, "split-dns", "A private-domain resolver could not be verified (\(cause)); nothing was changed.")
                return ForwardersAck(applied: false, error: "\(f.resolver.displayName) did not answer for \(d) over \(f.resolver.protocolName): \(FailureCause.reason(cause, serverName: f.resolver.serverName)). Nothing was changed.", domains: [])
            }
            built.append((d, u, f.resolver.displayName))
        }
        pipeline.setForwarders(built)
        do { try store.saveForwarders(list) } catch { diagnostics.log(.warning, "split-dns", "Private-domain resolvers are in use but could not be saved.") }
        diagnostics.log(.info, "split-dns", "Private-domain resolvers applied: \(built.count).")
        return ForwardersAck(applied: true, domains: built.map(\.domain))
    }

    private func stopPathMonitor() { lock.withLock { pathMonitor?.cancel(); pathMonitor = nil; lastPathSignature = nil } }

    /// Stops serving. A resolver change still being verified is invalidated (its candidate is closed, nothing is committed or
    /// saved), the resolver and its cache are dropped, and no later request can bring the proxy back before the next start.
    public func stop() {
        // One critical section: a resolver change cannot commit between the flag and the pipeline being emptied.
        lock.withLock { lifecycle += 1; stopped = true; applied = nil; pipeline.stop(); listener?.invalidate(); listener = nil }
        stopPathMonitor()
        stopPrivateDomainWatch()
    }

    public func configure(_ c: DNSProxyConfiguration) {
        DiagnosticLog.registerSensitive(path: c.path, relay: c.relay, profileID: c.profileID)
        let primary = makeUpstream(c)
        lock.withLock {
            generation += 1; applied = nil; routeCheck = nil
            servingPrimary = primary; servingConfig = c
            pipeline.setUpstream(UpstreamFactory.compose(primary: primary, config: c), name: "\(c.displayName) · \(c.protocolName)")
        }
    }

    /// Starts the XPC listener on the Mach service the system registered for this extension. Only the signed app may connect.
    public func startListener(machServiceName: String, clientRequirement: String) {
        lock.lock(); defer { lock.unlock() }
        // A listener whose Mach registration was refused (seen while an upgraded extension replaces the old process) never
        // recovers on its own, so every start of the proxy discards the previous listener and registers a fresh one.
        listener?.invalidate(); listener = nil
        let l = NSXPCListener(machServiceName: machServiceName)
        l.setConnectionCodeSigningRequirement(clientRequirement)
        l.delegate = self
        l.resume()
        listener = l
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self)
        c.exportedObject = self
        c.resume()
        return true
    }

    // MARK: DNSProxyControlProtocol

    public func fetchStats(reply: @escaping (Data?) -> Void) {
        reply(try? JSONEncoder().encode(pipeline.stats()))
    }

    public func applyRuntime(_ json: Data, reply: @escaping (String?) -> Void) {
        guard json.count < FilterSettings.Runtime.maxEncodedBytes, (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: json)) != nil else { reply("Invalid settings."); return }
        reply(commitPolicy(filter: nil, runtime: json, version: nil))
    }

    private var policyVersion: UInt64 = 0
    /// SHA-256 (hex) of the filter blob in force, nil when none is (A45-03). Reported with the version, so the app can tell that
    /// the extension holds exactly the filter it published, not merely a filter with as many rules.
    private var policyDigest: String?
    /// The version of the policy in force (0 before any was published or restored).
    public var currentPolicyVersion: UInt64 { lock.withLock { policyVersion } }
    /// Serialises the version check, the swap in memory and the write to disk as one step, so the order on disk is the order of the
    /// versions and a slow older publication can never land after a newer one.
    private let policyCommit = NSLock()

    /// `filter` empty means "keep the current filter" (a settings-only change that needs no recompilation).
    public func applyPolicy(filter blob: Data, runtime json: Data, version: UInt64, reply: @escaping (String?) -> Void) {
        guard json.count < FilterSettings.Runtime.maxEncodedBytes, (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: json)) != nil else { reply("Invalid settings."); return }
        var decoded: CompiledFilter? = nil
        if !blob.isEmpty { do { decoded = try FilterBlob.decode(blob) } catch { reply("Rejected: \(error)"); return } }        // nothing is applied: both halves are validated first
        reply(commitPolicy(filter: blob.isEmpty ? nil : blob, decoded: decoded, runtime: json, version: version))
    }

    /// The one path every change to the filter or its settings takes, versioned or not. `version == nil` is a change from the older
    /// unversioned calls: it takes the next version, so it is ordered with everything else instead of bypassing the order.
    /// A nil `runtime` keeps the settings in force (a filter-only change).
    ///
    /// Durable first, then live: the new generation is written, and only when that succeeded is it put in force and acknowledged. So
    /// what is in memory is always what is on disk, a failed write changes nothing (the previous generation stays in force and the
    /// version does not advance), and a later settings-only change can never pair new settings with a filter that is not the live one.
    ///
    /// A45-03: a partial change is saved only on top of the generation in force; if its saved copy is damaged, nothing changes and the
    /// reply asks the app for the whole policy (`fullPolicyRequiredReply`). `decoded` is the caller's already validated decode of
    /// `blob`, so a filter is decoded once per commit.
    private func commitPolicy(filter blob: Data?, decoded: CompiledFilter? = nil, runtime json: Data?, version: UInt64?) -> String? {
        var r: FilterSettings.Runtime?
        if let json { guard let x = try? JSONDecoder().decode(FilterSettings.Runtime.self, from: json) else { return "Invalid settings." }; r = x } else { r = nil }
        let f: CompiledFilter?
        if let decoded { f = decoded }
        else if let blob { do { f = try FilterBlob.decode(blob) } catch { return "Rejected: \(error)" } } else { f = nil }
        let digest = blob.map(PolicyFingerprint.blobDigest)
        policyCommit.lock(); defer { policyCommit.unlock() }
        var json = json
        // P2-A01: settings without a filter describe the filter in force. A segment of that filter which they no longer define keeps
        // the activation it had (its removal arrives with the next filter). Read and saved under `policyCommit`, so the filter in
        // force cannot change in between.
        if f == nil, let given = r, given.definedSegments != nil {
            let held = pipeline.heldSegments()
            let b = given.bound(toHeld: held.ids, previous: held.runtime)
            if b != given {
                guard let encoded = try? JSONEncoder().encode(b), encoded.count < FilterSettings.Runtime.maxEncodedBytes else { return "Invalid settings." }
                r = b; json = encoded
            }
        }
        let current = lock.withLock { policyVersion }
        let v = version ?? current + 1
        guard v > current else { return ProxyControl.stalePolicyReply }
        do { try store.savePolicy(filter: blob, runtime: json, version: v, expectedVersion: current) }
        catch ProxyStore.PolicyStoreError.baselineUnavailable { return ProxyControl.fullPolicyRequiredReply }
        catch { return "Not applied: the new filter could not be saved (\(error.localizedDescription)); the previous one stays in force." }
        lock.withLock {
            policyVersion = v
            if let digest { policyDigest = digest }
            switch (f, r) {
            case (let f?, let r?): pipeline.setPolicy(filter: f, runtime: r)
            case (let f?, nil): pipeline.setFilter(f)
            case (nil, let r?): pipeline.setRuntime(r)
            case (nil, nil): break
            }
        }
        return nil
    }

    public func applyFilter(_ blob: Data, reply: @escaping (String?) -> Void) {
        let decoded: CompiledFilter
        do { decoded = try FilterBlob.decode(blob) } catch { reply("Rejected: \(error)"); return }   // old filter stays in force
        // The settings that go with it are the ones in force; they are kept by the commit itself, under the same lock, never read
        // here and composed later.
        reply(commitPolicy(filter: blob, decoded: decoded, runtime: nil, version: nil))
    }

    public func inspect(_ request: Data, reply: @escaping (Data?) -> Void) {
        guard request.count <= 4096, let r = try? JSONDecoder().decode(RuleInspectionRequest.self, from: request), r.answers.count <= RuleInspectionRequest.maxAnswers else {
            reply(nil); return
        }
        // The version and digest are read with the same lock that guards a commit, so they name the policy the answer came from.
        let (result, version, digest) = lock.withLock { () -> (RuleInspection, UInt64, String?) in (pipeline.inspect(r), policyVersion, policyDigest) }
        var out = result
        out.policyVersion = version; out.policyDigest = digest
        reply(try? JSONEncoder.iso.encode(out))
    }

    // MARK: Version 2

    public func hello(clientVersion: Int, reply: @escaping (Data?) -> Void) {
        lock.lock(); let g = generation; lock.unlock()
        reply(try? JSONEncoder.iso.encode(ProxyHello(extensionBuild: extensionBuild, processID: ProcessInfo.processInfo.processIdentifier, generation: g)))
    }

    public func fetchStatus(reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply     // XPC reply blocks are called once, from any thread
        Task { reply(try? JSONEncoder.iso.encode(await statusReport())) }
    }

    public func statusReport() async -> ProxyStatusReport {
        // Everything that describes "now" is read in one critical section; only the awaits on the captured upstream follow it.
        let snap = lock.withLock { (g: generation, a: applied, closed: failClosedReason, progress: switchProgress, up: pipeline.currentUpstream(),
                                    h: pipeline.upstreamHealth(), st: pipeline.stats(), era: pipeline.currentEra(), hist: pipeline.eraHistory(), pv: policyVersion, pd: policyDigest, rc: routeCheck) }
        let (g, a, h, st) = (snap.g, snap.a, snap.h, snap.st)
        let fb = await snap.up?.servingFromFallback() ?? false
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: extensionBuild, processID: ProcessInfo.processInfo.processIdentifier, generation: g),
                                 applied: a, lastUpstreamSuccess: h.lastSuccess, lastUpstreamFailure: h.lastFailure,
                                 consecutiveFailures: h.consecutiveFailures, filteringEnabled: st.filteringEnabled,
                                 filterRules: st.filterRules, servingFromFallback: fb)
        r.failClosedReason = snap.closed
        r.policyVersion = snap.pv       // what the extension itself holds: the app reports this, not what it asked for
        r.policyDigest = snap.pd
        r.consecutiveResolverErrors = h.consecutiveResolverErrors
        r.consecutiveAnswers = h.consecutiveAnswers
        r.chain = await snap.up?.chainObservation()
        r.outcomes = QueryOutcomes(era: snap.era, transport: await snap.up?.transportSnapshot())
        r.session = QueryOutcomes(st)
        r.history = snap.hist.map(ResolverEraOutcomes.init)
        r.switching = snap.progress
        r.routeCheck = snap.rc
        r.privateDomains = pipeline.privateDomainsReport()
        r.events = diagnostics.recent(80)
        return r
    }

    public func switchUpstream(_ json: Data, generation requested: UInt64, reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task { reply(try? JSONEncoder.iso.encode(await switchResolver(json, generation: requested))) }
    }

    /// Prepare → verify (encrypted) → commit → acknowledge. Only one switch runs at a time; a request that is not newer than
    /// the applied generation is rejected as stale. Nothing is committed unless verification succeeds, so a failure never
    /// changes the resolver, never falls back to another one and never touches the filter.
    public func switchResolver(_ json: Data, generation requested: UInt64) async -> UpstreamSwitchAck {
        let op = DiagnosticLog.newOperation()
        func ack(_ o: UpstreamSwitchAck.Outcome, _ d: String) -> UpstreamSwitchAck {
            let a = lock.withLock { applied }
            var r = UpstreamSwitchAck(requestGeneration: requested, outcome: o, detail: d, current: a)
            r.operation = op
            return r
        }
        guard json.count < 65_536, let c = try? JSONDecoder().decode(DNSProxyConfiguration.self, from: json) else {
            return ack(.rejectedPolicy, "Invalid resolver description.")
        }
        guard c.isPermitted else { return ack(.rejectedPolicy, StrictPolicy.refusal(for: c.transport) ?? "This resolver is not permitted.") }
        // The same request again (the app lost the reply and asks once more) is acknowledged as applied, not refused as stale and not
        // verified a second time: the answer to "did it commit?" is the same either way.
        let repeated: Bool = lock.withLock { applied.map { $0.generation == requested && $0.configID == c.identity } ?? false }
        if repeated { return ack(.applied, "Already applied: \(c.displayName).") }
        // The admission decision and the lifecycle it was made in are read in one critical section, so a stop/start that lands
        // right after cannot be mistaken for the lifecycle this change was verified in.
        let (gate, epochAtStart): (UpstreamSwitchAck.Outcome?, Int) = lock.withLock {
            if stopped { return (.failedVerification, lifecycle) }
            if switching { return (.rejectedBusy, lifecycle) }
            if requested <= generation && applied != nil { return (.rejectedStale, lifecycle) }
            switching = true
            return (nil, lifecycle)
        }
        DiagnosticLog.registerSensitive(path: c.path, relay: c.relay, profileID: c.profileID)
        if let gate {
            if gate == .failedVerification { return ack(gate, "The proxy is stopped; nothing was changed.") }
            diagnostics.log(.notice, "switch", gate == .rejectedBusy ? "Request refused: another change is still being verified." : "Request refused: a newer generation is already applied.", operation: op, generation: requested)
            return ack(gate, gate == .rejectedBusy ? "Another resolver change is still being verified." : "A newer resolver change was already applied.")
        }
        defer { lock.withLock { switching = false; switchProgress = nil } }
        let t0 = ContinuousClock.now
        func ms() -> Int { Int((ContinuousClock.now - t0) / .milliseconds(1)) }
        diagnostics.log(.info, "switch", "Change requested: resolver \(c.logIdentity) over \(c.protocolName).", operation: op, generation: requested)
        setProgress(requested, "connecting")
        // The primary alone is verified: a fallback answering would prove nothing about the resolver the user chose.
        let candidate = makeUpstream(c)
        let proved: String
        setProgress(requested, "verifying")
        diagnostics.log(.info, "verify", "Verifying with one encrypted query.", operation: op, generation: requested)
        do { proved = try await Self.verify(candidate, config: c, timeout: verificationTimeout) } catch {
            await candidate.close()
            let cause = FailureCause.classify(error)
            diagnostics.log(.warning, "verify", "Verification failed after \(ms()) ms: \(cause). The previous resolver was not changed.", operation: op, generation: requested)
            var a = ack(.failedVerification, "\(c.displayName) could not be reached over \(c.displayProtocol): \(FailureCause.reason(cause, serverName: c.serverName)). The previous resolver was not changed.")
            a.cause = cause
            return a
        }
        let now = AppliedUpstream(generation: requested, displayName: c.displayName, serverName: c.serverName, protocolName: c.protocolName,
                                  negotiated: proved, relay: c.transport == .odoh ? c.relay : nil, target: c.transport == .odoh ? c.serverName : nil,
                                  verifiedAt: Date(), hasFallback: !c.fallback.isEmpty, configID: c.identity)
        // Commit in one critical section that also checks the lifecycle, so a stop that arrived while verifying wins and the
        // resolver, its identity and the pipeline can never disagree.
        let committed: Bool = lock.withLock {
            guard lifecycle == epochAtStart, !stopped else { return false }
            generation = max(generation, requested); applied = now; failClosedReason = nil
            servingPrimary = candidate; servingConfig = c; routeCheck = nil       // verified just now, on the current route
            pipeline.setUpstream(UpstreamFactory.compose(primary: candidate, config: c), name: "\(c.displayName) · \(c.protocolName)")     // atomic swap; clears the cache; old one drains then closes
            return true
        }
        guard committed else {
            await candidate.close()
            diagnostics.log(.notice, "switch", "Change abandoned: the proxy was stopped while it was being verified.", operation: op, generation: requested)
            return ack(.interrupted, "The proxy was stopped while \(c.displayName) was being verified; nothing was changed.")
        }
        var saveError: String?
        do { try store.saveUpstream(c) } catch { saveError = error.localizedDescription }
        diagnostics.log(.info, "switch", "Applied: resolver \(c.logIdentity) over \(c.protocolName), verified in \(ms()) ms.", operation: op, generation: requested)
        if let saveError {
            diagnostics.log(.warning, "switch", "The resolver is in use but could not be saved for the next start: \(saveError)", operation: op, generation: requested)
            var a = ack(.applied, "Using \(c.displayName) over \(proved). Not saved for the next start: \(saveError)")
            a.persisted = false
            return a
        }
        var a = ack(.applied, "Using \(c.displayName) over \(proved).")
        a.persisted = true
        return a
    }

    static func describe(_ e: Error) -> String { (e as? LocalizedError)?.errorDescription ?? "\(e)" }

    /// One real query over the candidate's own transport. Success proves the protocol, because each client implements exactly one.
    static func verify(_ u: any DNSUpstream, config c: DNSProxyConfiguration, timeout: Duration) async throws -> String {
        let q = probeQuery()
        let reply: Data = try await withThrowingTaskGroup(of: Data.self) { g in
            g.addTask { try await u.query(q) }
            g.addTask { try await Task.sleep(for: timeout); throw DNSProxyError.timeout }
            defer { g.cancelAll() }
            return try await g.next()!
        }
        let (rcode, answers) = try validateProbeReply(query: q, reply: reply)
        let detail = await u.negotiatedDetail()
        let how: String
        switch c.transport {
        case .doh3: how = "HTTP/3 over QUIC (ALPN h3)"
        case .doq: how = "DNS over QUIC (ALPN doq)"
        case .tls: how = "TLS (DNS over TLS, port \(c.port))"
        case .https: how = "HTTPS (DNS over HTTPS)" + (detail.map { ", \($0)" } ?? "")
        case .odoh: how = "Oblivious DoH via relay \(URL(string: c.relay)?.host ?? c.relay) to target \(c.serverName)"
        case .dnscrypt: how = "DNSCrypt"
        case .cleartext: throw DNSProxyError.notPermitted("Plain DNS is not supported.")
        }
        return "\(how); test lookup answered \(rcode == 0 ? "NOERROR" : "NXDOMAIN") with \(answers) record\(answers == 1 ? "" : "s")"
    }

    /// A reply proves the resolver only if it is a response (QR) to a standard query (opcode 0) with the same ID, repeats our one
    /// question exactly (RFC 1035 §4.1.2, name compared without case), and says NOERROR or NXDOMAIN. SERVFAIL, REFUSED and the like
    /// mean the resolver is reachable but not resolving, which is a failed verification, not a pass.
    static func validateProbeReply(query q: Data, reply r: Data) throws -> (rcode: UInt8, answers: Int) {
        guard let qp = DNSWire.parse([UInt8](q)) else { throw DNSProxyError.badResponse }
        guard case .answer(let rp) = DNSWire.verify(query: qp, reply: [UInt8](r)) else { throw DNSProxyError.badResponse }
        return (UInt8(rp.rcode), rp.answerCount)
    }

    static func probeQuery() -> Data {
        var m = Data([UInt8.random(in: 0...255), UInt8.random(in: 0...255), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in ["example", "com"] { m.append(UInt8(label.utf8.count)); m.append(contentsOf: label.utf8) }
        m.append(contentsOf: [0, 0, 1, 0, 1])
        return m
    }

    public func resetStats(reply: @escaping () -> Void) { pipeline.resetStats(); reply() }

    /// Version 1 call, kept so an older app still works. It no longer applies anything directly: it goes through the same
    /// prepare, verify, commit path as `switchUpstream`, at the next generation, so an unverified resolver can never be activated.
    public func applyUpstream(_ json: Data, reply: @escaping (String?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task {
            let next = lock.withLock { generation } + 1
            let a = await switchResolver(json, generation: next)
            reply(a.outcome == .applied ? nil : a.detail)
        }
    }
}

extension JSONEncoder {
    static var iso: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; return e }
}
extension JSONDecoder {
    public static var iso: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }
}

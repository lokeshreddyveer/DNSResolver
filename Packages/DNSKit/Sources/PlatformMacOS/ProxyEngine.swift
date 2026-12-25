import DNSCore
import DNSFilterCore
import DNSProxyCore
import Foundation

/// The proxy was stopped or restarted while a resolver change was being verified. Nothing was changed and nothing was judged.
public struct ProxyInterrupted: Error, LocalizedError, Equatable {
    public var detail: String
    public init(detail: String) { self.detail = detail }
    public var errorDescription: String? { detail + " Try again once the DNS proxy is running." }
}

public enum VerifyResult: Equatable, Sendable { case verified, failed(String), interrupted }

/// The DNS proxy engine on macOS: installs the system extension and switches the system DNS proxy.
public final class MacOSDNSProxyPlatform: DNSProxyPlatform, @unchecked Sendable {
    public let controller = DNSProxyController()
    private let control = ProxyControlClient()
    private let lock = NSLock()
    private var lastGeneration: UInt64 = 0
    private var lastAck: UpstreamSwitchAck?
    private var _issue: String?
    public var persistenceIssue: String? { lock.withLock { _issue } }
    private var progressHandler: (@Sendable (UInt64, String) -> Void)?
    /// Set once this run has confirmed (or made) the system's saved copy minimal, so it is not read again on every verification.
    private var systemCopyMinimal = false
    public init() {}

    /// Called (about every quarter second) while a resolver change is being worked on, with its generation and the proxy's own
    /// phase: "connecting" or "verifying". Lets the app show real progress instead of guessing.
    public func setProgressHandler(_ h: (@Sendable (UInt64, String) -> Void)?) { lock.withLock { progressHandler = h } }

    /// Monotonic across launches (milliseconds since 1970), so a restarted app never reuses a generation.
    private func nextGeneration() -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        lastGeneration = max(lastGeneration + 1, UInt64(Date().timeIntervalSince1970 * 1000))
        return lastGeneration
    }

    public func activate() async throws { try await controller.activateExtension() }

    /// The launch-time reconciler for this platform's extension and control channel.
    public func makeReconciler() -> ExtensionReconciler { ExtensionReconciler(controller: controller, control: control) }

    /// Makes `config` the resolver in use.
    /// - Proxy already running and reachable: the new resolver is verified over its own encrypted transport, then swapped in
    ///   place; the proxy is never switched off, so there is no moment when queries bypass it. If verification fails nothing
    ///   changes and the error names the resolver that is still in use.
    /// - Proxy not running: it is started with the configuration, then the same verification runs.
    /// - Proxy running but its control channel is unreachable: this does NOT restart it silently (a restart is a short window in
    ///   which macOS sends DNS around the proxy). The error says so; `repair(_:)` is the explicit, user-chosen restart.
    public func enable(_ config: DNSProxyConfiguration) async throws {
        guard config.isPermitted else { throw DNSPlatformError.invalid(StrictPolicy.refusal(for: config.transport) ?? "This resolver is not supported.") }
        let running = await controller.isEnabled() ?? false
        var reachable = false
        if running, case .success = await control.handshake() { reachable = true }
        switch ProxyRecovery.plan(running: running, controlReachable: reachable) {
        case .switchInPlace:
            try await switchInPlace(config)
        case .startFresh:
            // Not running when asked: nothing is being proxied, so starting causes no gap. If it turns out to be running after all
            // (the first read could not load the saved state), it is not stopped: the resolver is changed in place instead.
            if try await controller.enable(config) {
                lock.withLock { systemCopyMinimal = true }              // `enable` saved only the allowlisted values
                if case .success = await control.handshake(attempts: 5) { try await switchInPlace(config) }
                // else: it started from its own saved resolver, or waits (refusing lookups) when none is saved; the app applies the
                // resolver as soon as the channel answers (launch reconciliation).
            } else if case .success = await control.handshake(attempts: 5) {
                try await switchInPlace(config)
            } else {
                throw DNSPlatformError.controlUnreachable("The DNS proxy is running but cannot be reached to change resolver. It keeps using its current resolver. Repair restarts it; DNS bypasses the proxy for a moment while it restarts.")
            }
        case .refuseNeedsRepair:
            throw DNSPlatformError.controlUnreachable("The DNS proxy is running but cannot be reached to change resolver. It keeps using its current resolver. Repair restarts it; DNS bypasses the proxy for a moment while it restarts.")
        }
    }

    /// The explicit repair: restarts the proxy with `config`. Queries made during the restart are not intercepted (a macOS
    /// limit of DNS proxy providers), so the app asks first and says so.
    public func repair(_ config: DNSProxyConfiguration) async throws {
        try await controller.enable(config, forceRestart: true)
        lock.withLock { systemCopyMinimal = true }
        if case .success = await control.handshake(attempts: 5) { try await switchInPlace(config) }
    }

    private func switchInPlace(_ config: DNSProxyConfiguration) async throws {
        lock.withLock { _issue = nil }
        let gen = nextGeneration()
        let log = DiagnosticLog.shared, op = DiagnosticLog.newOperation()
        log.log(.info, "switch", "Requesting \(config.displayName) over \(config.protocolName).", operation: op, generation: gen)
        let t0 = ContinuousClock.now
        let handler = lock.withLock { progressHandler }
        let poll = Task { [control] in
            var last = ""
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(250))
                if case .success(let r) = await control.statusReport(), let s = r.switching, s.generation == gen {
                    handler?(gen, s.phase)
                    if s.phase != last { last = s.phase; log.log(.info, "xpc", "Proxy reports: \(s.phase).", operation: op, generation: gen) }
                }
            }
        }
        defer { poll.cancel() }
        // The process that is asked now is the one whose answer is awaited; a different one later means a restart happened.
        var expectedProcess: Int32?
        if case .success(let h) = await control.handshake(attempts: 1) { expectedProcess = h.processID }
        let result = await control.switchUpstream(config, generation: gen)
        let took = Int((ContinuousClock.now - t0) / .milliseconds(1))
        switch result {
        case .failure(let issue):
            log.log(.error, "xpc", "No acknowledgement after \(took) ms: \(issue).", operation: op, generation: gen)
            // A lost reply does not say whether the proxy committed. Ask it, and report only what it says: committed, still
            // verifying (wait for it, bounded), not committed, a different process (restarted) or unknown.
            var verdict: SwitchReconcile = .unknown
            let deadline = ContinuousClock.now + .seconds(15)
            while true {
                var report: ProxyStatusReport?
                if case .success(let r) = await control.statusReport() { report = r }
                verdict = SwitchReconcile.decide(status: report, generation: gen, configID: config.identity, expectedProcess: expectedProcess)
                guard verdict == .pending, ContinuousClock.now < deadline else { break }
                try? await Task.sleep(for: .milliseconds(300))
            }
            switch verdict {
            case .committed:
                log.log(.notice, "xpc", "The reply was lost but the proxy had applied this change; continuing.", operation: op, generation: gen)
                return                       // whether it was saved is unknown: the system's copy is left for a confirmed change
            case .pending:
                throw DNSPlatformError.failed("The resolver change was not confirmed by the DNS proxy (\(issue)) and it is still verifying after waiting. Nothing was reported as changed; check the status again shortly.")
            case .notCommitted(let using):
                let u = using.map { "It is using \($0)." } ?? "It has no verified resolver."
                throw DNSPlatformError.failed("The resolver change was not confirmed by the DNS proxy (\(issue)) and the proxy did not apply it. \(u)")
            case .restarted:
                throw DNSPlatformError.failed("The DNS proxy restarted while the resolver change was in progress (\(issue)). It runs from its saved resolver; the change was not applied.")
            case .unknown:
                throw DNSPlatformError.failed("The resolver change was not confirmed by the DNS proxy (\(issue)) and the proxy could not be asked what it is using. Its current resolver is unknown until it answers again.")
            }
        case .success(let ack):
            lock.withLock { lastAck = ack }
            log.log(ack.isApplied ? .info : .warning, "xpc", "Acknowledged after \(took) ms: \(ack.outcome.rawValue).", operation: op, generation: gen)
            // One filter shows both sides: the extension's own records for this request carry its operation ID, and this line links them.
            if let ext = ack.operation { log.log(.info, "xpc", "The proxy recorded this request as operation \(ext).", operation: ext, generation: ack.requestGeneration) }
            guard ack.isApplied else {
                if ack.outcome == .interrupted { throw ProxyInterrupted(detail: ack.detail) }
                let keep = ack.current.map { " Still using \($0.displayName) over \($0.protocolName)." } ?? ""
                throw DNSPlatformError.failed(ack.detail + keep)
            }
            if Self.mayMinimizeSystemCopy(after: ack) { await minimizeSystemCopy(log: log, op: op, gen: gen) }
            // The resolver is verified and serving. A failed save (the system's copy or the extension's own) is surfaced, never
            // turned into a failed change that would make the app claim a resolver that is not the one answering.
            if ack.persisted == false {
                log.log(.warning, "xpc", "The proxy is serving it but could not save it for its next start.", operation: op, generation: gen)
                lock.withLock { _issue = (_issue.map { $0 + " " } ?? "") + "The DNS proxy could not save this resolver for its next start." }
            }
        }
    }

    /// P5-15: the system's saved copy of an older build's configuration holds the whole resolver, readable by every local account.
    /// It is removed only after the extension confirmed that its own root-only store holds the resolver (`persisted`), so a
    /// restart never depends on the copy being gone. A reply that was lost or not saved leaves it for the next confirmed change.
    static func mayMinimizeSystemCopy(after ack: UpstreamSwitchAck) -> Bool { ack.isApplied && ack.persisted == true }

    private func minimizeSystemCopy(log: DiagnosticLog, op: String, gen: UInt64) async {
        guard !lock.withLock({ systemCopyMinimal }) else { return }
        do {
            if try await controller.minimizeSavedConfiguration() {
                log.log(.info, "xpc", "Removed the resolver details an older version had saved in the system's proxy configuration.", operation: op, generation: gen)
            }
            lock.withLock { systemCopyMinimal = true }
        } catch {
            // The resolver serves either way; the removal is tried again at the next confirmed change or launch.
            log.log(.warning, "xpc", "Could not yet remove the older resolver details from the system's proxy configuration: \(error.localizedDescription)", operation: op, generation: gen)
        }
    }

    public func disable() async throws { try await controller.disable() }
    public func isEnabled() async -> Bool { (await controller.isEnabled()) ?? false }

    /// Verifies the resolver the proxy was started with (after a launch, a reboot or an upgrade). It runs the same verified
    /// switch as a user change, to the same resolver, so it needs no restart. nil on success, otherwise why not.
    public func verifyCurrent(_ config: DNSProxyConfiguration) async -> VerifyResult {
        do { try await switchInPlace(config); return .verified } catch { return Self.verifyResult(forError: error) }
    }

    /// An interrupted verification is not a verdict: the caller tries again later and shows nothing wrong in the meantime.
    static func verifyResult(forError error: Error?) -> VerifyResult {
        guard let error else { return .verified }
        if error is ProxyInterrupted { return .interrupted }
        return .failed(error.localizedDescription)
    }

    /// What the extension itself reports (nil when it cannot be reached).
    public func statusReport() async -> Result<ProxyStatusReport, ProxyLinkIssue> { await control.statusReport() }
    /// Phase 7 Batch 7B: see `ProxyControlClient.extensionWatch`.
    public func extensionWatch(onEnded: @escaping @Sendable () -> Void) async -> ExtensionWatch? { await control.extensionWatch(onEnded: onEnded) }
    /// Encrypted resolvers for private domains (split DNS without plaintext); verified and applied together by the extension, or not at all.
    public func setForwarders(_ list: [ConditionalForwarder]) async -> Result<ForwardersAck, ProxyLinkIssue> { await control.setForwarders(list) }
    /// Phase 4: checks a resolver for a route before the route is saved; changes nothing in the extension.
    public func verifyRoute(_ request: RouteVerificationRequest) async -> Result<RouteVerificationAck, ProxyLinkIssue> { await control.verifyRoute(request) }
    /// Phase 4: the routes and resolver settings the extension has in force.
    public func fetchRouting() async -> Result<RoutingPolicy, ProxyLinkIssue> { await control.fetchRouting() }
    public var lastSwitchAck: UpstreamSwitchAck? { lock.lock(); defer { lock.unlock() }; return lastAck }
}

/// Why the app could not talk to the DNS proxy extension. Every failure is one of these, never an open-ended wait.
public enum ProxyLinkIssue: Error, Equatable, Sendable, CustomStringConvertible {
    /// The system has no service by this name (the extension is not running or not registered).
    case notRegistered
    /// The extension refused or dropped the connection (its caller check, or the extension exited).
    case refused(String)
    /// macOS rejected the extension's code signature against the requirement this app sets (NSXPCConnectionCodeSigningRequirementFailure).
    case peerRejected
    /// The extension did not answer within the deadline.
    case timedOut
    /// It answered, but with something this app cannot read (version mismatch).
    case unreadableReply
    /// The extension speaks a different control-protocol version (an old extension still running after an app update).
    case versionMismatch(extensionVersion: Int)
    /// An extension of another build answered (an older one still running during an upgrade, or a rollback in progress). Its replies
    /// are not used: configuration waits for the build embedded in this app.
    case staleExtension(running: String, expected: String)
    /// The embedded extension's control service name failed validation, so no connection is attempted.
    case misconfigured(String)

    public var description: String {
        switch self {
        case .notRegistered: "The DNS proxy is not registered with the system yet."
        case .refused(let d): "The DNS proxy refused or dropped the connection (\(d))."
        case .peerRejected: "macOS rejected the DNS proxy's signature against this app's requirement."
        case .timedOut: "The DNS proxy did not answer in time."
        case .unreadableReply: "The DNS proxy answered with data this version cannot read."
        case .versionMismatch(let v): "The running DNS proxy speaks control protocol \(v), this app needs \(ProxyControl.protocolVersion). It must be upgraded."
        case .staleExtension(let r, let e): "DNS proxy build \(r) answered, but this app embeds build \(e)."
        case .misconfigured(let why): why
        }
    }
}

/// App-side end of the XPC channel to the extension. Aggregates and rule blobs only. Each call uses a fresh connection with a
/// short deadline and one automatic retry after an interruption (an extension that is restarting), then reports why it failed.
/// Where the control channel is: the Mach service name declared by the extension embedded in this app (its signed Info.plist), and
/// that extension's build. Resolved once and validated against this app's own signed app groups (D37-01): the app never connects to
/// a name it did not get from its own embedded, signed extension.
public struct ControlEndpoint: Sendable, Equatable {
    public let serviceName: String
    public let extensionBuild: String
    public init(serviceName: String, extensionBuild: String) { self.serviceName = serviceName; self.extensionBuild = extensionBuild }

    public static func embedded(in bundle: Bundle = .main, appGroups: [String] = ControlServiceName.signedAppGroups()) -> Result<ControlEndpoint, ControlServiceName.Issue> {
        let url = bundle.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/\(DNSProxyController.extensionBundleID).systemextension")
        let (name, build) = ControlServiceName.declared(inExtensionAt: url)
        guard let build else { return .failure(.missing) }
        return ControlServiceName.validate(name, appGroups: appGroups, extensionBuild: build).map { ControlEndpoint(serviceName: $0, extensionBuild: build) }
    }
}

public final class ProxyControlClient: @unchecked Sendable {
    private static let requirement = ProxyRuntime.extensionRequirement
    /// Test seam: tests connect to an in-process listener instead of the system's Mach service. The production initialiser
    /// always uses the Mach service with the code-signing requirement.
    private let testConnection: (@Sendable () -> NSXPCConnection)?
    private let endpoint: Result<ControlEndpoint, ControlServiceName.Issue>
    /// The build every handshake and status reply must come from (nil only in tests that do not care).
    public let expectedBuild: String?
    public init(endpoint: Result<ControlEndpoint, ControlServiceName.Issue> = ControlEndpoint.embedded()) {
        testConnection = nil; self.endpoint = endpoint
        expectedBuild = try? endpoint.get().extensionBuild
    }
    init(testConnection: @escaping @Sendable () -> NSXPCConnection, expectedBuild: String? = nil) {
        self.testConnection = testConnection; self.expectedBuild = expectedBuild
        endpoint = .success(ControlEndpoint(serviceName: "test", extensionBuild: expectedBuild ?? "test"))
    }
    /// Why no connection can be made at all (an embedded extension whose service name failed validation), or nil.
    public var configurationIssue: ProxyLinkIssue? {
        if case .failure(let i) = endpoint { return .misconfigured(i.description) }
        return nil
    }
    /// The build and service name in use, for diagnostics.
    public var endpointDescription: String { (try? endpoint.get()).map { "\($0.serviceName) (build \($0.extensionBuild))" } ?? "none" }

    func connect() -> NSXPCConnection? {
        if let testConnection {
            let c = testConnection()
            c.remoteObjectInterface = NSXPCInterface(with: DNSProxyControlProtocol.self)
            return c
        }
        // A test build never connects to the installed extension (see AppIdentity): it reads as not registered.
        guard AppIdentity.isProductionBuild, case .success(let e) = endpoint else { return nil }
        let c = NSXPCConnection(machServiceName: e.serviceName, options: .privileged)
        c.remoteObjectInterface = NSXPCInterface(with: DNSProxyControlProtocol.self)
        c.setCodeSigningRequirement(Self.requirement)   // the extension must be our signed extension; never relaxed
        return c            // resumed by the caller after its handlers are attached
    }

    /// NSXPCConnection error codes: 4097 interrupted, 4099 invalid, 4101 reply invalid, 4102 code-signing requirement failure.
    private static func issue(for error: Error) -> ProxyLinkIssue {
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain {
            switch ns.code {
            case 4102: return .peerRejected
            case 4099: return .notRegistered
            case 4097: return .refused("interrupted")
            default: break
            }
        }
        return .refused("\(ns.domain) \(ns.code): \(ns.localizedDescription)")
    }

    private func attempt<T: Sendable>(timeout: Int = 5, _ body: @escaping @Sendable (DNSProxyControlProtocol, @escaping @Sendable (T?) -> Void) -> Void) async -> Result<T, ProxyLinkIssue> {
        guard let connection = connect() else { return .failure(configurationIssue ?? .notRegistered) }
        return await withCheckedContinuation { (cont: CheckedContinuation<Result<T, ProxyLinkIssue>, Never>) in
            let once = XPCReplyOnce<Result<T, ProxyLinkIssue>>(cont, connection)
            once.connection.interruptionHandler = { once.finish(.failure(.refused("interrupted"))) }
            once.connection.invalidationHandler = { once.finish(.failure(.refused("connection invalidated before any reply"))) }
            once.connection.resume()
            guard let proxy = once.connection.remoteObjectProxyWithErrorHandler({ once.finish(.failure(Self.issue(for: $0))) }) as? DNSProxyControlProtocol else {
                once.finish(.failure(.notRegistered)); return
            }
            body(proxy) { value in once.finish(value.map { .success($0) } ?? .failure(.unreadableReply)) }
            DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(timeout)) { once.finish(.failure(.timedOut)) }
        }
    }

    private func call<T: Sendable>(timeout: Int = 5, _ body: @escaping @Sendable (DNSProxyControlProtocol, @escaping @Sendable (T?) -> Void) -> Void) async -> Result<T, ProxyLinkIssue> {
        var result = await attempt(timeout: timeout, body)
        if case .failure(.refused) = result {            // interrupted: the extension may be restarting
            try? await Task.sleep(for: .milliseconds(500))
            result = await attempt(timeout: timeout, body)
        }
        return result
    }

    public func statsResult() async -> Result<DNSProxyStats, ProxyLinkIssue> {
        let r: Result<Data, ProxyLinkIssue> = await call { p, done in p.fetchStats { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d): return (try? JSONDecoder().decode(DNSProxyStats.self, from: d)).map { .success($0) } ?? .failure(.unreadableReply)
        }
    }

    public func stats() async -> DNSProxyStats? { try? await statsResult().get() }

    /// The filter (nil keeps the one in force) and its settings as one versioned bundle: the extension applies both or neither, persists
    /// them atomically, and refuses a bundle older than the one it holds. nil on success, otherwise a short reason.
    public func apply(policy blob: Data?, runtime r: FilterSettings.Runtime, version: UInt64) async -> String? {
        guard let json = try? JSONEncoder.sorted.encode(r) else { return "Could not encode settings." }
        guard json.count < FilterSettings.Runtime.maxEncodedBytes else { return "The filtering settings are too large." }
        return await reason(timeout: 30) { p, done in p.applyPolicy(filter: blob ?? Data(), runtime: json, version: version) { done($0 ?? "") } }
    }

    /// nil on success, otherwise a short reason.
    public func apply(upstream c: DNSProxyConfiguration) async -> String? {
        guard let json = try? JSONEncoder().encode(c) else { return "Could not encode the resolver." }
        return await reason { p, done in p.applyUpstream(json) { done($0 ?? "") } }
    }

    // MARK: Version 2

    /// The handshake: connect, exchange protocol versions, and require a match. Retries with a bounded back-off because the
    /// extension may still be starting (or the system still registering its Mach service) right after an upgrade or a switch.
    public func handshake(attempts: Int = 4) async -> Result<ProxyHello, ProxyLinkIssue> {
        var last: ProxyLinkIssue = .notRegistered
        for i in 0..<max(1, attempts) {
            let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 3) { p, done in p.hello(clientVersion: ProxyControl.protocolVersion) { done($0) } }
            switch r {
            case .success(let d):
                guard let h = try? JSONDecoder.iso.decode(ProxyHello.self, from: d) else { return .failure(.unreadableReply) }
                guard h.protocolVersion == ProxyControl.protocolVersion else { return .failure(.versionMismatch(extensionVersion: h.protocolVersion)) }
                // Only the build embedded in this app counts; an older one answering (an upgrade still settling) is not used.
                if let exp = expectedBuild, h.extensionBuild != exp { return .failure(.staleExtension(running: h.extensionBuild, expected: exp)) }
                return .success(h)
            case .failure(let e):
                last = e
                if case .peerRejected = e { return .failure(e) }       // a signature mismatch does not heal by waiting
                if case .misconfigured = e { return .failure(e) }      // neither does a service name that failed validation
            }
            if i < attempts - 1 { try? await Task.sleep(for: .milliseconds(300 << i)) }     // 0.3, 0.6, 1.2 s
        }
        return .failure(last)
    }

    /// Asks the extension to verify and atomically adopt `c`. The acknowledgement is accepted only if it echoes `generation`.
    public func switchUpstream(_ c: DNSProxyConfiguration, generation: UInt64) async -> Result<UpstreamSwitchAck, ProxyLinkIssue> {
        guard let json = try? JSONEncoder().encode(c) else { return .failure(.unreadableReply) }
        let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 20) { p, done in p.switchUpstream(json, generation: generation) { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d):
            guard let ack = try? JSONDecoder.iso.decode(UpstreamSwitchAck.self, from: d), ack.requestGeneration == generation else { return .failure(.unreadableReply) }
            return .success(ack)
        }
    }

    public func fetchRouting() async -> Result<RoutingPolicy, ProxyLinkIssue> {
        let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 10) { p, done in p.fetchRouting { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d): return (try? JSONDecoder().decode(RoutingPolicy.self, from: d)).map { .success($0) } ?? .failure(.unreadableReply)
        }
    }

    public func verifyRoute(_ request: RouteVerificationRequest) async -> Result<RouteVerificationAck, ProxyLinkIssue> {
        guard let json = try? JSONEncoder().encode(request) else { return .failure(.unreadableReply) }
        let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 30) { p, done in p.verifyRoute(json) { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d): return (try? JSONDecoder().decode(RouteVerificationAck.self, from: d)).map { .success($0) } ?? .failure(.unreadableReply)
        }
    }

    public func setForwarders(_ list: [ConditionalForwarder]) async -> Result<ForwardersAck, ProxyLinkIssue> {
        guard let json = try? JSONEncoder().encode(list) else { return .failure(.unreadableReply) }
        let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 30) { p, done in p.setForwarders(json) { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d): return (try? JSONDecoder().decode(ForwardersAck.self, from: d)).map { .success($0) } ?? .failure(.unreadableReply)
        }
    }

    public func statusReport() async -> Result<ProxyStatusReport, ProxyLinkIssue> {
        let r: Result<Data, ProxyLinkIssue> = await call { p, done in p.fetchStatus { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d):
            guard let r = try? JSONDecoder.iso.decode(ProxyStatusReport.self, from: d) else { return .failure(.unreadableReply) }
            if let exp = expectedBuild, r.hello.extensionBuild != exp { return .failure(.staleExtension(running: r.hello.extensionBuild, expected: exp)) }
            return .success(r)
        }
    }

    public func resetStats() async { let _: Result<Bool, ProxyLinkIssue> = await call { p, done in p.resetStats { done(true) } } }

    /// The rule tester, against the policy the extension holds now (protocol 5).
    public func inspect(_ request: RuleInspectionRequest) async -> Result<RuleInspection, ProxyLinkIssue> {
        guard let json = try? JSONEncoder().encode(request) else { return .failure(.unreadableReply) }
        let r: Result<Data, ProxyLinkIssue> = await call { p, done in p.inspect(json) { done($0) } }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d): return (try? JSONDecoder.iso.decode(RuleInspection.self, from: d)).map { .success($0) } ?? .failure(.unreadableReply)
        }
    }

    /// Phase 6 Batch C: one diagnostic lookup through the running proxy (protocol 7). Sent once, never retried: a retry would be a
    /// second lookup. The extension enforces one at a time and its per-minute limit; its answer always carries a status.
    public func lookup(_ request: DiagnosticLookupRequest) async -> Result<DiagnosticLookupResult, ProxyLinkIssue> {
        guard let json = try? JSONEncoder().encode(request), json.count <= DiagnosticLookupRequest.maxEncodedBytes else { return .failure(.unreadableReply) }
        // The pipeline's own deadline is 7 s; the extra time covers waiting for admission and the reply's way back.
        let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 15) { p, done in
            guard let lookup = p.lookup else { done(nil); return }
            lookup(json) { done($0) }
        }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d):
            guard d.count <= 1 << 20, let out = try? JSONDecoder.iso.decode(DiagnosticLookupResult.self, from: d), out.id == request.id || out.status == .invalidRequest
            else { return .failure(.unreadableReply) }
            return .success(out)
        }
    }

    /// Cancels the running lookup `id`; true when the extension was running it.
    public func cancelLookup(_ id: UInt64) async -> Bool {
        let r: Result<Bool, ProxyLinkIssue> = await attempt(timeout: 3) { p, done in
            guard let cancel = p.cancelLookup else { done(false); return }
            cancel(id) { done($0) }
        }
        return (try? r.get()) ?? false
    }

    /// Phase 6 Batch D: one query inspection command (stop, clear, fetch). One attempt; no retry. Start is refused here: a capture
    /// belongs to the connection that starts it, and this one closes after the reply, so Start goes through `inspectionChannel`.
    public func inspection(_ request: QueryInspectionRequest) async -> Result<QueryInspectionSnapshot, ProxyLinkIssue> {
        guard request.command != .start else { return .failure(.refused("a capture starts only on an inspection channel")) }
        guard let json = try? JSONEncoder().encode(request), json.count <= QueryInspectionRequest.maxEncodedBytes else { return .failure(.unreadableReply) }
        let r: Result<Data, ProxyLinkIssue> = await attempt(timeout: 5) { p, done in
            guard let inspection = p.inspection else { done(nil); return }
            inspection(json) { done($0) }
        }
        switch r {
        case .failure(let e): return .failure(e)
        case .success(let d): return Self.snapshot(d).map { .success($0) } ?? .failure(.unreadableReply)
        }
    }

    static func snapshot(_ d: Data) -> QueryInspectionSnapshot? {
        guard d.count <= 1 << 20, let out = try? JSONDecoder.iso.decode(QueryInspectionSnapshot.self, from: d),
              out.entries.count <= QueryInspector.capacity else { return nil }
        return out
    }

    /// A connection for one query inspection capture (owner, 2026-12-19): Start is sent on it, then it stays open and idle until the
    /// capture ends. The DNS proxy ends the capture and erases its entries when this connection ends, whether the app closes it,
    /// quits, is force-quit or crashes. nil when no connection can be made. `onLost` runs once if the DNS proxy side goes away.
    public func inspectionChannel(onLost: @escaping @Sendable () -> Void) -> InspectionChannel? {
        connect().map { InspectionChannel($0, onLost: onLost) }
    }

    /// Phase 7 Batch 7B: a connection held only to learn that the DNS proxy process ended (it exited, crashed or was replaced, or its
    /// listener went away). It is opened with one hello over the same authenticated channel as every call, and only the build embedded
    /// in this app is watched. After that nothing is sent on it: no heartbeat, no polling. `onEnded` runs once, when macOS reports the
    /// connection interrupted or invalidated (also when that happens while it is being opened). nil when no watch was opened; nothing
    /// is retried here.
    public func extensionWatch(timeout: Int = 3, onEnded: @escaping @Sendable () -> Void) async -> ExtensionWatch? {
        guard let c = connect() else { return nil }
        let w = ExtensionWatch(c, onEnded: onEnded)
        guard let h = await w.hello(timeout: timeout), h.protocolVersion == ProxyControl.protocolVersion,
              expectedBuild.map({ $0 == h.extensionBuild }) ?? true else { w.end(); return nil }
        guard w.arm(processID: h.processID) else { onEnded(); return nil }      // it ended between the reply and now
        return w
    }
}

/// See `ProxyControlClient.extensionWatch`. macOS closes the connection when either process ends; the app closes it when the DNS proxy
/// is no longer in use.
public final class ExtensionWatch: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: NSXPCConnection?
    private var ended: (@Sendable () -> Void)?
    private var armed = false
    private var watched: Int32?

    init(_ c: NSXPCConnection, onEnded: @escaping @Sendable () -> Void) {
        connection = c; ended = onEnded
        c.interruptionHandler = { [weak self] in self?.close(notify: true) }
        c.invalidationHandler = { [weak self] in self?.close(notify: true) }
        c.resume()
    }

    /// The extension process this connection is watching (nil until it is armed, and after it closed).
    public var processID: Int32? { lock.withLock { connection == nil ? nil : watched } }
    public var isOpen: Bool { lock.withLock { connection != nil } }

    fileprivate func hello(timeout: Int) async -> ProxyHello? {
        guard let c = lock.withLock({ connection }) else { return nil }
        return await withCheckedContinuation { (cont: CheckedContinuation<ProxyHello?, Never>) in
            let once = ResumeOnce(cont)
            guard let proxy = c.remoteObjectProxyWithErrorHandler({ _ in once.finish(nil) }) as? DNSProxyControlProtocol else {
                once.finish(nil); return
            }
            proxy.hello(clientVersion: ProxyControl.protocolVersion) { d in
                once.finish(d.flatMap { try? JSONDecoder.iso.decode(ProxyHello.self, from: $0) })
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(timeout)) { once.finish(nil) }
        }
    }

    /// From now on the end of the connection is reported. False when it already ended.
    fileprivate func arm(processID: Int32) -> Bool {
        lock.withLock {
            guard connection != nil else { return false }
            armed = true; watched = processID
            return true
        }
    }

    /// Closes the connection without reporting it.
    public func end() { close(notify: false) }

    private func close(notify: Bool) {
        let (c, l) = lock.withLock { () -> (NSXPCConnection?, (@Sendable () -> Void)?) in
            let c = connection, l = armed ? ended : nil
            connection = nil; ended = nil
            return (c, l)
        }
        guard let c else { return }
        c.interruptionHandler = nil; c.invalidationHandler = nil
        c.invalidate()
        if notify { l?() }
    }
}

/// See `ProxyControlClient.inspectionChannel`. Nothing is sent after Start: no heartbeat and no polling; an idle XPC connection costs
/// nothing, and macOS closes it when either process ends.
public final class InspectionChannel: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: NSXPCConnection?
    private var lost: (@Sendable () -> Void)?

    init(_ c: NSXPCConnection, onLost: @escaping @Sendable () -> Void) {
        connection = c; lost = onLost
        c.interruptionHandler = { [weak self] in self?.close(notify: true) }
        c.invalidationHandler = { [weak self] in self?.close(notify: true) }
        c.resume()
    }

    public var isOpen: Bool { lock.withLock { connection != nil } }

    /// Starts a capture bound to this connection. On any failure the connection is closed, which ends a capture that did start.
    public func start(timeout: Int = 5) async -> Result<QueryInspectionSnapshot, ProxyLinkIssue> {
        guard let c = lock.withLock({ connection }) else { return .failure(.refused("inspection channel closed")) }
        guard let json = try? JSONEncoder().encode(QueryInspectionRequest(command: .start)) else { return .failure(.unreadableReply) }
        let r: Result<QueryInspectionSnapshot, ProxyLinkIssue> = await withCheckedContinuation { cont in
            let once = ResumeOnce(cont)
            guard let proxy = c.remoteObjectProxyWithErrorHandler({ e in
                let ns = e as NSError
                once.finish(.failure(ns.domain == NSCocoaErrorDomain && ns.code == 4102 ? .peerRejected : .refused("\(ns.domain) \(ns.code)")))
            }) as? DNSProxyControlProtocol, let inspection = proxy.inspection else {
                once.finish(.failure(.unreadableReply)); return
            }
            inspection(json) { d in once.finish(d.flatMap(ProxyControlClient.snapshot).map { .success($0) } ?? .failure(.unreadableReply)) }
            DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(timeout)) { once.finish(.failure(.timedOut)) }
        }
        if case .success(let s) = r, s.session != nil { return r }
        end()
        return r
    }

    /// Closes the connection: the DNS proxy ends the capture.
    public func end() { close(notify: false) }

    private func close(notify: Bool) {
        let (c, l) = lock.withLock { () -> (NSXPCConnection?, (@Sendable () -> Void)?) in
            let c = connection, l = lost
            connection = nil; lost = nil
            return (c, l)
        }
        guard let c else { return }
        c.interruptionHandler = nil; c.invalidationHandler = nil
        c.invalidate()
        if notify { l?() }
    }
}

private final class ResumeOnce<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<T, Never>?
    init(_ c: CheckedContinuation<T, Never>) { cont = c }
    func finish(_ v: T) {
        let c = lock.withLock { () -> CheckedContinuation<T, Never>? in let c = cont; cont = nil; return c }
        c?.resume(returning: v)
    }
}

extension ProxyControlClient {

    /// Runs a call whose reply is an optional error string (nil/"" = success) and turns every failure into text.
    private func reason(timeout: Int = 5, _ body: @escaping @Sendable (DNSProxyControlProtocol, @escaping @Sendable (String?) -> Void) -> Void) async -> String? {
        let r: Result<String, ProxyLinkIssue> = await call(timeout: timeout, body)
        switch r {
        case .failure(let e): return e.description
        case .success(let s): return s.isEmpty ? nil : s
        }
    }
}

private final class XPCReplyOnce<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<T, Never>?
    let connection: NSXPCConnection
    init(_ c: CheckedContinuation<T, Never>, _ connection: NSXPCConnection) { cont = c; self.connection = connection }
    func finish(_ v: T) {
        lock.lock(); let c = cont; cont = nil; lock.unlock()
        guard let c else { return }
        connection.interruptionHandler = nil; connection.invalidationHandler = nil
        connection.invalidate()
        c.resume(returning: v)
    }
}

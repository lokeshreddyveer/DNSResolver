import DesignSystem
import AppKit
import DNSCore
import DNSDiagnostics
import DNSFilterCore
import DNSProviders
import DNSProxyCore
import Foundation
import Observation
import Persistence
import PlatformMacOS

enum Section: String, CaseIterable, Identifiable {
    case overview = "Overview", providers = "Providers", profiles = "Profiles", filtering = "Filtering", diagnostics = "Diagnostics", settings = "Settings", help = "Help"
    /// Sections shown in the tab bar. Settings and Help open from their buttons instead.
    static var tabs: [Section] { [.overview, .providers, .profiles, .filtering, .diagnostics] }
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: "circle.hexagongrid"
        case .providers: "square.grid.2x2"
        case .profiles: "person.crop.rectangle.stack"
        case .filtering: "shield.lefthalf.filled"
        case .diagnostics: "waveform.path.ecg"
        case .settings: "gearshape"
        case .help: "questionmark.circle"
        }
    }
}

struct VerificationRow: Identifiable {
    enum Status { case ok, warn, fail, info }
    let id = UUID()
    let title: String
    let detail: String
    let status: Status
    /// Phase 6 Batch E: the line for the diagnostic report, in fixed words. Rows whose detail names a profile, an address, an interface
    /// or an error give one; the others are fixed text already.
    let report: String
    init(title: String, detail: String, status: Status, report: String? = nil) {
        self.title = title; self.detail = detail; self.status = status; self.report = report ?? detail
    }
}

struct LatencyOutcome: Equatable {
    var milliseconds: Double?
    /// Second query on the same connection (advanced protocols only): what a typical lookup costs once connected.
    var warmMilliseconds: Double?
    var error: String?
}

/// Saved profiles and selection. Simulated runs (UI tests, unsigned dev builds) use a separate store so they can never
/// touch or delete the owner's real profiles.
nonisolated(unsafe) let appDefaults: UserDefaults = {
    #if DEBUG
    if ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK"] == "1" || !NEDNSPlatform.hasEntitlement,
       let d = UserDefaults(suiteName: "com.dnsresolver.app.simulated") {
        // UI tests ask for an empty simulated store so each test starts from the same state, whatever an earlier test left.
        if ProcessInfo.processInfo.environment["DNSRESOLVER_RESET_SIMULATED"] == "1" {
            d.removePersistentDomain(forName: "com.dnsresolver.app.simulated")
        }
        return d
    }
    #endif
    return .standard
}()

@MainActor @Observable
final class AppModel {
    let coordinator: DNSCoordinator
    private let platform: DNSPlatform
    private let appliedStore: AppliedStateStore
    private let profileStore = ProfileStore(defaults: appDefaults)
    private let selectionStore = SelectionStore(defaults: appDefaults)
    private let protocolStore = ProtocolSettingsStore(defaults: appDefaults)
    let isSimulated: Bool

    var state: DNSState = .systemDefault
    var customProfiles: [DNSProfile]
    /// Phase 4: the domain routes (one source of truth; it verifies, publishes and saves every change). Observable itself.
    @ObservationIgnored private(set) var routeEditor: RouteEditor!
    var forwarderMessage: String? { routeEditor.message }
    var forwarderBusy: Bool { routeEditor.busy }
    /// Profiles whose edited settings are not in use yet (not verified); their domains keep the settings verified earlier.
    var unverifiedRouteProfiles: [String] { routeEditor.pendingProfiles }
    /// The private domains and exceptions that would be refused if this profile were deleted.
    func routedDomains(using profileID: String) -> [String] {
        routeEditor.routes(using: profileID).map(\.domain) + routeEditor.exceptions(using: profileID).map(\.domain)
    }

    // MARK: Exceptions (Phase 4 Batch B)

    var exceptions: [DomainException] { routeEditor.exceptions }
    var refusedExceptions: [String: String] { routeEditor.refusedExceptions }
    var exceptionMessage: String? { routeEditor.exceptionMessage }
    func addException(domain: String, match: DomainRoute.Match, kind: DomainException.Kind, target: String?, duration: TimeInterval?) async {
        await routeEditor.addException(domain: domain, match: match, kind: kind, target: target, duration: duration)
        await refreshProxyReport()                           // one report binds the change to the running extension (D-A01)
    }
    func removeException(id: String) async { await routeEditor.removeException(id: id); await refreshProxyReport() }

    /// D2: an exception or route may use a custom profile (its id) or a catalogue resolver ("catalog:" and the catalogue profile id,
    /// provider.variant.transport). Only resolvers at fixed addresses that need no account identifier are offered.
    static let catalogTargetPrefix = "catalog:"
    /// The resolvers an exception can send its domain to, by key, with the name shown for each.
    var exceptionTargets: [(key: String, name: String)] {
        let custom = customProfiles.compactMap { p -> (String, String)? in
            guard let c = DNSProxyConfiguration(profile: p), c.validationIssue == nil else { return nil }
            return (p.id, p.name)
        }
        var catalog: [(String, String)] = []
        for p in ProviderCatalog.all where !p.requiresConfigurationID {
            for v in p.variants {
                for t in [DNSTransport.https, .tls] where v.supportedTransports.contains(t) {
                    guard let prof = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: ""),
                          let c = DNSProxyConfiguration(profile: prof), c.validationIssue == nil else { continue }
                    catalog.append((Self.catalogTargetPrefix + prof.id, prof.name))
                }
            }
        }
        return custom + catalog
    }
    /// The resolver settings a route or exception key stands for now (nil: gone, or not an encrypted resolver at fixed addresses).
    func routeResolver(_ key: String) -> DNSProxyConfiguration? {
        if key.hasPrefix(Self.catalogTargetPrefix) {
            let parts = key.dropFirst(Self.catalogTargetPrefix.count).split(separator: ".").map(String.init)
            guard parts.count == 3, let p = ProviderCatalog.provider(id: parts[0]), !p.requiresConfigurationID,
                  let v = p.variants.first(where: { $0.id == parts[1] }), let t = DNSTransport(rawValue: parts[2]),
                  let prof = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: ""),
                  let c = DNSProxyConfiguration(profile: prof), c.validationIssue == nil else { return nil }
            return c
        }
        guard let prof = customProfiles.first(where: { $0.id == key }), let c = DNSProxyConfiguration(profile: prof), c.validationIssue == nil else { return nil }
        return c
    }
    func targetName(_ key: String) -> String { routeResolver(key)?.displayName ?? "a resolver that is no longer available" }
    var selection: SelectionState { didSet { selectionStore.save(selection) } }
    var protocolSettings: ProtocolSettings { didSet { protocolStore.save(protocolSettings) } }
    var section: Section = .overview
    /// Where the gear button returns to.
    private(set) var sectionBeforeSettings: Section = .overview

    func toggleSettings() {
        if section == .settings { section = sectionBeforeSettings } else { sectionBeforeSettings = section; section = .settings }
    }
    /// Where the Help button returns to, and the topic Help opens at (nil: the topic list from the top).
    private(set) var sectionBeforeHelp: Section = .overview
    var helpTopic: HelpTopic?

    func toggleHelp() {
        if section == .help { section = sectionBeforeHelp } else { showHelp(nil) }
    }
    /// Opens Help, optionally at one topic. Used by the Help button, the Help menu and the contextual "How to" links.
    func showHelp(_ topic: HelpTopic?) {
        if section != .help { sectionBeforeHelp = section }
        helpTopic = topic
        section = .help
    }
    var lastError: String?
    var isWorking = false

    var latency: LatencyOutcome?
    var isProbing = false
    var benchmark: [BenchmarkResult] = []
    var isBenchmarking = false
    var verification: [VerificationRow] = []
    /// When the connection check last ran (Batch E's report says so; the report never runs it).
    var verificationRunAt: Date?
    var path: PathSnapshot?
    var services: [NetworkServiceDNS] = []

    private var benchmarkTask: Task<Void, Never>?

    // MARK: Engines (native DNS settings vs DNS proxy) and local filtering
    let proxyPlatform: MacOSDNSProxyPlatform?
    let filter: FilterManager
    var engineMessage: String?
    var proxyBusy = false
    /// What the extension itself reports (nil until it answers). Everything shown as "verified" comes from here.
    var proxyReport: ProxyStatusReport?
    var proxyLinkIssue: ProxyLinkIssue?
    /// Phase 6 Batch D: when the running query inspection ends (from the status report, or from the inspection screen itself); nil when
    /// none runs. Drives the indicator on the Diagnostics tab.
    var inspectionEndsAt: ContinuousClock.Instant?
    var inspectionRecording: Bool { inspectionEndsAt.map { $0 > .now } ?? false }
    /// Set when a resolver change could not reach the running proxy; the user decides whether to restart it.
    var proxyRepairOffered = false
    /// When the control channel first failed in the current run of failures (nil while it answers). Status is retried every few
    /// seconds; after `linkRecoveryWindow` without an answer the failure is treated as persistent and a recovery action is offered.
    private(set) var linkIssueSince: Date?
    static let linkRecoveryWindow: TimeInterval = 30
    var linkIssuePersistent: Bool { linkIssueSince.map { Date().timeIntervalSince($0) >= Self.linkRecoveryWindow } ?? false }
    /// Configuration changes go to the proxy only after a version-compatible handshake with the build embedded in this app.
    var controlReady: Bool {
        guard proxyPlatform != nil, proxyActive else { return true }
        return proxyReport != nil && proxyLinkIssue == nil
    }
    /// Repair is offered when a change failed for lack of a control channel, or when the channel stayed unreachable (never automatically).
    var repairAvailable: Bool {
        if proxyRepairOffered { return true }
        guard linkIssuePersistent else { return false }
        switch proxyLinkIssue { case .notRegistered?, .refused?, .timedOut?, .unreadableReply?: return true; default: return false }
    }
    var proxyAvailable: Bool { proxyPlatform != nil && DNSProxyController.isAvailable }
    var proxyActive: Bool { if case .protectedByProxy = state { true } else { false } }
    /// The resolver filter lists are downloaded through: the one the proxy engine is forwarding to. The app resolves the list host
    /// with it directly, over its own encrypted transport and bootstrap addresses, and connects to the answer; the system resolver is
    /// never asked, so nothing here depends on the extension's liveness or on a status report being fresh.
    var listResolver: DNSProxyConfiguration? { proxyActive && !isSimulated ? proxyApplied : nil }
    /// A download goes on only while that resolver is still the chosen one and nothing is being switched, restored or replaced.
    func listDownloadMayContinue(_ c: DNSProxyConfiguration) -> Bool { listResolver == c && !isWorking && !lifecycle.isTransitional }
    /// What the proxy engine is currently forwarding to.
    var proxyApplied: DNSProxyConfiguration? { coordinator.proxyRecord }
    /// The extension reports serving a different resolver from the one this app last applied (for example a saved preference
    /// restored from a backup, or a resolver saved by the extension that the app never recorded). The extension's own verified
    /// record is the truth for what is in use, so the selection is not applied and Use is offered: it switches in place.
    var proxyRunsOtherResolver: Bool {
        guard proxyActive, let want = proxyApplied, let a = proxyReport?.applied else { return false }
        return a.configID.map { $0 != want.identity } ?? (a.displayName != want.displayName || a.protocolName != want.protocolName)
    }
    var presentation: StatusPresentation {
        // A change in progress is shown as work (busy tone), whatever the last state event said about the old or new resolver.
        if lifecycle.isTransitional { return StatusPresentation(title: "Switching", detail: "", symbol: "arrow.triangle.2.circlepath", tone: .busy) }
        // The proxy is running, but only the extension's own report may call the resolver proven: until then the colour, icon and
        // sentence say what is not proven, never "answering".
        if case .protectedByProxy = state {
            switch proxyTruth {
            case .unverified(let why)?: return StatusPresentation(title: "Unverified", detail: why, symbol: "questionmark.circle", tone: .warn)
            case .degraded(let why)?: return StatusPresentation(title: "Degraded", detail: why, symbol: "exclamationmark.triangle", tone: .warn)
            default: break
            }
        }
        return StatusPresentation(state)
    }

    /// Phase 7 Batch 7B: what the menu-bar icon shows, and the tone behind the window: stored copies of `presentation`, each changed
    /// only when its own value changes. A status report whose counters moved no longer redraws the menu-bar item or the whole window;
    /// a change of icon, title or tone still shows at once.
    struct MenuBarStatus: Equatable { var symbol: String; var title: String }
    private(set) var menuBarStatus = MenuBarStatus(symbol: "questionmark.circle", title: "")
    private(set) var statusTone: Tone = .neutral
    /// Recomputes both from `presentation`, stores what changed, and observes `presentation`'s inputs again (an event, never a timer).
    private func trackStatusShown() {
        let p = withObservationTracking { presentation } onChange: { [weak self] in
            Task { @MainActor [weak self] in self?.trackStatusShown() }
        }
        let m = MenuBarStatus(symbol: p.symbol, title: p.title)
        if menuBarStatus != m { menuBarStatus = m }
        if statusTone != p.tone { statusTone = p.tone }
    }

    /// DoQ, DoH3, DNSCrypt and ODoH can only run in the DNS proxy engine.
    var advancedProtocolsAvailable: Bool { proxyAvailable || isSimulated }
    /// The engine that will actually carry the selected resolver: the chosen one, or the proxy when the protocol demands it.
    var effectiveEngine: DNSEngine {
        selection.engine == .proxy || selectedProfile?.endpoint.needsProxy == true ? .proxy : .native
    }

    /// The selected resolver as proxy configuration (DoT, DoH or plain), when the proxy can carry it.
    var proxyConfiguration: DNSProxyConfiguration? { selectedProfile.flatMap(DNSProxyConfiguration.init(profile:)) }

    /// One filter for the whole Mac, carried by the DNS proxy. The switch never changes the selected or the applied resolver:
    /// - Proxy already carrying DNS: only the filter changes, whatever the window happens to have selected.
    /// - Proxy not carrying DNS: the proxy engine is chosen, and it is started only with the resolver already in use (the
    ///   selection is that same resolver). Anything else waits for the user's Use; the Filtering screen says so.
    func setFilteringEnabled(_ on: Bool) {
        filter.settings.enabled = on
        guard on else { return }
        let inUse = state.profileID.map { id in selectedProfile?.id == id } ?? false
        switch FilterSwitchPlan.turningOn(proxyAvailable: proxyAvailable, proxyCarriesDNS: proxyActive, selectionIsResolverInUse: inUse) {
        case .settingOnly: return
        case .publishFilter: Task { await filter.engineActivated() }
        case .startProxyWithResolverInUse: setEngine(.proxy); Task { await apply() }
        case .chooseProxyEngineOnly: setEngine(.proxy)
        }
    }

    func setEngine(_ e: DNSEngine) {
        guard selection.engine != e else { return }
        selection.engine = e
        engineMessage = nil
    }

    private func watchExtension() {
        proxyPlatform?.controller.setEventHandler { [weak self] e in
            Task { @MainActor in
                switch e {
                case .needsApproval: self?.engineMessage = "Allow DNS Resolver's network extension in System Settings → General → Login Items & Extensions, then press Use again."
                case .failed(let m): self?.engineMessage = m
                case .willCompleteAfterReboot: self?.engineMessage = "Restart your Mac to finish installing the extension."
                case .activated: self?.engineMessage = nil
                }
            }
        }
    }

    init() {
        let platform: DNSPlatform
        let store: AppliedStateStore
        // Test builds (any identity but the shipped one, Debug or Release) and unsigned development builds use a simulation: nothing
        // touches real DNS or the extension.
        #if DEBUG
        let usesMock = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK"] == "1" || !NEDNSPlatform.hasEntitlement || !AppIdentity.isProductionBuild
        #else
        let usesMock = !AppIdentity.isProductionBuild
        #endif
        platform = usesMock ? MockDNSPlatform() : NEDNSPlatform()
        store = usesMock ? InMemoryAppliedStateStore() : UserDefaultsAppliedStateStore(defaults: appDefaults)
        #if DEBUG
        // Test hook: the simulation behaves like macOS, where new native settings stay off until the user enables them.
        if ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_APPROVAL"] == "1", let mock = platform as? MockDNSPlatform {
            Task { await mock.configure(requiresApproval: true) }
        }
        #endif
        self.platform = platform
        self.appliedStore = store
        self.isSimulated = platform.isSimulated
        let proxyEngine: DNSProxyPlatform?
        let proxyRecords: ProxyRecordStore
        let simulated = platform.isSimulated
        if simulated { proxyEngine = MockDNSProxyPlatform(); proxyRecords = InMemoryProxyRecordStore(); proxyPlatform = nil }
        else { let p = MacOSDNSProxyPlatform(); proxyEngine = p; proxyRecords = UserDefaultsProxyRecordStore(defaults: appDefaults); proxyPlatform = p }
        self.coordinator = DNSCoordinator(platform: platform, store: store, proxy: proxyEngine, proxyStore: proxyRecords)
        self.filter = FilterManager(defaults: appDefaults, simulated: simulated)
        self.customProfiles = profileStore.load()
        var loadedSelection = selectionStore.load()
        #if DEBUG
        // Test hook: the simulation has no engine picker, so a UI test that needs the Native engine asks for it here.
        if platform.isSimulated, ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_ENGINE"] == "native" { loadedSelection.engine = .native }
        #endif
        self.selection = loadedSelection
        self.protocolSettings = protocolStore.load()
        normalizeSelection()
        // Lives with the app (not a window) so the menu bar item stays current after the window closes.
        filter.proxyActive = { [weak self] in self?.proxyActive ?? false }
        routeEditor = RouteEditor(store: RouteStore(defaults: appDefaults), services: RouteEditor.Services(
            verify: { [weak self] r in
                guard let p = self?.proxyPlatform else { return .failure(.notRegistered) }
                return await p.verifyRoute(r)
            },
            publish: RouteEditor.Services.publication(of: self) { await $0.filter.pushRuntime() },     // P4-L01: an acknowledgement (nil) stays one
            fetchRouting: { [weak self] in
                guard let p = self?.proxyPlatform, case .success(let r) = await p.fetchRouting() else { return nil }
                return r
            },
            proxyActive: { [weak self] in self?.proxyActive ?? false },
            resolver: { [weak self] key in self?.routeResolver(key) },
            writeLegacyExceptions: { [weak self] list in self?.filter.mirrorLegacyExceptions(list) },
            // P4-A03: changes keep or drop exceptions by the ends the running extension reports, as the list and the card show them.
            terms: { [weak self] in self?.proxyActive == true ? self?.proxyReport?.exceptionTerms : nil }),
            isCustomProfile: { [weak self] key in self?.customProfiles.contains { $0.id == key } ?? false },
            legacyExceptions: filter.settings.temporaryExceptions)
        filter.routing = { [weak self] in self?.routeEditor.routingForPublication }
        filter.previewExceptions = { [weak self] in
            guard let e = self?.routeEditor else { return nil }
            return e.exceptions.filter { e.refusedExceptions[$0.id] == nil }
        }
        filter.listResolver = { [weak self] in self?.listResolver }
        filter.downloadMayContinue = { [weak self] c in self?.listDownloadMayContinue(c) ?? false }
        filter.extensionPolicyVersion = { [weak self] in
            guard let p = self?.proxyPlatform, case .success(let r) = await p.statusReport() else { return nil }
            return r.policyVersion
        }
        filter.extensionPolicyHeld = { [weak self] in
            guard let p = self?.proxyPlatform, case .success(let r) = await p.statusReport() else { return nil }
            return (r.policyVersion, r.filterRules, r.policyDigest)
        }
        filter.startAutomaticUpdates()
        watchExtension()
        trackStatusShown()
        Task { [weak self] in await self?.start() }
    }

    /// Stops a capture this app did not start: one request, never repeated while it is on its way.
    @ObservationIgnored private var stoppingUnowned = false
    private func stopUnownedCapture() {
        guard !stoppingUnowned else { return }
        stoppingUnowned = true
        Task { [weak self] in
            _ = await ProxyControlClient().inspection(.init(command: .stop))
            self?.stoppingUnowned = false
        }
    }

    func start() async {
        InspectionLease.shared.onLost = { [weak self] in self?.inspectionEndsAt = nil }
        await coordinator.startObserving()
        await coordinator.refresh()
        Task { [weak self] in await self?.reconcileExtension() }
        let stream = await coordinator.states()
        for await s in stream {
            state = s
            if !proxyActive { endExtensionWatch() }
            settleUntilDone()
        }
    }

    // MARK: Phase 7 Batch 7B: what must finish whether or not a window is showing

    /// Screens read the status report only while someone can see them. What must still happen with no visible window (the launch
    /// reconciliation of the filter and routes, a proxy waiting for its resolver) is done here, and only until it is done: the rule is
    /// `StatusSettling`. Each pass is the same verified refresh the Overview screen made every 5 s in Build 79, spaced from the latest
    /// verifying request of any origin so a screen's own refresh is never repeated; it is never a standing timer.
    @ObservationIgnored private var settleTask: Task<Void, Never>?
    @ObservationIgnored private var lastReportRequest: ContinuousClock.Instant?
    private var settlingPending: Bool {
        StatusSettling.pending(.init(proxyCarriesDNS: proxyPlatform != nil && proxyActive, simulated: isSimulated,
                                     answered: proxyReport != nil, awaitingConfiguration: proxyReport?.awaitingConfiguration == true,
                                     resolverChosen: proxyApplied != nil, failingClosed: proxyReport?.failClosedReason != nil,
                                     filterReconciled: launchPolicyReconciled, routesReconciled: routeEditor.reconciled))
    }
    @ObservationIgnored private var settleGeneration: UInt64 = 0
    /// `restart`: the extension process ended. A pass waiting out its spacing is dropped and the next one runs now, at the usual spacing.
    private func settleUntilDone(restart: Bool = false) {
        if restart { settleTask?.cancel(); settleTask = nil; lastReportRequest = nil }
        guard settleTask == nil, settlingPending else { return }
        settleGeneration &+= 1
        let generation = settleGeneration
        settleTask = Task { [weak self] in
            var spacing = StatusSettling.spacing
            while !Task.isCancelled {
                guard let model = self, model.settlingPending else { break }
                let wait = StatusSettling.wait(lastRequest: model.lastReportRequest, now: .now, spacing: spacing)
                if wait > .zero { try? await Task.sleep(for: wait); continue }
                await model.refreshProxyReport()
                spacing = StatusSettling.spacing(after: spacing, answered: model.proxyReport != nil)
            }
            if let self, self.settleGeneration == generation { self.settleTask = nil }
        }
    }

    // MARK: Phase 7 Batch 7B: learning that the extension process ended

    /// One idle connection to the extension, opened after a report from a process not watched yet (`StatusSettling.shouldWatch`).
    /// Nothing is sent on it after its hello; macOS reports its end when the extension exits, crashes or is replaced.
    @ObservationIgnored private var extensionWatch: ExtensionWatch?
    @ObservationIgnored private var watchOpening = false
    @ObservationIgnored private var watchSerial: UInt64 = 0
    @ObservationIgnored private var watchFailed: (process: Int32, at: ContinuousClock.Instant)?
    /// The extension process of the latest report.
    @ObservationIgnored private var lastReportedProcess: Int32?

    private func watchExtensionProcess(_ pid: Int32) {
        guard let p = proxyPlatform,
              StatusSettling.shouldWatch(watched: extensionWatch?.processID, opening: watchOpening, reported: pid,
                                         lastFailedProcess: watchFailed?.process, lastFailedAt: watchFailed?.at, now: .now) else { return }
        extensionWatch?.end(); extensionWatch = nil
        watchSerial &+= 1
        let serial = watchSerial
        watchOpening = true
        let ended: @Sendable () -> Void = { [weak self] in Task { @MainActor in self?.extensionEnded(serial) } }
        Task { [weak self] in
            let w = await p.extensionWatch(onEnded: ended)
            guard let self else { w?.end(); return }
            if serial == self.watchSerial { self.watchOpening = false }
            guard serial == self.watchSerial, self.proxyActive else { w?.end(); return }
            if let w { self.extensionWatch = w; self.watchFailed = nil } else { self.watchFailed = (pid, .now) }
        }
    }

    private func endExtensionWatch() {
        guard extensionWatch != nil || watchOpening else { return }
        watchSerial &+= 1; watchOpening = false
        extensionWatch?.end(); extensionWatch = nil
    }

    private func extensionEnded(_ serial: UInt64) {
        guard serial == watchSerial else { return }
        extensionWatch = nil
        guard proxyPlatform != nil, proxyActive else { return }
        extensionRestarted()
        settleUntilDone(restart: true)
    }

    /// The extension process ended, or a report came from another one. What is reconciled once per launch is reconciled again with
    /// the new process, and a resolver it waits for (P5-15) is supplied at its first report rather than within the usual 20 s.
    private func extensionRestarted() {
        launchPolicyReconciled = false
        routeEditor.extensionRestarted()
        lastVerifyAttempt = .distantPast
    }

    // MARK: DNS proxy extension version

    var extensionStatus: ExtensionStatus = .unknown
    /// Hysteresis for the "recent failures" degraded state (see QueryOutcomes.recentlyDegraded).
    var recentDegradedLatch: Bool { healthLatch.degraded }
    /// Batch F: a suggestion from what the configured chain did on this network (Diagnostics only; nothing is switched).
    var chainAdvice: String? {
        guard proxyActive, !proxyRunsOtherResolver, let c = proxyApplied, let r = proxyReport else { return nil }
        let members = ([c] + c.fallback).map { ChainAdvice.Member(name: $0.displayName, protocolName: $0.transport.shortName) }
        return ChainAdvice.text(r.chain, members: members)
    }
    /// P3-02: once the resolver has answered a run of lookups after an outage the status is healthy again, but the minute's failures
    /// were real and stay counted; this reports the recovery on its own line instead of hiding them or keeping Degraded.
    var recoveryNote: String? { proxyReport.flatMap { healthLatch.recoveryNote(for: $0) } }
    private var healthLatch = HealthLatch()
    var extensionReport: ExtensionReconciler.Report?
    /// The build that replaced the extension in this launch while its resolver was not yet verified (nil otherwise).
    private var replacementAwaitingVerification: String?
    /// B58-02: once per launch, the saved filter settings are reconciled with the policy the extension reports holding. Settings saved
    /// but never published (the app quit within the edit debounce, or the settings were restored) would otherwise stay out of force
    /// until the next edit or the daily list update. Unchanged settings are neither compiled nor sent (R4 reuse check).
    private var launchPolicyReconciled = false
    private var reconciler: ExtensionReconciler?

    /// Once per launch: compares the extension inside this app with the installed and running ones (supported SystemExtensions
    /// APIs) and replaces it only if a genuinely different build is installed while the proxy is in use. A UI-only release carries
    /// the same extension build, so nothing is replaced and the proxy is not restarted. Success is reported only after the new
    /// build answers over the authenticated channel and its resolver is verified again.
    func reconcileExtension() async {
        guard let p = proxyPlatform, DNSProxyController.isAvailable, let embedded = ExtensionReconciler.embeddedBuild() else { return }
        try? await Task.sleep(for: .milliseconds(800))       // let the first state refresh settle
        let r = reconciler ?? p.makeReconciler(); reconciler = r
        var report = await r.reconcile(embedded: embedded, proxyInUse: proxyActive || state.profileID != nil)
        extensionReport = report; extensionStatus = report.status
        if report.verifiedAfterReplacement == true {
            lastVerifyAttempt = .distantPast               // the replaced build must prove its resolver now, not within 20 s
            await refreshProxyReport()
            report.verifiedAfterReplacement = proxyTruth?.isVerified == true
            extensionReport = report
            if proxyTruth?.isVerified != true {
                extensionStatus = .failed("The DNS proxy was updated to build \(embedded) but its resolver is not verified yet.")
                replacementAwaitingVerification = embedded      // cleared by the first later report that proves the resolver
            }
        }
        // B58-02: one report per launch even when no screen asks for one, so the saved filter settings are reconciled with the
        // extension's policy whichever screen (or none) is showing.
        if !launchPolicyReconciled { await refreshProxyReport() }
    }

    /// One line for the details list: what is running, and whether it matches the app.
    var extensionLine: String? {
        switch extensionStatus {
        case .unknown: nil
        case .upToDate(let b): "Build \(b), up to date"
        case .updating(_, let t): "Updating to build \(t)…"
        case .needsApproval: "Approval needed in System Settings"
        case .rebootRequired: "Restart the Mac to finish the update"
        case .failed(let m), .incompatible(let m): m
        }
    }

    // MARK: Selection

    var providers: [DNSProvider] { ProviderCatalog.all }
    var selectedCustom: DNSProfile? { selection.customProfileID.flatMap { id in customProfiles.first { $0.id == id } } }
    var selectedProvider: DNSProvider? { selectedCustom == nil ? ProviderCatalog.provider(id: selection.providerID) : nil }
    var selectedVariant: ProviderVariant? {
        guard let p = selectedProvider else { return nil }
        return p.variants.first { $0.id == selection.variantID } ?? p.variants.first
    }
    var mode: ProtectionMode { selection.mode }
    func entries(for mode: ProtectionMode) -> [CatalogEntry] { ProviderCatalog.entries(for: mode) }
    /// Tiers of the selected provider that belong to the current mode.
    var selectedProviderVariants: [ProviderVariant] {
        guard let p = selectedProvider else { return [] }
        return entries(for: mode).filter { $0.provider.id == p.id }.map(\.variant)
    }
    var availableTransports: [DNSTransport] {
        (selectedVariant?.supportedTransports ?? []).filter(mode.allowedTransports.contains).filter { !$0.needsProxy || advancedProtocolsAvailable }
    }

    var selectedProfile: DNSProfile? {
        if let c = selectedCustom { return c }
        guard let p = selectedProvider, let v = selectedVariant else { return nil }
        let t = availableTransports.contains(selection.transport) ? selection.transport : (availableTransports.first ?? .https)
        return ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: selection.nextDNSID,
                                       relay: protocolSettings.anonymizedRelay.isEmpty ? nil : protocolSettings.anonymizedRelay,
                                       odohRelayID: protocolSettings.odohRelayID)
    }

    /// The same provider’s DoH (or DoT) endpoint, used only when the user allows an encrypted second choice.
    private func encryptedFallback(for profile: DNSProfile) -> DNSProfile? {
        guard protocolSettings.fallbackToEncrypted, profile.endpoint.needsProxy else { return nil }
        // Catalog profile ids read "provider.variant.transport"; a fallback must come from that same provider and variant,
        // not from whatever happens to be selected (the menu-bar quick switch applies profiles other than the selection).
        let parts = profile.id.split(separator: ".").map(String.init)
        guard parts.count == 3, let p = providers.first(where: { $0.id == parts[0] }),
              let v = p.variants.first(where: { $0.id == parts[1] }) else { return nil }
        for t in [DNSTransport.https, .tls] where v.supportedTransports.contains(t) {
            if let f = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: selection.nextDNSID) { return f }
        }
        return nil
    }

    var selectionNeedsConfigurationID: Bool {
        guard let p = selectedProvider, p.requiresConfigurationID else { return false }
        return !ProviderCatalog.isValidConfigurationID(selection.nextDNSID)
    }

    func choose(entry: CatalogEntry) {
        selection.customProfileID = nil
        selection.providerID = entry.provider.id
        selection.variantID = entry.variant.id
        if !entry.transports.contains(selection.transport) { selection.transport = entry.transports[0] }
        latency = nil
    }

    /// Switches mode and keeps the current provider when it has a tier in the new mode.
    func setMode(_ new: ProtectionMode) {
        guard new != selection.mode else { return }
        selection.mode = new
        let list = entries(for: new)
        let pick = list.first { $0.provider.id == selection.providerID } ?? list.first
        if let pick { choose(entry: pick) }
        latency = nil
    }

    /// Repairs selections saved before modes existed or that no longer match the catalog.
    func normalizeSelection() {
        guard selection.customProfileID == nil else { return }
        let inferred = ProviderCatalog.mode(providerID: selection.providerID, variantID: selection.variantID, transport: selection.transport)
        if !entries(for: selection.mode).contains(where: { $0.provider.id == selection.providerID && $0.variant.id == selection.variantID }) {
            selection.mode = inferred
        }
        if let e = entries(for: selection.mode).first(where: { $0.provider.id == selection.providerID && $0.variant.id == selection.variantID }) {
            if !e.transports.contains(selection.transport) { selection.transport = e.transports[0] }
        } else if let first = entries(for: selection.mode).first {
            choose(entry: first)
        }
    }

    func choose(custom: DNSProfile) {
        selection.customProfileID = custom.id
        latency = nil
    }

    /// Makes the window's selection name `profile` after it was applied from elsewhere, so the window and the menu bar never
    /// disagree about the resolver (a disagreement made the filter switch and Use re-apply an older selection: B53-01).
    /// Catalog ids read "provider.variant.transport"; an id this cannot map leaves the selection as it was.
    func selectionFollows(_ profile: DNSProfile) {
        let s = selection.following(profileID: profile.id, isCustom: customProfiles.contains { $0.id == profile.id }) { p, v, t in
            ProviderCatalog.provider(id: p)?.variants.contains { $0.id == v } == true ? ProviderCatalog.mode(providerID: p, variantID: v, transport: t) : nil
        }
        if s != selection { selection = s; latency = nil }
    }

    /// Display name of what is applied (or being applied).
    var appliedName: String? {
        if proxyActive { return proxyApplied?.displayName }
        guard let id = state.profileID else { return nil }
        if let c = customProfiles.first(where: { $0.id == id }) { return c.name }
        for p in providers { for v in p.variants { for t in v.supportedTransports {
            if let pr = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: selection.nextDNSID.isEmpty ? "000000" : selection.nextDNSID), pr.id == id { return pr.name }
        } } }
        return appliedStore.load().map { _ in "Saved profile" }
    }

    /// The catalog tier that is applied right now (matched by what is actually applied, never by what is selected), or nil for a
    /// custom or unlisted resolver.
    var appliedVariant: ProviderVariant? {
        if proxyActive, let host = proxyApplied?.serverName.lowercased() {
            for p in providers { for v in p.variants {
                let hosts = [v.dotHostname, v.doqHostname, v.dohURL.flatMap { URL(string: $0)?.host }, v.odohTarget].compactMap { $0?.lowercased() }
                if hosts.contains(host) { return v }
            } }
            return nil
        }
        guard let id = state.profileID, !customProfiles.contains(where: { $0.id == id }) else { return nil }
        for p in providers { for v in p.variants { for t in v.supportedTransports {
            if let pr = ProviderCatalog.profile(provider: p, variant: v, transport: t, configurationID: selection.nextDNSID.isEmpty ? "000000" : selection.nextDNSID), pr.id == id { return v }
        } } }
        return nil
    }
    /// What the APPLIED resolver filters on its own servers. A resolver outside the catalog is "not known", never the selection's answer.
    var appliedUpstreamFilterSummary: String {
        guard proxyActive || state.profileID != nil else { return "Nothing applied" }
        guard let v = appliedVariant else { return "Not known for this resolver" }
        return v.filters.isEmpty ? "No upstream filtering" : "Upstream filtering: " + v.filters.map { $0.title }.joined(separator: ", ")
    }
    /// True when the selection is not what is applied (so the two must be shown apart).
    var selectionDiffersFromApplied: Bool {
        guard let s = selectedProfile else { return false }
        if proxyActive {
            // Full configuration identity, not the display name and protocol: two custom profiles can share both.
            guard let applied = proxyApplied else { return true }
            if let want = DNSProxyConfiguration(profile: s) { return applied.identity != want.identity }
            return applied.displayName != s.name || applied.transport != s.endpoint.transport
        }
        return state.profileID != s.id
    }

    var appliedTransport: DNSTransport? { proxyActive ? (proxyApplied?.transport ?? .tls) : appliedStore.load()?.endpoint.transport }

    var selectionIsApplied: Bool {
        if effectiveEngine == .proxy {
            guard proxyActive, var c = proxyConfiguration else { return false }
            if let p = selectedProfile, let fb = encryptedFallback(for: p), var second = DNSProxyConfiguration(profile: fb) { second.fallback = []; c.fallback = [second] }
            return c == proxyApplied && !proxyRunsOtherResolver
        }
        guard !proxyActive, let sel = selectedProfile, sel.id == state.profileID, let rec = appliedStore.load(),
              let valid = try? DNSValidator.validate(sel) else { return false }
        return valid.endpoint == rec.endpoint      // same id is not enough: the URL or configuration ID may have changed
    }

    /// Whether this profile is the one in use, whichever engine carries it.
    func isApplied(profileID id: String) -> Bool {
        proxyActive ? proxyApplied?.profileID == id : state.profileID == id
    }

    // MARK: Actions

    /// Where a resolver change is, as a deterministic lifecycle (see ConnectionLifecycle). Only `.failed` is shown as an error.
    var lifecycle = ConnectionLifecycle()
    private var uiGeneration: UInt64 = 0

    func apply(_ profile: DNSProfile? = nil) async {
        let chosenElsewhere = profile != nil          // the menu bar applies a profile directly; the selection then follows it
        guard let profile = profile ?? selectedProfile else { return }
        if (effectiveEngine == .proxy || profile.endpoint.needsProxy), !controlReady {
            lastError = "The resolver can't be changed until the DNS proxy answers its control channel. Nothing was changed."
            return
        }
        lastError = nil
        isWorking = true
        engineMessage = nil
        uiGeneration += 1
        let gen = uiGeneration
        // Only the newest operation owns the shared UI state (working flag, error, progress handler). An older one that finishes
        // after a newer one started must not clear the newer one's progress or overwrite its result.
        func isNewest() -> Bool { uiGeneration == gen }
        defer { if isNewest() { isWorking = false } }
        // Every identifier that could be part of a log line is registered first, so no shape-based guess is needed to keep it out.
        for p in customProfiles + [profile] { DiagnosticLog.registerSensitive(urlString: p.endpoint.dohURL, profileID: p.id) }
        DiagnosticLog.registerSensitive([selection.nextDNSID])
        DiagnosticLog.registerSensitive(customProfiles.map(\.name))     // a name the user typed is theirs, not ours to log
        let log = DiagnosticLog.shared, op = DiagnosticLog.newOperation()
        lifecycle.request(generation: gen, target: profile.name)
        log.log(.info, "ui", "Switch requested to \(profile.name) over \(profile.endpoint.transport.shortName).", operation: op, generation: gen)
        proxyPlatform?.setProgressHandler { [weak self] _, phase in
            Task { @MainActor in
                guard let self, self.uiGeneration == gen else { return }
                self.lifecycle.progress(generation: gen, phase == "verifying" ? .verifying : .connecting)
            }
        }
        defer { if isNewest() { proxyPlatform?.setProgressHandler(nil) } }
        do {
            if effectiveEngine == .proxy || profile.endpoint.needsProxy {
                try await coordinator.applyViaProxy(profile, fallback: encryptedFallback(for: profile))
                // B51-01: the state stream can deliver the coordinator's new state after this point; the filter decides from `state`
                // whether the extension already holds the current policy, so read it from the coordinator itself first.
                state = await coordinator.state
                await filter.engineActivated()
            } else {
                try await coordinator.apply(profile)
            }
            lifecycle.acknowledge(generation: gen, .applied)
            if chosenElsewhere, isNewest() { selectionFollows(profile) }
            log.log(.info, "ui", "Switch to \(profile.name) applied.", operation: op, generation: gen)
        } catch {
            // Another change still being worked on is a normal overlap, not an error: nothing is shown in red for it.
            let overlap: Bool = { if case DNSCoordinatorError.busy = error { return true }
                let o = proxyPlatform?.lastSwitchAck?.outcome; return o == .rejectedBusy || o == .rejectedStale }()
            if overlap {
                lifecycle.acknowledge(generation: gen, .rejectedBusy)
                log.log(.notice, "ui", "Switch to \(profile.name) overlapped another change; nothing was changed.", operation: op, generation: gen)
                lifecycle.clearFailure()
            } else {
                if isNewest() { lastError = error.localizedDescription }        // a superseded operation's error is logged, not shown
                lifecycle.acknowledge(generation: gen, .failedVerification(error.localizedDescription))
                log.log(.error, "ui", "Switch to \(profile.name) failed: \(error.localizedDescription)", operation: op, generation: gen)
                if isNewest(), case DNSCoordinatorError.platform(.controlUnreachable) = error { proxyRepairOffered = true }
            }
        }
        await refreshProxyReport()
        if lifecycle.phase == .switching || lifecycle.isTransitional { lifecycle.acknowledge(generation: gen, .rejectedStale); lifecycle.clearFailure() }
    }

    /// One line for the hero while a change is in progress (nil otherwise).
    var switchStatusLine: String? {
        let was = lifecycle.inUse.map { " Still using \($0) until it is verified." } ?? ""
        let to = lifecycle.target ?? "the new resolver"
        switch lifecycle.phase {
        case .switching: return "Switching to \(to)…\(was)"
        case .connecting: return "Connecting to \(to)…\(was)"
        case .verifying: return "Verifying \(to) with an encrypted query…\(was)"
        default: return nil
        }
    }

    /// What can be said about the DNS proxy right now, from the extension's own report. "Active" is shown only for `.verified`.
    enum ProxyTruth: Equatable {
        case verified(AppliedUpstream)
        case unverified(String)       // running, but no resolver has been proven yet, or the extension cannot be asked
        case degraded(String)         // the chosen resolver is failing, or a fallback is answering, or a different one is applied
        var isVerified: Bool { if case .verified = self { true } else { false } }
    }

    var proxyTruth: ProxyTruth? {
        guard proxyActive else { return nil }
        if isSimulated || proxyPlatform == nil { return nil }       // mocked engine: nothing to verify
        if let e = proxyLinkIssue {
            switch e {
            case .staleExtension(let running, let expected):
                return .unverified("Waiting for DNS proxy build \(expected) to start; build \(running) is still answering, and its replies are not used.")
            case .misconfigured(let why): return .degraded("This copy of the app cannot locate its DNS proxy: \(why)")
            default: return .unverified("The app cannot reach the DNS proxy's control channel (\(e)). It cannot confirm what the proxy is doing right now.")
            }
        }
        guard let r = proxyReport else { return .unverified("Waiting for the DNS proxy to report.") }
        // P5-15: a start with no saved resolver waits for the app, which applies the chosen one below; not a refused resolver.
        if r.awaitingConfiguration == true { return .unverified(verifyFailure.map { "Applying your resolver to the DNS proxy did not succeed yet: \($0) Until it does, the proxy refuses every lookup (nothing is sent anywhere)." }
                                                               ?? "Applying your resolver to the DNS proxy. Until then it refuses every lookup (nothing is sent anywhere).") }
        if let why = r.failClosedReason { return .degraded("The proxy has no supported resolver, so it refuses every lookup (nothing is sent anywhere). \(why)") }
        guard let a = r.applied else { return .unverified(verifyFailure ?? "The resolver has not been verified yet.") }
        if proxyRunsOtherResolver, let want = proxyApplied {
            return .degraded("Requested \(want.displayName) over \(want.protocolName), but the proxy is using \(a.displayName) over \(a.protocolName).")
        }
        // D36-08: after a network change the earlier verification describes the old route; it counts again only once the resolver
        // has answered a verification query on the new one.
        if let rc = r.routeCheck, rc.verifiedAt == nil {
            if let why = rc.failure { return .degraded("The network changed and \(a.displayName) could not be verified on the new route: \(why). Lookups fail rather than going anywhere else.") }
            return .unverified("The network changed; verifying \(a.displayName) again on the new route.")
        }
        if r.servingFromFallback { return .degraded("The chosen resolver is not answering; the encrypted fallback is serving queries.") }
        if let n = r.consecutiveResolverErrors, n >= 5 { return .degraded("The resolver answered \(n) different lookups in a row with an error (SERVFAIL or REFUSED): it is reachable but not resolving. Lookups are not sent anywhere else.") }
        if r.consecutiveFailures >= 5 { return .degraded("The resolver has failed \(r.consecutiveFailures) queries in a row. Queries are failing, not bypassing encryption.") }
        if recentDegradedLatch, let recent = r.outcomes?.recentSummary {
            return .degraded("\(recent). Failed lookups return an error; they are never sent unencrypted.")
        }
        // Resolution health, apart from transport health: the connection works, but the resolver declines a large share of
        // lookups. Some SERVFAIL/REFUSED answers are normal (a broken domain, the resolver's own policy), so only a widespread
        // share is reported, and it is not described as blocking.
        if healthLatch.resolutionDegraded, let s = r.outcomes?.recentResolutionSummary {
            return .degraded("\(s). The connection works; these lookups were not sent anywhere else.")
        }
        return .verified(a)
    }

    // MARK: Private domains (split DNS without plaintext)

    /// The private domains the extension found in the system configuration (a VPN's or network's split-DNS domains).
    var discoveredPrivateDomains: [String] { proxyReport?.privateDomains?.discovered ?? [] }

    /// Phase 4 Batch D: what each part of the configuration does with the engine in use. In force only on the DNS proxy's word: it
    /// carries DNS, reports filtering on, and confirmed exactly these routes and exceptions (crosswalk §18).
    /// Batch D: the card's preview, compiled again only when the routing, the declared domains or the active exceptions change.
    @ObservationIgnored private let previewCache = CapabilityMatrix.PreviewCache()
    var capabilities: [CapabilityMatrix.Row] {
        let report = proxyActive ? proxyReport : nil           // cleared when the extension cannot be asked
        let declared = report?.privateDomains?.discovered ?? []
        let preview = previewCache.entries(routeEditor.policy(), declaredPrivate: declared, clock: ExceptionClock.now(),
                                           terms: report?.exceptionTerms)
        let refused = routeEditor.exceptions.filter { routeEditor.refusedExceptions[$0.id] != nil }
        return CapabilityMatrix.rows(.init(native: effectiveEngine == .native, proxyAvailable: proxyAvailable, proxyCarrying: proxyActive,
                                           filteringOn: filter.settings.enabled, filteringConfirmed: report?.filteringEnabled,
                                           routingConfirmed: routeEditor.acknowledgedByProxy, routingProblem: report?.routingNote,
                                           privateConfirmed: report?.privateDomains != nil, declaredCount: declared.count,
                                           preview: preview, refused: refused))
    }
    func profileName(_ id: String) -> String { customProfiles.first { $0.id == id }?.name ?? "missing profile" }


    // MARK: Domain routing (P4-A02)

    /// Every route, of every kind: private networks and public routes, each match, carve-outs to the main resolver.
    var routes: [DomainRoute] { routeEditor.routes }
    /// Where the Domain routing card is shown: wherever the DNS proxy can run, and in a DEBUG simulated run (UI tests), so its form
    /// can be tested there; with no DNS proxy a route is refused with the reason, as on a Mac where the proxy is off.
    var routingCardAvailable: Bool {
        #if DEBUG
        if isSimulated { return true }
        #endif
        return proxyAvailable
    }
    /// Adds a route, or saves the one being edited (`replacing`).
    /// P4-R07, P4-R10: another route for the same domain and match is replaced only when the person confirmed replacing exactly
    /// that route (`confirmedReplacement`, as it was shown to them).
    func saveRoute(_ route: DomainRoute, replacing old: DomainRoute?, confirmedReplacement: DomainRoute? = nil) async {
        await routeEditor.save(route, replacing: old, confirmedReplacement: confirmedReplacement); await refreshProxyReport()
    }
    /// P4-R07: the other route that saving `route` would replace, asked before saving so the card can ask for confirmation.
    func routeConflict(_ route: DomainRoute, replacing old: DomainRoute?) -> DomainRoute? { routeEditor.conflict(for: route, replacing: old) }
    /// P4-R09: whether the routes and exceptions held here are the ones the running DNS proxy confirmed (configuration only).
    var routingApplied: Bool { proxyActive && routeEditor.acknowledgedByProxy }
    /// P4-R09: what queries showed of the resolver behind `key`, from the running DNS proxy's report only (no probe).
    func routeReachability(_ key: String) -> RouteReachability {
        RouteReachability((proxyActive ? proxyReport : nil)?.routeResolvers?[key], at: ExceptionClock.now())
    }
    func removeRoute(_ route: DomainRoute) async { await routeEditor.remove(route); await refreshProxyReport() }
    /// The resolvers a route of `network` can use. A private network's names go only to a custom profile (the organisation's own
    /// resolver): a public resolver cannot answer them and would only learn them. A public route can also use a catalogue resolver
    /// (D2); its carve-out (no resolver) is offered by the editor itself.
    func routeTargets(for network: DomainRoute.Network) -> [(key: String, name: String)] {
        network == .privateNetwork ? exceptionTargets.filter { !$0.key.hasPrefix(Self.catalogTargetPrefix) } : exceptionTargets
    }
    /// Tries the edited settings of a profile its domains still answer with the earlier ones.
    func verifyRouteProfile(_ id: String) async { await routeEditor.profileChanged(id); await refreshProxyReport() }

    // MARK: Migration, recovery advice, restore confirmation

    var confirmingRestore = false
    /// Everything the Overview shows about the resolver, as plain text for copying (support, bug reports).
    var detailsText: String {
        var l: [String] = []
        if let p = selectedProfile { l.append("Selected: \(p.name) · \(p.endpoint.transport.shortName)") }
        if let p = selectedProvider, let v = selectedVariant, let f = p.facts {
            for r in f.detailRows(for: v) { l.append("\(r.key): \(r.value)") }
        }
        if let c = proxyApplied {
            l.append("Applied: \(c.displayName) · \(c.protocolName)")
            l.append("Host: \(c.serverName)"); l.append("Addresses: \(c.addresses.joined(separator: ", "))")
            if !c.relay.isEmpty { l.append("Relay: \(c.relay)") }
        }
        switch proxyTruth {
        case .verified(let a)?: l.append("Resolver link verified: \(a.negotiated)"); if let t = a.target { l.append("Target: \(t)") }
        case .unverified(let w)?: l.append("Resolver link not verified: \(w)")
        case .degraded(let w)?: l.append("Degraded: \(w)")
        case nil: break
        }
        if let r = proxyReport {
            l.append("Proxy: build \(r.hello.extensionBuild), control protocol \(r.hello.protocolVersion)")
            if let e = extensionLine { l.append("Proxy update: \(e)") }
            if let t = r.outcomes?.transportSummary { l.append("Transport: \(t)") }
            if let a = chainAdvice { l.append("Observed on this network: \(a)") }
            if let o = r.outcomes, let name = o.resolver, let f = o.summary { l.append("Failures with \(name) (since it was applied): \(f)") }
            for e in (r.history ?? []).suffix(3).reversed() where e.outcomes.failed > 0 {
                l.append("Earlier this session, \(e.name): \(e.outcomes.summary ?? "no failures")")
            }
            if let s = r.session, s.failed > 0, (r.history?.isEmpty == false) { l.append("Whole session, all resolvers: \(s.summary ?? "")") }
            if let n = extensionReport?.pendingRemovals, n > 0 { l.append("Older proxy versions waiting for a restart to be removed: \(n)") }
            l.append("Local filter: \(r.filteringEnabled ? "on, \(r.filterRules) rules" : "off")")
        }
        l.append("Applied resolver, upstream filtering: \(appliedUpstreamFilterSummary)")
        if selectionDiffersFromApplied { l.append("Selected, not applied: \(selectedProfile?.name ?? "custom"), \(selectedVariantFilterSummary)") }
        return l.joined(separator: "\n")
    }
    private var lastVerifyAttempt = Date.distantPast
    var verifyFailure: String?
    /// What the selected provider tier filters on its own servers (separate from this app's local filtering).
    var selectedVariantFilterSummary: String {
        guard let v = selectedProvider.flatMap({ p in p.variants.first { $0.id == selection.variantID } }) else { return "Custom resolver: unknown" }
        return v.filters.isEmpty ? "No upstream filtering" : "Upstream filtering: " + v.filters.map { $0.title }.joined(separator: ", ")
    }
    /// Restore is never immediate: it removes the encrypted-only protection, so the user confirms first.
    func requestRestore() { confirmingRestore = true }

    /// A saved resolver the encrypted-only policy refuses (older DNSCrypt or plain DNS). Never started, never replaced for the user.
    var legacyConfiguration: DNSProxyConfiguration? { coordinator.legacyProxyConfiguration }
    var migrationOptions: [ResolverMigration.Option] {
        legacyConfiguration.map { ResolverMigration.options(for: $0, configurationID: selection.nextDNSID.isEmpty ? nil : selection.nextDNSID) } ?? []
    }

    /// The user's explicit choice of replacement. Selection follows the choice, then the normal apply path runs.
    func migrate(to option: ResolverMigration.Option) async {
        let parts = option.profile.id.split(separator: ".").map(String.init)
        if parts.count >= 2 { selection.customProfileID = nil; selection.providerID = parts[0]; selection.variantID = parts[1]; selection.transport = option.transport }
        await apply(option.profile)
    }

    /// What to do next, derived from the actual failure (nil when nothing is wrong).
    var recoveryAdvice: String? {
        if let l = legacyConfiguration {
            return "\(ResolverMigration.explanation(for: l)) Nothing was changed for you."
        }
        if repairAvailable {
            return "The control channel has not answered for a while, so the resolver cannot be checked or changed. Restart the DNS proxy below to register it again with the resolver in use. While it restarts (about a second) macOS may send DNS lookups to your network's DNS, unencrypted. If it still does not answer, restart the Mac: that registers the proxy's control channel afresh."
        }
        switch proxyLinkIssue {
        case .notRegistered?, .timedOut?, .refused?, .unreadableReply?:
            return "Retrying automatically. If the DNS proxy was just installed or updated, its control channel can take a few seconds to appear."
        case .staleExtension?: return "An update of the DNS proxy is finishing. If this does not clear within a minute, restart the Mac so macOS starts the new build."
        case .versionMismatch(let v)?: return "An older DNS proxy (protocol \(v)) is still running after an update. Restart the Mac so macOS replaces it."
        case .peerRejected?: return "macOS rejected the proxy's signature. Reinstall the app from the original download so the app and its proxy are signed together."
        case .misconfigured?: return "Reinstall the app from the original download; this copy's DNS proxy does not match its signature."
        case nil: break
        }
        if let e = lastError, e.contains("could not be reached over") {
            switch proxyPlatform?.lastSwitchAck?.cause {
            case "TLS/QUIC security error"?:
                return "The resolver's certificate did not verify for the hostname in the profile, so no DNS data was sent. Check that the hostname (or URL) exactly matches the resolver's certificate and that this network is not intercepting encrypted connections. Your previous resolver was not changed."
            case "HTTP version rejected"?:
                return "The resolver rejected the HTTP version it was offered (HTTP 505), although the DNS proxy offers HTTP/2 and HTTP/1.1. Check the URL, or choose DoT, DoQ or DoH3 for this provider (all three are encrypted and verified). Your previous resolver was not changed."
            case "malformed response"?, "HTTP error"?:
                return "The server answered, but not with a valid DNS reply over this protocol. Check the URL or path, or choose another protocol for this provider. Your previous resolver was not changed."
            case .some(FailureCause.noIPv4Route), .some(FailureCause.noIPv6Route):
                // P3-10: the path cannot route the family of the addresses that were left; another port or protocol would not help.
                if let g = FailureCause.routeFamilyGuidance(proxyPlatform?.lastSwitchAck?.cause) { return g }
            case "connection refused"?, "network unreachable"?, "connection reset"?, "resolver timeout"?:
                // Port 853 blocking is a documented problem (RFC 8932 §5.1.3.1, RFC 9076 §6.1.3) and was seen live through a VPN path.
                let dotHint = selection.transport == .tls ? " Some networks and VPNs block port 853, which DoT uses; DoH for the same provider uses port 443." : ""
                return "Check that this network allows the resolver's port (TCP 853 for DoT, 443 for DoH and ODoH, UDP 853 or 443 for DoQ and DoH3) and that the address is correct, or choose another resolver.\(dotHint) Your previous resolver was not changed."
            default: break
            }
            return "Check that this network allows the resolver's port (TCP 853 for DoT, 443 for DoH and ODoH, UDP 853 or 443 for DoQ and DoH3), or choose another resolver. Your previous resolver was not changed."
        }
        if case .awaitingApproval(let id) = state {
            // A saved native record means the Native engine's DNS settings wait for the user; otherwise it is the proxy's extension.
            guard appliedStore.load()?.profileID == id else {
                return "Open System Settings, allow DNS Resolver's network extension in General → Login Items & Extensions, then press Use again."
            }
            // Kept short so the Overview fits the default window; the full explanation (including the moment between the two
            // changes) is in Help → Troubleshooting, one click away under "How to fix this".
            guard proxyApplied != nil else {
                return "In System Settings → Network → Filters & Proxies, set DNS Resolver's DNS Settings to Enabled. The switch then finishes by itself."
            }
            return "macOS allows one at a time: in Network → Filters & Proxies, set DNS Resolver's DNS Proxy to Disabled, then DNS Settings to Enabled. The proxy protects DNS until then."
        }
        if case .overriddenByVPN = state, !proxyActive, proxyAvailable {
            return "The Native engine can't take DNS back from a connected VPN. Switch to the DNS proxy engine, which carries every lookup alongside the VPN, then press Use."
        }
        return nil
    }

    private var reportRequestSeq = 0
    private var reportPublishedSeq = 0

    /// `verifying` false (Phase 6 Batch B, the Diagnostics screen's refresh): reads the report only, never starting the verification
    /// lookup below, so looking at statistics sends no DNS traffic of its own.
    func refreshProxyReport(verifying: Bool = true) async {
        #if DEBUG
        // UI-test hook (simulation only): fixture traffic reports for the Diagnostics Traffic card; never in a Release build.
        if proxyPlatform == nil, proxyActive, let mode = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_TRAFFIC"] {
            publishSimulatedTraffic(mode); return
        }
        #endif
        guard let p = proxyPlatform, proxyActive else {
            endExtensionWatch()
            proxyReport = nil; proxyLinkIssue = nil; inspectionEndsAt = nil
            routeEditor.report(nil)                               // D-A01: nothing is confirmed without a running extension
            return
        }
        // Phase 7 Batch 7B: whatever asked for this report, the work that must finish without a visible window continues from it.
        defer { settleUntilDone() }
        if verifying { lastReportRequest = .now }       // only a verifying refresh can do the settling work (P5-15)
        // Several refreshes can overlap (the timer, a switch finishing, a screen opening). Only a reply to the newest request that
        // has not been superseded may publish: a slow older one must never overwrite a newer state, and a reply that began before
        // the user's latest switch describes the previous resolver.
        reportRequestSeq += 1
        let seq = reportRequestSeq, switchEpoch = uiGeneration
        let leaseEpoch = InspectionLease.shared.epoch
        let result = await p.statusReport()
        guard seq > reportPublishedSeq, switchEpoch == uiGeneration else { return }
        reportPublishedSeq = seq
        switch result {
        case .success(var r):
            // Phase 7 Batch 7B: another extension process than in the previous report means a restart, whether or not the watch saw it.
            if let last = lastReportedProcess, last != r.hello.processID { extensionRestarted() }
            lastReportedProcess = r.hello.processID
            // Phase 7 Batch 7G: the routes are compared with this extension's before its resolver is verified again. They do not
            // depend on that resolver, and a verification that is slow or fails (up to its timeout) kept routes from before a
            // restore or an interrupted change in force for that long.
            var routesReconciling = false
            if !routeEditor.reconciled, r.failClosedReason == nil { routesReconciling = true; Task { await routeEditor.reconcile() } }
            // Started from saved settings (launch, reboot, upgrade): nothing has been proven yet, so prove it, at most every 20 s.
            // P5-15: a proxy waiting because no resolver is saved yet gets the one the user chose, through the same verified switch.
            if verifying, r.applied == nil, r.failClosedReason == nil || r.awaitingConfiguration == true, let want = proxyApplied,
               Date().timeIntervalSince(lastVerifyAttempt) > 20 {
                lastVerifyAttempt = Date()
                let outcome = await p.verifyCurrent(want)
                var again: ProxyStatusReport?
                if case .success(let x) = await p.statusReport() { again = x }
                guard seq == reportPublishedSeq, switchEpoch == uiGeneration else { return }    // superseded while verifying: publish nothing
                switch outcome {
                case .verified: verifyFailure = nil
                case .failed(let why): verifyFailure = why
                // The proxy itself was restarted under the check: no verdict on the resolver, so no failure is shown and the check
                // is tried again soon (not at once: a proxy that keeps restarting must not be hammered).
                case .interrupted: verifyFailure = nil; lastVerifyAttempt = Date().addingTimeInterval(-15)
                }
                if let again { r = again }
            }
            if r.applied != nil, verifyFailure != nil { verifyFailure = nil }
            // Phase 6 Batch B: an unchanged report is not published again, so screens reading it are not redrawn for nothing.
            if proxyReport != r { proxyReport = r }
            var ends = r.inspection.map { ContinuousClock.now + .seconds($0.remainingSeconds) }
            // Owner, 2026-12-19: a capture lasts only while this app holds its channel. One this app did not start (left by an earlier
            // run whose end the DNS proxy missed) is stopped, never adopted; the channel of a capture that ended is closed.
            let lease = InspectionLease.shared
            switch InspectionOwnership.decide(reported: r.inspection?.session, held: lease.session,
                                              settled: !lease.starting && lease.epoch == leaseEpoch) {
            case .keep: break
            case .closeChannel: lease.end()
            case .stopUnowned: stopUnownedCapture(); ends = nil
            case .stopUnownedAndCloseChannel: lease.end(); stopUnownedCapture(); ends = nil
            }
            if (ends == nil) != (inspectionEndsAt == nil) { inspectionEndsAt = ends } else if let ends { inspectionEndsAt = ends }
            if proxyLinkIssue != nil { proxyLinkIssue = nil }
            if linkIssueSince != nil { linkIssueSince = nil }
            if let b = replacementAwaitingVerification, proxyTruth?.isVerified == true {
                replacementAwaitingVerification = nil
                extensionStatus = .upToDate(build: b); extensionReport?.verifiedAfterReplacement = true
            }
            filter.extensionReported(rules: r.filterRules, filtering: r.filteringEnabled, version: r.policyVersion)
            if !launchPolicyReconciled, r.failClosedReason == nil {
                launchPolicyReconciled = true
                Task { await filter.engineActivated() }
            }
            // Phase 4: once per launch with the DNS proxy in use, the routes are compared with the extension's (and republished if
            // they differ: an interrupted change, an upgrade or a rollback in between). Here only when the first report could not
            // start it: a proxy that was waiting for its resolver (P5-15) has one now.
            if !routesReconciling, !routeEditor.reconciled, r.failClosedReason == nil { Task { await routeEditor.reconcile() } }
            // D-A01: the routes count as confirmed only for this extension process and the policy it holds now.
            // D-F1: the identity is recorded here, in the order reports are published, so a confirmation counts only for the newest
            // one; the read that confirms it runs afterwards and always reads for whatever report is newest by then.
            let identity = RouteEditor.ProxyIdentity(processID: r.hello.processID, policyVersion: r.policyVersion, settingsDigest: r.settingsDigest)
            if routeEditor.report(identity) { Task { await routeEditor.confirm() } }
            watchExtensionProcess(r.hello.processID)
            if let ev = r.events { DiagnosticLog.shared.merge(ev) }
            // The latch belongs to one resolver activation of one extension process: a switch or a restart starts clean.
            healthLatch.update(r)
            lifecycle.health(verified: proxyTruth?.isVerified == true, trouble: { if case .degraded(let w)? = proxyTruth { return w }; return nil }())
        case .failure(let e): proxyReport = nil; proxyLinkIssue = e; inspectionEndsAt = nil
            routeEditor.report(nil)
            if linkIssueSince == nil { linkIssueSince = Date() }
            filter.extensionReported(rules: nil, filtering: false, version: nil)
        }
    }

    /// The explicit restart for a proxy whose control channel is unreachable. Queries are not intercepted while it restarts.
    func repairProxy() async {
        // The resolver in use is restarted, not whatever is selected on screen: Repair restores, it does not switch.
        guard let p = proxyPlatform, let c = proxyApplied ?? proxyConfiguration else { return }
        uiGeneration += 1                                   // supersedes any report or switch that began before the repair
        let gen = uiGeneration
        isWorking = true; defer { if uiGeneration == gen { isWorking = false } }
        lastError = nil
        do {
            try await p.repair(c)
            if uiGeneration == gen { proxyRepairOffered = false; linkIssueSince = nil }
            await coordinator.refresh()
        } catch { if uiGeneration == gen { lastError = error.localizedDescription } }
        await refreshProxyReport()
    }

    func restore() async {
        uiGeneration += 1                                   // supersedes any report or switch that began before the restore
        let gen = uiGeneration
        lastError = nil
        isWorking = true
        defer { if uiGeneration == gen { isWorking = false } }
        do { try await coordinator.restore() } catch { if uiGeneration == gen { lastError = error.localizedDescription } }
    }

    func openSystemSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension") { NSWorkspace.shared.open(url) }
    }

    // MARK: Diagnostics (on demand only)

    func probeSelected() async {
        guard let p = selectedProfile, !isProbing else { return }
        isProbing = true
        defer { isProbing = false }
        do {
            if p.endpoint.needsProxy {
                let r = try await ResolverProbe(timeout: .seconds(8)).measureWarm(p.endpoint)
                latency = LatencyOutcome(milliseconds: r.cold, warmMilliseconds: r.warm, error: nil)
            } else {
                let ms = try await ResolverProbe().measure(p.endpoint)
                latency = LatencyOutcome(milliseconds: ms, error: nil)
            }
            if selectionIsApplied { await coordinator.noteProbe(success: true, detail: "") }
        } catch {
            latency = LatencyOutcome(milliseconds: nil, error: error.localizedDescription)
            if selectionIsApplied { await coordinator.noteProbe(success: false, detail: "Resolver did not answer: \(error.localizedDescription)") }
        }
    }

    func runBenchmark(ids: Set<String>) {
        guard !isBenchmarking else { return }
        let cands: [BenchmarkCandidate] = providers.filter { ids.contains($0.id) && !$0.requiresConfigurationID }.compactMap { p in
            let v = p.variants[0]
            let t: DNSTransport = v.supportedTransports.contains(selection.transport) ? selection.transport : (v.supportedTransports.first ?? .https)
            guard let pr = ProviderCatalog.profile(provider: p, variant: v, transport: t) else { return nil }
            return BenchmarkCandidate(id: p.id, name: "\(p.name) · \(t.shortName)", endpoint: pr.endpoint)
        }
        guard !cands.isEmpty else { return }
        isBenchmarking = true
        benchmark = []
        benchmarkTask = Task {
            let r = await ResolverBenchmark.run(candidates: cands)
            // A cancelled run must not touch the state of a newer one.
            guard !Task.isCancelled else { return }
            benchmark = r
            isBenchmarking = false
        }
    }

    func cancelBenchmark() {
        benchmarkTask?.cancel()
        isBenchmarking = false
    }

    func runVerification() async {
        guard let desired = selectedProfile else { verification = []; return }
        var rows: [VerificationRow] = []
        rows.append(.init(title: "Desired", detail: "\(desired.name) · \(desired.endpoint.transport.longName)", status: .info,
                          report: "The selected resolver · \(desired.endpoint.transport.longName)"))

        let installed = proxyActive ? nil : try? await platform.load()
        if proxyActive {
            let same = proxyApplied?.profileID == desired.id
            rows.append(.init(title: "Saved in macOS", detail: same ? "The DNS proxy carries this resolver" : "The DNS proxy carries a different resolver (\(proxyApplied?.displayName ?? "unknown"))", status: same ? .ok : .warn,
                              report: same ? "The DNS proxy carries this resolver" : "The DNS proxy carries a different resolver"))
            rows.append(.init(title: "Enabled", detail: "DNS proxy is on", status: .ok))
        } else if let installed {
            let same = installed.endpoint == (try? DNSValidator.validate(desired.endpoint))
            rows.append(.init(title: "Saved in macOS", detail: same ? "Matches the selection" : "Differs from the selection (\(installed.endpoint.transport.shortName))", status: same ? .ok : .warn))
            rows.append(.init(title: "Enabled", detail: installed.isEnabled ? "On in System Settings" : "Off — approve it in System Settings", status: installed.isEnabled ? .ok : .warn))
        } else {
            rows.append(.init(title: "Saved in macOS", detail: "No configuration from this app", status: .info))
        }

        let eff = Set(await platform.effectiveResolverAddresses().compactMap(DNSValidator.canonicalAddress))
        let want = Set((try? DNSValidator.validate(desired.endpoint))?.addresses ?? [])
        if proxyActive {
            rows.append(.init(title: "Effective resolvers", detail: "The proxy answers DNS itself, so macOS lists the network's resolvers", status: .info))
        } else if platform.isSimulated {
            rows.append(.init(title: "Effective resolvers", detail: "Simulated — not a real system reading", status: .info))
        } else if want.isEmpty {
            rows.append(.init(title: "Effective resolvers", detail: "Selection has no addresses to compare", status: .info))
        } else {
            let hit = !want.isDisjoint(with: eff)
            rows.append(.init(title: "Effective resolvers", detail: hit ? "macOS lists this resolver" : "macOS does not list this resolver (\(eff.isEmpty ? "none" : eff.sorted().joined(separator: ", ")))", status: hit ? .ok : .warn,
                              report: hit ? "macOS lists this resolver" : "macOS does not list this resolver"))
        }

        do {
            let ms = try await ResolverProbe().measure(desired.endpoint)
            rows.append(.init(title: "Resolver answers", detail: String(format: "Direct query answered in %.0f ms", ms), status: .ok))
        } catch {
            rows.append(.init(title: "Resolver answers", detail: error.localizedDescription, status: .fail, report: "The direct query failed (the error text is not included)"))
        }

        if let o = await platform.dnsOverride() {
            let ours = Set((try? DNSValidator.validate(desired.endpoint))?.addresses ?? [])
            let same = !Set(o.servers.compactMap(DNSValidator.canonicalAddress)).isDisjoint(with: ours)
            rows.append(.init(
                title: "VPN",
                detail: same ? "A VPN (\(o.interface)) is connected and uses this resolver."
                    : "A VPN (\(o.interface)) is connected and answers DNS with its own servers (\(o.servers.prefix(2).joined(separator: ", "))). This resolver is not used until the VPN is disconnected or its custom DNS is turned off.",
                status: same ? .ok : .warn,
                report: same ? "A VPN is connected and uses this resolver." : "A VPN is connected and answers DNS with its own servers. This resolver is not used until the VPN is disconnected or its custom DNS is turned off."))
        }
        rows.append(.init(
            title: "System-wide use",
            detail: "Not provable here. Apps with their own DNS, VPNs and scoped resolvers can bypass the system setting.",
            status: .info))
        if desired.endpoint.transport.isEncrypted {
            rows.append(.init(title: "Encrypted transport", detail: "The direct query used \(desired.endpoint.transport.shortName), but macOS’s own traffic can’t be inspected from inside the app.", status: .info))
        }
        verification = rows
        verificationRunAt = Date()
        path = await PathProbe.current()
        services = SystemConfigurationReader.services()
    }

    // MARK: Profiles

    func saveCustom(_ profile: DNSProfile) throws {
        let valid = try DNSValidator.validate(profile)
        if let i = customProfiles.firstIndex(where: { $0.id == valid.id }) { customProfiles[i] = valid } else { customProfiles.append(valid) }
        profileStore.save(customProfiles)
        Task { await routeEditor.profileChanged(valid.id) }      // a rename follows; changed resolver settings are verified first
    }

    func deleteCustom(_ id: String) {
        customProfiles.removeAll { $0.id == id }
        profileStore.save(customProfiles)
        Task { await routeEditor.profileDeleted(id) }           // its domains are refused, never sent to another resolver
        if selection.customProfileID == id { selection.customProfileID = nil }
    }

    func duplicate(_ p: DNSProfile) {
        var c = p
        c.id = UUID().uuidString
        c.name = p.name + " copy"
        customProfiles.append(c)
        profileStore.save(customProfiles)
    }

    func exportData() throws -> Data { try ProfileArchive.export(customProfiles) }

    func importData(_ data: Data) throws -> Int {
        let imported = try ProfileArchive.importProfiles(from: data)
        guard customProfiles.count + imported.count <= ProfileArchive.maxProfiles else { throw ProfileArchiveError.tooManyProfiles }
        customProfiles.append(contentsOf: imported)
        profileStore.save(customProfiles)
        return imported.count
    }
}

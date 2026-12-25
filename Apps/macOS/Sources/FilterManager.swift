import AppKit
import DNSCore
import DNSFilterCore
import DNSProxyCore
import Foundation
import Observation
import Persistence
import PlatformMacOS

/// Owns the local-filtering preferences, downloads and compiles the lists, and hands the result to the DNS proxy.
/// Downloads and compilation run off the main actor; a failed or invalid list never replaces a good one.
@MainActor @Observable
final class FilterManager {
    /// `record`: what is known about the list's saved copy and its updates (Phase 2), when anything is.
    struct SourceStatus: Equatable {
        var rules = 0; var fetched: Date?; var error: String?; var record: ListRecord?
        /// Batch D: SHA-256 (hex) of the saved copy the last build compiled (nil: none was read), and whether a saved copy could be read.
        var digest: String?; var readable = true
    }

    var settings: FilterSettings {
        didSet { guard settings != oldValue else { return }; store.save(settings); if !quietly { settingsChanged(old: oldValue) } }
    }
    /// Set only while the Build 66 copy of the exceptions is written: saved, never published (the exceptions travel in the routes).
    @ObservationIgnored private var quietly = false
    /// Batch B: keeps `temporaryExceptions` (the copy an earlier version reads after a rollback) in step with the exceptions.
    func mirrorLegacyExceptions(_ list: [TemporaryException]) {
        guard settings.temporaryExceptions != list else { return }
        quietly = true; defer { quietly = false }
        settings.temporaryExceptions = list
    }
    var sources: [String: SourceStatus] = [:]
    var isUpdating = false
    var message: String?
    var builtAt: Date?
    /// Rules in the filter that was last BUILT. It becomes protection only when the extension holds it: see `activeRules`.
    var ruleCount: Int { attribution.candidateRules }
    /// Which built filter is acknowledged by the extension (D36-03): a new candidate stays pending until its own publication is.
    private(set) var attribution = FilterAttribution()
    /// Rules the extension itself reports it is filtering with (nil: not reported, e.g. the proxy is not the active engine).
    private(set) var activeRules: Int?
    /// The policy version the extension reports holding, and the version of the last full filter it acknowledged from this app.
    private(set) var activeVersion: UInt64?
    /// True only when the extension reports a policy at least as new as the filter that was built here; equal rule counts prove nothing.
    var activeMatchesBuilt: Bool { attribution.inSync(extensionVersion: activeVersion) }
    func extensionReported(rules: Int?, filtering: Bool, version: UInt64?) {
        // Phase 7 Batch 7B: stored only when different, so an unchanged report does not redraw what reads them.
        let r = filtering ? rules : nil
        if activeRules != r { activeRules = r }
        if activeVersion != version { activeVersion = version }
    }
    var unsupportedLines = 0
    var stats: DNSProxyStats?
    /// Why the statistics are unavailable while local filtering is on; nil when they are fine.
    var statsIssue: String?

    private let store: FilterSettingsStore
    private let client = ProxyControlClient()
    private let simulated: Bool
    private let directory: URL
    private var syncTask: Task<Void, Never>?
    /// Starts a new generation with every settings change; a build or retry from an older one is never published.
    private let publishGuard = PublishGuard()
    /// Every publication to the extension goes through here: versions never go backwards, a superseded one is dropped.
    private var publisher: PolicyPublisher!
    /// Set by AppModel: the policy version the extension reports it holds (a light status call), nil when it cannot be reached.
    var extensionPolicyVersion: @Sendable () async -> UInt64? = { nil }
    /// Set by AppModel: the policy version, the number of filter rules and the digest of the filter blob the extension reports holding,
    /// from one status report.
    var extensionPolicyHeld: @Sendable () async -> (version: UInt64?, rules: Int, digest: String?)? = { nil }
    /// What the filter now protecting the owner was built from (persisted next to the lists).
    private var lastGood = LastGoodFilter()
    /// R4: the full policy the extension last acknowledged from this app, with the fingerprint it was compiled from (persisted).
    private var appliedPolicy: AppliedPolicyRecord?
    /// Unacknowledged list/rule edits survive later settings-only edits (a toggle must not discard them).
    private var intent = ListIntent()
    /// Batch D: which saved copy of each list the last acknowledged full policy holds (display only; persisted).
    private var appliedLists: AppliedListCopies?
    /// Phase 2: per-list validators, content identity and update health (persisted next to the lists).
    private(set) var records: [String: ListRecord] = [:]
    /// Lists being downloaded right now (for the per-list refresh buttons).
    private(set) var refreshing: Set<String> = []
    /// Batch C: for each list in use, how many of its entries no other list in use covers. Measured only on request, from the saved
    /// lists; dropped when the lists in use or a saved copy change.
    private(set) var overlap: [String: ListOverlap.Count] = [:]
    private(set) var measuringOverlap = false
    /// Why the last comparison shows nothing, when it does not.
    private(set) var overlapMessage: String?
    private var overlapGeneration = 0
    private var overlapIDs: Set<String> = []
    /// The counts in `overlap` describe exactly the lists in use now.
    var overlapCurrent: Bool { !overlap.isEmpty && Set(settings.activeSources.map(\.id)) == overlapIDs }
    /// Set by AppModel: true while the DNS proxy engine is the active engine.
    var proxyActive: () -> Bool = { false }
    /// Phase 4: the domain routes in force, published inside the same versioned settings as everything else (one version, one
    /// acknowledgement, one durable write in the extension). nil only where routes are not known (it then keeps the ones it holds).
    var routing: () -> RoutingPolicy? = { nil }
    /// Batch B: the exceptions the app holds (published or not yet), for the tester's preview when the DNS proxy is not asked.
    var previewExceptions: () -> [DomainException]? = { nil }
    /// The settings as they are published: the filter settings plus the domain routes.
    private var publishedRuntime: FilterSettings.Runtime { settings.runtime.publishing(routing: routing(), now: Date()) }
    /// Set by AppModel: the encrypted resolver lists are downloaded through (nil: none, so nothing is downloaded).
    var listResolver: () -> DNSProxyConfiguration? = { nil }
    /// Set by AppModel: may a download that began with this resolver go on? Asked before every request and redirect and while data arrives.
    var downloadMayContinue: @MainActor (DNSProxyConfiguration) -> Bool = { _ in false }

    init(defaults: UserDefaults, simulated: Bool) {
        store = FilterSettingsStore(defaults: defaults)
        var loaded = store.load()
        loaded.temporaryExceptions.removeAll { $0.until <= Date() }       // expired ones are dropped here, not by a timer
        settings = loaded
        self.simulated = simulated
        let base = simulated ? FileManager.default.temporaryDirectory.appendingPathComponent("dnsresolver-sim", isDirectory: true)
                             : FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("DNS Resolver", isDirectory: true)
        directory = base.appendingPathComponent("lists", isDirectory: true)
        // Owner-only (0700 folders, 0600 files). Files an older build left readable are tightened once; a marker then makes
        // every later launch one lstat. A symbolic link the user made is used as it is and never followed for a permission change.
        try? PrivateFiles.prepareUserDirectory(base)
        try? PrivateFiles.prepareUserDirectory(directory)
        let tightened = PrivateFiles.secureOnce(base)
        if tightened.ran, tightened.changed + tightened.failed > 0 {
            _ = DiagnosticLog.shared.log(.info, "storage", "Made \(tightened.changed) saved files private to this account; \(tightened.failed) could not be changed.")
        }
        lastGood = LastGoodFilter.load(from: directory)
        appliedPolicy = AppliedPolicyRecord.load(from: directory)
        appliedLists = AppliedListCopies.load(from: directory)
        records = ListStateFile.load(from: directory)
        let client = self.client
        publisher = PolicyPublisher(directory: directory, publishGuard: publishGuard,
                                    extensionVersion: { [weak self] in await self?.extensionPolicyVersion() },
                                    send: { f, rt, v in await client.apply(policy: f, runtime: rt, version: v) })
        for s in settings.activeSources { var st = Self.cachedStatus(s.id, in: directory); st.record = records[s.id]; st.error = Self.recordError(records[s.id], url: s.url); sources[s.id] = st }
        // Lists already on disk count as downloaded: show when they were fetched until the first rebuild reports a rule count.
        builtAt = sources.values.compactMap(\.fetched).max()
        validateRules()
    }

    // MARK: Preferences

    private func settingsChanged(old: FilterSettings) {
        // The refresh interval is the app's own setting: it changes when the next update runs, never the policy.
        if settings.differsOnlyInAppSettings(from: old) { planUpdates(); return }
        let listsChanged = old.catalogLists != settings.catalogLists || old.customLists != settings.customLists
            || old.disabledCustomLists != settings.disabledCustomLists || old.userRules != settings.userRules
            || old.segmentInputs != settings.segmentInputs     // Batch E: a group's rules, or which lists follow a schedule
        if listsChanged { intent.listsEdited() }
        let groupRulesChanged = old.ruleGroups.map(\.rules) != settings.ruleGroups.map(\.rules)
        if old.userRules != settings.userRules || groupRulesChanged { validateRules() }
        // Filtering switched on or off: the automatic updates start or stop with it (a list change re-plans after its rebuild).
        if old.enabled != settings.enabled || old.refreshInterval != settings.refreshInterval { planUpdates() }
        syncTask?.cancel()
        publishGuard.invalidate()          // anything built from the old settings is stale from this moment
        retryTask?.cancel()
        // Typing in "Your rules" or in a rule group waits for a pause; when a group is switched on or off, or a schedule changes,
        // only the settings go out (the groups are compiled whatever their state).
        let typingOnly = (old.userRules != settings.userRules || groupRulesChanged) && old.catalogLists == settings.catalogLists
            && old.customLists == settings.customLists && old.disabledCustomLists == settings.disabledCustomLists
            && old.listSchedules == settings.listSchedules
        syncTask = Task { [weak self] in
            // Coalesce rapid toggles; wait for a pause in typing before re-compiling every list for a rule edit.
            try? await Task.sleep(for: .milliseconds(typingOnly ? 1500 : 600))
            guard let self, !Task.isCancelled else { return }
            switch self.intent.nextAction {
            case .rebuild: await self.rebuild(download: self.missingLists)
            case .pushSettingsOnly: await self.pushRuntime()
            }
        }
    }

    /// Enabled lists with no cached copy: they are fetched (only while protected), never silently skipped.
    private var missingLists: Set<String> {
        Set(settings.activeSources.filter { !FileManager.default.fileExists(atPath: directory.appendingPathComponent("\($0.id).txt").path) }.map(\.id))
    }

    /// Publishes the settings (with the domain routes). Returns nil when the extension acknowledged them or a newer publication
    /// replaced this one, otherwise why they were not acknowledged (P4-L01: nothing is sent while the DNS proxy is not in use, and that
    /// is not an acknowledgement either).
    @discardableResult
    func pushRuntime() async -> String? {
        guard !simulated, proxyActive() else { return "the DNS proxy is not running, so the settings were not sent" }
        let ticket = publishGuard.ticket(), runtime = publishedRuntime
        switch await publisher.publish(filter: nil, runtime: runtime, ticket: ticket) {
        case .failed(let e) where e == PolicyPublisher.fullPolicyRequiredReply:
            // A45-03: the extension's saved copy of its filter is damaged, so it cannot keep it under new settings; it changed
            // nothing. The whole policy goes out instead (the reuse record no longer vouches for what it holds).
            forgetAppliedPolicy()
            let before = publisher.lastApplied
            await rebuild(download: [])
            return publisher.lastApplied != before ? nil : (message ?? "The DNS proxy did not accept the settings.")
        case .failed(let e): message = e; return e
        case .applied: noteRuntimeApplied(runtime); return nil
        case .superseded: return nil
        }
    }

    /// The extension acknowledged these settings; the applied-policy record (if any) now describes them.
    private func noteRuntimeApplied(_ runtime: FilterSettings.Runtime) {
        guard var r = appliedPolicy, r.runtime != runtime else { return }
        r.runtime = runtime; appliedPolicy = r
        try? r.save(to: directory)
    }

    /// The extension acknowledged a full publication of `result`: record what it holds, so an unchanged policy is not sent again.
    /// `digest`: `PolicyFingerprint.blobDigest` of the exact blob that publication carried (A45-03).
    private func noteFilterApplied(_ result: BuildResult, runtime: FilterSettings.Runtime, digest: String) {
        guard let fp = result.fingerprint else { appliedPolicy = nil; AppliedPolicyRecord.clear(in: directory); return }
        let r = AppliedPolicyRecord(fingerprint: fp, filterVersion: publisher.lastApplied, rules: result.filter.totalRuleCount,
                                    rulesPerList: result.status.compactMapValues { $0.rules > 0 ? $0.rules : nil }, unsupported: result.unsupported, runtime: runtime,
                                    filterDigest: digest)
        appliedPolicy = r
        try? r.save(to: directory)
        let copies = AppliedListCopies(digests: result.status.compactMapValues(\.digest), version: publisher.lastApplied, at: Date())
        appliedLists = copies
        try? copies.save(to: directory)
    }

    /// Called right before a full filter publication: if it is applied but the acknowledgement is lost, no older record may survive.
    private func forgetAppliedPolicy() {
        appliedPolicy = nil
        AppliedPolicyRecord.clear(in: directory)
    }

    /// Called when the proxy engine becomes active, so the extension has the current rules and settings.
    func engineActivated() async {
        guard !simulated else { return }
        await rebuild(download: settings.enabled ? automaticScope(now: Date()) : [])
    }

    // MARK: Lists

    /// Checks every enabled list (a conditional request: an unchanged list costs a 304), compiles only when the rules changed, and
    /// pushes to the extension only what it does not already hold.
    func updateNow() async { await rebuild(download: Set(settings.activeSources.map(\.id))) }

    /// Checks one list now (the other lists keep their saved copies).
    func updateList(_ id: String) async {
        guard settings.activeSources.contains(where: { $0.id == id }) else { return }
        await rebuild(download: [id])
    }

    /// The lists an automatic round downloads now: the remote lists that are due (with the interval off, only lists never
    /// downloaded), plus local-file lists whenever a round runs (they cost no network).
    private func automaticScope(now: Date) -> Set<String> {
        let active = settings.activeSources
        var ids: Set<String>
        if let interval = settings.refreshInterval.seconds { ids = Set(ListSchedule.dueLists(active, records: planningRecords(active), interval: interval, now: now)) }
        else { ids = missingLists }
        if !ids.isEmpty { ids.formUnion(active.filter { !ListSchedule.isRemote($0) }.map(\.id)) }
        return ids
    }

    // MARK: Automatic updates (Phase 2): one timer for all lists, set to the earliest due time

    private var automaticStarted = false
    private var scheduler: Task<Void, Never>?
    private var lastAutomaticRound: Date?
    private var observers: [NSObjectProtocol] = []
    /// When the next automatic round is planned (nil: none planned).
    private(set) var nextAutomaticUpdate: Date?
    /// A round never follows the previous automatic round sooner than this, so lists that stay due (no resolver yet, a switch in
    /// progress) cannot cause a tight loop.
    static let minimumRoundSpacing: TimeInterval = 15 * 60

    /// Runs while the app runs (with or without its window): lists are updated only by the app, never by the system extension, so
    /// nothing is downloaded while the app is quit; the extension keeps enforcing the last policy it acknowledged.
    func startAutomaticUpdates() {
        guard !automaticStarted, !simulated else { return }
        automaticStarted = true
        // A sleeping Mac or a changed clock makes any planned wait wrong: the plan is made again from the saved dates.
        observers.append(NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.planUpdates() }
        })
        observers.append(NotificationCenter.default.addObserver(forName: .NSSystemClockDidChange, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.planUpdates() }
        })
        planUpdates()
    }

    /// Plans the single next automatic round from the lists' saved dates. Called after every rebuild, on wake, on a clock change and
    /// when the interval changes. Nothing is planned while filtering is off, the interval is off, or no list is remote.
    func planUpdates() {
        scheduler?.cancel(); scheduler = nil; nextAutomaticUpdate = nil
        guard automaticStarted, !simulated, settings.enabled, let interval = settings.refreshInterval.seconds,
              let due = ListSchedule.nextDue(settings.activeSources, records: planningRecords(settings.activeSources), interval: interval, now: Date()) else { return }
        let now = Date()
        var at = max(due, now.addingTimeInterval(60))
        if let last = lastAutomaticRound { at = max(at, last.addingTimeInterval(Self.minimumRoundSpacing)) }
        nextAutomaticUpdate = at
        let wait = at.timeIntervalSince(now)
        scheduler = Task { [weak self] in
            try? await Task.sleep(for: .seconds(wait))
            guard !Task.isCancelled else { return }
            // The round runs on its own task: re-planning (which cancels this sleeper) never cancels a download in progress.
            Task { @MainActor [weak self] in await self?.automaticRound() }
        }
    }

    private func planningRecords(_ active: [FilterListSource]) -> [String: ListRecord] {
        let dir = directory
        return ListSchedule.planningRecords(active, records: records) { Self.cachedStatus($0, in: dir).fetched }
    }

    private func automaticRound() async {
        // No encrypted resolver to download through (the proxy is not the engine): nothing is planned until the engine starts,
        // which updates due lists itself.
        guard settings.enabled, listResolver() != nil else { nextAutomaticUpdate = nil; return }
        let ids = automaticScope(now: Date())
        guard !ids.isEmpty else { planUpdates(); return }
        lastAutomaticRound = Date()
        await rebuild(download: ids)
    }

    private var rebuildQueued = false
    private var queuedDownload: Set<String> = []
    private var retryTask: Task<Void, Never>?

    /// `download`: the ids of the enabled lists to check now; the others keep their saved copies.
    private func rebuild(download: Set<String>) async {
        // A change that arrives mid-rebuild is remembered and applied right after, never dropped.
        guard !isUpdating else { rebuildQueued = true; queuedDownload.formUnion(download); return }
        isUpdating = true; message = nil
        retryTask?.cancel()          // a queued retry carries older settings than this rebuild
        defer {
            isUpdating = false; refreshing = []
            if rebuildQueued {
                let again = queuedDownload
                rebuildQueued = false; queuedDownload = []
                Task { await self.rebuild(download: again) }
            } else { planUpdates() }
        }
        let active = settings.activeSources, rules = settings.userRules, segments = settings.segmentInputs, dir = directory
        let ticket = publishGuard.ticket(), runtime = publishedRuntime, known = lastGood, revision = intent.snapshot
        let wanted = download.intersection(active.map(\.id))
        refreshing = wanted
        let config = wanted.isEmpty ? nil : listResolver()
        let net = ListFetcher.mayDownload(requested: !wanted.isEmpty, resolverAvailable: config != nil, simulated: simulated)
        let may = downloadMayContinue
        let permit: ListFetcher.Permit = { guard let config else { return false }; return await MainActor.run { may(config) } }
        // Downloads use exactly the selected resolver and protocol: no configured fallback, no other protocol, no system DNS. If it
        // fails, the download fails and the last-good lists stay (redirects, retries and every address use this same upstream).
        let upstream = net ? config.map { UpstreamFactory.makeSingle($0) } : nil
        let transport: EncryptedHTTPSTransport? = upstream.map { EncryptedHTTPSTransport(upstream: $0) }
        // R4: what the extension provably holds now (nil when it cannot be asked), so an unchanged policy is neither compiled nor sent.
        let held = (!simulated && proxyActive()) ? await extensionPolicyHeld() : nil
        let reuse: ReuseCheck? = held.map { ReuseCheck(record: appliedPolicy, extensionVersion: $0.version, extensionRules: $0.rules, extensionDigest: $0.digest,
                                                        lastIssued: publisher.lastIssued) }
        let saved = records
        let result = await Task.detached(priority: .utility) { await Self.build(active, userRules: rules, segments: segments, directory: dir, download: wanted, network: transport.map { ($0, permit) }, records: saved, lastGood: known, reuse: reuse) }.value
        await upstream?.close()
        // A list removed while it was being downloaded: its download may have saved a copy (or a held one) after `removeList`
        // deleted them. Those files are removed again, so a removed list leaves nothing behind.
        let existing = Set(FilterCatalog.all.map(\.id) + settings.customLists.map(\.id))
        for id in wanted where !existing.contains(id) { ListRefresher.removeFiles(id, in: dir) }
        // A record added while this ran (a list confirmed after an import check) is kept: the build started from an older snapshot.
        var updated = result.records
        for (id, r) in records where saved[id] == nil && updated[id] == nil { updated[id] = r }
        if updated != records { records = Self.pruned(updated, keeping: settings); try? ListStateFile.save(records, to: directory) }
        let before = sources
        sources = result.status
        if !overlap.isEmpty || measuringOverlap {
            let changed = (!measuringOverlap && Set(active.map(\.id)) != overlapIDs)
                || active.contains { s in ListSchedule.isRemote(s) ? saved[s.id]?.fileDigest != records[s.id]?.fileDigest : before[s.id]?.fetched != result.status[s.id]?.fetched }
            if changed { overlap = [:]; overlapGeneration += 1 }
        }
        unsupportedLines = result.unsupported
        let candidate = attribution.built(rules: result.reused?.rules ?? result.filter.totalRuleCount)
        var outcome = "Not sent: the DNS proxy is not filtering."
        defer { logRebuild(result, outcome: outcome) }
        builtAt = result.status.values.compactMap(\.fetched).max() ?? result.filter.createdAt
        guard !simulated, proxyActive() else { return }
        // The settings changed while this was building: it describes the old ones and must not be published (a rebuild is queued).
        guard publishGuard.isCurrent(ticket) else { outcome = "Not sent: newer settings replaced it."; return }
        if let held = result.reused {
            outcome = "The DNS proxy already holds this filter; nothing was compiled or sent."
            // The extension already holds exactly this filter: nothing was compiled and no filter is sent. Settings that differ from
            // the ones it acknowledged still go out on their own; settings that only leave the routes to the extension do not
            // (Phase 7 Batch 7D: no identical publication at launch, before routes are reconciled).
            if held.settingsDiffer(from: runtime) {
                switch await publisher.publish(filter: nil, runtime: runtime, ticket: ticket) {
                case .superseded: outcome = "Not sent: newer settings replaced it."; return
                case .failed(let e) where e == PolicyPublisher.fullPolicyRequiredReply:
                    // A45-03: nothing changed in the extension; publish the whole policy right after this rebuild ends.
                    outcome = "The DNS proxy could not keep its saved filter; the whole filter is sent next."
                    forgetAppliedPolicy(); rebuildQueued = true; return
                case .failed(let e): message = e; outcome = "Settings not applied: \(e)"; return
                case .applied: noteRuntimeApplied(runtime)
                }
            }
            intent.acknowledged(revision)
            attribution.acknowledged(token: candidate, fullVersion: held.filterVersion)
            retryTask?.cancel()
            let failed = result.status.values.filter { $0.error != nil }.count
            if failed > 0 { message = "\(failed) list\(failed == 1 ? "" : "s") could not be updated; the last good copy is still in use." }
            return
        }
        // A filter built without a damaged list, or past the size bound, is never given to the proxy: the working one stays in force.
        guard result.complete else {
            outcome = result.overLimit ? "Not sent: the lists exceed the rule limit; the filter in use was kept."
                                       : "Not sent: \(result.damaged.count) saved list(s) could not be read; the filter in use was kept."
            message = result.overLimit ? "These lists together are larger than the limit (\(FilterAssembler.maxTotalRules) rules); the current protection was left unchanged. Turn some lists off."
                                       : "\(result.damaged.count) saved list\(result.damaged.count == 1 ? "" : "s") could not be read; the current protection was left unchanged. Use Update now to download again."
            _ = await publisher.publish(filter: nil, runtime: runtime, ticket: ticket)      // the settings still go out; the filter does not
            return
        }
        // The filter and the settings travel as one versioned bundle: the extension applies both or neither, and an older one never
        // replaces a newer one. A failed push is retried with a growing delay.
        let (blob, digest) = await Self.encoded(result.filter)
        forgetAppliedPolicy()
        switch await publisher.publish(filter: blob, runtime: runtime, ticket: ticket) {
        case .superseded: outcome = "Not sent: newer settings replaced it."; return   // newer settings are already on their way
        case .failed(let e): message = e; outcome = "Not applied, will retry: \(e)"; scheduleRetry(); return
        case .applied: outcome = "Applied by the DNS proxy (\(blob.count) bytes)."
        }
        intent.acknowledged(revision)
        attribution.acknowledged(token: candidate, fullVersion: publisher.lastApplied)
        recordLastGood(result)
        noteFilterApplied(result, runtime: runtime, digest: digest)
        retryTask?.cancel()
        let failed = result.status.values.filter { $0.error != nil }.count
        if failed > 0 { message = "\(failed) list\(failed == 1 ? "" : "s") could not be updated; the last good copy is still in use." }
    }

    /// One line per rebuild for Diagnostics. Counts only: no list address, and no name of a list or rule group the user typed.
    private func logRebuild(_ result: BuildResult, outcome: String) {
        let st = Array(result.status.values)
        let failed = st.filter { $0.error != nil }.count, unreadable = st.filter { !$0.readable }.count
        let rules = result.reused?.rules ?? result.filter.totalRuleCount
        let text = "Filter rebuild: \(st.count) list(s), \(failed) not updated, \(unreadable) unreadable; \(rules) rules; "
            + "\(settings.ruleGroups.count) rule group(s), \(settings.schedules.count) schedule(s). \(outcome)"
        let bad = failed + unreadable > 0 || !result.complete || outcome.hasPrefix("Settings not applied") || outcome.hasPrefix("Not applied")
        _ = DiagnosticLog.shared.log(bad ? .warning : .info, "filtering", text)
    }

    /// Remembers which lists the published filter contains, so a later build in which one has vanished is recognised as damage.
    private func recordLastGood(_ r: BuildResult) {
        lastGood = LastGoodFilter(rulesPerList: r.status.compactMapValues { $0.rules > 0 ? $0.rules : nil })
        try? lastGood.save(to: directory)
    }

    private func scheduleRetry(attempt: Int = 0) {
        retryTask?.cancel()
        guard attempt < 4 else { return }
        let ticket = publishGuard.ticket(), candidate = attribution.currentToken
        retryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(5 * Int(pow(3.0, Double(attempt)))))   // 5 s, 15 s, 45 s, 135 s
            guard let self, !Task.isCancelled, self.proxyActive(), self.publishGuard.isCurrent(ticket) else { return }
            let runtime = self.publishedRuntime, revision = self.intent.snapshot
            let r = await Self.build(self.settings.activeSources, userRules: self.settings.userRules, segments: self.settings.segmentInputs, directory: self.directory, download: [], records: self.records, lastGood: self.lastGood)
            // The settings changed, a newer rebuild started, or the build is not safe to publish: it must not overwrite the newer filter.
            guard !Task.isCancelled, r.complete, !self.isUpdating, self.publishGuard.isCurrent(ticket) else { return }
            let (blob, digest) = await Self.encoded(r.filter)
            guard !Task.isCancelled, !self.isUpdating, self.publishGuard.isCurrent(ticket) else { return }
            self.forgetAppliedPolicy()
            switch await self.publisher.publish(filter: blob, runtime: runtime, ticket: ticket) {
            case .superseded: break
            case .failed: self.scheduleRetry(attempt: attempt + 1)
            case .applied:
                self.intent.acknowledged(revision); self.attribution.acknowledged(token: candidate, fullVersion: self.publisher.lastApplied)
                self.recordLastGood(r); self.noteFilterApplied(r, runtime: runtime, digest: digest); self.message = nil
            }
        }
    }

    /// `fingerprint`: what the compiled filter was built from (nil when it cannot be vouched for). `reused`: set instead of a compiled
    /// filter when the extension already holds exactly this policy (R4), in which case `filter` is empty and nothing was compiled.
    struct BuildResult: Sendable {
        var filter: CompiledFilter; var status: [String: SourceStatus]; var unsupported: Int; var complete = true; var damaged: [String] = []; var overLimit = false
        var records: [String: ListRecord] = [:]
        var fingerprint: String? = nil
        var reused: AppliedPolicyRecord? = nil
    }
    /// What the extension provably holds, captured on the main actor before a build.
    struct ReuseCheck: Sendable { var record: AppliedPolicyRecord?; var extensionVersion: UInt64?; var extensionRules: Int?; var extensionDigest: String?; var lastIssued: UInt64 }

    /// The blob for a full publication and its digest, computed off the main actor (a large filter takes long enough to stall the UI).
    nonisolated static func encoded(_ filter: CompiledFilter) async -> (Data, String) {
        await Task.detached(priority: .userInitiated) { let b = FilterBlob.encode(filter); return (b, PolicyFingerprint.blobDigest(b)) }.value
    }

    /// Lists downloaded at once. Two (Phase 2, batch A); raised only if Release measurements justify it.
    nonisolated static let downloadWidth = 2
    /// The longest a round of downloads may take, retries included.
    nonisolated static let downloadDeadline: Duration = .seconds(15 * 60)

    nonisolated static func build(_ active: [FilterListSource], userRules: String, segments: [FilterAssembler.SegmentInput] = [], directory: URL, download: Set<String>, network: (transport: any ListTransport, permit: ListFetcher.Permit)? = nil,
                                  records: [String: ListRecord] = [:], lastGood: LastGoodFilter = LastGoodFilter(), reuse: ReuseCheck? = nil) async -> BuildResult {
        var status: [String: SourceStatus] = [:]
        var inputs: [FilterAssembler.Input] = []
        var budget = ListBudget(), budgetExceeded = false
        var records = records
        func onDisk(_ id: String) -> Int { (try? FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent("\(id).txt").path)[.size] as? Int) ?? 0 }
        // Downloads first (each replaces its saved copy only when its rules changed), then the decision, then reading and compiling.
        var fetchErrors: [String: String] = [:]
        var jobs: [(FilterListSource, Int)] = []
        for s in active where download.contains(s.id) {
            // Remote lists are fetched only when the encrypted proxy is serving; a local file needs no network.
            guard !ListSchedule.isRemote(s) || network != nil else { fetchErrors[s.id] = ListFetchError.notProtected.localizedDescription; continue }
            // A download may use only what the other enabled lists leave of the aggregate bound (checked again when read below).
            let others = active.filter { $0.id != s.id }.reduce(0) { $0 + onDisk($1.id) }
            jobs.append((s, ListBudget.downloadLimit(othersOnDisk: others)))
        }
        if !jobs.isEmpty {
            let snapshot = records, deadline = ContinuousClock.now + downloadDeadline
            let always: ListFetcher.Permit = { true }           // local files only: no network permission involved
            let transport = network?.transport, permit = network?.permit ?? always
            await withTaskGroup(of: (String, ListRecord).self) { g in
                var pending = jobs[...]
                func start(_ job: (FilterListSource, Int)) {
                    g.addTask {
                        let r = await ListRefresher.refresh(job.0, in: directory, record: snapshot[job.0.id], limit: job.1, transport: transport, permit: permit, deadline: deadline)
                        return (job.0.id, r.record)
                    }
                }
                for _ in 0..<min(downloadWidth, pending.count) { start(pending.removeFirst()) }
                for await (id, r) in g {
                    records[id] = r
                    if let next = pending.popFirst() { start(next) }
                }
            }
        }
        // R4: the saved lists, the user's rules and the compiler are what the extension already holds: no read, no compile, no send.
        let savedNow = reuse?.record == nil ? nil : PolicyFingerprint.ofSavedListsWithDigests(active, userRules: userRules, segments: segments, directory: directory)
        if let reuse, let held = reuse.record,
           held.stillApplied(fingerprint: savedNow?.fingerprint,
                             extensionVersion: reuse.extensionVersion, extensionRules: reuse.extensionRules, extensionDigest: reuse.extensionDigest,
                             lastIssued: reuse.lastIssued) {
            for s in active {
                var st = cachedStatus(s.id, in: directory)
                st.record = records[s.id]
                st.error = fetchErrors[s.id] ?? recordError(records[s.id], url: s.url); st.rules = held.rulesPerList[s.id] ?? 0
                // The saved copies are exactly what the extension holds (that is what reuse proved).
                st.digest = savedNow?.digests[s.id].map(hex)
                status[s.id] = st
            }
            return BuildResult(filter: .empty, status: status, unsupported: held.unsupported, records: records, fingerprint: held.fingerprint, reused: held)
        }
        var basis = PolicyFingerprint.Builder(userRules: userRules)
        for s in active {
            var st = cachedStatus(s.id, in: directory)
            st.record = records[s.id]
            st.error = fetchErrors[s.id] ?? recordError(records[s.id], url: s.url)
            let file = directory.appendingPathComponent("\(s.id).txt")
            let exists = FileManager.default.fileExists(atPath: file.path)
            // What is read is bounded by what is left of the aggregate, counted on the bytes actually read: a file that grew since it was
            // listed, or that is larger than the budget, is never held in memory beyond that bound.
            var fits = true, size = 0
            var text: String?
            if exists {
                switch BoundedFile.readOutcome(file, limit: min(ListFetcher.sizeLimit, budget.remaining)) {
                case .data(let d): size = d.count; fits = budget.admit(d.count); text = fits ? decodeList(d) : nil
                    let dg = PolicyFingerprint.digest(d)
                    basis.add(source: s, contentDigest: dg)          // exactly the bytes compiled
                    if text != nil { st.digest = hex(dg) }
                    if fits, text == nil { st.readable = false }
                case .tooLarge: fits = false
                case .unreadable: st.readable = false
                }
            }
            if !exists { basis.add(source: s, contentDigest: nil) }
            if !fits { budgetExceeded = true }
            if !fits { st.error = "Too large together with the other lists." }
            else if text == nil, st.error == nil { st.error = exists ? "The saved copy could not be read." : (lastGood.rulesPerList[s.id] != nil ? "The saved copy is missing; the working protection was kept." : nil) }
            st.fetched = cachedStatus(s.id, in: directory).fetched
            status[s.id] = st
            inputs.append(.init(source: s, text: text, cacheFileExists: exists, lastGoodRules: lastGood.rulesPerList[s.id] ?? 0, textBytes: size))
        }
        for seg in segments { basis.add(segment: seg) }         // after every list, as `ofSavedLists` adds them
        let r = FilterAssembler.assemble(inputs, userRules: userRules, segments: segments)
        for (id, n) in r.rulesPerList { status[id]?.rules = n }
        // A list that exists but could not be read has no digest: such a build is incomplete and is never recorded as applied.
        let complete = r.isComplete && !budgetExceeded
        return BuildResult(filter: r.filter, status: status, unsupported: r.unsupported, complete: complete, damaged: r.damaged,
                           overLimit: r.overLimit || budgetExceeded, records: records, fingerprint: complete ? basis.finalize() : nil)
    }

    nonisolated static func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    /// Batch D: the health line of a list for the Lists screen. `on`: the list is in use.
    func health(_ s: FilterListSource, on: Bool) -> ListHealth.Summary {
        let st = sources[s.id]
        // What the extension holds is known only while it filters and reports a policy version (refreshed with the statistics).
        var applied: String?? = nil
        if !simulated, proxyActive(), settings.enabled, let a = appliedLists { applied = a.held(s.id, extensionVersion: activeVersion) }
        return ListHealth.summarize(.init(on: on, rules: st?.rules ?? 0, savedAt: st?.fetched, readable: st?.readable ?? true,
                                          record: st?.record.flatMap { $0.url == s.url ? $0 : nil }, savedDigest: st?.digest,
                                          appliedDigest: applied,
                                          unique: overlapCurrent ? overlap[s.id]?.unique : nil))
    }

    /// The problem to show for a list from its last update, if the last update did not succeed.
    nonisolated static func recordError(_ r: ListRecord?, url: String) -> String? {
        guard let r, r.url == url else { return nil }
        switch r.outcome {
        case .failedUsingCopy: return (r.error ?? "The update failed.") + " The saved copy is still used."
        case .failedNoCopy: return r.error ?? "The update failed."
        case .held: return r.held.map { "Update held back: it has \($0.rules.formatted()) entries instead of \($0.previousRules.formatted())." }
        default: return nil
        }
    }

    /// Records of lists that still exist (built in or added); a removed list's record goes with it.
    nonisolated static func pruned(_ records: [String: ListRecord], keeping s: FilterSettings) -> [String: ListRecord] {
        let ids = Set(FilterCatalog.all.map(\.id) + s.customLists.map(\.id))
        return records.filter { ids.contains($0.key) }
    }

    /// UTF-8 (older cached copies may be Latin-1), without a byte-order mark.
    nonisolated static func decodeList(_ data: Data) -> String? { FilterTextDecoder.decode(data) }

    nonisolated static func cachedStatus(_ id: String, in dir: URL) -> SourceStatus {
        var st = SourceStatus()
        if let a = try? FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent("\(id).txt").path) { st.fetched = a[.modificationDate] as? Date }
        return st
    }

    // MARK: Statistics (on demand)

    func refreshStats() async {
        // Phase 7 Batch 7B: values are stored only when they differ, so unchanged statistics do not redraw the screen.
        guard !simulated, proxyActive() else { setStats(nil, issue: nil); extensionReported(rules: nil, filtering: false, version: nil); return }
        switch await client.statsResult() {
        case .success(let s): setStats(s, issue: nil)
        case .failure(let e): setStats(nil, issue: e.description); extensionReported(rules: nil, filtering: false, version: nil); return
        }
        // The same extension-confirmed snapshot the Overview uses, taken on the Filtering screen's own refresh: what is shown as active
        // is what the extension reports now, with its policy version, and is cleared when it cannot be reached.
        switch await client.statusReport() {
        case .success(let r): extensionReported(rules: r.filterRules, filtering: r.filteringEnabled, version: r.policyVersion)
        case .failure: extensionReported(rules: nil, filtering: false, version: nil)
        }
    }
    private func setStats(_ s: DNSProxyStats?, issue: String?) {
        if stats != s { stats = s }
        if statsIssue != issue { statsIssue = issue }
    }
    func resetStats() async { await client.resetStats(); await refreshStats() }

    // MARK: Rule checks, tester and exceptions (Phase 1)

    /// Problems and conflicts in the owner's own rules, recomputed off the main actor shortly after an edit.
    private(set) var ruleIssues: [RuleIssue] = []
    private var validateTask: Task<Void, Never>?
    /// Problems in each rule group's rules, by group id (Batch E). Groups without problems have no entry.
    private(set) var groupRuleIssues: [String: [RuleIssue]] = [:]

    func validateRules() {
        validateTask?.cancel()
        let text = settings.userRules, groups = settings.ruleGroups.map { ($0.id, $0.rules) }
        validateTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard !Task.isCancelled else { return }
            let (issues, byGroup) = await Task.detached(priority: .utility) { () -> ([RuleIssue], [String: [RuleIssue]]) in
                var m: [String: [RuleIssue]] = [:]
                for (id, t) in groups where !t.isEmpty { let i = RuleValidator.validate(t); if !i.isEmpty { m[id] = i } }
                return (RuleValidator.validate(text), m)
            }.value
            guard !Task.isCancelled, let self else { return }
            if self.ruleIssues != issues { self.ruleIssues = issues }
            if self.groupRuleIssues != byGroup { self.groupRuleIssues = byGroup }
        }
    }

    struct InspectionResult: Equatable {
        var inspection: RuleInspection
        /// Rule text -> where it comes from ("Your rules" or list names). A rule found nowhere has no entry.
        var sources: [String: [String]]
        /// False when the policy that answered cannot be tied to the current lists and rules (P2-A06): no source is named then.
        var sourcesKnown = true
    }
    private(set) var inspection: InspectionResult?
    private(set) var inspecting = false
    private(set) var inspectionError: String?

    /// Tests a name against the policy the DNS proxy holds now (or, when it is not running, a preview made from the owner's rules).
    /// On demand only: nothing is stored or logged.
    func inspect(name: String, qtype: UInt16, answers: [String]) async {
        let request = RuleInspectionRequest(name: name, qtype: qtype, answers: Array(answers.prefix(RuleInspectionRequest.maxAnswers)))
        inspecting = true; inspectionError = nil
        defer { inspecting = false }
        let result: RuleInspection
        if !simulated, proxyActive() {
            switch await client.inspect(request) {
            case .success(let r): result = r
            case .failure(let e): inspectionError = "The DNS proxy could not be asked: \(e.description)"; inspection = nil; return
            }
        } else {
            // The preview holds the owner's rules and rule groups (the groups that apply now, by the same clock the extension uses).
            let rules = settings.userRules, runtime = settings.runtime, groups = settings.segmentInputs.filter { $0.listIDs.isEmpty }
            let held = previewExceptions()
            result = await Task.detached(priority: .userInitiated) {
                let filter = FilterAssembler.assemble([], userRules: rules, segments: groups).filter
                let clock = SegmentClock(ids: filter.segments.map(\.id), activation: runtime.segmentActivation)
                // Batch B: the app's exceptions (as the DNS proxy uses them once published), else the settings' own list.
                let base = RuntimeExceptions(runtime)
                let exceptions = held.map { base.with(local: LocalExceptions(exceptions: $0)) } ?? base
                return RuleInspector.inspect(request, filter: filter, runtime: runtime, exceptions: exceptions, source: .preview,
                                             active: clock.active(at: Date()))
            }.value
        }
        let user = settings.userRules, active = settings.activeSources, dir = directory, segments = settings.segmentInputs
        let groups = settings.ruleGroups.map { (id: $0.id, name: $0.name, rules: $0.rules) }
        let held = appliedPolicy.map { (fingerprint: $0.fingerprint, digest: $0.filterDigest) }
        let (inspection, sources, known) = await Task.detached(priority: .userInitiated) { () -> (RuleInspection, [String: [String]], Bool) in
            // P2-A06: sources are named only from the inputs of the policy that answered, and only from its parts that applied.
            // For the DNS proxy's policy that is provable only when it holds the filter this app last saw it acknowledge and the
            // saved lists, rules and groups still compile to exactly that filter; otherwise (an update not applied yet, a failed
            // rebuild, edits on their way) no source is guessed. A preview is built from the current rules and groups themselves.
            let applied = Set(result.activeSegments ?? [])
            if result.source == .activePolicy {
                guard let held, let digest = result.policyDigest, digest == held.digest, result.activeSegments != nil || segments.isEmpty,
                      PolicyFingerprint.ofSavedLists(active, userRules: user, segments: segments, directory: dir) == held.fingerprint else {
                    return (result, [:], false)
                }
            }
            let groupTexts = groups.filter { applied.contains("group." + $0.id) }.map { ($0.name, $0.rules) }
            let scheduled = Set(segments.flatMap(\.listIDs))
            let lists = result.source == .activePolicy ? active.filter { !scheduled.contains($0.id) || applied.contains("list." + $0.id) } : []
            let listTexts = Self.savedListTexts(lists, directory: dir)
            // Rules the compiler left out because a broader rule covers them are listed again (batch C).
            let restoreFrom = [RuleSourceText(name: "Your rules", text: user, isList: false)] + groupTexts.map { RuleSourceText(name: $0.0, text: $0.1, isList: false) }
                + listTexts.map { RuleSourceText(name: $0.0, text: $0.1, isList: true) }
            let restored = RuleInspector.restoringCovered(result.matches, name: result.name, sources: restoreFrom)
            var r = result; r.matches = restored.matches
            let texts = Array(Set(([r.decidingRule] + result.matches.map { Optional($0) }).compactMap { $0?.rule }))
            return (r, Self.attribute(texts, userRules: user, groups: groupTexts, listTexts: listTexts).merging(restored.sources) { a, _ in a }, true)
        }.value
        self.inspection = InspectionResult(inspection: inspection, sources: sources, sourcesKnown: known)
    }

    /// Measures `overlap` for the lists in use now, in the background. A list change while it runs discards the result.
    func measureOverlap() {
        guard !measuringOverlap else { return }
        let active = settings.activeSources, dir = directory
        measuringOverlap = true; overlapMessage = nil
        overlapGeneration += 1
        let generation = overlapGeneration
        Task { [weak self] in
            let counts = await Task.detached(priority: .utility) { () -> [String: ListOverlap.Count] in
                return ListOverlap.measure(Self.savedListTextsByID(active, directory: dir).map { (id: $0.0.id, text: $0.1) })
            }.value
            guard let self else { return }
            self.measuringOverlap = false
            guard generation == self.overlapGeneration, Set(self.settings.activeSources.map(\.id)) == Set(active.map(\.id)) else { return }
            self.overlap = counts; self.overlapIDs = Set(active.map(\.id))
            self.overlapMessage = counts.count < 2 ? "Fewer than two of the lists in use have been downloaded, so there is nothing to compare yet." : nil
        }
    }

    /// The saved lists' texts, read within the same aggregate bound as a build (`ListBudget`): a list past what is left is skipped,
    /// so the rule tester, the import check and the overlap measure never hold more list text than a compile may.
    nonisolated static func savedListTexts(_ lists: [FilterListSource], directory: URL) -> [(String, String)] {
        savedListTextsByID(lists, directory: directory).map { (s, t) in (s.name, t) }
    }
    nonisolated static func savedListTextsByID(_ lists: [FilterListSource], directory: URL) -> [(FilterListSource, String)] {
        var out: [(FilterListSource, String)] = []
        var budget = ListBudget()
        for s in lists {
            if case .data(let d) = BoundedFile.readOutcome(directory.appendingPathComponent("\(s.id).txt"), limit: min(ListFetcher.sizeLimit, budget.remaining)),
               budget.admit(d.count), let t = decodeList(d) { out.append((s, t)) }
        }
        return out
    }

    /// Finds which of the owner's rules and saved lists produce each rule text: candidate lines are those containing the rule's
    /// name, pattern or network; each is parsed and compared by its compiled rule text.
    nonisolated static func attribute(_ texts: [String], userRules: String, groups: [(String, String)] = [], listTexts: [(String, String)]) -> [String: [String]] {
        guard !texts.isEmpty else { return [:] }
        var out: [String: [String]] = [:]
        for text in texts {
            var parsed: [FilterRule] = []; var rep = ParseReport()
            RuleParser.parseLine(text, into: &parsed, report: &rep)
            guard let rule = parsed.first else { continue }
            let keys = rule.searchKeys.filter { !$0.isEmpty }
            func found(in body: String, list: Bool) -> Bool {
                for line in body.split(whereSeparator: \.isNewline) where keys.contains(where: { list ? line.contains($0) : line.range(of: $0, options: .caseInsensitive) != nil }) {
                    var got: [FilterRule] = []; var r = ParseReport()
                    RuleParser.parseLine(String(line), into: &got, report: &r)
                    if list { got = RuleParser.blocklistOnly(got) }
                    if got.contains(where: { $0.canonicalText == text }) { return true }
                }
                return false
            }
            if found(in: userRules, list: false) { out[text, default: []].append("Your rules") }
            for (name, body) in groups where found(in: body, list: false) { out[text, default: []].append(name) }
            for (name, body) in listTexts where found(in: body, list: true) { out[text, default: []].append(name) }
        }
        return out
    }

    /// One domain per line. Returns why the text was not taken (nothing changes then), or nil.
    func setRebindingExceptions(_ text: String) -> String? {
        var out: [String] = [], bad: [String] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let t = line.trimmingCharacters(in: .whitespaces)
            guard !t.isEmpty, !t.hasPrefix("#") else { continue }
            if let d = DomainHash.normalize(t) { let s = String(decoding: d, as: UTF8.self); if !out.contains(s) { out.append(s) } } else { bad.append(t) }
        }
        if !bad.isEmpty { return "Not valid domains: " + bad.prefix(3).joined(separator: ", ") + (bad.count > 3 ? "…" : "") }
        guard out.count <= FilterSettings.maxRebindingExceptions else { return "At most \(FilterSettings.maxRebindingExceptions) domains." }
        if out != settings.rebindingExceptions { settings.rebindingExceptions = out }
        return nil
    }

    // MARK: Custom lists

    /// Why `url` cannot be added, or nil.
    nonisolated static func addProblem(_ u: String, _ settings: FilterSettings) -> String? {
        guard let parsed = URL(string: u), parsed.scheme == "https" || parsed.isFileURL else { return "Use an https:// address or choose a local file." }
        guard settings.customLists.count < 20 else { return "At most 20 lists of your own." }
        if settings.customLists.contains(where: { $0.url == u }) { return "That list is already added." }
        return nil
    }

    // MARK: Import preview (batch D)

    /// A list waiting for the owner's confirmation: what it would add, or why it could not be checked now. Nothing is added before
    /// `confirmPending`.
    struct PendingList: Equatable {
        var name: String
        var url: String
        var preview: ListPreview?
        /// Why it could not be checked now. It can still be added: it is downloaded and checked once protection is on.
        var unavailable: String?
        fileprivate var text: String?
        fileprivate var content: ListContent?
        fileprivate var validators = ListValidators()
    }
    private(set) var pending: PendingList?
    private(set) var previewing = false

    /// Downloads (through the encrypted resolver only, as every list download) or reads the list and measures it, without adding it.
    /// Returns why it cannot be added, or nil (then `pending` holds the preview, or why it could not be checked now).
    func previewList(name: String, url: String) async -> String? {
        let u = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if let why = Self.addProblem(u, settings) { return why }
        guard !previewing, let parsed = URL(string: u) else { return nil }
        previewing = true; pending = nil
        defer { previewing = false }
        let given = name.trimmingCharacters(in: .whitespaces)
        let title = given.isEmpty ? (parsed.host ?? parsed.lastPathComponent) : given
        let active = settings.activeSources, dir = directory
        let others = active.reduce(0) { sum, s in sum + ((try? FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent("\(s.id).txt").path)[.size] as? Int) ?? 0) }
        let limit = ListBudget.downloadLimit(othersOnDisk: others)
        var data: Data?, validators = ListValidators()
        if parsed.isFileURL {
            switch BoundedFile.readOutcome(parsed, limit: limit) {
            case .data(let d): data = d
            case .tooLarge: return ListFetchError.tooLarge.localizedDescription
            case .unreadable: return "The file could not be read."
            }
        } else if let config = listResolver(), ListFetcher.mayDownload(requested: true, resolverAvailable: true, simulated: simulated) {
            let upstream = UpstreamFactory.makeSingle(config)
            let may = downloadMayContinue
            let permit: ListFetcher.Permit = { await MainActor.run { may(config) } }
            do {
                if case .body(let d, let v) = try await ListFetcher.download(parsed, validators: nil, transport: EncryptedHTTPSTransport(upstream: upstream), limit: limit, permit: permit) {
                    data = d; validators = v
                }
            } catch ListFetchError.notProtected {
            } catch {
                await upstream.close()
                return error.localizedDescription
            }
            await upstream.close()
        }
        guard let d = data else {
            pending = PendingList(name: title, url: u, unavailable: ListFetchError.notProtected.localizedDescription)
            return nil
        }
        let measured = await Task.detached(priority: .userInitiated) { () -> Result<(String, ListContent, ListPreview), Error> in
            do {
                let (text, content) = try ListFetcher.validateAndAnalyze(d, limit: limit)
                let inUse = Self.savedListTexts(active, directory: dir).map(\.1)
                return .success((text, content, ListPreview.analyze(text, bytes: d.count, inUse: inUse)))
            } catch { return .failure(error) }
        }.value
        switch measured {
        case .failure(let e): return e.localizedDescription
        case .success(let (text, content, preview)):
            pending = PendingList(name: title, url: u, preview: preview, text: text, content: content, validators: validators)
            return nil
        }
    }

    /// Adds the pending list. A list that was checked keeps the checked copy as its first saved copy (it is not downloaded again).
    /// Returns why not, or nil.
    func confirmPending() -> String? {
        guard let p = pending else { return nil }
        pending = nil
        if let why = Self.addProblem(p.url, settings) { return why }
        let id = UUID().uuidString
        if let text = p.text, let content = p.content,
           let r = try? ListRefresher.storeInitial(id, url: p.url, text: text, content: content, validators: p.validators, in: directory) {
            records[id] = r
            try? ListStateFile.save(records, to: directory)
        }
        settings.customLists.append(.init(id: id, name: p.name, url: p.url, category: nil))
        return nil
    }
    func cancelPending() { pending = nil }
    func removeList(_ id: String) {
        settings.customLists.removeAll { $0.id == id }
        ListRefresher.removeFiles(id, in: directory)
        if records.removeValue(forKey: id) != nil { try? ListStateFile.save(records, to: directory) }
    }

    // MARK: Held updates (shrink guard)

    /// The owner accepts a held update: it replaces the saved copy and the filter is rebuilt from it. Returns why not, or nil.
    func acceptHeldUpdate(_ id: String) async -> String? {
        guard !isUpdating else { return "Wait for the current update to finish." }
        guard let r = records[id], let s = settings.activeSources.first(where: { $0.id == id }), r.url == s.url,
              let accepted = ListRefresher.acceptHeld(id, in: directory, record: r) else { return "The held update is no longer available. Update the list again." }
        records[id] = accepted
        try? ListStateFile.save(records, to: directory)
        await rebuild(download: [])
        return nil
    }

    /// The owner keeps the current copy: the held update is deleted.
    func discardHeldUpdate(_ id: String) {
        guard !isUpdating, var r = records[id] else { return }
        ListRefresher.discardHeld(id, in: directory, record: &r)
        records[id] = r
        try? ListStateFile.save(records, to: directory)
        if var st = sources[id] { st.record = r; st.error = Self.recordError(r, url: r.url); sources[id] = st }
    }
}

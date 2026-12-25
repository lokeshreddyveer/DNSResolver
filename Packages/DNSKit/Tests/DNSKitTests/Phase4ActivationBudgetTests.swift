import DNSCore
import Foundation
import SystemExtensions
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

/// The activation retry budget (`ExtensionReconcile.maxAttempts`) exists so that a launch never replaces the extension in a loop
/// when macOS accepts or fails a request but the same build stays installed. Build 73's live round showed the other side of it:
/// successful replacements were counted too and never forgotten, so the third rollback between the same two builds was refused.
/// An attempt now counts only while the build it was made from is still the installed one; the loop guard is unchanged.
@Suite struct ActivationBudgetPlanTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    func inst(_ v: String) -> InstalledExtension { InstalledExtension(version: v, isEnabled: true) }
    func rec(_ from: String, _ to: String, _ outcome: String, _ s: Double) -> ActivationAttempt {
        ActivationAttempt(installed: from, embedded: to, at: t0.addingTimeInterval(s), outcome: outcome)
    }
    func plan(_ embedded: String, _ installed: String, _ history: [ActivationAttempt], at s: Double = 100_000) -> ExtensionPlan {
        ExtensionReconcile.plan(embedded: embedded, installed: [inst(installed)], proxyInUse: true, history: history, now: t0.addingTimeInterval(s))
    }

    @Test func successfulRollbacksAndReUpgradesNeverUseUpTheBudget() {
        var h: [ActivationAttempt] = [], installed = "72", s = 0.0
        for cycle in 0..<6 {
            for target in ["67", "72"] {
                #expect(plan(target, installed, h, at: s) == .replace(from: installed, to: target), "cycle \(cycle) to \(target)")
                h += [rec(installed, target, "submitted", s), rec(installed, target, "completed", s + 5)]
                installed = target; s += 600
            }
        }
        // The rule that was replaced: every "submitted" record for the pair counted, so this history would have been refused.
        #expect(h.filter { $0.installed == "72" && $0.embedded == "67" && $0.outcome == "submitted" }.count > ExtensionReconcile.maxAttempts)
    }

    @Test func acceptedRequestsThatLeaveTheSameBuildInstalledStillStop() {
        let h = [rec("21", "22", "submitted", 0), rec("21", "22", "completed", 5), rec("21", "22", "submitted", 300), rec("21", "22", "completed", 305)]
        #expect(plan("22", "21", h) == .stuck(from: "21", to: "22", attempts: 2))
    }

    @Test func repeatedFailuresStopAndAnInstalledChangeLiftsTheStop() {
        let fails = [rec("21", "22", "submitted", 0), rec("21", "22", "failed", 5), rec("21", "22", "submitted", 300), rec("21", "22", "failed", 305)]
        #expect(plan("22", "21", fails) == .stuck(from: "21", to: "22", attempts: 2))
        // Pressing Use (outside the reconciler) installed 22; a later rollback to 21 and re-upgrade start with nothing counted.
        let after = fails + [rec("22", "21", "submitted", 900), rec("22", "21", "completed", 905)]
        #expect(plan("22", "21", after) == .replace(from: "21", to: "22"))
    }

    @Test func cancelledOrSupersededRequestsCountAsFailedAttempts() {
        // requestCanceled / requestSuperseded reach the reconciler as errors and are recorded as "failed".
        let one = [rec("21", "22", "submitted", 0), rec("21", "22", "failed", 1)]
        #expect(plan("22", "21", one) == .replace(from: "21", to: "22"))
        #expect(plan("22", "21", one + [rec("21", "22", "submitted", 400), rec("21", "22", "failed", 401)]) == .stuck(from: "21", to: "22", attempts: 2))
    }

    @Test func anInterruptedRequestWaitsItsWindowThenCountsAsOneAttempt() {
        let open = [rec("21", "22", "submitted", 0)]                      // the app quit before macOS answered
        #expect(plan("22", "21", open, at: 30) == .inProgress(from: "21", to: "22"))
        #expect(plan("22", "21", open, at: ExtensionReconcile.inProgressWindow + 1) == .replace(from: "21", to: "22"))
        let twice = open + [rec("21", "22", "submitted", 200)]
        #expect(plan("22", "21", twice, at: 230) == .inProgress(from: "21", to: "22"))
        #expect(plan("22", "21", twice, at: 400) == .stuck(from: "21", to: "22", attempts: 2))
    }

    @Test func aRebootRecordAppliesUntilAnotherBuildIsSeenInstalled() {
        let reboot = [rec("21", "22", "submitted", 0), rec("21", "22", "completed", 5), rec("21", "22", "reboot", 30)]
        #expect(plan("22", "21", reboot) == .rebootRequired(embedded: "22"))
        // After the restart 22 ran; rolling back to 21 and upgrading again is a new replacement, not the old restart.
        let later = reboot + [rec("22", "21", "submitted", 9000), rec("22", "21", "completed", 9005)]
        #expect(plan("22", "21", later) == .replace(from: "21", to: "22"))
    }

    @Test func recordsOfAnotherTargetFromTheSameInstalledBuildDoNotMix() {
        let h = [rec("21", "23", "submitted", 0), rec("21", "23", "failed", 5), rec("21", "23", "submitted", 300), rec("21", "23", "failed", 305)]
        #expect(plan("22", "21", h) == .replace(from: "21", to: "22"))
        #expect(plan("23", "21", h) == .stuck(from: "21", to: "23", attempts: 2))
    }

    @Test func orderDecidesNotTheClock() {
        // A clock set back between launches must not let an old record look newer than the change that retired it.
        let h = [rec("21", "22", "submitted", 5000), rec("21", "22", "completed", 5005), rec("22", "21", "submitted", 10), rec("22", "21", "completed", 15),
                 rec("21", "22", "submitted", 20), rec("21", "22", "completed", 25)]
        #expect(ExtensionReconcile.sinceInstalled(h, "21").count == 2)
        #expect(plan("22", "21", h) == .replace(from: "21", to: "22"))
    }
}

/// The same rules through `ExtensionReconciler.reconcile`, with a simulated macOS: activation requests and the installed-copy
/// list are answered by `FakeSystem`, the running build answers over a real (anonymous) XPC control channel, and the history
/// lives in a throwaway preferences domain so each "launch" is a new reconciler reading what the last one saved.
@Suite(.serialized) struct ActivationBudgetRuntimeTests {
    final class FakeSystem: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var _installed: String
        private var _activations = 0, _fetches = 0
        private var _next: Result<Void, Error> = .success(())
        var next: Result<Void, Error> { get { lock.withLock { _next } } set { lock.withLock { _next = newValue } } }
        let listener = NSXPCListener.anonymous()
        private let dir = FileManager.default.temporaryDirectory.appendingPathComponent("budget-\(UUID().uuidString)")
        private var runtimes: [String: ProxyRuntime] = [:]
        init(installed: String) { _installed = installed; super.init(); listener.delegate = self; listener.resume() }
        deinit { try? FileManager.default.removeItem(at: dir) }
        var installed: String { lock.withLock { _installed } }
        var activations: Int { lock.withLock { _activations } }
        var fetches: Int { lock.withLock { _fetches } }
        func fetch() -> [InstalledExtension] { lock.withLock { _fetches += 1; return [InstalledExtension(version: _installed, isEnabled: true)] } }
        func activate(_ embedded: String) throws {
            let r: Result<Void, Error> = lock.withLock { _activations += 1; return _next }
            try r.get()
            lock.withLock { _installed = embedded }
        }
        /// The control channel answers as whichever build is installed (each build has its own runtime).
        func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
            let rt: ProxyRuntime = lock.withLock {
                if let r = runtimes[_installed] { return r }
                let r = ProxyRuntime(store: ProxyStore(directory: dir.appendingPathComponent(_installed)),
                                     makeUpstream: { _ in XPCLifecycleTests.OKUpstream() }, verificationTimeout: .seconds(2), extensionBuild: _installed)
                runtimes[_installed] = r; return r
            }
            c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self); c.exportedObject = rt; c.resume()
            return true
        }
        func client() -> ProxyControlClient { let ep = listener.endpoint; return ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }) }
    }

    /// One app launch carrying `embedded`: a fresh reconciler over the persisted history, as `AppModel.reconcileExtension` does.
    func launch(_ sys: FakeSystem, _ store: ActivationHistoryStore, embedded: String) async -> ExtensionReconciler.Report {
        let r = ExtensionReconciler(controller: DNSProxyController(), control: sys.client(), history: store,
                                    fetch: { sys.fetch() }, activate: { try sys.activate(embedded) })
        return await r.reconcile(embedded: embedded, proxyInUse: true)
    }

    func withStore(_ body: (UserDefaults, UserDefaultsActivationHistory) async throws -> Void) async rethrows {
        let name = TestPreferences.name("activation-budget")
        let defaults = UserDefaults(suiteName: name)!
        defer { defaults.removePersistentDomain(forName: name) }
        try await body(defaults, UserDefaultsActivationHistory(defaults: defaults))
    }

    @Test func aSuccessfulActivationIsVerifiedAndLeavesNothingCounted() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            let up = await launch(sys, store, embedded: "74")
            #expect(up.status == .upToDate(build: "74") && up.verifiedAfterReplacement == true && up.runningBuild == "74")
            #expect(store.load().map(\.outcome) == ["submitted", "completed"])
            // The next launch sees 74 installed: compatible, nothing submitted, and the records made while 72 was installed are retired.
            let again = await launch(sys, store, embedded: "74")
            #expect(again.status == .upToDate(build: "74") && sys.activations == 1)
            #expect(store.load().isEmpty)
        }
    }

    @Test func rollbackAndReUpgradeRepeatWithoutLimitAcrossRelaunches() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            for cycle in 0..<4 {
                for target in ["67", "72"] {
                    let rep = await launch(sys, store, embedded: target)
                    #expect(rep.status == .upToDate(build: target) && rep.verifiedAfterReplacement == true, "cycle \(cycle) to \(target): \(rep.status)")
                    #expect(sys.installed == target)
                    #expect(store.load().count <= 2, "only the latest replacement's records are kept")
                }
            }
            #expect(sys.activations == 8)
        }
    }

    @Test func repeatedFailuresStopAfterTheBudgetAndSurviveRelaunch() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            sys.next = .failure(NSError(domain: OSSystemExtensionErrorDomain, code: OSSystemExtensionError.Code.validationFailed.rawValue))
            for i in 0..<ExtensionReconcile.maxAttempts {
                if case .failed = await launch(sys, store, embedded: "74").status {} else { Issue.record("attempt \(i) should fail") }
            }
            // Later launches (a new reconciler each, reading the saved history) do not submit again.
            for _ in 0..<3 {
                if case .failed(let m) = await launch(sys, store, embedded: "74").status { #expect(m.contains("tried 2 times")) }
                else { Issue.record("expected the stuck report") }
            }
            #expect(sys.activations == ExtensionReconcile.maxAttempts && sys.installed == "72")
            // A different app build is a different pair and gets its own attempts; its success then retires the old records.
            sys.next = .success(())
            #expect(await launch(sys, store, embedded: "75").status == .upToDate(build: "75"))
            #expect(await launch(sys, store, embedded: "75").status == .upToDate(build: "75"))
            #expect(store.load().isEmpty)
        }
    }

    @Test func cancellationIsRecordedAsAFailedAttemptAndRetriedOnce() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            sys.next = .failure(NSError(domain: OSSystemExtensionErrorDomain, code: OSSystemExtensionError.Code.requestCanceled.rawValue))
            if case .failed = await launch(sys, store, embedded: "74").status {} else { Issue.record("cancelled request should report failed") }
            #expect(store.load().map(\.outcome) == ["submitted", "failed"])
            sys.next = .success(())
            #expect(await launch(sys, store, embedded: "74").status == .upToDate(build: "74"))
            #expect(sys.activations == 2)
        }
    }

    @Test func approvalIsReportedAndCountedWithoutLooping() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            sys.next = .failure(DNSPlatformError.approvalRequired)
            #expect(await launch(sys, store, embedded: "74").status == .needsApproval)
            #expect(store.load().map(\.outcome) == ["submitted", "approval"])
        }
    }

    @Test func anInterruptedActivationIsWaitedForThenRetriedOnceThenStops() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            // The previous launch submitted and quit before macOS answered.
            store.save([ActivationAttempt(installed: "72", embedded: "74", at: Date().addingTimeInterval(-20), outcome: "submitted")])
            #expect(await launch(sys, store, embedded: "74").status == .updating(from: "72", to: "74"))
            #expect(sys.activations == 0)
            // Past the window it counts as one attempt: one more is allowed. If that one is interrupted too, the guard stops.
            store.save([ActivationAttempt(installed: "72", embedded: "74", at: Date().addingTimeInterval(-600), outcome: "submitted"),
                        ActivationAttempt(installed: "72", embedded: "74", at: Date().addingTimeInterval(-300), outcome: "submitted")])
            if case .failed = await launch(sys, store, embedded: "74").status {} else { Issue.record("two interrupted attempts should stop") }
            #expect(sys.activations == 0)
            store.save([ActivationAttempt(installed: "72", embedded: "74", at: Date().addingTimeInterval(-600), outcome: "submitted")])
            #expect(await launch(sys, store, embedded: "74").status == .upToDate(build: "74"))
            #expect(sys.activations == 1)
        }
    }

    @Test func aConcurrentReconcileIsRefusedWhileOneIsRunning() async {
        await withStore { _, store in
            let sys = FakeSystem(installed: "72")
            let entered = Gate(), release = Gate()
            let r = ExtensionReconciler(controller: DNSProxyController(), control: sys.client(), history: store,
                                        fetch: { await entered.open(); await release.wait(); return sys.fetch() },
                                        activate: { try sys.activate("74") })
            async let first = r.reconcile(embedded: "74", proxyInUse: true)
            await entered.wait()
            let second = await r.reconcile(embedded: "74", proxyInUse: true)     // arrives while the first is inside fetch
            #expect(second.status == .unknown && second.installedBuilds.isEmpty)
            await release.open()
            #expect(await first.status == .upToDate(build: "74"))
            #expect(sys.activations == 1 && sys.fetches == 2)                  // the first's two reads only
        }
    }

    @Test func nothingIsDroppedWhenMacOSCannotBeAsked() async {
        await withStore { _, store in
            let old = [ActivationAttempt(installed: "21", embedded: "22", at: Date(), outcome: "failed")]
            store.save(old)
            let sys = FakeSystem(installed: "72")
            let r = ExtensionReconciler(controller: DNSProxyController(), control: sys.client(), history: store,
                                        fetch: { nil }, activate: { Issue.record("must not activate") })
            _ = await r.reconcile(embedded: "74", proxyInUse: true)
            #expect(store.load() == old)
        }
    }

    @Test func theHistoryStaysBounded() async {
        await withStore { _, store in
            store.save((0..<50).map { ActivationAttempt(installed: "72", embedded: "74", at: Date(timeIntervalSince1970: Double($0)), outcome: "failed") })
            #expect(store.load().count == 20)
        }
    }

    actor Gate {
        private var isOpen = false, waiters: [CheckedContinuation<Void, Never>] = []
        func open() { isOpen = true; waiters.forEach { $0.resume() }; waiters = [] }
        func wait() async { if isOpen { return }; await withCheckedContinuation { waiters.append($0) } }
    }
}

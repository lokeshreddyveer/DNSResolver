import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

/// The decision table for "does the installed system extension need replacing?" and the guards against upgrade loops.
@Suite struct ExtensionReconcileTests {
    func inst(_ v: String, enabled: Bool = true, approval: Bool = false, removing: Bool = false) -> InstalledExtension {
        InstalledExtension(version: v, isEnabled: enabled, isAwaitingUserApproval: approval, isUninstalling: removing)
    }
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    func plan(_ embedded: String, _ installed: [InstalledExtension], inUse: Bool = true, history: [ActivationAttempt] = [], at: Date? = nil) -> ExtensionPlan {
        ExtensionReconcile.plan(embedded: embedded, installed: installed, proxyInUse: inUse, history: history, now: at ?? t0)
    }

    @Test func sameBuildIsCompatibleAndNeverReplaced() {
        #expect(plan("22", [inst("22")]) == .compatible(build: "22"))
        #expect(plan("22", [inst("22")], inUse: false) == .compatible(build: "22"))       // a UI-only release changes nothing here
    }
    @Test func firstInstallWaitsForTheUser() {
        #expect(plan("22", []) == .notInstalled)
        #expect(plan("22", [inst("22", enabled: false, removing: true)]) == .notInstalled)
    }
    @Test func aGenuineUpdateIsReplacedOnlyWhenTheProxyIsInUse() {
        #expect(plan("22", [inst("21")]) == .replace(from: "21", to: "22"))
        #expect(plan("22", [inst("21")], inUse: false) == .updateDeferred(installed: "21", embedded: "22"))
    }
    @Test func approvalPendingIsReportedNotRetried() {
        #expect(plan("22", [inst("21"), inst("22", enabled: false, approval: true)]) == .needsApproval)
    }
    @Test func oldVersionsWaitingForRemovalDoNotCountAsInstalled() {
        let p = plan("22", [inst("19", enabled: false, removing: true), inst("22")])
        #expect(p == .compatible(build: "22"))
    }
    @Test func aSubmittedReplacementIsInProgressForAWindowThenRetriedOnceMore() {
        let a = ActivationAttempt(installed: "21", embedded: "22", at: t0, outcome: "submitted")
        #expect(plan("22", [inst("21")], history: [a], at: t0.addingTimeInterval(30)) == .inProgress(from: "21", to: "22"))
        #expect(plan("22", [inst("21")], history: [a], at: t0.addingTimeInterval(200)) == .replace(from: "21", to: "22"))
    }
    /// A real attempt is recorded as "submitted" and then its result, so counting every record would call one attempt two.
    private func attempts(_ n: Int, result: String) -> [ActivationAttempt] {
        (0..<n).flatMap { i in [ActivationAttempt(installed: "21", embedded: "22", at: t0.addingTimeInterval(Double(i) * 300), outcome: "submitted"),
                                ActivationAttempt(installed: "21", embedded: "22", at: t0.addingTimeInterval(Double(i) * 300 + 5), outcome: result)] }
    }
    @Test func oneRecordedAttemptIsOneAttemptNotTwo() {
        #expect(plan("22", [inst("21")], history: attempts(1, result: "completed"), at: t0.addingTimeInterval(5000)) == .replace(from: "21", to: "22"))
    }
    @Test func aRepeatedFailureStopsInsteadOfLooping() {
        let h = attempts(ExtensionReconcile.maxAttempts, result: "completed")
        #expect(plan("22", [inst("21")], history: h, at: t0.addingTimeInterval(5000)) == .stuck(from: "21", to: "22", attempts: ExtensionReconcile.maxAttempts))
    }
    @Test func aNewPairResetsTheLoopGuard() {
        let h = (0..<5).map { ActivationAttempt(installed: "21", embedded: "22", at: t0.addingTimeInterval(Double($0)), outcome: "failed") }
        #expect(plan("23", [inst("21")], history: h) == .replace(from: "21", to: "23"))
    }
    @Test func aRebootRequiredOutcomeIsRemembered() {
        let a = ActivationAttempt(installed: "21", embedded: "22", at: t0, outcome: "reboot")
        #expect(plan("22", [inst("21")], history: [a], at: t0.addingTimeInterval(9999)) == .rebootRequired(embedded: "22"))
    }
    @Test func aDowngradeIsAlsoReconciledSoTheBundledBuildIsTheOneRunning() {
        #expect(plan("20", [inst("22")]) == .replace(from: "22", to: "20"))
    }
}

@Suite(.serialized) struct ExtensionReconcilerRuntimeTests {
    final class MemoryHistory: ActivationHistoryStore, @unchecked Sendable {
        private let l = NSLock(); private var a: [ActivationAttempt] = []
        func load() -> [ActivationAttempt] { l.withLock { a } }
        func save(_ x: [ActivationAttempt]) { l.withLock { a = x } }
    }

    @Test func aCompatibleExtensionIsLeftAloneAndItsRunningBuildIsConfirmedOverXPC() async {
        let s = XPCLifecycleTests.Service()                     // reports extensionBuild "test"
        let hist = MemoryHistory()
        let r = ExtensionReconciler(controller: DNSProxyController(), control: s.client(), history: hist,
                                    fetch: { [InstalledExtension(version: "test", isEnabled: true)] })
        let report = await r.reconcile(embedded: "test", proxyInUse: true)
        #expect(report.status == .upToDate(build: "test") && report.runningBuild == "test")
        #expect(hist.load().isEmpty)                            // nothing was submitted
    }

    @Test func anInstalledBuildThatIsNotTheRunningBuildIsReportedAsIncompatibleNotLooped() async {
        let s = XPCLifecycleTests.Service()
        let hist = MemoryHistory()
        let r = ExtensionReconciler(controller: DNSProxyController(), control: s.client(), history: hist,
                                    fetch: { [InstalledExtension(version: "99", isEnabled: true)] })
        let report = await r.reconcile(embedded: "99", proxyInUse: true)          // installed 99, but the process answering is "test"
        if case .incompatible = report.status {} else { Issue.record("expected incompatible, got \(report.status)") }
        #expect(hist.load().isEmpty)
    }

    @Test func aUIOnlyReleaseDoesNotTouchTheExtensionWhenTheProxyIsInUse() async {
        let s = XPCLifecycleTests.Service()
        let hist = MemoryHistory()
        let r = ExtensionReconciler(controller: DNSProxyController(), control: s.client(), history: hist,
                                    fetch: { [InstalledExtension(version: "test", isEnabled: true)] })
        for _ in 0..<5 { _ = await r.reconcile(embedded: "test", proxyInUse: true) }
        #expect(hist.load().isEmpty && s.accepted >= 5)
    }

    @Test func approvalPendingIsSurfacedWithoutSubmittingAnything() async {
        let s = XPCLifecycleTests.Service()
        let hist = MemoryHistory()
        let r = ExtensionReconciler(controller: DNSProxyController(), control: s.client(), history: hist,
                                    fetch: { [InstalledExtension(version: "old", isEnabled: false, isAwaitingUserApproval: true)] })
        #expect(await r.reconcile(embedded: "new", proxyInUse: true).status == .needsApproval)
        #expect(hist.load().isEmpty)
    }

    @Test func pendingRemovalsAreCounted() async {
        let s = XPCLifecycleTests.Service()
        let r = ExtensionReconciler(controller: DNSProxyController(), control: s.client(), history: MemoryHistory(),
                                    fetch: { [InstalledExtension(version: "test", isEnabled: true), InstalledExtension(version: "3", isEnabled: false, isUninstalling: true),
                                              InstalledExtension(version: "4", isEnabled: false, isUninstalling: true)] })
        #expect(await r.reconcile(embedded: "test", proxyInUse: false).pendingRemovals == 2)
    }
}

/// The version management itself: the build number is derived from the extension's own inputs.
@Suite struct ExtensionVersionScriptTests {
    func run(_ arg: String) -> (Int32, String) {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/zsh"); p.arguments = [root.appendingPathComponent("Scripts/extension-version.sh").path, arg]
        let out = Pipe(); p.standardOutput = out; p.standardError = out
        try? p.run(); p.waitUntilExit()
        return (p.terminationStatus, String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }
    /// Fails the library test run if someone changes the extension's code without bumping its build number.
    @Test func theExtensionBuildNumberMatchesItsInputs() {
        let (code, out) = run("--check")
        #expect(code == 0, "\(out)")
    }
    @Test func updatingWithoutAnInputChangeDoesNotBumpTheBuild() {
        let before = run("--print").1
        let (code, out) = run("--update")
        #expect(code == 0 && out.contains("unchanged"), "\(out)")
        #expect(run("--print").1 == before)
    }
}

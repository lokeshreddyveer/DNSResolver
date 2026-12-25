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
///
/// Only `--check` (read-only) runs against the real repository. Everything that can write runs `Scripts/extension-version.sh`
/// from a copy inside a temporary scratch repository, so a test run never changes the real version files: the script works
/// relative to its own location. An earlier version of `updatingWithoutAnInputChangeDoesNotBumpTheBuild` ran `--update` on
/// the real repository and raised the committed build number each time the inputs had changed since the last bump.
@Suite struct ExtensionVersionScriptTests {
    static let realRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    static func run(_ script: URL, _ arg: String) -> (Int32, String) {
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/zsh"); p.arguments = [script.path, arg]
        let out = Pipe(); p.standardOutput = out; p.standardError = out
        try? p.run(); p.waitUntilExit()
        return (p.terminationStatus, String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }
    func run(_ arg: String) -> (Int32, String) { Self.run(Self.realRoot.appendingPathComponent("Scripts/extension-version.sh"), arg) }

    /// The real repository's version files, byte for byte, with their modification dates.
    static func realVersionFiles() -> [String] {
        ["Configuration/Build/ExtensionVersion.xcconfig", "Configuration/Build/ExtensionInputs.sha256"].map { rel in
            let u = realRoot.appendingPathComponent(rel)
            let date = (try? FileManager.default.attributesOfItem(atPath: u.path)[.modificationDate] as? Date)?.timeIntervalSince1970 ?? -1
            return "\(rel) \((try? Data(contentsOf: u))?.base64EncodedString() ?? "missing") \(date)"
        }
    }

    /// A throwaway repository with one file in each kind of extension input, plus files that are not inputs.
    final class ScratchRepo {
        let root: URL
        var script: URL { root.appendingPathComponent("Scripts/extension-version.sh") }
        init(build: Int = 66) throws {
            root = FileManager.default.temporaryDirectory.appendingPathComponent("extension-version-\(UUID().uuidString)")
            let files: [String: String] = [
                "Apps/macOS/ProxyExtension/DNSProxyProvider.swift": "final class DNSProxyProvider {}\n",
                "Apps/macOS/ProxyExtension/Info.plist": "<plist>\n<key>CFBundleVersion</key>\n<string>$(EXTENSION_BUILD)</string>\n<key>CFBundlePackageType</key>\n<string>SYSX</string>\n</plist>\n",
                "Configuration/Entitlements/Proxy.entitlements": "<plist/>\n",
                "Packages/DNSKit/Sources/DNSCore/Core.swift": "let core = 1\n",
                "Packages/DNSKit/Sources/DNSFilterCore/Filter.swift": "let filter = 1\n",
                "Packages/DNSKit/Sources/DNSProxyCore/Proxy.swift": "let proxy = 1\n",
                "Packages/DNSKit/Package.swift": "// manifest\n",
                "Packages/DNSKit/Package.resolved": "{}\n",
                "Configuration/Build/Shared.xcconfig": "SWIFT_VERSION = 6.0\n",
                "project.yml": "targets:\n  DNSResolver:\n    info:\n      CFBundleVersion: \"66\"\n  DNSResolverProxy:\n    type: system-extension\n",
                // Not inputs: the app, the UI-only modules, tests, docs.
                "Apps/macOS/Sources/AppView.swift": "struct AppView {}\n",
                "Packages/DNSKit/Sources/DNSProviders/Catalog.swift": "let catalog = 1\n",
                "Packages/DNSKit/Sources/PlatformMacOS/Editor.swift": "let editor = 1\n",
                "Packages/DNSKit/Tests/DNSKitTests/SomeTests.swift": "// tests\n",
                "Documentation/Notes.md": "notes\n",
            ]
            for (rel, text) in files { try write(rel, text) }
            try FileManager.default.createDirectory(at: script.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: ExtensionVersionScriptTests.realRoot.appendingPathComponent("Scripts/extension-version.sh"), to: script)
            // Record the inputs once, then set the starting build number.
            _ = run("--update")
            try write("Configuration/Build/ExtensionVersion.xcconfig", "EXTENSION_BUILD = \(build)\n")
        }
        deinit { try? FileManager.default.removeItem(at: root) }
        func write(_ rel: String, _ text: String) throws {
            let u = root.appendingPathComponent(rel)
            try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data(text.utf8).write(to: u)
        }
        func append(_ rel: String, _ text: String) throws {
            let h = try FileHandle(forWritingTo: root.appendingPathComponent(rel)); defer { try? h.close() }
            try h.seekToEnd(); try h.write(contentsOf: Data(text.utf8))
        }
        func read(_ rel: String) -> String { (try? String(contentsOf: root.appendingPathComponent(rel), encoding: .utf8)) ?? "missing" }
        func run(_ arg: String) -> (Int32, String) { ExtensionVersionScriptTests.run(script, arg) }
        var build: String { read("Configuration/Build/ExtensionVersion.xcconfig") }
        var hash: String { read("Configuration/Build/ExtensionInputs.sha256") }
        var leftovers: [String] {
            ((try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent("Configuration/Build").path)) ?? [])
                .filter { $0.contains(".new.") }
        }
    }

    /// Runs `body` on a fresh scratch repository and fails if the real repository's version files changed meanwhile.
    func scratch(build: Int = 66, _ body: (ScratchRepo) throws -> Void) throws {
        let before = Self.realVersionFiles()
        let repo = try ScratchRepo(build: build)
        #expect(repo.build == "EXTENSION_BUILD = \(build)\n")
        #expect(repo.run("--check").0 == 0, "the scratch repository starts with its inputs recorded")
        try body(repo)
        #expect(Self.realVersionFiles() == before, "a version-script test changed the real repository")
    }

    /// Fails the library test run if someone changes the extension's code without bumping its build number.
    @Test func theExtensionBuildNumberMatchesItsInputs() {
        let (code, out) = run("--check")
        #expect(code == 0, "\(out)")
    }

    @Test func updatingWithoutAnInputChangeDoesNotBumpTheBuild() throws {
        try scratch { repo in
            let before = repo.run("--print").1
            let (code, out) = repo.run("--update")
            #expect(code == 0 && out.contains("unchanged"), "\(out)")
            #expect(repo.run("--print").1 == before)
            // Changes outside the extension's inputs (the app, UI-only modules, tests, docs, the app's own block of the project
            // definition) leave the build number alone too.
            let build = repo.build, hash = repo.hash
            try repo.append("Apps/macOS/Sources/AppView.swift", "// edit\n")
            try repo.append("Packages/DNSKit/Sources/DNSProviders/Catalog.swift", "// edit\n")
            try repo.append("Packages/DNSKit/Sources/PlatformMacOS/Editor.swift", "// edit\n")
            try repo.append("Packages/DNSKit/Tests/DNSKitTests/SomeTests.swift", "// edit\n")
            try repo.append("Documentation/Notes.md", "more\n")
            try repo.write("project.yml", repo.read("project.yml").replacingOccurrences(of: "CFBundleVersion: \"66\"", with: "CFBundleVersion: \"67\""))
            let (c2, o2) = repo.run("--update")
            #expect(c2 == 0 && o2.contains("unchanged"), "\(o2)")
            #expect(repo.build == build && repo.hash == hash)
        }
    }

    @Test func eachKindOfInputChangeBumpsTheBuildExactlyOnceAndRepeatingIsIdempotent() throws {
        try scratch { repo in
            let inputs = ["Apps/macOS/ProxyExtension/DNSProxyProvider.swift", "Configuration/Entitlements/Proxy.entitlements",
                          "Packages/DNSKit/Sources/DNSCore/Core.swift", "Packages/DNSKit/Sources/DNSFilterCore/Filter.swift",
                          "Packages/DNSKit/Sources/DNSProxyCore/Proxy.swift", "Packages/DNSKit/Package.swift", "Packages/DNSKit/Package.resolved",
                          "Configuration/Build/Shared.xcconfig", "project.yml", "Apps/macOS/ProxyExtension/Info.plist"]
            var expected = 66
            for input in inputs {
                let hashBefore = repo.hash
                try repo.append(input, input.hasSuffix(".yml") ? "    settings: {}\n" : "\n<!-- \(input) -->\n")
                #expect(repo.run("--check").0 != 0, "\(input): a changed input must fail --check until the build is bumped")
                let (code, out) = repo.run("--update")
                #expect(code == 0 && out.contains("build \(expected) -> \(expected + 1)"), "\(input): \(out)")
                expected += 1
                #expect(repo.build == "EXTENSION_BUILD = \(expected)\n", "\(input)")
                #expect(repo.hash != hashBefore, "\(input)")
                #expect(repo.run("--check").0 == 0, "\(input)")
                // Running it again, any number of times, changes nothing.
                let (build, hash) = (repo.build, repo.hash)
                for _ in 0..<3 {
                    let (c, o) = repo.run("--update")
                    #expect(c == 0 && o.contains("unchanged"), "\(input): \(o)")
                }
                #expect(repo.build == build && repo.hash == hash, "\(input)")
            }
            // A new file in an input module counts too.
            try repo.write("Packages/DNSKit/Sources/DNSProxyCore/New.swift", "let new = 1\n")
            #expect(repo.run("--update").1.contains("build \(expected) -> \(expected + 1)"))
            #expect(repo.leftovers.isEmpty)
        }
    }

    /// Before the lock, eight concurrent `--update` runs after one input change bumped the build two to four times in most
    /// rounds, and one round read the build file while another run was rewriting it and restarted the numbering at 1.
    @Test func concurrentUpdatesBumpOnceAndNeverCorruptTheFiles() throws {
        try scratch { repo in
            var expected = 66
            for round in 0..<5 {
                try repo.append("Packages/DNSKit/Sources/DNSProxyCore/Proxy.swift", "// round \(round)\n")
                let processes = (0..<8).map { _ -> (Process, Pipe) in
                    let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/zsh"); p.arguments = [repo.script.path, "--update"]
                    let out = Pipe(); p.standardOutput = out; p.standardError = out
                    return (p, out)
                }
                for (p, _) in processes { try p.run() }
                let outputs = processes.map { p, out -> (Int32, String) in
                    p.waitUntilExit()
                    return (p.terminationStatus, String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
                }
                #expect(outputs.allSatisfy { $0.0 == 0 }, "round \(round): \(outputs)")
                let bumps = outputs.filter { $0.1.contains("->") }
                #expect(bumps.count == 1, "round \(round): \(bumps.map { $0.1 })")
                expected += 1
                #expect(repo.build == "EXTENSION_BUILD = \(expected)\n", "round \(round)")
                #expect(repo.run("--check").0 == 0, "round \(round)")
                #expect(repo.leftovers.isEmpty, "round \(round): \(repo.leftovers)")
            }
        }
    }

    @Test func aFailedUpdateLeavesTheVersionFilesUntouched() throws {
        // An input that cannot be read: the hash cannot be computed, so nothing is written.
        try scratch { repo in
            try repo.append("Packages/DNSKit/Sources/DNSProxyCore/Proxy.swift", "// changed\n")
            let locked = repo.root.appendingPathComponent("Packages/DNSKit/Sources/DNSProxyCore/Proxy.swift").path
            try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: locked)
            defer { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: locked) }
            let (build, hash) = (repo.build, repo.hash)
            let (code, out) = repo.run("--update")
            #expect(code != 0, "\(out)")
            #expect(repo.build == build && repo.hash == hash)
            #expect(repo.leftovers.isEmpty)
        }
        // A build file that does not hold a number: refused, never restarted at 1.
        for broken in ["", "EXTENSION_BUILD = \n", "EXTENSION_BUILD = sixty\n", "EXTENSION_BUILD = 0\n"] {
            try scratch { repo in
                try repo.append("Packages/DNSKit/Sources/DNSCore/Core.swift", "// changed\n")
                try repo.write("Configuration/Build/ExtensionVersion.xcconfig", broken)
                let hash = repo.hash
                let (code, out) = repo.run("--update")
                #expect(code != 0 && out.contains("nothing was changed"), "\(broken.debugDescription): \(out)")
                #expect(repo.build == broken && repo.hash == hash, "\(broken.debugDescription)")
                #expect(repo.leftovers.isEmpty)
            }
        }
    }
}

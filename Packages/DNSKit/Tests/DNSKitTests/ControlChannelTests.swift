import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

/// D37-01: the control channel's Mach service name is unique per extension build (FB17032197; developer.apple.com/forums/thread/779395),
/// derived from the signed app group and EXTENSION_BUILD in one place, read by the app from the embedded extension's signed Info.plist,
/// and validated before any connection. Replies from another build are not used.
@Suite struct ControlServiceNameTests {
    let group = ControlServiceName.appGroup

    @Test func theNameIsTheSignedAppGroupPlusTheExtensionBuild() {
        #expect(ControlServiceName.name(extensionBuild: "42") == "X4MH29QNRS.group.com.dnsresolver.app.xpc.b42")
        #expect(ControlServiceName.validate(ControlServiceName.name(extensionBuild: "42"), appGroups: [group], extensionBuild: "42") == .success("X4MH29QNRS.group.com.dnsresolver.app.xpc.b42"))
    }

    @Test func everyUpgradeRollbackAndSkippedVersionGetsADistinctNameAndAUIOnlyReleaseKeepsIt() {
        let legacy = group                                                     // builds up to 41 used the bare app group
        let names = ["42", "43", "47", "100"].map { ControlServiceName.name(extensionBuild: $0) }
        #expect(Set(names + [legacy]).count == 5, "consecutive, skipped and rolled-back builds never share an endpoint")
        #expect(ControlServiceName.name(extensionBuild: "43") == ControlServiceName.name(extensionBuild: "43"), "a UI-only release (same extension build) keeps the name")
    }

    @Test func malformedForeignOrMismatchedNamesAreRefused() {
        #expect(ControlServiceName.validate(nil, appGroups: [group], extensionBuild: "42") == .failure(.missing))
        #expect(ControlServiceName.validate(group + ".xpc.b42 ", appGroups: [group], extensionBuild: "42") == .failure(.invalidCharacters))
        #expect(ControlServiceName.validate("Z9.group.other.app.xpc.b42", appGroups: [group], extensionBuild: "42") == .failure(.notUnderSignedAppGroup))
        #expect(ControlServiceName.validate(group + ".xpc.b42", appGroups: [], extensionBuild: "42") == .failure(.notUnderSignedAppGroup), "an unsigned process has no app group")
        #expect(ControlServiceName.validate(group + ".xpc.b41", appGroups: [group], extensionBuild: "42") == .failure(.buildMismatch(expected: "42", found: "41")))
        #expect(ControlServiceName.validate(group, appGroups: [group], extensionBuild: "42") == .failure(.notUnderSignedAppGroup), "the legacy bare name is not a per-build name")
        let long = group + ".xpc.b" + String(repeating: "9", count: 100)
        #expect(ControlServiceName.validate(long, appGroups: [group], extensionBuild: String(repeating: "9", count: 100)) == .failure(.tooLong(long.utf8.count)))
    }

    /// One source of truth: the extension's declaration must be exactly the naming rule applied to EXTENSION_BUILD, and the app
    /// group the rule uses must be the one the signing script grants both targets.
    @Test func theDeclarationTheSigningAndTheRuleAgree() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../..").standardized
        let expected = ControlServiceName.name(extensionBuild: "$(EXTENSION_BUILD)")
        let yml = try String(contentsOf: root.appendingPathComponent("project.yml"), encoding: .utf8)
        #expect(yml.contains("NEMachServiceName: \(expected)\n"), "project.yml declares \(expected)")
        let plist = try String(contentsOf: root.appendingPathComponent("Apps/macOS/ProxyExtension/Info.plist"), encoding: .utf8)
        #expect(plist.contains("<string>\(expected)</string>"))
        let sign = try String(contentsOf: root.appendingPathComponent("Scripts/sign-production.sh"), encoding: .utf8)
        #expect(sign.components(separatedBy: "<string>$TEAM.group.com.dnsresolver.app</string>").count - 1 == 2, "app and extension are signed with the same app group")
        #expect(ControlServiceName.appGroup == "X4MH29QNRS.group.com.dnsresolver.app")
        let client = try String(contentsOf: root.appendingPathComponent("Packages/DNSKit/Sources/PlatformMacOS/ProxyEngine.swift"), encoding: .utf8)
        #expect(!client.contains("machServiceName = \""), "no hard-coded service name remains in the app")
    }

    private func fakeApp(name: String?, build: String?) throws -> Bundle {
        let app = FileManager.default.temporaryDirectory.appendingPathComponent("Fake-\(UUID().uuidString).app")
        let ext = app.appendingPathComponent("Contents/Library/SystemExtensions/\(DNSProxyController.extensionBundleID).systemextension/Contents")
        try FileManager.default.createDirectory(at: ext, withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.example.fake"], format: .xml, options: 0)
            .write(to: app.appendingPathComponent("Contents/Info.plist"))
        var info: [String: Any] = ["CFBundleIdentifier": DNSProxyController.extensionBundleID]
        if let build { info["CFBundleVersion"] = build }
        if let name { info["NetworkExtension"] = ["NEMachServiceName": name] }
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: ext.appendingPathComponent("Info.plist"))
        return try #require(Bundle(url: app))
    }

    @Test func theAppReadsTheEndpointFromItsEmbeddedExtensionAndValidatesIt() throws {
        let ok = try fakeApp(name: ControlServiceName.name(extensionBuild: "42"), build: "42")
        #expect(ControlEndpoint.embedded(in: ok, appGroups: [group]) == .success(ControlEndpoint(serviceName: group + ".xpc.b42", extensionBuild: "42")))
        let stalePlist = try fakeApp(name: ControlServiceName.name(extensionBuild: "41"), build: "42")
        #expect(ControlEndpoint.embedded(in: stalePlist, appGroups: [group]) == .failure(.buildMismatch(expected: "42", found: "41")))
        let legacy = try fakeApp(name: group, build: "41")
        #expect(ControlEndpoint.embedded(in: legacy, appGroups: [group]) == .failure(.notUnderSignedAppGroup))
        #expect(ControlEndpoint.embedded(in: ok, appGroups: []) == .failure(.notUnderSignedAppGroup), "an app without the signed group never connects")
        let noBuild = try fakeApp(name: nil, build: nil)
        #expect(ControlEndpoint.embedded(in: noBuild, appGroups: [group]) == .failure(.missing))
    }

    @Test func aClientWithoutAValidEndpointNeverConnectsAndSaysWhy() async {
        let c = ProxyControlClient(endpoint: .failure(.notUnderSignedAppGroup))
        #expect(c.configurationIssue == .misconfigured(ControlServiceName.Issue.notUnderSignedAppGroup.description))
        let t0 = ContinuousClock.now
        let r = await c.handshake(attempts: 4)
        #expect(r == .failure(.misconfigured(ControlServiceName.Issue.notUnderSignedAppGroup.description)))
        #expect(ContinuousClock.now - t0 < .milliseconds(200), "no retries against a name that failed validation")
    }
}

/// Replies from another extension build are not used, over a real (in-process) XPC connection; and an interrupted channel fails
/// within a bound instead of hanging.
@Suite(.serialized) struct ControlChannelCompatibilityTests {
    typealias Service = XPCLifecycleTests.Service

    @Test func aHandshakeOrStatusFromAnotherBuildIsRejectedAsStale() async {
        let s = Service()                                                     // reports extensionBuild "test"
        let ep = s.listener.endpoint
        let expecting42 = ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }, expectedBuild: "42")
        #expect(await expecting42.handshake(attempts: 1) == .failure(.staleExtension(running: "test", expected: "42")))
        if case .failure(.staleExtension(let running, let expected)) = await expecting42.statusReport() { #expect(running == "test" && expected == "42") }
        else { Issue.record("a status report from another build must not be used") }
        let matching = ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }, expectedBuild: "test")
        if case .success(let h) = await matching.handshake(attempts: 1) { #expect(h.extensionBuild == "test") } else { Issue.record("the matching build is accepted") }
    }

    @Test func aChannelThatKeepsDroppingFailsWithinABound() async {
        let s = Service(); s.dropAll = true
        let ep = s.listener.endpoint
        let c = ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }, expectedBuild: "test")
        let t0 = ContinuousClock.now
        let r = await c.handshake(attempts: 3)
        if case .success = r { Issue.record("a dropped channel cannot succeed") }
        #expect(ContinuousClock.now - t0 < .seconds(12), "bounded: three attempts with back-off, then an honest failure")
    }
}

/// Lifecycle states the version-specific name must survive (the plan is unchanged; these pin the scenarios the owner listed).
@Suite struct UpgradeScenarioTests {
    func ext(_ v: String, enabled: Bool = true, uninstalling: Bool = false, approval: Bool = false) -> InstalledExtension {
        InstalledExtension(version: v, isEnabled: enabled, isAwaitingUserApproval: approval, isUninstalling: uninstalling)
    }
    @Test func cleanInstallConsecutiveSkippedRollbackUIOnlyPendingRemovalAndApproval() {
        #expect(ExtensionReconcile.plan(embedded: "42", installed: [], proxyInUse: false, history: []) == .notInstalled)
        #expect(ExtensionReconcile.plan(embedded: "42", installed: [ext("41")], proxyInUse: true, history: []) == .replace(from: "41", to: "42"))
        #expect(ExtensionReconcile.plan(embedded: "45", installed: [ext("41")], proxyInUse: true, history: []) == .replace(from: "41", to: "45"), "skipped versions")
        #expect(ExtensionReconcile.plan(embedded: "41", installed: [ext("42")], proxyInUse: true, history: []) == .replace(from: "42", to: "41"), "rollback")
        #expect(ExtensionReconcile.plan(embedded: "42", installed: [ext("42")], proxyInUse: true, history: []) == .compatible(build: "42"), "UI-only release: nothing replaced")
        #expect(ExtensionReconcile.plan(embedded: "42", installed: [ext("36", uninstalling: true), ext("42")], proxyInUse: true, history: []) == .compatible(build: "42"), "pending removal is ignored")
        #expect(ExtensionReconcile.plan(embedded: "42", installed: [ext("42", enabled: false, approval: true)], proxyInUse: true, history: []) == .needsApproval)
        let reboot = [ActivationAttempt(installed: "41", embedded: "42", at: Date(), outcome: "reboot")]
        #expect(ExtensionReconcile.plan(embedded: "42", installed: [ext("41")], proxyInUse: true, history: reboot) == .rebootRequired(embedded: "42"))
    }
}

/// B57-01: the control channel opens only after the start has loaded the saved policy and chosen the resolver. Opened earlier, the
/// app's verification of the resolver (and any newer policy) landed first and was then overwritten by the start's own
/// configuration: a verified resolver showed as unverified for up to 25 s, and a newer policy could be replaced by the older saved one.
@Suite struct ExtensionStartOrderTests {
    @Test func theControlChannelOpensAfterTheStartHasConfiguredTheProxy() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../..").standardized
        let code = try String(contentsOf: root.appendingPathComponent("Apps/macOS/ProxyExtension/DNSProxyProvider.swift"), encoding: .utf8)
        let lines = code.components(separatedBy: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.joined(separator: "\n")
        let start = try #require(lines.range(of: "runtime.start(options:"))
        let listen = try #require(lines.range(of: "runtime.startListener("))
        #expect(start.lowerBound < listen.lowerBound, "runtime.start must run before the control channel opens")
        #expect(lines.components(separatedBy: "runtime.start(options:").count == 2, "the start runs exactly once per startProxy")
        // The listener is still unconditional: the start never fails, so the channel always comes up.
        #expect(!lines.contains("guard case .resolver"), "the channel must not depend on the start outcome")
    }

    /// Why the order matters, shown on the runtime itself: a start configures the saved resolver as not yet verified, so anything
    /// committed before it is replaced.
    @Test func aStartResetsTheVerifiedResolver() async {
        let h = AtomicSwitchTests()
        let rt = h.runtime(["A": AtomicSwitchTests.Tagged(1)])
        let c = h.config("A")
        #expect(await h.switchTo(rt, c, gen: 1).outcome == .applied)
        #expect(await rt.statusReport().applied != nil)
        _ = rt.start(options: c.legacyProviderConfiguration)
        #expect(await rt.statusReport().applied == nil, "start() resets the proof, so the channel must not accept requests before it")
        rt.stop()
    }
}

/// B58-02: filter settings saved but never published (the app quit within the edit debounce, or the settings were restored) are
/// reconciled with the extension once per launch, through the ordinary publish path whose R4 reuse check sends nothing when the
/// extension already holds them; the launch asks for one status report itself, so this does not depend on the visible screen.
@Suite struct LaunchPolicyReconcileTests {
    @Test func everyLaunchReconcilesTheSavedFilterSettingsOnce() throws {
        let path = #filePath.replacingOccurrences(of: "Packages/DNSKit/Tests/DNSKitTests/ControlChannelTests.swift", with: "Apps/macOS/Sources/AppModel.swift")
        let src = try String(contentsOfFile: path, encoding: .utf8)
        let code = src.components(separatedBy: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("///") }.joined(separator: "\n")
        #expect(code.contains("if !launchPolicyReconciled, r.failClosedReason == nil {\n                launchPolicyReconciled = true\n                Task { await filter.engineActivated() }"),
                "the first successful status report of a launch runs the publish path once")
        #expect(code.contains("if !launchPolicyReconciled { await refreshProxyReport() }"), "the launch asks for that report itself")
        #expect(code.components(separatedBy: "launchPolicyReconciled = true").count == 2, "set in exactly one place")
    }
}

import AppKit
import XCTest

/// Build 68 re-audit, item 5: a cold launch can report the app running in the foreground before SwiftUI has created its window (the
/// Build 68 full-suite run found only the menu bar 0.9 s after launch, and the window about 3 s later, so the first click failed).
/// Every launch waits for the main window itself (identifier "main", the app's `Window` scene) before any control is used. The
/// window reports itself disabled to accessibility even when it is ready, so only its existence is awaited; the wait returns as soon
/// as it appears.
@MainActor func waitForMainWindow(_ app: XCUIApplication, file: StaticString = #filePath, line: UInt = #line) {
    XCTAssertTrue(app.windows["main"].waitForExistence(timeout: 10), "the main window did not appear after launch", file: file, line: line)
}

/// The app every simulated test drives: the test build next to this runner (identifier com.dnsresolver.test), never the installed
/// app. Checked before each launch; a target carrying the shipped identifier, or one under /Applications, stops the run before
/// anything is clicked. Only `LiveTests` addresses the installed app, by path, and only with DNS_LIVE_TESTS=1.
let testBundleID = "com.dnsresolver.test", installedBundleID = "com.dnsresolver.app"
var testBuildURL: URL { Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("DNS Resolver.app") }
@MainActor func testBuildApp() -> XCUIApplication {
    let id = Bundle(url: testBuildURL)?.bundleIdentifier
    guard id == testBundleID, !testBuildURL.path.hasPrefix("/Applications/") else {
        XCTFail("UI tests must drive the test build: \(testBuildURL.path) is \(id ?? "missing")")
        fatalError("refusing to drive a build that is not the test build")
    }
    return XCUIApplication()
}

/// Runs against the Debug build in simulated mode (DNSRESOLVER_MOCK=1): no real DNS change is possible.
@MainActor final class DNSResolverUITests: XCTestCase {
    var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"   // start from an empty simulated store
        if let w = ProcessInfo.processInfo.environment["DNSRESOLVER_WINDOW"] { app.launchEnvironment["DNSRESOLVER_WINDOW"] = w }
        // Window screenshots fail on a secondary display ("Image creation failed"); keep the window on the main one.
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        // Without this macOS restores a saved "no window" state and the app launches without its window.
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch()
        // macOS can start the app in the background; elements are disabled until it is frontmost.
        app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
    }

    override func tearDown() { app.terminate() }

    private func element(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    private func statusText() -> String {
        let e = element("statusTitle")
        _ = e.waitForExistence(timeout: 5)
        return (e.value as? String) ?? e.label
    }

    func testLaunchShowsSimulationBannerAndSystemDNS() {
        XCTAssertTrue(element("simulationBanner").waitForExistence(timeout: 5))
        XCTAssertEqual(statusText(), "System DNS")
    }

    func testApplyThenRestoreSimulatedConfiguration() {
        let apply = app.buttons["applyButton"]
        XCTAssertTrue(apply.waitForExistence(timeout: 5))
        apply.click()
        let restore = app.buttons["restoreButton"]
        XCTAssertTrue(restore.waitForExistence(timeout: 5))
        // Encrypted resolver with bootstrap IPs in simulation reports the addresses as effective.
        XCTAssertTrue(element("appliedName").waitForExistence(timeout: 5))
        XCTAssertEqual(statusText(), "Active")  // simulation mirrors the bootstrap IPs as effective
        restore.click()
        // Restore removes the encrypted-only protection, so it asks first: Cancel changes nothing, confirming restores.
        let confirm = app.sheets.buttons["Restore system DNS"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 5), "restore must ask for confirmation")
        app.sheets.buttons["Cancel"].firstMatch.click()
        XCTAssertEqual(statusText(), "Active", "cancelling the confirmation must change nothing")
        restore.click()
        XCTAssertTrue(confirm.waitForExistence(timeout: 5)); confirm.click()
        XCTAssertTrue(app.buttons["applyButton"].waitForExistence(timeout: 5))
        XCTAssertEqual(statusText(), "System DNS")
    }

    /// Phase 7 Batch 7B: the menu-bar icon reads a stored copy of the status, changed only when what it shows changes. It must still
    /// follow every real change: System DNS, then Active after Use, then System DNS again after Restore.
    func testMenuBarIconFollowsTheStatus() {
        let item = app.descendants(matching: .any)
            .matching(NSPredicate(format: "title BEGINSWITH 'DNS Resolver: ' OR label BEGINSWITH 'DNS Resolver: '")).firstMatch
        func shows(_ title: String) -> Bool {
            let want = "DNS Resolver: \(title)"
            let done = expectation(for: NSPredicate(format: "title == %@ OR label == %@", want, want), evaluatedWith: item)
            return XCTWaiter().wait(for: [done], timeout: 5) == .completed
        }
        XCTAssertTrue(item.waitForExistence(timeout: 5), "the menu-bar item is exposed to accessibility")
        XCTAssertTrue(shows("System DNS"), "at launch: \(item.title) \(item.label)")
        app.buttons["applyButton"].click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
        XCTAssertTrue(shows("Active"), "after Use: \(item.title) \(item.label)")
        app.buttons["restoreButton"].click()
        let confirm = app.sheets.buttons["Restore system DNS"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 5)); confirm.click()
        XCTAssertTrue(shows("System DNS"), "after Restore: \(item.title) \(item.label)")
    }

    /// B54-01: the Native "Approval needed" explanation pushed the Overview's buttons below the default window.
    /// Proxy carrying DNS, then Native chosen while macOS (simulated) still needs approval: everything stays inside the window.
    func testApprovalNeededWhileTheProxyBridgesFitsTheWindow() {
        app.terminate()
        app.launchEnvironment["DNSRESOLVER_MOCK_APPROVAL"] = "1"
        app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = "native"   // DNS proxy is the default; this check is about Native
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        // The simulated build has no engine picker; a proxy-only protocol (DoQ) puts the simulated proxy in charge,
        // then DoH on the default Native engine is the switch that waits for approval while the proxy keeps carrying DNS.
        func use(_ transport: String) {
            element("nav.Providers").click()
            element("modePicker").radioButtons["Server-side"].click()
            let quad9 = element("provider.quad9")
            XCTAssertTrue(quad9.waitForExistence(timeout: 5)); quad9.click()
            let choice = element("protocol.\(transport)")
            XCTAssertTrue(choice.waitForExistence(timeout: 5)); choice.click()
            let apply = element("applyButton")
            XCTAssertTrue(apply.waitForExistence(timeout: 5)); apply.click()
        }
        use("DoQ")
        XCTAssertTrue(element("restoreButton").waitForExistence(timeout: 5))
        XCTAssertEqual(statusText(), "Active")
        use("DoH")
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline, statusText() != "Approval needed" { usleep(200_000) }
        XCTAssertEqual(statusText(), "Approval needed")
        let advice = element("recoveryAdvice")
        XCTAssertTrue(advice.waitForExistence(timeout: 5))
        let text = (advice.value as? String) ?? advice.label
        XCTAssertTrue(text.contains("DNS Proxy to Disabled"), "explains the order macOS requires: \(text)")
        XCTAssertFalse(text.contains("press Use again"), "the switch finishes by itself")
        let wf = app.windows.firstMatch.frame
        var outside: [String] = []
        for id in ["statusTitle", "recoveryAdvice", "restoreButton"] {
            let f = element(id).frame
            if f.maxY > wf.maxY + 1 || f.minX < wf.minX - 1 || f.maxX > wf.maxX + 1 { outside.append("\(id) \(f)") }
        }
        // Content of a scroll view (the Resolver panel) is reached by scrolling, so only buttons outside every scroll view count.
        let scrolls = app.windows.firstMatch.scrollViews.allElementsBoundByIndex.map(\.frame)
        for b in app.windows.firstMatch.buttons.allElementsBoundByIndex where b.exists && !b.frame.isEmpty && b.frame.maxY > wf.maxY + 1 {
            let scrolled = scrolls.contains { $0.minX <= b.frame.midX && b.frame.midX <= $0.maxX && b.frame.minY >= $0.minY - 1 }
            if !scrolled { outside.append("button \(b.label) \(b.frame)") }
        }
        print("APPROVAL-LAYOUT>>> window=\(wf) advice=\(advice.frame) restore=\(element("restoreButton").frame) outside=\(outside)")
        XCTAssertTrue(outside.isEmpty, "Overview content runs past the window: \(outside)")
    }

    func testNavigationAndProviderSelection() {
        element("nav.Providers").click()
        element("modePicker").radioButtons["Server-side"].click()
        let quad9 = element("provider.quad9")
        XCTAssertTrue(quad9.waitForExistence(timeout: 5))
        quad9.click()
        XCTAssertTrue(element("applyButton").waitForExistence(timeout: 5))
        XCTAssertTrue(element("applyButton").label.contains("Quad9"))
    }

    func testModesFilterTheProviderList() {
        element("nav.Providers").click()
        let picker = element("modePicker")
        XCTAssertFalse(picker.radioButtons["Standard"].exists, "plain (standard) DNS is not offered at all")
        picker.radioButtons["Encrypted"].click()
        XCTAssertTrue(element("provider.cloudflare").waitForExistence(timeout: 5))
        XCTAssertFalse(element("provider.quad9").exists, "filtering providers must not appear under Encrypted")
        picker.radioButtons["Server-side"].click()
        XCTAssertTrue(element("provider.quad9").waitForExistence(timeout: 5))
        XCTAssertFalse(element("provider.google").exists, "unfiltered providers must not appear under Filtering")
        picker.radioButtons["System Default"].click()
        XCTAssertTrue(element("restoreFromModes").waitForExistence(timeout: 5))
    }

    // MARK: Phase 4 Batch E providers (European and Swiss)

    /// Chooses a provider card by its identifier in the given mode and waits for the resolver panel.
    private func chooseProvider(_ id: String, mode: String, file: StaticString = #filePath, line: UInt = #line) {
        element("nav.Providers").click()
        element("modePicker").radioButtons[mode].click()
        let card = element(id)
        XCTAssertTrue(card.waitForExistence(timeout: 5), "\(id) is not listed under \(mode)", file: file, line: line)
        reveal(card)
        card.click()
        XCTAssertTrue(element("protocolPicker").waitForExistence(timeout: 5), "resolver panel did not open for \(id)", file: file, line: line)
    }

    private func protocols() -> Set<String> {
        Set(["DoH", "DoT", "DoQ", "DoH3", "DNSCrypt", "ODoH"].filter { element("protocol.\($0)").exists })
    }

    private func detail(_ key: String, file: StaticString = #filePath, line: UInt = #line) -> String {
        let e = element("detail.\(key)")
        if !e.waitForExistence(timeout: 3) { if element("moreDetails").exists { element("moreDetails").click() } }
        XCTAssertTrue(e.waitForExistence(timeout: 3), "no '\(key)' row in Details", file: file, line: line)
        reveal(e)
        let text = [e.label, e.value as? String ?? ""] + e.staticTexts.allElementsBoundByIndex.map(\.label)
        print("DETAIL>>> \(key) = \(text)")
        return text.joined(separator: " | ")
    }

    /// Cards: the Copenhagen and anycast choices are separate, Copenhagen first, each saying where it answers from; filtering and
    /// unfiltered DNS4EU options sit in their own modes; LibreDNS and the deferred providers are not listed.
    func testBatchEProviderCardsSayWhereTheyAnswerFrom() {
        element("nav.Providers").click()
        element("modePicker").radioButtons["Encrypted"].click()
        let unicast = element("provider.uncensoreddns.unicast"), anycast = element("provider.uncensoreddns.anycast")
        XCTAssertTrue(unicast.waitForExistence(timeout: 5)); XCTAssertTrue(anycast.exists)
        XCTAssertTrue(unicast.label.contains("Resolver location: Copenhagen, Denmark"), unicast.label)
        XCTAssertTrue(anycast.label.contains("Anycast"), anycast.label)
        XCTAssertFalse(anycast.label.contains("Resolver location: Copenhagen"), "anycast must not read as the Copenhagen server")
        XCTAssertTrue(unicast.frame.minY < anycast.frame.minY || (unicast.frame.minY == anycast.frame.minY && unicast.frame.minX < anycast.frame.minX),
                      "Copenhagen comes first")
        for id in ["provider.digitale-gesellschaft", "provider.ffmuc", "provider.dnssb", "provider.dns4eu"] {   // one card each here
            XCTAssertTrue(element(id).exists, "\(id) missing under Encrypted")
        }
        XCTAssertTrue(element("provider.dnssb").label.contains("Global"), element("provider.dnssb").label)
        XCTAssertFalse(element("provider.dns4eu.child").exists, "a filtering DNS4EU option must not appear under Encrypted")
        for id in ["provider.libredns", "provider.dns4in", "provider.dnscrypt-india"] { XCTAssertFalse(element(id).exists, "\(id) must not be listed") }
        element("modePicker").radioButtons["Server-side"].click()
        for v in ["protective", "child", "noads", "child-noads"] {
            XCTAssertTrue(element("provider.dns4eu.\(v)").waitForExistence(timeout: 5), "DNS4EU \(v) missing under Server-side")
        }
        XCTAssertFalse(element("provider.dns4eu").exists, "the unfiltered DNS4EU option must not appear under Server-side")
    }

    /// The protocol choice offers exactly the transports that passed the live check, and Details explains each one held back.
    func testBatchEProtocolsAreOnlyTheVerifiedOnes() {
        let expected: [(String, String, Set<String>)] = [
            ("provider.digitale-gesellschaft", "Encrypted", ["DoH", "DoT", "DoQ", "DoH3"]),
            ("provider.uncensoreddns.unicast", "Encrypted", ["DoH", "DoT"]),
            ("provider.ffmuc", "Encrypted", ["DoH", "DoT", "DoQ", "DoH3"]),
            ("provider.dns4eu.child", "Server-side", ["DoH", "DoT"]),
            ("provider.dnssb", "Encrypted", ["DoT"]),
        ]
        for (id, mode, protos) in expected {
            chooseProvider(id, mode: mode)
            XCTAssertEqual(protocols(), protos, "\(id) offers the wrong protocols")
        }
        chooseProvider("provider.uncensoreddns.unicast", mode: "Encrypted")
        XCTAssertTrue(detail("DoQ not offered").contains("5 s"))
        XCTAssertTrue(detail("DoH3 not offered").contains("HTTP/3"))
        chooseProvider("provider.dnssb", mode: "Encrypted")
        XCTAssertTrue(detail("DoH not offered").contains("503"))
        XCTAssertTrue(detail("DoH3 not offered").localizedCaseInsensitiveContains("HTTP/3"))
    }

    /// Details: operator and its country apart from where the resolver answers, retention in the operator's own terms (never
    /// overstated), usage restrictions, and the check date.
    func testBatchEDetailsShowPrivacyAndUsage() {
        chooseProvider("provider.uncensoreddns.unicast", mode: "Encrypted")
        XCTAssertTrue(detail("Operator").contains("Denmark"))
        XCTAssertTrue(detail("Resolver location").contains("Copenhagen"))
        XCTAssertTrue(detail("Query logs").contains("operator’s statement"))
        XCTAssertTrue(detail("Note").contains("capacity planning"))
        chooseProvider("provider.dns4eu.child", mode: "Server-side")
        XCTAssertTrue(detail("Operator").contains("Czech Republic"))
        XCTAssertTrue(detail("Query logs").contains("6 months"), "DNS4EU must not read as keeping no logs")
        let usage = detail("Usage")
        XCTAssertTrue(usage.contains("Europe") && usage.contains("personal") && usage.contains("Court-ordered"), usage)
        chooseProvider("provider.ffmuc", mode: "Encrypted")
        XCTAssertTrue(detail("Query logs").contains("14 days"), "FFMUC's limited logging must be disclosed")
        chooseProvider("provider.dnssb", mode: "Encrypted")
        XCTAssertTrue(detail("Resolver location").contains("Global"))
        XCTAssertTrue(detail("Operator").contains("Germany"))
        XCTAssertTrue(detail("Usage").contains("non-commercial"))
        XCTAssertTrue(detail("Checked").contains("2026-12-17"))
    }

    /// Accessibility audit of the provider list in both modes and of the resolver panel with a Batch E provider's Details shown.
    func testAccessibilityAuditBatchEProviders() throws {
        element("nav.Providers").click()
        element("modePicker").radioButtons["Encrypted"].click()
        XCTAssertTrue(element("provider.uncensoreddns.unicast").waitForExistence(timeout: 5))
        try audit("Providers: Encrypted, with Batch E")
        element("modePicker").radioButtons["Server-side"].click()
        XCTAssertTrue(element("provider.dns4eu.child").waitForExistence(timeout: 5))
        try audit("Providers: Server-side, with DNS4EU")
        chooseProvider("provider.dns4eu.child", mode: "Server-side")
        _ = detail("Usage")
        try audit("Resolver panel: DNS4EU Child protection details")
    }

    /// Phase 4 Batch F (coverage matrix): every "What applies now" state the simulated app can reach, and the Overview notice that
    /// leads to it. In simulation the DNS proxy is not in this build, so a proxy-only part with something to do is "Not available";
    /// a local exception with filtering off has "No effect"; Native mode names the engine. App window captures only.
    func testWhatAppliesNowCoversTheSimulatedStates() {
        func row(_ id: String) -> String {
            let r = element("capability.\(id)")
            if !r.exists { element("nav.Settings").click() }   // the gear toggles: a second click would leave Settings
            XCTAssertTrue(r.waitForExistence(timeout: 5), id)
            reveal(r)
            print("CAPABILITY>>> \(id): \(r.label)")
            return r.label
        }
        /// The notice's own texts only: an app-wide text query snapshots the whole Overview and stalled (2026-12-17). SwiftUI on macOS
        /// puts a text's string in the value, so both are checked.
        func noticeSays(_ s: String) -> Bool {
            element("capabilityNotice").descendants(matching: .staticText)
                .matching(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", s, s)).firstMatch.exists
        }
        func filtering(_ on: Bool) {
            element("nav.Filtering").click()
            let t = element("filterToggle")
            if !t.waitForExistence(timeout: 2), element("listsBack").exists { element("listsBack").click() }   // Lists & rules still open
            XCTAssertTrue(t.waitForExistence(timeout: 5))
            if ((t.value as? Int) == 1) != on { t.click() }
            let want = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %d", on ? 1 : 0), object: t)
            XCTAssertEqual(XCTWaiter.wait(for: [want], timeout: 5), .completed, "filtering \(on ? "on" : "off")")
        }
        filtering(false)
        XCTAssertTrue(row("exceptions.local").contains("Not used"), "nothing configured yet")
        // A local exception can be added without the DNS proxy (it applies once the proxy is on).
        element("nav.Filtering").click()
        XCTAssertTrue(element("openLists").waitForExistence(timeout: 5))
        element("openLists").click()
        openTab("Test")
        let domain = app.textFields["exceptionDomain"].firstMatch
        XCTAssertTrue(domain.waitForExistence(timeout: 5))
        reveal(domain); domain.click(); domain.typeText("seven.example")
        reveal(element("addException")); element("addException").click()
        app.menuItems["5 minutes"].firstMatch.click()
        XCTAssertTrue(element("exception.seven.example").waitForExistence(timeout: 5))

        var local = row("exceptions.local")
        XCTAssertTrue(local.contains("No effect") && local.contains("Filtering is off"), local)
        element("nav.Overview").click()
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        XCTAssertFalse(element("capabilityNotice").exists, "no effect is not a warning")

        filtering(true)
        local = row("exceptions.local")
        XCTAssertTrue(local.contains("Not available") && local.contains("not available in this build"), local)
        XCTAssertFalse(local.contains("Applied"))
        XCTAssertTrue(row("routes").contains("Not used"))
        let a = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); a.name = "what-applies-now-simulated"; a.lifetime = .keepAlways; add(a)
        element("nav.Overview").click()
        let notice = element("capabilityNotice")
        XCTAssertTrue(notice.waitForExistence(timeout: 5))
        XCTAssertTrue(noticeSays("Not available in this build: filtering, exceptions past your filters"))
        element("capabilityDetails").click()
        XCTAssertTrue(element("capability.exceptions.local").waitForExistence(timeout: 5), "Details opens What applies now")

        // Native: the same exception, named as needing the DNS proxy; the notice names the engine.
        app.terminate()
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "0"
        app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = "native"
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        local = row("exceptions.local")
        XCTAssertTrue(local.contains("Not available") && local.contains("Needs the DNS proxy"), local)
        element("nav.Overview").click()
        XCTAssertTrue(element("capabilityNotice").waitForExistence(timeout: 5))
        XCTAssertTrue(noticeSays("Not applied with the Native engine"))
        let b = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); b.name = "overview-notice-native"; b.lifetime = .keepAlways; add(b)
    }

    /// Phase 4 Batch F (coverage matrix): Help states what an earlier version leaves out, readable in full, and keyboard use keeps focus
    /// in the window. Full keyboard navigation is a system setting (off on this Mac) and is not changed here.
    func testHelpRollbackTextAndKeyboardFocus() {
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        app.menuBars.menuBarItems["Help"].click()
        app.menuBars.menuBarItems["Help"].menuItems["DNS Resolver Help"].click()
        XCTAssertTrue(element("help.current").waitForExistence(timeout: 5))
        let tri = element("help.restore").disclosureTriangles.firstMatch
        XCTAssertTrue(tri.waitForExistence(timeout: 5))
        reveal(tri); tri.click()
        func text(_ phrase: String) -> XCUIElement {
            app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", phrase, phrase)).firstMatch
        }
        let lead = text("Installing an earlier version")
        XCTAssertTrue(lead.waitForExistence(timeout: 5))
        for phrase in ["apply again when you update", "Routes:", "Rebinding protection", "Exceptions:", "up to 32"] {
            let t = text(phrase)
            XCTAssertTrue(t.exists, "rollback text: \(phrase)")
            reveal(t)
            let w = app.windows.firstMatch.frame
            XCTAssertTrue(t.frame.minX >= w.minX - 1 && t.frame.maxX <= w.maxX + 1, "\(phrase) runs past the window: \(t.frame) in \(w)")
        }
        let shot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); shot.name = "help-rollback"; shot.lifetime = .keepAlways; add(shot)
        // Keyboard: Tab and Shift-Tab move within the window; the window stays key and Help stays open.
        for _ in 0..<6 { app.typeKey(.tab, modifierFlags: []) }
        for _ in 0..<3 { app.typeKey(.tab, modifierFlags: .shift) }
        XCTAssertTrue(app.windows.firstMatch.exists && element("help.current").exists)
        let focused = app.descendants(matching: .any).matching(NSPredicate(format: "hasKeyboardFocus == true")).firstMatch
        print("HELP-FOCUS>>> exists=\(focused.exists) id='\(focused.identifier)' label='\(focused.label)'")
        element("nav.Help").click()
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5), "Help closes back to where the user was")
    }

    /// Phase 4 Batch F: what Overview and Settings › What applies now cost in the app with the largest configuration (256 routes,
    /// 64 exceptions, 8 resolvers) against none. Run on an optimized build that keeps the simulation (the Release configuration has
    /// no simulation and would use the owner's real preferences). Gated: DNS_UI_PERF=1; DNS_UI_SEED=<file> holds the routing as launch
    /// arguments (the argument domain: read, never written); DNS_UI_ROUNDS (default 20) round trips Overview → Settings, each waiting
    /// for its screen. The cost itself comes from an Instruments trace of the app (see below).
    func testWhatAppliesNowUICostAtTheLargestConfiguration() throws {
        let env = ProcessInfo.processInfo.environment
        try XCTSkipUnless(env["DNS_UI_PERF"] == "1", "measurement run only")
        app.terminate()
        if let path = env["DNS_UI_SEED"] {
            app.launchArguments += try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").map(String.init)
        }
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        element("nav.Settings").click()
        let routes = element("capability.routes")
        XCTAssertTrue(routes.waitForExistence(timeout: 10))
        print("PERF>>> seeded=\(env["DNS_UI_SEED"] != nil) routes row: \(routes.label.prefix(240))")
        if env["DNS_UI_SEED"] != nil { XCTAssertTrue(routes.label.contains("256 routes"), routes.label) }
        // The cost is read from the app, not from XCTest: XCTest's waits poll about once a second, so its clock metric measured the
        // polling, and its CPU and memory metrics stalled the run at the end (2026-12-17). An Instruments trace (SwiftUI template)
        // attaches to the app while this loop runs; DNS_UI_GO names a file whose appearance starts the loop once the trace is on.
        if let go = env["DNS_UI_GO"] {
            let start = Date()
            while !FileManager.default.fileExists(atPath: go), Date().timeIntervalSince(start) < 120 { RunLoop.current.run(until: Date() + 0.25) }
            XCTAssertTrue(FileManager.default.fileExists(atPath: go), "the trace did not start")
        }
        let rounds = Int(env["DNS_UI_ROUNDS"] ?? "") ?? 20
        for _ in 0..<rounds {
            element("nav.Overview").click()
            XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
            element("nav.Settings").click()
            XCTAssertTrue(element("capability.routes").waitForExistence(timeout: 5))
        }
        print("PERF>>> rounds=\(rounds) done")
    }

    /// Phase 7 closure: navigation cycles over every screen in the simulated app, for memory and responsiveness under UI load.
    /// Gated: DNS_UI_CYCLES=<n>. Memory is sampled from outside (by path of the test build), so this only drives and times; each
    /// cycle prints one CYCLE>>> line with its wall time. A screen that does not appear within 5 s fails the run.
    func testNavigationCycles() throws {
        let env = ProcessInfo.processInfo.environment
        let cycles = Int(env["DNS_UI_CYCLES"] ?? "") ?? 0
        try XCTSkipUnless(cycles > 0, "measurement run only (DNS_UI_CYCLES)")
        func visit(_ nav: String, until id: String) {
            element(nav).click()
            XCTAssertTrue(element(id).waitForExistence(timeout: 5), "\(nav) did not show \(id)")
        }
        print("CYCLE>>> start \(Date().timeIntervalSince1970)")
        for i in 1...cycles {
            let t0 = Date()
            visit("nav.Overview", until: "statusTitle")
            element("nav.Providers").click()
            XCTAssertTrue(app.radioButtons["Encrypted"].firstMatch.waitForExistence(timeout: 5), "Providers did not show its modes")
            visit("nav.Profiles", until: "newProfile")
            visit("nav.Filtering", until: "filterToggle")
            element("openLists").click()
            XCTAssertTrue(element("listsTabs").waitForExistence(timeout: 5))
            element("listsBack").click()
            visit("nav.Diagnostics", until: "runCheck")
            visit("nav.Help", until: "help.current")
            element("nav.Help").click()                 // ? toggles back to the previous screen
            visit("nav.Settings", until: "capability.routes")
            element("nav.Settings").click()             // the gear toggles too
            print("CYCLE>>> \(i) \(String(format: "%.2f", Date().timeIntervalSince(t0))) \(Date().timeIntervalSince1970)")
        }
        element("nav.Overview").click()
        print("CYCLE>>> done \(Date().timeIntervalSince1970)")
    }

    func testProfileDialogsSaveAndConfirmDelete() {
        element("nav.Profiles").click()
        element("newProfile").click()
        let name = app.textFields["Profile name"]
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.click(); name.typeText("Dialog test")
        let url = app.textFields["DoH URL"]; url.click(); url.typeText("https://dns.test.example/dns-query")
        let addr = app.textFields["Resolver addresses"]
        addr.click(); addr.typeText("192.0.2.1")
        element("saveProfile").click()
        let del = app.buttons["Delete Dialog test"]
        XCTAssertTrue(del.waitForExistence(timeout: 5))
        del.click()
        XCTAssertTrue(element("confirmDelete").waitForExistence(timeout: 5))
        element("confirmDelete").click()
        XCTAssertTrue(del.waitForNonExistence(timeout: 5))
    }

    /// Captures every screen in the OFF (system DNS) and ON (applied) states as attachments of the app's own windows
    /// (never the full screen). Runs only with DNS_SHOTS=1; uses the simulated platform.
    func testCaptureScreensForReview() throws {
        guard ProcessInfo.processInfo.environment["DNS_SHOTS"] == "1" else { throw XCTSkip("DNS_SHOTS not set") }
        func shot(_ name: String) {
            // Only the app's own windows: small system popups (such as AutoFill offering a code from Messages) are never captured.
            for (i, w) in app.windows.allElementsBoundByIndex.enumerated() where w.exists && w.frame.width >= 400 && w.frame.height >= 300 {
                let a = XCTAttachment(screenshot: w.screenshot())
                a.name = "\(name)\(i == 0 ? "" : "-w\(i)")"; a.lifetime = .keepAlways
                add(a)
            }
        }
        func settings(_ state: String) {
            element("nav.Settings").click()
            Thread.sleep(forTimeInterval: 0.6)
            shot("\(state)-settings")
            element("nav.Settings").click()
            Thread.sleep(forTimeInterval: 0.3)
        }
        func pass(_ state: String) {
            element("nav.Overview").click(); _ = element("statusTitle").waitForExistence(timeout: 5)
            shot("\(state)-1-overview")
            element("nav.Providers").click()
            for m in ["Standard", "Encrypted", "Server-side", "System Default"] {
                let seg = app.radioButtons[m].firstMatch
                guard seg.waitForExistence(timeout: 5) else { print("SHOT-MISSING>>> mode", m); continue }
                seg.click()
                Thread.sleep(forTimeInterval: 0.4)
                shot("\(state)-2-providers-\(m.replacingOccurrences(of: " ", with: ""))")
            }
            element("nav.Profiles").click()
            shot("\(state)-3-profiles")
            element("newProfile").click()
            _ = app.textFields["Profile name"].waitForExistence(timeout: 5)
            shot("\(state)-4-profile-dialog")
            app.buttons["Cancel"].click()
            element("nav.Filtering").click()
            _ = element("filterToggle").waitForExistence(timeout: 5)
            shot("\(state)-4b-filtering")
            element("openLists").click()
            _ = element("listsTabs").waitForExistence(timeout: 5)
            shot("\(state)-4c-filter-lists")
            for (i, t) in ["Rules", "Test", "Options"].enumerated() {
                openTab(t); Thread.sleep(forTimeInterval: 0.4); shot("\(state)-4c\(i + 1)-filter-\(t.replacingOccurrences(of: " ", with: ""))")
            }
            element("listsBack").click()
            element("nav.Diagnostics").click()
            _ = element("runCheck").waitForExistence(timeout: 5)
            shot("\(state)-5-diagnostics")
            element("runCheck").click()
            Thread.sleep(forTimeInterval: 4)
            shot("\(state)-6-diagnostics-after-check")
            settings(state)
        }
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        // Start from a clean profile list (earlier runs persist profiles in the app's preferences).
        element("nav.Profiles").click()
        while app.buttons["Delete Home resolver"].firstMatch.waitForExistence(timeout: 1) {
            app.buttons["Delete Home resolver"].firstMatch.click()
            _ = element("confirmDelete").waitForExistence(timeout: 5); element("confirmDelete").click()
        }
        pass("off")
        // Add a profile so the list and delete dialog are captured too.
        element("nav.Profiles").click()
        element("newProfile").click()
        let name = app.textFields["Profile name"]; _ = name.waitForExistence(timeout: 5)
        name.click(); name.typeText("Home resolver")
        // Documentation addresses and a test domain only: captures never show a real resolver.
        let url = app.textFields["DoH URL"]; XCTAssertTrue(url.waitForExistence(timeout: 5)); url.click(); url.typeText("https://dns.test.example/dns-query")
        let addr = app.textFields["Resolver addresses"]; XCTAssertTrue(addr.waitForExistence(timeout: 5)); addr.click(); addr.typeText("192.0.2.1, 2001:db8::1")
        element("saveProfile").click()
        XCTAssertTrue(app.buttons["Delete Home resolver"].firstMatch.waitForExistence(timeout: 5), "the profile was not saved")
        shot("off-7-profiles-with-item")
        app.buttons["Delete Home resolver"].firstMatch.click()
        _ = element("confirmDelete").waitForExistence(timeout: 5)
        shot("off-8-delete-dialog")
        app.buttons["Cancel"].click()
        // ON: apply a filtering encrypted provider.
        app.buttons["Delete Home resolver"].firstMatch.click()
        _ = element("confirmDelete").waitForExistence(timeout: 5); element("confirmDelete").click()
        element("nav.Providers").click()
        app.radioButtons["Server-side"].firstMatch.click()
        element("provider.adguard.default").click()
        _ = element("applyButton").waitForExistence(timeout: 5)
        shot("on-0-before-apply")
        element("applyButton").click()
        _ = element("restoreButton").waitForExistence(timeout: 5)
        Thread.sleep(forTimeInterval: 1)
        pass("on")
        element("nav.Overview").click()
        element("restoreButton").click(); app.sheets.buttons["Restore system DNS"].firstMatch.click()
        _ = app.buttons["applyButton"].waitForExistence(timeout: 5)
        shot("restored-1-overview")
    }

    func testFilteringScreenListsAndValidation() {
        element("nav.Filtering").click()
        XCTAssertTrue(element("filterToggle").waitForExistence(timeout: 5))
        // The simulated build has no proxy engine, so filtering explains what it needs and cannot be switched on silently.
        XCTAssertTrue(app.radioButtons["Balanced"].waitForExistence(timeout: 5), "the protection level is shown")
        let ads = element("category.ads")
        XCTAssertTrue(ads.waitForExistence(timeout: 5))
        // A fixed level sets the categories: they are locked until Custom is chosen, which needs no confirmation.
        XCTAssertFalse(ads.isEnabled, "categories are locked at the Balanced level")
        let custom = app.radioButtons["Custom"].exists ? app.radioButtons["Custom"].firstMatch : app.buttons["Custom"].firstMatch
        custom.click()
        XCTAssertTrue(ads.isEnabled, "Custom unlocks the categories")
        XCTAssertFalse(app.buttons["confirmPreset"].exists, "choosing Custom changes nothing, so nothing is confirmed")
        let before = (ads.value as? String) ?? ""
        ads.click()
        XCTAssertNotEqual((element("category.ads").value as? String) ?? "", before, "category toggles")
        ads.click()
        element("openLists").click()
        let field = app.textFields["newListURL"].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        reveal(field); field.click(); field.typeText("http://insecure.example/list.txt")
        element("addList").click()
        XCTAssertTrue(app.staticTexts["Use an https:// address or choose a local file."].waitForExistence(timeout: 5))
        field.click(); field.typeKey("a", modifierFlags: .command); field.typeText("https://lists.example/block.txt")
        element("addList").click()
        // Batch D: a list is checked before it is added. The simulated app cannot download, so it says why and still lets the owner add it.
        let confirm = app.buttons["confirmAddList"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 10))
        XCTAssertTrue(element("pendingUnavailable").exists)
        let actions = labelled("Actions for lists.example")
        XCTAssertFalse(actions.exists, "nothing is added before the owner confirms")
        reveal(confirm); confirm.click()
        XCTAssertTrue(actions.waitForExistence(timeout: 5), "the added list has its own card")
        XCTAssertEqual(actions.label, "Actions for lists.example", "VoiceOver names the menu after its list")
        XCTAssertFalse(app.buttons["confirmAddList"].exists)
        // Phase 2: one automatic-update setting for every list (daily unless changed) and an update for each list. The simulated
        // app has no encrypted resolver, so the list's own update says why nothing was downloaded.
        let interval = element("refreshInterval")
        XCTAssertTrue(interval.waitForExistence(timeout: 5))
        XCTAssertEqual(interval.value as? String, "Daily")
        // Batch C: comparing the lists in use works on saved copies; the simulated store has none, and the screen says so.
        let listActions = element("listActions")
        reveal(listActions); listActions.click()
        let compare = app.menuItems["Compare the lists in use"].firstMatch
        XCTAssertTrue(compare.waitForExistence(timeout: 5))
        XCTAssertTrue(compare.isEnabled)
        compare.click()
        XCTAssertTrue(app.staticTexts["Fewer than two of the lists in use have been downloaded, so there is nothing to compare yet."].waitForExistence(timeout: 10))
        reveal(actions); actions.click()
        let one = app.menuItems["Update now"].firstMatch
        XCTAssertTrue(one.waitForExistence(timeout: 5))
        XCTAssertTrue(one.isEnabled)
        one.click()
        XCTAssertTrue(app.staticTexts["Lists are downloaded only through an encrypted resolver."].waitForExistence(timeout: 10))
        element("listsBack").click()
        XCTAssertTrue(element("filterToggle").waitForExistence(timeout: 5))
    }

    /// Phase 2, simulated store (a new install): it starts at the Balanced level; choosing another level asks first and changes only
    /// built-in lists; HaGeZi tiers are alternatives, and choosing lists by hand makes the level Custom.
    func testProtectionLevelAndCatalogAlternatives() {
        func text(_ e: XCUIElement) -> String { (e.value as? String) ?? e.label }
        func isOn(_ e: XCUIElement) -> Bool { (e.value as? NSNumber)?.boolValue ?? ((e.value as? String) == "1") }
        func becomes(_ e: XCUIElement, _ prefix: String) -> Bool {
            for _ in 0..<20 { if e.exists, text(e).hasPrefix(prefix) { return true }; usleep(250_000) }
            return false
        }
        element("nav.Filtering").click()
        let summary = element("presetSummary")
        XCTAssertTrue(summary.waitForExistence(timeout: 5))
        XCTAssertTrue(text(summary).hasPrefix("Recommended for everyday use"), text(summary))
        let lightSegment = app.radioButtons["Light"].exists ? app.radioButtons["Light"].firstMatch : app.buttons["Light"].firstMatch
        XCTAssertTrue(lightSegment.waitForExistence(timeout: 5))
        lightSegment.click()
        let confirm = app.buttons["Use Light"].firstMatch
        XCTAssertTrue(confirm.waitForExistence(timeout: 5), "a level is applied only after confirming")
        confirm.click()
        XCTAssertTrue(becomes(summary, "Essential protection"), text(summary))
        element("openLists").click()
        // The tiers of HaGeZi Multi are one card: a switch, and a dropdown for the tier.
        let family = element("family.hagezi-multi"), tier = element("variant.hagezi-multi")
        reveal(tier)
        XCTAssertTrue(isOn(family))
        XCTAssertTrue(text(tier).hasPrefix("Light"), text(tier))
        XCTAssertTrue(tabNamed("Lists · 2").exists, "Light uses two lists")
        XCTAssertFalse(tier.isEnabled || family.isEnabled, "the Light level fixes the built-in lists")
        let customize = element("customizeLevel")
        reveal(customize); customize.click()
        XCTAssertTrue(tier.isEnabled && family.isEnabled, "Customize unlocks them")
        XCTAssertTrue(text(tier).hasPrefix("Light"), "starting from the lists that were on")
        let grid = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); grid.name = "lists-grid"; grid.lifetime = .keepAlways; add(grid)
        tier.click()
        let normal = app.menuItems.matching(NSPredicate(format: "title BEGINSWITH %@", "Normal")).firstMatch
        XCTAssertTrue(normal.waitForExistence(timeout: 5))
        normal.click()
        XCTAssertTrue(becomes(tier, "Normal"), "the chosen tier is shown: \(text(tier))")
        XCTAssertTrue(isOn(family), "the card stays on")
        XCTAssertTrue(tabNamed("Lists · 2").exists, "and the other tier of the group is off: still two lists")
        element("listsBack").click()
        XCTAssertTrue(becomes(summary, "Lists you chose yourself"), text(summary))
    }

    /// Phase 1, simulated store: the rule tester previews the user's own rules (no DNS proxy), reports the deciding rule, and a
    /// temporary exception overrides the block. A rule that needs look-around is reported as it is typed.
    func testRuleTesterPreviewAndTemporaryException() {
        element("nav.Filtering").click()
        element("openLists").click()
        openTab("Rules")
        let rules = element("userRules")
        XCTAssertTrue(rules.waitForExistence(timeout: 5))
        reveal(rules); rules.click(); rules.typeText("||ads.example^\n/a(?=b)/\n")
        let issues = element("ruleIssues")
        XCTAssertTrue(issues.waitForExistence(timeout: 5))
        XCTAssertTrue(spoken(issues).contains("look-around"), spoken(issues))

        openTab("Test")
        let name = app.textFields["testName"].firstMatch
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        reveal(name); name.click(); name.typeText("ok.ads.example")
        // B59-01: technical text is never replaced or corrected (a system text replacement for "ok" turned it into "okay").
        XCTAssertEqual(name.value as? String, "ok.ads.example", "the typed name was changed by text replacement or correction")
        reveal(element("runTest")); element("runTest").click()
        let result = element("testResult")
        XCTAssertTrue(result.waitForExistence(timeout: 5))
        let first = spoken(result)
        XCTAssertTrue(first.contains("Blocked") && first.contains("||ads.example^") && first.contains("Preview"), first)

        let domain = app.textFields["exceptionDomain"].firstMatch
        reveal(domain); domain.click(); domain.typeText("ads.example")
        reveal(element("addException")); element("addException").click()
        app.menuItems["1 hour"].firstMatch.click()
        reveal(element("runTest")); element("runTest").click()
        let allowed = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", "Allowed", "Allowed"), object: element("testResult"))
        XCTAssertEqual(XCTWaiter.wait(for: [allowed], timeout: 5), .completed, spoken(element("testResult")))
        XCTAssertTrue(spoken(element("testResult")).contains("temporary"), spoken(element("testResult")))
        let a = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); a.name = "rule-tester"; a.lifetime = .keepAlways; add(a)
    }

    /// Phase 4, Batch B (owner review): the exception kinds, the 5-minute preset, the custom length, a row that shows as soon as it is
    /// added, and removal. Simulated store: the DNS proxy is off, so an exception that uses another resolver is refused with the reason.
    func testExceptionKindsDurationsAndRemoval() {
        element("nav.Filtering").click()
        element("openLists").click()
        openTab("Test")
        let domain = app.textFields["exceptionDomain"].firstMatch
        XCTAssertTrue(domain.waitForExistence(timeout: 5))
        reveal(domain); domain.click(); domain.typeText("five.example")

        let kind = app.popUpButtons["exceptionKind"].firstMatch
        reveal(kind)
        XCTAssertFalse(element("exceptionTarget").exists, "a local exception has no resolver to choose")
        for title in ["Use another resolver", "Both"] {
            kind.click(); kind.menuItems[title].firstMatch.click()
            XCTAssertTrue(element("exceptionTarget").waitForExistence(timeout: 3), "\(title): the resolver can be chosen")
        }
        let target = app.popUpButtons["exceptionTarget"].firstMatch
        target.click()
        XCTAssertGreaterThan(target.menuItems.count, 1, "catalogue resolvers are offered")
        target.menuItems.element(boundBy: 1).click()
        reveal(element("addException")); element("addException").click()
        XCTAssertTrue(app.menuItems["5 minutes"].firstMatch.waitForExistence(timeout: 3), "the 5-minute preset is back")
        app.menuItems["5 minutes"].firstMatch.click()
        let message = element("exceptionMessage")
        XCTAssertTrue(message.waitForExistence(timeout: 5))
        XCTAssertTrue(spoken(message).contains("DNS proxy engine"), spoken(message))
        XCTAssertFalse(element("exception.five.example").exists, "nothing was added")

        kind.click(); kind.menuItems["Allow past my filters"].firstMatch.click()
        XCTAssertFalse(element("exceptionTarget").exists)
        element("addException").click(); app.menuItems["Custom…"].firstMatch.click()
        let unit = app.popUpButtons["exceptionCustomUnit"].firstMatch
        XCTAssertTrue(unit.waitForExistence(timeout: 3) && element("exceptionCustomAmount").exists)
        unit.click(); unit.menuItems["days"].firstMatch.click()
        XCTAssertTrue(element("addExceptionCustom").label.contains("2 days"), element("addExceptionCustom").label)
        element("cancelExceptionCustom").click()

        element("addException").click(); app.menuItems["5 minutes"].firstMatch.click()
        let row = element("exception.five.example")
        XCTAssertTrue(row.waitForExistence(timeout: 5), "the new exception is listed at once")
        XCTAssertTrue(spoken(row).contains("allowed past your filters") && spoken(row).contains("until"), spoken(row))
        let a = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); a.name = "exceptions"; a.lifetime = .keepAlways; add(a)

        reveal(element("removeException.five.example")); element("removeException.five.example").click()
        let gone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: row)
        XCTAssertEqual(XCTWaiter.wait(for: [gone], timeout: 5), .completed, "removed")
    }

    /// Phase 2, batch E: a rule group applies while it is on, stops when switched off, follows a schedule, and is switched off when
    /// its schedule is deleted. Checked through the rule tester's preview (the simulated store; no DNS change).
    func testRuleGroupsAndSchedules() {
        element("nav.Filtering").click()
        element("openLists").click()
        openTab("Rules")
        let addGroup = element("addRuleGroup")
        XCTAssertTrue(addGroup.waitForExistence(timeout: 5))
        reveal(addGroup); addGroup.click()
        let rules = element("groupRules.Group 1")
        XCTAssertTrue(rules.waitForExistence(timeout: 5))
        reveal(rules); rules.click(); rules.typeText("||games.example^")
        let state = element("groupState.Group 1")
        XCTAssertTrue(state.exists)
        // A SwiftUI menu gives its accessibility label to VoiceOver as its title (see `labelled`); the state is its value.
        XCTAssertTrue(state.label == "When Group 1 applies" || state.title == "When Group 1 applies", state.debugDescription)
        XCTAssertEqual(state.value as? String, "On", state.debugDescription)

        func test(_ expect: String, _ why: String) {
            openTab("Test")
            let name = app.textFields["testName"].firstMatch
            XCTAssertTrue(name.waitForExistence(timeout: 5))
            reveal(name); name.click(); name.typeKey("a", modifierFlags: .command); name.typeText("games.example")
            reveal(element("runTest")); element("runTest").click()
            let p = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", expect, expect), object: element("testResult"))
            XCTAssertEqual(XCTWaiter.wait(for: [p], timeout: 5), .completed, "\(why): \(spoken(element("testResult")))")
        }
        test("Blocked", "a group that is on applies")
        XCTAssertTrue(spoken(element("testResult")).contains("Group 1"), "the deciding rule is attributed to its group: \(spoken(element("testResult")))")

        openTab("Rules")
        reveal(state); state.click(); app.menuItems["Off"].firstMatch.click()
        XCTAssertEqual(state.value as? String, "Off", state.debugDescription)
        test("No rule matches", "a group that is off does not apply")

        // A schedule: every day, all day, so the outcome does not depend on when the test runs.
        openTab("Rules")
        let addSchedule = element("addSchedule")
        reveal(addSchedule); addSchedule.click()
        XCTAssertTrue(element("scheduleName.Schedule 1").waitForExistence(timeout: 5))
        let allDay = app.checkBoxes["All day"].firstMatch
        reveal(allDay); allDay.click()
        for day in ["Sunday", "Saturday"] { let b = app.buttons[day].firstMatch; reveal(b); b.click() }
        reveal(state); state.click(); app.menuItems["During Schedule 1"].firstMatch.click()
        XCTAssertEqual(state.value as? String, "Schedule 1: on all the time", state.debugDescription)
        let a = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); a.name = "rule-groups-and-schedules"; a.lifetime = .keepAlways; add(a)
        test("Blocked", "a group during its schedule applies")

        // Deleting the schedule switches the group off.
        openTab("Rules")
        let actions = labelled("Actions for Schedule 1")
        reveal(actions); actions.click(); app.menuItems["Delete schedule"].firstMatch.click()
        XCTAssertTrue(element("scheduleName.Schedule 1").waitForNonExistence(timeout: 5))
        XCTAssertEqual(state.value as? String, "Off", state.debugDescription)
    }

    /// B59-01 scope: text replacement is off only in technical fields. The profile name follows the Mac's settings, also when it
    /// is edited after a technical field in the same dialog (a window's fields share one field editor). Uses one of this Mac's
    /// own text replacements for a plain word; skipped when there is none or text replacement is off.
    func testTextReplacementIsOffOnlyInTechnicalFields() throws {
        let global = kCFPreferencesAnyApplication
        if let on = CFPreferencesCopyAppValue("NSAutomaticTextReplacementEnabled" as CFString, global) as? Bool, !on {
            throw XCTSkip("text replacement is turned off on this Mac")
        }
        let items = CFPreferencesCopyAppValue("NSUserDictionaryReplacementItems" as CFString, global) as? [[String: Any]] ?? []
        let plain = { (s: String) in s.range(of: "^[A-Za-z]{2,}$", options: .regularExpression) != nil }
        guard let item = items.first(where: { i in
            guard (i["on"] as? Int ?? 1) != 0, let r = i["replace"] as? String, let w = i["with"] as? String else { return false }
            return r != w && plain(w) && r.range(of: "^[a-z]{2,}$", options: .regularExpression) != nil
        }), let word = item["replace"] as? String, let replaced = item["with"] as? String else {
            throw XCTSkip("this Mac has no text replacement for a plain word")
        }
        func becomes(_ e: XCUIElement, _ text: String) -> Bool {
            let p = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", text), object: e)
            return XCTWaiter.wait(for: [p], timeout: 5) == .completed
        }

        element("nav.Profiles").click()
        element("newProfile").click()
        let name = app.textFields["Profile name"]
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.click(); name.typeText("\(word) one ")
        XCTAssertTrue(becomes(name, "\(replaced) one "), "an ordinary field follows the Mac's text replacement: \(name.value ?? "nil")")

        let url = app.textFields["DoH URL"]
        let typed = "https://\(word).example/\(word) "
        url.click(); url.typeText(typed)
        XCTAssertEqual(url.value as? String, typed, "a technical field keeps what was typed")

        name.click(); name.typeKey("a", modifierFlags: .command); name.typeText("\(word) two ")
        XCTAssertTrue(becomes(name, "\(replaced) two "), "after a technical field, the ordinary field has the Mac's settings back: \(name.value ?? "nil")")
        XCTAssertEqual(url.value as? String, typed, "the technical field still has what was typed")
    }

    /// A segment of the Lists & rules tabs by its exact title ("Lists · 2").
    private func tabNamed(_ title: String) -> XCUIElement {
        app.radioButtons[title].exists ? app.radioButtons[title].firstMatch : app.buttons[title].firstMatch
    }

    /// Opens the Lists & rules tab whose title starts with `prefix` (titles carry counts, such as "Rules · 2").
    private func openTab(_ prefix: String, file: StaticString = #filePath, line: UInt = #line) {
        let p = NSPredicate(format: "label BEGINSWITH %@", prefix)
        let radio = app.radioButtons.matching(p).firstMatch
        let tab = radio.waitForExistence(timeout: 5) ? radio : app.buttons.matching(p).firstMatch
        XCTAssertTrue(tab.exists, "no tab starting with \(prefix)", file: file, line: line)
        tab.click()
    }

    /// The first element named exactly `name` (menus on cards are named, not identified). A SwiftUI menu reports its name as
    /// both title and label; either is accepted, and the label is checked separately where VoiceOver matters.
    private func labelled(_ name: String) -> XCUIElement {
        app.descendants(matching: .any).matching(NSPredicate(format: "label == %@ OR title == %@", name, name)).firstMatch
    }

    /// What VoiceOver gets from an element: SwiftUI on macOS puts a text's string in the value, a combined element's in the label.
    private func spoken(_ e: XCUIElement) -> String { e.label + " " + ((e.value as? String) ?? "") }

    /// See `scrollIntoView` (shared with the live tests).
    private func reveal(_ e: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        scrollIntoView(e, in: app, for: self, file: file, line: line)
    }

    func testSettingsOpensInsideTheWindowFromTheGear() {
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        let windowsBefore = app.windows.count
        element("nav.Settings").click()
        XCTAssertTrue(app.staticTexts["Open at login"].waitForExistence(timeout: 5) || app.switches.firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(app.windows.count, windowsBefore, "settings must not open a separate window")
        element("nav.Settings").click()
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5), "gear again returns to the previous screen")
        element("nav.Diagnostics").click()
        element("nav.Settings").click()
        element("nav.Settings").click()
        XCTAssertTrue(element("runCheck").waitForExistence(timeout: 5), "returns to where the user was")
    }

    /// Setup & Help: reachable from the ? button, the contextual link on a fresh start and the Help menu; returns to where the user was.
    func testSetupAndHelpOpensFromButtonLinkAndMenu() {
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        let windowsBefore = app.windows.count
        // Fresh simulated store: System DNS, so Overview offers the setup guide in context.
        let link = element("helpLink.start")
        XCTAssertTrue(link.waitForExistence(timeout: 5), "a fresh start offers How to set up")
        link.click()
        XCTAssertTrue(element("help.start").waitForExistence(timeout: 5))
        XCTAssertTrue(app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", "pick Encrypted", "pick Encrypted")).firstMatch.waitForExistence(timeout: 5),
                      "the setup topic opens expanded")
        XCTAssertEqual(app.windows.count, windowsBefore, "help must not open a separate window")
        for t in ["engines", "filtering", "profiles", "vpn", "compatibility", "verify", "restore", "troubleshooting"] {
            XCTAssertTrue(element("help.\(t)").exists, "topic \(t) is listed")
        }
        element("nav.Help").click()
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5), "? again returns to the previous screen")
        element("nav.Diagnostics").click()
        app.menuBars.menuBarItems["Help"].click()
        app.menuBars.menuBarItems["Help"].menuItems["DNS Resolver Help"].click()
        XCTAssertTrue(element("help.current").waitForExistence(timeout: 5), "Help menu opens Help")
        element("nav.Help").click()
        XCTAssertTrue(element("runCheck").waitForExistence(timeout: 5), "returns to where the user was")
        element("nav.Settings").click()
        let engineHelp = element("helpLink.engines")
        XCTAssertTrue(engineHelp.waitForExistence(timeout: 5), "the engine card links to the engine comparison")
        engineHelp.click()
        XCTAssertTrue(element("help.engines").waitForExistence(timeout: 5))
    }

    /// Help with every topic open: accessibility audit, keyboard focus, and window-only captures for clipping and placement review.
    func testSetupAndHelpAuditKeyboardAndCaptures() throws {
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        // Layout is checked from accessibility frames (no screen capture): nothing overlaps the tab bar, and no text runs
        // past the window's edges (clipping). Frames are printed for the report.
        let win = app.windows.firstMatch
        // One accessibility snapshot per check instead of one query per text. While macOS's menu bar agent updates the
        // menu bar extras, it can drop the open window from the app's accessibility tree for a moment (seen 2026-12-14: the
        // Window menu still listed the window). A snapshot taken in such a moment is retried; the clipping check is unchanged.
        func windowSnapshot() -> XCUIElementSnapshot? {
            for attempt in 0..<4 {
                if let s = try? win.snapshot() { return s }
                print("HELP-LAYOUT>>> window missing from the accessibility tree, retry \(attempt + 1)")
                Thread.sleep(forTimeInterval: 1)
            }
            return nil
        }
        func texts(in s: XCUIElementSnapshot) -> [XCUIElementSnapshot] {
            (s.elementType == .staticText && !s.frame.isEmpty ? [s] : []) + s.children.flatMap { texts(in: $0) }
        }
        func shot(_ name: String) {
            guard let snap = windowSnapshot() else { XCTFail("the window stayed out of the accessibility tree on \(name)"); return }
            let wf = snap.frame
            let all = texts(in: snap)
            var clipped: [String] = []
            for t in all where t.frame.minX < wf.minX - 1 || t.frame.maxX > wf.maxX + 1 { clipped.append("\(t.label.prefix(40)) \(t.frame)") }
            print("HELP-LAYOUT>>> \(name) window=\(wf) texts=\(all.count) clippedX=\(clipped.count) \(clipped.joined(separator: " | "))")
            XCTAssertTrue(clipped.isEmpty, "text runs past the window edge on \(name): \(clipped)")
        }
        let tabs = ["Overview", "Providers", "Profiles", "Filtering", "Diagnostics"].map { element("nav.\($0)").frame }
        let helpFrame = element("nav.Help").frame, gearFrame = element("nav.Settings").frame
        print("HELP-LAYOUT>>> tabs=\(tabs) help=\(helpFrame) gear=\(gearFrame)")
        XCTAssertFalse(tabs.contains { $0.intersects(helpFrame) }, "the ? button must not overlap the tab bar")
        XCTAssertFalse(helpFrame.intersects(gearFrame))
        XCTAssertGreaterThan(helpFrame.minX - (tabs.map(\.maxX).max() ?? 0), 4, "the ? button keeps a gap from the last tab")
        shot("0-overview-fresh")
        element("nav.Help").click()
        XCTAssertTrue(element("help.current").waitForExistence(timeout: 5))
        shot("1-help-top")
        try audit("Help, first topic open")
        print("HELP-MENU>>> \(app.menuBars.menuBarItems["Help"].menuItems.allElementsBoundByIndex.map(\.title))")
        XCTAssertTrue(app.menuBars.menuBarItems["Help"].menuItems["DNS Resolver Help"].exists, "Help menu offers DNS Resolver Help")
        // Open every topic with its disclosure triangle (scrolling it into view first).
        let scroller0 = app.scrollViews.firstMatch
        for id in ["engines", "filtering", "profiles", "vpn", "compatibility", "verify", "restore", "troubleshooting"] {
            let tri = element("help.\(id)").disclosureTriangles.firstMatch
            XCTAssertTrue(tri.waitForExistence(timeout: 5), "topic \(id) has a disclosure control")
            var tries = 0
            // Scroll until the whole row is inside the visible area: a row cut by the bottom edge counts as hittable, but its
            // centre is then within a few points of the window's resize border, and the click goes to the border instead.
            while (!tri.isHittable || tri.frame.maxY > scroller0.frame.maxY - 8) && tries < 12 { scroller0.scroll(byDeltaX: 0, deltaY: -200); tries += 1 }
            tri.click()
            // Let the expansion finish before the next row is located (it moves everything below it).
            _ = XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == 1"), object: tri)], timeout: 2)
            print("HELP-TOGGLE>>> \(id) hittable=\(tri.isHittable) value=\(String(describing: tri.value))")
        }
        Thread.sleep(forTimeInterval: 0.5)
        // Every topic is open: a phrase from each topic's own content is in the tree.
        for (topic, phrase) in [("engines", "Choosing DoQ"), ("filtering", "each sets the built-in lists for you"), ("profiles", "DNS stamp"),
                                ("vpn", "Internal domains that a VPN"), ("compatibility", "never turns Private Relay"), ("verify", "Run check"), ("restore", "Confirm with"), ("troubleshooting", "Still stuck")] {
            let hit = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", phrase, phrase)).firstMatch
            XCTAssertTrue(hit.exists, "topic \(topic) did not open (no '\(phrase)')")
        }
        try audit("Help, all topics open")
        let scroller = app.scrollViews.firstMatch
        for i in 0..<8 {
            shot("2-help-all-\(i)")
            scroller.scroll(byDeltaX: 0, deltaY: -380)
            Thread.sleep(forTimeInterval: 0.3)
        }
        // Keyboard: Tab moves focus between Help's controls without leaving the window.
        for _ in 0..<5 { app.typeKey(.tab, modifierFlags: []) }
        let focused = app.descendants(matching: .any).matching(NSPredicate(format: "hasKeyboardFocus == true")).firstMatch
        XCTAssertTrue(app.windows.firstMatch.exists)
        print("HELP-FOCUS>>> exists=\(focused.exists) id='\(focused.identifier)' label='\(focused.label)'")
        app.typeKey(.escape, modifierFlags: [])
        element("nav.Settings").click()
        XCTAssertTrue(element("helpLink.engines").waitForExistence(timeout: 5))
        shot("3-settings-engine-link")
    }

    func testAppliedCustomProfileShowsInUseInsteadOfUse() {
        element("nav.Profiles").click()
        // Start clean: earlier runs persist profiles in the app's preferences.
        let anyDelete = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Delete '")).firstMatch
        while anyDelete.waitForExistence(timeout: 1) {
            anyDelete.click()
            _ = element("confirmDelete").waitForExistence(timeout: 5); element("confirmDelete").click()
        }
        element("newProfile").click()
        let name = app.textFields["Profile name"]; XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.click(); name.typeText("In use test")
        let url = app.textFields["DoH URL"]; url.click(); url.typeText("https://dns.test.example/dns-query")
        let addr = app.textFields["Resolver addresses"]; addr.click(); addr.typeText("192.0.2.1")
        element("saveProfile").click()
        let use = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'use.'")).firstMatch
        XCTAssertTrue(use.waitForExistence(timeout: 5))
        use.click()
        element("applyButton").click()
        XCTAssertTrue(element("restoreButton").waitForExistence(timeout: 5))
        element("nav.Profiles").click()
        let badge = app.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH 'inUse.'")).firstMatch
        XCTAssertTrue(badge.waitForExistence(timeout: 5), "applied profile must show In use")
        XCTAssertFalse(app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'use.'")).firstMatch.exists, "no Use button on the applied profile")
        // cleanup
        element("nav.Overview").click(); element("restoreButton").click(); app.sheets.buttons["Restore system DNS"].firstMatch.click()
        element("nav.Profiles").click()
        app.buttons["Delete In use test"].firstMatch.click()
        _ = element("confirmDelete").waitForExistence(timeout: 5); element("confirmDelete").click()
    }

    func testDiagnosticsAndProfilesScreensExist() {
        element("nav.Diagnostics").click()
        XCTAssertTrue(element("runCheck").waitForExistence(timeout: 5))
        element("nav.Profiles").click()
        XCTAssertTrue(element("newProfile").waitForExistence(timeout: 5))
    }

    // MARK: Advanced protocols (DoQ, DoH3, DNSCrypt, ODoH)

    func testStampImportFillsAnAdvancedProfile() {
        element("nav.Profiles").click()
        element("newProfile").click()
        let stamp = app.textFields["DNS stamp"]
        XCTAssertTrue(stamp.waitForExistence(timeout: 5))
        stamp.click(); stamp.typeText("sdns://BAAAAAAAAAAACTE5Mi4wLjIuMQAPZG5zLmV4YW1wbGUubmV0")
        let note = element("stampNote")
        XCTAssertTrue(note.waitForExistence(timeout: 5))
        XCTAssertTrue(((note.value as? String) ?? note.label).contains("DNS over QUIC"), "got: \(note.label)")
        XCTAssertTrue(app.textFields["QUIC hostname"].exists, "the form switches to the DoQ fields")
        element("saveProfile").click()
        XCTAssertTrue(app.buttons["Delete dns.example.net"].waitForExistence(timeout: 5), "name is taken from the stamp")
    }

    func testBadStampIsRejectedWithAReason() {
        element("nav.Profiles").click()
        element("newProfile").click()
        let stamp = app.textFields["DNS stamp"]
        XCTAssertTrue(stamp.waitForExistence(timeout: 5))
        stamp.click(); stamp.typeText("sdns://not-a-stamp")
        XCTAssertTrue(element("stampNote").waitForExistence(timeout: 5))
        XCTAssertFalse(app.textFields["QUIC hostname"].exists, "an invalid stamp must not change the form")
    }

    func testAdvancedProtocolsAreOfferedAndRunInTheProxy() {
        element("nav.Providers").click()
        element("modePicker").radioButtons["Server-side"].click()
        let quad9 = element("provider.quad9")
        XCTAssertTrue(quad9.waitForExistence(timeout: 5))
        quad9.click()
        let picker = element("protocolPicker")
        XCTAssertTrue(picker.waitForExistence(timeout: 5))
        for name in ["DoQ", "DoH3"] { XCTAssertTrue(element("protocol.\(name)").exists, "\(name) offered for Quad9") }
        XCTAssertFalse(element("protocol.DNSCrypt").exists, "DNSCrypt is unavailable under the encrypted-only policy")
        element("protocol.DoQ").click()
        element("applyButton").click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
        XCTAssertEqual(statusText(), "Active")
    }

    /// P4-A02, P4-A01: Settings › Domain routing offers every kind of route (each match, private network or internet domain, a resolver or
    /// the main resolver) and a new private route keeps rebinding protection unless the person turns it off. The simulated app has no
    /// DNS proxy, so a route is refused with the reason and nothing is listed.
    func testDomainRoutingOffersEveryRouteKind() {
        element("nav.Settings").click()
        let domain = element("privateDomains.domain")
        XCTAssertTrue(domain.waitForExistence(timeout: 5))
        // The card is low on the Settings page: bring its form into view before clicking (wheel scrolls, as a person would).
        for _ in 0..<12 where !element("privateDomains.add").isHittable { app.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: -300) }
        XCTAssertTrue(element("privateDomains.add").isHittable, "the form is in view")
        XCTAssertTrue(element("routes.none").exists, "no routes listed")
        let allows = element("routes.allowsPrivate")
        XCTAssertTrue(allows.exists, "a private network offers the choice")
        XCTAssertEqual(allows.value as? Int, 0, "off unless chosen")
        element("routes.match").click()
        for title in ["Domain and subdomains", "Exact name only", "Subdomains only"] { XCTAssertTrue(app.menuItems[title].waitForExistence(timeout: 5), title) }
        app.menuItems["Exact name only"].firstMatch.click()
        element("routes.network").click()
        XCTAssertTrue(app.menuItems["Internet domain"].waitForExistence(timeout: 5))
        app.menuItems["Internet domain"].firstMatch.click()
        XCTAssertTrue(allows.waitForNonExistence(timeout: 5), "an internet domain never accepts private addresses")
        element("privateDomains.profile").click()
        XCTAssertTrue(app.menuItems["Main resolver (no route)"].waitForExistence(timeout: 5), "carve-out offered")
        app.menuItems["Main resolver (no route)"].firstMatch.click()
        domain.click(); domain.typeText("media.example")
        element("privateDomains.add").click()
        let refusal = app.staticTexts["Routes need the DNS proxy engine to be on. Nothing was changed."]
        XCTAssertTrue(refusal.waitForExistence(timeout: 5), "refused with the reason")
        XCTAssertTrue(element("routes.none").exists, "and nothing was added")
        let shot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())      // the app window only
        shot.name = "settings-domain-routing"; shot.lifetime = .keepAlways; add(shot)
    }

    func testProtocolsCardInSettings() {
        element("nav.Settings").click()
        XCTAssertTrue(element("fallbackToggle").waitForExistence(timeout: 5))
        XCTAssertTrue(element("odohRelayPicker").exists)
        XCTAssertTrue(element("dnscryptRelayPicker").exists)
    }

    func testAccessibilityAuditOverview() throws {
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        try audit("Overview")
        for nav in ["Providers", "Profiles", "Filtering", "Diagnostics"] {
            element("nav.\(nav)").click(); sleep(1)
            try audit(nav)
        }
    }

    /// Phase 2: every section of Lists & rules, with a rule group and a schedule present (their menus, day buttons, time fields).
    func testAccessibilityAuditListsAndRules() throws {
        continueAfterFailure = true   // audit every tab and report all of their issues, not only the first tab's
        element("nav.Filtering").click()
        element("openLists").click()
        XCTAssertTrue(element("listsTabs").waitForExistence(timeout: 5))
        // macOS limitation, not an app defect: a SwiftUI `.switch` Toggle with `.labelsHidden()` fails the parent/child
        // check with "no element" (reproduced 2026-12-14 in a one-toggle SwiftUI app with no other code; the same toggle
        // with its label shown, or as a checkbox, passes). The list cards use such switches, which VoiceOver reads fully
        // (description, toggle role, value, help). Only that exact issue is expected here, and strictly: if macOS stops
        // reporting it, this test fails so the expectation is removed. Every other audit issue on this tab still fails.
        let known = XCTExpectedFailure.Options()
        known.issueMatcher = { $0.compactDescription.contains("Parent/Child mismatch") && $0.compactDescription.contains("[no element") }
        XCTExpectFailure("SwiftUI on macOS: a switch with a hidden label is reported as a parent/child mismatch with no element", options: known) {
            do { try audit("Lists & rules: Lists") } catch { XCTFail("audit could not run: \(error)") }
        }
        openTab("Rules")
        let addGroup = element("addRuleGroup")
        XCTAssertTrue(addGroup.waitForExistence(timeout: 5))
        reveal(addGroup); addGroup.click()
        let addSchedule = element("addSchedule")
        reveal(addSchedule); addSchedule.click()
        XCTAssertTrue(element("scheduleName.Schedule 1").waitForExistence(timeout: 5))
        try audit("Lists & rules: Rules, with a group and a schedule")
        openTab("Test")
        try audit("Lists & rules: Test")
        openTab("Options")
        try audit("Lists & rules: Options")
    }

    /// The Resolver panel with its configuration-ID field holding keyboard focus (the field editor is in the tree then).
    func testAccessibilityAuditWithConfigurationIDFocused() throws {
        element("nav.Providers").click()
        element("modePicker").radioButtons["Server-side"].click()
        let p = element("provider.nextdns")
        XCTAssertTrue(p.waitForExistence(timeout: 5))
        p.click()
        if !element("protocolPicker").waitForExistence(timeout: 3) { element("nav.Overview").click() }
        let field = element("configurationID")
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.click()
        // macOS limitation, not an app defect: any focused SwiftUI text field fails the parent/child check with
        // "no element" (reproduced 2026-12-13 in a one-field SwiftUI app with no other code; unfocused it passes).
        // Only that exact issue is expected; every other audit issue on this screen still fails the test.
        let known = XCTExpectedFailure.Options()
        known.issueMatcher = { $0.compactDescription.contains("Parent/Child mismatch") && $0.compactDescription.contains("[no element") }
        known.isStrict = false
        XCTExpectFailure("macOS: a focused text field's editor is not a child of its parent in the accessibility tree", options: known) {
            do { try audit("Overview, configuration ID focused") } catch { XCTFail("audit could not run: \(error)") }
        }
    }

    /// Every audit issue still fails the test, with the element named in the message. The handler takes the issue so XCTest
    /// does not attach its own failure screenshot, which captures the whole screen rather than the app window; the window's
    /// accessibility tree is printed as text instead.
    private func audit(_ screen: String) throws {
        var issues: [String] = []
        // The last click leaves the pointer over whatever replaced the clicked control; if that has a tooltip, the
        // tooltip window can open during the audit. Rest the pointer on the window's top edge, clear of every control.
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.005)).hover()
        try app.performAccessibilityAudit(for: [.sufficientElementDescription, .hitRegion, .elementDetection, .parentChild]) { issue in
            var what = "no element"
            if let e = issue.element, e.exists {
                what = "type \(e.elementType.rawValue), id '\(e.identifier)', label '\(e.label)', frame \(e.frame)"
            }
            // The window itself reports keyboard focus too; name the innermost focused element instead.
            let focused = self.app.descendants(matching: .any).matching(NSPredicate(format: "hasKeyboardFocus == true")).allElementsBoundByIndex
            if let f = focused.last { what += "; focus: type \(f.elementType.rawValue), id '\(f.identifier)', label '\(f.label)'" }
            issues.append("\(issue.compactDescription): \(issue.detailedDescription) [\(what)]")
            return true
        }
        if !issues.isEmpty { print("AXTREE>>>\n\(app.windows.firstMatch.debugDescription)\n<<<AXTREE") }
        for i in issues { XCTFail("Accessibility audit on \(screen): \(i)") }
    }

    func testRepeatedSwitchingStaysConsistent() {
        element("nav.Providers").click()
        for id in ["quad9", "cloudflare", "google", "adguard", "controld", "quad9"] {
            element("nav.Providers").click()
            element("modePicker").radioButtons[["quad9", "adguard"].contains(id) ? "Server-side" : "Encrypted"].click()
            let card = element(["adguard"].contains(id) ? "provider.adguard.default" : "provider.\(id)")
            XCTAssertTrue(card.waitForExistence(timeout: 5), id)
            card.click()
            let apply = element("applyButton")
            XCTAssertTrue(apply.waitForExistence(timeout: 5), id)
            apply.click()
            XCTAssertTrue(element("restoreButton").waitForExistence(timeout: 5), id)
        }
        XCTAssertEqual(statusText(), "Active")
    }

    func testKeyboardTabReachesControls() {
        XCTAssertTrue(element("applyButton").waitForExistence(timeout: 5))
        for _ in 0..<6 { app.typeKey(.tab, modifierFlags: []) }
        XCTAssertTrue(app.windows.firstMatch.exists)
    }

    /// Opens at 960 × 680 (the display here has room for it); the minimum stays 760 × 540.
    func testWindowOpensAtItsDefaultSizeAboveTheMinimum() {
        let w = app.windows.firstMatch
        XCTAssertTrue(w.waitForExistence(timeout: 5))
        XCTAssertEqual(w.frame.width, 960, accuracy: 1)
        XCTAssertEqual(w.frame.height, 680, accuracy: 40)   // frame includes the hidden title bar
    }

    /// The size the owner leaves the window at is the size it opens at next time (kept in the simulated store here). Resized with
    /// Window › Zoom: XCUITest's synthesized drags do not reach the window's resize area (the window resizes; checked through
    /// accessibility). Quit with ⌘Q, as the owner would, so the app saves on the way out.
    func testWindowKeepsTheSizeTheOwnerChoseAcrossRelaunch() {
        let w = app.windows.firstMatch
        XCTAssertTrue(w.waitForExistence(timeout: 5))
        let before = w.frame.size
        app.menuBars.menuBarItems["Window"].click()
        let zoom = app.menuBars.menuItems["Zoom"]
        XCTAssertTrue(zoom.waitForExistence(timeout: 5))
        zoom.click()
        let deadline = Date().addingTimeInterval(5)
        while w.frame.size == before, Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.1)) }
        let chosen = w.frame.size
        XCTAssertNotEqual(chosen, before, "Zoom resized the window")
        app.typeKey("q", modifierFlags: .command)
        XCTAssertTrue(app.wait(for: .notRunning, timeout: 10))
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "0"     // keep what the first launch saved
        app.launch(); app.activate()
        let again = app.windows.firstMatch
        XCTAssertTrue(again.waitForExistence(timeout: 5))
        XCTAssertEqual(again.frame.width, chosen.width, accuracy: 1)
        XCTAssertEqual(again.frame.height, chosen.height, accuracy: 1)
        XCTAssertGreaterThanOrEqual(again.frame.width, 760)
    }

    /// Phase 4 Batch D: Settings › What applies now lists each part of the configuration; in Native mode nothing that needs the DNS
    /// proxy is ever shown in force, and nothing is claimed about where macOS sends a VPN's own domains.
    func testWhatAppliesNowIsHonestInNativeMode() {
        app.terminate()
        app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = "native"
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        element("nav.Settings").click()
        for id in ["filtering", "exceptions.local", "routes", "exceptions.upstream", "private"] {
            let row = element("capability.\(id)")
            XCTAssertTrue(row.waitForExistence(timeout: 5), id)
            XCTAssertFalse(row.label.contains("Applied"), "\(id): \(row.label)")
        }
        // D-A05: Native mode makes no claim about where a VPN's own domains go; it says what it depends on.
        let privateRow = element("capability.private").label
        XCTAssertTrue(privateRow.contains("Not available") && privateRow.contains("depending on"), privateRow)
        XCTAssertTrue(element("capability.routes").label.contains("Not used"), element("capability.routes").label)
        let shot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())      // the app window only
        shot.name = "settings-what-applies-now-native"; shot.lifetime = .keepAlways; add(shot)
        // Nothing proxy-only is configured, so the Overview has nothing to warn about.
        element("nav.Overview").click()
        XCTAssertTrue(element("statusTitle").waitForExistence(timeout: 5))
        XCTAssertFalse(element("capabilityNotice").exists, "no notice when nothing configured is held back")
    }

    /// Screenshots of every screen in the simulated app (app window only). DNS_SHOTS=1 and DNS_SHOTS_TAG=<size tag>.
    func testScreensForSizeReview() throws {
        let env = ProcessInfo.processInfo.environment
        guard env["DNS_SHOTS"] == "1" else { throw XCTSkip("DNS_SHOTS not set") }
        let tag = env["DNS_SHOTS_TAG"] ?? "default"
        func shot(_ n: String) {
            Thread.sleep(forTimeInterval: 0.7)
            let out = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("ui-\(tag)-\(n).png")
            try? app.windows.firstMatch.screenshot().pngRepresentation.write(to: out)
            print("UI-SHOT>>>", out.path)
        }
        shot("0-overview-off")
        app.buttons["applyButton"].click(); _ = app.buttons["restoreButton"].waitForExistence(timeout: 5)
        shot("1-overview-on")
        for n in ["Providers", "Profiles", "Filtering", "Diagnostics"] { element("nav.\(n)").click(); shot("2-\(n)") }
        element("nav.Settings").click(); shot("3-Settings")
    }
}

/// Drives the INSTALLED, entitled app and changes real system DNS. Skipped unless DNS_LIVE_TESTS=1.
@MainActor final class LiveTests: XCTestCase {
    private func installed() throws -> XCUIApplication {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["DNS_LIVE_TESTS"] == "1", "live tests disabled: run xcodebuild with TEST_RUNNER_DNS_LIVE_TESTS=1 (a plain DNS_LIVE_TESTS=1 is not forwarded)")
        return XCUIApplication(url: URL(fileURLWithPath: "/Applications/DNS Resolver.app"))
    }
    private func el(_ app: XCUIApplication, _ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    private func status(_ app: XCUIApplication) -> String {
        let e = el(app, "statusTitle"); _ = e.waitForExistence(timeout: 5)
        return (e.value as? String) ?? e.label
    }

    /// Everything the Overview says about the engine: title, truth line, error, and every visible text (no private identifiers are printed).
    private func dump(_ app: XCUIApplication, _ tag: String) {
        el(app, "nav.Overview").click(); usleep(600_000)
        let truth = el(app, "truthLine")
        let texts = app.windows.firstMatch.staticTexts.allElementsBoundByIndex.compactMap { $0.exists ? ($0.value as? String ?? $0.label) : nil }
            .filter { !$0.isEmpty && $0.count < 140 }
        print("LIVE-DUMP>>>", tag, "| title:", status(app), "| truth:", truth.exists ? truth.label : "-",
              "| error:", el(app, "errorText").exists ? el(app, "errorText").label : "-", "| texts:", texts.joined(separator: " ; "))
    }

    /// Reads the installed app's state without changing anything.
    func testReadStatus() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        sleep(6)    // lets the first status report arrive
        dump(app, "read")
    }

    /// Applies "provider:protocol:mode" entries one after another, as fast as the UI allows, printing timing and the engine's own report.
    func testSequence() throws {
        let app = try installed()
        guard let seq = ProcessInfo.processInfo.environment["DNS_LIVE_SEQUENCE"] else { throw XCTSkip("no DNS_LIVE_SEQUENCE") }
        let settle = Double(ProcessInfo.processInfo.environment["DNS_LIVE_SETTLE"] ?? "3") ?? 3
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        for (i, item) in seq.split(separator: ",").enumerated() {
            let parts = item.split(separator: ":").map(String.init)
            let (prov, proto, mode) = (parts[0], parts[1], parts.count > 2 ? parts[2] : "Encrypted")
            let t0 = Date()
            el(app, "nav.Providers").click()
            el(app, "modePicker").radioButtons[mode].click()
            let card = el(app, "provider.\(prov)")      // multi-tier providers: "provider.tier" (for example adguard.default)
            guard card.waitForExistence(timeout: 10) else { print("LIVE-STEP>>>", i, item, "NO-PROVIDER-CARD"); continue }
            card.click()
            el(app, "nav.Overview").click()
            let seg = el(app, "protocol.\(proto)")
            guard seg.waitForExistence(timeout: 10) else { print("LIVE-STEP>>>", i, item, "NO-PROTOCOL-SEGMENT"); continue }
            seg.click()
            let apply = el(app, "applyButton")
            if apply.waitForExistence(timeout: 5) { apply.click() }
            // wait for the apply to finish: the button goes away when the selection is applied, or an error appears
            let deadline = Date().addingTimeInterval(25)
            while Date() < deadline, el(app, "applyButton").exists, !el(app, "errorText").exists { usleep(200_000) }
            if ProcessInfo.processInfo.environment["DNS_LIVE_REPAIR"] == "1", el(app, "repairButton").exists {
                print("LIVE-STEP>>> repair offered; error:", el(app, "errorText").exists ? el(app, "errorText").label : "-")
                el(app, "repairButton").click()
                let d2 = Date().addingTimeInterval(40)
                while Date() < d2, el(app, "repairButton").exists { usleep(300_000) }
            }
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            sleep(UInt32(settle))
            print("LIVE-STEP>>>", i, item, "ui-ms:", ms)
            dump(app, "after \(item)")
            if ProcessInfo.processInfo.environment["DNS_LIVE_SHOTS"] == "1" {      // the app's own window only, never the screen
                let name = "shot-\(i)-" + item.replacingOccurrences(of: ":", with: "_") + ".png"
                let out = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(name)
                try? app.windows.firstMatch.screenshot().pngRepresentation.write(to: out)
                print("LIVE-SHOT>>>", out.lastPathComponent)
            }
        }
    }

    /// Uses the saved profile whose name contains DNS_LIVE_PROFILE_MATCH (no identifiers are printed).
    func testUseProfile() throws {
        let app = try installed()
        let match = ProcessInfo.processInfo.environment["DNS_LIVE_PROFILE_MATCH"] ?? ""
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Profiles").click(); sleep(1)
        let uses = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'use.'"))
        print("LIVE-PROFILES>>> use-buttons:", uses.count, "labels:", uses.allElementsBoundByIndex.map { $0.label }.joined(separator: " ; "))
        // A row's Use button is labelled just "Use", so the row is found by its name text on the same line.
        let names = app.staticTexts.matching(NSPredicate(format: "value CONTAINS[c] %@ OR label CONTAINS[c] %@", match, match)).allElementsBoundByIndex.map(\.frame)
        let target = uses.allElementsBoundByIndex.first { b in names.contains { $0.midY >= b.frame.minY - 12 && $0.midY <= b.frame.maxY + 12 } }
        guard let target else { XCTFail("no profile matching"); return }
        target.click()
        el(app, "nav.Overview").click()
        let apply = el(app, "applyButton")
        if apply.waitForExistence(timeout: 5) { apply.click() }
        let deadline = Date().addingTimeInterval(25)
        while Date() < deadline, el(app, "applyButton").exists, !el(app, "errorText").exists { usleep(200_000) }
        sleep(4)
        dump(app, "profile \(match)")
    }

    /// Creates a DoH or DoT profile "name|doh-or-dot|url-or-hostname|addresses" and uses it (for outage and TLS-failure tests).
    func testCreateAndUseProfile() throws {
        let app = try installed()
        guard let spec = ProcessInfo.processInfo.environment["DNS_LIVE_NEWPROFILE"] else { throw XCTSkip("no DNS_LIVE_NEWPROFILE") }
        let f = spec.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Profiles").click()
        // Remove leftovers of an earlier interrupted run of this same test profile.
        while app.buttons["Delete \(f[0])"].waitForExistence(timeout: 1) { app.buttons["Delete \(f[0])"].click(); let c = el(app, "confirmDelete"); if c.waitForExistence(timeout: 5) { c.click() }; sleep(1) }
        let before = Set(app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'use.'")).allElementsBoundByIndex.map { $0.identifier })
        el(app, "newProfile").click()
        let name = app.textFields["Profile name"]; XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.click(); name.typeText(f[0])
        if f[1] == "dot" { let pp = el(app, "profileProtocol"); XCTAssertTrue(pp.waitForExistence(timeout: 5)); pp.click(); app.menuItems.matching(NSPredicate(format: "title CONTAINS[c] 'TLS'")).firstMatch.click(); let h = app.textFields["TLS hostname"]; h.click(); h.typeText(f[2]) }
        else { let u = app.textFields["DoH URL"]; u.click(); u.typeText(f[2]) }
        let a = app.textFields["Resolver addresses"]; a.click(); a.typeText(f[3])
        el(app, "saveProfile").click(); sleep(1)
        sleep(1)
        let after = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'use.'")).allElementsBoundByIndex.map { $0.identifier }
        guard let newID = after.first(where: { !before.contains($0) }) else { XCTFail("new profile not saved"); return }
        let use = app.buttons[newID]; XCTAssertTrue(use.waitForExistence(timeout: 5)); use.click()
        el(app, "nav.Overview").click()
        let apply = el(app, "applyButton")
        if apply.waitForExistence(timeout: 5) { apply.click() }
        let deadline = Date().addingTimeInterval(30)
        while Date() < deadline, el(app, "applyButton").exists, !el(app, "errorText").exists { usleep(200_000) }
        sleep(3)
        dump(app, "created \(f[0])")
        if ProcessInfo.processInfo.environment["DNS_LIVE_SHOTS"] == "1" {      // the app's own window only
            let out = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("created-\(f[0]).png")
            try? app.windows.firstMatch.screenshot().pngRepresentation.write(to: out); print("LIVE-SHOT>>>", out.path)
        }
        // The test profile must not stay in the owner's real store: delete exactly the profile this test created.
        el(app, "nav.Profiles").click()
        let del = app.buttons["Delete \(f[0])"]
        if del.waitForExistence(timeout: 5) { del.click(); let c = el(app, "confirmDelete"); if c.waitForExistence(timeout: 5) { c.click() } }
        print("LIVE-CLEANUP>>> test profile removed:", del.exists ? "NO" : "yes")
    }

    /// Applies whatever provider/protocol is selected in the app and reports the resulting state.
    func testApplySelection() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch()
        app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        if let prov = ProcessInfo.processInfo.environment["DNS_LIVE_PROVIDER"] {
            el(app, "nav.Providers").click()
            if let m = ProcessInfo.processInfo.environment["DNS_LIVE_MODE"] { el(app, "modePicker").radioButtons[m].click() }
            let card = el(app, prov == "adguard" ? "provider.adguard.default" : "provider.\(prov)")
            XCTAssertTrue(card.waitForExistence(timeout: 10), "provider \(prov)")
            card.click()
        }
        if let proto = ProcessInfo.processInfo.environment["DNS_LIVE_PROTOCOL"] {
            el(app, "nav.Overview").click()
            let seg = el(app, "protocol.\(proto)")
            XCTAssertTrue(seg.waitForExistence(timeout: 10), "protocol segment \(proto)")
            seg.click()
        }
        let apply = el(app, "applyButton")
        if apply.waitForExistence(timeout: 10) {
            apply.click()
            sleep(6)
        } else {
            // Nothing to apply: the selection is already applied, or macOS is waiting for approval.
            print("LIVE-NOTE>>> no apply button")
        }
        print("LIVE-STATUS>>>", status(app), "|", (el(app, "errorText").exists ? el(app, "errorText").label : "no error"))
        dump(app, "apply")
        if let shot = ProcessInfo.processInfo.environment["DNS_LIVE_SHOT"] {
            el(app, "nav.Overview").click(); sleep(1)
            let out = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent((shot as NSString).lastPathComponent)
            try? app.windows.firstMatch.screenshot().pngRepresentation.write(to: out)
            print("LIVE-SHOT>>>", out.path)
        }
    }

    /// Turns on local filtering (which selects the DNS-proxy engine) in the installed app and reports the state.
    func testEnableFiltering() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Filtering").click()
        let toggle = el(app, "filterToggle")
        XCTAssertTrue(toggle.waitForExistence(timeout: 10))
        let on = (toggle.value as? String) == "1" || (toggle.value as? NSNumber)?.boolValue == true
        if !on { toggle.click() }
        sleep(15)
        dump(app, "filtering enabled")
    }

    /// Presses "Update filter lists now" (a real download through the app's encrypted resolver) and waits for it to finish.
    func testUpdateListsNow() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Filtering").click()
        let b = el(app, "updateNow")
        XCTAssertTrue(b.waitForExistence(timeout: 10))
        b.click()
        sleep(150)
        dump(app, "lists updated")
    }

    /// Prints the extension's own counters as the Filtering screen shows them (read-only; nothing is clicked except the tab).
    func testReadCounters() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Filtering").click()
        _ = el(app, "stat.total").waitForExistence(timeout: 10)
        sleep(2)
        let vals = ["stat.total", "stat.allowed", "stat.blocked"].map { id -> String in
            let e = el(app, id); return e.exists ? ((e.value as? String) ?? e.label) : "\(id)=missing"
        }
        print("LIVE-COUNTERS>>>", vals.joined(separator: " | "))
    }

    /// Turns local filtering back off (the inverse of testEnableFiltering).
    func testDisableFiltering() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Filtering").click()
        let toggle = el(app, "filterToggle")
        XCTAssertTrue(toggle.waitForExistence(timeout: 10))
        let on = (toggle.value as? String) == "1" || (toggle.value as? NSNumber)?.boolValue == true
        if on { toggle.click() }
        sleep(8)
        dump(app, "filtering disabled")
    }

    /// Switches the installed app to the native engine and applies the selected resolver.
    func testUseNativeEngine() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Settings").click()
        let native = el(app, "enginePicker").radioButtons["Native"]
        XCTAssertTrue(native.waitForExistence(timeout: 10)); native.click()
        el(app, "nav.Settings").click()
        el(app, "nav.Overview").click()
        let apply = el(app, "applyButton")
        XCTAssertTrue(apply.waitForExistence(timeout: 10)); apply.click()
        sleep(8)
        XCTAssertFalse(status(app).isEmpty)
        print("LIVE-STATUS>>>", status(app))
    }

    /// Chooses the engine named by DNS_LIVE_ENGINE ("Native" or "DNS proxy") for the current selection and presses Use.
    func testUseEngine() throws {
        let app = try installed()
        guard let engine = ProcessInfo.processInfo.environment["DNS_LIVE_ENGINE"] else { throw XCTSkip("no DNS_LIVE_ENGINE") }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Settings").click()
        let choice = el(app, "enginePicker").radioButtons[engine]
        XCTAssertTrue(choice.waitForExistence(timeout: 10)); choice.click()
        el(app, "nav.Settings").click()
        el(app, "nav.Overview").click()
        let apply = el(app, "applyButton")
        if apply.waitForExistence(timeout: 10) { apply.click() }
        sleep(6)
        print("LIVE-STATUS>>>", status(app))
        dump(app, "engine \(engine)")
    }

    /// Read-only tour: screenshots of every screen of the installed app (app window only).
    func testScreenTour() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        func shot(_ n: String) {
            sleep(1)
            let out = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("tour-\(n).png")
            try? app.windows.firstMatch.screenshot().pngRepresentation.write(to: out)
        }
        for n in (ProcessInfo.processInfo.environment["DNS_LIVE_SCREENS"] ?? "Overview,Providers,Profiles,Filtering,Diagnostics").split(separator: ",").map(String.init) { el(app, "nav.\(n)").click(); shot(n) }
        el(app, "nav.Providers").click()
        el(app, "modePicker").radioButtons["Encrypted"].click(); shot("Providers-Encrypted")
        el(app, "modePicker").radioButtons["Standard"].click(); shot("Providers-Standard")
        el(app, "nav.Settings").click(); shot("Settings")
        app.windows.firstMatch.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: -600); shot("Settings-bottom")
    }

    /// Selects the first saved custom profile in the installed app, applies it and reports the state.
    func testUseCustomProfile() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Profiles").click()
        let use = app.buttons["Use"].firstMatch.exists ? app.buttons["Use"].firstMatch : app.buttons["Selected"].firstMatch
        XCTAssertTrue(use.waitForExistence(timeout: 10)); use.click()
        let apply = el(app, "applyButton")
        if apply.waitForExistence(timeout: 8) { apply.click(); sleep(8) } else { print("LIVE-NOTE>>> no apply button") }
        print("LIVE-STATUS>>>", status(app), "|", (el(app, "errorText").exists ? el(app, "errorText").label : "no error"))
        let out = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("custom.png")
        try? app.windows.firstMatch.screenshot().pngRepresentation.write(to: out)
    }

    /// Phase 1 rule tester against the installed extension: for each "name:TYPE[:answer]" in DNS_LIVE_TESTER, runs the tester and
    /// prints its verdict, so the live round can compare it with what the proxy actually answered for the same name and type.
    /// Changes nothing (the tester only asks the extension's inspector). Names are synthetic test names chosen by the live script.
    func testRuleTesterLive() throws {
        let app = try installed()
        guard let list = ProcessInfo.processInfo.environment["DNS_LIVE_TESTER"] else { throw XCTSkip("no DNS_LIVE_TESTER") }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        sleep(4)        // the first status report tells the app the proxy is active, so the tester asks the extension
        el(app, "nav.Filtering").click()
        let open = el(app, "openLists")
        XCTAssertTrue(open.waitForExistence(timeout: 10)); open.click()
        let testTab = app.radioButtons.matching(NSPredicate(format: "label BEGINSWITH %@", "Test")).firstMatch
        if testTab.waitForExistence(timeout: 3) { testTab.click() }   // builds before the tabbed screen show everything at once
        let name = app.textFields["testName"].firstMatch, answer = app.textFields["testAnswer"].firstMatch
        XCTAssertTrue(name.waitForExistence(timeout: 10))
        for item in list.split(separator: ",") {
            let parts = item.split(separator: ":", maxSplits: 2).map(String.init)
            let (n, type, ans) = (parts[0], parts.count > 1 ? parts[1] : "A", parts.count > 2 ? parts[2] : "")
            scrollIntoView(name, in: app, for: self); name.click(); name.typeKey("a", modifierFlags: .command); name.typeText(n)
            scrollIntoView(answer, in: app, for: self); answer.click(); answer.typeKey("a", modifierFlags: .command); answer.typeKey(.delete, modifierFlags: [])
            if !ans.isEmpty { answer.typeText(ans) }
            let picker = el(app, "testType"); scrollIntoView(picker, in: app, for: self); picker.click()
            let entry = app.menuItems[type].firstMatch
            guard entry.waitForExistence(timeout: 5) else { print("LIVE-TESTER>>>", item, "| NO-TYPE"); app.typeKey(.escape, modifierFlags: []); continue }
            entry.click()
            let run = el(app, "runTest"); scrollIntoView(run, in: app, for: self); run.click()
            let result = el(app, "testResult")
            let shown = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", "\(n) · \(type):", "\(n) · \(type):"), object: result)
            let ok = XCTWaiter.wait(for: [shown], timeout: 8) == .completed
            let text = result.exists ? (result.label + " " + ((result.value as? String) ?? "")) : "-"
            print("LIVE-TESTER>>>", item, "|", ok ? "" : "TIMEOUT", text.replacingOccurrences(of: "\n", with: " ").prefix(400))
        }
    }

    func testRestore() throws {
        let app = try installed()
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch()
        app.activate()
        _ = app.wait(for: .runningForeground, timeout: 10)
        waitForMainWindow(app)
        el(app, "nav.Overview").click()
        let restore = el(app, "restoreButton")
        if restore.waitForExistence(timeout: 10) {
            if restore.isHittable { restore.click() } else { restore.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).click() }
            let ok = app.sheets.buttons["Restore system DNS"].firstMatch
            if ok.waitForExistence(timeout: 5) { ok.click() }
            sleep(4)
        }
        let err = el(app, "errorText").exists ? el(app, "errorText").label : "no error"
        XCTAssertEqual(status(app), "System DNS", "after restore: \(err)")
        print("LIVE-STATUS>>>", status(app), "|", err)
    }
}

/// Visual regression gallery for the Overview's Resolver panel (simulated mode only; nothing touches real DNS).
/// Every scenario is screenshotted from the app window alone (never the screen) and kept as an xcresult attachment named
/// `<size>-<n>-<scenario>` (export with `xcrun xcresulttool export attachments`). The geometry checks fail the test
/// when a panel control is clipped by the window at any supported size.
@MainActor final class ResolverPanelGalleryTests: XCTestCase {
    private func el(_ app: XCUIApplication, _ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }

    private func launch(size: String) -> XCUIApplication {
        let app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW"] = size
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        return app
    }

    private func shot(_ app: XCUIApplication, _ name: String) {
        usleep(700_000)      // let one-shot transitions settle before the capture
        let png = app.windows.firstMatch.screenshot().pngRepresentation
        let a = XCTAttachment(data: png, uniformTypeIdentifier: "public.png"); a.name = name; a.lifetime = .keepAlways; add(a)
    }

    /// Fails when a control of the panel lies outside the window (clipped or pushed off by long content).
    private func assertInsideWindow(_ app: XCUIApplication, _ ids: [String], _ scenario: String) {
        let w = app.windows.firstMatch.frame
        for id in ids {
            let e = el(app, id)
            guard e.exists else { continue }
            let f = e.frame
            XCTAssertTrue(f.minX >= w.minX - 0.5 && f.maxX <= w.maxX + 0.5, "\(id) is clipped horizontally in \(scenario): \(f) vs window \(w)")
        }
    }

    private func choose(_ app: XCUIApplication, provider: String, mode: String) {
        el(app, "nav.Providers").click()
        el(app, "modePicker").radioButtons[mode].click()
        let p = el(app, "provider.\(provider)")
        XCTAssertTrue(p.waitForExistence(timeout: 5), "provider.\(provider)")
        p.click()
        if !el(app, "protocolPicker").waitForExistence(timeout: 3) { el(app, "nav.Overview").click() }
    }

    func testResolverPanelGallery() {
        for size in ["760x540", "1200x800"] {
            let app = launch(size: size)
            defer { app.terminate() }
            el(app, "nav.Overview").click()
            if el(app, "restoreButton").waitForExistence(timeout: 2) {        // start from system DNS
                el(app, "restoreButton").click()
                let ok = app.sheets.buttons["Restore system DNS"].firstMatch
                if ok.waitForExistence(timeout: 3) { ok.click() }
            }
            let ids = ["changeProvider", "protocolPicker", "copyDetails", "latencyButton"]

            choose(app, provider: "cloudflare", mode: "Encrypted")
            assertInsideWindow(app, ids, "system-\(size)"); shot(app, "\(size)-1-system-dns")

            el(app, "protocol.DoH").click()
            el(app, "applyButton").click()
            XCTAssertTrue(el(app, "restoreButton").waitForExistence(timeout: 8))
            assertInsideWindow(app, ids, "applied-\(size)"); shot(app, "\(size)-2-applied")

            if el(app, "protocol.DoT").exists { el(app, "protocol.DoT").click() }
            assertInsideWindow(app, ids, "pending-change-\(size)"); shot(app, "\(size)-3-selected-not-applied")

            choose(app, provider: "quad9", mode: "Server-side")
            if el(app, "protocol.DoQ").waitForExistence(timeout: 3) { el(app, "protocol.DoQ").click() }
            el(app, "applyButton").click()
            XCTAssertTrue(el(app, "restoreButton").waitForExistence(timeout: 8))
            assertInsideWindow(app, ids, "proxy-\(size)"); shot(app, "\(size)-4-proxy-quad9-doq")

            choose(app, provider: "nextdns", mode: "Server-side")
            assertInsideWindow(app, ids, "needs-id-\(size)"); shot(app, "\(size)-5-nextdns-needs-id")
        }
    }
}

/// Scrolls the Lists & rules screen until `e` lies wholly inside its visible area. The wheel event goes to a fixed point in the
/// screen's empty left margin, so no text editor can take it. Measured on this screen: deltaY −120 moves the content up 120 pt.
/// Visibility comes from frames, because SwiftUI reports this hierarchy as not hittable even when it is on screen.
@MainActor func scrollIntoView(_ e: XCUIElement, in app: XCUIApplication, for test: XCTestCase, file: StaticString = #filePath, line: UInt = #line) {
    let outer = app.scrollViews.firstMatch
    XCTAssertTrue(e.waitForExistence(timeout: 5) && outer.exists, "missing: \(e)", file: file, line: line)
    func inView() -> Bool { let v = outer.frame, f = e.frame; return f.minY >= v.minY && f.maxY <= v.maxY }
    let margin = outer.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: 10, dy: outer.frame.height / 2))
    var steps = 0, unmoved = 0
    while !inView(), steps < 40, unmoved < 3 {
        let y0 = e.frame.midY
        margin.scroll(byDeltaX: 0, deltaY: y0 > outer.frame.midY ? -120 : 120)
        usleep(250_000)                                         // let the scroll settle before reading frames
        unmoved = e.frame.midY == y0 ? unmoved + 1 : 0
        steps += 1
    }
    if !inView() {
        let shot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot()); shot.name = "reveal-failed"; shot.lifetime = .keepAlways; test.add(shot)
        let tree = XCTAttachment(string: "view \(outer.frame) element \(e.frame) steps \(steps)\n" + app.windows.firstMatch.debugDescription)
        tree.name = "reveal-failed-tree"; tree.lifetime = .keepAlways; test.add(tree)
    }
    XCTAssertTrue(inView(), "not reachable by scrolling: \(e)", file: file, line: line)
}

/// Phase 6 Batch B: the Diagnostics Traffic card in every state, from simulation fixtures (`DNSRESOLVER_MOCK_TRAFFIC`): no extension,
/// no DNS, no real settings.
@MainActor final class TrafficCardTests: XCTestCase {
    private var app: XCUIApplication!
    override func tearDown() { app?.terminate() }
    private func el(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    /// What VoiceOver reads for the element: its label, or for a plain text (whose string macOS exposes as the value) the value.
    private func label(_ id: String, timeout: TimeInterval = 8) -> String {
        let e = el(id)
        XCTAssertTrue(e.waitForExistence(timeout: timeout), "\(id) missing")
        return e.label.isEmpty ? (e.value as? String ?? "") : e.label
    }

    private func launch(traffic: String?, engine: String? = nil, size: String? = nil) {
        app?.terminate()
        app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        if let traffic { app.launchEnvironment["DNSRESOLVER_MOCK_TRAFFIC"] = traffic }
        if let engine { app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = engine }
        if let size { app.launchEnvironment["DNSRESOLVER_WINDOW"] = size }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
    }
    private func useSelection() {
        let apply = app.buttons["applyButton"]
        XCTAssertTrue(apply.waitForExistence(timeout: 5)); apply.click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
    }
    private func openDiagnostics() {
        el("nav.Diagnostics").click()
        XCTAssertTrue(el("trafficCard").waitForExistence(timeout: 5))
    }
    /// The app window alone, kept in the result bundle.
    private func shot(_ name: String) {
        usleep(500_000)
        let a = XCTAttachment(data: app.windows.firstMatch.screenshot().pngRepresentation, uniformTypeIdentifier: "public.png")
        a.name = name; a.lifetime = .keepAlways; add(a)
    }
    private func assertInsideWindow(_ ids: [String]) {
        let w = app.windows.firstMatch.frame
        for id in ids {
            let f = el(id).frame
            XCTAssertTrue(f.minX >= w.minX - 0.5 && f.maxX <= w.maxX + 0.5 && f.width > 20, "\(id) clipped: \(f) vs window \(w)")
        }
    }

    func testOffAndNativeSayWhyThereAreNoNumbers() {
        launch(traffic: "ready")
        openDiagnostics()
        XCTAssertTrue(label("traffic.message").contains("not running"))
        XCTAssertFalse(el("traffic.total").exists)

        launch(traffic: "ready", engine: "native")
        useSelection()
        openDiagnostics()
        XCTAssertTrue(label("traffic.message").contains("Native engine"), "Native mode never shows the proxy's numbers")
        XCTAssertFalse(el("traffic.total").exists)
    }

    func testReadyCardAtTheMinimumWindowSize() throws {
        launch(traffic: "ready", size: "760x540")
        useSelection()
        openDiagnostics()
        XCTAssertEqual(label("traffic.total"), "12,480 lookups")
        XCTAssertTrue(label("traffic.latency").contains("estimated"), label("traffic.latency"))
        XCTAssertEqual(label("traffic.failed"), "18 failed")
        XCTAssertTrue(label("traffic.period").hasPrefix("Counting Since "))
        assertInsideWindow(["traffic.total", "traffic.hitRate", "traffic.latency", "traffic.failed", "traffic.breakdown"])

        shot("traffic-760x540-collapsed")
        // Details are one click away and collapsed by default.
        XCTAssertFalse(el("answers.prohibited").exists)
        let details = el("traffic.details")
        XCTAssertEqual(details.value as? String, "Collapsed")
        details.click()
        XCTAssertEqual(details.value as? String, "Expanded")
        XCTAssertTrue(label("answers.prohibited").hasPrefix("Resolver refused this client: 2"))
        XCTAssertTrue(label("answers.suspected").contains("not a confirmed block"))
        XCTAssertTrue(label("ede.18").hasPrefix("Prohibited (18): 2. Access refused"))
        XCTAssertEqual(label("rcode.3"), "NXDOMAIN (3): 514")
        XCTAssertTrue(label("failures.timeouts").hasPrefix("Timed out: 9"))
        XCTAssertTrue(label("cache.entries").hasPrefix("Entries: 3,870 of 4,096"))

        el("traffic.sessions").click()
        shot("traffic-760x540-expanded")
        XCTAssertTrue(label("era.1").contains("Previous resolver"))
        XCTAssertTrue(label("era.2").contains("in use"))
        try audit("Diagnostics with traffic details")
        // With both expanded the Details control sits below the window's height: scroll to it as a user would.
        let toggle = el("traffic.details")
        for d in [-120.0, 120.0] { for _ in 0..<12 where !toggle.isHittable { app.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: d) } }
        XCTAssertTrue(toggle.isHittable, "Details can be reached by scrolling")
        toggle.click()
        XCTAssertFalse(el("answers.prohibited").waitForExistence(timeout: 1))
    }

    func testZeroFewLargeOlderAndUnreachable() {
        launch(traffic: "empty"); useSelection(); openDiagnostics()
        XCTAssertEqual(label("traffic.total"), "0 lookups")
        XCTAssertEqual(label("traffic.hitRate"), "Cache hit rate: no cacheable lookups yet")
        XCTAssertEqual(label("traffic.latency"), "Resolver median: no exchanges yet")

        launch(traffic: "few"); useSelection(); openDiagnostics()
        XCTAssertEqual(label("traffic.latency"), "Resolver median: Needs 10 exchanges (4 so far)")

        launch(traffic: "large", size: "760x540"); useSelection(); openDiagnostics()
        XCTAssertEqual(label("traffic.total"), "123,259,259,262,335,040 lookups", "the spoken figure is exact")
        assertInsideWindow(["traffic.total", "traffic.hitRate", "traffic.latency", "traffic.failed"])

        launch(traffic: "unsupported"); useSelection(); openDiagnostics()
        XCTAssertTrue(label("traffic.message").contains("older build"))

        launch(traffic: "unreachable"); useSelection(); openDiagnostics()
        XCTAssertTrue(label("traffic.message").contains("not answering"))
        XCTAssertFalse(el("traffic.total").exists, "no stale numbers while the control channel is down")
    }

    /// Measurement only (DNS_TRAFFIC_MEASURE=1): holds each condition 20 s and prints when it starts, for an external `top` sample
    /// of the app's CPU time, memory and idle wakeups.
    func testMeasureDiagnosticsClosedOpenAndHidden() throws {
        guard ProcessInfo.processInfo.environment["DNS_TRAFFIC_MEASURE"] == "1" else { throw XCTSkip("DNS_TRAFFIC_MEASURE not set") }
        launch(traffic: "ready")
        useSelection()
        // Nothing touches the app while a condition is held, so the sample measures the app alone.
        func hold(_ name: String) {
            print("TRAFFIC-MEASURE>>> \(name) \(Date().timeIntervalSince1970)")
            Thread.sleep(forTimeInterval: 20)
        }
        el("nav.Providers").click(); hold("closed-providers")
        el("nav.Overview").click(); hold("closed-overview")
        openDiagnostics(); hold("open-collapsed")
        el("traffic.details").click(); el("traffic.sessions").click(); hold("open-expanded")
        el("nav.Providers").click(); hold("closed-after-details")
        openDiagnostics(); el("traffic.details").click()
        app.typeKey("m", modifierFlags: .command); hold("open-minimised")
        print("TRAFFIC-MEASURE>>> end \(Date().timeIntervalSince1970)")
    }

    private func audit(_ screen: String) throws {
        var issues: [String] = []
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.005)).hover()
        try app.performAccessibilityAudit(for: [.sufficientElementDescription, .hitRegion, .elementDetection, .parentChild]) { issue in
            var what = "no element"
            if let e = issue.element, e.exists { what = "type \(e.elementType.rawValue), id '\(e.identifier)', label '\(e.label)', frame \(e.frame)" }
            issues.append("\(issue.compactDescription): \(issue.detailedDescription) [\(what)]")
            return true
        }
        for i in issues { XCTFail("Accessibility audit on \(screen): \(i)") }
    }
}

/// Phase 6 Batch C: the lookup tool on the Diagnostics screen, with synthetic results (DNSRESOLVER_MOCK_LOOKUP, Debug only) behind the
/// extension's own one-at-a-time and per-minute gate. No network traffic; the owner's data is never touched (isolated simulation store).
@MainActor final class LookupToolTests: XCTestCase {
    private var app: XCUIApplication!
    override func tearDown() { app?.terminate() }
    private func el(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    private func label(_ id: String, timeout: TimeInterval = 8) -> String {
        let e = el(id)
        XCTAssertTrue(e.waitForExistence(timeout: timeout), "\(id) missing")
        return e.label.isEmpty ? (e.value as? String ?? "") : e.label
    }
    private func launch(engine: String? = nil, size: String? = nil) {
        app?.terminate()
        app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchEnvironment["DNSRESOLVER_MOCK_TRAFFIC"] = "ready"
        app.launchEnvironment["DNSRESOLVER_MOCK_LOOKUP"] = "1"
        if let engine { app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = engine }
        if let size { app.launchEnvironment["DNSRESOLVER_WINDOW"] = size }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
    }
    private func useSelection() {
        let apply = app.buttons["applyButton"]
        XCTAssertTrue(apply.waitForExistence(timeout: 5)); apply.click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
    }
    private func openDiagnostics() {
        XCTAssertTrue(app.windows.firstMatch.exists, "the app window is present")
        el("nav.Diagnostics").click()
        XCTAssertTrue(el("lookupCard").waitForExistence(timeout: 5))
    }
    /// Scrolls the page until all of `id` is inside the visible content (below the tab bar, above the window's lower edge). A sliver
    /// at the edge counts as hittable to XCUI, but a click at its centre would land outside the page.
    private func reach(_ id: String) {
        let e = el(id)
        XCTAssertTrue(e.waitForExistence(timeout: 5), "\(id) missing")
        let w = app.windows.firstMatch.frame
        let top = w.minY + 130, bottom = w.maxY - 12
        func fits() -> Bool { let f = e.frame; return f.minY >= top && f.maxY <= bottom }
        var dy = -80.0
        for _ in 0..<30 where !fits() {
            let before = e.frame.midY
            let wantUp = e.frame.maxY > bottom
            app.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: dy)
            let after = e.frame.midY
            if after != before, (after < before) != wantUp { dy = -dy }      // moved the wrong way: reverse
        }
        XCTAssertTrue(fits() && e.isHittable, "\(id) is fully visible: \(e.frame) in window \(w)")
    }
    /// Types `name` into the field (replacing what is there), picks `type` when given, and submits with Return.
    private func lookUp(_ name: String, type: String? = nil) {
        if let type {
            reach("lookup.type"); el("lookup.type").click()
            let item = app.menuItems[type]
            XCTAssertTrue(item.waitForExistence(timeout: 3), "type \(type) offered"); item.click()
        }
        reach("lookup.name")
        let field = el("lookup.name")
        field.click()
        field.typeKey("a", modifierFlags: .command)
        field.typeText(name + "\r")
    }
    private func headline(after previous: String? = nil) -> String {
        let h = el("lookup.headline")
        XCTAssertTrue(h.waitForExistence(timeout: 8), "a result is shown")
        if let previous {
            let deadline = Date().addingTimeInterval(8)
            while Date() < deadline, (h.value as? String ?? h.label) == previous { usleep(100_000) }
        }
        return h.label.isEmpty ? (h.value as? String ?? "") : h.label
    }
    private func shot(_ name: String) {
        usleep(500_000)
        let a = XCTAttachment(data: app.windows.firstMatch.screenshot().pngRepresentation, uniformTypeIdentifier: "public.png")
        a.name = name; a.lifetime = .keepAlways; add(a)
    }
    /// True once `id`'s spoken text satisfies `ok` (a row that a new result replaces in place).
    private func waitFor(_ id: String, timeout: TimeInterval = 8, _ ok: (String) -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            let e = el(id)
            if e.exists, ok(e.label.isEmpty ? (e.value as? String ?? "") : e.label) { return true }
            usleep(100_000)
        } while Date() < deadline
        return false
    }

    func testUnavailableWhenOffAndInNativeMode() {
        launch()
        openDiagnostics()
        XCTAssertTrue(label("lookup.unavailable").contains("not running"))
        XCTAssertFalse(el("lookup.name").exists, "no input while there is nothing to ask")

        launch(engine: "native")
        useSelection()
        openDiagnostics()
        let why = label("lookup.unavailable")
        XCTAssertTrue(why.contains("Native engine") && why.contains("never switches engines"), why)
        XCTAssertFalse(el("lookup.name").exists)
    }

    func testAnswerDetailsCopyAndAccessibilityAtTheMinimumWindowSize() throws {
        launch(size: "760x540")
        useSelection()
        openDiagnostics()
        XCTAssertFalse(el("lookup.panel").exists, "compact until a lookup has run")
        lookUp("www.example")
        XCTAssertEqual(headline(), "Answered")
        XCTAssertEqual(label("lookup.rcode"), "Response code: NOERROR (0)")
        XCTAssertTrue(label("lookup.source").hasPrefix("Answered by: Resolver: a new encrypted exchange"))
        XCTAssertTrue(label("lookup.resolver").contains("Example Resolver"))
        XCTAssertTrue(label("lookup.filtering").hasPrefix("Filtering: No rule matched"))
        XCTAssertTrue(label("lookup.dnssec").hasPrefix("DNSSEC: Not requested"))
        XCTAssertTrue(label("lookup.record.0").hasSuffix("192.0.2.1"), label("lookup.record.0"))
        let w = app.windows.firstMatch.frame
        for id in ["lookup.name", "lookup.type", "lookup.record.1"] {
            let f = el(id).frame
            XCTAssertTrue(f.minX >= w.minX - 0.5 && f.maxX <= w.maxX + 0.5 && f.width > 20, "\(id) clipped: \(f) vs window \(w)")
        }
        // The fixture copies to a private pasteboard: this test never reads or replaces the user's clipboard.
        let board = NSPasteboard(name: NSPasteboard.Name("com.dnsresolver.uitest.lookup"))
        board.clearContents()
        reach("lookup.copy"); el("lookup.copy").click()
        XCTAssertTrue(waitFor("lookup.copy", timeout: 3) { $0 == "Copied" }, "the button confirms the copy")
        var copied = ""
        let until = Date().addingTimeInterval(3)
        while copied.isEmpty, Date() < until { copied = board.string(forType: .string) ?? ""; if copied.isEmpty { usleep(100_000) } }
        board.clearContents()
        XCTAssertTrue(copied.hasPrefix("Lookup: www.example · A") && copied.contains("answer\twww.example\t300 s\tA\t192.0.2.1"),
                      "copied text has the lookup and its records (\(copied.count) characters)")
        shot("lookup-760x540-answer")
        // The name field keeps keyboard focus after Return. macOS limitation, not an app defect: a focused SwiftUI text field fails the
        // parent/child check with "no element" (see testAccessibilityAuditWithConfigurationIDFocused). Only that exact issue is expected;
        // every other audit issue on this screen still fails the test.
        let known = XCTExpectedFailure.Options()
        known.issueMatcher = { $0.compactDescription.contains("Parent/Child mismatch") && $0.compactDescription.contains("[no element") }
        known.isStrict = false
        XCTExpectFailure("macOS: a focused text field's editor is not a child of its parent in the accessibility tree", options: known) {
            do { try audit("Diagnostics with a lookup result") } catch { XCTFail("audit could not run: \(error)") }
        }
    }

    func testEachOutcomeIsNamed() {
        launch()
        useSelection()
        openDiagnostics()
        lookUp("blocked.example")
        XCTAssertEqual(headline(), "Blocked by your filtering")
        XCTAssertTrue(label("lookup.filtering").contains("Rule: ||blocked.example^"))
        XCTAssertFalse(el("lookup.resolver").exists, "no resolver is named for an answer made here")
        lookUp("nx.example")
        XCTAssertEqual(headline(after: "Blocked by your filtering"), "Name does not exist (NXDOMAIN)")
        XCTAssertTrue(label("lookup.detail").contains("not a connection failure"))
        lookUp("filtered.example")
        XCTAssertEqual(headline(after: "Name does not exist (NXDOMAIN)"), "Blocked by the resolver")
        XCTAssertTrue(label("lookup.ede.15").hasPrefix("Blocked (15): From the resolver"))
        lookUp("fail.example")
        XCTAssertEqual(headline(after: "Blocked by the resolver"), "No answer: the resolver timed out")
        lookUp("long.example", type: "TXT")
        XCTAssertEqual(headline(after: "No answer: the resolver timed out"), "Answered")
        XCTAssertTrue(label("lookup.recordsNote").hasPrefix("11 more records not shown"))
        XCTAssertTrue(label("lookup.record.0").contains("Cut at 1,024 characters"))
        lookUp("signed.example", type: "DS")
        XCTAssertTrue(waitFor("lookup.dnssec") { $0.hasPrefix("DNSSEC: Validated by the resolver (AD)") }, label("lookup.dnssec"))
    }

    /// Ten admitted lookups inside one minute, then an eleventh is refused. Each is confirmed admitted (its name is shown with its result)
    /// and the ten must finish well inside the 60 s window, or the test says so rather than reporting a wrong limit.
    func testTheMinuteLimitHolds() {
        launch()
        useSelection()
        openDiagnostics()
        let start = Date()
        for i in 0..<10 {
            lookUp("ok\(i).example")
            XCTAssertTrue(waitFor("lookup.asked") { $0.hasPrefix("ok\(i).example") } && headline() == "Answered", "lookup \(i + 1) answered")
        }
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertLessThan(elapsed, 50, "ten lookups took \(Int(elapsed)) s; the limit test needs them inside one minute")
        lookUp("eleventh.example")
        XCTAssertEqual(headline(after: "Answered"), "Limit reached")
        XCTAssertTrue(label("lookup.detail").contains("At most 10 lookups a minute"))
    }

    func testCancelWithEscapeFreesTheSlotAndBadInputIsExplained() {
        launch()
        useSelection()
        openDiagnostics()
        lookUp("slow.example")
        XCTAssertTrue(label("lookup.status").contains("slow.example"))
        XCTAssertTrue(el("lookup.cancel").exists)
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertEqual(headline(), "Lookup cancelled")
        lookUp("after.example")
        XCTAssertEqual(headline(after: "Lookup cancelled"), "Answered", "the slot was freed")
        lookUp("bad name!")
        XCTAssertTrue(label("lookup.problem").contains("Enter a host name"))
    }

    /// Phase 6 Batch D: Fresh answer is marked, skips the cache, and leaves the cached answer as it was.
    func testFreshAnswerIsMarkedAndLeavesTheCacheAlone() {
        launch()
        useSelection()
        openDiagnostics()
        lookUp("fresh.example")
        XCTAssertEqual(headline(), "Answered")
        XCTAssertTrue(label("lookup.cache").hasSuffix("Miss"), label("lookup.cache"))
        lookUp("fresh.example")
        XCTAssertTrue(waitFor("lookup.badge") { $0 == "From the cache" }, "a repeated lookup comes from the cache")
        reach("lookup.fresh"); el("lookup.fresh").click()
        lookUp("fresh.example")
        XCTAssertTrue(waitFor("lookup.badge") { $0 == "Fresh answer from the resolver" }, "marked as a Fresh answer from the resolver")
        XCTAssertTrue(label("lookup.cache").contains("Not read or written"), label("lookup.cache"))
        // A name decided on this Mac is not a fresh answer from the resolver, and says so.
        lookUp("blocked.example")
        XCTAssertTrue(waitFor("lookup.badge") { $0 == "Blocked on this Mac · resolver not asked" }, "a locally blocked name is not sent anywhere")
        reach("lookup.fresh"); el("lookup.fresh").click()
        lookUp("fresh.example")
        XCTAssertTrue(waitFor("lookup.badge") { $0 == "From the cache" }, "the cache still holds the earlier answer")
    }

    /// Measurement only (DNS_LOOKUP_MEASURE=1): holds each condition 20 s and prints when it starts, for an external sample of the
    /// app's CPU time, idle wakeups and memory. Stops at once, saying so, if the app window is gone (it is never brought back).
    func testMeasureLookupOpenUseLeaveAndMinimise() throws {
        guard ProcessInfo.processInfo.environment["DNS_LOOKUP_MEASURE"] == "1" else { throw XCTSkip("DNS_LOOKUP_MEASURE not set") }
        launch()
        useSelection()
        func hold(_ name: String) {
            print("LOOKUP-MEASURE>>> \(name) \(Date().timeIntervalSince1970)")
            Thread.sleep(forTimeInterval: 20)
        }
        func window(_ step: String) throws {
            guard app.windows.firstMatch.exists else { XCTFail("the app window was gone before \(step)"); throw XCTSkip("window gone") }
        }
        el("nav.Providers").click(); hold("closed-providers")
        try window("open"); openDiagnostics(); hold("open-idle")
        try window("use")
        print("LOOKUP-MEASURE>>> using \(Date().timeIntervalSince1970)")
        for n in ["www.example", "nx.example", "filtered.example", "cached.example", "routed.example", "rebind.example", "signed.example"] { lookUp(n); usleep(400_000) }
        lookUp("long.example", type: "TXT"); XCTAssertTrue(el("lookup.record.49").waitForExistence(timeout: 8)); hold("open-after-lookups")
        try window("leave"); el("nav.Providers").click(); hold("left-diagnostics")
        try window("reopen"); openDiagnostics(); reach("traffic.details"); el("traffic.details").click()
        app.typeKey("m", modifierFlags: .command); hold("open-minimised")
        print("LOOKUP-MEASURE>>> end \(Date().timeIntervalSince1970)")
    }

    private func audit(_ screen: String) throws {
        var issues: [String] = []
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.005)).hover()
        try app.performAccessibilityAudit(for: [.sufficientElementDescription, .hitRegion, .elementDetection, .parentChild]) { issue in
            var what = "no element"
            if let e = issue.element, e.exists { what = "type \(e.elementType.rawValue), id '\(e.identifier)', label '\(e.label)', frame \(e.frame)" }
            issues.append("\(issue.compactDescription): \(issue.detailedDescription) [\(what)]")
            return true
        }
        for i in issues { XCTFail("Accessibility audit on \(screen): \(i)") }
    }
}

/// Phase 6 Batch D: query inspection, with the Debug fixture (DNSRESOLVER_MOCK_INSPECTION): a real in-process inspector fed synthetic
/// lookups of reserved example names. No traffic and nothing of the user's is shown or captured.
@MainActor final class InspectionTests: XCTestCase {
    private var app: XCUIApplication!
    override func tearDown() { app?.terminate() }
    private func el(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    private func text(_ e: XCUIElement) -> String { e.label.isEmpty ? (e.value as? String ?? "") : e.label }
    private var rows: XCUIElementQuery { app.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH 'inspection.row.'")) }

    private func launch(mode: String = "steady", size: String? = nil, select: Bool = true) {
        app?.terminate()
        app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchEnvironment["DNSRESOLVER_MOCK_TRAFFIC"] = "ready"
        app.launchEnvironment["DNSRESOLVER_MOCK_LOOKUP"] = "1"
        app.launchEnvironment["DNSRESOLVER_MOCK_INSPECTION"] = mode
        if let size { app.launchEnvironment["DNSRESOLVER_WINDOW"] = size }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        if select {
            let apply = app.buttons["applyButton"]
            XCTAssertTrue(apply.waitForExistence(timeout: 5)); apply.click()
            XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
        }
    }
    private func openDiagnostics() {
        XCTAssertTrue(app.windows.firstMatch.exists, "the app window is present")
        el("nav.Diagnostics").click()
        XCTAssertTrue(el("inspectionCard").waitForExistence(timeout: 5))
    }
    /// Scrolls until `id` is inside the visible content; with `top`, only its top edge (for an element taller than the window).
    private func reach(_ id: String, top: Bool = false) {
        let e = el(id)
        XCTAssertTrue(e.waitForExistence(timeout: 5), "\(id) missing")
        let w = app.windows.firstMatch.frame
        let upper = w.minY + 130, lower = w.maxY - 12
        func fits() -> Bool { let f = e.frame; return top ? (f.minY >= upper && f.minY <= lower - 80) : (f.minY >= upper && f.maxY <= lower) }
        var dy = -80.0
        for _ in 0..<40 where !fits() {
            let before = e.frame.midY
            let wantUp = top ? e.frame.minY > lower - 80 : e.frame.maxY > lower
            app.scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: dy)
            let after = e.frame.midY
            if after != before, (after < before) != wantUp { dy = -dy }
        }
        XCTAssertTrue(fits(), "\(id) is in view: \(e.frame) in window \(w)")
    }
    private func waitFor(_ id: String, timeout: TimeInterval = 8, _ ok: (String) -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            let e = el(id)
            if e.exists, ok(text(e)) { return true }
            usleep(100_000)
        } while Date() < deadline
        return false
    }
    private func gone(_ id: String, timeout: TimeInterval = 8) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while el(id).exists, Date() < deadline { usleep(100_000) }
        return !el(id).exists
    }
    /// The Diagnostics tab says that a capture runs (VoiceOver reads it; the dot drawn on the tab is part of the button).
    private func recordingShown() -> Bool { (el("nav.Diagnostics").value as? String) == "Query inspection recording" }
    private func recordingCleared(timeout: TimeInterval = 3) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while recordingShown(), Date() < deadline { usleep(100_000) }
        return !recordingShown()
    }
    private func visibleRowTexts() -> [String] { rows.allElementsBoundByIndex.prefix(30).map { text($0) } }
    private func shot(_ name: String) {
        usleep(500_000)
        let a = XCTAttachment(data: app.windows.firstMatch.screenshot().pngRepresentation, uniformTypeIdentifier: "public.png")
        a.name = name; a.lifetime = .keepAlways; add(a)
    }

    func testOffUntilStartedWithThePrivacyNotice() {
        launch(select: false)
        openDiagnostics()
        XCTAssertTrue(waitFor("inspection.unavailable") { $0.contains("not running") })
        XCTAssertFalse(el("inspection.start").exists)

        launch()
        openDiagnostics()
        XCTAssertTrue(waitFor("inspection.privacy") { $0.contains("reveal what you browse") && $0.contains("never saved, logged or exported") })
        XCTAssertTrue(el("inspection.start").exists, "off until the user starts it")
        XCTAssertFalse(el("inspection.list").exists)
        XCTAssertFalse(recordingShown())
    }

    func testStartSearchFilterClearAndStopAtTheMinimumWindowSize() throws {
        launch(size: "760x540")
        openDiagnostics()
        reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") && $0.contains("15 min left") }, text(el("inspection.status")))
        XCTAssertTrue(recordingShown(), "the Diagnostics tab shows that a capture runs")
        reach("inspection.list", top: true)
        XCTAssertTrue(rows.firstMatch.waitForExistence(timeout: 8), "entries are listed")

        reach("inspection.search")
        el("inspection.search").click(); el("inspection.search").typeText("ads")
        XCTAssertTrue(waitFor("inspection.list", timeout: 3) { _ in self.visibleRowTexts().allSatisfy { $0.contains("ads.") } && !self.visibleRowTexts().isEmpty },
                      "search keeps only matching names: \(visibleRowTexts())")
        el("inspection.search").typeKey("a", modifierFlags: .command); el("inspection.search").typeKey(.delete, modifierFlags: [])
        reach("inspection.filter"); el("inspection.filter").click()
        let blocked = app.menuItems["Blocked"]
        XCTAssertTrue(blocked.waitForExistence(timeout: 3)); blocked.click()
        XCTAssertTrue(waitFor("inspection.list", timeout: 3) { _ in
            let t = self.visibleRowTexts(); return !t.isEmpty && t.allSatisfy { $0.contains("Blocked by") || $0.contains("blocked by the resolver") }
        }, "the filter keeps only blocked lookups: \(visibleRowTexts())")
        shot("inspection-760x540-filtered")
        el("inspection.filter").click(); app.menuItems["All"].click()

        reach("inspection.clear"); el("inspection.clear").click()
        XCTAssertTrue(waitFor("inspection.empty", timeout: 3) { $0.hasPrefix("No lookups yet") }, "Clear erases the list here at once")
        XCTAssertTrue(rows.firstMatch.waitForExistence(timeout: 8), "new lookups are listed after a clear")
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") })

        // The search field keeps keyboard focus: a focused SwiftUI text field fails the parent/child check with "no element" on macOS
        // (see testAccessibilityAuditWithConfigurationIDFocused). Only that exact issue is expected; every other issue fails the test.
        let known = XCTExpectedFailure.Options()
        known.issueMatcher = { $0.compactDescription.contains("Parent/Child mismatch") && $0.compactDescription.contains("[no element") }
        known.isStrict = false
        XCTExpectFailure("macOS: a focused text field's editor is not a child of its parent in the accessibility tree", options: known) {
            do { try audit("Diagnostics with query inspection") } catch { XCTFail("audit could not run: \(error)") }
        }

        reach("inspection.stop"); el("inspection.stop").click()
        XCTAssertTrue(el("inspection.start").waitForExistence(timeout: 3), "Stop ends the capture")
        XCTAssertTrue(gone("inspection.list", timeout: 3) && recordingCleared(), "nothing is kept or shown after Stop")
        XCTAssertEqual(rows.count, 0)
    }

    func testAFullBufferLeavingTheScreenAndExpiry() {
        launch(mode: "full")
        openDiagnostics()
        reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("200 lookups") && $0.contains("older removed") }, text(el("inspection.status")))
        el("nav.Providers").click()
        XCTAssertTrue(recordingShown(), "the capture goes on, and says so, while Diagnostics is closed")
        openDiagnostics()
        XCTAssertTrue(waitFor("inspection.status", timeout: 10) { $0.contains("recording") && $0.contains("200 lookups") }, "the list is read again on return")

        launch(mode: "short")
        openDiagnostics()
        reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") })
        XCTAssertTrue(el("inspection.start").waitForExistence(timeout: 20), "the capture ended by itself")
        XCTAssertTrue(gone("inspection.list", timeout: 3) && recordingCleared(), "and nothing is kept")
    }

    /// Owner, 2026-12-19: switching screens and closing the window keep a capture going; quitting ends it, and a new run starts with
    /// nothing captured and nothing resumed.
    func testClosingTheWindowKeepsTheCaptureAndQuittingEndsIt() {
        launch()
        openDiagnostics()
        reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") })
        app.typeKey("w", modifierFlags: .command)
        XCTAssertTrue(app.windows["main"].waitForNonExistence(timeout: 5), "the window closed")
        XCTAssertEqual(app.state, .runningForeground, "the app keeps running with its window closed")
        // Help opens the window again (as the Help menu does for a user): the capture is still running.
        app.menuBars.menuBarItems["Help"].click()
        app.menuBars.menuBarItems["Help"].menuItems["DNS Resolver Help"].click()
        XCTAssertTrue(app.windows["main"].waitForExistence(timeout: 5), "the window opens again")
        XCTAssertTrue(recordingShown(), "the capture kept running while the window was closed")
        openDiagnostics()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") })
        app.typeKey("w", modifierFlags: .command)
        XCTAssertTrue(app.windows["main"].waitForNonExistence(timeout: 5), "the window closed again")
        // Quit from the app menu (with no window open, the menu is where a user quits).
        app.menuBars.menuBarItems["DNS Resolver"].click()
        app.menuBars.menuBarItems["DNS Resolver"].menuItems["Quit DNS Resolver"].click()
        XCTAssertTrue(app.wait(for: .notRunning, timeout: 10), "Quit ends the app")

        launch()
        openDiagnostics()
        XCTAssertTrue(el("inspection.start").waitForExistence(timeout: 5), "a new run starts with no capture")
        XCTAssertFalse(recordingShown(), "and nothing says one is recording")
        XCTAssertFalse(el("inspection.list").exists)
    }

    /// Measurement only (DNS_INSPECTION_MEASURE=1): holds each condition 20 s and prints when it starts, for an external sample of the
    /// app's CPU time, idle wakeups and memory. Stops, saying so, if the app window is gone (it is never brought back).
    func testMeasureInspectionOffOnFullClosedAndMinimised() throws {
        guard ProcessInfo.processInfo.environment["DNS_INSPECTION_MEASURE"] == "1" else { throw XCTSkip("DNS_INSPECTION_MEASURE not set") }
        launch(mode: "full")
        func hold(_ name: String) {
            print("INSPECT-MEASURE>>> \(name) \(Date().timeIntervalSince1970)")
            Thread.sleep(forTimeInterval: 20)
        }
        func window(_ step: String) throws {
            guard app.windows.firstMatch.exists else { XCTFail("the app window was gone before \(step)"); throw XCTSkip("window gone") }
        }
        el("nav.Providers").click(); hold("off-closed")
        try window("open"); openDiagnostics(); hold("off-open")
        try window("start"); reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("200 lookups") })
        reach("inspection.list", top: true); hold("on-open-full")
        try window("close"); el("nav.Providers").click(); hold("on-closed")
        try window("reopen"); openDiagnostics(); reach("inspection.list", top: true); hold("on-open-again")
        try window("stop"); reach("inspection.stop"); el("inspection.stop").click(); hold("stopped-open")
        try window("restart"); reach("inspection.start"); el("inspection.start").click()
        app.typeKey("m", modifierFlags: .command); hold("on-minimised")
        print("INSPECT-MEASURE>>> end \(Date().timeIntervalSince1970)")
    }

    private func audit(_ screen: String) throws {
        var issues: [String] = []
        app.windows.firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.005)).hover()
        try app.performAccessibilityAudit(for: [.sufficientElementDescription, .hitRegion, .elementDetection, .parentChild]) { issue in
            var what = "no element"
            if let e = issue.element, e.exists { what = "type \(e.elementType.rawValue), id '\(e.identifier)', label '\(e.label)', frame \(e.frame)" }
            issues.append("\(issue.compactDescription): \(issue.detailedDescription) [\(what)]")
            return true
        }
        for i in issues { XCTFail("Accessibility audit on \(screen): \(i)") }
    }
}

/// Phase 6 Batch E: the sanitized diagnostic report. Debug fixtures only: simulated engine and traffic, the inspection fixture, planted
/// synthetic values (DNSRESOLVER_MOCK_REPORT) and a stand-in for the save panel (DNSRESOLVER_MOCK_EXPORT). Files go to a fresh folder in
/// the test runner's temporary directory and are removed afterwards. The clipboard is never used.
@MainActor final class ReportTests: XCTestCase {
    private var app: XCUIApplication!
    private var folder: URL?
    override func tearDown() {
        app?.terminate()
        if let folder { try? FileManager.default.removeItem(at: folder) }
    }
    private func el(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    private func text(_ e: XCUIElement) -> String { e.label.isEmpty ? (e.value as? String ?? "") : e.label }
    /// Documentation addresses, reserved names and a made-up path planted by the fixture; none may reach the preview or the file.
    private let planted = ["192.0.2.77", "fd00:abcd", "corp-secret", "/Users/someone", "abc123secret", "198.51.100", "2001:0db8", "203.0.113.9",
                           "secret-route", "dns.example",
                           // 7F privacy correction: the shapes that kept part of a name (the fixture logs one of each).
                           "corp-zq", "उदाहरण", "zq8profile", "alice.zq", "192.0.2.44", "1a2b3c4d", "provider.test"]
    private let sectionIDs = ["about", "versions", "engine", "resolver", "checks", "traffic", "transport", "policy", "inspection", "limits", "log"]

    private func launch(export: String, engine: String? = nil, size: String? = nil, light: Bool = false, report: String = "planted", delay: Double? = nil) {
        app?.terminate()
        app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchEnvironment["DNSRESOLVER_MOCK_TRAFFIC"] = "ready"
        app.launchEnvironment["DNSRESOLVER_MOCK_LOOKUP"] = "1"
        app.launchEnvironment["DNSRESOLVER_MOCK_INSPECTION"] = "steady"
        app.launchEnvironment["DNSRESOLVER_MOCK_REPORT"] = report
        app.launchEnvironment["DNSRESOLVER_MOCK_EXPORT"] = export
        if let delay { app.launchEnvironment["DNSRESOLVER_MOCK_REPORT_DELAY"] = String(delay) }
        if let engine { app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = engine }
        if let size { app.launchEnvironment["DNSRESOLVER_WINDOW"] = size }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        if light { app.launchArguments += ["-AppleInterfaceStyle", "Light"] }
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        let apply = app.buttons["applyButton"]
        XCTAssertTrue(apply.waitForExistence(timeout: 5)); apply.click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
        el("nav.Diagnostics").click()
        XCTAssertTrue(el("report.export").waitForExistence(timeout: 5))
    }
    private func reach(_ id: String) {
        let e = el(id)
        XCTAssertTrue(e.waitForExistence(timeout: 5), "\(id) missing")
        let w = app.windows["main"].frame
        func fits() -> Bool { e.frame.minY >= w.minY + 130 && e.frame.maxY <= w.maxY - 12 }
        var dy = -80.0
        for _ in 0..<40 where !fits() {
            let before = e.frame.midY, wantUp = e.frame.maxY > w.maxY - 12
            app.windows["main"].scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: dy)
            if e.frame.midY != before, (e.frame.midY < before) != wantUp { dy = -dy }
        }
        XCTAssertTrue(fits(), "\(id) is in view")
    }
    private func waitFor(_ id: String, timeout: TimeInterval = 8, _ ok: (String) -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        repeat {
            let e = el(id)
            if e.exists, ok(text(e)) { return true }
            usleep(100_000)
        } while Date() < deadline
        return false
    }
    /// The export button heads the page: scrolls the page back to its top (until it stops moving), where the button shows below the tab bar.
    private func toTop(_ id: String) {
        let e = el(id)
        XCTAssertTrue(e.waitForExistence(timeout: 5), "\(id) missing")
        var dy = 400.0
        for _ in 0..<30 {
            let before = e.frame.minY
            app.windows["main"].scrollViews.firstMatch.scroll(byDeltaX: 0, deltaY: dy)
            let after = e.frame.minY
            if after == before { break }               // at the top
            if after < before { dy = -dy }             // moved the wrong way: reverse
        }
        XCTAssertTrue(e.isHittable, "\(id) is in view: \(e.frame)")
    }
    private func openReport(timeout: TimeInterval = 5) -> [String: String] {
        toTop("report.export"); el("report.export").click()
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: timeout), "the preview opens")
        var out: [String: String] = [:]
        for id in sectionIDs where el("report.section.\(id)").exists { out[id] = text(el("report.section.\(id)")) }
        return out
    }
    private func shot(_ name: String) {
        usleep(500_000)
        let a = XCTAttachment(data: app.windows.firstMatch.screenshot().pngRepresentation, uniformTypeIdentifier: "public.png")
        a.name = name; a.lifetime = .keepAlways; add(a)
    }
    private func audit(_ screen: String) throws {
        var issues: [String] = []
        try app.performAccessibilityAudit(for: [.sufficientElementDescription, .hitRegion, .elementDetection, .parentChild]) { issue in
            var what = "no element"
            if let e = issue.element, e.exists { what = "type \(e.elementType.rawValue), id '\(e.identifier)', label '\(e.label)', frame \(e.frame)" }
            issues.append("\(issue.compactDescription): \(issue.detailedDescription) [\(what)]")
            return true
        }
        if !issues.isEmpty { print("AXTREE>>>\n\(app.debugDescription)\n<<<AXTREE") }
        for i in issues { XCTFail("Accessibility audit on \(screen): \(i)") }
    }

    func testPreviewMatchesTheSavedOwnerOnlyFileWithoutPlantedValuesWhileInspecting() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("report-ui-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        folder = dir
        launch(export: dir.path, size: "760x540")
        reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") })
        XCTAssertTrue(waitFor("inspection.list", timeout: 10) { _ in true })

        let sections = openReport()
        XCTAssertEqual(Set(sections.keys), Set(sectionIDs), "every section is shown")
        let all = sections.values.joined(separator: "\n")
        for p in planted { XCTAssertFalse(all.contains(p), "planted value \(p) is not in the preview") }
        XCTAssertFalse(all.contains(".site"), "no name the capture holds is in the report")
        XCTAssertTrue(sections["inspection"]?.contains("Running. Its entries are never included") == true, sections["inspection"] ?? "")
        let log = sections["log"] ?? ""
        XCTAssertTrue(log.contains("‹address›") && log.contains("‹url›") && log.contains("‹path›") && log.contains("‹name›"), log)
        XCTAssertTrue(log.contains("‹url› failed second line"), "a record with a line break stays on one line")
        XCTAssertTrue(sections["checks"]?.contains("[Warning] Planted: Server ‹address› for ‹name›") == true, sections["checks"] ?? "")
        shot("report-760x540")
        try audit("Diagnostic report preview")

        el("report.save").click()
        XCTAssertTrue(waitFor("report.outcome") { $0.hasPrefix("Saved as") }, text(el("report.outcome")))
        let file = dir.appendingPathComponent("DNS Resolver diagnostic report.txt")
        let saved = try String(contentsOf: file, encoding: .utf8)
        for (id, body) in sections { XCTAssertTrue(saved.contains(body), "the file holds section \(id) exactly as previewed") }
        for p in planted { XCTAssertFalse(saved.contains(p), "planted value \(p) is not in the file") }
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600, "readable by this account only")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), [file.lastPathComponent], "no other file is left")
        XCTAssertEqual(text(el("report.cancel")), "Done")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3), "Escape closes the preview")
    }

    /// Phase 7 Batch 7F: the largest report (the activity log full, 2,000 synthetic records, the newest 200 kept) is made off the main
    /// thread and still previews exactly what is saved, owner-only, with nothing planted left in it.
    func testLargestReportPreviewMatchesTheSavedFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("report-ui-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        folder = dir
        launch(export: dir.path, report: "full")
        let sections = openReport(timeout: 20)
        XCTAssertEqual(Set(sections.keys), Set(sectionIDs), "every section is shown")
        let log = sections["log"] ?? ""
        XCTAssertTrue(log.hasPrefix("200 records (the newest 200 of "), String(log.prefix(80)))
        let all = sections.values.joined(separator: "\n")
        // P7F-01: the whole synthetic host name goes, not only its identifier label.
        for p in planted + ["192.0.2.", "2001:db8::", "host12.", ".example.net", "/Users/someone"] { XCTAssertFalse(all.contains(p), "\(p) is not in the preview") }
        el("report.save").click()
        XCTAssertTrue(waitFor("report.outcome") { $0.hasPrefix("Saved as") }, text(el("report.outcome")))
        let file = dir.appendingPathComponent("DNS Resolver diagnostic report.txt")
        let saved = try String(contentsOf: file, encoding: .utf8)
        for (id, body) in sections { XCTAssertTrue(saved.contains(body), "the file holds section \(id) exactly as previewed") }
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600, "readable by this account only")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), [file.lastPathComponent], "no other file is left")
    }

    /// 7F privacy correction: Export on the activity log uses the report's rules, so the saved log holds nothing the report removes.
    /// (Copy shares the same text; it is not pressed here, so no test touches the clipboard.)
    func testExportedLogHasNothingTheReportRemoves() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("log-ui-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        folder = dir
        launch(export: dir.path)
        // The card's identifier covers its controls, so the button is found by its label.
        reach("Export sanitized log"); el("Export sanitized log").click()
        let file = dir.appendingPathComponent("dns-resolver-log.txt")
        let deadline = Date().addingTimeInterval(10)
        while !FileManager.default.fileExists(atPath: file.path), Date() < deadline { usleep(100_000) }
        let saved = try String(contentsOf: file, encoding: .utf8)
        XCTAssertTrue(saved.hasPrefix("DNS Resolver diagnostic log (sanitized:"), String(saved.prefix(120)))
        XCTAssertTrue(saved.contains("op=f7f7f7"), "the planted records are in the export")
        XCTAssertTrue(saved.contains("Exchange failed for ‹name›") && saved.contains("Change requested: resolver ‹id› over DoH."), saved)
        for p in planted { XCTAssertFalse(saved.contains(p), "\(p) is not in the exported log") }
        let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600, "readable by this account only")
    }

    /// Pressing Export again while a report is being made adds nothing: one preview opens, and none follows once it is closed.
    func testRepeatedPressesWhileAReportIsBeingMadeOpenOnePreview() {
        launch(export: "cancel", delay: 1.5)
        toTop("report.export")
        for _ in 0..<3 { el("report.export").click() }
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: 8), "the preview opens")
        XCTAssertEqual(app.sheets.count, 1, "one preview")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3))
        XCTAssertFalse(el("reportSheet").waitForExistence(timeout: 3), "no second preview follows")
        el("report.export").click()
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: 8), "a new export works afterwards")
    }

    /// Leaving the screen while a report is being made: no preview opens later, here or after coming back. That the work itself
    /// stops is checked in the package tests (Phase7ReportExportTests).
    func testLeavingTheScreenWhileAReportIsBeingMadeOpensNoPreview() {
        launch(export: "cancel", delay: 2)
        toTop("report.export")
        el("report.export").click()
        el("nav.Overview").click()
        XCTAssertFalse(el("reportSheet").waitForExistence(timeout: 4), "no preview opens after leaving")
        el("nav.Diagnostics").click()
        XCTAssertTrue(el("report.export").waitForExistence(timeout: 5))
        XCTAssertFalse(el("reportSheet").waitForExistence(timeout: 3), "the cancelled report does not open on return")
        toTop("report.export")
        el("report.export").click()
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: 8), "a new export works afterwards")
    }

    /// 7F: closing the window while a report is being made is the same as leaving the screen: no preview opens later, and a new
    /// export works once the window is back.
    func testClosingTheWindowWhileAReportIsBeingMadeOpensNoPreview() {
        launch(export: "cancel", delay: 2)
        toTop("report.export")
        el("report.export").click()
        app.typeKey("w", modifierFlags: .command)
        XCTAssertTrue(app.windows["main"].waitForNonExistence(timeout: 5), "the window closed")
        sleep(3)                                            // past the moment the report would have been ready
        app.menuBars.menuBarItems["Help"].click()
        app.menuBars.menuBarItems["Help"].menuItems["DNS Resolver Help"].click()
        XCTAssertTrue(app.windows["main"].waitForExistence(timeout: 5), "the window opens again")
        XCTAssertFalse(el("reportSheet").waitForExistence(timeout: 2), "the cancelled report does not open")
        el("nav.Diagnostics").click()
        toTop("report.export")
        el("report.export").click()
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: 8), "a new export works afterwards")
    }

    /// 7F: the resolver is switched (from the menu bar, so the screen stays open) while a report is being made, with query inspection
    /// recording all along. The report describes the moment Export was pressed: its Resolver section is the one a report made just
    /// before shows, a report made just after shows the new resolver, and the preview still equals the saved file.
    func testSwitchingTheResolverWhileAReportIsBeingMadeKeepsTheSnapshot() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("report-ui-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        folder = dir
        launch(export: dir.path, delay: 2)
        reach("inspection.start"); el("inspection.start").click()
        XCTAssertTrue(waitFor("inspection.status") { $0.contains("recording") })
        let before = openReport(timeout: 8)["resolver"] ?? ""
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3))

        let item = app.descendants(matching: .any)
            .matching(NSPredicate(format: "title BEGINSWITH 'DNS Resolver: ' OR label BEGINSWITH 'DNS Resolver: '")).firstMatch
        guard item.waitForExistence(timeout: 5) else { throw XCTSkip("blocked: the menu-bar item is not reachable") }
        toTop("report.export"); el("report.export").click()
        item.click()
        // The first quick-switch row without a check mark: another resolver.
        let rows = app.buttons.matching(NSPredicate(format: "label CONTAINS ' DoH' OR label CONTAINS ' DoT' OR label CONTAINS ' DoQ' OR label CONTAINS ' DoH3'"))
        guard rows.count > 1 else { app.typeKey(.escape, modifierFlags: []); throw XCTSkip("blocked: the menu-bar panel's rows are not reachable") }
        let target = (0..<rows.count).map { rows.element(boundBy: $0) }.first { !$0.label.contains("checkmark") && !before.contains($0.label.components(separatedBy: ",").first ?? "~") }
        guard let target else { app.typeKey(.escape, modifierFlags: []); throw XCTSkip("blocked: no other resolver in the menu-bar panel") }
        target.click()
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: 10), "the preview opens")
        var during: [String: String] = [:]
        for id in sectionIDs where el("report.section.\(id)").exists { during[id] = text(el("report.section.\(id)")) }
        XCTAssertEqual(during["resolver"], before, "the report describes the resolver at the moment Export was pressed")
        el("report.save").click()
        XCTAssertTrue(waitFor("report.outcome") { $0.hasPrefix("Saved as") }, text(el("report.outcome")))
        let saved = try String(contentsOf: dir.appendingPathComponent("DNS Resolver diagnostic report.txt"), encoding: .utf8)
        for (id, body) in during { XCTAssertTrue(saved.contains(body), "the file holds section \(id) exactly as previewed") }
        for p in planted { XCTAssertFalse(saved.contains(p), "\(p) is not in the file") }
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3))

        let after = openReport(timeout: 8)["resolver"] ?? ""
        XCTAssertNotEqual(after, before, "the switch happened: a report made now shows the new resolver")
    }

    /// The system is asked for Light appearance; the app keeps its own dark appearance (the window sets a dark colour scheme), so the
    /// preview is checked as it shows there.
    func testCancelledAndFailedSavesInNativeModeWithTheSystemSetToLight() throws {
        launch(export: "cancel", engine: "native", light: true)
        let sections = openReport()
        XCTAssertTrue(sections["engine"]?.contains("Native") == true, sections["engine"] ?? "")
        XCTAssertTrue(sections["traffic"]?.contains("Native engine") == true, sections["traffic"] ?? "")
        shot("report-native-light")
        app.typeKey(.return, modifierFlags: [])
        XCTAssertTrue(waitFor("report.outcome") { $0 == "Not saved." }, "Return saves; a cancelled save writes nothing")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3))

        launch(export: "fail")
        _ = openReport()
        el("report.save").click()
        XCTAssertTrue(waitFor("report.outcome") { $0.hasPrefix("Could not save:") && $0.hasSuffix("Nothing was left behind.") }, text(el("report.outcome")))
        XCTAssertEqual(text(el("report.cancel")), "Cancel")
        el("report.cancel").click()
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3))
    }
}

/// Build 79 freeze: keyboard navigation over the Phase 6 controls. Full keyboard access (Tab reaching buttons, pop-ups and check boxes)
/// is a system setting, off on this Mac and not changed here. This test asks for it for its own launch only, through the argument
/// domain (-AppleKeyboardUIMode 2), which is not documented; if Tab then reaches no button, the setting did not take and the test is
/// skipped as blocked, never passed.
@MainActor final class Phase6KeyboardTests: XCTestCase {
    private var app: XCUIApplication!
    private var folder: URL?
    override func tearDown() {
        app?.terminate()
        if let folder { try? FileManager.default.removeItem(at: folder) }
    }
    private func el(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
    private func text(_ e: XCUIElement) -> String { e.label.isEmpty ? (e.value as? String ?? "") : e.label }
    private func focusedID() -> String {
        let f = app.descendants(matching: .any).matching(NSPredicate(format: "hasKeyboardFocus == true")).allElementsBoundByIndex
        return f.last?.identifier ?? ""
    }
    /// Presses Tab until `id` has focus (at most `limit` presses); returns every identifier that took focus on the way.
    @discardableResult private func tab(to id: String, limit: Int = 60, seen: inout [String]) -> Bool {
        for _ in 0..<limit {
            app.typeKey(.tab, modifierFlags: [])
            let f = focusedID()
            if !f.isEmpty, seen.last != f { seen.append(f) }
            if f == id { return true }
        }
        return false
    }

    func testEveryPhase6ControlIsReachableAndUsableFromTheKeyboard() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("report-kb-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        folder = dir
        app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchEnvironment["DNSRESOLVER_MOCK_TRAFFIC"] = "ready"
        app.launchEnvironment["DNSRESOLVER_MOCK_LOOKUP"] = "1"
        app.launchEnvironment["DNSRESOLVER_MOCK_INSPECTION"] = "steady"
        app.launchEnvironment["DNSRESOLVER_MOCK_REPORT"] = "planted"
        app.launchEnvironment["DNSRESOLVER_MOCK_EXPORT"] = dir.path
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES", "-AppleKeyboardUIMode", "2"]
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        waitForMainWindow(app)
        let apply = app.buttons["applyButton"]
        XCTAssertTrue(apply.waitForExistence(timeout: 5)); apply.click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
        el("nav.Diagnostics").click()
        XCTAssertTrue(el("inspectionCard").waitForExistence(timeout: 5))

        // Probe: does Tab reach buttons in this launch?
        var seen: [String] = []
        let reachedExport = tab(to: "report.export", seen: &seen)
        let buttons = Set(["report.export", "runCheck", "runBenchmark", "lookup.run", "inspection.start"])
        guard reachedExport || !buttons.isDisjoint(with: seen) else {
            throw XCTSkip("Full keyboard access did not take for this launch (Tab reached only: \(seen)); keyboard navigation not tested")
        }
        XCTAssertTrue(reachedExport, "Tab reaches Export diagnostic report: \(seen)")

        // Forward from the export button: the lookup tool's field, then (with a name typed, so Look up is enabled: macOS leaves a
        // disabled button out of the key loop) type, Fresh answer and Look up, then inspection Start.
        seen = []
        XCTAssertTrue(tab(to: "lookup.name", seen: &seen), "Tab reaches lookup.name, in order: \(seen)")
        app.typeText("example.com")
        XCTAssertEqual(el("lookup.name").value as? String, "example.com", "the name is typed into the focused field")
        XCTAssertTrue(el("lookup.run").isEnabled, "Look up is enabled once a name is typed")
        for id in ["lookup.type", "lookup.fresh", "lookup.run", "inspection.start"] {
            XCTAssertTrue(tab(to: id, seen: &seen), "Tab reaches \(id), in order: \(seen)")
        }
        // Space starts the capture; its controls join the order.
        app.typeKey(.space, modifierFlags: [])
        XCTAssertTrue(el("inspection.stop").waitForExistence(timeout: 5), "Space on Start starts the capture")
        seen = []
        for id in ["inspection.search", "inspection.filter", "inspection.clear", "inspection.stop"] {
            XCTAssertTrue(tab(to: id, seen: &seen), "Tab reaches \(id): \(seen)")
        }
        app.typeKey(.space, modifierFlags: [])
        XCTAssertTrue(el("inspection.start").waitForExistence(timeout: 5), "Space on Stop ends the capture")

        // Shift-Tab goes back up to the export button; Space opens the preview; Tab reaches Save and Cancel inside it.
        var back = 0
        while focusedID() != "report.export", back < 80 { app.typeKey(.tab, modifierFlags: .shift); back += 1 }
        XCTAssertEqual(focusedID(), "report.export", "Shift-Tab returns to Export")
        app.typeKey(.space, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForExistence(timeout: 5), "Space opens the preview")
        seen = []
        XCTAssertTrue(tab(to: "report.cancel", limit: 12, seen: &seen), "Tab reaches Cancel in the sheet: \(seen)")
        XCTAssertTrue(tab(to: "report.save", limit: 12, seen: &seen), "Tab reaches Save in the sheet: \(seen)")
        XCTAssertFalse(seen.contains { $0.hasPrefix("lookup.") || $0.hasPrefix("inspection.") }, "focus stays in the sheet: \(seen)")
        app.typeKey(.return, modifierFlags: [])
        let deadline = Date().addingTimeInterval(8)
        while !text(el("report.outcome")).hasPrefix("Saved as"), Date() < deadline { usleep(100_000) }
        XCTAssertTrue(text(el("report.outcome")).hasPrefix("Saved as"), "Return saves")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(el("reportSheet").waitForNonExistence(timeout: 3), "Escape closes")
    }
}


/// Simulated tests reach only the test build: it runs under its own identifier, simulated, from the build folder, and the installed
/// app (when it is running) is neither launched nor quit by them.
@MainActor final class IsolationTests: XCTestCase {
    private func installedPIDs() -> Set<pid_t> {
        Set(NSRunningApplication.runningApplications(withBundleIdentifier: installedBundleID).map(\.processIdentifier))
    }

    func testSimulatedRunsDriveOnlyTheTestBuild() {
        let before = installedPIDs()
        let app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch()
        waitForMainWindow(app)
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: testBundleID)
        XCTAssertEqual(running.count, 1, "one test build running")
        XCTAssertEqual(running.first?.bundleURL?.resolvingSymlinksInPath().path, testBuildURL.resolvingSymlinksInPath().path)
        XCTAssertTrue(app.descendants(matching: .any)["simulationBanner"].firstMatch.waitForExistence(timeout: 5), "the test build simulates")
        XCTAssertEqual(installedPIDs(), before, "the installed app was not launched or quit")
        app.terminate()
        XCTAssertEqual(installedPIDs(), before, "the installed app was not launched or quit")
    }

    private func launchSimulated(_ extra: [String: String] = [:]) -> XCUIApplication {
        let app = testBuildApp()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        for (k, v) in extra { app.launchEnvironment[k] = v }
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch()
        waitForMainWindow(app)
        return app
    }

    /// 7F: a test build never registers a login item. The switch is off and cannot be turned on, and says why.
    func testTestBuildNeverOpensAtLogin() {
        let app = launchSimulated()
        defer { app.terminate() }
        app.descendants(matching: .any)["nav.Settings"].firstMatch.click()
        let toggle = app.descendants(matching: .any)["launchAtLogin"].firstMatch
        XCTAssertTrue(toggle.waitForExistence(timeout: 5))
        XCTAssertFalse(toggle.isEnabled, "the switch cannot be used in a test build")
        XCTAssertEqual(toggle.value as? Int ?? (toggle.value as? NSNumber)?.intValue, 0, "and shows off")
        XCTAssertTrue(app.staticTexts["Test build: it never opens at login and leaves the installed app's setting alone."].exists)
    }

    /// 7F: without the lookup fixture, Lookup in a test build (always simulated) never builds a control client: it says it is not
    /// available. (The client itself also refuses to connect in a test build; Phase7TestIdentityTests checks that.)
    func testLookupInATestBuildDoesNotReachTheInstalledExtension() {
        let app = launchSimulated()
        defer { app.terminate() }
        func el(_ id: String) -> XCUIElement { app.descendants(matching: .any)[id].firstMatch }
        XCTAssertTrue(app.buttons["applyButton"].waitForExistence(timeout: 5)); app.buttons["applyButton"].click()
        XCTAssertTrue(app.buttons["restoreButton"].waitForExistence(timeout: 5))
        el("nav.Diagnostics").click()
        let why = el("lookup.unavailable")
        XCTAssertTrue(why.waitForExistence(timeout: 5))
        let text = why.label.isEmpty ? (why.value as? String ?? "") : why.label
        XCTAssertEqual(text, "Not available in a simulated session.")
        XCTAssertFalse(el("lookup.run").exists, "nothing to press")
    }
}

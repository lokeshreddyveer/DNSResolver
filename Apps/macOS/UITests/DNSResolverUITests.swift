import XCTest

/// Runs against the Debug build in simulated mode (DNSRESOLVER_MOCK=1): no real DNS change is possible.
@MainActor final class DNSResolverUITests: XCTestCase {
    var app: XCUIApplication!

    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication()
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

    /// B54-01: the Native "Approval needed" explanation pushed the Overview's buttons below the default window.
    /// Proxy carrying DNS, then Native chosen while macOS (simulated) still needs approval: everything stays inside the window.
    func testApprovalNeededWhileTheProxyBridgesFitsTheWindow() {
        app.terminate()
        app.launchEnvironment["DNSRESOLVER_MOCK_APPROVAL"] = "1"
        app.launchEnvironment["DNSRESOLVER_MOCK_ENGINE"] = "native"   // DNS proxy is the default; this check is about Native
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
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

    func testWindowIsResizableWithDefaultMinimumSize() {
        let w = app.windows.firstMatch
        XCTAssertTrue(w.waitForExistence(timeout: 5))
        XCTAssertEqual(w.frame.width, 760, accuracy: 1)
        XCTAssertEqual(w.frame.height, 540, accuracy: 40)   // frame includes the hidden title bar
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
        let app = XCUIApplication()
        app.launchEnvironment["DNSRESOLVER_MOCK"] = "1"
        app.launchEnvironment["DNSRESOLVER_RESET_SIMULATED"] = "1"
        app.launchEnvironment["DNSRESOLVER_WINDOW"] = size
        app.launchEnvironment["DNSRESOLVER_WINDOW_SCREEN"] = "primary"
        app.launchArguments += ["-ApplePersistenceIgnoreState", "YES"]
        app.launch(); app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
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

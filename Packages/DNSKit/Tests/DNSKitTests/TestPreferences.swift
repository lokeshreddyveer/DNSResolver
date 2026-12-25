import Foundation

/// Preference domains made by tests. Each is named `dnsresolver.tests.<tag>-p<process id>-<UUID>` (`name(_:)`), never the app's own
/// domain, so that the approved runner (`Scripts/test-package.sh`) removes exactly these files from ~/Library/Preferences, and only
/// once the process that made them has ended: a test run going on at the same time keeps its own. They cannot be removed from inside
/// the process: `removePersistentDomain` empties a domain, but its (empty) file is written out again after the process exits (checked
/// 2026-12-17), so every run used to leave one file per domain behind.
enum TestPreferences {
    static let prefix = "dnsresolver.tests."
    static func name(_ tag: String) -> String { "\(prefix)\(tag)-p\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString)" }
}

import Testing

@Suite struct TestPreferencesTests {
    /// Every preference domain a test makes is named by `TestPreferences.name`, so the runner can remove it (and nothing else) after
    /// the run: no string-literal suite names, and no hand-made `<tag>-<UUID>` names in a file that opens a suite.
    @Test func everyTestDomainIsNamedForCleanup() throws {
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil).filter { $0.pathExtension == "swift" }
        #expect(files.count > 50)
        for f in files where f.lastPathComponent != "TestPreferences.swift" {
            let s = try String(contentsOf: f, encoding: .utf8)
            guard s.contains("UserDefaults(suiteName:") else { continue }
            #expect(!s.contains("UserDefaults(suiteName: \""), "\(f.lastPathComponent): a literal suite name")
            let handMade = try Regex(#"let (suite|n|name|suite2|otherName) = "[^"]*\\\(UUID\(\)\.uuidString\)""#)
            #expect(s.firstMatch(of: handMade) == nil, "\(f.lastPathComponent): name it with TestPreferences.name")
        }
        #expect(TestPreferences.name("x").hasPrefix("dnsresolver.tests.x-p\(ProcessInfo.processInfo.processIdentifier)-"))
    }

    /// The runner's pattern matches these names, reads this process from them (so it leaves a running test's files alone), and matches
    /// nothing else: not the app's own domain, not a name without a process.
    @Test func theRunnerRemovesOnlyTheseNamesOfEndedProcesses() throws {
        let path = #filePath.replacingOccurrences(of: "Packages/DNSKit/Tests/DNSKitTests/TestPreferences.swift", with: "Scripts/test-package.sh")
        let script = try String(contentsOfFile: path, encoding: .utf8)
        let start = try #require(script.range(of: "=~ \"")), end = try #require(script.range(of: "\" ]]", range: start.upperBound..<script.endIndex))
        let pattern = try Regex(String(script[start.upperBound..<end.lowerBound]))
        let mine = try #require((TestPreferences.name("p4-editor") + ".plist").wholeMatch(of: pattern))
        #expect(mine.output[2].substring.map(String.init) == String(ProcessInfo.processInfo.processIdentifier))
        #expect(script.contains("ps -p $match[2] >/dev/null 2>&1 || rm -f -- \"$f\""))
        for other in ["com.dnsresolver.app.plist", "com.dnsresolver.app.simulated.plist", "dnsresolver.tests.audit-\(UUID().uuidString).plist",
                      "dnsresolver.tests.x-p1-\(UUID().uuidString).plist.bak"] {
            #expect(other.wholeMatch(of: pattern) == nil, "\(other)")
        }
    }
}

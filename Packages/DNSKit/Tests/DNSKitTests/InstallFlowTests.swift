import Foundation
import Testing

/// Build-30 follow-up R20: the install step recovers from an interrupted install, never leaves the machine without an app when a copy
/// fails to verify, and rolls back. Runs the real functions in Scripts/install-lib.sh against fake app folders in a scratch directory.
@Suite(.serialized) struct InstallFlowTests {
    static let scripts: URL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Scripts")

    /// Runs a zsh snippet in a fresh scratch folder with `ROOT`, `STAGE`, `ROLLBACK` and fake-app helpers defined; returns its output.
    func sh(_ body: String) -> (status: Int32, out: String) {
        let script = """
        set -u
        source "\(Self.scripts.path)/install-lib.sh"
        T=$(mktemp -d); ROOT="$T/apps"; mkdir -p "$ROOT"; STAGE="$T/stage/DNS Resolver.app"; ROLLBACK="$T/rollback/DNS Resolver.app"
        fake_verify() { [[ -f "$1/ok" ]]; }
        verify_fn=fake_verify
        mkapp() { mkdir -p "$1"; echo "$2" > "$1/version"; [[ "${3:-good}" == good ]] && touch "$1/ok"; return 0; }
        \(body)
        """
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/bin/zsh"); p.arguments = ["-c", script]
        let o = Pipe(); p.standardOutput = o; p.standardError = o
        try? p.run(); p.waitUntilExit()
        return (p.terminationStatus, String(decoding: o.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    @Test func aGoodStagedCopyReplacesTheAppAndLeavesNoLeftovers() {
        let r = sh("""
        mkapp "$ROOT/DNS Resolver.app" v1; mkapp "$STAGE" v2
        swap_in "$ROOT" "$STAGE" "$ROLLBACK"; echo "rc=$?"
        cat "$ROOT/DNS Resolver.app/version"; ls -A "$ROOT" | tr '\\n' ','
        """)
        #expect(r.out.contains("rc=0") && r.out.contains("v2") && r.out.hasSuffix("DNS Resolver.app,"), Comment(rawValue: r.out))
    }

    @Test func aCopyThatFailsVerificationLeavesThePreviousAppInPlace() {
        let r = sh("""
        mkapp "$ROOT/DNS Resolver.app" v1; mkapp "$STAGE" v2 bad
        swap_in "$ROOT" "$STAGE" "$ROLLBACK"; echo "rc=$?"
        cat "$ROOT/DNS Resolver.app/version"; ls -A "$ROOT" | tr '\\n' ','
        """)
        #expect(r.out.contains("rc=1") && r.out.contains("v1") && r.out.hasSuffix("DNS Resolver.app,"), Comment(rawValue: r.out))
    }

    @Test func aCrashBetweenTheTwoMovesIsRecoveredOnTheNextRun() {
        // The app was moved aside to ".old" and the process died before the new one was moved in: there is no app at all.
        let r = sh("""
        mkapp "$ROOT/.DNS Resolver.old.app" v1; mkapp "$ROOT/.DNS Resolver.new.app" v2
        recover_stale "$ROOT"
        cat "$ROOT/DNS Resolver.app/version"; ls -A "$ROOT" | tr '\\n' ','
        """)
        #expect(r.out.contains("v1") && r.out.hasSuffix("DNS Resolver.app,"), Comment(rawValue: r.out))
    }

    @Test func aLeftoverOldCopyIsDiscardedWhenTheCurrentAppIsGood() {
        let r = sh("""
        mkapp "$ROOT/DNS Resolver.app" v2; mkapp "$ROOT/.DNS Resolver.old.app" v1
        recover_stale "$ROOT"
        cat "$ROOT/DNS Resolver.app/version"; ls -A "$ROOT" | tr '\\n' ','
        """)
        #expect(r.out.contains("v2") && r.out.hasSuffix("DNS Resolver.app,"), Comment(rawValue: r.out))
    }

    @Test func aBrokenCurrentAppIsReplacedByTheOldCopyItLeftBehind() {
        let r = sh("""
        mkapp "$ROOT/DNS Resolver.app" v2 bad; mkapp "$ROOT/.DNS Resolver.old.app" v1
        recover_stale "$ROOT"
        cat "$ROOT/DNS Resolver.app/version"
        """)
        #expect(r.out.contains("v1"), Comment(rawValue: r.out))
    }

    @Test func rollbackPutsThePreviousVersionBack() {
        let r = sh("""
        mkapp "$ROOT/DNS Resolver.app" v2; mkapp "$ROLLBACK" v1
        swap_in "$ROOT" "$ROLLBACK" "$ROLLBACK"; echo "rc=$?"
        cat "$ROOT/DNS Resolver.app/version"
        """)
        #expect(r.out.contains("rc=0") && r.out.contains("v1"), Comment(rawValue: r.out))
    }

    @Test func theStagedIdentityComesFromTheBundleNotTheSourceTree() {
        let r = sh("""
        mkdir -p "$STAGE/Contents/MacOS"
        cat > "$STAGE/Contents/Info.plist" <<'P'
        <?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>1.2</string><key>CFBundleVersion</key><string>7</string><key>CFBundleExecutable</key><string>x</string></dict></plist>
        P
        echo hi > "$STAGE/Contents/MacOS/x"
        a=$(app_identity "$STAGE"); echo "$a"
        echo changed > "$STAGE/Contents/MacOS/x"
        [[ "$(app_identity "$STAGE")" != "$a" ]] && echo differs
        """)
        #expect(r.out.contains("1.2|7|none|") && r.out.contains("differs"), Comment(rawValue: r.out))
    }
}

import DNSCore
import DNSFilterCore
import Darwin
import Foundation
import Testing
@testable import DNSProxyCore

// Phase 5 Batch E: owner-only local storage (0700 folders, 0600 files), the one-time tightening of stores written by older
// builds, symbolic links and foreign ownership, permission failures, backups, and identifier redaction on the export paths.

private func scratch(_ tag: String) -> URL {
    let d = FileManager.default.temporaryDirectory.appendingPathComponent("p5e-\(tag)-\(UUID().uuidString)", isDirectory: true)
    try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
    return d
}
private func mode(_ url: URL) -> mode_t { var s = stat(); return lstat(url.path, &s) == 0 ? s.st_mode & 0o7777 : 0 }
private func kind(_ url: URL) -> mode_t { var s = stat(); return lstat(url.path, &s) == 0 ? s.st_mode & S_IFMT : 0 }
private func inode(_ url: URL) -> UInt64 { var s = stat(); return lstat(url.path, &s) == 0 ? UInt64(s.st_ino) : 0 }
private func put(_ text: String, _ url: URL, _ m: mode_t) throws {
    try Data(text.utf8).write(to: url)
    chmod(url.path, m)
}
private func runtimeJSON(_ on: Bool) -> Data {
    let e = JSONEncoder(); e.outputFormatting = [.sortedKeys]
    return try! e.encode(FilterSettings.Runtime(enabled: on, blockMode: .nullAddress, cacheEnabled: true))
}
private func blob(_ rules: String) -> Data { FilterBlob.encode(compiled(rules)) }
/// Everything a directory holds, by relative path, without following links: what must survive a tightening unchanged.
private func snapshot(_ dir: URL) -> [String: Data] {
    var out: [String: Data] = [:]
    func walk(_ u: URL, _ rel: String) {
        for n in (try? FileManager.default.contentsOfDirectory(atPath: u.path)) ?? [] {
            let c = u.appendingPathComponent(n), r = rel.isEmpty ? n : rel + "/" + n
            switch kind(c) {
            case S_IFDIR: walk(c, r)
            case S_IFREG: out[r] = try? Data(contentsOf: c)
            default: out[r] = Data("link".utf8)
            }
        }
    }
    walk(dir, "")
    return out
}

@Suite("Phase 5 Batch E · new files and folders")
struct Phase5PrivateFileCreationTests {
    @Test func aNewFolderIsOwnerOnlyAndSoAreItsMissingParents() throws {
        let root = scratch("mk")
        let dir = root.appendingPathComponent("a/b", isDirectory: true)
        try PrivateFiles.prepareDirectory(dir)
        #expect(mode(dir) == 0o700)
        #expect(mode(root.appendingPathComponent("a")) == 0o700)
    }

    @Test func aNewFileIsOwnerOnlyAndHoldsExactlyWhatWasWritten() throws {
        let dir = scratch("new"); try PrivateFiles.prepareDirectory(dir)
        let f = dir.appendingPathComponent("x.json")
        #expect(try PrivateFiles.write(Data("hello".utf8), to: f))
        #expect(mode(f) == 0o600)
        #expect(try Data(contentsOf: f) == Data("hello".utf8))
    }

    @Test func everyAppStoreWriterLeavesOwnerOnlyFiles() throws {
        let dir = scratch("app")
        try PrivateFiles.prepareUserDirectory(dir)
        try ListStateFile.save(["a": ListRecord(url: "https://lists.example/a.txt")], to: dir)
        try LastGoodFilter(rulesPerList: ["a": 3]).save(to: dir)
        try AppliedListCopies(digests: ["a": "00"], version: 4, at: Date(timeIntervalSince1970: 1)).save(to: dir)
        #expect(try SavedList.store(Data("||a.example^\n".utf8), at: dir.appendingPathComponent("a.txt"), limit: 1 << 20))
        for name in ["list-state.json", "last-good.json", "applied-lists.json", "a.txt"] {
            #expect(mode(dir.appendingPathComponent(name)) == 0o600, "\(name)")
        }
        #expect(mode(dir) == 0o700)
    }

    @Test func everyExtensionStoreFileIsOwnerOnly() throws {
        let dir = scratch("ext").appendingPathComponent("store", isDirectory: true)
        let store = ProxyStore(directory: dir)
        try store.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 1)
        try store.savePolicy(filter: blob("||b.example^\n"), runtime: runtimeJSON(true), version: 2)
        try store.saveFilter(blob("||c.example^\n"))
        try store.saveFilter(blob("||d.example^\n"))
        try store.saveRuntime(FilterSettings.Runtime(enabled: true, blockMode: .nullAddress, cacheEnabled: true))
        var c = DNSProxyConfiguration(displayName: "Quad9", serverName: "dns.quad9.net", addresses: ["9.9.9.9"], port: 853, transport: .tls)
        c.profileID = "p5e-profile"
        try store.saveUpstream(c)
        #expect(mode(dir) == 0o700)
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(Set(names).isSuperset(of: ["policy.bin", "policy.prev.bin", "filter.bin", "filter.prev.bin", "runtime.json", "upstream.json"]))
        for n in names { #expect(mode(dir.appendingPathComponent(n)) == 0o600, "\(n)") }
        #expect(!names.contains("policy.prev.tmp"))
    }

    @Test func theTestWriterSeamStillEndsOwnerOnly() throws {
        let dir = scratch("seam").appendingPathComponent("store", isDirectory: true)
        let store = ProxyStore(directory: dir, writer: { d, u in try d.write(to: u); chmod(u.path, 0o644) })
        try store.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 1)
        #expect(mode(dir.appendingPathComponent("policy.bin")) == 0o600)
    }
}

@Suite("Phase 5 Batch E · atomic replacement")
struct Phase5AtomicReplacementTests {
    @Test func replacingAnOwnerOnlyFileKeepsItOwnerOnlyAndSwapsItInOneRename() throws {
        let dir = scratch("swap"); try PrivateFiles.prepareDirectory(dir)
        let f = dir.appendingPathComponent("p.json")
        try PrivateFiles.write(Data("old".utf8), to: f)
        let before = inode(f)
        try PrivateFiles.write(Data("new".utf8), to: f)
        #expect(mode(f) == 0o600)
        #expect(try Data(contentsOf: f) == Data("new".utf8))
        #expect(inode(f) != before)                                                    // a new file renamed over the old name
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["p.json"])    // no temporary file left behind
    }

    @Test func replacingAReadableFileFromAnOlderBuildTightensIt() throws {
        let dir = scratch("loose"); try PrivateFiles.prepareDirectory(dir)
        let f = dir.appendingPathComponent("list-state.json")
        try put("{}", f, 0o644)
        try ListStateFile.save([:], to: dir)
        #expect(mode(f) == 0o600)
    }

    @Test func anUnchangedListIsNotRewrittenAndKeepsItsMode() throws {
        let dir = scratch("same"); try PrivateFiles.prepareDirectory(dir)
        let f = dir.appendingPathComponent("a.txt")
        #expect(try SavedList.store(Data("x\n".utf8), at: f, limit: 1 << 20))
        let ino = inode(f)
        #expect(try SavedList.store(Data("x\n".utf8), at: f, limit: 1 << 20) == false)
        #expect(inode(f) == ino && mode(f) == 0o600)
    }

    @Test func anOwnerOnlyReadOnlyFileKeepsItsOwnerBits() throws {
        let dir = scratch("ro"); try PrivateFiles.prepareDirectory(dir)
        let f = dir.appendingPathComponent("r")
        try put("r", f, 0o444)
        #expect(PrivateFiles.makePrivate(f))
        #expect(mode(f) == 0o400)                                                      // group and other removed, owner bits kept
    }
}

@Suite("Phase 5 Batch E · existing installations")
struct Phase5ExistingInstallTests {
    /// The layout an older build leaves in ~/Library/Application Support/DNS Resolver: 0755 folders and 0644 files.
    private func legacyAppStore() throws -> URL {
        let base = scratch("legacy")
        let lists = base.appendingPathComponent("lists", isDirectory: true), held = lists.appendingPathComponent("held", isDirectory: true)
        try FileManager.default.createDirectory(at: held, withIntermediateDirectories: true)
        chmod(base.path, 0o755); chmod(lists.path, 0o755); chmod(held.path, 0o755)
        var rec = ListRecord(url: "https://lists.example/a.txt"); rec.rules = 12
        try ListStateFile.save(["a": rec], to: lists)
        try LastGoodFilter(rulesPerList: ["a": 12]).save(to: lists)
        try AppliedListCopies(digests: ["a": "ab"], version: 7, at: Date(timeIntervalSince1970: 100)).save(to: lists)
        for n in try FileManager.default.contentsOfDirectory(atPath: lists.path) where n != "held" { chmod(lists.appendingPathComponent(n).path, 0o644) }
        try put("||a.example^\n", lists.appendingPathComponent("a.txt"), 0o644)
        try put("||b.example^\n", held.appendingPathComponent("a.txt"), 0o644)
        try put("3", lists.appendingPathComponent("policy-version"), 0o644)
        return base
    }

    @Test func anOlderStoreIsTightenedOnceWithEveryByteAndSettingKept() throws {
        let base = try legacyAppStore()
        let lists = base.appendingPathComponent("lists")
        let before = snapshot(base)
        let records = ListStateFile.load(from: lists), lastGood = LastGoodFilter.load(from: lists), copies = AppliedListCopies.load(from: lists)

        let r = PrivateFiles.secureOnce(base)
        #expect(r.ran && r.failed == 0 && r.changed == 9)                               // 3 folders, 6 files
        for (rel, _) in before {
            let u = base.appendingPathComponent(rel)
            #expect(mode(u) == 0o600, "\(rel)")
        }
        for d in [base, lists, lists.appendingPathComponent("held")] { #expect(mode(d) == 0o700) }
        var after = snapshot(base); after.removeValue(forKey: PrivateFiles.markerName)
        #expect(after == before)
        #expect(ListStateFile.load(from: lists) == records)
        #expect(LastGoodFilter.load(from: lists) == lastGood)
        #expect(AppliedListCopies.load(from: lists) == copies)
    }

    @Test func theSecondLaunchDoesNotScanAgain() throws {
        let base = try legacyAppStore()
        #expect(PrivateFiles.secureOnce(base).ran)
        // Loosen a file behind its back: the marker says the store was done, so nothing is examined (no scan per launch).
        let f = base.appendingPathComponent("lists/a.txt"); chmod(f.path, 0o644)
        let again = PrivateFiles.secureOnce(base)
        #expect(!again.ran && again.changed == 0)
        #expect(mode(f) == 0o644)
        #expect(mode(base.appendingPathComponent(PrivateFiles.markerName)) == 0o600)
    }

    @Test func aMissingStoreIsNotCreatedOrMarked() {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("p5e-none-\(UUID().uuidString)")
        #expect(!PrivateFiles.secureOnce(base).ran)
        #expect(!FileManager.default.fileExists(atPath: base.path))
    }

    @Test func anOlderExtensionStoreIsTightenedAtStartAndStillLoads() throws {
        let dir = scratch("legacyext").appendingPathComponent("store", isDirectory: true)
        let writer = ProxyStore(directory: dir)
        try writer.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 5)
        try writer.savePolicy(filter: blob("||b.example^\n"), runtime: runtimeJSON(true), version: 6)
        try? FileManager.default.removeItem(at: dir.appendingPathComponent(PrivateFiles.markerName))
        chmod(dir.path, 0o755)
        for n in try FileManager.default.contentsOfDirectory(atPath: dir.path) { chmod(dir.appendingPathComponent(n).path, 0o644) }
        let before = ProxyStore(directory: dir).loadPolicy()

        let store = ProxyStore(directory: dir)
        _ = ProxyRuntime(store: store, extensionBuild: "t").start(options: nil)
        #expect(mode(dir) == 0o700)
        for n in try FileManager.default.contentsOfDirectory(atPath: dir.path) { #expect(mode(dir.appendingPathComponent(n)) == 0o600, "\(n)") }
        #expect(store.loadPolicy() == before)
        #expect(before?.version == 6)
    }
}

@Suite("Phase 5 Batch E · symbolic links and ownership")
struct Phase5LinkAndOwnershipTests {
    @Test func aLinkInsideTheStoreIsNeverFollowedOrChanged() throws {
        let base = scratch("lnk"), outside = scratch("outside")
        let target = outside.appendingPathComponent("someone-elses.txt"); try put("x", target, 0o644)
        chmod(outside.path, 0o755)
        let link = base.appendingPathComponent("link.txt"), dirLink = base.appendingPathComponent("dirlink")
        symlink(target.path, link.path); symlink(outside.path, dirLink.path)
        chmod(base.path, 0o755)
        let r = PrivateFiles.secureOnce(base)
        #expect(r.ran && r.skipped == 2)
        #expect(mode(target) == 0o644 && mode(outside) == 0o755)                       // the targets are untouched
        #expect(kind(link) == S_IFLNK && kind(dirLink) == S_IFLNK)
    }

    @Test func writingOverALinkReplacesTheLinkAndLeavesItsTargetAlone() throws {
        let dir = scratch("over"); try PrivateFiles.prepareDirectory(dir)
        let outside = scratch("tgt").appendingPathComponent("t.json"); try put("original", outside, 0o644)
        let f = dir.appendingPathComponent("policy-version"); symlink(outside.path, f.path)
        try PrivateFiles.write(Data("9".utf8), to: f)
        #expect(kind(f) == S_IFREG && mode(f) == 0o600)
        #expect(try String(contentsOf: outside, encoding: .utf8) == "original" && mode(outside) == 0o644)
    }

    @Test func aLinkedFolderIsRefusedAndItsTargetKeepsItsMode() throws {
        let real = scratch("real"); chmod(real.path, 0o755)
        let link = scratch("lp").appendingPathComponent("store")
        symlink(real.path, link.path)
        #expect(throws: PrivateFiles.Failure.symbolicLink) { try PrivateFiles.prepareDirectory(link) }
        #expect(mode(real) == 0o755)
    }

    @Test func theRootExtensionStoreRefusesALinkedFolderAndWritesNothingThrough() throws {
        let real = scratch("real2"); chmod(real.path, 0o755)
        let link = scratch("lp2").appendingPathComponent("store")
        symlink(real.path, link.path)
        let store = ProxyStore(directory: link)
        #expect(throws: PrivateFiles.Failure.symbolicLink) { try store.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 1) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: real.path).isEmpty)
        #expect(mode(real) == 0o755)
    }

    @Test func theAppUsesAFolderTheUserLinkedWithoutChangingItsTarget() throws {
        let real = scratch("ureal"); chmod(real.path, 0o755)
        let link = scratch("ulp").appendingPathComponent("lists")
        symlink(real.path, link.path)
        try PrivateFiles.prepareUserDirectory(link)
        try ListStateFile.save([:], to: link)
        #expect(mode(real) == 0o755)
        #expect(mode(real.appendingPathComponent("list-state.json")) == 0o600)
    }

    @Test func entriesOfAnotherAccountAreLeftAsTheyAreAndNeverChowned() throws {
        let base = scratch("own"); chmod(base.path, 0o755)
        let f = base.appendingPathComponent("a.json"); try put("a", f, 0o644)
        let other = geteuid() &+ 1
        #expect(throws: PrivateFiles.Failure.notOwned) { try PrivateFiles.prepareDirectory(base, owner: other) }
        #expect(!PrivateFiles.makePrivate(f, owner: other))
        let r = PrivateFiles.secureOnce(base, owner: other)
        #expect(r.ran && r.changed == 0 && r.skipped == 2)
        #expect(mode(base) == 0o755 && mode(f) == 0o644)
        var s = stat(); lstat(f.path, &s)
        #expect(s.st_uid == geteuid())                                                 // ownership unchanged
    }

    @Test func aFileWhereAFolderShouldBeIsRefused() throws {
        let f = scratch("kind").appendingPathComponent("store"); try put("x", f, 0o644)
        #expect(throws: PrivateFiles.Failure.wrongKind) { try PrivateFiles.prepareDirectory(f) }
        #expect(try String(contentsOf: f, encoding: .utf8) == "x")
    }
}

@Suite("Phase 5 Batch E · permission failures")
struct Phase5PermissionFailureTests {
    @Test func anUnwritableExtensionStoreFailsTheSaveAndKeepsThePolicyInForce() throws {
        let dir = scratch("rofs").appendingPathComponent("store", isDirectory: true)
        let store = ProxyStore(directory: dir)
        try store.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 1)
        let kept = store.loadPolicy()
        chmod(dir.path, 0o500); defer { chmod(dir.path, 0o700) }
        #expect(throws: (any Error).self) { try store.savePolicy(filter: blob("||b.example^\n"), runtime: runtimeJSON(false), version: 2) }
        #expect(store.loadPolicy() == kept)                                            // not reset, not half-written
        #expect(kept?.version == 1)
    }

    @Test func anUnwritableAppStoreFailsTheSaveAndKeepsTheSavedState() throws {
        let dir = scratch("roapp"); try PrivateFiles.prepareDirectory(dir)
        var rec = ListRecord(url: "https://lists.example/a.txt"); rec.rules = 5
        try ListStateFile.save(["a": rec], to: dir)
        chmod(dir.path, 0o500); defer { chmod(dir.path, 0o700) }
        #expect(throws: (any Error).self) { try ListStateFile.save([:], to: dir) }
        #expect(ListStateFile.load(from: dir) == ["a": rec])
    }

    @Test func aFileWhoseModeCannotChangeIsCountedAndKeptIntact() throws {
        let base = scratch("uchg"); chmod(base.path, 0o755)
        let f = base.appendingPathComponent("locked.json"); try put("keep", f, 0o644)
        #expect(chflags(f.path, UInt32(UF_IMMUTABLE)) == 0)
        defer { chflags(f.path, 0) }
        let r = PrivateFiles.secureOnce(base)
        #expect(r.ran && r.failed == 1 && r.changed == 1)                             // the folder changed, the locked file did not
        #expect(mode(f) == 0o644)
        #expect(try String(contentsOf: f, encoding: .utf8) == "keep")
        #expect(mode(base) == 0o700)
    }

    @Test func aStoreThatCannotBeMarkedIsStillTightenedAndNothingIsLost() throws {
        let base = scratch("nomark")
        let f = base.appendingPathComponent("a.json"); try put("a", f, 0o644)
        chmod(base.path, 0o500); defer { chmod(base.path, 0o700) }
        let r = PrivateFiles.secureOnce(base)
        #expect(r.ran && r.failed == 0)
        #expect(mode(f) == 0o600 && mode(base) == 0o500)
        #expect(!FileManager.default.fileExists(atPath: base.appendingPathComponent(PrivateFiles.markerName).path))
        #expect(try String(contentsOf: f, encoding: .utf8) == "a")
    }

    @Test func failureMessagesNameNoPath() {
        for f in [PrivateFiles.Failure.symbolicLink, .wrongKind, .notOwned, .system(EACCES)] {
            #expect(!f.description.contains("/") && !f.description.isEmpty)
            #expect(f.localizedDescription == f.description)
        }
    }
}

@Suite("Phase 5 Batch E · backups and recovery")
struct Phase5BackupTests {
    @Test func theFallbackGenerationIsOwnerOnlyAndRestoresWhenTheLatestIsDamaged() throws {
        let dir = scratch("bk").appendingPathComponent("store", isDirectory: true)
        let store = ProxyStore(directory: dir)
        try store.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 1)
        let first = store.loadPolicy()
        try store.savePolicy(filter: blob("||b.example^\n"), runtime: runtimeJSON(true), version: 2)
        #expect(mode(dir.appendingPathComponent("policy.prev.bin")) == 0o600)
        try PrivateFiles.write(Data("damaged".utf8), to: dir.appendingPathComponent("policy.bin"))
        let restored = store.loadPolicy()
        #expect(restored?.version == 1 && restored == first)
    }

    @Test func thePreviousFilterIsOwnerOnlyAndRestoresWhenTheLatestIsDamaged() throws {
        let dir = scratch("bkf").appendingPathComponent("store", isDirectory: true)
        let store = ProxyStore(directory: dir)
        try store.saveFilter(blob("||a.example^\n"))
        try store.saveFilter(blob("||b.example^\n"))
        let prev = dir.appendingPathComponent("filter.prev.bin")
        #expect(mode(prev) == 0o600)
        try PrivateFiles.write(Data("damaged".utf8), to: dir.appendingPathComponent("filter.bin"))
        #expect(store.loadFilter() != nil)
    }

    @Test func aReadableFallbackFromAnOlderBuildIsNotCopiedOnAsReadable() throws {
        let dir = scratch("bk2").appendingPathComponent("store", isDirectory: true)
        let store = ProxyStore(directory: dir)
        try store.savePolicy(filter: blob("||a.example^\n"), runtime: runtimeJSON(true), version: 1)
        chmod(dir.appendingPathComponent("policy.bin").path, 0o644)                     // as an older build might have left it
        try store.savePolicy(filter: blob("||b.example^\n"), runtime: runtimeJSON(true), version: 2)
        #expect(mode(dir.appendingPathComponent("policy.prev.bin")) == 0o600)
        #expect(mode(dir.appendingPathComponent("policy.bin")) == 0o600)
    }
}

@Suite("Phase 5 Batch E · identifiers in exports")
struct Phase5ExportRedactionTests {
    @Test func theDiagnosticExportIsOwnerOnlyAndCarriesNoProfileIdentifiers() throws {
        let id = "p5e-\(UUID().uuidString.prefix(8))", seg = "acct\(UUID().uuidString.prefix(6))"
        DiagnosticLog.registerSensitive(path: "/dns-query/\(seg)", relay: "", profileID: id)
        let log = DiagnosticLog(source: "test")
        log.log(.warning, "switch", "Profile \(id) via https://dns.example/dns-query/\(seg) failed")
        let f = scratch("export").appendingPathComponent("dns-resolver-log.txt")
        try PrivateFiles.write(Data(log.export().utf8), to: f)
        let text = try String(contentsOf: f, encoding: .utf8)
        #expect(mode(f) == 0o600)
        #expect(!text.contains(id) && !text.contains(seg))
        #expect(text.contains("failed"))
    }

    @Test func theProfilesExportIsWrittenOwnerOnly() throws {
        // The app's ProfilesDocument sets the same attribute on its FileWrapper; this is what writing that wrapper produces.
        let w = FileWrapper(regularFileWithContents: Data("[]".utf8))
        w.fileAttributes[FileAttributeKey.posixPermissions.rawValue] = Int(PrivateFiles.fileMode)
        let f = scratch("profiles").appendingPathComponent("profiles.json")
        try w.write(to: f, options: .atomic, originalContentsURL: nil)
        #expect(mode(f) == 0o600)
    }
}

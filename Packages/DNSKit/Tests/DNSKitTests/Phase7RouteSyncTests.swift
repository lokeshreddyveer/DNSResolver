import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Phase 7 Batch 7G: routes between the app and the DNS proxy at a launch, after a restored configuration, a resolver change, an
// extension restart, a refused or lost publication and an interrupted control channel, with the app's editor wired to a real
// ProxyRuntime (AuditRig); and the resolver file the extension keeps for its next start, written when the resolver changes, not
// each time the app verifies the same one again. Each finding was reproduced on the Build 83 source first (build/p7g). Synthetic
// names, temporary stores and mock resolvers only.

private func cfg(_ name: String, _ address: String) -> DNSProxyConfiguration {
    DNSProxyConfiguration(displayName: name, serverName: "\(name.lowercased()).resolver.example", addresses: [address], port: 853, transport: .tls)
}
private func lastOctet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}
private func rcode(_ d: Data?) -> Int { ReplyView(d)?.rcode ?? -1 }

/// What a file in the extension's store is: its inode (an atomic save makes a new one), size and bytes.
private struct Stamp: Equatable { var inode: UInt64; var size: Int; var bytes: Data }
private func stamp(_ url: URL) -> Stamp? {
    var s = stat()
    guard lstat(url.path, &s) == 0, let d = try? Data(contentsOf: url) else { return nil }
    return Stamp(inode: UInt64(s.st_ino), size: Int(s.st_size), bytes: d)
}
private func stamps(_ dir: URL) -> [String: Stamp] {
    let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
    return Dictionary(uniqueKeysWithValues: names.compactMap { n in stamp(dir.appendingPathComponent(n)).map { (n, $0) } })
}

@Suite(.serialized) @MainActor struct Phase7RouteSyncTests {
    let x = cfg("X", "192.0.2.47"), y = cfg("Y", "192.0.2.48")
    func use(_ rig: AuditRig, _ c: DNSProxyConfiguration, _ generation: UInt64) async -> UpstreamSwitchAck {
        await rig.rt.switchResolver(try! JSONEncoder().encode(c), generation: generation)
    }
    /// The saved routes replaced while the app is not running (a restored configuration).
    func restore(_ rig: AuditRig, _ routes: [DomainRoute]) throws {
        try RouteStore(defaults: UserDefaults(suiteName: rig.suite)!).save(routes, exceptions: [], isCustomProfile: { _ in true })
    }
    /// What AppModel does with each status report until the routes are reconciled.
    func report(_ rig: AuditRig) async {
        if !rig.editor.reconciled { await rig.editor.reconcile() }
        await rig.refresh()
    }

    @Test func aLaunchReadsTheRoutesAndPublishesAndWritesNothing() async {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
        let version = rig.version, before = stamps(rig.store)
        for _ in 0..<3 {        // a visible and a hidden launch take the same path: the first status report starts it
            rig.relaunch()
            #expect(rig.editor.routingForPublication == nil, "nothing about routes is published before the extension's are read")
            await report(rig)
            #expect(rig.editor.reconciled && rig.editor.acknowledgedByProxy)
        }
        #expect(rig.version == version, "no publication")
        #expect(stamps(rig.store) == before, "nothing written in the extension's store")
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
    }

    @Test func aRestoredConfigurationTakesEffectAtTheFirstReport() async throws {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        try restore(rig, [])
        rig.relaunch()
        #expect(rig.editor.routes.isEmpty)
        // Until the app has read the extension's routes it publishes none, so the extension keeps what it holds (by design: an app
        // that has not read the extension's state must not overwrite it).
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
        let version = rig.version
        await report(rig)
        #expect(rig.version == version + 1, "one publication")
        #expect(rig.rt.pipeline.routesInForce().source?.routes.isEmpty == true)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 1, "the main resolver answers it now")
        #expect(rig.editor.message == nil && rig.editor.acknowledgedByProxy)
    }

    @Test func aRestoredRouteWhoseResolverIsGoneIsRefusedAndNeverSentToTheMainResolver() async throws {
        let rig = AuditRig()
        await report(rig)
        try restore(rig, [DomainRoute(domain: "lab.example", network: .privateNetwork, target: "P9")])
        rig.relaunch()
        await report(rig)
        let main = try #require(rig.main as? HeldUpstream)
        #expect(rcode(await rig.resolve("db.lab.example")) == 5)
        #expect(!main.asked.contains { $0.hasSuffix("lab.example") })
    }

    @Test func aResolverChangeKeepsTheRoutesAndTheSameResolverIsNotWrittenAgain() async throws {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        let held = rig.rt.pipeline.routesInForce().source
        let file = rig.store.appendingPathComponent("upstream.json")
        let a = await use(rig, x, 5)
        #expect(a.outcome == .applied && a.persisted == true)
        #expect(rig.rt.pipeline.routesInForce().source == held)
        let first = try #require(stamp(file))
        // The app verifies the same resolver again, as after a restart of the extension or at a launch that found it unverified.
        let again = await use(rig, x, 6)
        #expect(again.outcome == .applied && again.persisted == true)
        #expect(stamp(file) == first, "an unchanged resolver is not written again")
        // Another resolver is written, and is the one the next start uses.
        _ = await use(rig, y, 7)
        #expect(stamp(file) != first && rig.rt.persistedUpstream() == y)
        #expect(rig.rt.pipeline.routesInForce().source == held)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
    }

    @Test func anExtensionRestartKeepsItsRoutesAndNothingIsPublishedOrWritten() async {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        _ = await use(rig, x, 5)
        let version = rig.version, before = stamps(rig.store)
        rig.restartExtension()
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20, "restored from its own store before the app is heard from")
        rig.editor.extensionRestarted()
        await report(rig)
        let verified = await use(rig, x, 6)       // the new process started unverified; the app verifies its resolver
        #expect(verified.outcome == .applied)
        #expect(rig.version == version, "no publication")
        #expect(stamps(rig.store) == before, "nothing written in the extension's store")
    }

    @Test func aRefusedPublicationAtLaunchLeavesTheExtensionsRoutesAndIsNotShownApplied() async throws {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        try restore(rig, [])
        rig.relaunch()
        rig.link = .rejected
        await report(rig)
        #expect(rig.editor.message?.contains("did not take") == true)
        #expect(!rig.editor.acknowledgedByProxy)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
        // A refusal is final for this state: it is not sent again on its own (no loop), only with the next change.
        let version = rig.version
        rig.link = .normal
        await report(rig)
        #expect(rig.version == version)
    }

    @Test func aPublicationThatNeverArrivedAtLaunchIsSentAgainAtTheNextReport() async throws {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        try restore(rig, [])
        rig.relaunch()
        rig.link = .lostUncommitted
        await report(rig)
        #expect(!rig.editor.reconciled, "no reply and nothing committed: not final")
        #expect(!rig.editor.acknowledgedByProxy)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
        rig.link = .normal
        await report(rig)
        #expect(rig.editor.reconciled && rig.editor.acknowledgedByProxy)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 1)
    }

    @Test func aReplyLostAfterTheCommitAtLaunchCountsAsApplied() async throws {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        try restore(rig, [])
        rig.relaunch()
        rig.link = .replyLost
        await report(rig)
        #expect(rig.editor.reconciled && rig.editor.message == nil)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 1)
    }

    @Test func anInterruptedControlChannelPublishesNoRoutesUntilTheExtensionAnswers() async throws {
        let rig = AuditRig()
        await rig.editor.add(domain: "corp.example", target: "P1")
        try restore(rig, [])
        rig.relaunch()
        rig.readable = false
        let version = rig.version
        await rig.editor.reconcile()
        #expect(!rig.editor.reconciled && rig.version == version, "it cannot read the extension's routes, so it publishes none")
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 20)
        rig.readable = true
        await report(rig)
        #expect(rig.editor.reconciled && rig.version == version + 1)
        #expect(lastOctet(await rig.resolve("host.corp.example")) == 1)
    }
}

/// The resolver file itself, through the store's write seam.
@Suite struct Phase7UpstreamFileTests {
    final class Writes: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        var count: Int { lock.withLock { n } }
        func write(_ d: Data, _ u: URL) throws { lock.withLock { n += 1 }; try d.write(to: u, options: .atomic) }
    }
    func dir() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("p7g-upstream-\(UUID().uuidString)") }

    @Test func onlyAChangedResolverIsWritten() throws {
        let d = dir(), w = Writes()
        let s = ProxyStore(directory: d, writer: { try w.write($0, $1) })
        let a = cfg("A", "192.0.2.1")
        #expect(try s.saveUpstream(a) && w.count == 1)
        #expect(try !s.saveUpstream(a) && w.count == 1)
        var renamed = a; renamed.displayName = "A2"
        #expect(try s.saveUpstream(renamed) && w.count == 2, "any difference is written, the name included")
        #expect(s.loadUpstream() == renamed)
    }

    @Test func aCopyAnEarlierBuildWroteInAnotherKeyOrderIsNotRewritten() throws {
        let d = dir(), w = Writes()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let a = cfg("A", "192.0.2.1")
        let old = try JSONEncoder().encode(a)
        let url = d.appendingPathComponent("upstream.json")
        try old.write(to: url)
        let s = ProxyStore(directory: d, writer: { try w.write($0, $1) })
        #expect(try !s.saveUpstream(a) && w.count == 0)
        #expect(try Data(contentsOf: url) == old)
    }

    @Test func aDamagedOrOversizedCopyIsReplaced() throws {
        let d = dir(), w = Writes()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let url = d.appendingPathComponent("upstream.json")
        let s = ProxyStore(directory: d, writer: { try w.write($0, $1) })
        let a = cfg("A", "192.0.2.1")
        try Data("{\"displayName\":".utf8).write(to: url)
        #expect(try s.saveUpstream(a) && s.loadUpstream() == a)
        try Data(repeating: 0x20, count: 70_000).write(to: url)
        #expect(try s.saveUpstream(a) && s.loadUpstream() == a)
        #expect(w.count == 2)
    }

    @Test func theSavedFileIsOwnerOnly() throws {
        let d = dir()
        let s = ProxyStore(directory: d)
        try s.saveUpstream(cfg("A", "192.0.2.1"))
        var st = stat()
        #expect(lstat(d.appendingPathComponent("upstream.json").path, &st) == 0 && st.st_mode & 0o077 == 0)
    }
}

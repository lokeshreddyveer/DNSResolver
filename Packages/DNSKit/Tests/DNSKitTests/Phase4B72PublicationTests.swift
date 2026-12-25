import DNSCore
@testable import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import Persistence
@testable import PlatformMacOS

// Build 72 live finding P4-L01 and the publication contract around it. Reproduced on the installed Build 72 (a route removed in the
// app was applied by the DNS proxy, policy version 70 -> 71, while the app said "Nothing was changed" and kept the route) and by the
// tests marked "reproduction" on the unchanged Build 72 source (build/p4j/l01-repro.log, private). The editor is wired straight to a
// real `ProxyRuntime` (`AuditRig`), so the app's state, its saved settings, the DNS proxy's policy and the answers are all checked.
// Synthetic names, temporary stores and mock resolvers only.

private func octet(_ d: Data?) -> UInt8? {
    guard let v = ReplyView(d), let a = v.answers.first(where: { $0.type == 1 }) else { return nil }
    return v.bytes[a.rdataOffset + 3]
}

@Suite(.serialized) @MainActor struct Phase4B72PublicationTests {
    let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let media = DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x")

    func rig() async -> AuditRig {
        let rig = AuditRig()
        await rig.editor.save(corp)
        #expect(rig.editor.message == nil && rig.editor.routes == [corp])
        return rig
    }
    func held(_ rig: AuditRig) -> RoutingPolicy? { rig.rt.pipeline.routesInForce().source }
    func stored(_ rig: AuditRig) -> RouteStore.Loaded { RouteStore(defaults: UserDefaults(suiteName: rig.suite)!).load() }
    /// The app's routes, its saved settings and the DNS proxy's policy agree.
    func agree(_ rig: AuditRig, _ note: String, sourceLocation: SourceLocation = #_sourceLocation) {
        let policy = rig.editor.policy(), saved = stored(rig)
        #expect(held(rig) == policy, "the DNS proxy holds what the app shows: \(note)", sourceLocation: sourceLocation)
        #expect(saved.routes == rig.editor.routes, "saved as shown: \(note)", sourceLocation: sourceLocation)
        #expect(Set(policy.targets.keys).isSubset(of: Set(saved.verified.keys)), "verified settings saved: \(note)", sourceLocation: sourceLocation)
    }
    func saysNothingChanged(_ rig: AuditRig) -> Bool { (rig.editor.message ?? "").contains("Nothing was changed") }

    // MARK: Reproduction: outcomes the editor misread on Build 72

    /// Reproduction. The control channel was interrupted after the DNS proxy committed the change: the change is in force, so the app
    /// keeps it and saves it, and never says nothing was changed.
    @Test func aChangeTheProxyCommittedIsKeptWhenOnlyTheReplyIsLost() async {
        let rig = await rig()
        rig.link = .replyLost
        await rig.editor.save(media)
        #expect(held(rig)?.routes.contains(media) == true, "the DNS proxy committed it")
        #expect(rig.editor.routes.contains(media), "the app keeps what the DNS proxy holds")
        #expect(!saysNothingChanged(rig), "\(rig.editor.message ?? "")")
        agree(rig, "reply lost after the commit")
        #expect(octet(await rig.resolve("cdn.media.example")) == 7)
    }

    /// Reproduction. After that, an unrelated settings change (a filter switch, a list update) must not take the route back out.
    @Test func anUnrelatedSettingsChangeKeepsTheRoutesInForce() async {
        let rig = await rig()
        rig.link = .replyLost
        await rig.editor.save(media)
        rig.link = .normal
        #expect(await rig.push() == nil)
        #expect(held(rig)?.routes.contains(media) == true, "still in force after the next publication")
        #expect(octet(await rig.resolve("cdn.media.example")) == 7)
        agree(rig, "after an unrelated publication")
    }

    /// Reproduction. No reply, and the DNS proxy cannot be read back: whether the change applies is unknown. The app keeps its saved
    /// routes, says the change was not confirmed (not "nothing was changed"), and reconciles at the next report, which applies the
    /// saved routes again, so the DNS proxy, the app and the saved settings agree once more.
    @Test func anUnconfirmedChangeIsNeverCalledNothingChanged() async {
        let rig = await rig()
        rig.link = .replyLost; rig.readable = false
        await rig.editor.save(media)
        #expect(rig.editor.message != nil && !saysNothingChanged(rig), "\(rig.editor.message ?? "")")
        #expect(rig.editor.routes == [corp], "the saved routes stay what the app shows")
        #expect(!rig.editor.reconciled, "the next status report reconciles")
        rig.link = .normal; rig.readable = true
        await rig.editor.reconcile()
        #expect(rig.editor.reconciled)
        agree(rig, "after the next reconciliation")
        #expect(held(rig)?.routes.contains(media) == false)
    }

    /// Reproduction. The DNS proxy stopped between the editor's check and the send: nothing was sent, so nothing may be called applied.
    @Test func aPublicationTheProxyNeverReceivedIsNotCalledApplied() async {
        let rig = await rig()
        rig.link = .goesInactive
        await rig.editor.save(media)
        #expect(!rig.editor.routes.contains(media), "not shown as in force")
        #expect(stored(rig).routes == [corp], "not saved as applied")
        #expect(rig.editor.message != nil && !saysNothingChanged(rig), "\(rig.editor.message ?? "")")
        #expect(held(rig)?.routes.contains(media) == false)
    }

    /// Reproduction. At launch, the reconciliation's publication was misread as failed, so the verified resolver settings were never
    /// saved (live: `verified` stayed empty in the preferences after every launch). They are saved once the DNS proxy holds them.
    @Test func reconciliationSavesWhatTheProxyHolds() async throws {
        let rig = AuditRig()
        try RouteStore(defaults: UserDefaults(suiteName: rig.suite)!).save([corp, media], verified: [:], isCustomProfile: { _ in false })
        rig.relaunch()
        rig.link = .replyLost
        await rig.editor.reconcile()
        #expect(rig.editor.message == nil, "\(rig.editor.message ?? "")")
        agree(rig, "after a reconciliation whose reply was lost")
    }

    // MARK: Outcomes Build 72 already read correctly (guards)

    /// The DNS proxy refused before committing anything: nothing changed, and that is what the app says.
    @Test func aRejectedChangeChangesNothing() async {
        let rig = await rig()
        let before = held(rig)
        rig.link = .rejected
        rig.readable = false                                    // a refusal is final: established without reading anything back
        await rig.editor.save(media)
        rig.readable = true
        #expect(held(rig) == before && rig.editor.routes == [corp])
        #expect(saysNothingChanged(rig), "\(rig.editor.message ?? "")")
        agree(rig, "after a refusal")
    }

    /// The reply never came and the DNS proxy did not commit; reading it back shows the earlier routes: nothing changed, established.
    @Test func anUncommittedChangeReadBackChangesNothing() async {
        let rig = await rig()
        rig.link = .lostUncommitted
        await rig.editor.save(media)
        #expect(rig.editor.routes == [corp] && held(rig)?.routes.contains(media) == false)
        #expect(saysNothingChanged(rig), "\(rig.editor.message ?? "")")
        agree(rig, "after an uncommitted publication")
    }

    /// A newer publication superseded the editor's: it reads the routing when it starts, so it carries the change.
    @Test func aSupersededPublicationIsCarriedByTheNewerOne() async {
        let rig = await rig()
        rig.link = .superseded
        await rig.editor.save(media)
        #expect(rig.editor.routes.contains(media))
        rig.link = .normal
        #expect(await rig.push() == nil)
        agree(rig, "after the newer publication")
        #expect(octet(await rig.resolve("cdn.media.example")) == 7)
    }
}

// MARK: P4-L01: the app's publication adapter

@MainActor private final class Owner {
    var reply: String?
    var calls = 0
    func push() async -> String? { calls += 1; return reply }
}

@Suite @MainActor struct Phase4B72AdapterTests {
    /// The adapter the app uses: the DNS proxy's acknowledgement (nil) is success; its reason passes through unchanged.
    @Test func anAcknowledgementStaysSuccessAndAReasonPassesThrough() async {
        let owner = Owner()
        let publish = RouteEditor.Services.publication(of: owner) { await $0.push() }
        #expect(await publish() == nil, "acknowledged")
        owner.reply = "Not applied: refused."
        #expect(await publish() == "Not applied: refused.")
        #expect(owner.calls == 2)
    }

    /// Only an owner that is gone is a failure of the adapter's own; it never keeps the owner alive.
    @Test func aGoneOwnerIsAFailureAndIsNotKeptAlive() async {
        var owner: Owner? = Owner()
        weak var watch = owner
        let publish = RouteEditor.Services.publication(of: owner!) { await $0.push() }
        owner = nil
        #expect(watch == nil, "not retained by the adapter")
        #expect(await publish() == "The app is closing.")
    }

    /// The app wires its route editor through this adapter, and no longer folds the publication's result into a missing owner.
    @Test func theAppUsesTheAdapter() throws {
        let path = #filePath.replacingOccurrences(of: "Packages/DNSKit/Tests/DNSKitTests/Phase4B72PublicationTests.swift",
                                                  with: "Apps/macOS/Sources/AppModel.swift")
        let source = try String(contentsOfFile: path, encoding: .utf8)
        #expect(source.contains("publish: RouteEditor.Services.publication(of: self) { await $0.filter.pushRuntime() }"))
        #expect(!source.contains("pushRuntime() ??"), "a nil acknowledgement must never meet ??")
        let filter = try String(contentsOfFile: path.replacingOccurrences(of: "AppModel.swift", with: "FilterManager.swift"), encoding: .utf8)
        #expect(!filter.contains("guard !simulated, proxyActive() else { return nil }"), "nothing sent is not an acknowledgement")
    }

    /// Every refusal the DNS proxy replies with before its commit is final; a lost reply, a dropped connection or a publication not
    /// sent is not, so its outcome is read back. Read from the extension's own apply and commit paths, so a new refusal cannot be missed.
    @Test func onlyTheProxysOwnRefusalsAreFinal() throws {
        let path = #filePath.replacingOccurrences(of: "Tests/DNSKitTests/Phase4B72PublicationTests.swift", with: "Sources/DNSProxyCore/ProxyRuntime.swift")
        let source = try String(contentsOfFile: path, encoding: .utf8)
        let start = try #require(source.range(of: "public func applyRuntime(")), end = try #require(source.range(of: "public func inspect("))
        let paths = String(source[start.lowerBound..<end.lowerBound])
        let literal = try Regex(#"(?:reply\(|return )"([^"\\]*)"#)
        let refusals = paths.matches(of: literal).map { String($0.output[1].substring ?? "") }
        #expect(refusals.count >= 8, "\(refusals)")
        for r in refusals { #expect(RouteEditor.refusedBeforeCommit(r + "x") || RouteEditor.refusedBeforeCommit(r), "\(r)") }
        #expect(paths.contains("return ProxyControl.stalePolicyReply") && RouteEditor.refusedBeforeCommit(ProxyControl.stalePolicyReply))
        #expect(RouteEditor.refusedBeforeCommit(ProxyControl.fullPolicyRequiredReply))
        let open: [ProxyLinkIssue] = [.notRegistered, .refused("interrupted"), .peerRejected, .timedOut, .unreadableReply,
                                      .versionMismatch(extensionVersion: 1), .staleExtension(running: "1", expected: "2"), .misconfigured("x")]
        for issue in open { #expect(!RouteEditor.refusedBeforeCommit(issue.description), "\(issue)") }
        #expect(!RouteEditor.refusedBeforeCommit(RouteEditor.notRunning) && !RouteEditor.refusedBeforeCommit("The app is closing."))
    }
}

// MARK: Every kind of change, under every outcome, through relaunch and later publications

@Suite(.serialized) @MainActor struct Phase4B72ChangeMatrixTests {
    let corp = DomainRoute(domain: "corp.example", network: .privateNetwork, target: "P1", allowsPrivateAddresses: true)
    let media = DomainRoute(domain: "media.example", network: .publicInternet, target: "catalog:x")

    /// One change: how to set it up, make it, and what a name then gets (octet of its answer; nil: no address).
    struct Change {
        var name: String
        var setup: @MainActor (AuditRig) async -> Void = { _ in }
        var make: @MainActor (AuditRig) async -> Void
        var probe: (name: String, octet: UInt8?)?
        var publishes = true
    }
    var changes: [Change] {
        let corp = corp, media = media
        let mediaP1 = DomainRoute(domain: "media.example", network: .publicInternet, target: "P1")
        return [
            Change(name: "add a route", make: { await $0.editor.save(media) }, probe: ("cdn.media.example", 7)),
            Change(name: "edit a route", setup: { await $0.editor.save(media) },
                   make: { await $0.editor.save(DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "catalog:x"), replacing: media) },
                   probe: ("cdn.media.example", 1)),
            Change(name: "remove a route", setup: { await $0.editor.save(media) }, make: { await $0.editor.remove(media) }, probe: ("cdn.media.example", 1)),
            Change(name: "confirm a replacement", setup: { await $0.editor.save(media) },
                   make: { await $0.editor.save(mediaP1, confirmedReplacement: media) }, probe: ("cdn.media.example", 20)),
            Change(name: "cancel a replacement", setup: { await $0.editor.save(media) },
                   make: { await $0.editor.save(mediaP1) }, probe: ("cdn.media.example", 7), publishes: false),
            Change(name: "add a local exception", make: { await $0.addException("ads.example", for: nil) }, probe: ("ads.example", 1)),
            Change(name: "add an upstream exception", make: { await $0.addException("up.example", .upstream, target: "catalog:x", for: nil) },
                   probe: ("up.example", 7)),
            Change(name: "add a combined exception", make: { await $0.addException("ads.example", .combined, target: "catalog:x", for: nil) },
                   probe: ("ads.example", 7)),
            Change(name: "remove an exception", setup: { await $0.addException("up.example", .upstream, target: "catalog:x", for: nil) },
                   make: { r in await r.editor.removeException(id: r.editor.exceptions[0].id) }, probe: ("up.example", 1)),
            Change(name: "edit a profile", setup: { await $0.editor.save(media) },
                   make: { r in r.profiles["catalog:x"] = DNSProxyConfiguration(displayName: "X", serverName: "x.resolver.example",
                                                                               addresses: ["192.0.2.48"], port: 853, transport: .tls)
                           await r.editor.profileChanged("catalog:x") }, probe: ("cdn.media.example", 7)),
            Change(name: "delete a profile", setup: { await $0.editor.save(media) },
                   make: { r in r.profiles["catalog:x"] = nil; await r.editor.profileDeleted("catalog:x") }, probe: ("cdn.media.example", nil)),
        ].map { c in var c = c; let setup = c.setup; c.setup = { r in await r.editor.save(corp); await setup(r) }; return c }
    }
    func held(_ rig: AuditRig) -> RoutingPolicy? { rig.rt.pipeline.routesInForce().source }
    func agree(_ rig: AuditRig, _ note: String) {
        let policy = rig.editor.policy(), saved = RouteStore(defaults: UserDefaults(suiteName: rig.suite)!).load()
        #expect(held(rig) == policy, "the DNS proxy holds what the app shows: \(note)")
        #expect(saved.routes == rig.editor.routes, "saved as shown: \(note)")
        #expect(Set(policy.targets.keys).isSubset(of: Set(saved.verified.keys)), "verified settings saved: \(note)")
    }
    func answer(_ rig: AuditRig, _ c: Change, _ note: String) async {
        guard let p = c.probe else { return }
        let reply = await rig.resolve(p.name)
        let got = ReplyView(reply).flatMap { v in v.answers.first(where: { $0.type == 1 }).map { v.bytes[$0.rdataOffset + 3] } }
        #expect(got == p.octet, "\(p.name) answered as configured: \(note)")
    }

    /// Acknowledged, or committed with the reply lost: the change is in force, shown, saved, kept across a relaunch, and kept by an
    /// unrelated publication afterwards; the DNS proxy, the app and the saved settings agree, and the names are answered accordingly.
    @Test(arguments: [AuditRig.Link.normal, .replyLost])
    func everyChangeInForceIsShownSavedAndKept(_ link: AuditRig.Link) async {
        for c in changes {
            let rig = AuditRig()
            await c.setup(rig)
            let before = held(rig)
            rig.link = link
            await c.make(rig)
            rig.link = .normal
            let note = "\(c.name), \(link)"
            #expect(!(rig.editor.message ?? "").contains("Nothing was changed") || !c.publishes, "\(note): \(rig.editor.message ?? "")")
            #expect(!(rig.editor.exceptionMessage ?? "").contains("Nothing was changed"), "\(note): \(rig.editor.exceptionMessage ?? "")")
            if !c.publishes { #expect(held(rig) == before, "nothing published: \(note)") }
            agree(rig, note); await answer(rig, c, note)
            #expect(await rig.push() == nil); agree(rig, "\(note), then an unrelated publication"); await answer(rig, c, "\(note), later")
            rig.relaunch(); await rig.editor.reconcile()
            agree(rig, "\(note), after a relaunch"); await answer(rig, c, "\(note), after a relaunch")
        }
    }

    /// Refused by the DNS proxy before it committed anything: nothing changed anywhere, and the app says so.
    @Test func everyRefusedChangeChangesNothing() async {
        for c in changes where c.publishes && !c.name.contains("profile") {
            let rig = AuditRig()
            await c.setup(rig)
            let (heldBefore, routes, exceptions) = (held(rig), rig.editor.routes, rig.editor.exceptions)
            rig.link = .rejected
            await c.make(rig)
            rig.link = .normal
            #expect(held(rig) == heldBefore && rig.editor.routes == routes && rig.editor.exceptions == exceptions, "\(c.name)")
            let said = (rig.editor.message ?? "") + (rig.editor.exceptionMessage ?? "")
            #expect(said.contains("Nothing was changed"), "\(c.name): \(said)")
            agree(rig, "\(c.name), refused")
        }
    }
}

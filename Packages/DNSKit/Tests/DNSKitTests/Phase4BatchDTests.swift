import DNSCore
import DNSFilterCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

private let resolverR = DNSProxyConfiguration(displayName: "R", serverName: "r.resolver.example", addresses: ["192.0.2.30"], port: 853, transport: .tls)
private let resolverS = DNSProxyConfiguration(displayName: "S", serverName: "s.resolver.example", addresses: ["192.0.2.31"], port: 853, transport: .tls)

/// One boot, one reading: `t0` plus `seconds` on both clocks.
private let t0 = Date(timeIntervalSinceReferenceDate: 800_000_000)
private func reading(_ seconds: Double) -> ExceptionClock {
    ExceptionClock(wall: t0.addingTimeInterval(seconds), continuous: UInt64(seconds * 1e9), bootSession: "boot-D")
}
/// A timed exception made at `t0` for `seconds`, in boot "boot-D".
private func lasting(_ seconds: Double) -> ExceptionExpiry {
    ExceptionExpiry(createdAt: t0, until: t0.addingTimeInterval(seconds), bootSession: "boot-D", continuousStart: 0)
}

/// Phase 4 Batch D: the capability matrix states what each part of the configuration does with the engine in use: in force only on the
/// running extension's word, active exceptions apart from ended and refused ones, and routes as the routing engine decides them
/// (crosswalk D6, D7, X12; audit D-A01 to D-A05).
@Suite struct Phase4BatchDCapabilityTests {
    typealias M = CapabilityMatrix
    static let policy = RoutingPolicy(
        routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                 DomainRoute(domain: "corp.example", network: .privateNetwork, target: "R")],
        targets: ["R": resolverR],
        exceptions: [DomainException(id: "L", domain: "ads.example", kind: .local, expiry: nil),
                     DomainException(id: "U", domain: "video.example", kind: .upstream, target: "R", expiry: nil),
                     DomainException(id: "C", domain: "shop.example", kind: .combined, target: "R", expiry: nil)])

    static func inputs(_ policy: RoutingPolicy = policy, native: Bool = false, available: Bool = true, carrying: Bool = true,
                       filtering: Bool = true, filteringConfirmed: Bool? = true, routing: Bool = true, problem: String? = nil,
                       privateConfirmed: Bool = true, declared: [String] = [], clock: ExceptionClock = reading(10),
                       refused: [DomainException] = []) -> M.Inputs {
        M.Inputs(native: native, proxyAvailable: available, proxyCarrying: carrying, filteringOn: filtering,
                 filteringConfirmed: filteringConfirmed, routingConfirmed: routing, routingProblem: problem,
                 privateConfirmed: privateConfirmed, declaredCount: declared.count,
                 preview: RoutePreview.entries(policy, declaredPrivate: declared, clock: clock), refused: refused)
    }
    static func row(_ rows: [M.Row], _ id: String) -> M.Row? { rows.first { $0.id == id } }
    static func state(_ rows: [M.Row], _ id: String) -> M.State? { row(rows, id)?.state }
    static func limited(_ rows: [M.Row], _ id: String) -> String? {
        if case .limited(let why)? = state(rows, id) { return why }
        return nil
    }
    /// In force, with a note on the intended order of precedence (never a warning).
    static func noted(_ rows: [M.Row], _ id: String) -> String? {
        if case .inForceNoted(let why)? = state(rows, id) { return why }
        return nil
    }

    @Test func everythingIsInForceOnlyWhenTheRunningExtensionConfirmedIt() {
        let rows = M.rows(Self.inputs())
        #expect(rows.map(\.id) == ["filtering", "exceptions.local", "routes", "exceptions.upstream", "private"])
        #expect(rows.allSatisfy { $0.state == .inForce }, "\(rows.map(\.state))")
        #expect(Self.row(rows, "exceptions.local")?.configured == "2 active", "local and combined")
        #expect(Self.row(rows, "exceptions.upstream")?.configured == "2 active", "upstream and combined")
        #expect(Self.row(rows, "routes")?.configured == "2 routes")
        #expect(RoutePreview.entries(Self.policy, declaredPrivate: [], clock: reading(10)).allSatisfy { $0.decision == .operational })
    }

    @Test func nativeModeNeverShowsAProxyOnlyFeatureActiveAndMakesNoClaimAboutAVPN() {
        let rows = M.rows(Self.inputs(native: true))
        for id in ["filtering", "exceptions.local", "routes", "exceptions.upstream"] {
            #expect(Self.state(rows, id) == .unavailable(M.needsProxy), "\(id)")
        }
        // D-A05: what macOS does with a VPN's domains in Native mode is not something the app can confirm.
        #expect(Self.state(rows, "private") == .unavailable(M.nativePrivate))
        #expect(M.nativePrivate.contains("depending on") && !M.nativePrivate.contains("always"))
    }

    @Test func withoutTheRunningExtensionsWordNothingIsInForce() {
        let unconfirmed = M.rows(Self.inputs(routing: false))
        for id in ["exceptions.local", "routes", "exceptions.upstream"] { #expect(Self.state(unconfirmed, id) == .waiting(M.notConfirmed)) }
        for reported in [nil, false] as [Bool?] {
            let rows = M.rows(Self.inputs(filteringConfirmed: reported))
            #expect(Self.state(rows, "filtering") == .waiting(M.notConfirmed))
            #expect(Self.state(rows, "exceptions.local") == .waiting(M.notConfirmed), "a local exception acts through the filter")
            #expect(Self.state(rows, "exceptions.upstream") == .inForce)
        }
        // D-A05: private domains are in force only on a current report that lists them.
        #expect(Self.state(M.rows(Self.inputs(privateConfirmed: false)), "private") == .waiting(M.notConfirmed))
        #expect(M.rows(Self.inputs(carrying: false)).allSatisfy { $0.state == .waiting(M.startsWithProxy) })
        #expect(M.rows(Self.inputs(available: false)).allSatisfy { $0.state == .unavailable(M.notInBuild) })
        // The running extension's own note that it could not restore the saved routes is a fault, not something to wait for.
        let problem = M.rows(Self.inputs(problem: "The saved routes could not be read."))
        for id in ["exceptions.local", "routes", "exceptions.upstream"] { #expect(Self.state(problem, id) == .limited("The saved routes could not be read."), "\(id)") }
    }

    @Test func nothingConfiguredIsNotUsedWhateverTheEngine() {
        for native in [false, true] {
            let rows = M.rows(Self.inputs(.empty, native: native, filtering: false))
            for id in ["filtering", "exceptions.local", "routes", "exceptions.upstream"] { #expect(Self.state(rows, id) == .notUsed) }
        }
    }

    /// D-A03: a route or exception whose resolver is missing (deleted, unverified) is refused by the engine, never sent elsewhere, and
    /// the card says so instead of "In force".
    @Test func aMissingResolverIsShownAsUnavailableAndTheEngineRefusesItsNames() {
        var missing = Self.policy
        missing.targets = [:]
        let entries = RoutePreview.entries(missing, declaredPrivate: [], clock: reading(10))
        #expect(entries.filter { $0.part != .local }.allSatisfy { $0.decision == .resolverUnavailable }, "\(entries)")
        #expect(entries.filter { $0.part == .local }.allSatisfy { $0.decision == .operational }, "a filter exception needs no resolver")
        let rows = M.rows(Self.inputs(missing))
        #expect(Self.limited(rows, "routes") == "2 resolvers are unavailable, so matching queries are refused: media.example, corp.example.")
        #expect(Self.limited(rows, "exceptions.upstream") == "2 resolvers are unavailable, so matching queries are refused: video.example, shop.example.")
        #expect(Self.state(rows, "exceptions.local") == .inForce)

        // The engine's own decision: refused, for the public and the private route alike.
        let compiled = RouteCompiler.compile(missing, previous: .empty, make: { _ in RoutePreview.NeverSends() }).routes
        for (name, isPrivate) in [("www.media.example", false), ("host.corp.example", true), ("video.example", false)] {
            let r = RouteResolver.route(PrivateDomainPolicy.bytes(name), routes: compiled, discovered: PrivateDomainPolicy().index,
                                        now: .now, clock: reading(10))
            guard case .unavailable(_, let p) = r else { Issue.record("\(name): \(r)"); continue }
            #expect(p == isPrivate)
        }
    }

    /// D-A02: an exception that has ended is configured but not active; one refused when saved is never applied.
    @Test func endedAndRefusedExceptionsAreNeverCountedActive() {
        let timed = RoutingPolicy(routes: [], targets: ["R": resolverR], exceptions: [
            DomainException(id: "T", domain: "ads.example", kind: .local, expiry: lasting(60)),
            DomainException(id: "P", domain: "tracker.example", kind: .local, expiry: nil),
            DomainException(id: "X", domain: "video.example", kind: .combined, target: "R", expiry: lasting(60)),
        ])
        let before = M.rows(Self.inputs(timed, clock: reading(30)))
        #expect(Self.row(before, "exceptions.local")?.configured == "3 active" && Self.state(before, "exceptions.local") == .inForce)
        #expect(Self.row(before, "exceptions.upstream")?.configured == "1 active" && Self.state(before, "exceptions.upstream") == .inForce)

        let after = M.rows(Self.inputs(timed, clock: reading(61)))
        #expect(Self.row(after, "exceptions.local")?.configured == "1 active · 2 ended" && Self.state(after, "exceptions.local") == .inForce)
        #expect(Self.row(after, "exceptions.upstream")?.configured == "1 ended")
        // P4-A05 (Build 67 audit): only ended entries is said as such (informational), not "Not used", which means nothing configured.
        #expect(Self.state(after, "exceptions.upstream") == .noEffect(M.allEnded), "only an ended exception: nothing active, and said")

        // The running extension's report decides a timed exception's end wherever it can say, as in the exception list (P4-R05): here
        // it no longer applies "T" (not in force) and still holds "X" for 50 s from its reading at 10 s.
        let terms = ExceptionTermsReport(published: ["T", "P", "X"], left: ["X": 50], continuous: 10_000_000_000, bootSession: "boot-D")
        let reported = RoutePreview.entries(timed, declaredPrivate: [], clock: reading(30), terms: terms)
        #expect(reported.map(\.decision) == [.ended, .operational, .operational, .operational], "\(reported)")
        #expect(RoutePreview.entries(timed, declaredPrivate: [], clock: reading(61), terms: terms).filter { $0.exceptionID == "X" }.map(\.decision)
                == [.ended, .ended])
        // A report from another boot cannot say: the exception's own expiry decides.
        let otherBoot = ExceptionTermsReport(published: ["T"], left: [:], continuous: 0, bootSession: "boot-C")
        #expect(RoutePreview.entries(timed, declaredPrivate: [], clock: reading(30), terms: otherBoot).first?.decision == .operational)

        let refused = [DomainException(id: "B", domain: "com", kind: .combined, target: "R", expiry: nil)]
        let withRefused = M.rows(Self.inputs(timed, clock: reading(61), refused: refused))
        #expect(Self.row(withRefused, "exceptions.local")?.configured == "1 active · 2 ended · 1 refused")
        #expect(Self.row(withRefused, "exceptions.upstream")?.configured == "1 ended · 1 refused")
        // P4-A05: a refused exception is configured and never applied: a fault named on the row, never "Not used".
        #expect(Self.state(withRefused, "exceptions.upstream") == .limited(M.refusedNote(refused)!))
        #expect(Self.state(withRefused, "exceptions.local") == .limited(M.refusedNote(refused)!), "beside an active one too")
    }

    /// D-A04: with filtering off a local exception has nothing to override, while an upstream exception still sends its names to its
    /// resolver; a combined one counts in both, with each part stated on its own.
    @Test func withFilteringOffOnlyTheUpstreamPartOfAnExceptionHasAnEffect() {
        let rows = M.rows(Self.inputs(filtering: false, filteringConfirmed: false))
        #expect(Self.state(rows, "filtering") == .notUsed)
        #expect(Self.state(rows, "exceptions.local") == .noEffect(M.nothingToOverride))
        #expect(Self.row(rows, "exceptions.local")?.configured == "2 active")
        #expect(Self.state(rows, "exceptions.upstream") == .inForce)
        #expect(Self.state(rows, "routes") == .inForce)
        // In Native mode too, nothing is claimed for the local part; the upstream part needs the proxy.
        let native = M.rows(Self.inputs(native: true, filtering: false, filteringConfirmed: nil))
        #expect(Self.state(native, "exceptions.local") == .noEffect(M.nothingToOverride))
        #expect(Self.state(native, "exceptions.upstream") == .unavailable(M.needsProxy))
    }

    /// D-A05 and X12: the card follows the engine's order: private-network routes, then locally served zones, then domains a VPN or
    /// network declares private, then public routes and exceptions (an exception before a configured route of the same name).
    @Test func theCardFollowsTheEnginesRoutingOrder() {
        // A declared private domain covering everything public under example.
        let declared = M.rows(Self.inputs(declared: ["Example."]))
        for id in ["exceptions.local", "routes", "exceptions.upstream"] {
            #expect(Self.noted(declared, id)?.hasPrefix("A private network, local zone or VPN-declared domain decides instead") == true, "\(id)")
        }
        let entries = RoutePreview.entries(Self.policy, declaredPrivate: ["example"], clock: reading(10))
        #expect(entries.first { $0.domain == "corp.example" }?.decision == .operational, "a private-network route comes before a VPN's domains")
        #expect(entries.first { $0.domain == "media.example" }?.decision == .heldPrivate(by: "example"))
        #expect(Self.state(declared, "filtering") == .inForce)

        // A locally served zone is answered on this Mac whatever route names it.
        let zone = RoutingPolicy(routes: [DomainRoute(domain: "printer.home.arpa", network: .publicInternet, target: "R")], targets: ["R": resolverR])
        #expect(RoutePreview.entries(zone, declaredPrivate: [], clock: reading(10)).map(\.decision) == [.heldPrivate(by: "home.arpa")])

        // Overlap: an upstream exception for the same name answers before the configured route, until it ends.
        let overlap = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R")],
                                    targets: ["R": resolverR, "S": resolverS],
                                    exceptions: [DomainException(id: "O", domain: "media.example", kind: .upstream, target: "S", expiry: lasting(60))])
        let during = M.rows(Self.inputs(overlap, clock: reading(10)))
        #expect(Self.noted(during, "routes") == "Another route or exception for the same name answers instead for now: media.example.")
        #expect(Self.state(during, "exceptions.upstream") == .inForce)
        let afterwards = M.rows(Self.inputs(overlap, clock: reading(61)))
        #expect(Self.state(afterwards, "routes") == .inForce, "the route answers again once the exception ends")

        // A more specific route for the exact name decides that name; the broader route still decides the names below it.
        let exactFirst = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R"),
                                                DomainRoute(domain: "media.example", match: .exact, network: .publicInternet, target: "S")],
                                       targets: ["R": resolverR, "S": resolverS])
        #expect(RoutePreview.entries(exactFirst, declaredPrivate: [], clock: reading(10)).map(\.decision)
                == [.operational, .operational])
        // An exception for the domain and its subdomains decides all of a route's names while it lasts.
        var shadowed = exactFirst
        shadowed.routes.removeLast()
        shadowed.exceptions = [DomainException(id: "W", domain: "media.example", kind: .upstream, target: "S", expiry: nil)]
        #expect(RoutePreview.entries(shadowed, declaredPrivate: [], clock: reading(10)).map(\.decision)
                == [.answeredByOther(domain: "media.example"), .operational])
    }

    @Test func privateNamesBelowARouteAreListedAndNeverForAnExactOne() {
        let policy = RoutingPolicy(routes: [DomainRoute(domain: "example.com", network: .publicInternet, target: "R"),
                                            DomainRoute(domain: "example.net", match: .exact, network: .publicInternet, target: "R"),
                                            DomainRoute(domain: "corp.example.org", network: .privateNetwork, target: "R"),
                                            DomainRoute(domain: "example.org", network: .publicInternet, target: "R")],
                                   targets: ["R": resolverR],
                                   exceptions: [DomainException(id: "X", domain: "vpn.example.com", match: .exact, kind: .local, expiry: nil)])
        let declared = ["vpn.example.com", "in.example.net", "unrelated.org", "notexample.com"]
        let entries = RoutePreview.entries(policy, declaredPrivate: declared, clock: reading(10))
        #expect(entries.map(\.domain) == ["example.com", "example.net", "corp.example.org", "example.org", "vpn.example.com"])
        #expect(entries.map(\.partlyHeldBy) == [["vpn.example.com"], [], [], ["corp.example.org"], []], "whole labels only")
        #expect(entries.map(\.decision) == [.operational, .operational, .operational, .operational, .heldPrivate(by: "vpn.example.com")])
        let rows = M.rows(Self.inputs(policy, declared: declared))
        #expect(Self.noted(rows, "routes") == "Names in private networks within them are kept private: vpn.example.com (under example.com), corp.example.org (under example.org).")
        #expect(Self.noted(rows, "exceptions.local") == "A private network, local zone or VPN-declared domain decides instead: vpn.example.com.")
        #expect(Self.row(rows, "private")?.configured == "4 declared domains")
    }

    @Test func aHeldExceptionCountsOnlyForThePartsItHas() {
        let rows = M.rows(Self.inputs(declared: ["ads.example"]))      // only the local exception is under it
        #expect(Self.noted(rows, "exceptions.local") != nil)
        #expect(Self.state(rows, "exceptions.upstream") == .inForce)
        #expect(Self.state(rows, "routes") == .inForce)
    }

    /// The preview compiles with upstreams that are never created: nothing is sent and no connection is made for the card.
    @Test func thePreviewNeverCreatesAnUpstream() async {
        final class Counter: @unchecked Sendable { var made = 0 }
        let counter = Counter()
        let compiled = RouteCompiler.compile(Self.policy, previous: .empty, make: { _ in counter.made += 1; return RoutePreview.NeverSends() }).routes
        _ = RouteResolver.route(PrivateDomainPolicy.bytes("www.media.example"), routes: compiled, discovered: PrivateDomainPolicy().index, now: .now)
        _ = RoutePreview.entries(Self.policy, declaredPrivate: ["example"], clock: reading(10))
        #expect(counter.made == 0)
    }
}

/// D-A01: the routing is in force only when the extension running now confirmed exactly what the editor holds. An acknowledgement is
/// bound to the extension's process and the policy version and settings digest in its status report; a restart, an interrupted control
/// channel, a replaced policy, another engine or a refused publication never leaves a stale "In force".
@Suite(.serialized) @MainActor struct Phase4BatchDAcknowledgementTests {
    static let corp = DNSProxyConfiguration(displayName: "Corp", serverName: "corp.resolver.example", addresses: ["192.0.2.20"], port: 853, transport: .tls)
    typealias ID = RouteEditor.ProxyIdentity

    @Test func onlyTheRunningExtensionsConfirmationCounts() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        #expect(!h.editor.acknowledgedByProxy, "nothing heard from the proxy yet")
        await h.editor.add(domain: "corp.example", target: "P1")
        #expect(h.ext.held == h.editor.policy())
        #expect(!h.editor.acknowledgedByProxy, "acknowledged by a publication, not yet by the running extension's report")

        let first = ID(processID: 100, policyVersion: 2, settingsDigest: "d2")
        let reads = h.ext.fetches
        await h.editor.observe(first)
        #expect(h.editor.acknowledgedByProxy && h.editor.confirmedFor == first && h.ext.fetches == reads + 1)
        await h.editor.observe(first)
        #expect(h.ext.fetches == reads + 1, "an unchanged identity costs nothing")

        // A refused publication changes nothing, so the confirmation stands.
        h.ext.failNext = "Not applied: the disk is full"
        await h.editor.add(domain: "lab.example", target: "P1")
        #expect(h.editor.acknowledgedByProxy)

        // The extension restarted and came back with an older policy: a new process is read again, and the difference is not in force.
        h.ext.held = .empty
        await h.editor.observe(ID(processID: 200, policyVersion: 1, settingsDigest: "d1"))
        #expect(!h.editor.acknowledgedByProxy && h.ext.fetches == reads + 2)
    }

    @Test func aReplacedPolicyAnInterruptionOrAnotherEngineClearsTheConfirmation() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        let id = ID(processID: 100, policyVersion: 2, settingsDigest: "d2")
        await h.editor.observe(id)
        #expect(h.editor.acknowledgedByProxy)

        // Another publication replaced the policy (same process, a new version and digest).
        var replaced = h.ext.held
        replaced.routes = []
        h.ext.held = replaced
        await h.editor.observe(ID(processID: 100, policyVersion: 3, settingsDigest: "d3"))
        #expect(!h.editor.acknowledgedByProxy)

        // The same settings under a new digest only (another setting changed): read again, and equal again.
        h.ext.held = h.editor.policy()
        await h.editor.observe(ID(processID: 100, policyVersion: 4, settingsDigest: "d4"))
        #expect(h.editor.acknowledgedByProxy)

        // No current report: the control channel was interrupted, the proxy stopped or Native was chosen.
        await h.editor.observe(nil)
        #expect(!h.editor.acknowledgedByProxy && h.editor.acknowledged == nil && h.editor.confirmedFor == nil)

        // A report, but its extension cannot be asked for what it holds.
        h.ext.reachable = false
        await h.editor.observe(id)
        #expect(!h.editor.acknowledgedByProxy && h.editor.confirmedFor == nil)
        h.ext.reachable = true
        await h.editor.observe(id)
        #expect(h.editor.acknowledgedByProxy, "asked again once reachable")
    }

    @Test func aNewLaunchIsConfirmedOnlyByTheRunningExtensionsReport() async {
        let h = EditorHarness(profiles: ["P1": Self.corp])
        await h.editor.add(domain: "corp.example", target: "P1")
        h.relaunch()
        await h.editor.reconcile()
        #expect(h.editor.acknowledged == h.editor.policy() && !h.editor.acknowledgedByProxy, "read, but not bound to a report yet")
        await h.editor.observe(ID(processID: 100, policyVersion: 2, settingsDigest: "d2"))
        #expect(h.editor.acknowledgedByProxy)
        // A publication from here is bound again only at the next report.
        await h.editor.add(domain: "lab.example", target: "P1")
        #expect(!h.editor.acknowledgedByProxy)
        await h.editor.observe(ID(processID: 100, policyVersion: 3, settingsDigest: "d3"))
        #expect(h.editor.acknowledgedByProxy)
    }
}

/// What the card costs the app: the preview and the rows for the largest configurations, per evaluation (each Settings or Overview
/// render that reads them). Gated: `DNS_BENCH_P4D=1`; debug builds give an upper bound.
@Suite @MainActor struct Phase4BatchDCostBench {
    static func policy(routes: Int, exceptions: Int, targets: Int) -> RoutingPolicy {
        var t: [String: DNSProxyConfiguration] = [:]
        for i in 0..<targets {
            t["T\(i)"] = DNSProxyConfiguration(displayName: "T\(i)", serverName: "t\(i).resolver.example", addresses: ["192.0.2.\(i + 1)"], port: 853, transport: .tls)
        }
        let r = (0..<routes).map { DomainRoute(domain: "r\($0).zone\($0 % 16).example", network: $0 % 8 == 0 ? .privateNetwork : .publicInternet, target: "T\($0 % targets)") }
        let x = (0..<exceptions).map { i in
            DomainException(id: "X\(i)", domain: "x\(i).zone\(i % 16).example", kind: [.local, .upstream, .combined][i % 3],
                            target: i % 3 == 0 ? nil : "T\(i % targets)", expiry: i % 2 == 0 ? nil : lasting(3600))
        }
        return RoutingPolicy(routes: r, targets: t, exceptions: x)
    }
    /// Batch F (D-F2): every route and exception lies inside one of 16 parent routes, so each parent's names are split many ways.
    static func overlapping() -> RoutingPolicy {
        var p = policy(routes: 256, exceptions: 64, targets: 8)
        for k in 0..<16 { p.routes[k * 16 + 1].domain = "zone\(k).example"; p.routes[k * 16 + 1].network = .publicInternet }
        return p
    }
    /// Batch F (D-F2): 64 routes, each inside the previous one, and the exceptions halfway down.
    static func chain() -> RoutingPolicy {
        var p = policy(routes: 64, exceptions: 64, targets: 8)
        var name = "example", middle = ""
        for k in 0..<64 { name = "c\(k)." + name; p.routes[k].domain = name; p.routes[k].network = .publicInternet; if k == 31 { middle = name } }
        for i in 0..<64 { p.exceptions?[i].domain = "x\(i)." + middle }      // the deepest name is 253 octets: none fits below it
        return p
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DNS_BENCH_P4D"] == "1"))
    func theCardsCostAtTheLargestConfigurations() throws {
        let declared = (0..<8).map { "zone\($0).example" }
        var lines: [String] = []
        for (label, p) in [("UI maximum: 256 routes, 64 exceptions, 8 resolvers", Self.policy(routes: 256, exceptions: 64, targets: 8)),
                           ("hard limit: 512 routes, 64 exceptions, 64 resolvers", Self.policy(routes: 512, exceptions: 64, targets: 64)),
                           ("typical: 4 routes, 3 exceptions, 2 resolvers", Self.policy(routes: 4, exceptions: 3, targets: 2)),
                           ("Batch F overlap: 256 routes, 16 of them parents of the rest, 64 exceptions", Self.overlapping()),
                           ("Batch F nesting: 64 routes in one chain, 64 exceptions", Self.chain())] {
            var times: [Double] = []
            var rows: [CapabilityMatrix.Row] = []
            for _ in 0..<41 {
                let start = ContinuousClock.now
                let preview = RoutePreview.entries(p, declaredPrivate: declared, clock: reading(10))
                rows = CapabilityMatrix.rows(.init(native: false, proxyAvailable: true, proxyCarrying: true, filteringOn: true,
                                                   filteringConfirmed: true, routingConfirmed: true, routingProblem: nil, privateConfirmed: true,
                                                   declaredCount: declared.count, preview: preview))
                let d = ContinuousClock.now - start
                times.append(Double(d.components.seconds) * 1e3 + Double(d.components.attoseconds) / 1e15)
            }
            // What a render costs once the preview is cached: the active set and a comparison of the policy.
            let cache = CapabilityMatrix.PreviewCache()
            _ = cache.entries(p, declaredPrivate: declared, clock: reading(10), terms: nil)
            var hits: [Double] = []
            for _ in 0..<41 {
                let start = ContinuousClock.now
                _ = cache.entries(p, declaredPrivate: declared, clock: reading(10), terms: nil)
                let d = ContinuousClock.now - start
                hits.append(Double(d.components.seconds) * 1e3 + Double(d.components.attoseconds) / 1e15)
            }
            hits.sort()
            times.sort()
            lines.append("\(label): median \(String(format: "%.2f", times[20])) ms, p90 \(String(format: "%.2f", times[36])) ms, max \(String(format: "%.2f", times[40])) ms; \(rows.count) rows")
            lines.append("  cached: median \(String(format: "%.3f", hits[20])) ms, max \(String(format: "%.3f", hits[40])) ms")
        }
        let out = lines.joined(separator: "\n") + "\n"
        print(out)
        if let dir = ProcessInfo.processInfo.environment["DNS_BENCH_OUT"] { try out.write(toFile: dir + "/card-cost.txt", atomically: true, encoding: .utf8) }
    }
}

@Suite @MainActor struct Phase4BatchDPreviewCacheTests {
    @Test func theCacheFollowsTheRoutingTheDeclaredDomainsAndTheActiveExceptions() {
        let cache = CapabilityMatrix.PreviewCache()
        let p = RoutingPolicy(routes: [DomainRoute(domain: "media.example", network: .publicInternet, target: "R")], targets: ["R": resolverR],
                              exceptions: [DomainException(id: "T", domain: "ads.example", kind: .local, expiry: lasting(60))])
        func fresh(_ p: RoutingPolicy, _ d: [String], _ c: ExceptionClock, _ t: ExceptionTermsReport? = nil) -> Bool {
            cache.entries(p, declaredPrivate: d, clock: c, terms: t) == RoutePreview.entries(p, declaredPrivate: d, clock: c, terms: t)
        }
        #expect(fresh(p, [], reading(10)))
        #expect(fresh(p, [], reading(61)), "the exception ended")
        #expect(fresh(p, ["example"], reading(61)), "a domain was declared private")
        var q = p; q.targets = [:]
        #expect(fresh(q, ["example"], reading(61)), "the resolver went away")
        #expect(fresh(q, [], reading(30), ExceptionTermsReport(published: ["T"], left: [:], continuous: 0, bootSession: "boot-D")),
                "the extension's report ended it")
    }
}

/// Phase 4 final corrections: "Limited" is kept for faults. The intended order of precedence (a more specific route or exception,
/// another entry for the same name, a private network, local zone or VPN-declared domain) is in force with a note, not a warning;
/// a pending or stale confirmation waits; a resolver that is unavailable, or routes the extension could not restore, are limited.
@Suite struct Phase4LimitedClassificationTests {
    typealias M = CapabilityMatrix
    typealias D = Phase4BatchDCapabilityTests

    static let broad = DomainRoute(domain: "media.example", network: .publicInternet, target: "R")
    static func rows(_ p: RoutingPolicy, declared: [String] = [], routing: Bool = true, problem: String? = nil) -> [M.Row] {
        M.rows(D.inputs(p, routing: routing, problem: problem, declared: declared))
    }

    @Test func eachKindOfPrecedenceIsInForceWithItsOwnExplanation() {
        let overridden = RoutingPolicy(routes: [Self.broad, DomainRoute(domain: "cdn.media.example", network: .publicInternet, target: "S")],
                                       targets: ["R": resolverR, "S": resolverS])
        let sameName = RoutingPolicy(routes: [Self.broad], targets: ["R": resolverR, "S": resolverS],
                                     exceptions: [DomainException(id: "O", domain: "media.example", kind: .upstream, target: "S", expiry: nil)])
        let privateBelow = RoutingPolicy(routes: [Self.broad], targets: ["R": resolverR])
        let cases: [(String, [M.Row], String)] = [
            ("a more specific route", Self.rows(overridden), "Partly overridden by more specific routes or exceptions: cdn.media.example (under media.example)."),
            ("an exception for the same name", Self.rows(sameName), "Another route or exception for the same name answers instead for now: media.example."),
            ("a VPN-declared name below", Self.rows(privateBelow, declared: ["vpn.media.example"]), "Names in private networks within them are kept private: vpn.media.example (under media.example)."),
            ("a VPN-declared parent", Self.rows(privateBelow, declared: ["example"]), "A private network, local zone or VPN-declared domain decides instead: media.example (by example)."),
        ]
        for (label, rows, note) in cases {
            #expect(D.state(rows, "routes") == .inForceNoted(note), "\(label): \(String(describing: D.state(rows, "routes")))")
            #expect(D.limited(rows, "routes") == nil, "\(label) is intended, not a fault")
        }
        // Everything decided by its own entry: plainly in force.
        #expect(D.state(Self.rows(privateBelow), "routes") == .inForce)
    }

    @Test func anUnavailableResolverIsLimitedAndNamedFirstBesidePrecedence() {
        // The more specific route's resolver is gone: its names are refused (a fault); the broad route is still partly overridden.
        let p = RoutingPolicy(routes: [Self.broad, DomainRoute(domain: "cdn.media.example", network: .publicInternet, target: "gone")],
                              targets: ["R": resolverR])
        let rows = Self.rows(p)
        #expect(D.limited(rows, "routes") == "1 resolver is unavailable, so matching queries are refused: cdn.media.example. "
                + "Partly overridden by more specific routes or exceptions: cdn.media.example (under media.example).")
        #expect(D.noted(rows, "routes") == nil)
    }

    @Test func pendingAndStaleConfirmationsWaitWhateverThePreviewSays() {
        let p = RoutingPolicy(routes: [Self.broad, DomainRoute(domain: "cdn.media.example", network: .publicInternet, target: "gone")],
                              targets: ["R": resolverR])
        // Not confirmed by the running extension (pending, or confirmed for an earlier process or policy: RouteEditor's
        // `confirmedFor == latest` rule, Phase4BatchFAcknowledgementTests): neither "In force" nor "Limited" is claimed.
        #expect(D.state(Self.rows(p, routing: false), "routes") == .waiting(M.notConfirmed))
        let precedenceOnly = RoutingPolicy(routes: [Self.broad, DomainRoute(domain: "cdn.media.example", network: .publicInternet, target: "R")],
                                           targets: ["R": resolverR])
        #expect(D.state(Self.rows(precedenceOnly, routing: false), "routes") == .waiting(M.notConfirmed))
        #expect(D.state(Self.rows(precedenceOnly), "routes") != .waiting(M.notConfirmed), "confirmed: in force with its note")
    }

    @Test func theExtensionsRecoveryNoteIsAFaultEvenWhenConfirmed() {
        let note = "Some saved routes could not be restored; their names are refused."
        let rows = Self.rows(RoutingPolicy(routes: [Self.broad], targets: ["R": resolverR]), problem: note)
        #expect(D.state(rows, "routes") == .limited(note))
    }

    /// Every combination of decisions the preview can produce: "Limited" if and only if some active entry's resolver is unavailable.
    @Test func limitedIffAResolverIsUnavailable() {
        let decisions: [RoutePreview.Decision] = [.operational, .resolverUnavailable, .heldPrivate(by: "example"), .answeredByOther(domain: "media.example")]
        for d in decisions {
            for overridden in [[], ["cdn.media.example"]] {
                for held in [[], ["vpn.media.example"]] {
                    let e = RoutePreview.Entry(domain: "media.example", part: .route, decision: d, partlyHeldBy: held, partlyOverriddenBy: overridden)
                    let (faults, precedence) = M.describe([e])
                    #expect((faults != nil) == (d == .resolverUnavailable), "\(d)")
                    #expect((precedence != nil) == (d != .operational && d != .resolverUnavailable || !overridden.isEmpty || !held.isEmpty), "\(d) \(overridden) \(held)")
                }
            }
        }
    }
}

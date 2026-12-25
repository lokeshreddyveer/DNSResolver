import DNSCore
import DNSFilterCore
import DNSProxyCore
import Foundation
import Observation
import Persistence

/// Phase 4: the app's domain routes, one source of truth with one way to change them. Every change is checked as the extension
/// checks it, a new or changed resolver is verified by the extension before it is used, and the routes are published with the rest
/// of the settings as one version. When anything fails, the routes in force stay what they were and the reason is shown.
///
/// Resolver settings are pinned: each target key keeps the settings last verified for it (`verified`). A profile edit that changes
/// only its name follows at once; an edit to anything the resolver depends on (protocol, server name, path, addresses, port, keys,
/// relay, fallback) is verified for every domain routed to it before it replaces the pinned settings. A profile that is deleted
/// takes its routes' resolver with it: those domains are refused, never sent to the default resolver.
///
/// Batch B: exceptions are part of the same policy. A local exception lets a domain past this Mac's filter; an upstream one sends it
/// to another encrypted resolver (verified first, like a route's); a combined one does both, as one entry that starts and ends as
/// one. They end on their own in the DNS proxy (no timer here or there); this editor drops ended ones whenever it loads or changes.
@MainActor @Observable
public final class RouteEditor {
    public struct Services {
        /// Asks the extension to verify a resolver for a domain (changes nothing in force). `.failure` carries why it could not ask.
        public var verify: (RouteVerificationRequest) async -> Result<RouteVerificationAck, ProxyLinkIssue>
        /// Publishes the whole settings, routes included (read back from `routingForPublication`). nil when acknowledged.
        public var publish: () async -> String?
        /// The routes the extension has in force; nil when it cannot be asked.
        public var fetchRouting: () async -> RoutingPolicy?
        /// Whether the DNS proxy is in use (routes exist only there).
        public var proxyActive: () -> Bool
        /// The current settings of the profile with this key (nil: deleted, or not an encrypted resolver at fixed addresses).
        public var resolver: (String) -> DNSProxyConfiguration?
        /// Keeps the settings' Build 66 copy of the exceptions (`temporaryExceptions`) in step, without publishing anything.
        public var writeLegacyExceptions: ([TemporaryException]) -> Void
        /// The exception clocks (a test seam).
        public var clock: () -> ExceptionClock
        /// Why each `domain` with `match` is too broad for an exception (the public suffix list), or nil: all asked together, so the
        /// bundled list is read at most once however many exceptions are checked (Batch F: one at a time, 64 stored exceptions held the
        /// main actor for about 0.7 s at launch, 11 ms per read).
        public var broadIssues: ([(domain: String, match: DomainRoute.Match)]) -> [String?]
        /// P4-A03: the running extension's exception terms from its current status report (nil: none). Where it covers an exception,
        /// it decides whether that exception is still in force, exactly as the list, the preview and the extension decide it.
        public var terms: () -> ExceptionTermsReport?
        public init(verify: @escaping (RouteVerificationRequest) async -> Result<RouteVerificationAck, ProxyLinkIssue>,
                    publish: @escaping () async -> String?, fetchRouting: @escaping () async -> RoutingPolicy?,
                    proxyActive: @escaping () -> Bool, resolver: @escaping (String) -> DNSProxyConfiguration?,
                    writeLegacyExceptions: @escaping ([TemporaryException]) -> Void = { _ in },
                    clock: @escaping () -> ExceptionClock = { ExceptionClock.now() },
                    broadIssues: @escaping ([(domain: String, match: DomainRoute.Match)]) -> [String?] = { BroadDomainCheck.issues($0) },
                    terms: @escaping () -> ExceptionTermsReport? = { nil }) {
            self.verify = verify; self.publish = publish; self.fetchRouting = fetchRouting; self.proxyActive = proxyActive; self.resolver = resolver
            self.writeLegacyExceptions = writeLegacyExceptions; self.clock = clock; self.broadIssues = broadIssues; self.terms = terms
        }
    }

    public private(set) var routes: [DomainRoute]
    /// Batch B: every exception, in force or waiting for the DNS proxy (ended ones are dropped on load and on every change).
    public private(set) var exceptions: [DomainException]
    /// Exceptions that are not published because the public suffix list (as bundled now) says they cover a whole public suffix, with
    /// why. Shown so they can be removed; never sent.
    public private(set) var refusedExceptions: [String: String] = [:]
    public private(set) var verified: [String: DNSProxyConfiguration]
    public private(set) var message: String?
    /// The message about exceptions (kept apart from the private-domain one, as the two are shown in different places).
    public private(set) var exceptionMessage: String?
    public private(set) var busy = false
    /// True once this launch compared its routes with the extension's (and adopted or verified what it needed). Until then the app
    /// publishes no routes, so the extension keeps the ones it has.
    public private(set) var reconciled = false
    /// Batch D: the routing the DNS proxy last confirmed holding: read from it, or acknowledged after a publication from here. nil
    /// until this launch has heard from it.
    public private(set) var acknowledged: RoutingPolicy?
    /// The running extension's state the acknowledgement was checked against (D-A01). nil: not checked against the extension running
    /// now (a publication since, a restart, an interrupted control channel, the proxy stopped or another engine chosen).
    public private(set) var confirmedFor: ProxyIdentity?
    /// Batch F (D-F1): the identity in the newest status report, recorded synchronously by the app as each report is published (nil:
    /// no current report). A confirmation counts only for this identity, so a report that arrives while an earlier one is being
    /// checked, or during an edit, takes effect at once and an older check can never stand for it.
    public private(set) var latest: ProxyIdentity?
    /// The identity whose routing is being read now, if any.
    private var reading: ProxyIdentity?
    /// Counts publications from this editor: a read that a publication overtook may describe the routing from before it.
    private var publications = 0
    /// A report arrived while an edit was running: it is checked when the edit ends.
    private var recheckAfterEdit = false
    /// True when the running extension confirmed exactly the routes and exceptions this editor holds, for the newest report (never on
    /// the app's word alone, and never on an earlier report's).
    public var acknowledgedByProxy: Bool {
        confirmedFor != nil && confirmedFor == latest && acknowledged.map { $0 == policy() } == true
    }

    /// What identifies the extension's state in its status report: its process, and the policy version and settings digest in force.
    public struct ProxyIdentity: Equatable, Sendable {
        public var processID: Int32
        public var policyVersion: UInt64?
        public var settingsDigest: String?
        public init(processID: Int32, policyVersion: UInt64?, settingsDigest: String?) {
            self.processID = processID; self.policyVersion = policyVersion; self.settingsDigest = settingsDigest
        }
    }

    /// Batch F (D-F1): records the newest report's identity, synchronously and in the order reports are published (nil: no current
    /// report, which clears every confirmation at once). Returns true when that identity still needs to be confirmed (`confirm()`).
    @discardableResult
    public func report(_ id: ProxyIdentity?) -> Bool {
        latest = id
        guard id != nil else { confirmedFor = nil; acknowledged = nil; reading = nil; return false }
        return id != confirmedFor
    }

    /// Confirms the newest report's identity by reading the routing that extension holds (the reconciliation read). An identity
    /// already confirmed, or being read, costs nothing. During an edit the read waits for the edit to end. A read is kept only if it
    /// is still for the newest report, no publication overtook it and no edit started meanwhile; otherwise the newest is read again.
    /// No timer: status reports drive it.
    public func confirm() async {
        while let id = latest, id != confirmedFor, id != reading {
            if busy { recheckAfterEdit = true; return }
            confirmedFor = nil; reading = id
            let before = publications
            let held = services.proxyActive() ? await services.fetchRouting() : nil
            guard reading == id else { return }                 // a newer read took over; it decides
            reading = nil
            if busy { recheckAfterEdit = true; return }         // an edit started: read again when it ends
            guard latest == id, publications == before else { continue }   // a newer report or a publication overtook this read
            guard let held else { acknowledged = nil; return }
            acknowledged = held; confirmedFor = id
        }
    }

    /// Phase 7 Batch 7B: the extension process ended or was replaced. Its routes are compared again at the next report, as at launch;
    /// until then no routes are published, so a restarted extension keeps (or reloads) its own.
    public func extensionRestarted() { reconciled = false }

    /// Called with each current status report's identity (nil: no current report): `report` then `confirm`.
    public func observe(_ id: ProxyIdentity?) async {
        if report(id) { await confirm() }
    }

    /// The end of an edit: a report that arrived during it is confirmed now.
    private func editEnded() async {
        guard recheckAfterEdit else { return }
        recheckAfterEdit = false
        await confirm()
    }

    private let store: RouteStore
    @ObservationIgnored private let services: Services
    @ObservationIgnored private let isCustomProfile: (String) -> Bool

    /// `legacyExceptions`: the settings' Build 66 `temporaryExceptions` (migrated the first time, merged if an earlier version
    /// changed them since).
    public init(store: RouteStore, services: Services, isCustomProfile: @escaping (String) -> Bool, legacyExceptions: [TemporaryException] = []) {
        self.store = store; self.services = services; self.isCustomProfile = isCustomProfile
        let loaded = store.load()
        routes = loaded.routes; verified = loaded.verified; message = loaded.note
        let x = store.loadExceptions(legacy: legacyExceptions, clock: services.clock())
        exceptions = x.exceptions; exceptionMessage = x.note
        refusedExceptions = Self.broad(x.exceptions, services.broadIssues)
        services.writeLegacyExceptions(DomainException.legacyCopy(exceptions, now: services.clock().wall))
    }
    private static func broad(_ list: [DomainException], _ issues: ([(domain: String, match: DomainRoute.Match)]) -> [String?]) -> [String: String] {
        guard !list.isEmpty else { return [:] }
        var out: [String: String] = [:]
        for (x, why) in zip(list, issues(list.map { ($0.domain, $0.match) })) { if let why { out[x.id] = why } }
        return out
    }

    // MARK: What is published

    /// The routes with the resolver settings they use: the verified settings, named as the profile is named now. A target whose
    /// profile is gone, or that has never been verified, is left out, so its domains are refused.
    public func policy() -> RoutingPolicy {
        Self.policy(routes, exceptions: exceptions.filter { refusedExceptions[$0.id] == nil }, verified: verified, resolver: services.resolver)
    }

    static func policy(_ routes: [DomainRoute], exceptions: [DomainException] = [], verified: [String: DNSProxyConfiguration],
                       resolver: (String) -> DNSProxyConfiguration?) -> RoutingPolicy {
        var targets: [String: DNSProxyConfiguration] = [:]
        for key in Set(routes.compactMap(\.target) + exceptions.compactMap(\.target)) {
            guard let current = resolver(key), var v = verified[key] else { continue }
            v.displayName = current.displayName
            targets[key] = v
        }
        return RoutingPolicy(routes: routes, targets: targets, exceptions: exceptions)
    }
    /// Every route a resolver key answers: the routes and the exceptions' upstream parts.
    private static func dependents(_ routes: [DomainRoute], _ exceptions: [DomainException]) -> [DomainRoute] {
        routes + exceptions.filter(\.routesUpstream).map(\.upstreamRoute)
    }
    private var targetKeys: Set<String> { Set(Self.dependents(routes, exceptions).compactMap(\.target)) }
    private func uses(_ key: String) -> Bool { targetKeys.contains(key) }

    /// What the settings carry: nil (keep the extension's routes) until this launch has reconciled with the extension.
    public var routingForPublication: RoutingPolicy? { reconciled ? policy() : nil }

    /// True when the two settings would make the resolver behave differently (everything but the name shown for it).
    public nonisolated static func materiallyDiffers(_ a: DNSProxyConfiguration, _ b: DNSProxyConfiguration) -> Bool {
        var x = a, y = b
        x.displayName = ""; y.displayName = ""
        return x != y
    }

    /// Profiles whose current settings are not the verified ones the routes use (shown until verified or reverted).
    public var pendingProfiles: [String] {
        targetKeys.filter { key in
            guard let current = services.resolver(key) else { return false }
            guard let v = verified[key] else { return true }
            return Self.materiallyDiffers(v, current)
        }.sorted()
    }
    public func routes(using key: String) -> [DomainRoute] { routes.filter { $0.target == key } }
    public func exceptions(using key: String) -> [DomainException] { exceptions.filter { $0.target == key } }

    // MARK: Changes

    /// A private network for `domain` and its subdomains, answered by `target`. P4-A01 (crosswalk §14.5): a new route keeps rebinding
    /// protection unless the person chooses otherwise (`allowsPrivateAddresses`); only routes migrated from Build 66 start with it on.
    public func add(domain: String, target: String, allowsPrivateAddresses: Bool = false) async {
        await save(DomainRoute(domain: domain, match: .domainAndSubdomains, network: .privateNetwork, target: target,
                               allowsPrivateAddresses: allowsPrivateAddresses))
    }

    /// P4-A02, P4-R07: adds `route`, or (`replacing`) puts it in place of the route being edited. Any kind: a private network or a
    /// public route, each match, a resolver or (public only) the main resolver as a carve-out. A public route never accepts private
    /// addresses. The new route's resolver is verified for its domain before it is published.
    /// Another route for the same domain and match (`conflict`) is never removed silently: the change is refused with the reason,
    /// unless `confirmedReplacement` is exactly that route, as the person was shown it and confirmed replacing it (P4-R10: a route
    /// that changed after it was shown is not covered by that confirmation). An edit whose route has changed meanwhile is an addition.
    /// Saving a route that exists exactly as it is changes nothing.
    public func save(_ route: DomainRoute, replacing old: DomainRoute? = nil, confirmedReplacement: DomainRoute? = nil) async {
        guard let d = RoutingPolicy.canonical(route.domain) else { message = "“\(route.domain)” is not a domain name."; return }
        var r = route
        r.domain = d
        if r.network == .publicInternet { r.allowsPrivateAddresses = false }
        if r.network == .privateNetwork, r.target == nil { message = "Choose the encrypted resolver that answers \(d)."; return }
        let edited = old.flatMap { routes.contains($0) ? $0 : nil }
        if edited == r || (edited == nil && routes.contains(r)) { message = nil; return }
        if let other = conflict(for: r, replacing: edited), other != confirmedReplacement {
            message = confirmedReplacement == nil ? Self.conflictMessage(other)
                : "The route for \(other.domain) changed after you confirmed replacing it. Nothing was changed. Check it, then save again."
            return
        }
        var next = routes.filter { $0 != edited && !($0.domain == d && $0.match == r.match) }
        guard next.count < RoutingPolicy.maxRoutes else { message = "At most \(RoutingPolicy.maxRoutes) routes. Nothing was changed."; return }
        next.append(r)
        next.sort { ($0.domain, $0.match.rawValue) < ($1.domain, $1.match.rawValue) }
        await change(to: next, verify: r.target.map { [$0] } ?? [], newRoutes: [r])
    }

    /// P4-R07, P4-R10: the route that saving `route` would take the place of besides the one being edited (`replacing`, when it still
    /// exists): the route for the same domain and match, whatever its network or resolver. nil when there is none, or when a new route
    /// is exactly an existing one (nothing would change). An edit that turns one route into an exact copy of another does name that
    /// other route: the edited route would disappear into it, so the person decides.
    public func conflict(for route: DomainRoute, replacing old: DomainRoute? = nil) -> DomainRoute? {
        guard let d = RoutingPolicy.canonical(route.domain) else { return nil }
        var r = route
        r.domain = d
        if r.network == .publicInternet { r.allowsPrivateAddresses = false }
        let edited = old.flatMap { routes.contains($0) ? $0 : nil }
        return routes.first { $0.domain == d && $0.match == r.match && $0 != edited && !(edited == nil && $0 == r) }
    }

    /// Why a route was not saved over `other`, in words.
    static func conflictMessage(_ other: DomainRoute) -> String {
        let scope = switch other.match {
        case .domainAndSubdomains: "\(other.domain) and its subdomains"
        case .exact: "\(other.domain) only"
        case .subdomainsOnly: "the subdomains of \(other.domain)"
        }
        let kind = other.network == .privateNetwork ? "a private network" : (other.target == nil ? "a route kept on the main resolver" : "an internet route")
        return "There is already \(kind) for \(scope). Nothing was changed. Edit or remove that route, or confirm replacing it."
    }

    public func remove(domain: String) async {
        await change(to: routes.filter { !($0.domain == domain && $0.match == .domainAndSubdomains && $0.network == .privateNetwork) }, verify: [])
    }

    /// P4-A02: removes exactly this route.
    public func remove(_ route: DomainRoute) async {
        guard routes.contains(route) else { return }
        await change(to: routes.filter { $0 != route }, verify: [])
    }

    /// A profile was saved. A rename follows at once; changed resolver settings are verified for every domain routed to it first.
    /// With the DNS proxy off nothing is in force: the next reconciliation verifies and publishes it.
    public func profileChanged(_ key: String) async {
        guard uses(key), services.proxyActive() else { return }
        await change(to: routes, verify: [key])
    }

    /// A profile was deleted: its domains are refused from now on (published at once), never sent to another resolver.
    public func profileDeleted(_ key: String) async {
        guard uses(key), services.proxyActive() else { return }
        await change(to: routes, verify: [])
    }

    // MARK: Exceptions (Batch B)

    /// The longest a temporary exception may last.
    public static let maxDuration: TimeInterval = 30 * 24 * 3600

    /// Adds an exception for `domain`, or replaces the one with the same domain and match. `duration` nil: permanent. An upstream or
    /// combined exception's resolver (`target`) is verified for the domain first. A local exception can be added while the DNS proxy
    /// is off (it applies once it is on); one that uses another resolver needs the DNS proxy.
    public func addException(domain: String, match: DomainRoute.Match, kind: DomainException.Kind, target: String?,
                             duration: TimeInterval?) async {
        guard !busy else { return }
        guard let d = RoutingPolicy.canonical(domain.trimmingCharacters(in: .whitespaces)) else { exceptionMessage = "“\(domain)” is not a domain name."; return }
        if let why = services.broadIssues([(d, match)]).first ?? nil { exceptionMessage = why; return }
        let clock = services.clock()
        var expiry: ExceptionExpiry?
        if let duration {
            guard duration >= 60, duration <= Self.maxDuration else { exceptionMessage = "An exception lasts from one minute to 30 days, or until you remove it."; return }
            guard clock.bootSession != nil else {
                exceptionMessage = "This Mac’s clock state could not be read, so a temporary exception could not be timed safely. Add a permanent one instead, or try again."
                return
            }
            expiry = .starting(at: clock, for: duration)
        }
        let target = kind == .local ? nil : target
        if kind != .local, target == nil { exceptionMessage = "Choose the encrypted resolver for \(d)."; return }
        let x = DomainException(domain: d, match: match, kind: kind, target: target, expiry: expiry)
        var next = inForce(exceptions, at: clock).filter { !($0.domain == d && $0.match == match) }
        guard next.count < RoutingPolicy.maxExceptions else { exceptionMessage = "At most \(RoutingPolicy.maxExceptions) exceptions at a time. Nothing was changed."; return }
        next.append(x)
        next.sort { ($0.domain, $0.match.rawValue) < ($1.domain, $1.match.rawValue) }
        await changeExceptions(to: next, verify: target.map { [$0] } ?? [], newRoutes: x.routesUpstream ? [x.upstreamRoute] : [])
    }

    /// P4-A03, P4-R08: the exceptions of `list` to keep at a change, decided as the extension enforces them and as the list and the
    /// card show them. The running extension's report decides wherever it covers an exception (one made before the Mac restarted is
    /// anchored there, so only it knows the end). Where no report can say (none yet after a launch, an interrupted control channel, a
    /// report from another boot or one that predates the exception), only an end this side can know drops it
    /// (`DomainException.hasKnownEnd`): an exception whose end is uncertain is kept as configured for the extension to enforce, and
    /// keeping it never revives one that ended (the extension's anchor keeps it ended). One rule for every change.
    private func inForce(_ list: [DomainException], at clock: ExceptionClock) -> [DomainException] {
        guard list.contains(where: { $0.expiry != nil }) else { return list }
        let terms = services.terms()
        return list.filter { x in
            guard x.expiry != nil else { return true }
            if let enforced = terms?.end(of: x.id, at: clock) { return enforced != nil }
            return !x.hasKnownEnd(at: clock)
        }
    }

    public func removeException(id: String) async {
        guard !busy else { return }
        let clock = services.clock()
        await changeExceptions(to: inForce(exceptions, at: clock).filter { $0.id != id }, verify: [])
    }

    /// Local-only changes apply without the DNS proxy (saved, and published once it is on); anything else is one published change.
    private func changeExceptions(to next: [DomainException], verify keys: Set<String>, newRoutes: [DomainRoute] = []) async {
        let refused = Self.broad(next, services.broadIssues)
        if !services.proxyActive() {
            // Without the DNS proxy nothing can be verified: only local exceptions are added (removing any kind is fine).
            guard next.filter(\.routesUpstream).allSatisfy({ n in exceptions.contains(n) }) else {
                exceptionMessage = "An exception that uses another resolver needs the DNS proxy engine to be on. Nothing was changed."; return
            }
            exceptions = next; refusedExceptions = refused
            saveExceptions()
            return
        }
        let before = message
        await change(to: routes, exceptions: next, verify: keys, newRoutes: newRoutes)
        // `change` reports in `message`; exception changes are reported beside the exceptions.
        if message != before { exceptionMessage = message; message = before } else { exceptionMessage = nil }
    }
    private func saveExceptions() {
        do {
            try store.save(routes, verified: verified, exceptions: exceptions, isCustomProfile: isCustomProfile)
            exceptionMessage = nil
        } catch {
            exceptionMessage = "The exceptions could not be saved on this Mac: \(error.localizedDescription)."
        }
        services.writeLegacyExceptions(DomainException.legacyCopy(exceptions, now: services.clock().wall))
    }

    /// Compares the routes with the extension's: adopts the resolver settings it holds for targets this app has never verified
    /// (an upgrade from Build 66, whose extension verified them), verifies profiles edited since, and publishes if the extension's
    /// routes differ from these. Run when the DNS proxy is (again) in use; safe to call repeatedly.
    public func reconcile() async {
        guard services.proxyActive(), !busy else { return }
        await reconcileHoldingEdit()
        await editEnded()
    }
    private func reconcileHoldingEdit() async {
        busy = true; defer { busy = false }
        guard let held = await services.fetchRouting() else { return }        // cannot ask now: publish no routes yet
        acknowledged = held; confirmedFor = nil                               // bound to the running extension at its next report
        var pinned = verified
        let all = Self.dependents(routes, exceptions)
        for key in targetKeys where pinned[key] == nil {
            if let c = held.targets[key] { pinned[key] = c; continue }
            // A key named differently by the extension's migration: the settings it uses for the same domain.
            for r in all where r.target == key {
                if let hr = held.routes.first(where: { $0.domain == r.domain && $0.network == r.network && $0.match == r.match }),
                   let t = hr.target, let c = held.targets[t] { pinned[key] = c; break }
            }
        }
        let notes = await verifyPending(targetKeys, into: &pinned)
        verified = pinned
        reconciled = true
        if held != policy() {
            publications += 1
            let intended = policy(), why = await services.publish()
            if why != nil || !services.proxyActive() {
                let reason = why ?? Self.notRunning
                switch await settle(why, intended: intended, previous: held) {
                case .applied: break
                case .unchanged:
                    // Phase 7 Batch 7G: a refusal is final for these settings and is not sent again on its own. A publication that got
                    // no reply and was not committed (read back as before) is not: like an unknown outcome, the next status report
                    // reconciles again, so routes from before a restore or an upgrade do not stay in force until the next edit.
                    if !(why.map(Self.refusedBeforeCommit) ?? false), services.proxyActive() {
                        reconciled = false
                        message = (notes + ["The DNS proxy did not confirm the private-domain settings (\(reason)); they are sent again at its next report."]).joined(separator: " ")
                        return
                    }
                    message = (notes + ["The DNS proxy did not take the private-domain settings: \(reason)"]).joined(separator: " ")
                    return
                case .unknown:
                    reconciled = false                              // the next status report reconciles again
                    message = (notes + ["The DNS proxy did not confirm the private-domain settings (\(reason)); they are sent again at its next report."]).joined(separator: " ")
                    return
                }
            }
            acknowledged = policy(); confirmedFor = nil
        }
        try? store.save(routes, verified: verified, exceptions: exceptions, isCustomProfile: isCustomProfile)
        services.writeLegacyExceptions(DomainException.legacyCopy(exceptions, now: services.clock().wall))
        message = notes.isEmpty ? nil : notes.joined(separator: " ")
    }

    /// One change: checked, verified where asked, published as one version, saved only once acknowledged. On any failure the
    /// routes and pinned settings in force stay exactly what they were.
    private func change(to next: [DomainRoute], exceptions nextExceptions: [DomainException]? = nil, verify keys: Set<String>,
                        newRoutes: [DomainRoute] = []) async {
        guard services.proxyActive() else { message = "Routes need the DNS proxy engine to be on. Nothing was changed."; return }
        guard !busy else { return }
        if !reconciled { await reconcile() }
        guard reconciled else { message = "The DNS proxy could not be asked for its current settings. Nothing was changed."; return }
        await changeHoldingEdit(to: next, exceptions: nextExceptions, verify: keys, newRoutes: newRoutes)
        await editEnded()
    }
    private func changeHoldingEdit(to next: [DomainRoute], exceptions nextExceptions: [DomainException]?, verify keys: Set<String>,
                                   newRoutes: [DomainRoute]) async {
        busy = true; defer { busy = false }
        let clock = services.clock()
        let before = self.policy()                                  // what the DNS proxy holds if this change does not apply
        let nextX = inForce(nextExceptions ?? exceptions, at: clock)
        let refused = Self.broad(nextX, services.broadIssues)
        var pinned = verified
        var checkedNow: Set<String> = []
        var failures = await verifyPending(keys, routes: Self.dependents(next, nextX), into: &pinned, required: true, checked: &checkedNow)
        // A new route is verified for its own domain even when its resolver's settings are already verified for other domains.
        for r in newRoutes where failures.isEmpty && !checkedNow.contains(r.domain) {
            guard let key = r.target, let c = pinned[key] else { continue }
            if let why = await verifyOne(r, c) { failures.append(why) }
        }
        if !failures.isEmpty { message = (failures + ["Nothing was changed."]).joined(separator: " "); return }
        let policy = Self.policy(next, exceptions: nextX.filter { refused[$0.id] == nil }, verified: pinned, resolver: services.resolver)
        guard Set(policy.targets.values.map(\.identity)).count <= RoutingPolicy.maxTargets else {
            message = "At most \(RoutingPolicy.maxTargets) resolvers can answer routed domains and exceptions. Nothing was changed."; return
        }
        if let why = RouteValidator.issue(policy) { message = "\(why) Nothing was changed."; return }
        let (previousRoutes, previousPinned, previousX, previousRefused) = (routes, verified, exceptions, refusedExceptions)
        routes = next; verified = pinned; exceptions = nextX; refusedExceptions = refused
        publications += 1
        let why = await services.publish()
        if why != nil || !services.proxyActive() {
            let reason = why ?? Self.notRunning
            switch await settle(why, intended: policy, previous: before) {
            case .applied: break                                    // in force although the reply was lost: kept and saved
            case .unchanged:
                routes = previousRoutes; verified = previousPinned; exceptions = previousX; refusedExceptions = previousRefused
                message = "The DNS proxy did not accept the change: \(reason). Nothing was changed."
                return
            case .unknown:
                routes = previousRoutes; verified = previousPinned; exceptions = previousX; refusedExceptions = previousRefused
                reconciled = false                                  // the next status report applies the saved routes again
                message = "The DNS proxy did not confirm the change (\(reason)) and could not be asked what it holds. The saved routes "
                    + "are shown and are applied again at its next report; make the change again if it is still needed."
                return
            }
        }
        acknowledged = policy; confirmedFor = nil  // exactly what the DNS proxy acknowledged; bound at its next report
        do {
            try store.save(routes, verified: verified, exceptions: exceptions, isCustomProfile: isCustomProfile)
            message = nil
        } catch {
            message = "The DNS proxy uses the change, but it could not be saved on this Mac: \(error.localizedDescription)."
        }
        services.writeLegacyExceptions(DomainException.legacyCopy(exceptions, now: clock.wall))
    }

    /// P4-L01: what a publication that was not acknowledged left in force. A reply can be lost after the DNS proxy committed (the control
    /// channel interrupted or timed out), and a publication is not sent at all when the proxy stopped meanwhile, so the outcome is read
    /// back from the DNS proxy (as Apple advises after an interrupted XPC connection: resynchronise the state), never taken from the reply
    /// alone. `.unchanged` when the proxy itself refused (final: a refusal is given before anything is committed, so nothing is read
    /// back) or holds exactly what it held before; `.unknown` when it cannot be asked or holds something else.
    private enum Settled { case applied, unchanged, unknown }
    private func settle(_ reply: String?, intended: RoutingPolicy, previous: RoutingPolicy) async -> Settled {
        if let reply, Self.refusedBeforeCommit(reply) { return .unchanged }
        guard services.proxyActive(), let held = await services.fetchRouting() else { return .unknown }
        if held == intended { return .applied }
        return held == previous ? .unchanged : .unknown
    }
    /// The replies the DNS proxy gives when it refuses a publication (`ProxyRuntime.applyPolicy`, `applyRuntime` and `commitPolicy`):
    /// every one is given before the commit, so the previous policy is known to stay in force. Anything else (a reply lost or late, a
    /// dropped connection, a publication not sent) leaves the outcome open and is resolved by reading back what the proxy holds.
    static func refusedBeforeCommit(_ reply: String) -> Bool {
        reply == ProxyControl.stalePolicyReply || reply == ProxyControl.fullPolicyRequiredReply || reply == "Invalid settings."
            || reply.hasPrefix("Not applied: ") || reply.hasPrefix("Rejected: ")
    }
    static let notRunning = "the DNS proxy is not running, so the settings were not sent"

    /// Verifies the current settings of each key whose verified settings are missing or differ materially, for every domain routed to
    /// it. A pass pins the new settings; a rename pins at once. Returns one line per failure (the earlier settings stay pinned).
    private func verifyOne(_ r: DomainRoute, _ c: DNSProxyConfiguration) async -> String? {
        switch await services.verify(RouteVerificationRequest(domain: r.domain, network: r.network, resolver: c)) {
        case .failure(let e): return "The DNS proxy could not check \(c.displayName) for \(r.domain): \(e)."
        case .success(let ack) where !ack.verified: return ack.error ?? "\(c.displayName) did not answer for \(r.domain)."
        case .success: return nil
        }
    }

    private func verifyPending(_ keys: Set<String>, routes list: [DomainRoute]? = nil, into pinned: inout [String: DNSProxyConfiguration],
                               required: Bool = false) async -> [String] {
        var ignored: Set<String> = []
        return await verifyPending(keys, routes: list, into: &pinned, required: required, checked: &ignored)
    }

    /// `checked` collects the domains verified here.
    private func verifyPending(_ keys: Set<String>, routes list: [DomainRoute]?, into pinned: inout [String: DNSProxyConfiguration],
                               required: Bool, checked: inout Set<String>) async -> [String] {
        let list = list ?? Self.dependents(routes, exceptions)
        var notes: [String] = []
        for key in keys.sorted() {
            let dependents = list.filter { $0.target == key }
            guard !dependents.isEmpty else { continue }
            guard let current = services.resolver(key) else {
                if required { notes.append("The profile for \(dependents[0].domain) is missing or not an encrypted resolver at fixed addresses.") }
                continue
            }
            if let v = pinned[key], !Self.materiallyDiffers(v, current) { pinned[key] = current; continue }
            var failure: String?
            for r in dependents {
                if let why = await verifyOne(r, current) { failure = why; break }
                checked.insert(r.domain)
            }
            if let failure {
                notes.append(pinned[key] == nil
                             ? "\(failure) Its domains are refused until it can be verified."
                             : "\(failure) Its domains keep using the settings verified earlier.")
            } else {
                pinned[key] = current
            }
        }
        return notes
    }
}

extension RouteEditor.Services {
    /// P4-L01: the publication service for an owner the editor must not keep alive (the app's model, held weakly). `push` returns nil
    /// when the DNS proxy acknowledged the settings, and so does this; only an owner that is gone is a failure of its own. Build 72 wrote
    /// it as `await owner?.push() ?? "The app is closing."`: a chained call that returns an optional adds no further level of
    /// optionality (Swift, Optional Chaining), so the acknowledgement's nil and a missing owner were the same nil, and every
    /// acknowledged publication was reported as refused and undone in the app while the DNS proxy kept it.
    @MainActor public static func publication<Owner: AnyObject>(of owner: Owner, _ push: @escaping @MainActor (Owner) async -> String?)
        -> () async -> String? {
        { @MainActor [weak owner] in
            guard let owner else { return "The app is closing." }
            return await push(owner)
        }
    }
}

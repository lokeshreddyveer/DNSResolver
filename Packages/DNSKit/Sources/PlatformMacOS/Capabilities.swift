import DNSFilterCore
import DNSProxyCore
import Foundation

/// Phase 4 Batch D: what each part of the configuration does with the engine in use, stated honestly.
/// - A row is in force only on the DNS proxy's current word: it carries DNS, a report from the running extension confirms it, and for
///   routes and exceptions that extension confirmed exactly what the app holds (crosswalk X12; `RouteEditor.acknowledgedByProxy`).
/// - What each route and exception does is the routing engine's own decision (`RoutePreview`), so private-network routes, locally
///   served zones, declared private domains, overlaps and missing resolvers are described as the DNS proxy applies them (D6).
/// - Native mode runs none of it (D7), and what macOS does with a VPN's domains there is not something the app can confirm.
public enum CapabilityMatrix {
    public struct Inputs: Sendable, Equatable {
        /// The engine carrying the selected resolver is Native (macOS sends lookups itself).
        public var native: Bool
        /// This build can run the DNS proxy.
        public var proxyAvailable: Bool
        /// The DNS proxy carries DNS now.
        public var proxyCarrying: Bool
        /// The owner turned filtering on.
        public var filteringOn: Bool
        /// The running extension's current report: filtering in force (nil: no current report).
        public var filteringConfirmed: Bool?
        /// The running extension confirmed exactly the routes and exceptions the app holds.
        public var routingConfirmed: Bool
        /// Why the DNS proxy could not apply the routing (its note), if it reported one.
        public var routingProblem: String?
        /// The running extension's current report lists the private domains it keeps private.
        public var privateConfirmed: Bool
        /// How many domains the system declared private (from that report).
        public var declaredCount: Int
        /// The engine's decision for each route and exception part (`RoutePreview.entries`).
        public var preview: [RoutePreview.Entry]
        /// Exceptions refused when they were saved (too broad); they are never applied.
        public var refused: [DomainException]

        public init(native: Bool, proxyAvailable: Bool, proxyCarrying: Bool, filteringOn: Bool, filteringConfirmed: Bool?,
                    routingConfirmed: Bool, routingProblem: String?, privateConfirmed: Bool, declaredCount: Int,
                    preview: [RoutePreview.Entry], refused: [DomainException] = []) {
            self.native = native; self.proxyAvailable = proxyAvailable; self.proxyCarrying = proxyCarrying
            self.filteringOn = filteringOn; self.filteringConfirmed = filteringConfirmed; self.routingConfirmed = routingConfirmed
            self.routingProblem = routingProblem; self.privateConfirmed = privateConfirmed; self.declaredCount = declaredCount
            self.preview = preview; self.refused = refused
        }
    }

    public enum State: Equatable, Sendable {
        /// Applied by the DNS proxy, as the running extension confirmed.
        case inForce
        /// Nothing of this kind is configured.
        case notUsed
        /// Configured, but it has nothing to act on now: a local exception while filtering is off, or every entry has ended.
        case noEffect(String)
        /// Configured; applies once the DNS proxy carries DNS or confirms it.
        case waiting(String)
        /// Cannot apply with the engine or build in use.
        case unavailable(String)
        /// Applied, with names decided by the intended order of precedence, as the note explains: a more specific route or
        /// exception, another entry for the same name, or a private network, local zone or VPN-declared domain. Not a fault.
        case inForceNoted(String)
        /// A fault keeps some configured names from being answered as configured: a resolver is unavailable (its names are
        /// refused), an exception is refused (never applied), or the running extension could not restore the saved routes as saved.
        case limited(String)
    }

    public struct Row: Identifiable, Equatable, Sendable {
        public var id: String
        public var title: String
        /// What is configured ("2 active · 1 ended"), or nil.
        public var configured: String?
        public var state: State
    }

    static let needsProxy = "Needs the DNS proxy. In Native mode macOS sends lookups straight to your resolver."
    static let notInBuild = "The DNS proxy is not available in this build."
    static let startsWithProxy = "Applies when the DNS proxy starts."
    static let notConfirmed = "Not confirmed by the DNS proxy yet."
    static let nativePrivate = "Needs the DNS proxy. In Native mode macOS decides where a VPN’s or network’s own domains go; depending on the VPN and network settings, that can be the VPN’s DNS server."
    static let nothingToOverride = "Filtering is off, so there is nothing for them to override."
    static let allEnded = "Every one has ended, so none applies now. Ended exceptions are cleared at the next change."
    /// P4-A05: refused exceptions are a fault (configured, never applied), named so they can be removed or narrowed.
    static func refusedNote(_ refused: [DomainException]) -> String? {
        guard !refused.isEmpty else { return nil }
        let n = refused.count
        return "\(n == 1 ? "1 exception is" : "\(n) exceptions are") not applied because \(n == 1 ? "it covers" : "they cover") a whole public suffix: \(list(refused.map(\.domain))). Remove or narrow \(n == 1 ? "it" : "them")."
    }

    public static func rows(_ i: Inputs) -> [Row] {
        /// A blocking state for a proxy-only feature, or nil when the running extension can be asked about it.
        func gate() -> State? {
            if i.native { return .unavailable(needsProxy) }
            if !i.proxyAvailable { return .unavailable(notInBuild) }
            if !i.proxyCarrying { return .waiting(startsWithProxy) }
            return nil
        }
        func plural(_ n: Int, _ one: String, _ many: String) -> String { "\(n) \(n == 1 ? one : many)" }

        // Filtering.
        let filtering: State
        if !i.filteringOn { filtering = .notUsed }
        else if let g = gate() { filtering = g }
        else { filtering = i.filteringConfirmed == true ? .inForce : .waiting(notConfirmed) }

        /// A row of routes or exception parts: what is active, and how the engine decides it.
        func routingRow(_ part: RoutePreview.Part, id: String, title: String, one: String, many: String) -> Row {
            let entries = i.preview.filter { $0.part == part }
            let active = entries.filter { $0.decision != .ended }
            let ended = entries.count - active.count
            let refusedHere = part == .route ? [] : i.refused.filter { part == .local ? $0.allowsLocally : $0.routesUpstream }
            let refused = refusedHere.count, refusal = refusedNote(refusedHere)
            var counts: [String] = []
            if !active.isEmpty { counts.append(part == .route ? plural(active.count, one, many) : "\(active.count) active") }
            if ended > 0 { counts.append("\(ended) ended") }
            if refused > 0 { counts.append("\(refused) refused") }
            let configured = counts.isEmpty ? nil : counts.joined(separator: " · ")
            let state: State
            // P4-A05: nothing active is "Not used" only when nothing is configured; refused entries are a fault, ended ones are said.
            if active.isEmpty, let refusal { state = .limited(refusal) }
            else if active.isEmpty { state = ended > 0 ? .noEffect(allEnded) : .notUsed }
            else if part == .local && !i.filteringOn { state = .noEffect(nothingToOverride) }
            else if let g = gate() { state = g }
            // The running extension's own note: it could not put the saved routes in force as saved (a fault, not a wait).
            else if let p = i.routingProblem { state = .limited(p) }
            else if !i.routingConfirmed { state = .waiting(notConfirmed) }
            else if part == .local && i.filteringConfirmed != true { state = .waiting(notConfirmed) }
            else {
                let (found, precedence) = Self.describe(active)
                let faults = [found, refusal].compactMap { $0 }
                if !faults.isEmpty { state = .limited((faults + [precedence].compactMap { $0 }).joined(separator: " ")) }
                else if let precedence { state = .inForceNoted(precedence) }
                else { state = .inForce }
            }
            return Row(id: id, title: title, configured: configured, state: state)
        }

        let privateState: State
        if i.native { privateState = .unavailable(nativePrivate) }
        else if !i.proxyAvailable { privateState = .unavailable(notInBuild) }
        else if !i.proxyCarrying { privateState = .waiting(startsWithProxy) }
        else { privateState = i.privateConfirmed ? .inForce : .waiting(notConfirmed) }

        return [
            Row(id: "filtering", title: "Filtering", configured: i.filteringOn ? "On" : nil, state: filtering),
            routingRow(.local, id: "exceptions.local", title: "Exceptions past your filters", one: "exception", many: "exceptions"),
            routingRow(.route, id: "routes", title: "Routes for domains", one: "route", many: "routes"),
            routingRow(.upstream, id: "exceptions.upstream", title: "Exceptions that use another resolver", one: "exception", many: "exceptions"),
            Row(id: "private", title: "Private networks and VPN domains",
                configured: i.declaredCount > 0 ? plural(i.declaredCount, "declared domain", "declared domains") : nil, state: privateState),
        ]
    }

    /// Why some names of the active entries are not decided by the entry itself, in two parts: faults (a resolver unavailable, so
    /// its names are refused) and the intended order of precedence (a private network or VPN domain, another entry for the same
    /// name, a more specific route or exception). Each is nil when there is nothing to say.
    static func describe(_ active: [RoutePreview.Entry]) -> (faults: String?, precedence: String?) {
        var unavailable: [String] = [], held: [String] = [], other: [String] = [], partly: [String] = [], overridden: [String] = []
        for e in active {
            switch e.decision {
            case .operational, .ended: break
            case .resolverUnavailable: unavailable.append(e.domain)
            case .heldPrivate(let by): held.append(by == e.domain ? e.domain : "\(e.domain) (by \(by))")
            case .answeredByOther(let d): other.append(d.isEmpty || d == e.domain ? e.domain : "\(e.domain) (by \(d))")
            }
            for by in e.partlyHeldBy { partly.append(part(by, of: e.domain)) }
            // Batch F (D-F2): the names another, more specific route or exception decides, worked out from the compiled table.
            for by in e.partlyOverriddenBy { overridden.append(part(by, of: e.domain)) }
        }
        var faults: [String] = [], parts: [String] = []
        if !unavailable.isEmpty {
            faults.append("\(unavailable.count == 1 ? "1 resolver is" : "\(unavailable.count) resolvers are") unavailable, so matching queries are refused: \(list(unavailable)).")
        }
        if !held.isEmpty { parts.append("A private network, local zone or VPN-declared domain decides instead: \(list(held)).") }
        if !other.isEmpty { parts.append("Another route or exception for the same name answers instead for now: \(list(other)).") }
        if !partly.isEmpty { parts.append("Names in private networks within them are kept private: \(list(partly)).") }
        if !overridden.isEmpty { parts.append("Partly overridden by more specific routes or exceptions: \(list(overridden)).") }
        return (faults.isEmpty ? nil : faults.joined(separator: " "), parts.isEmpty ? nil : parts.joined(separator: " "))
    }

    /// A part of `domain`'s names as `RoutePreview` labels it: a name, or `*.name` for only the names below it.
    static func part(_ label: String, of domain: String) -> String {
        if label == domain { return "\(domain) itself" }
        if label == "*." + domain { return "names below \(domain)" }
        if label.hasPrefix("*.") { return "names below \(label.dropFirst(2)) (under \(domain))" }
        return "\(label) (under \(domain))"
    }

    static func list(_ names: [String]) -> String {
        var seen = Set<String>(), unique: [String] = []
        for n in names where seen.insert(n).inserted { unique.append(n) }
        return unique.count <= 3 ? unique.joined(separator: ", ") : unique.prefix(3).joined(separator: ", ") + " and \(unique.count - 3) more"
    }
}

extension CapabilityMatrix {
    /// The preview for the card, worked out again only when what it depends on changes: the routing held, the declared private domains
    /// or which exceptions are active (an exception ending, or the extension's report saying so). A Settings or Overview render then costs
    /// a comparison, not a compile: at 256 routes and 64 exceptions the preview takes milliseconds (Batch D measurement).
    @MainActor public final class PreviewCache {
        struct Key: Equatable { var policy: RoutingPolicy; var declared: [String]; var active: [String] }
        private var key: Key?
        private var value: [RoutePreview.Entry] = []
        public init() {}
        public func entries(_ policy: RoutingPolicy, declaredPrivate: [String], clock: ExceptionClock,
                            terms: ExceptionTermsReport?) -> [RoutePreview.Entry] {
            let active = (policy.exceptions ?? []).filter { RoutePreview.isActive($0, at: clock, terms: terms) }.map(\.id)
            let k = Key(policy: policy, declared: declaredPrivate, active: active)
            if k == key { return value }
            value = RoutePreview.entries(policy, declaredPrivate: declaredPrivate, clock: clock, terms: terms)
            key = k
            return value
        }
    }
}

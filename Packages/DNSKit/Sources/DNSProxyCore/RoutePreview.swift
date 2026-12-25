import DNSFilterCore
import Foundation

/// Phase 4 Batch D: what the routing engine decides for each configured route and exception, for the app's status card. It uses the
/// engine's own compile (`RouteCompiler`) and route order (`RouteResolver`: localhost, private-network routes, locally served zones,
/// declared private domains, then public routes and exceptions), with upstreams that are never created, so the card states what the
/// DNS proxy would do with this policy rather than a second model of it. Nothing is sent and no connection is made.
public enum RoutePreview {
    public enum Part: String, Sendable, Equatable {
        /// A configured route.
        case route
        /// The filter part of a local or combined exception.
        case local
        /// The resolver part of an upstream or combined exception.
        case upstream
    }

    public enum Decision: Sendable, Equatable {
        /// It decides its own names.
        case operational
        /// Its resolver is missing or not verified: matching queries are refused, never sent to another resolver.
        case resolverUnavailable
        /// A private-network route, a locally served zone or a declared private domain decides its names instead.
        case heldPrivate(by: String)
        /// Another route of the same name decides it for now (an exception's route comes before a configured one).
        case answeredByOther(domain: String)
        /// The exception has ended.
        case ended
    }

    public struct Entry: Sendable, Equatable {
        public var domain: String
        public var part: Part
        /// The exception's id (nil for a route).
        public var exceptionID: String?
        public var decision: Decision
        /// Private names within it that decide their own names (a private network, a locally served zone or a declared private
        /// domain), when it still decides the rest.
        public var partlyHeldBy: [String]
        /// Batch F (D-F2): names within it that another, more specific route or exception decides, when it still decides the rest.
        /// `domain` itself means only that name; `*.domain` means every name below it.
        public var partlyOverriddenBy: [String] = []
    }

    /// One entry per route and per exception part. `declaredPrivate`: the domains the system declared private, as the DNS proxy reports
    /// them. `clock`: one reading for every exception's end. `terms`: the running extension's report of the exceptions it has in force,
    /// which decides a timed exception's end wherever it can say (as in the exception list); otherwise the exception's own expiry does.
    ///
    /// Batch F (D-F2): an entry's names are split by everything else the engine knows: every compiled route and exception, locally
    /// served zone and declared private domain within it marks off a part. The engine's own selection (`RouteResolver.select`) is asked
    /// about each part's own name, one name below it, the entry's own name and one name below the entry that nothing else claims, so
    /// every name the entry covers is represented and nothing is concluded from one sample name.
    public static func entries(_ policy: RoutingPolicy, declaredPrivate: [String], clock: ExceptionClock,
                               terms: ExceptionTermsReport? = nil) -> [Entry] {
        func active(_ x: DomainException) -> Bool { isActive(x, at: clock, terms: terms) }
        let all = policy.exceptions ?? []
        // Routed with the exceptions active now, as permanent ones: which are active is decided above, once, by the authoritative end.
        var routed = policy
        routed.exceptions = all.filter(active).map { var x = $0; x.expiry = nil; return x }
        let compiled = RouteCompiler.compile(routed, previous: .empty, make: { _ in NeverSends() }).routes
        // The compiler keeps order: the policy's routes, then the upstream part of each active exception.
        var upstreamIndex: [String: Int] = [:]
        for (i, e) in compiled.entries.enumerated() where e.exception != nil { upstreamIndex[e.exception!.id] = i }
        var declared = PrivateDomainPolicy()
        declared.setDiscovered(declaredPrivate.compactMap(PrivateDomains.normalize))
        let now = ContinuousClock.now

        // Every name that marks off part of another's names: route and exception names, declared private domains and locally served
        // zones (for an exception's local part, only the private ones). Each is linked to its nearest ancestor among them (or among the
        // entries asked about), so an entry's parts are found by walking down that tree, never by comparing every pair of names.
        let zoneNames = PrivateDomains.specialUse + PrivateDomains.reverseZones
        let entryNames = Set(compiled.entries.map(\.route.domain) + all.map(\.domain))
        let allTree = MarkTree(marks: Set(compiled.entries.map(\.route.domain) + declared.discovered + zoneNames), anchors: entryNames)
        let privateTree = MarkTree(marks: Set(compiled.entries.filter { $0.route.network == .privateNetwork }.map(\.route.domain)
                                              + declared.discovered + zoneNames), anchors: entryNames)
        /// A name directly below `d` (an entry's name or a mark) that no route, exception, zone or declared domain names or contains.
        func unclaimed(_ d: String) -> String {
            let near = allTree.children[d] ?? []
            var k = 0
            while true {
                let n = (k == 0 ? "dnsresolver-probe." : "dnsresolver-probe-\(k).") + d
                if !near.contains(where: { PrivateDomains.isUnder($0, n) }) { return n }
                k += 1
            }
        }
        func select(_ name: String) -> RouteResolver.Selection {
            RouteResolver.select(PrivateDomainPolicy.bytes(name), routes: compiled, discovered: declared.index, now: now)
        }
        /// What private decides `name` under `s` (nil: nothing private does).
        func privateHolder(_ s: RouteResolver.Selection, name: String) -> String? {
            switch s {
            case .localhost: return "localhost"
            case .zone(let z): return z
            case .declared: return PrivateDomains.longestMatch(name, in: declared.discovered) ?? name
            case .unroutable: return name
            case .privateEntry(let j): return compiled.entries[j].route.domain
            case .publicEntry, .main: return nil
            }
        }

        /// What decides the names `domain` with `match` covers, part by part: its own name (unless subdomains only), one unclaimed name
        /// below it (unless exact), and for each mark within it (from `tree`), that name and one unclaimed name below it. `own`: whether a
        /// selection is this entry's. Returns whether any part is its own, the first main part's selection, and each part it loses:
        /// `name` for the name itself (and everything below when both go), `*.name` for only the names below it.
        func survey(_ domain: String, _ match: DomainRoute.Match, _ tree: MarkTree,
                    own: (RouteResolver.Selection) -> Bool) -> (any: Bool, first: (RouteResolver.Selection, String)?, lost: [(String, RouteResolver.Selection, String)]) {
            var any = false, first: (RouteResolver.Selection, String)?
            var lost: [(String, RouteResolver.Selection, String)] = []
            if match != .subdomainsOnly {
                let s = select(domain); first = (s, domain)
                if own(s) { any = true } else { lost.append((domain, s, domain)) }
            }
            guard match != .exact else { return (any, first, lost) }
            let u = unclaimed(domain), s = select(u)
            if first == nil { first = (s, u) }
            guard own(s) else { lost.append(("*." + domain, s, u)); return (any, first, lost) }
            any = true
            // Down the tree from the entry: a part whose names below it go elsewhere is not entered, since nothing deeper can come back
            // to this entry (whatever took them is more specific than it, or private). An entry's name that is not a mark is passed through.
            var pending = (tree.children[domain] ?? []).sorted()
            while let c = pending.popLast() {
                guard tree.marks.contains(c) else { pending += (tree.children[c] ?? []); continue }
                let sc = select(c), uc = unclaimed(c), su = select(uc)
                let ownC = own(sc), ownU = own(su)
                if ownC || ownU { any = true }
                if !ownC { lost.append((c, sc, c)) } else if !ownU { lost.append(("*." + c, su, uc)) }
                if ownU { pending += (tree.children[c] ?? []) }
            }
            return (any, first, lost)
        }
        func sorted(_ names: [String]) -> [String] { Array(Set(names)).sorted() }

        /// The decision for a compiled entry (`index`) over the names it covers.
        func decide(_ index: Int) -> (Decision, held: [String], overridden: [String]) {
            let e = compiled.entries[index]
            let r = survey(e.route.domain, e.route.match, allTree) { $0 == .privateEntry(index) || $0 == .publicEntry(index) }
            guard r.any else {
                guard let (s, n) = r.first else { return (.answeredByOther(domain: ""), [], []) }
                if let by = privateHolder(s, name: n) { return (.heldPrivate(by: by), [], []) }
                if case .publicEntry(let j) = s { return (.answeredByOther(domain: compiled.entries[j].route.domain), [], []) }
                return (.answeredByOther(domain: ""), [], [])
            }
            var held: [String] = [], overridden: [String] = []
            for (label, s, n) in r.lost { if privateHolder(s, name: n) != nil { held.append(label) } else { overridden.append(label) } }
            return (e.missingTarget ? .resolverUnavailable : .operational, sorted(held), sorted(overridden))
        }
        /// The local part of an exception: only something private decides any of its names instead (P4-ABC-03).
        func decideLocal(_ x: DomainException) -> (Decision, held: [String]) {
            let r = survey(x.domain, x.match, privateTree) { privateHolder($0, name: "") == nil }
            guard r.any else { return (.heldPrivate(by: r.first.flatMap { privateHolder($0.0, name: $0.1) } ?? x.domain), []) }
            return (.operational, sorted(r.lost.map(\.0)))
        }

        var out: [Entry] = []
        for (i, r) in policy.routes.enumerated() {
            let (decision, held, overridden) = decide(i)
            out.append(Entry(domain: r.domain, part: .route, exceptionID: nil, decision: decision, partlyHeldBy: held, partlyOverriddenBy: overridden))
        }
        for x in all {
            guard active(x) else {
                if x.allowsLocally { out.append(Entry(domain: x.domain, part: .local, exceptionID: x.id, decision: .ended, partlyHeldBy: [])) }
                if x.routesUpstream { out.append(Entry(domain: x.domain, part: .upstream, exceptionID: x.id, decision: .ended, partlyHeldBy: [])) }
                continue
            }
            if x.allowsLocally {
                let (decision, held) = decideLocal(x)
                out.append(Entry(domain: x.domain, part: .local, exceptionID: x.id, decision: decision, partlyHeldBy: held))
            }
            if x.routesUpstream, let i = upstreamIndex[x.id] {
                let (decision, held, overridden) = decide(i)
                out.append(Entry(domain: x.domain, part: .upstream, exceptionID: x.id, decision: decision, partlyHeldBy: held,
                                 partlyOverriddenBy: overridden))
            }
        }
        return out
    }

    /// Whether exception `x` applies at `clock`: the running extension's report decides a timed one's end wherever it can say (as in
    /// the exception list, P4-R05); otherwise its own expiry does. Permanent ones always apply.
    public static func isActive(_ x: DomainException, at clock: ExceptionClock, terms: ExceptionTermsReport?) -> Bool {
        guard x.expiry != nil else { return true }
        if let enforced = terms?.end(of: x.id, at: clock) { return enforced != nil }
        return x.isActive(at: clock)
    }

    /// Names that mark off parts of others, each linked to its nearest ancestor among the marks and the anchors (the names entries are
    /// asked about, which are walked through but never counted as marks themselves). Built once per preview: each name walks up only
    /// until it meets another, and a name has at most 127 labels.
    struct MarkTree {
        let marks: Set<String>
        private(set) var children: [String: [String]] = [:]
        init(marks: Set<String>, anchors: Set<String>) {
            self.marks = marks
            let nodes = marks.union(anchors)
            for n in nodes {
                var rest = Substring(n)
                while let dot = rest.firstIndex(of: ".") {
                    rest = rest[rest.index(after: dot)...]
                    let parent = String(rest)
                    if nodes.contains(parent) { children[parent, default: []].append(n); break }
                }
            }
        }
    }

    /// An upstream for previews: the compiler wraps it lazily and the preview never queries, so it is never even created.
    struct NeverSends: DNSUpstream {
        func query(_ message: Data) async throws -> Data { throw DNSProxyError.closed }
        func close() async {}
    }
}

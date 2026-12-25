import DNSFilterCore
import Foundation

// Phase 6 Batch C: the lookup tool on the Diagnostics screen. One name and one record type, asked through the running DNS proxy's own
// pipeline (filtering, exceptions, routes, rebinding protection, the cache, shared requests, privacy changes, the encrypted transport and
// its deadlines), never through a separate resolver. What happened is observed on the way (`LookupTrace`), not inferred afterwards.
//
// Separate from ordinary traffic:
// - A diagnostic lookup is never counted in the statistics (totals, failure causes, the Traffic numbers) and never recorded as resolver
//   or route health (the failure rate, recovery, a remembered failure). Its ticket carries the trace, and the counters skip such tickets.
// - It uses the cache as any lookup does: an answer already cached is served from it, and a fresh answer the resolver gives is stored,
//   so it can answer an app's identical query later (it is an answer the resolver actually gave, under the same rules).
// - It may join an identical request already in flight (no second upstream exchange), but never starts one that ordinary queries join,
//   so the exchanges ordinary queries depend on are always counted and timed as their own.
// Nothing about a lookup is kept: no history, no log entry, no name in the status report, the activity log or an export.

/// The app's request: one name and one record type. Bounded before anything is decoded or resolved.
public struct DiagnosticLookupRequest: Codable, Sendable, Equatable {
    /// Chosen by the app; echoed in the result and used to cancel.
    public var id: UInt64
    public var name: String
    public var qtype: UInt16
    /// Fresh answer: the cache is neither read nor written, no remembered failure is used, and no exchange already in flight is joined,
    /// for this one lookup. Everything else (filtering, routes, exceptions, rebinding protection, the encrypted transport) is unchanged.
    public var fresh = false
    public init(id: UInt64, name: String, qtype: UInt16, fresh: Bool = false) { self.id = id; self.name = name; self.qtype = qtype; self.fresh = fresh }
    private enum CodingKeys: String, CodingKey { case id, name, qtype, fresh }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UInt64.self, forKey: .id); name = try c.decode(String.self, forKey: .name); qtype = try c.decode(UInt16.self, forKey: .qtype)
        fresh = try c.decodeIfPresent(Bool.self, forKey: .fresh) ?? false
    }

    /// The encoded request (a name of at most `maxNameInput` characters, which may be escaped in JSON) is refused above this.
    public static let maxEncodedBytes = 4096
    /// Characters accepted before conversion: an internationalized name converts to at most 253 bytes of ASCII.
    public static let maxNameInput = 253

    /// The name as it is sent (lowercase ASCII, IDNA for an internationalized name, no trailing dot), or nil when it is not a host name
    /// of at most 253 bytes, or the type is not one the tool offers.
    public func normalizedName() -> [UInt8]? {
        guard DiagnosticRecordTypes.supported.contains(qtype) else { return nil }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= Self.maxNameInput else { return nil }
        return DomainHash.normalize(trimmed)
    }

    /// The request in `data`, with its normalized name, or nil when it is oversized, unreadable or invalid.
    public static func validated(_ data: Data) -> (request: DiagnosticLookupRequest, name: [UInt8])? {
        guard data.count <= maxEncodedBytes, let r = try? JSONDecoder().decode(Self.self, from: data), let n = r.normalizedName() else { return nil }
        return (r, n)
    }

    /// For a PTR lookup typed as an address: the reverse name (in-addr.arpa, or ip6.arpa nibbles). nil when `text` is not an address.
    public static func reverseName(for text: String) -> String? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        var v4 = in_addr(), v6 = in6_addr()
        if t.contains("."), !t.contains(":"), inet_pton(AF_INET, t, &v4) == 1 {
            let b = withUnsafeBytes(of: &v4) { Array($0) }
            return "\(b[3]).\(b[2]).\(b[1]).\(b[0]).in-addr.arpa"
        }
        if t.contains(":"), inet_pton(AF_INET6, t, &v6) == 1 {
            let b = withUnsafeBytes(of: &v6) { Array($0) }
            let hex = Array("0123456789abcdef")
            var nibbles: [String] = []
            for byte in b.reversed() { nibbles.append(String(hex[Int(byte & 0xF)])); nibbles.append(String(hex[Int(byte >> 4)])) }
            return nibbles.joined(separator: ".") + ".ip6.arpa"
        }
        return nil
    }
}

/// The record types the tool offers, in groups for the selector.
public enum DiagnosticRecordTypes {
    public static let groups: [(title: String, types: [UInt16])] = [
        ("Addresses", [1, 28]),
        ("Aliases", [5, 39]),
        ("Mail and text", [15, 16]),
        ("Zone and reverse", [2, 6, 12]),
        ("Services", [33, 65, 64, 257]),
        ("DNSSEC", [43, 48, 46]),
    ]
    public static let supported: Set<UInt16> = Set(groups.flatMap(\.types))
    /// DS, DNSKEY and RRSIG are asked with the DNSSEC OK bit and the AD bit set, so the resolver returns signatures and says whether it
    /// validated them. Every other type is asked exactly as macOS asks (recursion desired, no EDNS), so it shares the cache and in-flight
    /// requests with real traffic and shows what an app would get.
    public static let dnssec: Set<UInt16> = [43, 48, 46]

    public static func name(_ t: UInt16) -> String {
        switch t {
        case 1: "A"; case 2: "NS"; case 5: "CNAME"; case 6: "SOA"; case 12: "PTR"; case 15: "MX"; case 16: "TXT"; case 28: "AAAA"
        case 33: "SRV"; case 39: "DNAME"; case 41: "OPT"; case 43: "DS"; case 46: "RRSIG"; case 47: "NSEC"; case 48: "DNSKEY"
        case 50: "NSEC3"; case 51: "NSEC3PARAM"; case 64: "SVCB"; case 65: "HTTPS"; case 257: "CAA"
        default: "TYPE\(t)"
        }
    }
}

/// What one diagnostic lookup observed. Codable for the control channel; it carries the asked name back to the app only.
public struct DiagnosticLookupResult: Codable, Sendable, Equatable {
    public enum Status: String, Codable, Sendable {
        case completed
        /// Another diagnostic lookup is still running (one at a time).
        case busy
        /// The limit of `DiagnosticLookupGate.perMinute` lookups in a rolling minute was reached; see `retryAfterSeconds`.
        case rateLimited
        /// Not a host name, an unsupported type, or an unreadable request.
        case invalidRequest
        case cancelled
    }
    /// Who decided the reply the lookup received.
    public enum Decision: String, Codable, Sendable {
        /// The resolver's reply was delivered (from the cache or a fresh exchange).
        case resolverAnswer
        /// A local rule blocked the name before anything was sent.
        case blockedByRule
        /// A rule on answers (a blocked alias target or address) blocked the resolver's answer.
        case blockedByAnswerRule
        /// Rebinding protection removed an answer that pointed to a non-public address.
        case blockedByRebindingProtection
        /// A local rewrite rule answered (an address, a response code, or an alias followed locally).
        case rewritten
        /// A built-in guard answered (resolver.arpa discovery, the Firefox canary, Private Relay names when opted in).
        case protocolGuard
        /// A locally served zone (localhost, special-use names, private reverse zones) answered on this Mac.
        case localZone
        /// A domain a VPN or network declared private, with no encrypted resolver for it: refused, nothing sent.
        case privateWithoutResolver
        /// A route whose resolver is missing: refused, nothing sent elsewhere.
        case routeUnavailable
        /// The public answer's alias chain led into a private domain: refused.
        case aliasIntoPrivate
        /// Refused here for another reason (for example an alias rewrite this kind of query cannot use).
        case refusedLocally
        /// No answer: see `failure`.
        case failed
    }
    public enum Source: String, Codable, Sendable { case cache, exchange, sharedExchange, rememberedFailure, local }
    /// `bypassed`: Fresh answer; the cache was neither read nor written.
    public enum CacheUse: String, Codable, Sendable { case off, hit, miss, notCacheable, bypassed }
    public enum ExceptionUse: String, Codable, Sendable { case temporary, permanent }
    /// The class of the resolver's reply (Batch A's `AnswerClass`); `other` for a reply that is not an answer (SERVFAIL, REFUSED…).
    public enum Answer: String, Codable, Sendable { case positive, nodata, nxdomain, providerFiltered, prohibited, suspectedBlocked, other }

    public struct Record: Codable, Sendable, Equatable {
        /// 0 answer, 1 authority.
        public var section: Int
        public var name: String
        public var type: UInt16
        public var ttl: UInt32
        /// Presentation form, at most `RecordText.maxValue` characters (`truncated` says when it was cut).
        public var value: String
        public var truncated = false
        /// The RDATA did not parse as its type: `value` is then the generic form (RFC 3597).
        public var malformed = false
        public init(section: Int, name: String, type: UInt16, ttl: UInt32, value: String, truncated: Bool = false, malformed: Bool = false) {
            self.section = section; self.name = name; self.type = type; self.ttl = ttl; self.value = value; self.truncated = truncated; self.malformed = malformed
        }
    }
    public struct Flags: Codable, Sendable, Equatable {
        /// Authoritative answer.
        public var aa: Bool
        /// Truncated.
        public var tc: Bool
        /// Recursion available.
        public var ra: Bool
        /// Authenticated data: the resolver says it validated the answer with DNSSEC. This app does not validate DNSSEC itself.
        public var ad: Bool
        /// Checking disabled.
        public var cd: Bool
        public init(aa: Bool, tc: Bool, ra: Bool, ad: Bool, cd: Bool) { self.aa = aa; self.tc = tc; self.ra = ra; self.ad = ad; self.cd = cd }
    }

    public var id: UInt64
    public var status: Status
    public var retryAfterSeconds: Int?
    public var name: String?
    public var qtype: UInt16
    public var decision: Decision?
    public var source: Source?
    public var cache: CacheUse?
    /// The resolver's reply class and RCODE (nil when no resolver reply was involved).
    public var answer: Answer?
    public var resolverRcode: Int?
    /// RCODE of the reply the lookup received (the resolver's, or the one made here).
    public var rcode: Int?
    /// Extended DNS Error codes the resolver sent (numeric only; its text is never read). `resolverEDEOther`: codes above 63.
    public var resolverEDE: [UInt16] = []
    public var resolverEDEOther = 0
    /// Extended DNS Error codes on a reply made here (a block, a refusal, a local failure).
    public var localEDE: [UInt16] = []
    public var flags: Flags?
    /// The DNSSEC OK and AD bits were set on the query (DS, DNSKEY, RRSIG).
    public var dnssecRequested = false
    /// Asked with Fresh answer (no cache read or write, no shared or remembered result).
    public var fresh = false
    public var records: [Record] = []
    public var recordsOmitted = 0
    public var route: RouteExplanation.Kind?
    public var routeDomain: String?
    /// The resolver that was asked (or would have been): its display name and protocol, as the Traffic card names it.
    public var resolverName: String?
    public var exception: ExceptionUse?
    /// `FailureCause` text when the lookup failed.
    public var failure: String?
    public var failureIsTransport: Bool?
    /// From the query entering the pipeline to its reply, measured inside the DNS proxy.
    public var micros: UInt64 = 0
    /// The resolver was switched while the lookup was running (the answer came from the one it started with).
    public var resolverChanged = false
    /// The filter, exceptions or routes changed while it was running: `rule` is then left out.
    public var policyChanged = false
    /// The rule tester's account of the name under the policy that decided it (deciding rule, route). nil when the policy changed.
    public var rule: RuleInspection?

    public init(id: UInt64, status: Status, qtype: UInt16) { self.id = id; self.status = status; self.qtype = qtype }

    /// Bounds on what one result carries.
    public static let maxRecords = 50
    public static let maxRecordValue = 1024
}

/// One diagnostic lookup at a time, and at most `perMinute` in any rolling minute, enforced where lookups run (the extension).
/// The minute counts lookups that were started, whatever their outcome, so cancelling and retrying cannot get around it.
public final class DiagnosticLookupGate: @unchecked Sendable {
    public static let perMinute = 10
    public static let window: Duration = .seconds(60)
    public enum Admission: Equatable, Sendable { case admitted, busy, rateLimited(retryAfter: Duration) }

    private let lock = NSLock()
    private let clock: @Sendable () -> ContinuousClock.Instant
    private var active: UInt64?
    private var task: Task<Void, Never>?
    private var cancelRequested = false
    /// Start times within the window, oldest first; never more than `perMinute`.
    private var starts: [ContinuousClock.Instant] = []

    public init(clock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) { self.clock = clock }

    public func admit(id: UInt64) -> Admission {
        lock.lock(); defer { lock.unlock() }
        guard active == nil else { return .busy }
        let now = clock()
        starts.removeAll { now - $0 >= Self.window }
        if starts.count >= Self.perMinute, let first = starts.first { return .rateLimited(retryAfter: first + Self.window - now) }
        starts.append(now)
        active = id; task = nil; cancelRequested = false
        return .admitted
    }
    /// The task running the admitted lookup; cancelled at once if a cancel arrived first.
    public func attach(id: UInt64, task t: Task<Void, Never>) {
        lock.lock()
        guard active == id else { lock.unlock(); return }
        task = t
        let cancel = cancelRequested
        lock.unlock()
        if cancel { t.cancel() }
    }
    /// True when `id` is the running lookup (it is cancelled); false otherwise.
    @discardableResult public func cancel(id: UInt64) -> Bool {
        lock.lock()
        guard active == id else { lock.unlock(); return false }
        cancelRequested = true
        let t = task
        lock.unlock()
        t?.cancel()
        return true
    }
    public func finish(id: UInt64) {
        lock.withLock { if active == id { active = nil; task = nil; cancelRequested = false } }
    }
    public var isRunning: Bool { lock.withLock { active != nil } }
}

/// What the pipeline observed while answering one diagnostic lookup. Written only by that lookup's own task.
final class LookupTrace: @unchecked Sendable {
    /// A lookup made by the Diagnostics tool (not counted, not health, never leads a shared exchange). false for an app's query observed
    /// by query inspection, which is counted and treated exactly like any other.
    let diagnostic: Bool
    /// Fresh answer (diagnostic lookups only).
    let fresh: Bool
    init(diagnostic: Bool = true, fresh: Bool = false) { self.diagnostic = diagnostic; self.fresh = diagnostic && fresh }
    struct State {
        var decision: DiagnosticLookupResult.Decision?
        var source: DiagnosticLookupResult.Source?
        var cache: DiagnosticLookupResult.CacheUse?
        var route: RouteExplanation.Kind?
        var routeDomain: String?
        var resolverName: String?
        var exception: DiagnosticLookupResult.ExceptionUse?
        var failure: String?
        var signals = ResolverSignals()
        var answer: AnswerClass??
        var resolverRcode: Int?
    }
    private let lock = NSLock()
    private var s = State()
    func note(_ f: (inout State) -> Void) { lock.withLock { f(&s) } }
    var state: State { lock.withLock { s } }

    /// Records the route the pipeline chose, as the rule tester names it.
    func noteRoute(_ route: PrivateRoute, mainResolver: String) {
        note {
            switch route {
            case .publicResolver: $0.route = .mainResolver; $0.resolverName = mainResolver.isEmpty ? nil : mainResolver
            case .forward(let f): $0.route = f.privateNetwork ? .privateNetwork : .publicRoute; $0.routeDomain = f.domain; $0.resolverName = f.targetName
            case .local(let zone): $0.route = .localZone; $0.routeDomain = zone; $0.resolverName = nil
            case .privateWithoutForwarder: $0.route = .privateWithoutResolver; $0.resolverName = nil
            case .unavailable(let d, _): $0.route = .unavailable; $0.routeDomain = d; $0.resolverName = nil
            }
        }
    }
    /// A reply the resolver gave (fresh or cached), read before anything here changes it.
    func noteResolverReply(_ signals: ResolverSignals, answer: AnswerClass?, rcode: Int) {
        note { $0.signals = signals; $0.answer = .some(answer); $0.resolverRcode = rcode }
    }
}

public enum DiagnosticLookup {
    /// The query: like macOS's own for ordinary types (RD only, no EDNS, so the cache and in-flight requests are shared with real
    /// traffic); with AD and an OPT record carrying DO for DS, DNSKEY and RRSIG. The pipeline then applies the usual privacy changes.
    public static func query(name: [UInt8], qtype: UInt16, id: UInt16 = UInt16.random(in: 1...UInt16.max)) -> [UInt8] {
        let dnssec = DiagnosticRecordTypes.dnssec.contains(qtype)
        let flags: UInt16 = dnssec ? 0x0120 : 0x0100
        var q: [UInt8] = DNSWire.be16(id) + DNSWire.be16(flags) + [0, 1, 0, 0, 0, 0, 0, dnssec ? 1 : 0]
        q += DNSWire.wireName(name) + DNSWire.be16(qtype) + [0, 1]
        if dnssec { q += [0, 0, 41] + DNSWire.be16(DNSWire.ownPayloadSize) + [0, 0, 0x80, 0, 0, 0] }
        return q
    }

    static func answer(_ a: AnswerClass?) -> DiagnosticLookupResult.Answer {
        switch a {
        case .positive?: .positive; case .nodata?: .nodata; case .nxdomain?: .nxdomain; case .providerFiltered?: .providerFiltered
        case .prohibited?: .prohibited; case .suspectedBlocked?: .suspectedBlocked; case nil: .other
        }
    }

    static func codes(_ s: ResolverSignals) -> [UInt16] { (0..<64).filter { s.edeMask & (1 << UInt64($0)) != 0 }.map(UInt16.init) }

    /// The result for a completed lookup: the trace's observations and the reply the lookup received.
    static func result(id: UInt64, name: [UInt8], qtype: UInt16, reply: Data?, trace t: LookupTrace.State, micros: UInt64) -> DiagnosticLookupResult {
        var out = DiagnosticLookupResult(id: id, status: .completed, qtype: qtype)
        out.name = String(decoding: name, as: UTF8.self)
        out.micros = micros
        out.dnssecRequested = DiagnosticRecordTypes.dnssec.contains(qtype)
        out.source = t.source; out.cache = t.cache; out.exception = t.exception
        out.route = t.route; out.routeDomain = t.routeDomain; out.resolverName = t.resolverName
        out.failure = t.failure
        out.failureIsTransport = t.failure.map(FailureCause.isTransport)
        if let a = t.answer {
            out.answer = answer(a)
            out.resolverRcode = t.resolverRcode
            out.resolverEDE = codes(t.signals); out.resolverEDEOther = Int(t.signals.edeOther)
        }
        out.decision = t.decision ?? (t.failure != nil ? .failed : t.answer != nil ? .resolverAnswer : .refusedLocally)
        guard let reply, let rp = DNSWire.parse([UInt8](reply)) else {
            if out.decision != .failed { out.decision = .failed; out.failure = out.failure ?? FailureCause.invalidReply }
            return out
        }
        let r = [UInt8](reply)
        out.rcode = rp.fullRcode
        out.flags = .init(aa: rp.flags & 0x0400 != 0, tc: rp.truncated, ra: rp.flags & 0x0080 != 0, ad: rp.flags & 0x0020 != 0, cd: rp.flags & 0x0010 != 0)
        if out.decision != .resolverAnswer { out.localEDE = codes(ResolverSignals.of(r, rp)) }
        (out.records, out.recordsOmitted) = RecordText.records(r, rp)
        return out
    }
}

/// Presentation form of records (RFC 1035 §5 style), bounded: at most `maxRecords` records and `maxValue` characters each. Every
/// read stays inside the record's own RDATA; a record that does not parse as its type is shown in the generic form and marked.
enum RecordText {
    static let maxRecords = DiagnosticLookupResult.maxRecords
    static let maxValue = DiagnosticLookupResult.maxRecordValue

    static func records(_ r: [UInt8], _ rp: DNSWire.Parsed) -> ([DiagnosticLookupResult.Record], Int) {
        var out: [DiagnosticLookupResult.Record] = [], omitted = 0
        for rec in rp.records where rec.section <= 1 && rec.type != 41 {
            guard out.count < maxRecords else { omitted += 1; continue }
            let owner = DNSWire.name(r, at: rec.nameOffset).map { display($0.name) } ?? "?"
            let start = rec.rdataOffset, end = start + rec.rdataLength
            var value: String, malformed = false
            if end <= r.count, let v = text(rec.type, r, start, end) { value = v } else { value = generic(r, start, min(end, r.count)); malformed = true }
            var truncated = false
            if value.count > maxValue { value = String(value.prefix(maxValue)); truncated = true }
            out.append(.init(section: rec.section, name: owner, type: rec.type, ttl: rec.ttl, value: value, truncated: truncated, malformed: malformed))
        }
        return (out, omitted)
    }

    /// A name as `DNSWire.name` decodes it, with bytes outside printable ASCII escaped as \DDD; the root is ".".
    static func display(_ n: [UInt8]) -> String {
        guard !n.isEmpty else { return "." }
        var s = ""
        s.reserveCapacity(n.count)
        for c in n { if c > 0x20 && c < 0x7F { s.unicodeScalars.append(UnicodeScalar(c)) } else { s += String(format: "\\%03d", Int(c)) } }
        return s
    }
    /// A name in RDATA that must end exactly at `end` (nil otherwise).
    private static func nameEnding(_ r: [UInt8], _ at: Int, _ end: Int) -> String? {
        guard at < end, let (n, next) = DNSWire.name(r, at: at), next == end else { return nil }
        return display(n) + (n.isEmpty ? "" : ".")
    }
    private static func nameThen(_ r: [UInt8], _ at: Int, _ end: Int) -> (String, Int)? {
        guard at < end, let (n, next) = DNSWire.name(r, at: at), next <= end else { return nil }
        return (display(n) + (n.isEmpty ? "" : "."), next)
    }
    private static func u16(_ r: [UInt8], _ i: Int, _ end: Int) -> Int? { i + 2 <= end ? Int(r[i]) << 8 | Int(r[i + 1]) : nil }
    private static func u32(_ r: [UInt8], _ i: Int, _ end: Int) -> UInt32? { i + 4 <= end ? DNSWire.u32(r, i) : nil }
    private static func quoted(_ b: ArraySlice<UInt8>) -> String {
        var s = "\""
        for c in b {
            switch c {
            case 0x22: s += "\\\""
            case 0x5C: s += "\\\\"
            case 0x20..<0x7F: s.unicodeScalars.append(UnicodeScalar(c))
            default: s += String(format: "\\%03d", Int(c))
            }
            if s.count > maxValue { break }
        }
        return s + "\""
    }
    private static func hex(_ b: ArraySlice<UInt8>) -> String { b.prefix(maxValue / 2).map { String(format: "%02X", Int($0)) }.joined() }
    private static func ipv4(_ b: ArraySlice<UInt8>) -> String { b.map(String.init).joined(separator: ".") }
    private static func ipv6(_ b: ArraySlice<UInt8>) -> String {
        var a = in6_addr()
        withUnsafeMutableBytes(of: &a) { for (i, v) in b.enumerated() { $0[i] = v } }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count)) != nil else { return hex(b) }
        return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
    private static func time(_ v: UInt32) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyyMMddHHmmss"
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(v)))
    }
    static func generic(_ r: [UInt8], _ start: Int, _ end: Int) -> String {
        guard start <= end else { return "\\# 0" }
        return "\\# \(end - start)" + (end > start ? " " + hex(r[start..<end]) : "")
    }

    /// The presentation form of one record's RDATA, or nil when it does not parse exactly as `type`.
    static func text(_ type: UInt16, _ r: [UInt8], _ s: Int, _ e: Int) -> String? {
        let len = e - s
        switch type {
        case 1: return len == 4 ? ipv4(r[s..<e]) : nil
        case 28: return len == 16 ? ipv6(r[s..<e]) : nil
        case 2, 5, 12, 39: return nameEnding(r, s, e)
        case 15:
            guard let pref = u16(r, s, e), let target = nameEnding(r, s + 2, e) else { return nil }
            return "\(pref) \(target)"
        case 16:
            var parts: [String] = [], i = s
            while i < e {
                let n = Int(r[i])
                guard i + 1 + n <= e else { return nil }
                parts.append(quoted(r[(i + 1)..<(i + 1 + n)])); i += 1 + n
                if parts.reduce(0, { $0 + $1.count }) > maxValue { break }
            }
            return parts.isEmpty ? nil : parts.joined(separator: " ")
        case 6:
            guard let (m, a) = nameThen(r, s, e), let (rn, b) = nameThen(r, a, e), b + 20 == e,
                  let serial = u32(r, b, e), let refresh = u32(r, b + 4, e), let retry = u32(r, b + 8, e), let expire = u32(r, b + 12, e),
                  let minimum = u32(r, b + 16, e) else { return nil }
            return "\(m) \(rn) \(serial) \(refresh) \(retry) \(expire) \(minimum)"
        case 33:
            guard let p = u16(r, s, e), let w = u16(r, s + 2, e), let port = u16(r, s + 4, e), let t = nameEnding(r, s + 6, e) else { return nil }
            return "\(p) \(w) \(port) \(t)"
        case 257:
            guard len >= 2 else { return nil }
            let tagLen = Int(r[s + 1])
            guard tagLen > 0, s + 2 + tagLen <= e else { return nil }
            let tag = String(decoding: r[(s + 2)..<(s + 2 + tagLen)], as: UTF8.self)
            guard tag.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) }) else { return nil }
            return "\(r[s]) \(tag) " + quoted(r[(s + 2 + tagLen)..<e])
        case 64, 65: return svcb(r, s, e)
        case 43:
            guard len > 4, let tag = u16(r, s, e) else { return nil }
            return "\(tag) \(r[s + 2]) \(r[s + 3]) " + hex(r[(s + 4)..<e])
        case 48:
            guard len > 4, let flags = u16(r, s, e) else { return nil }
            return "\(flags) \(r[s + 2]) \(r[s + 3]) " + Data(r[(s + 4)..<e]).base64EncodedString() + " (key tag \(keyTag(r[s..<e])))"
        case 46:
            guard len > 18, let covered = u16(r, s, e), let original = u32(r, s + 4, e), let expires = u32(r, s + 8, e),
                  let inception = u32(r, s + 12, e), let tag = u16(r, s + 16, e), let (signer, at) = nameThen(r, s + 18, e), at < e else { return nil }
            return "\(DiagnosticRecordTypes.name(UInt16(covered))) \(r[s + 2]) \(r[s + 3]) \(original) \(time(expires)) \(time(inception)) \(tag) \(signer) "
                + Data(r[at..<e]).base64EncodedString()
        default: return generic(r, s, e)
        }
    }

    /// RFC 4034 Appendix B.
    static func keyTag(_ rdata: ArraySlice<UInt8>) -> Int {
        var ac = 0
        for (i, b) in rdata.enumerated() { ac += i & 1 == 1 ? Int(b) : Int(b) << 8 }
        ac += (ac >> 16) & 0xFFFF
        return ac & 0xFFFF
    }

    /// RFC 9460: priority, target, then parameters in presentation form.
    private static func svcb(_ r: [UInt8], _ s: Int, _ e: Int) -> String? {
        guard let prio = u16(r, s, e), let (target, at) = nameThen(r, s + 2, e) else { return nil }
        var parts = ["\(prio)", target], i = at
        let keys = ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp"]
        func key(_ k: Int) -> String { k < keys.count ? keys[k] : "key\(k)" }
        while i < e {
            guard let k = u16(r, i, e), let n = u16(r, i + 2, e), i + 4 + n <= e else { return nil }
            let v = r[(i + 4)..<(i + 4 + n)]
            switch k {
            case 0:
                guard n % 2 == 0 else { return nil }
                parts.append("mandatory=" + stride(from: v.startIndex, to: v.endIndex, by: 2).map { key(Int(r[$0]) << 8 | Int(r[$0 + 1])) }.joined(separator: ","))
            case 1:
                var ids: [String] = [], j = v.startIndex
                while j < v.endIndex { let m = Int(r[j]); guard j + 1 + m <= v.endIndex else { return nil }; ids.append(String(decoding: r[(j + 1)..<(j + 1 + m)], as: UTF8.self)); j += 1 + m }
                parts.append("alpn=" + ids.joined(separator: ","))
            case 2, 8: guard n == 0 else { return nil }; parts.append(key(k))
            case 3: guard n == 2 else { return nil }; parts.append("port=\(Int(r[v.startIndex]) << 8 | Int(r[v.startIndex + 1]))")
            case 4:
                guard n % 4 == 0, n > 0 else { return nil }
                parts.append("ipv4hint=" + stride(from: v.startIndex, to: v.endIndex, by: 4).map { ipv4(r[$0..<($0 + 4)]) }.joined(separator: ","))
            case 6:
                guard n % 16 == 0, n > 0 else { return nil }
                parts.append("ipv6hint=" + stride(from: v.startIndex, to: v.endIndex, by: 16).map { ipv6(r[$0..<($0 + 16)]) }.joined(separator: ","))
            case 5: parts.append("ech=" + Data(v).base64EncodedString())
            case 7: parts.append("dohpath=" + quoted(v))
            default: parts.append(key(k) + (n > 0 ? "=" + hex(v) : ""))
            }
            i += 4 + n
        }
        return parts.joined(separator: " ")
    }
}

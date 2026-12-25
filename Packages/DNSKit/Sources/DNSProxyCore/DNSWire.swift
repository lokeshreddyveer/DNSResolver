import DNSFilterCore
import Foundation

/// Bounds-checked DNS message reader/writer. Every offset is validated; malformed input yields nil, never a crash.
public enum DNSWire {
    public struct Record: Sendable {
        public var section: Int          // 0 answer, 1 authority, 2 additional
        public var nameOffset = 0
        public var nameLength = 0        // bytes the owner name occupies in the message (1 for the root)
        public var type: UInt16
        public var ttl: UInt32
        public var ttlOffset: Int
        public var rdataOffset: Int
        public var rdataLength: Int
    }

    public struct Parsed: Sendable {
        public var id: UInt16
        public var flags: UInt16
        public var questionCount: Int
        public var qname: [UInt8]       // lowercase, dotted, no trailing dot
        public var qtype: UInt16
        public var qclass: UInt16
        public var questionEnd: Int
        public var records: [Record]
        public var dnssecOK: Bool
        /// EDNS(0) presence and options (RFC 6891): codes in order, and the Client Subnet payload (option 8) when there is one.
        public var ednsPresent = false
        public var ednsOptionCodes: [UInt16] = []
        /// The sender's advertised UDP payload size and the EDNS version (RFC 6891 §6.1.2–3).
        public var ednsPayload = 512
        public var ednsVersion: UInt8 = 0
        public var clientSubnet: [UInt8]?
        public var opcode: Int { Int(flags >> 11) & 0xF }
        public var rcode: Int { Int(flags & 0xF) }
        public var isResponse: Bool { flags & 0x8000 != 0 }
        public var truncated: Bool { flags & 0x0200 != 0 }
        /// RCODE with the EDNS extended bits (RFC 6891 §6.1.3): the high 8 bits live in the OPT record's TTL.
        public var extendedRcode: Int { records.first(where: { $0.type == 41 }).map { Int($0.ttl >> 24) } ?? 0 }
        public var fullRcode: Int { rcode | extendedRcode << 4 }
        public var answerCount: Int { records.reduce(0) { $0 + ($1.section == 0 ? 1 : 0) } }
    }

    static func u16(_ b: [UInt8], _ i: Int) -> Int? { i >= 0 && i + 2 <= b.count ? Int(b[i]) << 8 | Int(b[i + 1]) : nil }
    static func u32(_ b: [UInt8], _ i: Int) -> UInt32? {
        i >= 0 && i + 4 <= b.count ? UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3]) : nil
    }

    /// Decodes a (possibly compressed) name. Pointers must point strictly backwards and are limited to 64 hops.
    public static func name(_ b: [UInt8], at start: Int) -> (name: [UInt8], next: Int)? {
        var out: [UInt8] = []
        var i = start, next = -1, hops = 0
        while true {
            guard i >= 0, i < b.count else { return nil }
            let len = Int(b[i])
            if len == 0 { i += 1; break }
            if len & 0xC0 == 0xC0 {
                guard let p = u16(b, i), hops < 64 else { return nil }
                let target = p & 0x3FFF
                guard target < i else { return nil }
                if next < 0 { next = i + 2 }
                i = target; hops += 1
                continue
            }
            guard len & 0xC0 == 0, i + 1 + len <= b.count, out.count + len + 1 <= 254 else { return nil }   // text form is bounded; escapes only make it longer
            if !out.isEmpty { out.append(0x2E) }
            for k in 0..<len {
                var c = b[i + 1 + k]
                if c >= 0x41 && c <= 0x5A { c += 0x20 }
                // A '.' or '\' inside a label is escaped, so the text form is unambiguous: the one label "a.b" can never equal the
                // two labels "a" and "b" (cache key, filter match and question comparison all use this form).
                if c == 0x2E || c == 0x5C { out.append(0x5C) }
                out.append(c)
            }
            i += 1 + len
        }
        return (out, next >= 0 ? next : i)
    }

    public static func parse(_ b: [UInt8]) -> Parsed? {
        guard b.count >= 12, b.count <= 65535, let id = u16(b, 0), let flags = u16(b, 2),
              let qd = u16(b, 4), let an = u16(b, 6), let ns = u16(b, 8), let ar = u16(b, 10) else { return nil }
        guard qd == 1, an + ns + ar <= 512 else { return nil }
        guard let (qname, qend) = name(b, at: 12), let qt = u16(b, qend), let qc = u16(b, qend + 2) else { return nil }
        var p = Parsed(id: UInt16(id), flags: UInt16(flags), questionCount: qd, qname: qname, qtype: UInt16(qt), qclass: UInt16(qc),
                       questionEnd: qend + 4, records: [], dnssecOK: false)
        var i = p.questionEnd
        for k in 0..<(an + ns + ar) {
            guard let (_, after) = name(b, at: i), let t = u16(b, after), let ttl = u32(b, after + 4), let rl = u16(b, after + 8),
                  after + 10 + rl <= b.count else { return nil }
            let section = k < an ? 0 : (k < an + ns ? 1 : 2)
            if t == 41 {
                p.dnssecOK = ttl & 0x8000 != 0
                p.ednsPresent = true
                p.ednsPayload = max(512, u16(b, after + 2) ?? 512)     // below 512 is treated as 512 (RFC 6891 §6.2.3)
                p.ednsVersion = UInt8((ttl >> 16) & 0xFF)
                var o = after + 10; let end = after + 10 + rl
                while o + 4 <= end, let code = u16(b, o), let len = u16(b, o + 2), o + 4 + len <= end {
                    p.ednsOptionCodes.append(UInt16(code))
                    if code == 8 { p.clientSubnet = Array(b[(o + 4)..<(o + 4 + len)]) }
                    o += 4 + len
                }
                guard o == end else { return nil }          // option bytes that do not form whole options are a malformed OPT record
            }
            p.records.append(.init(section: section, nameOffset: i, nameLength: after - i, type: UInt16(t), ttl: ttl, ttlOffset: after + 4, rdataOffset: after + 10, rdataLength: rl))
            i = after + 10 + rl
        }
        return p
    }

    /// A query is well-formed when it is exactly its sections (nothing after the last record), has at most one OPT record, and that
    /// record is owned by the root name in the additional section (RFC 6891 §6.1.1). Anything else gets FORMERR, not a guess.
    /// B46-02: a SIG(0) transaction signature (RFC 2931 §3) is the last record of the additional section and covers the whole
    /// message, header and ID included, so the message must reach the resolver byte for byte.
    public static func isSIG0Signed(_ p: Parsed) -> Bool { p.records.last.map { $0.type == 24 && $0.section == 2 } ?? false }
    /// The same test on raw bytes, parsing only a message that carries additional records.
    static func isSIG0Signed(_ q: [UInt8]) -> Bool {
        guard q.count >= 12, q[10] != 0 || q[11] != 0, let p = parse(q) else { return false }
        return isSIG0Signed(p)
    }

    public static func queryIsWellFormed(_ q: [UInt8], _ p: Parsed) -> Bool {
        let end = p.records.last.map { $0.rdataOffset + $0.rdataLength } ?? p.questionEnd
        guard end == q.count, p.records.filter({ $0.type == 41 }).count <= 1, p.answerCount == 0 else { return false }
        for o in p.records where o.type == 41 { guard o.section == 2, o.nameLength == 1, q[o.nameOffset] == 0 else { return false } }
        return true
    }

    /// A reply is usable only if it is a complete, untruncated standard-query response that repeats this query's ID and question
    /// exactly, is structurally sound to its last byte, and carries a single OPT record at most. Everything else is a failed exchange.
    public static func validateReply(query p: Parsed, reply r: [UInt8]) -> Parsed? {
        guard let rp = parse(r), rp.isResponse, rp.opcode == p.opcode, rp.id == p.id, rp.qname == p.qname, rp.qtype == p.qtype, rp.qclass == p.qclass,
              !rp.truncated else { return nil }
        let end = rp.records.last.map { $0.rdataOffset + $0.rdataLength } ?? rp.questionEnd
        guard end == r.count, rp.records.filter({ $0.type == 41 }).count <= 1 else { return nil }
        // An OPT pseudo-record (RFC 6891 §6.1.2) is owned by the root name and lives in the additional section only.
        for o in rp.records where o.type == 41 { guard o.section == 2, o.nameLength == 1, r[o.nameOffset] == 0 else { return nil } }
        for rec in rp.records where !rdataIsSound(r, rec) { return nil }
        return rp
    }

    /// The record data of the common types is exactly the shape its type defines (RFC 1035 §3.3-3.4, RFC 3596; Phase 5 Batch D: SRV
    /// RFC 2782, TXT and SPF RFC 1035 §3.3.14, DNAME RFC 6672, SVCB and HTTPS RFC 9460). Other types are opaque. Only structure is
    /// checked: values are never rewritten, and a name its standard says must not be compressed is still accepted when it is.
    static func rdataIsSound(_ b: [UInt8], _ rec: Record) -> Bool {
        let start = rec.rdataOffset, end = rec.rdataOffset + rec.rdataLength
        func nameEnds(at i: Int) -> Int? { name(b, at: i).flatMap { $0.next <= end ? $0.next : nil } }
        switch rec.type {
        case 1: return rec.rdataLength == 4
        case 28: return rec.rdataLength == 16
        case 2, 5, 12, 39: return nameEnds(at: start) == end
        case 15: return rec.rdataLength >= 3 && nameEnds(at: start + 2) == end
        case 6:
            guard let a = nameEnds(at: start), let c = nameEnds(at: a) else { return false }
            return c + 20 == end
        case 33: return rec.rdataLength >= 7 && nameEnds(at: start + 6) == end       // priority, weight, port, target
        case 16, 99:
            // Character strings, each a length byte and that many bytes, filling the data exactly. Empty data is left alone.
            var i = start
            while i < end { i += 1 + Int(b[i]) }
            return i == end
        case 64, 65:
            guard rec.rdataLength >= 3, let t = nameEnds(at: start + 2) else { return false }
            return svcParamsAreSound(b, from: t, to: end)
        default: return true
        }
    }

    /// RFC 9460 §2.2: SvcParams are key, length, value, every value inside the record, with keys strictly increasing. Only this framing
    /// is checked here; what a value means (an address hint, an ALPN list, ECH, any key this app does not know) is left to whoever reads
    /// it: the response stage reads the address hints when rules need them and blocks a record it cannot read (Phase 1), and the app
    /// that asked reads the rest. An AliasMode record (priority 0) is held to the same framing.
    static func svcParamsAreSound(_ b: [UInt8], from start: Int, to end: Int) -> Bool {
        var i = start, previous = -1
        while i < end {
            guard i + 4 <= end, let key = u16(b, i), let len = u16(b, i + 2), i + 4 + len <= end, key > previous else { return false }
            previous = key; i += 4 + len
        }
        return true
    }

    /// What a reply to `query` is, by the one set of rules every caller uses (switch probe, forwarding, diagnostics, live matrix).
    public enum Verdict: Sendable {
        /// A sound answer: NOERROR or NXDOMAIN (RCODE including the EDNS extension bits).
        case answer(Parsed)
        /// A sound reply that says the resolver is not resolving (SERVFAIL, REFUSED, BADVERS, ...): reachable, but not verified.
        case resolverError(rcode: Int, Parsed)
        /// Not a usable reply to this query.
        case invalid
    }
    public static func verify(query p: Parsed, reply r: [UInt8]) -> Verdict {
        guard let rp = validateReply(query: p, reply: r) else { return .invalid }
        return rp.fullRcode == 0 || rp.fullRcode == 3 ? .answer(rp) : .resolverError(rcode: rp.fullRcode, rp)
    }

    /// Largest UDP reply the client accepts: its EDNS buffer size, or 512 bytes without EDNS.
    public static func udpLimit(query b: [UInt8]) -> Int {
        guard let p = parse(b), let opt = p.records.first(where: { $0.type == 41 }), let size = u16(b, opt.ttlOffset - 2) else { return 512 }
        return max(512, size)
    }

    /// The largest DNS message (RFC 1035 §4.2.2: the TCP length field).
    public static let maxMessage = 65_535

    /// The reply cut down to its question with the TC bit set, so the client retries over TCP. Unchanged if it already fits.
    /// P1-A01: a reply that cannot be parsed (one past `maxMessage` included) is never sent as it is: its header and question
    /// are kept when they can be read, else nothing is sent and the client retries.
    public static func fitUDP(_ reply: [UInt8], limit: Int) -> [UInt8] {
        guard reply.count > limit else { return reply }
        let end: Int
        if let p = parse(reply) { end = p.questionEnd }
        else if u16(reply, 4) == 1, let (_, next) = name(reply, at: 12), next + 4 <= reply.count { end = next + 4 }
        else { return [] }
        var out = Array(reply[0..<end])
        out[2] |= 0x02                                  // TC
        for i in 6...11 { out[i] = 0 }                  // no answer, authority or additional records
        return out
    }

    public static func setID(_ b: inout [UInt8], _ id: UInt16) { if b.count >= 2 { b[0] = UInt8(id >> 8); b[1] = UInt8(id & 0xFF) } }

    /// Targets of CNAME records in the answer section.
    public static func cnameTargets(_ b: [UInt8], _ p: Parsed) -> [[UInt8]] {
        p.records.compactMap { r in
            guard r.section == 0, r.type == 5, let (n, next) = name(b, at: r.rdataOffset), next <= r.rdataOffset + r.rdataLength else { return nil }
            return n
        }
    }

    /// How long a response may be cached: the smallest answer TTL, or the SOA-derived negative TTL.
    /// nil means "do not cache".
    public static func cacheTTL(_ b: [UInt8], _ p: Parsed, maxTTL: UInt32 = 3600, negativeCeiling: UInt32 = 900) -> UInt32? {
        guard p.isResponse, !p.truncated else { return nil }
        let rc = p.rcode
        guard rc == 0 || rc == 3, p.extendedRcode == 0 else { return nil }
        let answers = p.records.filter { $0.section == 0 && $0.type != 41 }
        if !answers.isEmpty && rc == 0 {
            // Every record in the message is served back with a decremented TTL, so none may outlive its own: the smallest TTL of
            // the answer, authority and additional sections bounds the entry.
            let m = p.records.filter { $0.type != 41 }.map(\.ttl).min() ?? 0
            return m == 0 ? nil : min(m, maxTTL)
        }
        // Negative response (NXDOMAIN or NODATA): RFC 2308 — min(SOA TTL, SOA MINIMUM).
        if let soa = p.records.first(where: { $0.section == 1 && $0.type == 6 }),
           let (_, a) = name(b, at: soa.rdataOffset), let (_, c) = name(b, at: a), c + 20 <= soa.rdataOffset + soa.rdataLength, let minimum = u32(b, c + 16) {
            // Every record in the message is served back with a decremented TTL, so a negative answer is also bounded by the records
            // in front of it (for example the CNAME that led to the NXDOMAIN).
            let others = p.records.filter { $0.type != 41 }.map(\.ttl).min() ?? soa.ttl
            let t = min(soa.ttl, minimum, others)
            return t == 0 ? nil : min(t, negativeCeiling)
        }
        // RFC 2308 §5: a negative answer without an SOA record carries no negative TTL, so it is not cached.
        return nil
    }

    /// Removes the given EDNS options (client cookie, padding: values that belong to one client's exchange) from the OPT record of
    /// `b`, which must be the last record. nil when the message cannot be rewritten safely, in which case it must not be cached.
    public static func removingEDNSOptions(_ b: [UInt8], _ p: Parsed, codes: Set<UInt16>) -> [UInt8]? {
        guard let opt = p.records.last, opt.type == 41, opt.rdataOffset + opt.rdataLength == b.count else { return b.isEmpty ? nil : (p.ednsPresent ? nil : b) }
        var kept: [UInt8] = []
        var o = opt.rdataOffset; let end = b.count
        while o < end {
            guard o + 4 <= end, let code = u16(b, o), let len = u16(b, o + 2), o + 4 + len <= end else { return nil }
            if !codes.contains(UInt16(code)) { kept += b[o..<(o + 4 + len)] }
            o += 4 + len
        }
        var out = Array(b[0..<opt.rdataOffset]) + kept
        out[opt.rdataOffset - 2] = UInt8(kept.count >> 8); out[opt.rdataOffset - 1] = UInt8(kept.count & 0xFF)
        return out
    }

    /// Batch B: lowers every record TTL above `limit` to `limit` (an answer allowed or routed by a temporary exception is kept no
    /// longer than the exception lasts), leaving OPT untouched. TTLs at or below it are unchanged.
    public static func capTTLs(_ b: inout [UInt8], _ p: Parsed, to limit: UInt32) {
        for r in p.records where r.type != 41 && r.ttl > limit && r.ttlOffset + 4 <= b.count {
            b[r.ttlOffset] = UInt8(limit >> 24); b[r.ttlOffset + 1] = UInt8((limit >> 16) & 0xFF)
            b[r.ttlOffset + 2] = UInt8((limit >> 8) & 0xFF); b[r.ttlOffset + 3] = UInt8(limit & 0xFF)
        }
    }
    /// A message signed as a whole (TSIG, RFC 8945; SIG(0), RFC 2931): its last record, in the additional section. Never modified.
    public static func isTransactionSigned(_ p: Parsed) -> Bool { p.records.last.map { ($0.type == 250 || $0.type == 24) && $0.section == 2 } ?? false }

    /// Lowers every record TTL by `elapsed` seconds (never to zero), leaving OPT untouched.
    public static func decrementTTLs(_ b: inout [UInt8], _ p: Parsed, by elapsed: UInt32) {
        for r in p.records where r.type != 41 {
            let t = r.ttl > elapsed ? r.ttl - elapsed : 1
            b[r.ttlOffset] = UInt8(t >> 24); b[r.ttlOffset + 1] = UInt8((t >> 16) & 0xFF)
            b[r.ttlOffset + 2] = UInt8((t >> 8) & 0xFF); b[r.ttlOffset + 3] = UInt8(t & 0xFF)
        }
    }

    // MARK: Synthetic responses

    /// TTL of answers generated from the owner's filtering policy (blocked, rewritten, guard answers). Short, so a change the owner
    /// makes (an allowlist exception, a rule switched off) reaches clients within seconds even if they cache the answer: the TTL is
    /// also the SOA MINIMUM, which bounds negative caching (RFC 2308 §5). These answers never cost the resolver anything.
    public static let policyTTL: UInt32 = 10
    /// TTL of answers for locally served zones (RFC 6303) and localhost (RFC 6761). Short as well, because a forwarder the owner
    /// configures for one of these zones takes precedence over the local answer.
    public static let localZoneTTL: UInt32 = 60
    /// UDP payload size this proxy advertises in its own OPT record (the DNS Flag Day 2020 value).
    public static let ownPayloadSize: UInt16 = 1232

    /// Everything a locally generated reply carries besides the question (RFC 1035 §4.1, RFC 2308, RFC 6303, RFC 6891, RFC 8914).
    public struct LocalReply: Sendable {
        public var rcode: DNSRcode
        /// The upper 8 bits of a 12-bit RCODE (RFC 6891 §6.1.3): 1 with a header RCODE of 0 is BADVERS (16).
        public var extendedRcode: UInt8 = 0
        public var answers: [Rewrite] = []
        public var ttl: UInt32 = DNSWire.policyTTL
        /// The zone whose SOA is added: in the authority section of a negative answer (NXDOMAIN or NODATA, RFC 2308 §3), or as the
        /// answer to an SOA query at the zone apex. Must be the query name or one of its parent names; nil adds none.
        public var soaZone: String? = nil
        public var soaInAnswer = false
        /// AA: set only for the locally served zones this proxy is authoritative for (RFC 6303 §3), never for filter answers.
        public var authoritative = false
        /// Extended DNS Error (RFC 8914), added only when the query carried an OPT record.
        public var ede: (code: UInt16, text: String)? = nil
        public init(rcode: DNSRcode, extendedRcode: UInt8 = 0, answers: [Rewrite] = [], ttl: UInt32 = DNSWire.policyTTL, soaZone: String? = nil,
                    soaInAnswer: Bool = false, authoritative: Bool = false, ede: (code: UInt16, text: String)? = nil) {
            self.rcode = rcode; self.extendedRcode = extendedRcode; self.answers = answers; self.ttl = ttl; self.soaZone = soaZone
            self.soaInAnswer = soaInAnswer; self.authoritative = authoritative; self.ede = ede
        }
    }

    static func be32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }

    /// The wire form of `zone` as an owner name in a reply to `b`: a compression pointer to where that suffix starts in the question
    /// (the question is never compressed in practice), or the name written out when it cannot be found there.
    static func ownerName(_ b: [UInt8], _ p: Parsed, zone: String) -> [UInt8] {
        let zoneLabels = zone.isEmpty ? 0 : zone.split(separator: ".", omittingEmptySubsequences: false).count
        var starts: [Int] = []
        var i = 12
        while i < p.questionEnd, i < b.count {
            let len = Int(b[i])
            if len == 0 { break }
            guard len & 0xC0 == 0 else { starts = []; break }          // a pointer in the question: write the name out instead
            starts.append(i); i += 1 + len
        }
        if zoneLabels == 0 { return [0] }
        var out: [UInt8] = []
        for l in zone.split(separator: ".") { let u = Array(l.utf8.prefix(63)); out.append(UInt8(u.count)); out += u }
        out.append(0)
        // Only when the question really ends in `zone`: the SOA of an alias target's zone (P1-A06) is not a parent of the question.
        if starts.count >= zoneLabels {
            let at = starts[starts.count - zoneLabels], end = at + out.count
            if at < 0x4000, end <= b.count, b[at..<end].elementsEqual(out, by: { $0 | ($0 >= 0x41 && $0 <= 0x5A ? 0x20 : 0) == $1 }) {
                return [0xC0 | UInt8(at >> 8), UInt8(at & 0xFF)]
            }
        }
        return out
    }

    /// The SOA of an empty locally generated zone (RFC 6303 §3: "@ nobody.invalid. 1 3600 1200 604800 <ttl>"), with the record TTL
    /// equal to MINIMUM so the negative TTL a client derives is exactly `ttl` (RFC 2308 §5).
    static func soaRecord(_ b: [UInt8], _ p: Parsed, zone: String, ttl: UInt32) -> [UInt8] {
        let owner = ownerName(b, p, zone: zone)
        let rname: [UInt8] = [6] + Array("nobody".utf8) + [7] + Array("invalid".utf8) + [0]
        let rdata = owner + rname + be32(1) + be32(3600) + be32(1200) + be32(604_800) + be32(ttl)
        return owner + [0, 6, 0, 1] + be32(ttl) + [UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
    }

    /// A reply built from the query's own question section. QR is set, the opcode, RD and CD are copied (RFC 1035 §4.1.1,
    /// RFC 4035 §3.2.2), AD is always clear because nothing here was validated (RFC 4035 §3.2.3, RFC 6840 §5.8). When the query
    /// carried an OPT record the reply carries this proxy's own (RFC 6891 §6.1.1, §7): version 0, our payload size, DO copied
    /// (RFC 3225), and no option from the query echoed back; only an Extended DNS Error when there is one.
    public static func reply(query b: [UInt8], _ p: Parsed, _ spec: LocalReply) -> [UInt8] {
        var r = Array(b[0..<p.questionEnd])
        r[2] = 0x80 | (b[2] & 0x79) | (spec.authoritative ? 0x04 : 0)         // QR, opcode copied, AA, RD copied; TC clear
        r[3] = 0x80 | (b[3] & 0x10) | (spec.rcode.rawValue & 0x0F)            // RA, CD copied, AD and Z clear
        r[4] = 0; r[5] = 1
        // P1-A01: a DNS message is at most 65,535 bytes (the TCP length field). The answers are measured before they are written,
        // so no larger message is ever built; answers that would not fit make the reply SERVFAIL with an explanation instead of a
        // silently shortened set of records. F3-03: every answer is written, with no count of its own: the size bound keeps the
        // count far below the 16-bit field (each record takes at least 12 bytes).
        let soa = spec.soaZone.map { soaRecord(b, p, zone: $0, ttl: spec.ttl) }
        let optBytes = p.ednsPresent ? 11 + 6 + 80 : 0                         // our OPT with the longest Extended DNS Error
        var size = r.count + (soa?.count ?? 0) + optBytes
        var an: [UInt8] = [], ancount = 0
        for a in spec.answers {
            guard let (type, data) = rdata(a) else { continue }
            size += 12 + data.count
            guard size <= maxMessage else {
                return reply(query: b, p, LocalReply(rcode: .serverFailure, ede: (code: 0, text: "DNS Resolver: the answer from your rules is too large for a DNS message")))
            }
            an += [0xC0, 0x0C, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1] + be32(spec.ttl) + [UInt8(data.count >> 8), UInt8(data.count & 0xFF)] + data
            ancount += 1
        }
        var ns: [UInt8] = [], nscount = 0
        if let soa {
            if spec.soaInAnswer { an += soa; ancount += 1 }
            else if ancount == 0, spec.rcode == .noError || spec.rcode == .nameError { ns = soa; nscount = 1 }
        }
        var ar: [UInt8] = [], arcount = 0
        if p.ednsPresent {
            var rdata: [UInt8] = []
            if let e = spec.ede {
                let extra = Array(e.text.utf8.prefix(80))
                rdata = [0, 15, UInt8((2 + extra.count) >> 8), UInt8((2 + extra.count) & 0xFF), UInt8(e.code >> 8), UInt8(e.code & 0xFF)] + extra
            }
            ar = [0, 0, 41, UInt8(ownPayloadSize >> 8), UInt8(ownPayloadSize & 0xFF), spec.extendedRcode, 0, p.dnssecOK ? 0x80 : 0, 0,
                  UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
            arcount = 1
        }
        r[6] = UInt8(ancount >> 8); r[7] = UInt8(ancount & 0xFF)
        r[8] = UInt8(nscount >> 8); r[9] = UInt8(nscount & 0xFF)
        r[10] = UInt8(arcount >> 8); r[11] = UInt8(arcount & 0xFF)
        return r + an + ns + ar
    }

    /// A reply with only an RCODE and optional address answers (FORMERR, guard answers, tests). It carries an OPT when the query
    /// did, like every reply from this proxy.
    public static func synthesize(query b: [UInt8], _ p: Parsed, rcode: DNSRcode, answers: [Rewrite] = [], ttl: UInt32 = DNSWire.policyTTL) -> [UInt8] {
        reply(query: b, p, LocalReply(rcode: rcode, answers: answers, ttl: ttl))
    }

    /// The reply for a blocked name: NXDOMAIN, REFUSED, or a null address for A/AAAA and NODATA for other types. Negative answers
    /// carry an SOA for the query name so they are cacheable for `policyTTL` only (RFC 2308), and every form carries EDE 17
    /// Filtered (RFC 8914 §4.18: the owner asked for this filtering) when the client sent EDNS.
    public static func blocked(query b: [UInt8], _ p: Parsed, mode: BlockMode) -> [UInt8] {
        let qname = String(decoding: p.qname, as: UTF8.self)
        let ede = (code: UInt16(17), text: "DNS Resolver: blocked by your filter")
        switch mode {
        case .nxdomain: return reply(query: b, p, LocalReply(rcode: .nameError, soaZone: qname, ede: ede))
        case .refused: return reply(query: b, p, LocalReply(rcode: .refused, ede: ede))
        case .nullAddress:
            switch p.qtype {
            case 1: return reply(query: b, p, LocalReply(rcode: .noError, answers: [.a([0, 0, 0, 0])], ede: ede))
            case 28: return reply(query: b, p, LocalReply(rcode: .noError, answers: [.aaaa([UInt8](repeating: 0, count: 16))], ede: ede))
            default: return reply(query: b, p, LocalReply(rcode: .noError, soaZone: qname, ede: ede))
            }
        }
    }

    /// EDE 4 Forged Answer (RFC 8914 §4.5): the answer was made here by policy, not by the resolver. Carried by every rewrite.
    public static let forgedAnswer = (code: UInt16(4), text: "DNS Resolver: answer from your rule")

    /// A user rule's answer ($dnsrewrite, a hosts line or a mapping): its RCODE, or its records (addresses, CNAME, PTR, MX, TXT, SRV).
    /// Negative forms carry an SOA for the name. AD is never set (`reply`), and EDE 4 marks the answer as made here.
    public static func rewritten(query b: [UInt8], _ p: Parsed, _ list: [Rewrite]) -> [UInt8] {
        let qname = String(decoding: p.qname, as: UTF8.self)
        if let rc = list.compactMap({ r -> DNSRcode? in if case .rcode(let c) = r { c } else { nil } }).first {
            return reply(query: b, p, LocalReply(rcode: rc, soaZone: qname, ede: forgedAnswer))
        }
        let records = list.filter { $0.recordType != nil }
        return reply(query: b, p, LocalReply(rcode: .noError, answers: records, soaZone: qname, ede: forgedAnswer))
    }

    /// BADVERS (RFC 6891 §6.1.3): the query asked for an EDNS version this proxy does not implement. Header RCODE 0, extended
    /// RCODE 1 (16 in all), and our OPT says version 0.
    public static func badVersion(query b: [UInt8], _ p: Parsed) -> [UInt8] {
        reply(query: b, p, LocalReply(rcode: .noError, extendedRcode: 1))
    }

    public static func servfail(query b: [UInt8]) -> [UInt8]? {
        guard let p = parse(b) else { return nil }
        return reply(query: b, p, LocalReply(rcode: .serverFailure))
    }

    /// A locally generated SERVFAIL that says so (RFC 8914 Extended DNS Error), when the client sent EDNS (RFC 6891: an OPT is
    /// only returned to a client that sent one). A SERVFAIL the resolver itself produced carries no such option from this proxy,
    /// so `dig` shows the difference. `infoCode` 23 is "Network Error", 14 "Not Ready", 13 "Cached Error", 0 "Other".
    public static func servfail(query b: [UInt8], infoCode: UInt16, text: String) -> [UInt8]? {
        guard let p = parse(b) else { return nil }
        return reply(query: b, p, LocalReply(rcode: .serverFailure, ede: (infoCode, text)))
    }

    /// REFUSED for a local policy reason (RFC 1035 §4.1.1), with EDE 18 Prohibited ("local policy", RFC 8914 §4.19) and the
    /// reason, for example a private domain that has no encrypted resolver configured. Explicit, so it is never mistaken for a
    /// name that does not exist.
    public static func refused(query b: [UInt8], infoCode: UInt16 = 18, text: String) -> [UInt8]? {
        guard let p = parse(b) else { return nil }
        return reply(query: b, p, LocalReply(rcode: .refused, ede: (infoCode, text)))
    }
}

import DNSFilterCore
import Foundation

/// Response-stage reading (alias targets and addresses in an answer) and the records of synthesized answers (Phase 1).
/// Every read is bounded by the record's own RDATA; anything that does not parse exactly is reported as malformed, never guessed.
extension DNSWire {
    // MARK: Synthesized records

    static func be16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }

    /// Wire form of a canonical name (dotted, no escapes); the empty name is the root.
    static func wireName(_ n: [UInt8]) -> [UInt8] {
        guard !n.isEmpty else { return [0] }
        var out: [UInt8] = []
        for label in n.split(separator: 0x2E, omittingEmptySubsequences: false) { out.append(UInt8(label.count)); out += label }
        return out + [0]
    }

    /// Wire form of a name as `name(_:at:)` prints it (dotted, with `\\.` and `\\\\` escapes inside labels). nil if malformed.
    static func wireName(text n: [UInt8]) -> [UInt8]? {
        guard !n.isEmpty else { return [0] }
        var out: [UInt8] = [], label: [UInt8] = []
        var i = 0
        func flush() -> Bool { guard !label.isEmpty, label.count <= 63 else { return false }; out.append(UInt8(label.count)); out += label; label = []; return true }
        while i < n.count {
            let c = n[i]
            if c == 0x5C, i + 1 < n.count { label.append(n[i + 1]); i += 2; continue }
            if c == 0x2E { guard flush() else { return nil }; i += 1; continue }
            label.append(c); i += 1
        }
        guard flush(), out.count + 1 <= 255 else { return nil }
        return out + [0]
    }

    /// The type and RDATA of a rewrite record (nil for an rcode).
    static func rdata(_ r: Rewrite) -> (UInt16, [UInt8])? {
        switch r {
        case .a(let x): return (1, x)
        case .aaaa(let x): return (28, x)
        case .rcode: return nil
        case .cname(let t): return (5, wireName(t))
        case .ptr(let t): return (12, wireName(t))
        case .mx(let p, let x): return (15, be16(p) + wireName(x))
        case .txt(let parts): return (16, parts.flatMap { [UInt8($0.count)] + $0 })
        case .srv(let p, let w, let port, let t): return (33, be16(p) + be16(w) + be16(port) + wireName(t))
        }
    }

    // MARK: Reading answers

    /// Names an answer points to: CNAME targets, DNAME targets (RFC 6672) and SVCB/HTTPS TargetNames other than "." (RFC 9460
    /// AliasMode and ServiceMode), all from the answer section. `malformed` is true when one of those records does not parse.
    public static func aliasTargets(_ b: [UInt8], _ p: Parsed) -> (targets: [[UInt8]], malformed: Bool) {
        var out: [[UInt8]] = [], bad = false
        for r in p.records where r.section == 0 {
            let end = r.rdataOffset + r.rdataLength
            switch r.type {
            case 5, 39:
                guard let (n, next) = name(b, at: r.rdataOffset), next == end else { bad = true; continue }
                if !n.isEmpty { out.append(n) }
            case 64, 65:
                guard let svcb = parseSVCB(b, r) else { bad = true; continue }
                if !svcb.target.isEmpty { out.append(svcb.target) }
            default: continue
            }
        }
        return (out, bad)
    }

    /// The alias names of the answer section read on their own (CNAME and DNAME targets, SVCB/HTTPS TargetNames), for an answer whose
    /// alias records did not parse as a whole (`aliasTargets` malformed): an SVCB record with a bad SvcParam still names its target.
    /// nil when a name itself cannot be read, so where the alias leads is unknown. Only on that rare path, never per ordinary answer.
    static func aliasNamesAlone(_ b: [UInt8], _ p: Parsed) -> [[UInt8]]? {
        var out: [[UInt8]] = []
        for r in p.records where r.section == 0 {
            let end = r.rdataOffset + r.rdataLength
            let at: Int
            switch r.type {
            case 5, 39: at = r.rdataOffset
            case 64, 65: at = r.rdataOffset + 2
            default: continue
            }
            guard at < end, let (n, next) = name(b, at: at), next <= end, r.type >= 64 || next == end else { return nil }
            if !n.isEmpty { out.append(n) }
        }
        return out
    }

    /// RFC 6672 §2.2: for each DNAME in the answer, every name of `names` below its owner, with the owner replaced by the target
    /// (the name the DNAME makes the query continue at). P1-A02: the private-routing check needs that name, not only the target.
    public static func dnameSubstitutions(_ b: [UInt8], _ p: Parsed, names: [[UInt8]]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        for r in p.records where r.section == 0 && r.type == 39 {
            guard let (owner, _) = name(b, at: r.nameOffset), let (target, _) = name(b, at: r.rdataOffset), !owner.isEmpty, !target.isEmpty else { continue }
            for n in names where n.count > owner.count + 1 && n[n.count - owner.count - 1] == 0x2E && n.suffix(owner.count).elementsEqual(owner) {
                let substituted = Array(n.prefix(n.count - owner.count)) + target
                if substituted.count <= 253 { out.append(substituted) }
            }
        }
        return out
    }

    /// Every address in the answer: A and AAAA records in any section, and `ipv4hint` / `ipv6hint` values of SVCB/HTTPS records.
    /// `malformed` is true when an SVCB/HTTPS record (which may hide hints) does not parse.
    public static func answerAddresses(_ b: [UInt8], _ p: Parsed) -> (addresses: [[UInt8]], malformed: Bool) {
        var out: [[UInt8]] = [], bad = false
        for r in p.records {
            switch r.type {
            case 1 where r.rdataLength == 4, 28 where r.rdataLength == 16:
                out.append(Array(b[r.rdataOffset..<(r.rdataOffset + r.rdataLength)]))
            case 1, 28: bad = true
            case 64, 65:
                guard let svcb = parseSVCB(b, r) else { bad = true; continue }
                out += svcb.hints
            default: continue
            }
        }
        return (out, bad)
    }

    /// RFC 9460 §2.2: SvcPriority, TargetName, then SvcParams in strictly increasing key order, each exactly its length. Only the
    /// target and the address hints are kept.
    static func parseSVCB(_ b: [UInt8], _ r: Record) -> (priority: Int, target: [UInt8], hints: [[UInt8]])? {
        let start = r.rdataOffset, end = r.rdataOffset + r.rdataLength
        guard r.rdataLength >= 3, end <= b.count, let prio = u16(b, start), let (target, after) = name(b, at: start + 2), after <= end else { return nil }
        var hints: [[UInt8]] = []
        var i = after, lastKey = -1
        while i < end {
            guard i + 4 <= end, let key = u16(b, i), let len = u16(b, i + 2), i + 4 + len <= end, key > lastKey else { return nil }
            let v = i + 4
            if key == 4 || key == 6 {
                let size = key == 4 ? 4 : 16
                guard len > 0, len % size == 0 else { return nil }
                for k in stride(from: v, to: v + len, by: size) { hints.append(Array(b[k..<(k + size)])) }
            }
            lastKey = key; i = v + len
        }
        return (prio, target, hints)
    }

    // MARK: Alias answers (CNAME rewrites)

    /// P1-A04: the query for an alias target, asking what the client asked: `name` (canonical) and `qtype` in class IN, with the
    /// client's RD and CD bits, and an OPT record only when the client sent one (its DO bit and Client Subnet copied; cookie,
    /// keepalive and padding belong to the client's own connection and are not). Only an ordinary query (`aliasEligible`) gets here.
    static func query(name: [UInt8], qtype: UInt16, like p: Parsed, id: UInt16 = UInt16.random(in: 0...UInt16.max)) -> [UInt8] {
        let flags = p.flags & 0x0110                                           // RD (0x0100) and CD (0x0010)
        var q: [UInt8] = be16(id) + be16(flags) + [0, 1, 0, 0, 0, 0, 0, p.ednsPresent ? 1 : 0]
        q += wireName(name) + be16(qtype) + [0, 1]
        if p.ednsPresent {
            let ecs = p.clientSubnet.map { be16(8) + be16(UInt16($0.count)) + $0 } ?? []
            q += [0, 0, 41] + be16(ownPayloadSize) + [0, 0, p.dnssecOK ? 0x80 : 0, 0] + be16(UInt16(ecs.count)) + ecs
        }
        return q
    }

    /// The answer-section records of `r`, each written out with every name uncompressed (so they can be placed in another message).
    /// RRSIG records are left out: the alias in front of them is not signed, so they could never validate. nil if a name is malformed.
    static func answerRecords(_ r: [UInt8], _ p: Parsed) -> [[UInt8]]? {
        var out: [[UInt8]] = []
        for rec in p.records where rec.section == 0 && rec.type != 46 && rec.type != 41 {
            guard let (owner, _) = name(r, at: rec.nameOffset), let ownerWire = wireName(text: owner) else { return nil }
            let start = rec.rdataOffset, end = start + rec.rdataLength
            var data: [UInt8]
            func one(_ at: Int) -> (wire: [UInt8], next: Int)? {
                guard let (n, next) = name(r, at: at), next <= end, let w = wireName(text: n) else { return nil }
                return (w, next)
            }
            switch rec.type {
            case 2, 5, 12, 39:
                guard let (w, next) = one(start), next == end else { return nil }
                data = w
            case 15:
                guard rec.rdataLength >= 3, let (w, next) = one(start + 2), next == end else { return nil }
                data = Array(r[start..<(start + 2)]) + w
            case 6:
                guard let (m, a) = one(start), let (rn, c) = one(a), c + 20 == end else { return nil }
                data = m + rn + Array(r[c..<end])
            case 33:
                // Phase 5 Batch D: SRV and SVCB/HTTPS targets must not be compressed (RFC 2782, RFC 9460 §2.2), but the shape check
                // accepts one that is; it is written out in full here so it never points into the wrong message.
                guard rec.rdataLength >= 7, let (w, next) = one(start + 6), next == end else { return nil }
                data = Array(r[start..<(start + 6)]) + w
            case 64, 65:
                guard rec.rdataLength >= 3, let (w, next) = one(start + 2) else { return nil }
                data = Array(r[start..<(start + 2)]) + w + Array(r[next..<end])
            default:
                data = Array(r[start..<end])          // RFC 3597 §4: other types never carry compressed names
            }
            guard data.count <= 65535 else { return nil }
            out.append(ownerWire + be16(rec.type) + [0, 1] + be32(rec.ttl) + be16(UInt16(data.count)) + data)
        }
        return out
    }

    /// The reply to `b` for a name rewritten to an alias: the CNAME chain (`chain[0]` is the target of the query name, each next one
    /// the target of the previous), then `records` (already wire-encoded, owned by the last target), with `rcode`. EDE 4 marks it as
    /// made here; AD is never set. nil when it would not fit in a DNS message.
    /// `soaZone` adds that zone's SOA (with `soaTTL`) to the authority section of a negative answer (RFC 2308 §2.1, §2.2).
    public static func aliasReply(query b: [UInt8], _ p: Parsed, chain: [[UInt8]], records: [[UInt8]], rcode: DNSRcode,
                                  soaZone: String? = nil, soaTTL: UInt32 = policyTTL) -> [UInt8]? {
        let base = reply(query: b, p, LocalReply(rcode: rcode, ttl: soaTTL, soaZone: records.isEmpty ? soaZone : nil, ede: forgedAnswer))
        var an: [UInt8] = []
        for (i, target) in chain.enumerated() {
            let owner = i == 0 ? [0xC0, 0x0C] : wireName(chain[i - 1])
            let data = wireName(target)
            an += owner + [0, 5, 0, 1] + be32(policyTTL) + be16(UInt16(data.count)) + data
        }
        for r in records { an += r }
        let count = chain.count + records.count
        var out = Array(base[0..<p.questionEnd]) + an + Array(base[p.questionEnd...])
        guard out.count <= 65535, count <= 65535 else { return nil }
        out[6] = UInt8(count >> 8); out[7] = UInt8(count & 0xFF)
        return out
    }
}

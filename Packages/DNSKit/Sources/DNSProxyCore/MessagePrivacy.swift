import Foundation

/// Phase 5 Batch D: what a query keeps when it leaves this Mac, and what a reply keeps when it reaches the asking app.
///
/// Two layers, each with one job:
/// - `MessagePrivacy` works on the client's query in the pipeline, before the cache, the coalescer and every route. It removes values
///   that describe one client or one local connection: a Client Subnet carrying an address (RFC 7871), a DNS cookie (RFC 7873,
///   RFC 9018), TCP keepalive (RFC 7828) and the client's own padding (RFC 7830). The cache and coalescer then see the query the
///   resolver will see, so these values neither leave the Mac nor split cache entries or shared exchanges.
/// - `QueryPadding` works in each encrypted transport (DoH, DoH3, DoT, DoQ), just before the message is written, and pads it to a
///   multiple of 128 bytes (RFC 8467 §4.1, the block-length strategy; RFC 9250 §5.4 requires padding on DoQ). An OPT record it adds to
///   a query without EDNS also carries the zero-prefix Client Subnet request (Build 78), and is removed again from the reply. ODoH
///   keeps its own padding and framing.
///
/// Neither layer touches a message signed as a whole (TSIG, SIG(0)) or one with records other than its own OPT: those are sent
/// unchanged and unpadded, and never retried in another form. Neither is a retry or a fallback: a query that cannot be modified
/// goes out once, as it is.
///
/// Padding makes the size of a query say less about the name; it does not hide which resolver is used, when, or how often.
public enum MessagePrivacy {
    /// Options that belong to the client's exchange with this proxy, not to the question: never forwarded, never relayed back.
    static let connectionOptions: Set<UInt16> = [10, 11, 12]
    /// The same, with a Client Subnet: removed from a reply to a query that was sent without one.
    static let connectionOptionsAndSubnet: Set<UInt16> = [8, 10, 11, 12]

    /// RFC 7871 §7.1.2: a Client Subnet with SOURCE PREFIX-LENGTH 0 asks the resolver not to add the client's address. Only that
    /// exact form (family 1 or 2, both prefixes 0, no address bytes) is kept; anything else in option 8 carries or may carry an address.
    static func isZeroPrefixRequest(_ ecs: [UInt8]) -> Bool {
        ecs.count == 4 && ecs[0] == 0 && (ecs[1] == 1 || ecs[1] == 2) && ecs[2] == 0 && ecs[3] == 0
    }

    /// The zero-prefix request this proxy adds to an ordinary EDNS query without one (family 1, prefixes 0), in place of a removed
    /// Client Subnet or where there was none (`DNSFilterPipeline.addsZeroPrefixSubnet`; chosen from the Batch G evidence, crosswalk §23).
    static let zeroPrefixRequest: [UInt8] = [0, 1, 0, 0]

    /// Whether a reply's Client Subnet answers the one that was sent, so the reply may be shared under that subnet's cache key.
    /// - To a zero-prefix request: only an echo that says no subnet was used (SOURCE and SCOPE PREFIX-LENGTH 0, no address), of either
    ///   family: OpenDNS answers the IPv4 request with the IPv6 family (measured, Build 76). A non-zero SCOPE would mean an answer
    ///   tailored to some subnet: not shared.
    /// - Otherwise (RFC 7871 §7.3): the same FAMILY, SOURCE PREFIX-LENGTH and ADDRESS (SCOPE is the resolver's to set).
    /// Anything else was tailored to a subnet this proxy did not send.
    static func subnetEchoMatches(_ echo: [UInt8]?, sent: [UInt8]?) -> Bool {
        guard let echo, let sent, echo.count >= 4, sent.count >= 4 else { return false }
        if isZeroPrefixRequest(sent) { return isZeroPrefixRequest(echo) }
        guard echo.count == sent.count else { return false }
        return echo[0] == sent[0] && echo[1] == sent[1] && echo[2] == sent[2] && echo[4...].elementsEqual(sent[4...])
    }

    /// Only an ordinary query is rewritten: a standard query whose one extra record is its own OPT (no TSIG, SIG(0), TKEY or any other
    /// record), owned by the root, EDNS version 0, ending exactly at the end of that OPT.
    static func isRewritable(_ p: DNSWire.Parsed, count: Int) -> Bool {
        guard p.opcode == 0, !p.isResponse, !(249...252).contains(p.qtype), p.ednsVersion == 0 else { return false }
        if p.records.isEmpty { return p.questionEnd == count }
        guard p.records.count == 1, let o = p.records.first, o.type == 41, o.section == 2, o.nameLength == 1 else { return false }   // root owner
        return o.rdataOffset + o.rdataLength == count
    }

    /// The query as the resolver should receive it, with its parsed form, or the client's own when nothing needs to change.
    /// `addZeroPrefix` puts the RFC 7871 zero-prefix request in an EDNS query that has none: in place of a removed Client Subnet, or
    /// added when there was no Client Subnet at all. A query without EDNS gets no OPT record for it; a signed or unusual one is not
    /// touched (`isRewritable`).
    /// The parsed form is updated in place, not parsed again: only the OPT record's options and length change.
    static func upstreamQuery(_ q: [UInt8], _ p: DNSWire.Parsed, addZeroPrefix: Bool = false) -> ([UInt8], DNSWire.Parsed) {
        guard p.ednsPresent, isRewritable(p, count: q.count), let opt = p.records.first else { return (q, p) }
        let subnet = p.clientSubnet
        let keepsSubnet = subnet.map(isZeroPrefixRequest) ?? false
        let adds = addZeroPrefix && !keepsSubnet
        var dirty = adds || (subnet != nil && !keepsSubnet)
        if !dirty { for c in p.ednsOptionCodes where connectionOptions.contains(c) { dirty = true; break } }
        guard dirty else { return (q, p) }
        var out = Array(q[0..<opt.rdataOffset])
        out.reserveCapacity(q.count + (adds ? 8 : 0))
        var codes: [UInt16] = []
        var i = opt.rdataOffset; let end = opt.rdataOffset + opt.rdataLength
        while i + 4 <= end, let code = DNSWire.u16(q, i), let len = DNSWire.u16(q, i + 2), i + 4 + len <= end {
            let c = UInt16(code)
            if !(connectionOptions.contains(c) || (c == 8 && !keepsSubnet)) { out += q[i..<(i + 4 + len)]; codes.append(c) }
            i += 4 + len
        }
        if adds { out += DNSWire.be16(8) + DNSWire.be16(4) + zeroPrefixRequest; codes.append(8) }
        let rdlen = out.count - opt.rdataOffset
        out[opt.rdataOffset - 2] = UInt8(rdlen >> 8); out[opt.rdataOffset - 1] = UInt8(rdlen & 0xFF)
        var sp = p
        sp.ednsOptionCodes = codes
        sp.clientSubnet = keepsSubnet ? subnet : (adds ? zeroPrefixRequest : nil)
        sp.records[0].rdataLength = rdlen
        return (out, sp)
    }

    /// The reply as the asking app should receive it: options about the proxy's own exchange with the resolver (a server cookie,
    /// keepalive, padding) are removed, and so is a Client Subnet unless the app itself sent the one that went upstream (RFC 7871
    /// §7.2.2: no ECS in a reply to a query without one; a zero-prefix request this proxy added is its own, not the app's).
    /// `upstream` is the query as sent, `client` the app's own. A reply to a query that was not rewritable, a signed reply, or one
    /// whose OPT record is not last is returned unchanged.
    static func clientReply(_ r: [UInt8], _ rp: DNSWire.Parsed, upstream sp: DNSWire.Parsed, client cp: DNSWire.Parsed, count: Int) -> ([UInt8], DNSWire.Parsed) {
        guard rp.ednsPresent, isRewritable(sp, count: count), !DNSWire.isTransactionSigned(rp) else { return (r, rp) }
        let relaysSubnet = sp.clientSubnet != nil && cp.clientSubnet == sp.clientSubnet
        let codes = relaysSubnet ? connectionOptions : connectionOptionsAndSubnet              // no set is built per reply
        var found = false
        for c in rp.ednsOptionCodes where codes.contains(c) { found = true; break }
        guard found, let opt = rp.records.last, opt.type == 41,
              let out = DNSWire.removingEDNSOptions(r, rp, codes: codes) else { return (r, rp) }
        var np = rp
        np.ednsOptionCodes.removeAll(where: codes.contains)
        if codes.contains(8) { np.clientSubnet = nil }
        np.records[np.records.count - 1].rdataLength = out.count - opt.rdataOffset
        return (out, np)
    }

    /// RFC 7873 §5.2.3: BADCOOKIE (extended RCODE 23) answers a query that carried a cookie. To a query sent without one it is not a
    /// usable reply: a failed exchange, never cached and never retried with a cookie.
    static func isUnsolicitedBadCookie(_ rp: DNSWire.Parsed, query sp: DNSWire.Parsed) -> Bool {
        rp.fullRcode == 23 && !sp.ednsOptionCodes.contains(10)
    }
}

/// EDNS(0) padding for the encrypted transports (RFC 7830; RFC 8467 §4.1, block-length padding of queries to 128 bytes; RFC 9250 §5.4).
enum QueryPadding {
    static let block = 128
    /// The UDP payload size advertised in an OPT record added to a query that had none: the 512 bytes such a client accepts
    /// (RFC 1035 §4.2.1), so the request is not widened. Over these stream transports the reply length is not limited by it.
    static let addedPayload: UInt16 = 512

    struct Plan: Sendable, Equatable {
        /// The query was padded (false: sent exactly as given).
        var padded = false
        /// The OPT record was added here: the reply's OPT, if any, is removed before it is returned.
        var addedOPT = false
        static let unchanged = Plan()
    }

    /// The zero-prefix Client Subnet option (code 8, length 4, family 1, prefixes 0) written into an OPT record added here.
    static let addedSubnetOption: [UInt8] = [0, 8, 0, 4] + MessagePrivacy.zeroPrefixRequest

    /// The padded query and how to read its reply. A message that is not an ordinary query (`MessagePrivacy.isRewritable`), or that
    /// would pass the 65,535-byte limit, is returned unchanged with `.unchanged`: never retried unpadded or in another form.
    /// Build 78: an OPT record added to a query without EDNS (ordinary macOS lookups arrive so) also carries the RFC 7871 zero-prefix
    /// request when `addsZeroPrefix`, so the resolver is asked not to pass this network's subnet on for them either. A query with its
    /// own OPT record already has the request from the pipeline (`MessagePrivacy.upstreamQuery`); nothing is added to it twice.
    static func pad(_ message: Data, addsZeroPrefix: Bool = DNSFilterPipeline.addsZeroPrefixSubnet) -> (Data, Plan) {
        let q = [UInt8](message)
        guard q.count >= 12, let p = DNSWire.parse(q), MessagePrivacy.isRewritable(p, count: q.count) else { return (message, .unchanged) }
        // The sizes first, so the padded message is written in one allocation: header and question, the OPT record's fixed part (11
        // bytes), every option but padding, then one padding option (4 bytes and the fill).
        var kept = 0
        if let opt = p.records.first {
            var i = opt.rdataOffset; let end = opt.rdataOffset + opt.rdataLength
            while i + 4 <= end, let code = DNSWire.u16(q, i), let len = DNSWire.u16(q, i + 2), i + 4 + len <= end {
                if code != 12 { kept += 4 + len }                                // a padding option already there is replaced, not doubled
                i += 4 + len
            }
        }
        let addsSubnet = p.records.isEmpty && addsZeroPrefix                    // only into an OPT record added here
        if addsSubnet { kept += addedSubnetOption.count }
        let unpadded = p.questionEnd + 11 + kept + 4
        let fill = (block - unpadded % block) % block
        let total = unpadded + fill
        guard total <= DNSWire.maxMessage else { return (message, .unchanged) }
        var out = Data(count: total)                                             // zero-filled: the padding is zero bytes (RFC 7830 §3)
        out.withUnsafeMutableBytes { (o: UnsafeMutableRawBufferPointer) in
            q.withUnsafeBytes { src in o.baseAddress!.copyMemory(from: src.baseAddress!, byteCount: p.questionEnd) }
            o[10] = 0; o[11] = 1                                                 // ARCOUNT: the one OPT record
            var w = p.questionEnd
            if let opt = p.records.first {
                for k in opt.nameOffset..<(opt.rdataOffset - 2) { o[w] = q[k]; w += 1 }   // root, type, class (payload), TTL
            } else {
                o[w + 2] = 41; o[w + 3] = UInt8(addedPayload >> 8); o[w + 4] = UInt8(addedPayload & 0xFF); w += 9
            }
            let rdlen = kept + 4 + fill
            o[w] = UInt8(rdlen >> 8); o[w + 1] = UInt8(rdlen & 0xFF); w += 2
            if let opt = p.records.first {
                var i = opt.rdataOffset; let end = opt.rdataOffset + opt.rdataLength
                while i + 4 <= end, let code = DNSWire.u16(q, i), let len = DNSWire.u16(q, i + 2), i + 4 + len <= end {
                    if code != 12 { for k in i..<(i + 4 + len) { o[w] = q[k]; w += 1 } }
                    i += 4 + len
                }
            }
            if addsSubnet { for b in addedSubnetOption { o[w] = b; w += 1 } }
            o[w + 1] = 12; o[w + 2] = UInt8(fill >> 8); o[w + 3] = UInt8(fill & 0xFF)
        }
        return (out, Plan(padded: true, addedOPT: p.records.isEmpty))
    }

    /// The reply as the caller would have received it to the unpadded query. Only an added OPT record is undone, with everything in it
    /// (the resolver's padding, its echo of the zero-prefix request, an Extended DNS Error); the reply's own padding on a query that
    /// had EDNS is left for the pipeline (which removes it before delivery) and the cache (which removes it before storing).
    /// An added OPT that cannot be removed cleanly, or whose extended RCODE could not be expressed without EDNS, fails the exchange:
    /// a BADVERS or BADCOOKIE never becomes the NOERROR or other RCODE its low four bits would read as. Never retried in another form.
    static func restore(_ reply: Data, _ plan: Plan) throws -> Data {
        guard plan.addedOPT else { return reply }
        let r = [UInt8](reply)
        guard let rp = DNSWire.parse(r) else { return reply }               // the shared validator refuses it
        guard let i = rp.records.firstIndex(where: { $0.type == 41 }) else { return reply }
        let opt = rp.records[i]
        guard i == rp.records.count - 1, opt.section == 2, opt.rdataOffset + opt.rdataLength == r.count, rp.extendedRcode == 0 else {
            throw DNSProxyError.badResponse
        }
        // Phase 6 Batch A: the resolver's EDE codes go with this record; the pipeline's statistics note them first (codes only).
        if let notes = QueryBudget.context?.notes { notes.signals.formUnion(ResolverSignals.of(r, rp)) }
        var out = Data(reply.prefix(opt.nameOffset))                         // a copy, indexed from 0
        let ar = (Int(r[10]) << 8 | Int(r[11])) - 1
        out[10] = UInt8(ar >> 8); out[11] = UInt8(ar & 0xFF)
        return out
    }
}

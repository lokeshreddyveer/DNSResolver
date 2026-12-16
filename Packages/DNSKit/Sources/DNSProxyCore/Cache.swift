import DNSFilterCore
import Foundation

/// Bounded, TTL-aware cache of upstream responses. Filtering is applied *after* a cache hit, so editing rules never
/// needs a flush; a resolver change does (`clear()`).
public final class DNSCache: @unchecked Sendable {
    /// Everything in a query that can change the answer: the name, type and class; DNSSEC OK (DO) and Checking Disabled (CD), which
    /// select validated or unvalidated data; Recursion Desired (RD); whether EDNS is used at all (it changes the message shape); and
    /// the Client Subnet, which a resolver may answer differently; the AD bit (RFC 6840 §5.7: it asks for authenticated data); and
    /// the EDNS version.
    struct Key: Hashable { let name: UInt64, type: UInt16, cls: UInt16, dnssec: Bool, cd: Bool, ad: Bool, rd: Bool, edns: Bool, version: UInt8, subnet: [UInt8]? }
    /// EDNS options a cached answer can be shared across: Client Subnet (part of the key), TCP keepalive, cookie and padding.
    /// A query with any other option is answered by the resolver every time.
    static let shareableOptions: Set<UInt16> = [8, 10, 11, 12]
    /// A45-02: only an ordinary query may be answered from, or stored in, the cache, or share another query's upstream exchange: a
    /// standard query (opcode 0) whose one extra record is its own OPT, with only options whose meaning is known (Client Subnet,
    /// cookie, keepalive, padding), for a type that is not a transaction (TKEY 249, TSIG 250) or a zone transfer (IXFR 251, AXFR 252).
    /// A signed query (TSIG or SIG(0) in its additional section) or any other unusual one is sent on its own, unchanged, and its
    /// answer goes to that client alone; nothing here alters its authentication.
    static func isCacheable(_ p: DNSWire.Parsed) -> Bool {
        guard p.opcode == 0, !(249...252).contains(p.qtype) else { return false }
        return p.records.allSatisfy { $0.type == 41 && $0.section == 2 } && p.ednsOptionCodes.allSatisfy { shareableOptions.contains($0) }
    }
    /// Types that belong to one transaction or one key (SIG(0) 24, TKEY 249, TSIG 250) and response options that identify one server or
    /// one exchange (NSID 3, anything unknown) make a message unfit to hand to other clients. Client Subnet is shared only when the
    /// query had one (it is part of the key); cookie, keepalive and padding are removed before storing; Extended DNS Error stays.
    static func isStorable(_ rp: DNSWire.Parsed, forQuery q: DNSWire.Parsed) -> Bool {
        if rp.records.contains(where: { [24, 249, 250].contains($0.type) }) { return false }
        for code in rp.ednsOptionCodes {
            switch code {
            case 10, 11, 12, 15: continue
            case 8: if q.clientSubnet == nil { return false }
            default: return false
            }
        }
        return true
    }

    /// Times are monotonic (a wall-clock change can neither extend nor cut an entry); `epoch` is the resolver generation that produced it
    /// and `generation` the routing generation (private domains and forwarders) it was routed under (A45-01).
    struct Entry { var bytes: [UInt8]; let qname: [UInt8]; let stored: ContinuousClock.Instant; let expires: ContinuousClock.Instant; var used: UInt64; let epoch: Int; let generation: Int }

    private let lock = NSLock()
    private var map: [Key: Entry] = [:]
    private var tick: UInt64 = 0
    public let capacity: Int
    public init(capacity: Int = 4096) { self.capacity = max(16, capacity) }

    public var count: Int { lock.lock(); defer { lock.unlock() }; return map.count }
    public func clear() { lock.lock(); map.removeAll(keepingCapacity: false); lock.unlock() }

    static func key(_ p: DNSWire.Parsed) -> Key {
        Key(name: DomainHash.fnv(p.qname), type: p.qtype, cls: p.qclass, dnssec: p.dnssecOK, cd: p.flags & 0x0010 != 0,
            ad: p.flags & 0x0020 != 0, rd: p.flags & 0x0100 != 0, edns: p.ednsPresent, version: p.ednsVersion, subnet: p.clientSubnet)
    }

    /// A fresh copy with decremented TTLs and the caller's message ID, or nil.
    public func lookup(_ p: DNSWire.Parsed, id: UInt16, epoch: Int = 0, generation: Int = 0, now: ContinuousClock.Instant = .now) -> [UInt8]? {
        guard Self.isCacheable(p) else { return nil }
        let k = Self.key(p)
        lock.lock()
        // The key is a 64-bit hash, so a hit must also be for exactly this name: a crafted collision must never serve another name.
        // An entry from another resolver, or routed under other private domains or forwarders, is never served.
        guard var e = map[k], e.qname == p.qname, e.epoch == epoch, e.generation == generation else { lock.unlock(); return nil }
        if e.expires <= now { map[k] = nil; lock.unlock(); return nil }
        tick += 1; e.used = tick; map[k] = e
        let bytes = e.bytes, stored = e.stored
        lock.unlock()
        // The answer must fit what this asker said it can receive (RFC 6891 §6.2.3: 512 bytes without EDNS). Otherwise the resolver is
        // asked, and it truncates or fits the message itself.
        if bytes.count > (p.ednsPresent ? p.ednsPayload : 512) { return nil }
        var out = bytes
        if let parsed = DNSWire.parse(out) {
            DNSWire.decrementTTLs(&out, parsed, by: UInt32(clamping: max(0, (now - stored).components.seconds)))
        }
        DNSWire.setID(&out, id)
        return out
    }

    public func store(_ p: DNSWire.Parsed, response: [UInt8], ttl: UInt32, epoch: Int = 0, generation: Int = 0, now: ContinuousClock.Instant = .now) {
        guard ttl > 0, response.count <= 4096, Self.isCacheable(p), let rp = DNSWire.parse(response), Self.isStorable(rp, forQuery: p) else { return }
        // The cookie and padding in the answer's OPT record belong to the client that asked; other clients must not be handed them.
        guard let stored = DNSWire.removingEDNSOptions(response, rp, codes: [10, 12]) ?? (rp.ednsPresent ? nil : response) else { return }
        let k = Self.key(p)
        lock.lock(); defer { lock.unlock() }
        if map.count >= capacity && map[k] == nil { evict(now: now) }
        tick += 1
        map[k] = Entry(bytes: stored, qname: p.qname, stored: now, expires: now + .seconds(ttl), used: tick, epoch: epoch, generation: generation)
    }

    /// Drops expired entries first, then the least recently used tenth. The cut is found on the recency counters alone (a sort of
    /// integers, not of entries) and only the victims are removed, so the lock is held briefly: Phase 3 Batch E measured the earlier
    /// form (sorting and rebuilding every entry) holding it for up to 0.9 ms at 4,096 entries, with lookups waiting behind it.
    /// The victims are the same: counters are unique, so exactly the tenth used longest ago goes.
    private func evict(now: ContinuousClock.Instant) {
        var ticks: [UInt64] = []
        ticks.reserveCapacity(map.count)
        for e in map.values where e.expires > now { ticks.append(e.used) }
        var cut: UInt64 = 0                                     // entries used at or before this go; 0 keeps every live one
        if ticks.count >= capacity {
            ticks.sort()
            cut = ticks[max(1, capacity / 10) - 1]
        }
        var victims: [Key] = []
        for (k, e) in map where e.expires <= now || e.used <= cut { victims.append(k) }
        for k in victims { map.removeValue(forKey: k) }
    }
}

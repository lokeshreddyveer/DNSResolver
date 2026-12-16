import DNSCore
import DNSProviders
import Foundation
import Testing
@testable import DNSProxyCore

/// Opt-in diagnostic (DNS_INSPECT=<provider prefix>): prints why a live reply fails `DNSWire.validateReply`.
@Suite(.enabled(if: ProcessInfo.processInfo.environment["DNS_INSPECT"] != nil)) struct LiveReplyInspectTests {
    @Test func inspect() async throws {
        let want = ProcessInfo.processInfo.environment["DNS_INSPECT"]!
        let t = ProcessInfo.processInfo.environment["DNS_MATRIX_TRANSPORT"] ?? "DoT"
        for p in ProviderCatalog.all where p.name.hasPrefix(want) {
            for v in p.variants { for tr in v.supportedTransports where tr.shortName == t {
                guard let prof = ProviderCatalog.profile(provider: p, variant: v, transport: tr), let cfg = DNSProxyConfiguration(profile: prof) else { continue }
                let u = UpstreamFactory.makeSingle(cfg)
                let burst = Int(ProcessInfo.processInfo.environment["DNS_INSPECT_WIDTH"] ?? "1") ?? 1
                if burst > 1 {
                    for step in [1, 1, burst, burst, 32] {
                        let codes = await withTaskGroup(of: String.self) { g -> [String] in
                            for i in 0..<(step == 1 ? 6 : step * 2) { g.addTask { var q = [UInt8](makeEDNSQuery("s\(i)-\(UInt32.random(in: 0...9_999_999)).example.com")); DNSWire.setID(&q, UInt16.random(in: 1...65535)); let qp = DNSWire.parse(q)!
                                guard let r = try? await u.query(Data(q)) else { return "err" }
                                guard let rp = DNSWire.validateReply(query: qp, reply: [UInt8](r)) else { let x = DNSWire.parse([UInt8](r)); return "invalid(parsed \(x != nil) tc \(x?.truncated ?? false) rc \(x?.fullRcode ?? -1) id \(x?.id == qp.id) q \(x?.qname == qp.qname) n \(r.count))" }
                                return "rcode\(rp.fullRcode)" } }
                            var o: [String] = []; for await c in g { o.append(c) }; return o }
                        print("INSPECT>>> step \(step): \(Dictionary(grouping: codes, by: { $0 }).mapValues(\.count))")
                    }
                    await u.close(); continue
                }
                if false {
                    let codes = await withTaskGroup(of: String.self) { g -> [String] in
                        for i in 0..<burst { g.addTask { var q = [UInt8](makeEDNSQuery("b\(i)-\(UInt32.random(in: 0...9_999_999)).example.com")); DNSWire.setID(&q, UInt16.random(in: 1...65535)); let qp = DNSWire.parse(q)!
                            guard let r = try? await u.query(Data(q)) else { return "err" }
                            guard let rp = DNSWire.validateReply(query: qp, reply: [UInt8](r)) else { let x = DNSWire.parse([UInt8](r)); return "invalid(parsed \(x != nil) tc \(x?.truncated ?? false) rc \(x?.fullRcode ?? -1) id \(x?.id == qp.id) q \(x?.qname == qp.qname) n \(r.count))" }
                            return "rcode\(rp.fullRcode)" } }
                        var o: [String] = []; for await c in g { o.append(c) }; return o }
                    print("INSPECT>>> width \(burst): \(Dictionary(grouping: codes, by: { $0 }).mapValues(\.count))")
                    await u.close(); continue
                }
                for i in 0..<6 {
                    var q = [UInt8](makeEDNSQuery("insp\(i)-\(UInt32.random(in: 0...9_999_999)).example.com")); DNSWire.setID(&q, UInt16.random(in: 1...65535))
                    let qp = DNSWire.parse(q)!
                    do {
                        let r = [UInt8](try await u.query(Data(q)))
                        let rp = DNSWire.parse(r)
                        print("INSPECT>>> len \(r.count) parsed \(rp != nil) flags \(String(rp?.flags ?? 0, radix: 16)) id \(rp?.id == qp.id) q \(rp?.qname == qp.qname) tc \(rp?.truncated ?? false) rcode \(rp?.fullRcode ?? -1) recs \(rp?.records.map { "\($0.section):\($0.type)" } ?? []) end \(rp?.records.last.map { $0.rdataOffset + $0.rdataLength } ?? -1) opt \(rp?.records.filter { $0.type == 41 }.count ?? -1) valid \(DNSWire.validateReply(query: qp, reply: r) != nil)")
                    } catch { print("INSPECT>>> error \(error)") }
                }
                await u.close()
            } }
        }
    }
}

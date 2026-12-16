import DNSCore
import DNSProviders
import Foundation
import Testing
@testable import DNSProxyCore

/// How a matrix row is classified. Kept apart from the live suite so it is tested on every run.
enum MatrixOutcome {
    /// Causes that say "this network cannot reach the endpoint at all", as opposed to "the endpoint answered wrongly".
    static let unreachable: Set<String> = ["connection refused", "resolver timeout", "network unreachable", "connection closed", "TLS/QUIC handshake incomplete"]
    /// BLOCKED: nothing was answered, and every failure was the endpoint not being reachable from here (twice, a pause apart), so
    /// the application cannot be judged against it. FAIL: it was reachable and answered wrongly, or answered some but not all.
    static func status(coldValid: Bool, validAnswers: Int, failureCauses: [String: Int], retryReachable: Bool) -> String {
        if coldValid && failureCauses.isEmpty { return "PASS" }
        if validAnswers == 0, !retryReachable, !failureCauses.isEmpty, failureCauses.keys.allSatisfy({ unreachable.contains($0) }) { return "BLOCKED" }
        return "FAIL"
    }
    /// The client class each transport must be served by: a transport that silently used another one's client would "pass".
    static func expectedClient(_ t: DNSTransport) -> String? {
        switch t {
        case .tls: "DoTClient"; case .https: "DoHClient"; case .doq: "DoQClient"; case .doh3: "DoH3Client"; case .odoh: "ODoHClient"
        default: nil
        }
    }
}

@Suite struct MatrixClassificationTests {
    @Test func blockedIsOnlyForAnEndpointThatCannotBeReachedAtAll() {
        #expect(MatrixOutcome.status(coldValid: true, validAnswers: 100, failureCauses: [:], retryReachable: true) == "PASS")
        #expect(MatrixOutcome.status(coldValid: false, validAnswers: 0, failureCauses: ["resolver timeout": 3], retryReachable: false) == "BLOCKED")
        #expect(MatrixOutcome.status(coldValid: false, validAnswers: 0, failureCauses: ["resolver timeout": 3], retryReachable: true) == "FAIL", "it answered the second time")
        #expect(MatrixOutcome.status(coldValid: true, validAnswers: 90, failureCauses: ["resolver timeout": 10], retryReachable: true) == "FAIL", "partial answers are a failure")
        #expect(MatrixOutcome.status(coldValid: false, validAnswers: 0, failureCauses: ["malformed response": 2], retryReachable: false) == "FAIL", "a wrong answer is never 'blocked'")
    }
    @Test func everyTransportHasItsOwnClient() {
        #expect(MatrixOutcome.expectedClient(.https) == "DoHClient" && MatrixOutcome.expectedClient(.doq) == "DoQClient")
        #expect(MatrixOutcome.expectedClient(.cleartext) == nil)
    }
}

/// Opt-in (DNS_LIVE_MATRIX=1): every catalog provider tier over every encrypted transport it supports, through the real clients,
/// direct to the resolvers' IP addresses. For each: the cold first query, then concurrency 1, 8, 32 and 64, with final failures counted
/// apart from recovered attempts. Prints one line per combination (LIVE-MATRIX>>>) and writes them to DNS_MATRIX_OUT if set.
@Suite("Live provider by protocol matrix", .enabled(if: ProcessInfo.processInfo.environment["DNS_LIVE_MATRIX"] == "1"))
struct LiveMatrixTests {
    enum Status: String, Codable { case pass = "PASS", fail = "FAIL", blocked = "BLOCKED", notTested = "NOT TESTED" }
    struct Width: Codable { var width: Int; var sent: Int; var valid: Int; var invalid: Int; var failed: Int; var p50: Int; var p95: Int; var p99: Int; var why: [String: Int] = [:] }
    struct Row: Codable {
        var provider: String, transport: String, status: Status
        var note: String? = nil
        var coldMs: Int? = nil, coldValid: Bool? = nil, negotiated: String? = nil
        var widths: [Width] = []
        var recoveredAttempts: UInt64? = nil, finalFailures: UInt64? = nil, connectionsOpened: UInt64? = nil, overloads: UInt64? = nil
        var idleRecoveryValid: Bool? = nil
        /// The client class that served this row, and why a NOT TESTED row was not tested ("no-profile": the catalog has no profile for it).
        var client: String? = nil, notTestedKind: String? = nil
    }

    /// One query whose reply must be a real, matching DNS answer: same ID and question, QR set, untruncated, NOERROR or NXDOMAIN
    /// (the names do not exist, so either is correct). Length alone proves nothing.
    static func validQuery(_ u: any DNSUpstream, _ tag: String) async -> (valid: Bool, failed: Bool, ms: Double, why: String) {
        var q = [UInt8](makeEDNSQuery("\(tag)-\(UInt32.random(in: 0...99_999_999)).example.com"))
        DNSWire.setID(&q, UInt16.random(in: 1...65_535))
        let t0 = ContinuousClock.now
        func ms() -> Double { let d = ContinuousClock.now - t0; return Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15 }
        guard let qp = DNSWire.parse(q) else { return (false, true, 0, "bad query") }
        do {
            let r = try await u.query(Data(q))
            // The same verifier as the proxy, the switch probe and the diagnostics (DNSWire.verify): NOERROR or NXDOMAIN only.
            switch DNSWire.verify(query: qp, reply: [UInt8](r)) {
            case .answer: return (true, false, ms(), "")
            case .resolverError(let rc, _): return (false, false, ms(), "rcode \(rc)")
            case .invalid:
                let x = DNSWire.parse([UInt8](r))
                return (false, false, ms(), x == nil ? "unparsable" : x!.truncated ? "truncated" : x!.id != qp.id ? "wrong id" : x!.qname != qp.qname ? "wrong question" : "malformed")
            }
        } catch { return (false, true, ms(), FailureCause.classify(error)) }
    }

    static func pct(_ v: [Double], _ p: Double) -> Int { v.isEmpty ? 0 : Int(v[min(v.count - 1, Int(Double(v.count) * p))]) }

    static func measure(_ name: String, _ t: DNSTransport, _ u: any DNSUpstream) async -> Row {
        var row = Row(provider: name, transport: t.shortName, status: .pass)
        let cold = await validQuery(u, "cold")
        row.coldValid = cold.valid; row.coldMs = Int(cold.ms)
        var coldWhy = ""
        if !cold.valid { row.status = .fail; row.note = cold.failed ? "cold query failed" : "cold reply was not a valid answer"; coldWhy = cold.why }
        _ = coldWhy
        for width in [1, 8, 32, 64, 128] {
            let n = width == 1 ? 12 : width * 2
            let results = await withTaskGroup(of: (Bool, Bool, Double, String).self) { g -> [(Bool, Bool, Double, String)] in
                var out: [(Bool, Bool, Double, String)] = []; var started = 0
                func add() { let i = started; started += 1; g.addTask { let r = await validQuery(u, "m\(width)-\(i)"); return (r.valid, r.failed, r.ms, r.why) } }
                for _ in 0..<min(width, n) { add() }
                while let r = await g.next() { out.append(r); if started < n { add() } }
                return out
            }
            let lat = results.filter { $0.0 }.map { $0.2 }.sorted()
            let w = Width(width: width, sent: n, valid: lat.count, invalid: results.filter { !$0.0 && !$0.1 }.count, failed: results.filter { $0.1 }.count,
                          p50: pct(lat, 0.5), p95: pct(lat, 0.95), p99: pct(lat, 0.99),
                          why: Dictionary(grouping: results.filter { !$0.0 }.map(\.3), by: { $0 }).mapValues(\.count))
            row.widths.append(w)
            if w.valid < w.sent, row.status == .pass { row.status = .fail; row.note = "width \(width): \(w.valid)/\(w.sent) valid answers" }
        }
        // Idle recovery: after a pause the same client must still answer (the connection may have been closed by either side).
        if ProcessInfo.processInfo.environment["DNS_MATRIX_IDLE"] == "1" {          // opt-in: adds 35 s per combination
            try? await Task.sleep(for: .seconds(35))
            let idle = await validQuery(u, "idle")
            row.idleRecoveryValid = idle.valid
            if !idle.valid, row.status == .pass { row.status = .fail; row.note = "no valid answer after 35 s idle" }
        }
        if let s = await u.transportSnapshot() {
            row.recoveredAttempts = s.recovered; row.finalFailures = s.finalFailures; row.connectionsOpened = s.connectionsOpened; row.overloads = s.overloadEvents
        }
        row.negotiated = await u.negotiatedDetail()
        row.client = String(describing: type(of: u))
        // The protocol actually used must be the one asked for. Each client speaks exactly one protocol (no fallback), so the client
        // class is the proof for DoT/DoQ/DoH3/ODoH; DoH also reports what ALPN selected, which must be a real HTTP version.
        if row.status == .pass || row.status == .fail, let want = MatrixOutcome.expectedClient(t), row.client != want {
            row.status = .fail; row.note = "served by \(row.client ?? "?") instead of \(want)"
        }
        if row.status == .pass, t == .https, !(row.negotiated?.contains("HTTP/2") == true || row.negotiated?.contains("HTTP/1.1") == true) {
            row.status = .fail; row.note = "DoH did not report the negotiated HTTP version"
        }
        if row.status != .pass {
            // Reachability check for BLOCKED: one more attempt after a pause, on the same client.
            try? await Task.sleep(for: .seconds(3))
            let again = await validQuery(u, "retry")
            let causes = Dictionary(grouping: row.widths.flatMap { $0.why.keys } + (cold.valid ? [] : [cold.why]), by: { $0 }).mapValues(\.count)
            let valid = row.widths.reduce(0) { $0 + $1.valid }
            if MatrixOutcome.status(coldValid: cold.valid, validAnswers: valid, failureCauses: causes, retryReachable: again.valid) == "BLOCKED" {
                row.status = .blocked; row.note = "endpoint not reachable from this network (\(causes.keys.sorted().joined(separator: ", ")))"
            }
        }
        return row
    }

    @Test func everyProviderTierAndTransport() async {
        let env = ProcessInfo.processInfo.environment
        var rows: [Row] = []
        let only = env["DNS_MATRIX_ONLY"]                  // optional provider-name prefix, to rerun one provider
        let onlyT = env["DNS_MATRIX_TRANSPORT"]            // optional transport short name, e.g. DoQ
        var plan: [(String, DNSTransport, DNSProxyConfiguration?)] = []
        for p in ProviderCatalog.all where only == nil || p.name.hasPrefix(only!) {
            for v in p.variants {
                for t in v.supportedTransports where t != .dnscrypt && (onlyT == nil || t.shortName == onlyT) {
                    let cfg = ProviderCatalog.profile(provider: p, variant: v, transport: t).flatMap { DNSProxyConfiguration(profile: $0) }
                    plan.append(("\(p.name) · \(v.name)", t, cfg))
                }
            }
        }
        plan.shuffle()                                      // cross-protocol order is random so that order effects show up instead of hiding
        for (name, t, cfg) in plan {
            guard let cfg else { rows.append(Row(provider: name, transport: t.shortName, status: .notTested, note: "needs a configuration ID or has no usable profile", notTestedKind: "no-profile")); continue }
            let u = UpstreamFactory.makeSingle(cfg)
            rows.append(await Self.measure(name, t, u))
            await u.close()
        }
        rows.sort { ($0.provider, $0.transport) < ($1.provider, $1.transport) }
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let lines = rows.compactMap { (try? enc.encode($0)).flatMap { String(data: $0, encoding: .utf8) } }
        print("LIVE-MATRIX>>>\n" + lines.joined(separator: "\n"))
        if let out = env["DNS_MATRIX_OUT"] {
            do { try lines.joined(separator: "\n").write(toFile: out, atomically: true, encoding: .utf8) } catch { Issue.record("could not write the matrix output: \(error)") }
        }
        let count = { (st: Status) in rows.filter { $0.status == st }.count }
        let summary = "LIVE-MATRIX-SUMMARY>>> PASS=\(count(.pass)) FAIL=\(count(.fail)) BLOCKED=\(count(.blocked)) NOT-TESTED=\(count(.notTested)) total=\(rows.count)"
        print(summary)
        if let out = env["DNS_MATRIX_OUT"] { try? (summary + "\n").write(toFile: out + ".summary", atomically: true, encoding: .utf8) }
        let tested = rows.filter { $0.status == .pass || $0.status == .fail }
        #expect(!rows.isEmpty, "the filter matched no provider")
        if env["DNS_MATRIX_STRICT"] == "1" {
            // A green run in which nothing was tested is not a pass.
            #expect(!tested.isEmpty, "strict: no row was actually tested (\(summary))")
            #expect(count(.pass) > 0, "strict: no resolver answered validly over any protocol")
            for r in rows where r.status == .fail { Issue.record("\(r.provider) over \(r.transport): \(r.note ?? "failed")") }
            for r in rows where r.status == .notTested && r.notTestedKind == nil { Issue.record("\(r.provider) over \(r.transport): NOT TESTED without a recorded reason") }
        } else {
            #expect(tested.isEmpty || tested.contains { $0.status == .pass }, "no resolver answered validly over any protocol")
        }
    }
}

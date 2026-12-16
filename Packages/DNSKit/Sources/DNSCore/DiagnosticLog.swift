import Foundation
#if canImport(os)
import os
#endif

/// One structured, privacy-preserving log record. Messages are built from fixed vocabulary and display names (a resolver's
/// name, a protocol, a cause label, a count); they never contain a DNS name that was looked up, a profile identifier, a
/// configuration ID, an access token or a URL path. `DiagnosticLog.sanitize` is a second line of defence for anything dynamic.
public struct DiagnosticEntry: Codable, Sendable, Identifiable, Equatable {
    public enum Severity: Int, Codable, Sendable, Comparable, CaseIterable {
        case debug = 0, info, notice, warning, error
        public static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }
        public var label: String { ["debug", "info", "notice", "warning", "error"][rawValue] }
    }
    public var id: UInt64
    public var time: Date
    public var severity: Severity
    /// switch, transport, verify, xpc, extension, policy, ui, network
    public var category: String
    /// Ties together every record of one user action (a switch from the request to the acknowledgement).
    public var operation: String?
    /// The resolver generation the record is about (the request's generation, or the one the extension applied).
    public var generation: UInt64?
    /// "app" or "extension".
    public var source: String
    public var message: String
    /// Which run of the process wrote the record. Counters restart at 1 whenever the extension or app restarts, so a record is
    /// identified by source, session and id together; without this a restarted process's records look like duplicates.
    public var session: String

    public init(id: UInt64, time: Date, severity: Severity, category: String, operation: String?, generation: UInt64?,
                source: String, message: String, session: String = "") {
        self.id = id; self.time = time; self.severity = severity; self.category = category; self.operation = operation
        self.generation = generation; self.source = source; self.message = message; self.session = session
    }

    enum CodingKeys: String, CodingKey { case id, time, severity, category, operation, generation, source, message, session }
    public init(from d: Decoder) throws {       // records from an extension build that predates `session` still decode
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(UInt64.self, forKey: .id); time = try c.decode(Date.self, forKey: .time)
        severity = try c.decode(Severity.self, forKey: .severity); category = try c.decode(String.self, forKey: .category)
        operation = try c.decodeIfPresent(String.self, forKey: .operation); generation = try c.decodeIfPresent(UInt64.self, forKey: .generation)
        source = try c.decode(String.self, forKey: .source); message = try c.decode(String.self, forKey: .message)
        session = try c.decodeIfPresent(String.self, forKey: .session) ?? ""
    }
}

public struct DiagnosticFilter: Sendable, Equatable {
    public var minimumSeverity: DiagnosticEntry.Severity = .info
    public var categories: Set<String> = []        // empty: all
    public var text = ""
    public var operation: String?
    public init() {}
}

/// A bounded in-memory ring of recent records (nothing is written to disk by the log itself), mirrored to the unified log with
/// dynamic text marked private. Thread-safe.
public final class DiagnosticLog: @unchecked Sendable {
    public static let shared = DiagnosticLog(source: "app")
    public let source: String
    /// Unique to this run of this process.
    public let session = String(UInt64.random(in: 0x1000_0000...UInt64.max), radix: 36)
    private let capacity: Int
    private let lock = NSLock()
    private var ring: [DiagnosticEntry] = []
    private var nextID: UInt64 = 1
    #if canImport(os)
    private let osLog: Logger
    #endif

    public init(source: String, capacity: Int = 2000, subsystem: String = "com.dnsresolver.app") {
        self.source = source; self.capacity = capacity
        #if canImport(os)
        osLog = Logger(subsystem: subsystem, category: source)
        #endif
    }

    /// A short identifier for one operation (for example one resolver switch), safe to show and to export.
    public static func newOperation() -> String { String(UInt32.random(in: 0x100000...0xFFFFFF), radix: 16) }

    @discardableResult
    public func log(_ severity: DiagnosticEntry.Severity, _ category: String, _ message: String,
                    operation: String? = nil, generation: UInt64? = nil) -> DiagnosticEntry {
        let clean = Self.sanitize(message)
        lock.lock()
        let e = DiagnosticEntry(id: nextID, time: Date(), severity: severity, category: category, operation: operation,
                                generation: generation, source: source, message: clean, session: session)
        nextID += 1
        ring.append(e)
        if ring.count > capacity { ring.removeFirst(ring.count - capacity) }
        lock.unlock()
        #if canImport(os)
        let t = "[\(category)] op=\(operation ?? "-") gen=\(generation.map(String.init) ?? "-") \(clean)"
        switch severity {
        case .debug: osLog.debug("\(t, privacy: .private)")
        case .info: osLog.info("\(t, privacy: .private)")
        case .notice: osLog.notice("\(t, privacy: .private)")
        case .warning: osLog.warning("\(t, privacy: .private)")
        case .error: osLog.error("\(t, privacy: .private)")
        }
        #endif
        return e
    }

    /// Appends records that came from another process (the extension), keeping their own timestamps and ids unique.
    public func merge(_ foreign: [DiagnosticEntry]) {
        lock.lock(); defer { lock.unlock() }
        var known = Set(ring.filter { $0.source != source }.map { "\($0.source)#\($0.session)#\($0.id)" })
        for var e in foreign {
            let key = "\(e.source)#\(e.session)#\(e.id)"
            guard !known.contains(key) else { continue }
            known.insert(key)
            e.message = Self.sanitize(e.message)
            ring.append(e)
        }
        ring.sort { $0.time < $1.time }
        if ring.count > capacity { ring.removeFirst(ring.count - capacity) }
    }

    public func entries(_ f: DiagnosticFilter = DiagnosticFilter()) -> [DiagnosticEntry] {
        lock.lock(); let all = ring; lock.unlock()
        let needle = f.text.lowercased()
        // Re-sanitized on every read: a value registered after a record was written (a profile added later, a relay learned at the
        // first switch) is removed from the records that already hold it, in the UI, in copies and in exports.
        return all.map { var e = $0; e.message = Self.sanitize(e.message); return e }.filter { e in
            e.severity >= f.minimumSeverity
                && (f.categories.isEmpty || f.categories.contains(e.category))
                && (f.operation == nil || e.operation == f.operation)
                && (needle.isEmpty || e.message.lowercased().contains(needle) || e.category.lowercased().contains(needle) || (e.operation ?? "").contains(needle))
        }
    }
    public func recent(_ n: Int) -> [DiagnosticEntry] { lock.lock(); let r = Array(ring.suffix(n)); lock.unlock(); return r.map { var e = $0; e.message = Self.sanitize(e.message); return e } }
    public func clear() { lock.lock(); ring.removeAll(); lock.unlock() }

    /// Plain text for sharing: one line per record, already sanitized, with a header saying what is and is not in it.
    public func export(_ f: DiagnosticFilter = DiagnosticFilter()) -> String {
        let df = ISO8601DateFormatter(); df.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        var out = "DNS Resolver diagnostic log (sanitized: no looked-up names, profile or configuration identifiers, tokens or URL paths)\n"
        for e in entries(f) {
            out += "\(df.string(from: e.time)) \(e.severity.label.uppercased()) \(e.source)/\(e.category) op=\(e.operation ?? "-") gen=\(e.generation.map(String.init) ?? "-") \(e.message)\n"
        }
        return out
    }

    // MARK: Sanitizing

    // MARK: Known-sensitive values

    private static let sensitiveLock = NSLock()
    nonisolated(unsafe) private static var sensitive: Set<String> = []
    nonisolated(unsafe) private static var sensitiveOrder: [String] = []       // oldest first: eviction removes the oldest, never "the last alphabetically"

    /// Registers values that must never appear in a log or an export, whatever shape they have: a profile ID, a path segment or
    /// query value of a resolver URL, a token. Shape-based redaction cannot recognise an arbitrary identifier; this can.
    public static func registerSensitive(_ values: [String]) {
        sensitiveLock.lock(); defer { sensitiveLock.unlock() }
        for v in values where v.count >= 3 {
            let k = v.lowercased()
            if sensitive.insert(k).inserted { sensitiveOrder.append(k) }
        }
        while sensitiveOrder.count > 512 { sensitive.remove(sensitiveOrder.removeFirst()) }
    }

    /// Everything in a resolver configuration that may identify a person or an account: the request path and query, the relay URL's
    /// path and query, and the profile identifier. Built-in host names are public and stay readable.
    public static func registerSensitive(path: String, relay: String, profileID: String?) {
        registerSensitive(urlString: "https://h" + path, profileID: profileID)
        if !relay.isEmpty { registerSensitive(urlString: relay, profileID: nil) }
    }

    /// Registers the identifying parts of a resolver URL and profile: every path segment, every query value, the profile ID, and a
    /// first host label that looks like a per-user identifier.
    public static func registerSensitive(urlString: String?, profileID: String?) {
        var vals: [String] = []
        if let profileID { vals.append(profileID) }
        if let u = urlString, let c = URLComponents(string: u) {
            vals += c.path.split(separator: "/").map(String.init)
            vals += (c.queryItems ?? []).compactMap(\.value)
            if let h = c.host, let first = h.split(separator: ".").first, h.split(separator: ".").count > 2,
               first.count >= 6, first.contains(where: \.isNumber) { vals.append(String(first)) }
        }
        registerSensitive(vals.filter { !["dns-query", "dns", "doh", "odoh", "query"].contains($0.lowercased()) })
    }

    // MARK: Sanitizing

    /// Removes what must never leave the machine through a log: registered sensitive values, URL paths and queries (they carry
    /// profile and configuration IDs and tokens), long opaque tokens, e-mail addresses, and hostnames whose first label looks like
    /// an identifier.
    public static func sanitize(_ s: String) -> String {
        var t = s
        sensitiveLock.lock(); let known = sensitive; sensitiveLock.unlock()
        for k in known { t = t.replacingOccurrences(of: k, with: "‹private›", options: .caseInsensitive) }
        t = t.replacingOccurrences(of: #"(https?://[^/\s"')]+)[^\s"')]*"#, with: "$1/…", options: .regularExpression)
        t = t.replacingOccurrences(of: #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#, with: "‹email›", options: .regularExpression)
        t = t.replacingOccurrences(of: #"\b[A-Za-z0-9_-]{24,}\b"#, with: "‹token›", options: .regularExpression)
        // "<id>.dns.example" where the first label is 6-16 hex or mixed digits+letters of an identifier shape, and more labels follow.
        t = t.replacingOccurrences(of: #"\b(?=[a-z0-9]*[0-9])(?=[a-z0-9]*[a-z])[a-z0-9]{6,16}\.(?=[a-z0-9-]+\.[a-z]{2,})"#, with: "‹id›.", options: .regularExpression)
        return t
    }
}

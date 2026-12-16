import CryptoKit
import Foundation

// MARK: Validators (Phase 2, batch A)

/// The validators a list server sent with the copy that was accepted (RFC 9110 §8.8). They are sent back as a conditional request
/// so an unchanged list costs a 304 and no body. Only header-safe values are kept: visible ASCII, bounded length.
public struct ListValidators: Codable, Sendable, Equatable {
    public var etag: String?
    public var lastModified: String?
    /// Where the validated copy was served: the resource of the response that carried them (`scope(of:)`). Conditional headers go
    /// only to a request for that same resource, never to another hop of a redirect chain. nil (a record from an older build): the
    /// list's own address.
    public var scope: String?
    public static let maxETag = 256
    public static let maxDate = 64
    /// The resource a response belongs to, for `scope`: host, port and path, and (F3-05) the query, which can
    /// select another resource behind the same path (`/download?list=strict`). The query is kept only as a SHA-256 digest (the
    /// first 16 bytes), so a token in a signed address is never stored. An address without a query has the form older records
    /// hold. A signed redirect target with a fresh token each time is therefore asked in full; its content is still recognised as
    /// unchanged by its digest, so nothing is compiled again.
    public static func scope(of url: URL) -> String {
        let base = "\((url.host(percentEncoded: false) ?? "").lowercased()):\(url.port ?? 443)\(url.path(percentEncoded: true))"
        guard let query = url.query(percentEncoded: true) else { return base }
        return base + "?" + SHA256.hash(data: Data(query.utf8)).prefix(16).map { String(format: "%02x", $0) }.joined()
    }
    public init(etag: String? = nil, lastModified: String? = nil) {
        self.etag = etag.flatMap { Self.clean($0, max: Self.maxETag, spaces: false) }
        self.lastModified = lastModified.flatMap { Self.clean($0, max: Self.maxDate, spaces: true) }
    }
    public var isEmpty: Bool { etag == nil && lastModified == nil }

    /// nil unless every character is visible ASCII (and a space, for dates), so a value can never inject a header line.
    static func clean(_ v: String, max: Int, spaces: Bool) -> String? {
        let t = v.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
        guard !t.isEmpty, t.utf8.count <= max, t.utf8.allSatisfy({ ($0 >= 0x21 && $0 <= 0x7E) || (spaces && $0 == 0x20) }) else { return nil }
        return t
    }

    /// The conditional request header for these validators. RFC 9110 §13.1.3: a server ignores If-Modified-Since when
    /// If-None-Match is present, so the date is sent only when there is no entity tag.
    public var requestHeaders: [(String, String)] {
        if let etag { return [("If-None-Match", etag)] }
        if let lastModified { return [("If-Modified-Since", lastModified)] }
        return []
    }

    /// RFC 9111 §4.3.4: a 304 freshens the stored validators; a field the 304 does not carry keeps its stored value.
    public func freshened(by v: ListValidators) -> ListValidators {
        var out = self
        if v.etag != nil { out.etag = v.etag }
        if v.lastModified != nil { out.lastModified = v.lastModified }
        return out
    }
}

/// What a conditional list request produced.
public enum ListFetchResult: Sendable, Equatable {
    /// A 200 with the whole body and the validators it was served with.
    case body(Data, ListValidators)
    /// A 304: the copy the validators belong to is still current.
    case notModified(ListValidators)
}

// MARK: List content identity

/// The identity of a list's rules, independent of its header, comments, blank lines, line endings and the spacing around each line.
///
/// SHA-256 over the list's rule lines in file order, each with surrounding spaces and tabs removed. Lines that are empty, comments
/// (`!`, `#`) or section headers (`[...]`) are left out. Two texts with the same digest have the same rule lines in the same order,
/// so they compile to the same rules with the same precedence and the same source. It needs no parse: Release measurement (Phase 2
/// batch A) showed a parse-based identity cost as much as the compile it was meant to avoid. The same rule spelled differently
/// (`127.0.0.1 x` instead of `0.0.0.0 x`, or with other spacing inside the line) counts as a change and simply compiles again.
///
/// P2-A05: lines end exactly where the parser ends them (`Character.isNewline`: LF, VT, FF, CR, NEL, U+2028, U+2029), so a rule after
/// a separator the parser honours is never hidden inside a comment line here. Only spaces and tabs are trimmed, a subset of what the
/// parser trims, and nothing inside a line is changed: equal digests always mean equal lines as the parser reads them.
public struct ListContent: Sendable, Equatable {
    /// Rule lines: lines that are not empty, comments or headers.
    public var rules: Int
    public var digest: String

    /// v3 (P2-A05): Unicode line separators; inner spacing kept as is.
    public static let schema = "dnsresolver.listcontent.v3"

    /// The length of the line separator at `i` (0: none), the separators `Character.isNewline` recognises in UTF-8.
    @inline(__always) static func separator(_ b: UnsafeBufferPointer<UInt8>, _ i: Int) -> Int {
        let c = b[i]
        if c >= 0x0A && c <= 0x0D { return 1 }
        if c == 0xC2, i + 1 < b.count, b[i + 1] == 0x85 { return 2 }
        if c == 0xE2, i + 2 < b.count, b[i + 1] == 0x80, b[i + 2] == 0xA8 || b[i + 2] == 0xA9 { return 3 }
        return 0
    }

    public static func analyze(_ text: String) -> ListContent {
        var h = SHA256()
        h.update(data: Data((schema + "\n").utf8))
        var lines = 0
        var buf: [UInt8] = []; buf.reserveCapacity(1 << 20)
        var text = text
        text.withUTF8 { b in
            let n = b.count
            var i = 0
            while i < n {
                var end = i, sep = 0
                while end < n { sep = separator(b, end); if sep > 0 { break }; end += 1 }
                var s = i, e = end
                while s < e, b[s] == 0x20 || b[s] == 0x09 { s += 1 }
                while e > s, b[e - 1] == 0x20 || b[e - 1] == 0x09 { e -= 1 }
                if s < e, b[s] != 0x21, b[s] != 0x23, b[s] != 0x5B {          // not "!", "#" or "["
                    buf.append(contentsOf: UnsafeBufferPointer(rebasing: b[s..<e]))
                    buf.append(0x0A)
                    lines += 1
                    if buf.count >= 1 << 20 { h.update(data: buf); buf.removeAll(keepingCapacity: true) }
                }
                i = end + max(sep, 1)
            }
        }
        if !buf.isEmpty { h.update(data: buf) }
        return ListContent(rules: lines, digest: h.finalize().map { String(format: "%02x", $0) }.joined())
    }

    /// P2-A02: the rules a list actually contributes to the filter: lines the parser accepts, less what a list may not do (rewrites
    /// are dropped by `RuleParser.blocklistOnly`). F3-01: distinct rules in force (`RuleParser.rulesInForce`), so a rule repeated
    /// many times, or rules a `$badfilter` switches off, do not stand in for the rules that were lost. Parses the whole text, so it
    /// is asked only for content that changed.
    public static func effectiveRules(_ text: String) -> Int {
        var rules: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(text, into: &rules, report: &rep)
        return RuleParser.rulesInForce(RuleParser.blocklistOnly(rules))
    }
}

// MARK: Per-list state

/// A downloaded update that was not accepted because the list lost most of its rules at once. It waits beside the lists, and the
/// accepted copy and its validators stay in force until the owner replaces it.
public struct HeldListUpdate: Codable, Sendable, Equatable {
    /// The rules the held copy would enforce and the rules the accepted copy enforces (P2-A02: effective rules; rule lines in a
    /// record written by an older build, which has no `lines`).
    public var rules: Int
    public var previousRules: Int
    public var fileDigest: String
    public var contentDigest: String
    public var validators: ListValidators
    public var at: Date
    /// Rule lines of the held copy (`ListContent.rules`); nil in a record from an older build.
    public var lines: Int? = nil
}

/// What is known about one list's saved copy and its last update attempts. Persisted with the lists (`ListStateFile`).
public struct ListRecord: Codable, Sendable, Equatable {
    public enum Outcome: String, Codable, Sendable {
        /// New rules were saved.
        case updated
        /// The server answered 304, or sent the same rules again.
        case unchanged
        /// The update failed and the saved copy is still used.
        case failedUsingCopy
        /// The update failed and there is no saved copy.
        case failedNoCopy
        /// The update lost most of the rules and was held back (`held`).
        case held
    }
    /// The address the validators belong to; a record for another address is not used.
    public var url: String
    public var validators = ListValidators()
    /// SHA-256 (hex) of the saved file the validators belong to. Validators are sent only while the file still has this digest.
    public var fileDigest: String?
    /// `ListContent.digest` of the saved file.
    public var contentDigest: String?
    /// `ListContent.rules` (rule lines) of the saved file.
    public var rules: Int = 0
    /// P2-A02: the rules the saved file enforces (`ListContent.effectiveRules`), which the shrink guard compares. nil until measured
    /// (a record from an older build, or a first copy saved from an import check): it is measured from the saved file when needed.
    public var effectiveRules: Int?
    public var lastAttempt: Date?
    /// The last time the source was confirmed current (a 200 that was accepted, a 304, or the same rules again).
    public var lastSuccess: Date?
    /// The last time the saved rules changed.
    public var lastChange: Date?
    public var outcome: Outcome?
    public var error: String?
    /// Failed attempts in a row (rounds, not retries).
    public var failures: Int = 0
    /// No automatic attempt before this (a server's Retry-After that was too long to wait for within a round).
    public var notBefore: Date?
    public var held: HeldListUpdate?
    public init(url: String) { self.url = url }
}

/// The records of every list, in one small JSON file next to the lists. A damaged or oversized file is ignored: the next update
/// then simply downloads in full.
public enum ListStateFile {
    public static let fileName = "list-state.json"
    public static let maxBytes = 1_000_000
    public static let maxRecords = 256
    public static func load(from dir: URL) -> [String: ListRecord] {
        guard let d = BoundedFile.read(dir.appendingPathComponent(fileName), limit: maxBytes),
              let v = try? JSONDecoder().decode([String: ListRecord].self, from: d), v.count <= maxRecords else { return [:] }
        return v
    }
    public static func save(_ records: [String: ListRecord], to dir: URL) throws {
        let e = JSONEncoder(); e.outputFormatting = .sortedKeys
        try e.encode(records).write(to: dir.appendingPathComponent(fileName), options: .atomic)
    }
}

// MARK: Updating one list

/// Updates one list: a conditional request with the accepted copy's validators, bounded retries for transient failures, validation,
/// a comparison of the rules (not the bytes), and a guard against a list that suddenly loses most of its rules. The saved copy is
/// replaced only by a valid list whose rules differ; anything else leaves it, and its validators, as they are.
public enum ListRefresher {
    public struct Options: Sendable {
        /// Attempts per list in one round, the first included.
        public var maxAttempts = 3
        public var baseDelay: Duration = .seconds(2)
        /// The longest wait between attempts within a round (a longer Retry-After ends the round for this list instead).
        public var maxWait: Duration = .seconds(30)
        /// The longest Retry-After honoured for the next automatic attempt.
        public static let maxDeferral: TimeInterval = 6 * 3600
        /// Shrink guard: a list that held at least `shrinkMinimum` rules and comes back with fewer than this fraction is held.
        public var shrinkFraction = 0.10
        public var shrinkMinimum = 100
        public init() {}
    }
    /// Injected for tests: the clock, the wait between attempts and the jitter factor (0.5…1.5).
    public struct Environment: Sendable {
        public var now: @Sendable () -> Date
        public var sleep: @Sendable (Duration) async throws -> Void
        public var jitter: @Sendable () -> Double
        public init(now: @escaping @Sendable () -> Date = { Date() },
                    sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) },
                    jitter: @escaping @Sendable () -> Double = { Double.random(in: 0.5...1.5) }) {
            self.now = now; self.sleep = sleep; self.jitter = jitter
        }
    }

    public static func savedFile(_ id: String, in dir: URL) -> URL { dir.appendingPathComponent("\(id).txt") }
    public static func heldFile(_ id: String, in dir: URL) -> URL { dir.appendingPathComponent("held", isDirectory: true).appendingPathComponent("\(id).txt") }
    /// Deletes a list's saved copy and any held update (a list the owner removed, including one removed while it was downloading).
    public static func removeFiles(_ id: String, in dir: URL) {
        try? FileManager.default.removeItem(at: savedFile(id, in: dir))
        try? FileManager.default.removeItem(at: heldFile(id, in: dir))
    }

    /// True for a failure that may pass on its own: no answer, a timeout, a failed lookup, a cut connection, or a server that is
    /// busy or failing (408, 429, 500, 502, 503, 504). Never for a refused certificate, a refused redirect, an http address, a
    /// list that is too large or not a list, a malformed reply, or any other status.
    public static func isTransient(_ e: Error) -> Bool {
        if e is CancellationError { return false }
        guard let f = e as? ListFetchError else { return true }        // a connection error from the network stack
        switch f {
        case .unreachable, .timedOut, .resolution: return true
        case .busy: return true
        case .status(let c): return [408, 500, 502, 504].contains(c)
        case .insecure, .tooLarge, .notAList, .redirectRefused, .notProtected, .certificate, .badResponse: return false
        }
    }

    /// Refreshes `source` into `dir`. Returns the new record; `changed` is true when the saved rules were replaced.
    /// Cancellation, or a download that lost its permission (`notProtected`), leaves the record as it was.
    public static func refresh(_ source: FilterListSource, in dir: URL, record old: ListRecord?, limit: Int,
                               transport: (any ListTransport)?, permit: @escaping ListFetcher.Permit,
                               deadline: ContinuousClock.Instant, options: Options = Options(), env: Environment = Environment()) async -> (record: ListRecord, changed: Bool) {
        var r = (old?.url == source.url) ? old! : ListRecord(url: source.url)
        let dest = savedFile(source.id, in: dir)
        // The validators and the recorded rules belong to one exact saved file; anything else on disk is not vouched for.
        let onDisk = FileManager.default.fileExists(atPath: dest.path) ? PolicyFingerprint.streamedDigest(dest, limit: ListFetcher.sizeLimit).map(hex) : nil
        if onDisk == nil || onDisk != r.fileDigest {
            r.validators = ListValidators(); r.fileDigest = nil; r.contentDigest = nil; r.rules = 0; r.effectiveRules = nil
        }
        let began = env.now()
        r.lastAttempt = began

        let result: ListFetchResult
        do {
            if let url = URL(string: source.url), url.isFileURL {
                switch BoundedFile.readOutcome(url, limit: limit) {
                case .data(let d): result = .body(d, ListValidators())
                case .tooLarge: throw ListFetchError.tooLarge
                case .unreadable: throw ListFetchError.notAList
                }
            } else {
                guard let url = URL(string: source.url) else { throw ListFetchError.insecure }
                guard let transport else { throw ListFetchError.notProtected }
                result = try await attempts(url, validators: r.validators.isEmpty ? nil : r.validators, transport: transport, limit: limit,
                                            permit: permit, deadline: deadline, options: options, env: env, record: &r)
            }
        } catch is CancellationError {
            return (old ?? ListRecord(url: source.url), false)
        } catch ListFetchError.notProtected {
            // The resolver is being switched: not the server's failure, and not counted as one.
            return (old ?? ListRecord(url: source.url), false)
        } catch {
            return (failed(r, error, hasCopy: onDisk != nil, env: env), false)
        }

        switch result {
        case .notModified(let v):
            r.validators = r.validators.freshened(by: v)
            confirm(&r, dest: dest, env: env)
            discardHeld(source.id, in: dir, record: &r)
            return (r, false)
        case .body(let data, let v):
            // Screening needs no parse. Content identical to the saved copy is recognised by its digest alone; only changed content
            // is parsed (P2-A02), and that parse is the check that it is a list at all.
            let text: String
            do { text = try ListFetcher.screen(data, limit: limit) }
            catch { return (failed(r, error, hasCopy: onDisk != nil, env: env), false) }
            let content = ListContent.analyze(text)
            var savedText: String?? = nil
            func saved() -> String? {
                if savedText == nil {
                    if onDisk != nil, case .data(let d) = BoundedFile.readOutcome(dest, limit: ListFetcher.sizeLimit) { savedText = .some(FilterTextDecoder.decode(d)) }
                    else { savedText = .some(nil) }
                }
                return savedText ?? nil
            }
            // The saved copy's identity, measured again when the record holds none or a different one (a copy saved by an older
            // build, or a digest of an older schema): a record never vouches for a digest the file itself does not have.
            if onDisk != nil, r.contentDigest != content.digest, let t = saved() {
                let c = ListContent.analyze(t)
                if c.digest != r.contentDigest { r.effectiveRules = nil }
                r.contentDigest = c.digest; r.rules = c.rules; r.fileDigest = onDisk
            }
            if onDisk != nil, r.contentDigest == content.digest {
                // Same rules in a different file (a new header, date or comment): the saved copy stays byte for byte, so nothing is
                // compiled or sent again. The new validators describe an equivalent copy.
                r.validators = v
                confirm(&r, dest: dest, env: env)
                discardHeld(source.id, in: dir, record: &r)
                return (r, false)
            }
            // P2-A02: what the update would enforce, not how many lines it has: lines the parser refuses and rules a list may not
            // carry (rewrites) do not count. Content with no such rule is not a list; content with far fewer than the saved copy is
            // held for the owner.
            let effective = ListContent.effectiveRules(text)
            guard effective > 0 else { return (failed(r, ListFetchError.notAList, hasCopy: onDisk != nil, env: env), false) }
            if onDisk != nil, r.effectiveRules == nil, let t = saved() { r.effectiveRules = ListContent.effectiveRules(t) }
            let previous = onDisk != nil ? (r.effectiveRules ?? 0) : 0
            let stored = Data(text.utf8)
            if previous >= options.shrinkMinimum, Double(effective) < Double(previous) * options.shrinkFraction {
                // Shrink guard: kept aside; the accepted copy and ITS validators stay, so the next request cannot be answered 304
                // for the copy that was held back.
                let file = heldFile(source.id, in: dir)
                do {
                    try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try stored.write(to: file, options: .atomic)
                } catch { return (failed(r, error, hasCopy: true, env: env), false) }
                r.held = HeldListUpdate(rules: effective, previousRules: previous, fileDigest: hex(PolicyFingerprint.digest(stored)),
                                        contentDigest: content.digest, validators: v, at: env.now(), lines: content.rules)
                r.outcome = .held; r.error = nil; r.failures = 0; r.notBefore = nil
                return (r, false)
            }
            do { try SavedList.store(stored, at: dest, limit: ListFetcher.sizeLimit) }
            catch { return (failed(r, error, hasCopy: onDisk != nil, env: env), false) }
            r.validators = v; r.fileDigest = hex(PolicyFingerprint.digest(stored)); r.contentDigest = content.digest; r.rules = content.rules
            r.effectiveRules = effective
            r.lastSuccess = env.now(); r.lastChange = r.lastSuccess
            r.outcome = .updated; r.error = nil; r.failures = 0; r.notBefore = nil
            discardHeld(source.id, in: dir, record: &r)
            return (r, true)
        }
    }

    /// Replaces the saved copy with the held update the owner accepted. Returns the new record, or nil when nothing is held or the
    /// held file is not the one recorded.
    /// Phase 2 (batch D): saves the copy downloaded for an import preview as the new list's first copy, with its record, so the list
    /// is not downloaded again right after the owner confirms it. `text` is the validated text (`ListFetcher.validateAndAnalyze`).
    public static func storeInitial(_ id: String, url: String, text: String, content: ListContent, validators: ListValidators, in dir: URL,
                                    now: Date = Date()) throws -> ListRecord {
        let stored = Data(text.utf8)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try SavedList.store(stored, at: savedFile(id, in: dir), limit: ListFetcher.sizeLimit)
        var r = ListRecord(url: url)
        r.validators = validators; r.fileDigest = hex(PolicyFingerprint.digest(stored)); r.contentDigest = content.digest; r.rules = content.rules
        r.lastAttempt = now; r.lastSuccess = now; r.lastChange = now; r.outcome = .updated
        return r
    }

    public static func acceptHeld(_ id: String, in dir: URL, record: ListRecord, now: Date = Date()) -> ListRecord? {
        guard let h = record.held else { return nil }
        let file = heldFile(id, in: dir)
        guard case .data(let d) = BoundedFile.readOutcome(file, limit: ListFetcher.sizeLimit), hex(PolicyFingerprint.digest(d)) == h.fileDigest,
              (try? SavedList.store(d, at: savedFile(id, in: dir), limit: ListFetcher.sizeLimit)) != nil else { return nil }
        try? FileManager.default.removeItem(at: file)
        var r = record
        r.validators = h.validators; r.fileDigest = h.fileDigest; r.contentDigest = h.contentDigest
        r.rules = h.lines ?? h.rules; r.effectiveRules = h.lines == nil ? nil : h.rules
        r.lastSuccess = now; r.lastChange = now; r.outcome = .updated; r.error = nil; r.held = nil
        return r
    }

    /// The owner keeps the current copy: the held update is deleted. A later update that is still that small is held again.
    public static func discardHeld(_ id: String, in dir: URL, record: inout ListRecord) {
        guard record.held != nil || FileManager.default.fileExists(atPath: heldFile(id, in: dir).path) else { return }
        try? FileManager.default.removeItem(at: heldFile(id, in: dir))
        record.held = nil
        if record.outcome == .held { record.outcome = .unchanged }
    }

    // MARK: Internals

    private static func attempts(_ url: URL, validators: ListValidators?, transport: any ListTransport, limit: Int, permit: @escaping ListFetcher.Permit,
                                 deadline: ContinuousClock.Instant, options: Options, env: Environment, record: inout ListRecord) async throws -> ListFetchResult {
        var attempt = 1
        while true {
            guard ContinuousClock.now < deadline else { throw ListFetchError.timedOut }      // the round's overall deadline
            do {
                // An attempt already under way is also held to the deadline: it ends there, whatever the server is doing.
                return try await bounded(by: deadline) {
                    try await ListFetcher.download(url, validators: validators, transport: transport, limit: limit, permit: permit)
                }
            } catch {
                var after: Int? = nil
                if case ListFetchError.busy(_, let a?) = error { after = a }
                // The server said when to come back: whenever this round gives up on it (the last attempt, a wait past what the
                // round allows), the list is not tried again before then.
                func deferred() -> Error {
                    if let after { record.notBefore = env.now().addingTimeInterval(min(TimeInterval(after), Options.maxDeferral)) }
                    return error
                }
                guard isTransient(error), attempt < options.maxAttempts else { throw deferred() }
                var wait = options.baseDelay * (1 << (attempt - 1)) * env.jitter()
                if let after {
                    // A wait longer than this round allows defers the list instead of holding the update.
                    guard Duration.seconds(after) <= options.maxWait else { throw deferred() }
                    wait = .seconds(after)
                }
                wait = min(wait, options.maxWait)
                guard ContinuousClock.now + wait < deadline else { throw deferred() }
                try await env.sleep(wait)
                attempt += 1
            }
        }
    }

    /// `op`, or `ListFetchError.timedOut` at `deadline`, whichever comes first. The answer does not wait for an operation that
    /// does not stop when cancelled; it is cancelled and its result is dropped.
    static func bounded<T: Sendable>(by deadline: ContinuousClock.Instant, _ op: @escaping @Sendable () async throws -> T) async throws -> T {
        let race = Race<T>()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<T, Error>) in
                let work = Task { do { race.finish(.success(try await op())) } catch { race.finish(.failure(error)) } }
                let timer = Task {
                    do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
                    race.finish(.failure(ListFetchError.timedOut))
                }
                race.start(c, [work, timer])
            }
        } onCancel: { race.finish(.failure(CancellationError())) }
    }

    /// One result for `bounded`: the first to finish resumes the caller and cancels the rest; a finish before `start` is kept.
    final class Race<T: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private var waiting: CheckedContinuation<T, Error>?
        private var early: Result<T, Error>?
        private var tasks: [Task<Void, Never>] = []
        private var done = false
        func start(_ c: CheckedContinuation<T, Error>, _ t: [Task<Void, Never>]) {
            lock.lock()
            if let e = early { lock.unlock(); t.forEach { $0.cancel() }; c.resume(with: e); return }
            waiting = c; tasks = t
            lock.unlock()
        }
        func finish(_ r: Result<T, Error>) {
            lock.lock()
            guard !done else { lock.unlock(); return }
            done = true
            guard let c = waiting else { early = r; lock.unlock(); return }
            waiting = nil
            let t = tasks; tasks = []
            lock.unlock()
            t.forEach { $0.cancel() }
            c.resume(with: r)
        }
    }

    private static func confirm(_ r: inout ListRecord, dest: URL, env: Environment) {
        let now = env.now()
        r.lastSuccess = now; r.outcome = .unchanged; r.error = nil; r.failures = 0; r.notBefore = nil
        // The file's date is when the list was last confirmed current (older builds decide staleness by it).
        try? FileManager.default.setAttributes([.modificationDate: now], ofItemAtPath: dest.path)
    }

    private static func failed(_ old: ListRecord, _ e: Error, hasCopy: Bool, env: Environment) -> ListRecord {
        var r = old
        r.outcome = hasCopy ? .failedUsingCopy : .failedNoCopy
        r.error = (e as? LocalizedError)?.errorDescription ?? "The list server could not be reached."
        r.failures += 1
        return r
    }

    static func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
}

// MARK: Automatic refresh timing

/// How often lists are refreshed automatically. Daily by default.
public enum ListRefreshInterval: String, Codable, Sendable, CaseIterable, Identifiable {
    case off, hours12, daily, days3, weekly
    public var id: String { rawValue }
    public var seconds: TimeInterval? {
        switch self { case .off: nil; case .hours12: 12 * 3600; case .daily: 24 * 3600; case .days3: 72 * 3600; case .weekly: 7 * 24 * 3600 }
    }
    public var title: String {
        switch self { case .off: "Off"; case .hours12: "Every 12 hours"; case .daily: "Daily"; case .days3: "Every 3 days"; case .weekly: "Weekly" }
    }
}

/// When each list is next due. One plan for all lists: the caller sleeps until the earliest due time, never on a fixed tick.
public enum ListSchedule {
    /// After a failed round the next attempt waits 1 h, then 2 h, 4 h… never longer than the interval itself.
    public static func backoff(failures: Int, interval: TimeInterval) -> TimeInterval {
        guard failures > 0 else { return interval }
        return min(interval, 3600 * pow(2, Double(min(failures - 1, 16))))
    }

    /// When `record` is next due (nil record or never fetched: now).
    public static func due(_ record: ListRecord?, interval: TimeInterval, now: Date) -> Date {
        guard let r = record, let attempt = r.lastAttempt else { return now }
        var next: Date
        if r.failures > 0 { next = attempt.addingTimeInterval(backoff(failures: r.failures, interval: interval)) }
        else { next = (r.outcome == .held ? attempt : (r.lastSuccess ?? attempt)).addingTimeInterval(interval) }
        if let nb = r.notBefore, nb > next { next = nb }
        // A clock set back must not push the next update past one interval from now.
        return min(next, now.addingTimeInterval(interval))
    }

    /// The remote lists among `sources` that are due at `now`.
    public static func dueLists(_ sources: [FilterListSource], records: [String: ListRecord], interval: TimeInterval, now: Date) -> [String] {
        sources.filter { s in isRemote(s) && due(record(s, records), interval: interval, now: now) <= now }.map(\.id)
    }

    /// The record for `s`, only while it belongs to the same address.
    static func record(_ s: FilterListSource, _ records: [String: ListRecord]) -> ListRecord? {
        records[s.id].flatMap { $0.url == s.url ? $0 : nil }
    }

    /// The earliest due time among the remote lists in `sources`, or nil when there are none.
    public static func nextDue(_ sources: [FilterListSource], records: [String: ListRecord], interval: TimeInterval, now: Date) -> Date? {
        sources.filter(isRemote).map { s in due(record(s, records), interval: interval, now: now) }.min()
    }

    public static func isRemote(_ s: FilterListSource) -> Bool { URL(string: s.url)?.isFileURL != true }

    /// The records to plan with: a list saved by an older build has a copy but no record yet, so its copy's date stands in for its
    /// last confirmation (it keeps the schedule it had instead of becoming due at once).
    public static func planningRecords(_ sources: [FilterListSource], records: [String: ListRecord], savedDate: (String) -> Date?) -> [String: ListRecord] {
        var out = records
        for s in sources where record(s, records) == nil {
            guard let d = savedDate(s.id) else { continue }
            var r = ListRecord(url: s.url); r.lastAttempt = d; r.lastSuccess = d; r.outcome = .unchanged
            out[s.id] = r
        }
        return out
    }
}

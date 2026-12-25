import DNSCore
import Foundation

/// What the owner's working filter was built from: how many rules each list contributed. A list that was in the filter now protecting
/// the owner must not disappear from the next one without the owner being told, so the next build compares against this.
public struct LastGoodFilter: Codable, Equatable, Sendable {
    public var rulesPerList: [String: Int] = [:]
    public init(rulesPerList: [String: Int] = [:]) { self.rulesPerList = rulesPerList }

    public static func load(from dir: URL) -> LastGoodFilter {
        guard let d = try? Data(contentsOf: dir.appendingPathComponent("last-good.json")), d.count < 1_000_000,
              let v = try? JSONDecoder().decode(LastGoodFilter.self, from: d) else { return LastGoodFilter() }
        return v
    }
    public func save(to dir: URL) throws {
        try PrivateFiles.write(JSONEncoder().encode(self), to: dir.appendingPathComponent("last-good.json"))
    }
}

/// Phase 2 (batch D): which saved copy of each list was inside the last full policy the extension acknowledged, for the Lists
/// screen ("in use" or "not in use yet"). For display only: it never decides whether to compile or publish (that is
/// `AppliedPolicyRecord`, which is removed before every publication; this one is kept, so a failed publication can be shown).
public struct AppliedListCopies: Codable, Equatable, Sendable {
    /// SHA-256 (hex) of each list's saved copy compiled into that policy, by list id; a list without a copy is absent.
    public var digests: [String: String]
    /// The policy version the extension acknowledged.
    public var version: UInt64
    public var at: Date
    public init(digests: [String: String], version: UInt64, at: Date) { self.digests = digests; self.version = version; self.at = at }

    static let fileName = "applied-lists.json"
    public static func load(from dir: URL) -> AppliedListCopies? {
        guard let d = BoundedFile.read(dir.appendingPathComponent(fileName), limit: 1_000_000) else { return nil }
        return try? JSONDecoder().decode(AppliedListCopies.self, from: d)
    }
    public func save(to dir: URL) throws { try PrivateFiles.write(JSONEncoder().encode(self), to: dir.appendingPathComponent(Self.fileName)) }

    /// What the extension holds for list `id`, for `ListHealth.Facts.appliedDigest`: nil (unknown) unless the extension reports this
    /// policy's version or a later one; then the copy's digest, or `.some(nil)` when that policy had no copy of the list.
    public func held(_ id: String, extensionVersion: UInt64?) -> String?? {
        guard let v = extensionVersion, v >= version, version > 0 else { return nil }
        return .some(digests[id])
    }
}

/// Decides whether a finished build may still be published. Every settings change (and every newer publish) starts a new generation;
/// a build or retry that began in an older one has nothing to publish.
public final class PublishGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var generation = 0
    public init() {}
    /// Call when the settings or lists change. Anything built before this is now stale.
    public func invalidate() { lock.withLock { generation += 1 } }
    /// Taken when a build starts.
    public func ticket() -> Int { lock.withLock { generation } }
    public func isCurrent(_ ticket: Int) -> Bool { lock.withLock { ticket == generation } }
}

/// Reads a cached list without ever holding more than `limit` bytes: the size is checked before the read, and the read itself stops
/// one byte past the limit (a file that grows between the two checks is still caught).
public enum BoundedFile {
    public enum Outcome: Sendable { case data(Data), tooLarge, unreadable }
    /// Reads at most `limit` bytes and reports a file that holds more as `.tooLarge`, counting the bytes actually read (a file that grows
    /// between a size check and the read is still bounded).
    public static func readOutcome(_ url: URL, limit: Int) -> Outcome {
        guard limit >= 0, let h = try? FileHandle(forReadingFrom: url) else { return .unreadable }
        defer { try? h.close() }
        guard let d = read(h, upTo: limit + 1) else { return .unreadable }
        return d.count > limit ? .tooLarge : .data(d)
    }
    public static func read(_ url: URL, limit: Int) -> Data? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path), let size = attrs[.size] as? Int, size <= limit,
              let h = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? h.close() }
        guard let d = read(h, upTo: limit + 1), d.count <= limit else { return nil }
        return d
    }
    /// FileHandle hands its bytes back autoreleased, so without a pool of its own they outlive the caller's last use until the
    /// thread's pool drains. The extension's start runs on a queue whose pool drained only when the app next talked to it: the
    /// whole saved policy (about 11 MB) stayed alive for as long as the app was closed (Phase 7 Batch 7E).
    private static func read(_ h: FileHandle, upTo count: Int) -> Data? {
        autoreleasepool { try? h.read(upToCount: count) }
    }
}

/// Every publication of the filter and its settings to the extension, runtime-only changes included, goes through one of these.
/// Versions come from a counter kept next to the lists and raised to whatever the extension itself reports, never from the wall clock,
/// so they cannot go backwards when the clock is changed or the app is relaunched while the extension keeps running.
public final class PolicyPublisher: @unchecked Sendable {
    public enum Outcome: Equatable, Sendable {
        case applied
        case failed(String)
        /// The settings changed while this was being sent: whatever happened to it is not news, and nothing follows from it.
        case superseded
    }
    /// What the extension replies to a publication older than the one it holds. Shared so the app can recognise it.
    public static let staleReply = "A newer filter was already applied; this older one was ignored."
    /// What the extension replies when it cannot keep part of its policy because the saved copy is damaged (A45-03). The app then
    /// publishes the whole policy.
    public static let fullPolicyRequiredReply = "The saved filter in the extension is damaged; the whole filter is needed. Nothing was changed."
    public typealias Send = @Sendable (_ filter: Data?, _ runtime: FilterSettings.Runtime, _ version: UInt64) async -> String?

    private let url: URL
    private let publishGuard: PublishGuard
    private let extensionVersion: @Sendable () async -> UInt64?
    private let send: Send
    private let lock = NSLock()
    private var last: UInt64

    public init(directory: URL, publishGuard: PublishGuard, extensionVersion: @escaping @Sendable () async -> UInt64?, send: @escaping Send) {
        url = directory.appendingPathComponent("policy-version")
        self.publishGuard = publishGuard; self.extensionVersion = extensionVersion; self.send = send
        last = (try? String(contentsOf: url, encoding: .utf8)).flatMap { UInt64($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0
    }

    private func next(floor: UInt64?) -> UInt64 {
        lock.withLock {
            last = max(last, floor ?? 0) + 1
            _ = try? PrivateFiles.write(Data(String(last).utf8), to: url)
            return last
        }
    }

    /// The highest version this app has issued (persisted): no extension state newer than this can have come from it.
    public var lastIssued: UInt64 { lock.withLock { last } }

    /// The version of the last publication the extension acknowledged (0 before any), whether or not it was later superseded.
    public var lastApplied: UInt64 { lock.withLock { applied } }
    private var applied: UInt64 = 0

    /// `filter == nil` publishes the settings alone (the extension keeps its filter). The version is taken at the moment of sending,
    /// after the ticket has been checked, so a later publication always carries a later version.
    public func publish(filter: Data?, runtime: FilterSettings.Runtime, ticket: Int) async -> Outcome {
        guard publishGuard.isCurrent(ticket) else { return .superseded }
        var floor = await extensionVersion()
        guard publishGuard.isCurrent(ticket) else { return .superseded }
        var version = next(floor: floor)
        var reply = await send(filter, runtime, version)
        if reply == Self.staleReply, publishGuard.isCurrent(ticket) {
            // The extension holds a newer version than this app knew of (it was restarted or reinstalled, or the counter was lost):
            // learn it and publish this, still the latest intent, once more.
            floor = await extensionVersion()
            if floor != nil, publishGuard.isCurrent(ticket) { version = next(floor: floor); reply = await send(filter, runtime, version) }
        }
        if reply == nil { lock.withLock { applied = max(applied, version) } }       // the extension holds it, superseded or not
        guard publishGuard.isCurrent(ticket) else { return .superseded }
        return reply.map { .failed($0) } ?? .applied
    }
}

/// The aggregate memory bound for filter lists, decided from sizes alone: no list is read into memory to find out that they do not fit.
public struct ListBudget: Sendable {
    public private(set) var used = 0
    public init() {}
    /// What is left of the aggregate bound.
    public var remaining: Int { max(0, FilterAssembler.maxTotalBytes - used) }
    /// The most a download of one list may be, given what the other enabled lists already occupy on disk.
    public static func downloadLimit(othersOnDisk: Int) -> Int {
        max(0, min(ListFetcher.sizeLimit, FilterAssembler.maxTotalBytes - max(0, othersOnDisk)))
    }
    /// Takes `bytes` from the budget, or refuses (adding nothing) when they would not fit.
    public mutating func admit(_ bytes: Int) -> Bool {
        let (sum, overflow) = used.addingReportingOverflow(max(0, bytes))
        guard !overflow, sum <= FilterAssembler.maxTotalBytes else { return false }
        used = sum; return true
    }
}

/// Tracks list changes against what the extension has acknowledged, so a settings-only edit can never discard a list change that is
/// still owed: every list edit raises `revision`; only a successful, acknowledged publication of a build made at or after that
/// revision lowers the debt.
public struct ListIntent: Sendable {
    public enum Action: Sendable, Equatable { case pushSettingsOnly, rebuild }
    public private(set) var revision = 0
    public private(set) var published = 0
    public init() {}
    /// The revision a build started now would cover.
    public var snapshot: Int { revision }
    public var isDirty: Bool { published < revision }
    public var nextAction: Action { isDirty ? .rebuild : .pushSettingsOnly }
    public mutating func listsEdited() { revision += 1 }
    /// Records that a build made from `revision` was applied; never runs ahead of the edits that exist, never goes backwards.
    public mutating func acknowledged(_ revision: Int) { published = max(published, min(revision, self.revision)) }
}

/// D36-03: which filter the app may describe as active. A newly built candidate is pending until the extension acknowledges a full
/// publication of that same candidate; an acknowledgement of an older candidate, or a later settings-only publication with a higher
/// version, never makes a newer, unacknowledged build look applied. The rule count shown is the extension's own report.
public struct FilterAttribution: Sendable, Equatable {
    public private(set) var candidateRules = 0
    public private(set) var candidatePending = false
    /// The version of the last FULL filter publication the extension acknowledged (nil before any).
    public private(set) var acknowledgedVersion: UInt64?
    private var candidate = 0
    public init() {}
    /// The token of the newest candidate (pass it back with its acknowledgement).
    public var currentToken: Int { candidate }
    /// A new candidate was built: it is pending until its own full publication is acknowledged.
    @discardableResult public mutating func built(rules: Int) -> Int {
        candidate += 1; candidateRules = rules; candidatePending = true
        return candidate
    }
    /// The extension acknowledged the full publication of candidate `token` at `fullVersion`.
    public mutating func acknowledged(token: Int, fullVersion: UInt64) {
        acknowledgedVersion = max(acknowledgedVersion ?? 0, fullVersion)
        if token == candidate { candidatePending = false }
    }
    /// True only when the newest candidate was acknowledged and the extension reports holding at least that publication.
    public func inSync(extensionVersion: UInt64?) -> Bool {
        guard !candidatePending, let a = extensionVersion, let b = acknowledgedVersion else { return false }
        return a >= b
    }
}

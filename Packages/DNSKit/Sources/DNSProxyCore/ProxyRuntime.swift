import CryptoKit
import DNSCore
import DNSFilterCore
import Foundation
import Network
#if os(macOS)
import SystemConfiguration
#endif

/// The app ⇄ extension control surface (XPC). Every call is validated; nothing here carries query data.
@objc public protocol DNSProxyControlProtocol {
    func fetchStats(reply: @escaping (Data?) -> Void)
    /// JSON-encoded `FilterSettings.Runtime`.
    func applyRuntime(_ json: Data, reply: @escaping (String?) -> Void)
    /// A `FilterBlob`. Replies nil on success, otherwise why it was rejected (the previous filter stays active).
    func applyFilter(_ blob: Data, reply: @escaping (String?) -> Void)
    func resetStats(reply: @escaping () -> Void)
    /// Protocol version 3. A `FilterBlob` and the JSON `FilterSettings.Runtime` that belong with it, applied together or not at all.
    /// `version` only grows (the app takes it from a monotonic clock): an older bundle than the one in force is refused, so a slow
    /// publish that finishes late can never replace a newer one. Replies nil on success, otherwise why not.
    func applyPolicy(filter: Data, runtime: Data, version: UInt64, reply: @escaping (String?) -> Void)
    /// JSON-encoded `DNSProxyConfiguration`: the resolver to send queries to. NetworkExtension does not restart a running proxy
    /// when its saved configuration changes, so the app pushes the new upstream here.
    func applyUpstream(_ json: Data, reply: @escaping (String?) -> Void)

    // Protocol version 2.
    /// Handshake. The app sends its protocol version; the extension replies with a JSON `ProxyHello` (always), and the app
    /// refuses to continue when the versions differ.
    func hello(clientVersion: Int, reply: @escaping (Data?) -> Void)
    /// Verifies the new resolver over its own encrypted transport, then replaces the running one atomically. The reply is a JSON
    /// `UpstreamSwitchAck` echoing `generation`. A failed switch leaves the previous resolver untouched.
    func switchUpstream(_ json: Data, generation: UInt64, reply: @escaping (Data?) -> Void)
    /// JSON `ProxyStatusReport`.
    func fetchStatus(reply: @escaping (Data?) -> Void)

    // Protocol version 4.
    /// JSON `[ConditionalForwarder]`: encrypted resolvers for private domains (split DNS without plaintext). Each is checked
    /// against the strict policy and verified over its own transport; all are applied together, or none. Reply: JSON `ForwardersAck`.
    func setForwarders(_ json: Data, reply: @escaping (Data?) -> Void)

    // Protocol version 5 (Phase 1).
    /// The rule tester: a JSON `RuleInspectionRequest`, decided against the filter, settings and routing in force now. Reply: JSON
    /// `RuleInspection` with the policy version and digest it was decided under. On demand only; nothing is recorded.
    func inspect(_ request: Data, reply: @escaping (Data?) -> Void)

    // Protocol version 6 (Phase 4).
    /// JSON `RouteVerificationRequest`: checks a resolver before a route to it is saved, over its own encrypted transport, with a
    /// client of its own that is closed afterwards. Changes nothing in force. Reply: JSON `RouteVerificationAck`.
    func verifyRoute(_ request: Data, reply: @escaping (Data?) -> Void)
    /// JSON `RoutingPolicy`: the routes and resolver settings in force (an empty policy when there are none). Read only: the app
    /// compares it with what it shows, adopts the resolver settings verified by an earlier version, and republishes when they differ.
    func fetchRouting(reply: @escaping (Data?) -> Void)

    // Protocol version 7 (Phase 6 Batch C). Optional in the protocol so test doubles of the earlier calls need not implement them;
    // the extension always does.
    /// The lookup tool: a JSON `DiagnosticLookupRequest`, resolved through the running pipeline. One at a time, at most
    /// `DiagnosticLookupGate.perMinute` a minute. Reply: JSON `DiagnosticLookupResult` (always, with a status). Nothing is kept (while
    /// query inspection runs, the lookup appears in it, marked as the lookup tool's).
    @objc optional func lookup(_ request: Data, reply: @escaping (Data?) -> Void)
    /// Cancels the running lookup with this id. Reply: true when it was running.
    @objc optional func cancelLookup(_ id: UInt64, reply: @escaping (Bool) -> Void)
    /// Query inspection (Phase 6 Batch D): a JSON `QueryInspectionRequest` (start, stop, clear, fetch). Reply: JSON
    /// `QueryInspectionSnapshot`, or nil for a request that is oversized or unreadable. Entries leave the extension only here.
    /// A capture belongs to the connection that sent Start, and ends with it (the app keeps that connection open while it captures).
    @objc optional func inspection(_ request: Data, reply: @escaping (Data?) -> Void)
}

/// Persists the last good filter and runtime settings so protection survives reboots without the app running.
/// Writes happen only when the app pushes a change, never per query.
public final class ProxyStore: @unchecked Sendable {
    private let dir: URL
    private let writer: (@Sendable (Data, URL) throws -> Void)?
    /// `writer` is a test seam for disk failures; production writes atomically (a temporary file, then a rename).
    public init(directory: URL, writer: (@Sendable (Data, URL) throws -> Void)? = nil) { dir = directory; self.writer = writer }

    public static var systemDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .localDomainMask)[0].appendingPathComponent("DNS Resolver Proxy", isDirectory: true)
    }

    /// The store is root-only (0700 in a directory only root can write to). A symbolic link, or a store that is not a directory,
    /// is refused: the save fails and what is already in force stays in force.
    private func ensure() throws {
        try PrivateFiles.prepareDirectory(dir)
        PrivateFiles.secureOnce(dir)
    }
    /// Tightens files an older build left readable, once; later calls cost one lstat. Never deletes or rewrites anything.
    @discardableResult
    public func secureExistingFiles() -> PrivateFiles.Tightening { PrivateFiles.secureOnce(dir) }
    /// Private files: the filter holds the user's own rules and upstream.json may hold a profile identifier.
    private func put(_ data: Data, to url: URL) throws {
        if let writer { try writer(data, url); PrivateFiles.makePrivate(url) } else { try PrivateFiles.write(data, to: url) }
    }
    private var filterURL: URL { dir.appendingPathComponent("filter.bin") }
    private var previousURL: URL { dir.appendingPathComponent("filter.prev.bin") }
    private var runtimeURL: URL { dir.appendingPathComponent("runtime.json") }

    public func saveFilter(_ blob: Data) throws {
        try ensure()
        if FileManager.default.fileExists(atPath: filterURL.path) {
            try? FileManager.default.removeItem(at: previousURL)
            if (try? FileManager.default.copyItem(at: filterURL, to: previousURL)) != nil { PrivateFiles.makePrivate(previousURL) }
        }
        try put(blob, to: filterURL)
    }

    /// The saved filter, falling back to the previous good copy if the latest is damaged.
    public func loadFilter() -> CompiledFilter? {
        for url in [filterURL, previousURL] {
            if let d = try? Data(contentsOf: url), let f = try? FilterBlob.decode(d) { return f }
        }
        return nil
    }


    // MARK: One persisted policy generation

    /// A filter, its settings and the version they were published under, saved and loaded as one unit.
    public struct PersistedPolicy: Equatable, Sendable {
        public var version: UInt64
        /// A `FilterBlob`, or empty when no filter was ever published.
        public var filter: Data
        /// JSON `FilterSettings.Runtime`; empty only for a policy migrated from the two separate files of an older build.
        public var runtime: Data
    }
    /// The largest envelope ever read: the filter bound plus its header, settings and checksum. A bigger file is damage, not data.
    static let maxEnvelope = (512 << 20) + FilterSettings.Runtime.maxEncodedBytes + 64
    private func readEnvelope(_ url: URL) -> Data? { BoundedFile.read(url, limit: Self.maxEnvelope) }
    private var policyURL: URL { dir.appendingPathComponent("policy.bin") }
    private var previousPolicyURL: URL { dir.appendingPathComponent("policy.prev.bin") }
    private static let magic = Data("DNSPOL01".utf8)

    /// magic (8) | version (8) | filter length (4) | settings length (4) | filter | settings | SHA-256 of everything before it (32).
    static func encodePolicy(_ p: PersistedPolicy) -> Data {
        var d = magic
        func be(_ v: UInt64, _ n: Int) { for i in stride(from: n - 1, through: 0, by: -1) { d.append(UInt8((v >> (8 * UInt64(i))) & 0xFF)) } }
        be(p.version, 8); be(UInt64(p.filter.count), 4); be(UInt64(p.runtime.count), 4)
        d.append(p.filter); d.append(p.runtime)
        d.append(Data(SHA256.hash(data: d)))
        return d
    }

    /// The generation in `data`, only if it is complete: the checksum holds, both parts are valid, and nothing is left over.
    static func decodePolicy(_ data: Data, validateFilter: Bool = true) -> PersistedPolicy? {
        decodePolicyAndFilter(data, validateFilter: validateFilter)?.policy
    }

    /// `decodePolicy`, also returning the filter it decoded to validate it (nil when the filter is empty or was not validated), so a
    /// start decodes the filter once (Phase 7 Batch 7C). The parts are slices of `data`: nothing is copied but the small settings.
    static func decodePolicyAndFilter(_ data: Data, validateFilter: Bool = true) -> (policy: PersistedPolicy, filter: CompiledFilter?)? {
        let d = data.startIndex == 0 ? data : Data(data)     // a base index of 0, copied only when given a slice
        guard d.count >= 8 + 8 + 4 + 4 + 32, d.prefix(8) == magic else { return nil }
        func be(_ at: Int, _ n: Int) -> UInt64 { d[at..<at + n].reduce(0) { $0 << 8 | UInt64($1) } }
        let version = be(8, 8), fl = Int(be(16, 4)), rl = Int(be(20, 4))
        guard fl >= 0, rl >= 0, fl <= 512 << 20, rl < FilterSettings.Runtime.maxEncodedBytes, d.count == 24 + fl + rl + 32 else { return nil }
        guard Data(SHA256.hash(data: d.prefix(d.count - 32))) == d.suffix(32) else { return nil }
        let filter = d[24..<24 + fl], runtime = Data(d[24 + fl..<24 + fl + rl])
        var decoded: CompiledFilter? = nil
        if validateFilter, !filter.isEmpty {
            guard let f = try? FilterBlob.decode(filter) else { return nil }
            decoded = f
        }
        guard (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: runtime)) != nil else { return nil }
        return (PersistedPolicy(version: version, filter: filter, runtime: runtime), decoded)
    }

    /// Why a policy change was not saved (nothing was written and the policy in force is unchanged).
    public enum PolicyStoreError: Error, Equatable, LocalizedError {
        /// A change that keeps part of the policy (settings only, or filter only) found no sound saved copy of the generation in force to
        /// keep that part from: the latest file is damaged or missing, or it is not the generation in force. The whole policy is needed.
        case baselineUnavailable
        public var errorDescription: String? { "the saved policy it would keep is damaged or is not the one in force" }
    }

    /// Saves one generation in a single atomic write. A nil `filter` or `runtime` keeps the stored one (a settings-only or filter-only
    /// change), so a toggle never recompiles or rewrites the lists. The previous complete generation is kept next to it as the fallback.
    ///
    /// A45-03: the part that is kept comes only from the latest saved generation, read and checksum-verified once, and, when
    /// `expectedVersion` is given, only if that generation is the one in force. If the latest file is damaged or missing, the older
    /// fallback is never used to fill in the kept part (it may hold another filter, or none): the change is refused with
    /// `baselineUnavailable` and the caller asks for the whole policy. Only when no envelope was ever saved (a fresh install, or the
    /// separate files of an older build) does a partial change start from those files or from nothing.
    public func savePolicy(filter: Data?, runtime: Data?, version: UInt64, expectedVersion: UInt64? = nil) throws {
        try ensure()
        if filter == nil, writer == nil, saveKeepingFilter(runtime: runtime, version: version, expectedVersion: expectedVersion) { return }
        let fm = FileManager.default
        let latest = readEnvelope(policyURL).flatMap { Self.decodePolicy($0, validateFilter: false) }
        var stored: PersistedPolicy? = nil
        if filter == nil || runtime == nil {
            if let latest { stored = latest }
            else if fm.fileExists(atPath: policyURL.path) || fm.fileExists(atPath: previousPolicyURL.path) { throw PolicyStoreError.baselineUnavailable }
            else { stored = loadPolicy() }
            if let expectedVersion, (stored?.version ?? 0) != expectedVersion { throw PolicyStoreError.baselineUnavailable }
        }
        let keptRuntime = stored.map(\.runtime).flatMap { $0.isEmpty ? nil : $0 }
        let defaultRuntime = (try? JSONEncoder().encode(FilterSettings.Runtime(enabled: false, blockMode: .nullAddress, cacheEnabled: true))) ?? Data()
        let bytes = Self.encodePolicy(PersistedPolicy(version: version, filter: filter ?? stored?.filter ?? Data(), runtime: runtime ?? keptRuntime ?? defaultRuntime))
        if latest != nil { keepLatestAsFallback() }           // never replace a good fallback with a damaged file
        try put(bytes, to: policyURL)
    }

    /// Copies the sound latest generation to the fallback name with one atomic rename, so an interruption leaves either the old
    /// fallback or the new one, never a partial copy and never none.
    private func keepLatestAsFallback() {
        let fm = FileManager.default
        let tmp = dir.appendingPathComponent("policy.prev.tmp")
        try? fm.removeItem(at: tmp)
        guard (try? fm.copyItem(at: policyURL, to: tmp)) != nil else { return }
        PrivateFiles.makePrivate(tmp)                         // owner-only before it takes the fallback name
        if rename(tmp.path, previousPolicyURL.path) != 0 { try? fm.removeItem(at: tmp) }
    }

    /// Test seam for `saveKeepingFilter`: called at each step ("cloned", "checked", "written"); false stops there as a failure would.
    var keepingFilterStep: (@Sendable (String) -> Bool)?

    /// Phase 7 Batch 7D: a change that keeps the latest generation's filter (settings only, or the same filter again), saved without
    /// writing the filter again. The latest file is cloned (APFS copy-on-write: the clone shares the filter's blocks), the clone's
    /// header, settings and checksum are replaced, the clone is flushed and renamed over the latest. The file format, the fallback
    /// copy and the single atomic rename are those of a full save; only the blocks that change are written.
    ///
    /// The latest is verified in the same pass that computes the new checksum (the filter is read in 1 MB pieces, never held whole),
    /// so a damaged latest, or one that is not the generation in force, is never kept (A45-03). `runtime` nil keeps the settings too
    /// (only the version changes). Any failure, or a file system without clones, returns false with nothing changed (the unfinished
    /// clone is removed), and `savePolicy` then takes the full path, which refuses or writes exactly as before.
    private func saveKeepingFilter(runtime: Data?, version: UInt64, expectedVersion: UInt64?) -> Bool {
        let fm = FileManager.default
        let tmp = dir.appendingPathComponent("policy.next.tmp")
        try? fm.removeItem(at: tmp)                           // left by an earlier save that was interrupted
        guard clonefile(policyURL.path, tmp.path, UInt32(CLONE_NOFOLLOW)) == 0 else { return false }
        var renamed = false
        defer { if !renamed { try? fm.removeItem(at: tmp) } }
        guard keepingFilterStep?("cloned") ?? true else { return false }
        let fd = open(tmp.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return false }
        let size = Int(st.st_size)
        func read(_ offset: Int, _ count: Int) -> Data? {
            var d = Data(count: count)
            let got = d.withUnsafeMutableBytes { pread(fd, $0.baseAddress, count, off_t(offset)) }
            return got == count ? d : nil
        }
        func be(_ d: Data, _ at: Int, _ n: Int) -> UInt64 { d[at..<at + n].reduce(0) { $0 << 8 | UInt64($1) } }
        guard size >= 8 + 8 + 4 + 4 + 32, size <= Self.maxEnvelope, let head = read(0, 24), head.prefix(8) == Self.magic else { return false }
        let fl = Int(be(head, 16, 4)), rl = Int(be(head, 20, 4)), end = 24 + fl
        guard fl <= 512 << 20, rl < FilterSettings.Runtime.maxEncodedBytes, size == end + rl + 32 else { return false }
        if let expectedVersion, be(head, 8, 8) != expectedVersion { return false }
        guard let oldRuntime = read(end, rl), let oldSum = read(end + rl, 32) else { return false }
        let settings = runtime ?? oldRuntime
        var newHead = Self.magic
        for (v, n) in [(version, 8), (UInt64(fl), 4), (UInt64(settings.count), 4)] {
            for i in stride(from: n - 1, through: 0, by: -1) { newHead.append(UInt8((v >> (8 * UInt64(i))) & 0xFF)) }
        }
        var old = SHA256(), new = SHA256()
        old.update(data: head); new.update(data: newHead)
        var at = 24
        var buffer = [UInt8](repeating: 0, count: min(1 << 20, max(fl, 1)))     // one buffer for every piece
        while at < end {
            let n = min(buffer.count, end - at)
            let ok = buffer.withUnsafeMutableBytes { b -> Bool in
                guard pread(fd, b.baseAddress, n, off_t(at)) == n else { return false }
                let piece = UnsafeRawBufferPointer(rebasing: b[..<n])
                old.update(bufferPointer: piece); new.update(bufferPointer: piece)
                return true
            }
            guard ok else { return false }
            at += n
        }
        old.update(data: oldRuntime); new.update(data: settings)
        guard Data(old.finalize()) == oldSum, (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: oldRuntime)) != nil,
              keepingFilterStep?("checked") ?? true else { return false }
        let tail = settings + Data(new.finalize())
        func write(_ d: Data, _ offset: Int) -> Bool { d.withUnsafeBytes { pwrite(fd, $0.baseAddress, d.count, off_t(offset)) } == d.count }
        guard write(newHead, 0), ftruncate(fd, off_t(end)) == 0, write(tail, end), fsync(fd) == 0, fchmod(fd, PrivateFiles.fileMode) == 0,
              keepingFilterStep?("written") ?? true else { return false }
        keepLatestAsFallback()                                // the latest was verified sound above
        guard rename(tmp.path, policyURL.path) == 0 else { return false }
        renamed = true
        return true
    }

    /// The newest complete generation: the latest file, else the previous one. The two separate files an older build wrote are used
    /// only when no envelope has ever been written (an upgrade); once one exists they are never trusted again, so a damaged envelope
    /// cannot resurrect a half-old, half-new state.
    public func loadPolicy() -> PersistedPolicy? { loadPolicyAndFilter()?.policy }

    /// `loadPolicy`, with the filter it decoded while validating the generation (nil when it holds none). Same files, same order, same
    /// checks; the filter is decoded once instead of once to validate and once more to use (Phase 7 Batch 7C).
    public func loadPolicyAndFilter() -> (policy: PersistedPolicy, filter: CompiledFilter?)? {
        let fm = FileManager.default
        var sawEnvelope = false
        for url in [policyURL, previousPolicyURL] where fm.fileExists(atPath: url.path) {
            sawEnvelope = true
            if let d = readEnvelope(url), let p = Self.decodePolicyAndFilter(d) { return p }
        }
        guard !sawEnvelope else { return nil }
        func valid(_ url: URL) -> (Data, CompiledFilter)? {
            guard let d = try? Data(contentsOf: url), let f = try? FilterBlob.decode(d) else { return nil }
            return (d, f)
        }
        let rawRuntime = (try? Data(contentsOf: runtimeURL)).flatMap { (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: $0)) != nil ? $0 : nil }
        if let found = valid(filterURL) ?? valid(previousURL) {
            return (PersistedPolicy(version: 0, filter: found.0, runtime: rawRuntime ?? Data()), found.1)
        }
        if let r = rawRuntime { return (PersistedPolicy(version: 0, filter: Data(), runtime: r), nil) }
        return nil
    }

    private var upstreamURL: URL { dir.appendingPathComponent("upstream.json") }
    /// Writes only when the saved resolver differs. After every restart of the extension the app verifies the same resolver again,
    /// and that used to rewrite an unchanged file each time (Phase 7 Batch 7G). Keys are sorted, so equal content is equal bytes;
    /// a copy an earlier build wrote in another key order counts as equal by its content. Returns false when nothing was written.
    @discardableResult
    public func saveUpstream(_ c: DNSProxyConfiguration) throws -> Bool {
        let data = try JSONEncoder.sorted.encode(c)
        if let old = BoundedFile.read(upstreamURL, limit: 64 << 10),
           old == data || (try? JSONDecoder().decode(DNSProxyConfiguration.self, from: old)) == c { return false }
        try ensure()
        try put(data, to: upstreamURL)
        return true
    }
    /// The resolver last given to the proxy, so it can start after a reboot without the app.
    public func loadUpstream() -> DNSProxyConfiguration? {
        (try? Data(contentsOf: upstreamURL)).flatMap { try? JSONDecoder().decode(DNSProxyConfiguration.self, from: $0) }.flatMap { $0.isPermitted ? $0 : nil }
    }

    public func saveRuntime(_ r: FilterSettings.Runtime) throws {
        try ensure()
        try put(JSONEncoder().encode(r), to: runtimeURL)
    }
    public func loadRuntime() -> FilterSettings.Runtime? {
        (try? Data(contentsOf: runtimeURL)).flatMap { try? JSONDecoder().decode(FilterSettings.Runtime.self, from: $0) }
    }

    private var anchorsURL: URL { dir.appendingPathComponent("exception-anchors.json") }
    /// Phase 4: what keeps exceptions made before a restart ending on time (`ExceptionAnchors`). Written at a start or a commit only.
    public func saveExceptionAnchors(_ a: ExceptionAnchors) throws {
        try ensure()
        try put(JSONEncoder().encode(a), to: anchorsURL)
    }
    /// nil when there is none, or it cannot be read (then every exception from an earlier boot is anchored again from the wall clock).
    public func loadExceptionAnchors() -> ExceptionAnchors? {
        BoundedFile.read(anchorsURL, limit: 256 << 10).flatMap { try? JSONDecoder().decode(ExceptionAnchors.self, from: $0) }
    }

    private var forwardersURL: URL { dir.appendingPathComponent("forwarders.json") }
    public func saveForwarders(_ list: [ConditionalForwarder]) throws {
        try ensure()
        try put(JSONEncoder().encode(list), to: forwardersURL)
    }
    /// True when forwarders.json exists but cannot be read as a forwarder list (it is left untouched).
    public var hasUnreadableForwarders: Bool {
        guard let d = try? Data(contentsOf: forwardersURL) else { return FileManager.default.fileExists(atPath: forwardersURL.path) }
        return (try? JSONDecoder().decode([ConditionalForwarder].self, from: d)) == nil
    }
    /// The encrypted forwarders last applied (each still subject to the strict policy), so split DNS works after a reboot without the app.
    public func loadForwarders() -> [ConditionalForwarder] {
        ((try? Data(contentsOf: forwardersURL)).flatMap { try? JSONDecoder().decode([ConditionalForwarder].self, from: $0) } ?? [])
            .filter { $0.resolver.isPermitted && PrivateDomains.normalize($0.domain) != nil }
    }
}

public final class ProxyRuntime: NSObject, NSXPCListenerDelegate, DNSProxyControlProtocol, @unchecked Sendable {
    /// Code-signing requirements for the two ends of the XPC channel (Apple-issued certificate, our identifiers, our team).
    public static let appRequirement = "anchor apple generic and identifier \"com.dnsresolver.app\" and certificate leaf[subject.OU] = \"X4MH29QNRS\""
    public static let extensionRequirement = "anchor apple generic and identifier \"com.dnsresolver.app.dnsproxy\" and certificate leaf[subject.OU] = \"X4MH29QNRS\""
    public static let shared = ProxyRuntime(store: ProxyStore(directory: ProxyStore.systemDirectory))

    public let pipeline = DNSFilterPipeline(upstream: nil)
    private let store: ProxyStore
    private let lock = NSLock()
    /// Structured records of what the extension did (resolver changes, verification, failures); sanitized, bounded, in memory.
    public let diagnostics = DiagnosticLog(source: "extension", capacity: 400)
    private var switchProgress: SwitchProgress?
    private func setProgress(_ g: UInt64?, _ phase: String = "") { lock.withLock { switchProgress = g.map { SwitchProgress(generation: $0, phase: phase, since: Date()) } } }
    private var listener: NSXPCListener?
    var hasListenerForTesting: Bool { lock.withLock { listener != nil } }
    private var loaded = false

    private var generation: UInt64 = 0
    /// Bumped by every start and stop. A resolver change that began in one lifecycle can never commit in another.
    private var lifecycle = 0
    private var stopped = false
    private var switching = false
    private var applied: AppliedUpstream?
    private let makeUpstream: @Sendable (DNSProxyConfiguration) -> any DNSUpstream
    private let verificationTimeout: Duration
    private let extensionBuild: String
    /// The process the status report names (the extension's own; a seam so a test can stand for a restarted extension in one process).
    private let processID: Int32
    /// Phase 4: the clocks exceptions are decided by (a seam for tests); the pipeline reads the same one.
    private let exceptionClock: @Sendable () -> ExceptionClock
    /// The anchors in force (loaded at the first start, replaced at each commit that compiles routes).
    private var anchors: ExceptionAnchors?

    public init(store: ProxyStore, makeUpstream: @escaping @Sendable (DNSProxyConfiguration) -> any DNSUpstream = { UpstreamFactory.makeSingle($0) },
                verificationTimeout: Duration = .seconds(8),
                extensionBuild: String = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "unknown",
                exceptionClock: @escaping @Sendable () -> ExceptionClock = { ExceptionClock.now() },
                processID: Int32 = ProcessInfo.processInfo.processIdentifier) {
        self.store = store; self.makeUpstream = makeUpstream; self.verificationTimeout = verificationTimeout
        self.extensionBuild = extensionBuild; self.exceptionClock = exceptionClock; self.processID = processID; super.init()
        pipeline.exceptionClock = exceptionClock
    }

    /// Phase 4: compiles `routing` with its exceptions (or, when it has none of its own, these settings' Build 66 exceptions) anchored
    /// to this boot. One clock reading; no I/O. The anchors returned are kept (`keepAnchors`) only once the table is in force.
    /// `published`: the routing as saved, when `routing` is what `RouteRecovery` could restore of it.
    /// Ended exceptions are left out of the table (P4-ABC-09): their routes and resolvers go with the commit that finds them ended. Their
    /// anchors are kept, so an ended exception published again is still ended.
    /// `atStart`: compiled by `loadPersisted`, where unreadable anchors mean they were lost (`ExceptionAnchors.anchor`, `lost`).
    private func compileRouting(_ routing: RoutingPolicy, legacy: [TemporaryException], published: RoutingPolicy? = nil,
                                atStart: Bool = false) -> (RouteCompiler.Result, ExceptionAnchors?) {
        let own = routing.exceptions
        let given = own ?? []
        // Build 66's list was never checked against the public suffix list: an entry that is too broad is left out (and said so).
        var useLegacy = own == nil ? legacy : []
        if !useLegacy.isEmpty {
            let issues = BroadDomainCheck.issues(useLegacy.map { ($0.domain, .domainAndSubdomains) })
            let kept = zip(useLegacy, issues).filter { $0.1 == nil }.map(\.0)
            if kept.count < useLegacy.count {
                diagnostics.log(.warning, "exceptions", "\(useLegacy.count - kept.count) exception(s) from an earlier version cover a whole public suffix and are not applied.")
            }
            useLegacy = kept
        }
        guard given.contains(where: { $0.expiry != nil }) || !useLegacy.isEmpty else {
            // P4-ABC-05: Build 66 entries were given and none passed. An explicit empty list replaces them; nil would leave the settings'
            // own list, rejected entries included, in force.
            let replacing: [DomainException]?? = own == nil && !legacy.isEmpty ? .some([]) : nil
            return (RouteCompiler.compile(routing, exceptions: replacing, previous: pipeline.routesInForce(), published: published, make: makeUpstream), nil)
        }
        let stored = lock.withLock { anchors } ?? store.loadExceptionAnchors()
        let clock = exceptionClock()
        let lost = atStart && stored == nil
        let a = ExceptionAnchors.anchor(given, legacy: useLegacy, stored: stored, lost: lost, clock: clock)
        let inForce = a.exceptions.filter { $0.isActive(at: clock) }
        if lost, let n = a.anchors?.anchors.count, n > 0 {          // every one anchored here was anchored as ended
            diagnostics.log(.warning, "exceptions", "The saved end times of \(n) exception(s) made before the restart could not be read; they were ended.")
        }
        return (RouteCompiler.compile(routing, exceptions: .some(inForce), previous: pipeline.routesInForce(), published: published, make: makeUpstream), a.anchors)
    }
    private func keepAnchors(_ a: ExceptionAnchors?) {
        guard let a else { return }
        let changed = lock.withLock { () -> Bool in defer { anchors = a }; return anchors != a }
        guard changed else { return }
        do { try store.saveExceptionAnchors(a) }
        catch { diagnostics.log(.warning, "exceptions", "The end times of exceptions made before the restart could not be saved; they are kept in memory.") }
    }

    /// Loads persisted state once. Safe to call on every start.
    public func loadPersisted() {
        lock.lock(); let already = loaded; loaded = true; lock.unlock()
        guard !already else { return }
        // One complete generation, or nothing: the filter and the settings it was published with never come from different ones.
        let loaded = store.loadPolicyAndFilter()
        let p = loaded?.policy, f = loaded?.filter           // decoded once, while the generation was validated (Phase 7 Batch 7C)
        let r = p.flatMap { $0.runtime.isEmpty ? nil : try? JSONDecoder().decode(FilterSettings.Runtime.self, from: $0.runtime) }
        let digest = f == nil ? nil : p.map { PolicyFingerprint.blobDigest($0.filter) }
        // Phase 4: the routes committed with these settings; a policy from Build 66 or earlier has none, and its forwarders are
        // migrated from forwarders.json (left in place, so a rollback still finds them).
        var routing = r?.routing
        var note: String? = nil
        if routing == nil {
            let legacy = store.loadForwarders()
            if !legacy.isEmpty { routing = RoutingPolicy.fromLegacy(legacy) }
            else if store.hasUnreadableForwarders { note = "The saved private-domain resolvers could not be read; they were left as they are." }
        }
        // P4-ABC-02: routes that no longer validate are restored as far as is safe, never dropped: a private domain they routed is refused
        // rather than sent to the main resolver. The table keeps the saved routing as its source.
        var published: RoutingPolicy? = nil
        if let saved = routing {
            let restored = RouteRecovery.restore(saved)
            if let why = restored.note { note = why; published = saved; routing = restored.inForce }
        }
        // P4-R03: the copy Build 66 reads follows the saved routes. A stop between the commit's two writes (the policy, then this copy)
        // left it a step behind; it is brought into step once here, and only when it differs.
        if let saved = r?.routing {
            let copy = saved.legacyForwarders
            let readable = copy.filter { $0.resolver.isPermitted && PrivateDomains.normalize($0.domain) != nil }     // as loadForwarders reads it
            if store.loadForwarders() != readable { try? store.saveForwarders(copy) }
        }
        // Build 66's own exceptions, when no routes carry any: converted and anchored like the others.
        let legacy = r?.temporaryExceptions ?? []
        if routing == nil, !legacy.isEmpty { routing = .empty }
        let compiled = routing.map { compileRouting($0, legacy: legacy, published: published, atStart: true) }
        let built = compiled?.0
        keepAnchors(compiled?.1)
        lock.withLock {
            if let p { policyVersion = max(policyVersion, p.version) }
            policyDigest = digest
            settingsDigest = p.flatMap { $0.runtime.isEmpty ? nil : PolicyFingerprint.blobDigest($0.runtime) }
            routingNote = note
            if let f, let r { pipeline.setPolicy(filter: f, runtime: r, routes: built?.routes) }
            else if let f { pipeline.setFilter(f); built.map { pipeline.setRoutes($0.routes) } }
            else if let r { pipeline.setRuntime(r, routes: built?.routes) }
            else if let built { pipeline.setRoutes(built.routes) }
        }
        if let note { diagnostics.log(.warning, "split-dns", note) }
    }

    /// The resolver saved by the last `applyUpstream`, for a start that carries no configuration of its own.
    public func persistedUpstream() -> DNSProxyConfiguration? { store.loadUpstream() }

    /// Start-time configuration (the saved resolver). Not verified here: the start must not wait on the network. The status
    /// report therefore shows no verified resolver until the first switch or the first successful query.
    /// How the proxy came up. It always comes up: a start that fails leaves macOS with no proxy at all (and no control channel
    /// for the app to repair it), so an unusable configuration starts a fail-closed proxy instead.
    public enum StartOutcome: Equatable, Sendable {
        case resolver(DNSProxyConfiguration)
        /// No supported resolver: every query is answered SERVFAIL (nothing is forwarded anywhere) until the app, over XPC,
        /// switches to one the user chose. `rejected` is the unsupported resolver that was saved, if any.
        case failClosed(rejected: DNSProxyConfiguration?, reason: String)
    }

    /// Decides what to run from the start options, else the last verified resolver. Never forwards to a resolver the policy refuses.
    public func start(options: [String: Any]?) -> StartOutcome {
        store.secureExistingFiles()                           // once per store, then one lstat per start
        loadPersisted()
        // Phase 7 Batch 7H: the open-file limit this process really runs with (launchd's default is 256; nothing here changes it).
        // Every upstream connection takes one descriptor, so this bounds how many can be open at once.
        var files = rlimit()
        if getrlimit(RLIMIT_NOFILE, &files) == 0 {
            let hard = files.rlim_max >= rlim_t(Int64.max) ? "none" : String(files.rlim_max)
            diagnostics.log(.info, "resources", "Open-file limit: \(files.rlim_cur) (hard limit \(hard)).")
        }
        lock.withLock { lifecycle += 1; stopped = false }
        let outcome: StartOutcome
        switch DNSProxyConfiguration.inspect(providerConfiguration: options) {
        // What the extension last verified and saved itself is newer than the preference the system hands back whenever that
        // preference failed to save, so it wins; the options are used when nothing was ever verified here.
        case .valid(let c): outcome = .resolver(persistedUpstream() ?? c)
        case .rejected(let c):
            outcome = persistedUpstream().map { .resolver($0) } ?? .failClosed(rejected: c, reason: StrictPolicy.refusal(for: c.transport) ?? "The saved resolver is not supported.")
        case .none:
            // The system's copy holds no resolver (P5-15, or nothing was ever saved): the extension's own saved resolver, else wait.
            outcome = persistedUpstream().map { .resolver($0) } ?? .failClosed(rejected: nil, reason: Self.awaitingConfigurationReason)
        }
        switch outcome {
        case .resolver(let c): configure(c)
        case .failClosed(_, let reason):
            lock.withLock { generation += 1; applied = nil; servingPrimary = nil; servingConfig = nil; routeCheck = nil }
            pipeline.setUpstream(RefusedUpstream(reason: reason), name: "none (fail-closed)")
            lock.withLock { failClosedReason = reason }
        }
        if case .resolver = outcome { lock.withLock { failClosedReason = nil } }
        startPrivateDomainWatch()
        startPathMonitor()
        return outcome
    }
    private var failClosedReason: String?
    public var currentFailClosedReason: String? { lock.withLock { failClosedReason } }
    /// Why a start with no saved resolver refuses lookups. Nothing is forwarded anywhere, no built-in resolver is chosen, and the
    /// state ends only when the app's verified switch arrives over the authenticated control channel.
    public static let awaitingConfigurationReason =
        "No resolver is saved for the DNS proxy on this Mac yet: it refuses every lookup until DNS Resolver applies the one you chose."

    // MARK: Network path (D36-08)
    //
    // An upstream connection stays on the route it was opened on. When a VPN comes up, a connection opened directly keeps being
    // reused outside the tunnel; when it goes down, connections through the vanished tunnel hang until they time out. The system's
    // own path monitor (supported API, no interface names) tells the proxy when the set of usable interfaces or the path status
    // changes; the resolver's connections are then retired and the next query connects on the current route. Nothing is forced
    // around or into any VPN: routing stays the system's.
    private var pathMonitor: NWPathMonitor?
    private var lastPathSignature: String?
    /// The resolver now serving (its primary, without any fallback) and its configuration, for re-verification after a path change.
    private var servingPrimary: (any DNSUpstream)?
    private var servingConfig: DNSProxyConfiguration?
    private var routeCheck: RouteCheck?
    private var pathEpoch: UInt64 = 0
    /// The families are part of the path (P3-03): IPv6 appearing or going on the same interfaces changes which addresses connect.
    static func pathSignature(status: String, interfaces: [String], ipv4: Bool = true, ipv6: Bool = true) -> String {
        status + "|" + interfaces.joined(separator: ",") + "|" + (ipv4 ? "4" : "-") + (ipv6 ? "6" : "-")
    }
    /// True when this path differs from the last one seen (the first one only sets the baseline).
    func notePath(_ signature: String) -> Bool {
        lock.withLock { defer { lastPathSignature = signature }; return lastPathSignature != nil && lastPathSignature != signature }
    }
    private func startPathMonitor() {
        lock.withLock {
            guard pathMonitor == nil else { return }
            let m = NWPathMonitor()
            m.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                let sig = Self.pathSignature(status: "\(path.status)", interfaces: path.availableInterfaces.map { "\($0.name):\($0.type)" },
                                             ipv4: path.supportsIPv4, ipv6: path.supportsIPv6)
                let changed = self.notePath(sig)
                // Before the connections are retired, so the next connection is planned for this path (P3-03, P3-10).
                NetworkPath.shared.update(supportsIPv4: path.supportsIPv4, supportsIPv6: path.supportsIPv6, changed: changed)
                guard changed else { return }
                self.schedulePathChange()
            }
            m.start(queue: DispatchQueue(label: "dnsresolver.path"))
            pathMonitor = m
        }
    }
    /// Retires every connection opened on the old route, then proves the resolver again on the new one. Only the newest change's
    /// result is kept, so rapid connect/disconnect cycles cannot leave an older answer describing the current route. Nothing is
    /// restarted, nothing falls back, and no traffic is steered: the next connection simply follows the system's routing.
    func handlePathChange() async {
        let (epoch, primary, config): (UInt64, (any DNSUpstream)?, DNSProxyConfiguration?) = lock.withLock {
            pathEpoch += 1
            routeCheck = applied == nil ? nil : RouteCheck(changedAt: Date())
            return (pathEpoch, applied == nil ? nil : servingPrimary, servingConfig)
        }
        refreshPrivateDomains()
        await pipeline.networkPathChanged()
        guard let primary, let config else { return }
        // P3-01: passive first. The old route's connections are retired by now; the first sound reply the chosen resolver gives a
        // real lookup on this route counts as verification too, so one failed check below no longer latches until the next change.
        pipeline.watchRecovery { [weak self] in self?.verifiedByLookup(pathEpoch: epoch) }
        do {
            _ = try await Self.verify(primary, config: config, timeout: verificationTimeout)
            let current: Bool = lock.withLock {
                guard pathEpoch == epoch, routeCheck != nil else { return false }
                let now = Date()
                routeCheck?.verifiedAt = now; routeCheck?.failure = nil
                applied?.verifiedAt = now
                return true
            }
            if current { pipeline.stopWatchingRecovery() }
            diagnostics.log(.info, "network", "Resolver verified again on the new route.")
        } catch {
            let cause = FailureCause.classify(error)
            // A lookup may already have proved the route while this check ran: its result stands.
            let set: Bool = lock.withLock {
                guard pathEpoch == epoch, routeCheck != nil, routeCheck?.verifiedAt == nil else { return false }
                routeCheck?.failure = FailureCause.reason(cause, serverName: config.serverName); return true
            }
            if set { diagnostics.log(.warning, "network", "The resolver could not be verified on the new route: \(cause). Lookups fail rather than going anywhere else; the first lookup it answers on this route clears this.") }
        }
    }

    /// P3-01: the chosen resolver answered a real lookup soundly on the current route (see `DNSFilterPipeline.watchRecovery`).
    func verifiedByLookup(pathEpoch e: UInt64) {
        let cleared: Bool = lock.withLock {
            guard pathEpoch == e, routeCheck != nil, routeCheck?.verifiedAt == nil else { return false }
            let now = Date()
            let wasFailed = routeCheck?.failure != nil
            routeCheck?.verifiedAt = now; routeCheck?.failure = nil; routeCheck?.verifiedByLookup = true
            applied?.verifiedAt = now
            return wasFailed
        }
        if cleared { diagnostics.log(.info, "network", "Resolver verified again on the new route by a lookup it answered.") }
    }
    func routeCheckForTesting() -> RouteCheck? { lock.withLock { routeCheck } }

    /// Path updates can arrive in bursts or flap (Apple DTS recommends debouncing them). A change is handled once the path has been
    /// quiet for `pathDebounce`, and at the latest `pathDebounceLimit` after the first pending change, so a flapping path cannot defer
    /// the renewal forever and a VPN coming up still moves the connections within a fraction of a second.
    static let pathDebounce: Duration = .milliseconds(300)
    static let pathDebounceLimit: Duration = .seconds(2)
    private var pathChangeTask: Task<Void, Never>?
    private var pathChangePendingSince: ContinuousClock.Instant?
    func schedulePathChange() {
        lock.withLock {
            let now = ContinuousClock.now
            let first = pathChangePendingSince ?? now
            pathChangePendingSince = first
            let delay = max(.zero, min(Self.pathDebounce, (first + Self.pathDebounceLimit) - now))
            pathChangeTask?.cancel()
            pathChangeTask = Task { [weak self] in
                try? await Task.sleep(for: delay)
                guard !Task.isCancelled, let self else { return }
                self.lock.withLock { self.pathChangePendingSince = nil }
                self.diagnostics.log(.info, "network", "Network path changed: the resolver's connections are renewed on the current route.")
                await self.handlePathChange()
            }
        }
    }

    // MARK: Private domains (split DNS without plaintext)

    /// Reads the system's private (supplemental match) domains now. Overridable so tests never read the machine's configuration.
    var discoverPrivateDomains: @Sendable () -> [String] = { PrivateDomains.systemMatchDomains() }
    func refreshPrivateDomains() {
        let d = discoverPrivateDomains()
        pipeline.setDiscoveredPrivateDomains(d)
    }
    #if os(macOS)
    private var dnsStore: SCDynamicStore?
    #endif
    /// What the SystemConfiguration callback holds: a box the store retains (through the context's retain/release), pointing weakly
    /// at the runtime. A notification that arrives after the runtime is gone finds nil and does nothing; before this, the callback
    /// held an unretained pointer to the runtime itself and a DNS configuration change after it was freed crashed the process
    /// (found by the 2026-12-13 full test run: SIGSEGV in refreshPrivateDomains from a test's released runtime).
    final class PrivateDomainWatchTarget: @unchecked Sendable {
        weak var runtime: ProxyRuntime?
        init(_ r: ProxyRuntime) { runtime = r }
        func fire() { runtime?.refreshPrivateDomains() }
    }
    /// Watches the system DNS configuration (supported SystemConfiguration API) so a VPN's private domains are known as soon as it
    /// installs them, which can be a moment after its interface appears.
    private func startPrivateDomainWatch() {
        refreshPrivateDomains()
        #if os(macOS)
        lock.withLock {
            guard dnsStore == nil else { return }
            let target = Unmanaged.passRetained(PrivateDomainWatchTarget(self))
            var ctx = SCDynamicStoreContext(version: 0, info: target.toOpaque(),
                                            retain: { info in
                                                _ = Unmanaged<PrivateDomainWatchTarget>.fromOpaque(info).retain()
                                                return info
                                            },
                                            release: { info in Unmanaged<PrivateDomainWatchTarget>.fromOpaque(info).release() },
                                            copyDescription: nil)
            defer { target.release() }          // the store took its own reference through `retain` (or there is no store)
            guard let s = SCDynamicStoreCreate(nil, "DNSResolver.privateDomains" as CFString, { _, _, info in
                guard let info else { return }
                Unmanaged<PrivateDomainWatchTarget>.fromOpaque(info).takeUnretainedValue().fire()
            }, &ctx) else { return }
            SCDynamicStoreSetNotificationKeys(s, nil, ["State:/Network/Service/[^/]+/DNS", "State:/Network/Global/DNS"] as CFArray)
            SCDynamicStoreSetDispatchQueue(s, DispatchQueue(label: "dnsresolver.privatedomains"))
            dnsStore = s
        }
        #endif
    }
    private func stopPrivateDomainWatch() {
        #if os(macOS)
        lock.withLock { if let s = dnsStore { SCDynamicStoreSetDispatchQueue(s, nil) }; dnsStore = nil }
        #endif
    }
    deinit {
        #if os(macOS)
        if let s = dnsStore { SCDynamicStoreSetDispatchQueue(s, nil) }       // no notification is delivered for a runtime that is gone
        #endif
    }

    /// Verifies that `upstream` answers for `domain` (an SOA query for the domain itself: NOERROR or NXDOMAIN proves the encrypted
    /// resolver is reachable and speaking DNS; an internal resolver need not answer public names).
    static func verifyForwarder(_ upstream: any DNSUpstream, domain: String, timeout: Duration) async throws {
        guard let q = EncryptedNameResolver.makeQuery(domain, type: 6), let p = DNSWire.parse([UInt8](q)) else { throw DNSProxyError.badResponse }
        let reply = try await withTimeout(timeout) { try await upstream.query(q) }
        guard let rp = DNSWire.validateReply(query: p, reply: [UInt8](reply)), rp.rcode == 0 || rp.rcode == 3 else { throw DNSProxyError.badResponse }
    }

    public func setForwarders(_ json: Data, reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task {
            let ack = await applyForwarders(json)
            reply(try? JSONEncoder().encode(ack))
        }
    }

    /// The largest forwarder list accepted over XPC: the settings message it ends up in has the same bound.
    public static let maxForwarderBytes = FilterSettings.Runtime.maxEncodedBytes

    /// Protocol 4 (Build 66's forwarder list), kept callable: every resolver is checked as before, then the list replaces the
    /// private-network routes for whole domains through the same versioned commit as every other policy change (other routes stay).
    public func applyForwarders(_ json: Data) async -> ForwardersAck {
        // Phase 5 (P5-05): bounded before decoding and before any resolver is contacted. The list becomes private-network routes in the
        // settings, so it can never be larger than the settings message or hold more routes or resolvers than a saved policy may.
        guard json.count <= Self.maxForwarderBytes else { return ForwardersAck(applied: false, error: "The forwarder list is too large.", domains: []) }
        guard let list = try? JSONDecoder().decode([ConditionalForwarder].self, from: json) else { return ForwardersAck(applied: false, error: "The forwarder list could not be read.", domains: []) }
        guard list.count <= RoutingPolicy.hardMaxRoutes, Set(list.map(\.resolver.identity)).count <= RoutingPolicy.hardMaxTargets else {
            return ForwardersAck(applied: false, error: "The forwarder list has more domains or resolvers than can be kept.", domains: [])
        }
        var seen: Set<String> = []
        var accepted: [ConditionalForwarder] = []
        for f in list {
            guard let d = PrivateDomains.normalize(f.domain) else { return ForwardersAck(applied: false, error: "“\(f.domain)” is not a domain name.", domains: []) }
            guard seen.insert(d).inserted else { continue }
            guard f.resolver.isPermitted else {
                return ForwardersAck(applied: false, error: "The resolver for \(d) is not allowed: \(f.resolver.validationIssue ?? "only encrypted resolvers at IP addresses are allowed").", domains: [])
            }
            if let why = await checkResolver(f.resolver, domain: d, network: .privateNetwork) {
                diagnostics.log(.warning, "split-dns", "A private-domain resolver could not be verified; nothing was changed.")
                return ForwardersAck(applied: false, error: why, domains: [])
            }
            accepted.append(ConditionalForwarder(domain: d, resolver: f.resolver))
        }
        let incoming = RoutingPolicy.fromLegacy(accepted)
        // P4-ABC-06: the routes in force are read and changed under the commit lock, and every resolver a route or an exception names is
        // kept (an exception's resolver is never dropped because no route uses it).
        let why = commitPolicy(filter: nil, runtime: nil, version: nil, edit: { [pipeline] runtime in
            runtime.routing = Self.replacingForwarders(in: pipeline.routesInForce().source ?? .empty, with: incoming)
        })
        // P4-R03: the copy Build 66 reads is written by that commit, under its lock, from the routes it put in force; never again here.
        if let why { return ForwardersAck(applied: false, error: why, domains: []) }
        diagnostics.log(.info, "split-dns", "Private-domain resolvers applied: \(accepted.count).")
        return ForwardersAck(applied: true, domains: accepted.map(\.domain))
    }

    /// `current` with its private-network routes for whole domains replaced by `incoming` (Build 66's forwarder list). P4-R03: a resolver
    /// key the kept routes or exceptions use keeps the resolver they were verified with; an incoming resolver that differs under that
    /// key is added under a key of its own (its identity), and only its own routes name it.
    static func replacingForwarders(in current: RoutingPolicy, with incoming: RoutingPolicy) -> RoutingPolicy {
        var next = current
        next.routes.removeAll { $0.network == .privateNetwork && $0.match == .domainAndSubdomains }
        let keptUse = Set(next.routes.compactMap(\.target) + (next.exceptions ?? []).compactMap(\.target))
        var renamed: [String: String] = [:]
        for key in incoming.targets.keys.sorted() {
            let c = incoming.targets[key]!
            guard keptUse.contains(key), let held = next.targets[key], held != c else { next.targets[key] = c; continue }
            let k = RoutingPolicy.identityKey(c, in: next.targets, also: incoming.targets)
            next.targets[k] = c; renamed[key] = k
        }
        next.routes += incoming.routes.map { r in var r = r; if let t = r.target, let k = renamed[t] { r.target = k }; return r }
        let used = Set(next.routes.compactMap(\.target) + (next.exceptions ?? []).compactMap(\.target))
        next.targets = next.targets.filter { used.contains($0.key) }
        return next
    }

    /// One resolver check for a route, with a client of its own that is closed afterwards. nil when it passed, otherwise why not.
    func checkResolver(_ c: DNSProxyConfiguration, domain: String, network: DomainRoute.Network) async -> String? {
        let u = makeUpstream(c)
        defer { Task { await u.close() } }
        do {
            switch network {
            case .privateNetwork: try await Self.verifyForwarder(u, domain: domain, timeout: verificationTimeout)
            case .publicInternet: _ = try await Self.verify(u, config: c, timeout: verificationTimeout)
            }
            return nil
        } catch {
            let cause = FailureCause.classify(error)
            return "\(c.displayName) did not answer for \(domain) over \(c.protocolName): \(FailureCause.reason(cause, serverName: c.serverName))."
        }
    }

    public func fetchRouting(reply: @escaping (Data?) -> Void) {
        reply(try? JSONEncoder().encode(pipeline.routesInForce().source ?? .empty))
    }

    public func verifyRoute(_ request: Data, reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task {
            let ack: RouteVerificationAck
            if request.count <= 64 * 1024, let r = try? JSONDecoder().decode(RouteVerificationRequest.self, from: request) {
                if let d = RoutingPolicy.canonical(r.domain) {
                    if let why = r.resolver.validationIssue { ack = RouteVerificationAck(verified: false, error: "This resolver is not allowed: \(why)") }
                    else if let why = await checkResolver(r.resolver, domain: d, network: r.network) { ack = RouteVerificationAck(verified: false, error: why) }
                    else { ack = RouteVerificationAck(verified: true) }
                } else { ack = RouteVerificationAck(verified: false, error: "“\(r.domain)” is not a domain name.") }
            } else { ack = RouteVerificationAck(verified: false, error: "The request could not be read.") }
            reply(try? JSONEncoder().encode(ack))
        }
    }

    private func stopPathMonitor() { lock.withLock { pathMonitor?.cancel(); pathMonitor = nil; lastPathSignature = nil } }

    /// Stops serving. A resolver change still being verified is invalidated (its candidate is closed, nothing is committed or
    /// saved), the resolver and its cache are dropped, and no later request can bring the proxy back before the next start.
    public func stop() {
        // One critical section: a resolver change cannot commit between the flag and the pipeline being emptied.
        lock.withLock { lifecycle += 1; stopped = true; applied = nil; pipeline.stop(); listener?.invalidate(); listener = nil }
        stopPathMonitor()
        stopPrivateDomainWatch()
    }

    public func configure(_ c: DNSProxyConfiguration) {
        DiagnosticLog.registerSensitive(path: c.path, relay: c.relay, profileID: c.profileID)
        let primary = makeUpstream(c)
        lock.withLock {
            generation += 1; applied = nil; routeCheck = nil
            servingPrimary = primary; servingConfig = c
            pipeline.setUpstream(UpstreamFactory.compose(primary: primary, config: c), name: "\(c.displayName) · \(c.protocolName)")
        }
    }

    /// Starts the XPC listener on the Mach service the system registered for this extension. Only the signed app may connect.
    public func startListener(machServiceName: String, clientRequirement: String) {
        lock.lock(); defer { lock.unlock() }
        // A listener whose Mach registration was refused (seen while an upgraded extension replaces the old process) never
        // recovers on its own, so every start of the proxy discards the previous listener and registers a fresh one.
        listener?.invalidate(); listener = nil
        let l = NSXPCListener(machServiceName: machServiceName)
        l.setConnectionCodeSigningRequirement(clientRequirement)
        l.delegate = self
        l.resume()
        listener = l
    }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: DNSProxyControlProtocol.self)
        c.exportedObject = self
        // Query inspection belongs to the connection that started it (owner, 2026-12-19): when that connection ends (the app quits, is
        // force-quit or crashes, or closes it) the capture ends. Both handlers: either may report a peer that is gone.
        let key = ObjectIdentifier(c), serial = inspectionOwners.register(key)
        c.invalidationHandler = { [weak self] in self?.connectionEnded(key, serial) }
        c.interruptionHandler = { [weak self] in self?.connectionEnded(key, serial) }
        c.resume()
        return true
    }

    /// Which open connection, if any, a query inspection capture belongs to. Plain bookkeeping under one lock: no timer, no heartbeat.
    final class InspectionOwners: @unchecked Sendable {
        private let lock = NSLock()
        private var open: [ObjectIdentifier: UInt64] = [:]
        private var next: UInt64 = 0
        private var owner: (connection: UInt64, session: UInt64)?
        func register(_ key: ObjectIdentifier) -> UInt64 { lock.withLock { next &+= 1; open[key] = next; return next } }
        /// The connection closed: forget it; the session it owned, if any, is to be stopped.
        func ended(_ key: ObjectIdentifier, _ serial: UInt64) -> UInt64? {
            lock.withLock {
                if open[key] == serial { open[key] = nil }
                guard let o = owner, o.connection == serial else { return nil }
                owner = nil
                return o.session
            }
        }
        /// Binds `session` to the connection `key`. False when that connection already closed (the caller then ends the capture).
        func bind(_ key: ObjectIdentifier?, session: UInt64) -> Bool {
            lock.withLock {
                guard let key else { return true }               // not over XPC (in-process use): only the 15-minute limit applies
                guard let serial = open[key] else { return false }
                owner = (serial, session)
                return true
            }
        }
        func release() { lock.withLock { owner = nil } }
        var ownerSession: UInt64? { lock.withLock { owner?.session } }
        var openCount: Int { lock.withLock { open.count } }
    }
    let inspectionOwners = InspectionOwners()

    private func connectionEnded(_ key: ObjectIdentifier, _ serial: UInt64) {
        if let s = inspectionOwners.ended(key, serial) { pipeline.inspector.stop(session: s) }
    }

    // MARK: DNSProxyControlProtocol

    public func fetchStats(reply: @escaping (Data?) -> Void) {
        reply(try? JSONEncoder().encode(pipeline.stats()))
    }

    public func applyRuntime(_ json: Data, reply: @escaping (String?) -> Void) {
        guard json.count < FilterSettings.Runtime.maxEncodedBytes, (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: json)) != nil else { reply("Invalid settings."); return }
        reply(commitPolicy(filter: nil, runtime: json, version: nil))
    }

    private var policyVersion: UInt64 = 0
    /// SHA-256 (hex) of the filter blob in force, nil when none is (A45-03). Reported with the version, so the app can tell that
    /// the extension holds exactly the filter it published, not merely a filter with as many rules.
    private var policyDigest: String?
    /// Phase 4: SHA-256 (hex) of the settings JSON in force (domain routes included).
    private var settingsDigest: String?
    /// Phase 4: why the saved routes could not be restored at start, if they could not.
    private var routingNote: String?
    /// The version of the policy in force (0 before any was published or restored).
    public var currentPolicyVersion: UInt64 { lock.withLock { policyVersion } }
    /// Serialises the version check, the swap in memory and the write to disk as one step, so the order on disk is the order of the
    /// versions and a slow older publication can never land after a newer one.
    private let policyCommit = NSLock()

    /// `filter` empty means "keep the current filter" (a settings-only change that needs no recompilation).
    public func applyPolicy(filter blob: Data, runtime json: Data, version: UInt64, reply: @escaping (String?) -> Void) {
        guard json.count < FilterSettings.Runtime.maxEncodedBytes, (try? JSONDecoder().decode(FilterSettings.Runtime.self, from: json)) != nil else { reply("Invalid settings."); return }
        var decoded: CompiledFilter? = nil
        let digest = blob.isEmpty ? nil : PolicyFingerprint.blobDigest(blob)
        // Phase 7 Batch 7D: the filter in force sent again (the same bytes) is kept, not decoded or saved again.
        let inForce = digest != nil && lock.withLock { policyDigest } == digest
        if !blob.isEmpty, !inForce { do { decoded = try FilterBlob.decode(blob) } catch { reply("Rejected: \(error)"); return } }        // nothing is applied: both halves are validated first
        reply(commitPolicy(filter: blob.isEmpty ? nil : blob, decoded: decoded, digest: digest, runtime: json, version: version))
    }

    /// The one path every change to the filter or its settings takes, versioned or not. `version == nil` is a change from the older
    /// unversioned calls: it takes the next version, so it is ordered with everything else instead of bypassing the order.
    /// A nil `runtime` keeps the settings in force (a filter-only change).
    ///
    /// Durable first, then live: the new generation is written, and only when that succeeded is it put in force and acknowledged. So
    /// what is in memory is always what is on disk, a failed write changes nothing (the previous generation stays in force and the
    /// version does not advance), and a later settings-only change can never pair new settings with a filter that is not the live one.
    ///
    /// A45-03: a partial change is saved only on top of the generation in force; if its saved copy is damaged, nothing changes and the
    /// reply asks the app for the whole policy (`fullPolicyRequiredReply`). `decoded` is the caller's already validated decode of
    /// `blob`, so a filter is decoded once per commit.
    /// `edit` (the Build 66 forwarder call) changes the settings in force under the commit lock, so nothing committed between reading
    /// and writing them is lost (P4-ABC-06); `runtime` is nil with it.
    ///
    /// Phase 7 Batch 7D: a filter with the digest of the one in force (checked again under the commit lock) is the same bytes: it is
    /// kept, and the change is saved as a settings-only one, which writes only the settings (`ProxyStore.savePolicy`). If the saved
    /// copy cannot be kept that way, the filter sent is saved whole, as before.
    private func commitPolicy(filter sent: Data?, decoded: CompiledFilter? = nil, digest givenDigest: String? = nil, runtime json: Data?,
                              version: UInt64?, edit: ((inout FilterSettings.Runtime) -> Void)? = nil) -> String? {
        var r: FilterSettings.Runtime?
        if let json { guard let x = try? JSONDecoder().decode(FilterSettings.Runtime.self, from: json) else { return "Invalid settings." }; r = x } else { r = nil }
        let givenDigest = givenDigest ?? sent.map(PolicyFingerprint.blobDigest)
        func same() -> Bool { givenDigest != nil && lock.withLock { policyDigest } == givenDigest }
        var f: CompiledFilter? = decoded
        if f == nil, let sent, !same() { do { f = try FilterBlob.decode(sent) } catch { return "Rejected: \(error)" } }
        policyCommit.lock(); defer { policyCommit.unlock() }
        let kept = sent != nil && same()                   // the same filter as the one in force: nothing to decode, apply or write
        if let sent, !kept, f == nil {                 // the filter in force changed while this one waited for the lock
            do { f = try FilterBlob.decode(sent) } catch { return "Rejected: \(error)" }
        }
        let blob = kept ? nil : sent, digest = kept ? nil : givenDigest
        if kept { f = nil }
        var json = json
        if let edit {
            var b = pipeline.heldSegments().runtime
            edit(&b)
            // P5-05: built in memory, so held to the bounds a decoded policy meets; otherwise it would save but not restore.
            if let routing = b.routing, !routing.isWithinHardBounds { return "Not applied: more routes or resolvers than can be kept." }
            guard let encoded = try? JSONEncoder.sorted.encode(b), encoded.count < FilterSettings.Runtime.maxEncodedBytes else { return "Invalid settings." }
            r = b; json = encoded
        }
        // Whether these settings name routes of their own (rather than keeping the ones in force).
        let named = r?.routing != nil
        // P2-A01: settings without a filter describe the filter in force. A segment of that filter which they no longer define keeps
        // the activation it had (its removal arrives with the next filter). Read and saved under `policyCommit`, so the filter in
        // force cannot change in between.
        if f == nil, let given = r, given.definedSegments != nil {
            let held = pipeline.heldSegments()
            let b = given.bound(toHeld: held.ids, previous: held.runtime)
            if b != given {
                guard let encoded = try? JSONEncoder.sorted.encode(b), encoded.count < FilterSettings.Runtime.maxEncodedBytes else { return "Invalid settings." }
                r = b; json = encoded
            }
        }
        // Phase 4: settings that do not name routes keep the routes in force, in memory and in the saved generation alike, so a
        // restart restores exactly what was in force (not only what the earlier version's copy can express). With no routes in force the
        // settings are saved byte for byte as published.
        if let given = r, given.routing == nil, let held = pipeline.routesInForce().source, !held.isEmpty {
            var b = given; b.routing = held
            guard let encoded = try? JSONEncoder.sorted.encode(b), encoded.count < FilterSettings.Runtime.maxEncodedBytes else { return "Invalid settings." }
            r = b; json = encoded
        }
        let current = lock.withLock { policyVersion }
        let v = version ?? current + 1
        guard v > current else { return ProxyControl.stalePolicyReply }
        // Phase 7 Batch 7D: settings byte for byte the ones in force, with no filter, change nothing. They are acknowledged without a
        // commit: nothing is read or written and the version stays. The versions the app relies on after a restart are those of full
        // publications, and it takes its next version from the one reported here. A filter sent again is still saved under its
        // version, because the app records that version as the filter's. Routes restored from a copy that no longer validates
        // (a note) still go through the checks below.
        if sent == nil, edit == nil, let json,
           lock.withLock({ routingNote == nil && settingsDigest == PolicyFingerprint.blobDigest(json) }) { return nil }
        // Phase 4: the routes travel in these settings and are committed with them. They are checked and compiled before anything
        // is written (no network I/O here: resolvers were checked when the routes were added), so a refusal changes nothing.
        var built: RouteCompiler.Result? = nil
        var nextAnchors: ExceptionAnchors? = nil
        let routesGiven = r?.routing != nil
        if let r {
            // Without routes of their own, settings still compile when they carry Build 66 exceptions, or when the table in force
            // holds exceptions converted from an earlier copy of that list (so a removed one never stays in force).
            let legacyInForce = pipeline.routesInForce().localExceptions.map { !$0.isEmpty } ?? false
            let routing = r.routing ?? (!r.temporaryExceptions.isEmpty || legacyInForce ? RoutingPolicy.empty : nil)
            if let routing {
                if let why = RouteValidator.issue(routing) {
                    // P4-ABC-02: routes kept from the table in force (these settings name none) that were restored from a saved copy that no
                    // longer validates stay restored the same way; the change itself goes ahead. Routes the settings name must validate.
                    guard !named, pipeline.routesInForce().source == routing else { return "Not applied: \(why)" }
                    (built, nextAnchors) = compileRouting(RouteRecovery.restore(routing).inForce, legacy: r.temporaryExceptions, published: routing)
                } else {
                    (built, nextAnchors) = compileRouting(routing, legacy: r.temporaryExceptions)
                }
            }
        }
        func discard() { if let created = built?.created, !created.isEmpty { Task { for u in created { await u.close() } } } }
        do {
            do { try store.savePolicy(filter: blob, runtime: json, version: v, expectedVersion: current) }
            catch ProxyStore.PolicyStoreError.baselineUnavailable where kept {
                try store.savePolicy(filter: sent, runtime: json, version: v, expectedVersion: current)   // the saved copy could not be kept: saved whole
            }
        }
        catch ProxyStore.PolicyStoreError.baselineUnavailable { discard(); return ProxyControl.fullPolicyRequiredReply }
        catch { discard(); return "Not applied: the new filter could not be saved (\(error.localizedDescription)); the previous one stays in force." }
        lock.withLock {
            policyVersion = v
            if let digest { policyDigest = digest }
            if let json { settingsDigest = PolicyFingerprint.blobDigest(json) }
            switch (f, r) {
            case (let f?, let r?): pipeline.setPolicy(filter: f, runtime: r, routes: built?.routes)
            case (let f?, nil): pipeline.setFilter(f)
            case (nil, let r?): pipeline.setRuntime(r, routes: built?.routes)
            case (nil, nil): break
            }
            if named { routingNote = nil }        // a note about restored routes stays until routes are published again
        }
        keepAnchors(nextAnchors)
        if let built { pipeline.retire(built.retired) }
        if let built, routesGiven {
            // Build 66 reads its private forwarders from this file: kept in step so a rolled-back extension still has them.
            do { try store.saveForwarders(built.routes.source?.legacyForwarders ?? []) }
            catch { diagnostics.log(.warning, "split-dns", "The routes are in force, but the copy an earlier version reads could not be saved.") }
        }
        return nil
    }

    public func applyFilter(_ blob: Data, reply: @escaping (String?) -> Void) {
        let decoded: CompiledFilter
        do { decoded = try FilterBlob.decode(blob) } catch { reply("Rejected: \(error)"); return }   // old filter stays in force
        // The settings that go with it are the ones in force; they are kept by the commit itself, under the same lock, never read
        // here and composed later.
        reply(commitPolicy(filter: blob, decoded: decoded, runtime: nil, version: nil))
    }

    public func inspect(_ request: Data, reply: @escaping (Data?) -> Void) {
        guard request.count <= 4096, let r = try? JSONDecoder().decode(RuleInspectionRequest.self, from: request), r.answers.count <= RuleInspectionRequest.maxAnswers else {
            reply(nil); return
        }
        // The version and digest are read with the same lock that guards a commit, so they name the policy the answer came from.
        let (result, version, digest) = lock.withLock { () -> (RuleInspection, UInt64, String?) in (pipeline.inspect(r), policyVersion, policyDigest) }
        var out = result
        out.policyVersion = version; out.policyDigest = digest
        reply(try? JSONEncoder.iso.encode(out))
    }

    // MARK: Version 7 (Phase 6 Batch C): the lookup tool

    public let lookupGate = DiagnosticLookupGate()

    public func lookup(_ request: Data, reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply     // XPC reply blocks are called once, from any thread
        func send(_ r: DiagnosticLookupResult) { reply(try? JSONEncoder.iso.encode(r)) }
        guard let (r, name) = DiagnosticLookupRequest.validated(request) else {
            // The id is echoed when it can be read, so the app can match the refusal to its request.
            let id = request.count <= DiagnosticLookupRequest.maxEncodedBytes ? (try? JSONDecoder().decode(DiagnosticLookupRequest.self, from: request))?.id : nil
            send(DiagnosticLookupResult(id: id ?? 0, status: .invalidRequest, qtype: 0)); return
        }
        switch lookupGate.admit(id: r.id) {
        case .busy: send(DiagnosticLookupResult(id: r.id, status: .busy, qtype: r.qtype))
        case .rateLimited(let after):
            var out = DiagnosticLookupResult(id: r.id, status: .rateLimited, qtype: r.qtype)
            out.retryAfterSeconds = max(1, Int(after.components.seconds) + (after.components.attoseconds > 0 ? 1 : 0))
            send(out)
        case .admitted:
            let task = Task { [self] in
                let out = await self.runLookup(r, name: name)
                self.lookupGate.finish(id: r.id)
                send(out)
            }
            lookupGate.attach(id: r.id, task: task)
        }
    }

    public func cancelLookup(_ id: UInt64, reply: @escaping (Bool) -> Void) { reply(lookupGate.cancel(id: id)) }

    // MARK: Version 7 (Phase 6 Batch D): query inspection

    public func inspection(_ request: Data, reply: @escaping (Data?) -> Void) {
        guard let r = QueryInspectionRequest.validated(request) else { reply(nil); return }
        let i = pipeline.inspector
        var out: QueryInspectionSnapshot
        switch r.command {
        case .start:
            out = i.start()
            // The capture belongs to the connection that asked; if that one has already closed, it ends at once (never orphaned).
            if let s = out.session, !inspectionOwners.bind(NSXPCConnection.current().map(ObjectIdentifier.init), session: s) {
                i.stop(session: s); out = i.snapshot()
            }
        case .stop: out = i.stop(); inspectionOwners.release()
        case .clear: out = i.clear()
        case .fetch: out = i.snapshot(session: r.session, generation: r.generation, after: r.after)
        }
        reply(try? JSONEncoder.iso.encode(out))
    }

    /// Resolves through the pipeline and describes what happened. The rule tester's account is added only when the policy that decided the
    /// lookup is still the one in force (otherwise it could describe a different policy).
    func runLookup(_ r: DiagnosticLookupRequest, name: [UInt8]) async -> DiagnosticLookupResult {
        let before = lock.withLock { (generation, policyVersion, pipeline.currentEraGeneration()) }
        let trace = LookupTrace(diagnostic: true, fresh: r.fresh)
        let start = ContinuousClock.now
        let reply = await pipeline.diagnosticResolve(Data(DiagnosticLookup.query(name: name, qtype: r.qtype)), trace: trace)
        let took = ContinuousClock.now - start
        if Task.isCancelled { return DiagnosticLookupResult(id: r.id, status: .cancelled, qtype: r.qtype) }
        let c = took.components
        var out = DiagnosticLookup.result(id: r.id, name: name, qtype: r.qtype, reply: reply, trace: trace.state,
                                          micros: UInt64(clamping: c.seconds) &* 1_000_000 &+ UInt64(clamping: c.attoseconds / 1_000_000_000_000))
        let answers = out.records.filter { $0.section == 0 && [1, 28, 5].contains($0.type) }.prefix(RuleInspectionRequest.maxAnswers)
            .map { $0.type == 5 && $0.value.hasSuffix(".") ? String($0.value.dropLast()) : $0.value }
        let after = lock.withLock { () -> (UInt64, UInt64, Int, RuleInspection?, String?) in
            let changed = policyVersion != before.1
            let rule: RuleInspection? = changed ? nil : pipeline.inspect(RuleInspectionRequest(name: String(decoding: name, as: UTF8.self), qtype: r.qtype, answers: Array(answers)))
            return (generation, policyVersion, pipeline.currentEraGeneration(), rule, policyDigest)
        }
        out.fresh = r.fresh
        out.resolverChanged = after.0 != before.0 || after.2 != before.2
        out.policyChanged = after.1 != before.1
        if var rule = after.3 { rule.policyVersion = after.1; rule.policyDigest = after.4; out.rule = rule }
        return out
    }

    // MARK: Version 2

    public func hello(clientVersion: Int, reply: @escaping (Data?) -> Void) {
        lock.lock(); let g = generation; lock.unlock()
        reply(try? JSONEncoder.iso.encode(ProxyHello(extensionBuild: extensionBuild, processID: processID, generation: g)))
    }

    public func fetchStatus(reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply     // XPC reply blocks are called once, from any thread
        Task { reply(try? JSONEncoder.iso.encode(await statusReport())) }
    }

    public func statusReport() async -> ProxyStatusReport {
        // Everything that describes "now" is read in one critical section; only the awaits on the captured upstream follow it.
        // P4-A04: the private domains and the exception terms are read inside it too. A commit swaps the version, the digests and the
        // pipeline's policy under this same lock, so the report describes one policy version, never one version's identity with
        // another's routes or exception ends (read after the awaits, they could come from a publication that landed meanwhile).
        let snap = lock.withLock { (g: generation, a: applied, closed: failClosedReason, progress: switchProgress, up: pipeline.currentUpstream(),
                                    h: pipeline.upstreamHealth(), st: pipeline.stats(), tr: pipeline.sessionTraffic(), cs: pipeline.cacheSummary(), era: pipeline.currentEra(), hist: pipeline.eraHistory(), pv: policyVersion, pd: policyDigest, rc: routeCheck, sd: settingsDigest, rn: routingNote,
                                    pdr: pipeline.privateDomainsReport(), terms: pipeline.exceptionTerms(), rh: pipeline.routeResolverHealth()) }
        let (g, a, h, st) = (snap.g, snap.a, snap.h, snap.st)
        let fb = await snap.up?.servingFromFallback() ?? false
        var r = ProxyStatusReport(hello: ProxyHello(extensionBuild: extensionBuild, processID: processID, generation: g),
                                 applied: a, lastUpstreamSuccess: h.lastSuccess, lastUpstreamFailure: h.lastFailure,
                                 consecutiveFailures: h.consecutiveFailures, filteringEnabled: st.filteringEnabled,
                                 filterRules: st.filterRules, servingFromFallback: fb)
        r.failClosedReason = snap.closed
        if snap.closed == Self.awaitingConfigurationReason { r.awaitingConfiguration = true }
        r.policyVersion = snap.pv       // what the extension itself holds: the app reports this, not what it asked for
        r.policyDigest = snap.pd
        r.consecutiveResolverErrors = h.consecutiveResolverErrors
        r.consecutiveAnswers = h.consecutiveAnswers
        r.chain = await snap.up?.chainObservation()
        r.outcomes = QueryOutcomes(era: snap.era, transport: await snap.up?.transportSnapshot())
        r.session = QueryOutcomes(st)
        r.session?.traffic = snap.tr
        r.cache = snap.cs
        r.inspection = pipeline.inspector.status()
        r.history = snap.hist.map(ResolverEraOutcomes.init)
        r.switching = snap.progress
        r.routeCheck = snap.rc
        r.privateDomains = snap.pdr
        r.settingsDigest = snap.sd
        r.routingNote = snap.rn
        r.exceptionTerms = snap.terms
        r.routeResolvers = snap.rh.isEmpty ? nil : snap.rh
        r.events = diagnostics.recent(80)
        return r
    }

    public func switchUpstream(_ json: Data, generation requested: UInt64, reply: @escaping (Data?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task { reply(try? JSONEncoder.iso.encode(await switchResolver(json, generation: requested))) }
    }

    /// Prepare → verify (encrypted) → commit → acknowledge. Only one switch runs at a time; a request that is not newer than
    /// the applied generation is rejected as stale. Nothing is committed unless verification succeeds, so a failure never
    /// changes the resolver, never falls back to another one and never touches the filter.
    public func switchResolver(_ json: Data, generation requested: UInt64) async -> UpstreamSwitchAck {
        let op = DiagnosticLog.newOperation()
        func ack(_ o: UpstreamSwitchAck.Outcome, _ d: String) -> UpstreamSwitchAck {
            let a = lock.withLock { applied }
            var r = UpstreamSwitchAck(requestGeneration: requested, outcome: o, detail: d, current: a)
            r.operation = op
            return r
        }
        guard json.count < 65_536, let c = try? JSONDecoder().decode(DNSProxyConfiguration.self, from: json) else {
            return ack(.rejectedPolicy, "Invalid resolver description.")
        }
        guard c.isPermitted else { return ack(.rejectedPolicy, StrictPolicy.refusal(for: c.transport) ?? "This resolver is not permitted.") }
        // The same request again (the app lost the reply and asks once more) is acknowledged as applied, not refused as stale and not
        // verified a second time: the answer to "did it commit?" is the same either way.
        let repeated: Bool = lock.withLock { applied.map { $0.generation == requested && $0.configID == c.identity } ?? false }
        if repeated { return ack(.applied, "Already applied: \(c.displayName).") }
        // The admission decision and the lifecycle it was made in are read in one critical section, so a stop/start that lands
        // right after cannot be mistaken for the lifecycle this change was verified in.
        let (gate, epochAtStart): (UpstreamSwitchAck.Outcome?, Int) = lock.withLock {
            if stopped { return (.failedVerification, lifecycle) }
            if switching { return (.rejectedBusy, lifecycle) }
            if requested <= generation && applied != nil { return (.rejectedStale, lifecycle) }
            switching = true
            return (nil, lifecycle)
        }
        DiagnosticLog.registerSensitive(path: c.path, relay: c.relay, profileID: c.profileID)
        if let gate {
            if gate == .failedVerification { return ack(gate, "The proxy is stopped; nothing was changed.") }
            diagnostics.log(.notice, "switch", gate == .rejectedBusy ? "Request refused: another change is still being verified." : "Request refused: a newer generation is already applied.", operation: op, generation: requested)
            return ack(gate, gate == .rejectedBusy ? "Another resolver change is still being verified." : "A newer resolver change was already applied.")
        }
        defer { lock.withLock { switching = false; switchProgress = nil } }
        let t0 = ContinuousClock.now
        func ms() -> Int { Int((ContinuousClock.now - t0) / .milliseconds(1)) }
        diagnostics.log(.info, "switch", "Change requested: resolver \(c.logIdentity) over \(c.protocolName).", operation: op, generation: requested)
        setProgress(requested, "connecting")
        // The primary alone is verified: a fallback answering would prove nothing about the resolver the user chose.
        let candidate = makeUpstream(c)
        let proved: String
        setProgress(requested, "verifying")
        diagnostics.log(.info, "verify", "Verifying with one encrypted query.", operation: op, generation: requested)
        do { proved = try await Self.verify(candidate, config: c, timeout: verificationTimeout) } catch {
            await candidate.close()
            let cause = FailureCause.classify(error)
            diagnostics.log(.warning, "verify", "Verification failed after \(ms()) ms: \(cause). The previous resolver was not changed.", operation: op, generation: requested)
            var a = ack(.failedVerification, "\(c.displayName) could not be reached over \(c.displayProtocol): \(FailureCause.reason(cause, serverName: c.serverName)). The previous resolver was not changed.")
            a.cause = cause
            return a
        }
        let now = AppliedUpstream(generation: requested, displayName: c.displayName, serverName: c.serverName, protocolName: c.protocolName,
                                  negotiated: proved, relay: c.transport == .odoh ? c.relay : nil, target: c.transport == .odoh ? c.serverName : nil,
                                  verifiedAt: Date(), hasFallback: !c.fallback.isEmpty, configID: c.identity)
        // Commit in one critical section that also checks the lifecycle, so a stop that arrived while verifying wins and the
        // resolver, its identity and the pipeline can never disagree.
        let committed: Bool = lock.withLock {
            guard lifecycle == epochAtStart, !stopped else { return false }
            generation = max(generation, requested); applied = now; failClosedReason = nil
            servingPrimary = candidate; servingConfig = c; routeCheck = nil       // verified just now, on the current route
            pipeline.setUpstream(UpstreamFactory.compose(primary: candidate, config: c), name: "\(c.displayName) · \(c.protocolName)")     // atomic swap; clears the cache; old one drains then closes
            return true
        }
        guard committed else {
            await candidate.close()
            diagnostics.log(.notice, "switch", "Change abandoned: the proxy was stopped while it was being verified.", operation: op, generation: requested)
            return ack(.interrupted, "The proxy was stopped while \(c.displayName) was being verified; nothing was changed.")
        }
        var saveError: String?
        do { try store.saveUpstream(c) } catch { saveError = error.localizedDescription }
        diagnostics.log(.info, "switch", "Applied: resolver \(c.logIdentity) over \(c.protocolName), verified in \(ms()) ms.", operation: op, generation: requested)
        if let saveError {
            diagnostics.log(.warning, "switch", "The resolver is in use but could not be saved for the next start: \(saveError)", operation: op, generation: requested)
            var a = ack(.applied, "Using \(c.displayName) over \(proved). Not saved for the next start: \(saveError)")
            a.persisted = false
            return a
        }
        var a = ack(.applied, "Using \(c.displayName) over \(proved).")
        a.persisted = true
        return a
    }

    static func describe(_ e: Error) -> String { (e as? LocalizedError)?.errorDescription ?? "\(e)" }

    /// One real query over the candidate's own transport. Success proves the protocol, because each client implements exactly one.
    static func verify(_ u: any DNSUpstream, config c: DNSProxyConfiguration, timeout: Duration) async throws -> String {
        let q = probeQuery()
        let reply: Data = try await withThrowingTaskGroup(of: Data.self) { g in
            g.addTask { try await u.query(q) }
            g.addTask { try await Task.sleep(for: timeout); throw DNSProxyError.timeout }
            defer { g.cancelAll() }
            return try await g.next()!
        }
        let (rcode, answers) = try validateProbeReply(query: q, reply: reply)
        let detail = await u.negotiatedDetail()
        let how: String
        switch c.transport {
        case .doh3: how = "HTTP/3 over QUIC (ALPN h3)"
        case .doq: how = "DNS over QUIC (ALPN doq)"
        case .tls: how = "TLS (DNS over TLS, port \(c.port))"
        case .https: how = "HTTPS (DNS over HTTPS)" + (detail.map { ", \($0)" } ?? "")
        case .odoh: how = "Oblivious DoH via relay \(URL(string: c.relay)?.host ?? c.relay) to target \(c.serverName)"
        case .dnscrypt: how = "DNSCrypt"
        case .cleartext: throw DNSProxyError.notPermitted("Plain DNS is not supported.")
        }
        return "\(how); test lookup answered \(rcode == 0 ? "NOERROR" : "NXDOMAIN") with \(answers) record\(answers == 1 ? "" : "s")"
    }

    /// A reply proves the resolver only if it is a response (QR) to a standard query (opcode 0) with the same ID, repeats our one
    /// question exactly (RFC 1035 §4.1.2, name compared without case), and says NOERROR or NXDOMAIN. SERVFAIL, REFUSED and the like
    /// mean the resolver is reachable but not resolving, which is a failed verification, not a pass.
    static func validateProbeReply(query q: Data, reply r: Data) throws -> (rcode: UInt8, answers: Int) {
        guard let qp = DNSWire.parse([UInt8](q)) else { throw DNSProxyError.badResponse }
        guard case .answer(let rp) = DNSWire.verify(query: qp, reply: [UInt8](r)) else { throw DNSProxyError.badResponse }
        return (UInt8(rp.rcode), rp.answerCount)
    }

    static func probeQuery() -> Data {
        var m = Data([UInt8.random(in: 0...255), UInt8.random(in: 0...255), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in ["example", "com"] { m.append(UInt8(label.utf8.count)); m.append(contentsOf: label.utf8) }
        m.append(contentsOf: [0, 0, 1, 0, 1])
        return m
    }

    public func resetStats(reply: @escaping () -> Void) { pipeline.resetStats(); reply() }

    /// Version 1 call, kept so an older app still works. It no longer applies anything directly: it goes through the same
    /// prepare, verify, commit path as `switchUpstream`, at the next generation, so an unverified resolver can never be activated.
    public func applyUpstream(_ json: Data, reply: @escaping (String?) -> Void) {
        nonisolated(unsafe) let reply = reply
        Task {
            let next = lock.withLock { generation } + 1
            let a = await switchResolver(json, generation: next)
            reply(a.outcome == .applied ? nil : a.detail)
        }
    }
}

extension JSONEncoder {
    static var iso: JSONEncoder { let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; return e }
}
extension JSONDecoder {
    public static var iso: JSONDecoder { let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d }
}

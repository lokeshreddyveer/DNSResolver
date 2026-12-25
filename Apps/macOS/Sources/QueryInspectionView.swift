import AppKit
import DNSDiagnostics
import DNSProxyCore
import DesignSystem
import PlatformMacOS
import SwiftUI

/// The capture's channel (owner, 2026-12-19): one per app process, so it outlives the Diagnostics screen and a closed window, and ends
/// with the app. The DNS proxy ends the capture when this connection closes: on Stop, on quitting (closed here first), and when the
/// app is force-quit or crashes (macOS closes the connection). Nothing is sent on it after Start.
@MainActor
final class InspectionLease {
    static let shared = InspectionLease()
    private var channel: InspectionChannel?
    /// The capture this app started and holds the channel for.
    private(set) var session: UInt64?
    private(set) var starting = false
    /// Changes whenever the channel does; a status report asked for under an older value is not used to judge ownership.
    private(set) var epoch: UInt64 = 0
    /// The DNS proxy's side went away (it restarted or stopped): the capture is gone.
    var onLost: (() -> Void)?

    private init() {
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { InspectionLease.shared.end() }
        }
    }

    func start() async -> Result<QueryInspectionSnapshot, ProxyLinkIssue> {
        end()
        starting = true; epoch &+= 1
        defer { starting = false; epoch &+= 1 }
        guard let ch = ProxyControlClient().inspectionChannel(onLost: { Task { @MainActor in InspectionLease.shared.lost() } }) else {
            return .failure(.notRegistered)
        }
        channel = ch
        let r = await ch.start()
        if channel === ch, ch.isOpen, case .success(let snap) = r, let id = snap.session { session = id }
        else if channel === ch { ch.end(); channel = nil; session = nil }
        return r
    }

    /// Closes the channel; the DNS proxy ends the capture and erases its entries.
    func end() {
        guard channel != nil || session != nil else { return }
        channel?.end(); channel = nil; session = nil; epoch &+= 1
    }

    private func lost() {
        guard channel != nil else { return }
        channel = nil; session = nil; epoch &+= 1
        onLost?()
    }
}

/// Phase 6 Batch D: temporary query inspection. The capture runs in the DNS proxy (off by default, 15 minutes, 200 lookups, memory only);
/// this keeps a copy of its entries only while the Diagnostics screen is open, read with the screen's existing 5-second refresh. Nothing
/// is written anywhere. A reply that started before the latest Start, Stop or Clear is dropped, so a cleared list is never filled again
/// from an older reply.
@MainActor @Observable
final class InspectionTool {
    /// The copy here and the rules that keep it current (`InspectionState`, unit-tested in the package).
    private(set) var state = InspectionState()
    private(set) var problem: String?
    private(set) var busy = false
    let isFixture: Bool
    /// Told whether a capture runs and until when, for the indicator on the Diagnostics tab.
    @ObservationIgnored var onState: ((ContinuousClock.Instant?) -> Void)?
    @ObservationIgnored private var endsAt: ContinuousClock.Instant?
    @ObservationIgnored private let send: @Sendable (QueryInspectionRequest) async -> Result<QueryInspectionSnapshot, ProxyLinkIssue>
    /// Start, on the capture's own channel, and closing that channel when the capture ends here.
    @ObservationIgnored private let begin: @Sendable () async -> Result<QueryInspectionSnapshot, ProxyLinkIssue>
    @ObservationIgnored private let end: @MainActor () -> Void

    init(isFixture: Bool = false, send: @escaping @Sendable (QueryInspectionRequest) async -> Result<QueryInspectionSnapshot, ProxyLinkIssue>,
         begin: @escaping @Sendable () async -> Result<QueryInspectionSnapshot, ProxyLinkIssue>, end: @escaping @MainActor () -> Void) {
        self.isFixture = isFixture; self.send = send; self.begin = begin; self.end = end
    }

    static func make() -> InspectionTool {
        #if DEBUG
        if let fixture = InspectionFixture.shared {
            return InspectionTool(isFixture: true, send: { await fixture.handle($0) }, begin: { await fixture.handle(.init(command: .start)) }, end: {})
        }
        #endif
        return InspectionTool(send: { await ProxyControlClient().inspection($0) }, begin: { await InspectionLease.shared.start() },
                              end: { InspectionLease.shared.end() })
    }

    var isActive: Bool { state.isActive }

    func start() async { await command(.start) }

    /// Erases the list here at once, then ends the capture in the DNS proxy.
    func stop() async {
        let request = state.request(.stop)
        forget()
        await run(request)
    }

    /// Erases the list here at once, then in the DNS proxy; the capture goes on.
    func clear() async { state.eraseRows(); await command(.clear) }

    /// One read, on the Diagnostics refresh: the entries since the last read, or all of them for a new session or generation. With no
    /// capture in the status report, nothing is asked and the copy here is erased.
    func refresh(status: QueryInspectionStatus?, statusKnown: Bool) async {
        if let endsAt, ContinuousClock.now >= endsAt { forget() }          // ended here on time, even before the proxy says so
        if isFixture {
            // The fixture's capture outlives this screen, as the DNS proxy's does; it has no status report to say so.
        } else if statusKnown {
            // The status report is the cheap answer to "is a capture running?": entries are asked for only when one is.
            guard status != nil else { if state.isActive { forget() }; return }
        } else {
            guard state.isActive else { return }
        }
        await run(state.request(.fetch))
    }

    /// Leaving the screen: nothing is kept here (the capture itself goes on in the DNS proxy until it ends or is stopped).
    func leave() { state.erase(); endsAt = nil }

    /// The capture ended (stopped, expired, or gone with the DNS proxy): nothing is kept here, and its channel is closed.
    func forget() {
        state.erase(); endsAt = nil
        end()
        onState?(nil)
    }

    private func command(_ c: QueryInspectionRequest.Command) async {
        busy = true
        await run(state.request(c))
        busy = false
    }

    private func run(_ request: QueryInspectionRequest) async {
        let token = state.begin()
        let r = request.command == .start ? await begin() : await send(request)
        switch r {
        case .failure(let e):
            if token == state.currentToken { problem = "The DNS proxy could not be asked: \(e.description)" }
        case .success(let s):
            guard state.apply(s, token: token) else { return }
            problem = nil
            if state.isActive {
                endsAt = .now + .seconds(state.remainingSeconds)
                onState?(endsAt)
            } else {
                endsAt = nil
                onState?(nil)
            }
        }
    }
}

/// The Diagnostics section: a compact entry point; the list opens below it in a plain panel while a capture runs.
struct InspectionSection: View {
    @Environment(AppModel.self) private var model
    let tool: InspectionTool
    @State private var search = ""
    @State private var filter: InspectionFilter = .all

    private var unavailable: String? {
        if model.effectiveEngine == .native {
            return "Query inspection observes the DNS proxy. With the Native engine macOS resolves names itself, so there is nothing to show. This never switches engines."
        }
        if !model.proxyActive { return "The DNS proxy is not running. Turn protection on to use query inspection." }
        if model.proxyPlatform == nil, !tool.isFixture { return "Not available in a simulated session." }
        if model.proxyLinkIssue != nil, !tool.isFixture { return "The DNS proxy is not answering right now." }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            header
            if tool.isActive, unavailable == nil { InspectionList(rows: shown, total: tool.state.rows.count).equatable() }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("inspectionCard")
    }

    private var shown: [InspectionRow] {
        InspectionFilter.apply(tool.state.rows, cachedIDs: tool.state.cachedIDs, filter: filter, search: search)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle("Query inspection")
            if let why = unavailable {
                Text(why).font(.system(size: 12)).foregroundStyle(.white.opacity(0.62)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("inspection.unavailable")
            } else {
                Text(InspectionText.privacy).font(.system(size: 12)).foregroundStyle(.white.opacity(0.55))
                    .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("inspection.privacy")
                if tool.isActive { activeControls } else {
                    Button("Start for 15 minutes") { Task { await tool.start() } }
                        .buttonStyle(PrimaryButtonStyle()).disabled(tool.busy)
                        .accessibilityIdentifier("inspection.start")
                }
                if let p = tool.problem {
                    Text(p).font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("inspection.problem")
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
    }

    private var activeControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Circle().fill(Tone.bad.color).frame(width: 8, height: 8).accessibilityHidden(true)
                Text("Recording · \(InspectionText.remaining(tool.state.remainingSeconds)) · \(InspectionText.held(tool.state.held, capacity: tool.state.capacity, rolledOver: tool.state.rolledOver))")
                    .font(.system(size: 12, weight: .medium)).monospacedDigit().fixedSize(horizontal: false, vertical: true)
                    .accessibilityLabel("Query inspection is recording. \(InspectionText.remaining(tool.state.remainingSeconds)). \(InspectionText.held(tool.state.held, capacity: tool.state.capacity, rolledOver: tool.state.rolledOver)).")
                    .accessibilityIdentifier("inspection.status")
                Spacer(minLength: 8)
                Button("Clear") { Task { await tool.clear() } }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("inspection.clear")
                Button("Stop") { Task { await tool.stop() } }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("inspection.stop")
            }
            HStack(spacing: 8) {
                TextField("Search names", text: $search).textFieldStyle(CinematicFieldStyle()).technicalTextInput()
                    .accessibilityLabel("Search names").accessibilityIdentifier("inspection.search")
                    .onChange(of: search) { _, new in if new.count > InspectionFilter.maxSearch { search = String(new.prefix(InspectionFilter.maxSearch)) } }
                Picker("Show", selection: $filter) {
                    ForEach(InspectionFilter.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu).labelsHidden().frame(width: 190)
                .accessibilityLabel("Show").accessibilityIdentifier("inspection.filter")
            }
        }
    }
}

/// The entries, newest first, in a plain panel (no glass material). Lazy: a row is made when it scrolls into view, and rows keep their
/// identity (the entry's sequence number), so a new entry adds one row instead of rebuilding the list.
private struct InspectionList: View, Equatable {
    let rows: [InspectionRow]
    let total: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if rows.isEmpty {
                Text(total == 0 ? "No lookups yet. Names appear here within a few seconds of an app looking them up." : "No lookups match.")
                    .font(.system(size: 12)).foregroundStyle(.white.opacity(0.55)).padding(Metrics.cardPadding)
                    .accessibilityIdentifier("inspection.empty")
            } else {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(rows) { r in
                        InspectionRowView(r: r)
                        if r.id != rows.last?.id { Divider().overlay(Color.white.opacity(0.06)) }
                    }
                }
                .padding(.vertical, 6)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.white.opacity(0.045), in: RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous).strokeBorder(Color.white.opacity(0.12), lineWidth: 0.8))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Lookups")
        .accessibilityIdentifier("inspection.list")
    }
}

private struct InspectionRowView: View, Equatable {
    let r: InspectionRow

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            // Wide enough for "12:26:31 PM" on one line; a 24-hour time leaves room to spare.
            Text(r.time).font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.5))
                .lineLimit(1).minimumScaleFactor(0.85).frame(width: 84, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(r.name).font(.system(size: 12, design: .monospaced)).foregroundStyle(.white.opacity(0.9))
                        .fixedSize(horizontal: false, vertical: true)
                    Text(r.type).font(.system(size: 10, weight: .semibold, design: .monospaced)).foregroundStyle(.white.opacity(0.6))
                }
                Text(r.outcome).font(.system(size: 11, weight: .medium)).foregroundStyle(InspectionRowView.color(r.tone))
                    .fixedSize(horizontal: false, vertical: true)
                Text(([r.detail] + r.marks).joined(separator: " · ")).font(.system(size: 10)).foregroundStyle(.white.opacity(0.5))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Metrics.cardPadding).padding(.vertical, 6)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(r.spoken)
        .accessibilityIdentifier("inspection.row.\(r.id)")
    }

    static func color(_ t: LookupPresentation.Tone) -> Color {
        switch t { case .good: Tone.good.color; case .neutral: .white.opacity(0.75); case .warning: Tone.warn.color; case .bad: Tone.bad.color }
    }
}

#if DEBUG
/// UI-test fixture (DNSRESOLVER_MOCK_INSPECTION, Debug builds only): a real `QueryInspector` fed synthetic lookups of reserved example
/// names (no traffic, nothing of the user's). Every mode adds three per read (steady traffic); "full" also fills the 200-entry buffer
/// at Start (230, so 30 roll over); "short" ends the capture 8 seconds after Start.
actor InspectionFixture {
    /// One per app process, like the DNS proxy's capture: it outlives the Diagnostics screen.
    static let shared: InspectionFixture? = ProcessInfo.processInfo.environment["DNSRESOLVER_MOCK_INSPECTION"].map { InspectionFixture(mode: $0) }
    private let inspector: QueryInspector
    private let mode: String
    private var n = 0

    init(mode: String) {
        self.mode = mode
        inspector = QueryInspector(duration: mode == "short" ? .seconds(8) : QueryInspector.duration)
    }

    func handle(_ req: QueryInspectionRequest) -> Result<QueryInspectionSnapshot, ProxyLinkIssue> {
        switch req.command {
        case .start:
            let s = inspector.start()
            if mode == "full" { for _ in 0..<230 { add() } } else { for _ in 0..<6 { add() } }
            return .success(inspector.snapshot(session: s.session, generation: s.generation, after: 0))
        case .stop: return .success(inspector.stop())
        case .clear: return .success(inspector.clear())
        case .fetch:
            if inspector.isActive { for _ in 0..<3 { add() } }
            return .success(inspector.snapshot(session: req.session, generation: req.generation, after: req.after))
        }
    }

    private func add() {
        guard let s = inspector.status()?.session else { return }
        n += 1
        let kinds: [(String, UInt16)] = [("www", 1), ("api", 28), ("ads", 1), ("blocked-by-provider", 1), ("missing", 1),
                                         ("timeout", 65), ("local", 1), ("very-long-label-for-a-name-that-wraps-across-the-row-in-the-panel.cdn.edge", 1)]
        let (label, qtype) = kinds[n % kinds.count]
        var e = QueryInspectionEntry(seq: 0, time: Date(), name: "\(label).site\(n).example", qtype: qtype)
        e.decision = .resolverAnswer; e.source = n % 3 == 0 ? .cache : .exchange; e.cache = n % 3 == 0 ? .hit : .miss
        e.answer = .positive; e.rcode = 0; e.resolverRcode = 0; e.resolverName = "Example Resolver · DNS over HTTPS"; e.route = .mainResolver
        e.micros = n % 3 == 0 ? 90 : UInt64(9_000 + (n % 7) * 1_500)
        switch label {
        case "ads": e.decision = .blockedByRule; e.source = .local; e.answer = nil; e.resolverRcode = nil; e.resolverName = nil; e.cache = nil; e.micros = 40
        case "blocked-by-provider": e.answer = .providerFiltered; e.resolverEDE = [15]
        case "missing": e.answer = .nxdomain; e.rcode = 3; e.resolverRcode = 3
        case "timeout": e.decision = .failed; e.answer = nil; e.resolverRcode = nil; e.failure = FailureCause.timeout; e.rcode = 2; e.source = .exchange; e.micros = 7_000_000
        case "local": e.decision = .localZone; e.source = .local; e.answer = nil; e.resolverRcode = nil; e.resolverName = nil; e.route = .localZone; e.cache = nil
        default: break
        }
        if n % 10 == 0 { e.fromLookupTool = true }
        inspector.recordForFixture(session: s, e)
    }
}
#endif

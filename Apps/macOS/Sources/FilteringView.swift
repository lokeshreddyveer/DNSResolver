import AppKit
import DNSFilterCore
import DNSProxyCore
import DesignSystem
import SwiftUI
import UniformTypeIdentifiers

/// Compact local-filtering overview. Lists, custom rules and advanced options live in `FilterListsView`.
struct FilteringView: View {
    @Environment(AppModel.self) private var model
    @State private var showLists = false
    @State private var pendingPreset: FilterPreset?

    var body: some View {
        if showLists {
            FilterListsView(back: { showLists = false })
        } else {
            overview
        }
    }

    private var f: FilterManager { model.filter }
    private var engineReady: Bool { model.proxyActive }

    private var overview: some View {
        ScrollView(showsIndicators: false) {
            VStack(alignment: .leading, spacing: 10) {
                header
                if !engineReady { engineNotice }
                presetCard
                statsCard
                footer
            }
            .padding(.horizontal, 32).padding(.top, 8).padding(.bottom, 20)
        }
        .scrollEdgeFade()
        .task(id: engineReady) {
            // Statistics are read while this screen is visible; no background polling otherwise.
            while !Task.isCancelled {
                await f.refreshStats()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private var header: some View {
        @Bindable var f = model.filter
        return HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Filtering").font(.system(size: 26, weight: .semibold, design: .rounded))
                Text(summary).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)).lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 40)
            Toggle("Local filtering", isOn: Binding(get: { f.settings.enabled }, set: { model.setFilteringEnabled($0) }))
                .toggleStyle(.switch).accessibilityIdentifier("filterToggle")
        }
        .padding(.trailing, 44)   // keeps clear of the gear button
    }

    private var summary: String {
        let up = model.proxyApplied.map { "\($0.displayName) · \($0.protocolName)" } ?? model.selectedProfile.map { $0.name } ?? "No resolver"
        let state = !engineReady ? "Starts with the DNS proxy" : (f.settings.enabled ? "On" : "Off")
        let doubled = (model.selectedVariant?.isFiltering == true && model.selectedCustom == nil) ? " · also filters on its server" : ""
        return "\(state) · Upstream \(up)\(doubled)"
    }

    private var engineNotice: some View {
        HStack(spacing: 12) {
            Image(systemName: "info.circle").foregroundStyle(Tone.warn.color).accessibilityHidden(true)
            Text(model.selection.engine == .proxy
                 ? "Press Use on the Overview to start the DNS proxy that carries this filter."
                 : "Filtering needs the DNS proxy. In Native mode macOS sends lookups straight to the resolver, so these rules are not applied.")
                .font(.system(size: 12)).foregroundStyle(.white.opacity(0.75)).lineLimit(2).accessibilityIdentifier("engineNotice")
            Spacer(minLength: 8)
            if model.selection.engine != .proxy {
                Button("Use DNS proxy") { model.setEngine(.proxy); model.section = .overview }
                    .buttonStyle(QuietButtonStyle()).disabled(!model.proxyAvailable).accessibilityIdentifier("switchToProxy")
            }
        }
        .glassCard(padding: 12)
    }

    /// The level decides the built-in lists. Light, Balanced and Strict fix them, so their categories are shown locked (dimmed when
    /// not covered) with the reason; only Custom unlocks categories here and single lists under Lists & rules. Choosing a fixed level
    /// is confirmed first, with what it changes; choosing Custom changes nothing and needs no confirmation.
    private var presetCard: some View {
        let current = f.settings.preset
        let editable = f.settings.listsEditable
        let included = FilterCatalog.all.filter { f.settings.catalogLists.contains($0.id) }.map(\.name)
        return VStack(alignment: .leading, spacing: 10) {
            SectionTitle("Protection level")
            Picker("Protection level", selection: Binding(get: { current }, set: { p in
                guard p != current else { return }
                if p == .custom { f.settings.apply(.custom) } else { pendingPreset = p }
            })) {
                ForEach(FilterPreset.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize().accessibilityIdentifier("preset")
            Text(current == .custom ? "Lists you chose yourself. Balanced is the recommended level." : current.summary)
                .font(.system(size: 11)).foregroundStyle(current == .strict ? Tone.warn.color : .white.opacity(0.6))
                .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("presetSummary")
            Divider().overlay(.white.opacity(0.06)).padding(.vertical, 2)
            HStack(spacing: 6) {
                Image(systemName: editable ? "slider.horizontal.3" : "lock.fill").font(.system(size: 10)).accessibilityHidden(true)
                Text(editable ? "Choose what to block" : "What \(current.title) blocks").font(.system(size: 11, weight: .semibold))
            }
            .foregroundStyle(.white.opacity(0.55))
            WrapLayout(spacing: 8) {
                ForEach(FilterListCategory.allCases) { c in categoryChip(c, editable: editable, level: current) }
            }
            Text(editable
                 ? "A category turns on its recommended lists. Pick exact lists, tiers and sizes under Lists & rules."
                 : "Set by the \(current.title) level. Choose Custom to pick categories and lists yourself.")
                .font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("levelHint")
            if !included.isEmpty {
                Text("Lists: " + included.formatted(.list(type: .and)) + ".")
                    .font(.system(size: 11)).foregroundStyle(.white.opacity(0.4)).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading).glassCard()
        .confirmationDialog("Use the \(pendingPreset?.title ?? "") level?", isPresented: Binding(get: { pendingPreset != nil }, set: { if !$0 { pendingPreset = nil } }),
                            titleVisibility: .visible, presenting: pendingPreset) { p in
            Button("Use \(p.title)") { f.settings.apply(p); pendingPreset = nil }.accessibilityIdentifier("confirmPreset")
            Button("Cancel", role: .cancel) { pendingPreset = nil }
        } message: { p in Text(Self.presetChange(p, from: f.settings)) }
    }

    /// A category: a switch at the Custom level; at a fixed level a locked indicator, bright when the level covers it.
    private func categoryChip(_ c: FilterListCategory, editable: Bool, level: FilterPreset) -> some View {
        let on = f.settings.categories.contains(c)
        return Button { f.settings.setCategory(c, on: !on) } label: { Label(c.shortTitle, systemImage: c.symbol) }
            .buttonStyle(PillToggleStyle(on: on))
            .disabled(!editable)
            .opacity(editable ? 1 : (on ? 0.9 : 0.35))
            .accessibilityIdentifier("category.\(c.rawValue)")
            .accessibilityValue(on ? "On" : "Off")
            .accessibilityHint(editable ? "" : "Set by the \(level.title) level. Choose Custom to change it.")
    }

    /// What applying `p` changes, in words: the lists it turns on and off, and what it leaves alone.
    static func presetChange(_ p: FilterPreset, from s: FilterSettings) -> String {
        let on = FilterCatalog.all.filter { p.lists?.contains($0.id) ?? false }.map(\.name)
        let off = FilterCatalog.all.filter { s.catalogLists.contains($0.id) && !(p.lists?.contains($0.id) ?? false) }.map(\.name)
        var t = p.summary + "\n\nOn: " + on.joined(separator: ", ") + "."
        if !off.isEmpty { t += "\nOff: " + off.joined(separator: ", ") + "." }
        if s.preset == .custom { t += "\n\nYour own choice of built-in lists is replaced. Choose Custom again to pick lists one by one." }
        t += "\n\nLists you added, your rules, exceptions and your resolver do not change."
        return t
    }

    private var statsCard: some View {
        // Counts describe local filtering, so they are only shown while it is on.
        let s = f.settings.enabled ? f.stats : nil
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                SectionTitle(s.map { "Since \($0.since.formatted(date: .abbreviated, time: .shortened))" } ?? (f.settings.enabled ? (f.statsIssue == nil ? "Statistics · connecting to the DNS proxy" : "Statistics · DNS proxy not reachable") : "Statistics · Local filtering is off"))
                Spacer()
                IconButton("arrow.counterclockwise", label: "Reset statistics") { Task { await f.resetStats() } }.disabled(s == nil)
            }
            HStack(spacing: 0) {
                stat("Total", s.map { Self.number($0.total) } ?? "—", id: "stat.total")
                stat("Allowed", s.map { Self.number($0.allowed) } ?? "—", id: "stat.allowed")
                stat("Blocked", s.map { Self.number($0.blocked) } ?? "—", id: "stat.blocked")
                stat("Blocking", s.map { String(format: "%.1f%%", $0.blockedFraction * 100) } ?? "—", id: "stat.percent")
            }
            if let s, let other = Self.otherOutcomes(s) {
                // Total is allowed + blocked + these, so the three large numbers alone never leave lookups unexplained.
                Text(other).font(.system(size: 11)).foregroundStyle(.white.opacity(0.6)).accessibilityIdentifier("stat.other")
            }
            if s == nil {
                Text(f.settings.enabled ? (f.statsIssue ?? "Counts appear as soon as the DNS proxy answers.") : "Turn on Local filtering to count allowed and blocked lookups. Counting starts when you switch it on.")
                    .font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).accessibilityIdentifier("stat.hint")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading).glassCard()
    }

    /// The lookups that are neither allowed nor blocked: answered locally (rewrites, discovery guards) and every failure the user
    /// saw, including errors the resolver itself returned. nil when there are none.
    static func otherOutcomes(_ s: DNSProxyStats) -> String? {
        var parts: [String] = []
        if s.rewritten > 0 { parts.append("\(number(s.rewritten)) answered locally") }
        if s.unsuccessful > 0 {
            var why: [String] = []
            if s.failed > 0 { why.append("\(number(s.failed)) here") }
            if s.upstreamRefused > 0 { why.append("\(number(s.upstreamRefused)) refused by the resolver") }
            if s.upstreamServfail > 0 { why.append("\(number(s.upstreamServfail)) SERVFAIL from the resolver") }
            parts.append("\(number(s.unsuccessful)) failed (\(why.joined(separator: ", ")))")
        }
        if s.cached > 0 { parts.append("\(number(s.cached)) of the allowed came from the cache") }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private func stat(_ title: String, _ value: String, id: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.system(size: 20, weight: .semibold, design: .rounded)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
            Text(title).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityRepresentation { Text("\(title): \(value)") }.accessibilityIdentifier(id)
    }

    /// The built count is a candidate; the extension's own count is what is protecting. "Active" is claimed only when the extension's
    /// policy version shows it holds what was built, never from equal counts.
    static func rulesText(built: Int, active: Int?, inSync: Bool) -> String {
        guard let a = active else { return "\(built.formatted()) rules built, not confirmed active" }
        return inSync ? "\(a.formatted()) rules active" : "\(a.formatted()) rules active (\(built.formatted()) built, not yet confirmed)"
    }

    static func number(_ n: UInt64) -> String { n.formatted(.number.grouping(.automatic)) }

    private var footer: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(f.isUpdating ? "Updating lists…" : (f.builtAt.map { (f.ruleCount > 0 ? Self.rulesText(built: f.ruleCount, active: f.activeRules, inSync: f.activeMatchesBuilt) + " · " : "") + "updated \($0.formatted(.relative(presentation: .named)))" } ?? "Lists not downloaded yet"))
                    .font(.system(size: 12, weight: .medium))
                if let m = f.message { Text(m).font(.system(size: 11)).foregroundStyle(Tone.warn.color).lineLimit(2) }
            }
            Spacer()
            IconButton("arrow.triangle.2.circlepath", label: "Update filter lists now") { Task { await f.updateNow() } }.disabled(f.isUpdating).accessibilityIdentifier("updateNow")
            Button("Lists & rules…") { showLists = true }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("openLists")
        }
    }
}

/// Secondary view on four tabs: lists, your rules, the rule tester with temporary exceptions, and options. Lists are a grid of
/// cards; a list published in tiers or sizes is one card with a dropdown, so alternatives are chosen, never stacked. Choices that
/// pick one value (interval, filter, tier) are dropdowns; per-list actions live in one menu on each card.
struct FilterListsView: View {
    @Environment(AppModel.self) private var model
    let back: () -> Void
    @State private var tab: Tab = .lists
    @State private var search = ""
    @State private var category: FilterListCategory?
    @State private var show: Show = .all
    @State private var details: String?
    /// The tier last used on a card that is now off, so turning the card on again brings it back. Display state only.
    @State private var lastVariant: [String: String] = [:]
    @State private var newURL = ""
    @State private var newName = ""
    @State private var error: String?
    @State private var importing = false
    @State private var testName = ""
    @State private var testType: UInt16 = 1
    @State private var testAnswer = ""
    @State private var exceptionDomain = ""
    @State private var exceptionError: String?
    @State private var rebindingText = ""
    @State private var rebindingError: String?
    @State private var heldError: String?

    enum Tab: String, CaseIterable, Identifiable { case lists, rules, test, options; var id: String { rawValue } }
    enum Show: String, CaseIterable, Identifiable {
        case all, on, off, attention
        var id: String { rawValue }
        var title: String { switch self { case .all: "All lists"; case .on: "On"; case .off: "Off"; case .attention: "Needs attention" } }
    }

    /// One card: a built-in list, or the lists of a catalog group (tiers or sizes of one list, at most one of them on).
    struct Family: Identifiable {
        let id: String
        let title: String
        let members: [FilterListSource]
        var isGroup: Bool { members.count > 1 }
        var category: FilterListCategory? { members.first?.category }
        /// "Light", "Pro++", "Medium": the member's name without the family's; the unsuffixed member is the full list.
        func variant(_ s: FilterListSource) -> String {
            let rest = s.name.dropFirst(title.count).trimmingCharacters(in: CharacterSet(charactersIn: " ()"))
            return rest.isEmpty ? "Full" : rest
        }
    }

    /// Catalog groups folded into one card each, ordered by category (all-in-one first), then catalog order.
    static let families: [Family] = {
        var out: [Family] = [], seen = Set<String>()
        for s in FilterCatalog.all {
            guard let g = FilterCatalog.info[s.id]?.group else { out.append(Family(id: s.id, title: s.name, members: [s])); continue }
            guard seen.insert(g).inserted else { continue }
            let members = FilterCatalog.all.filter { FilterCatalog.info[$0.id]?.group == g }
            out.append(Family(id: g, title: commonTitle(members.map(\.name)), members: members))
        }
        let rank = { (f: Family) in f.category.flatMap { FilterListCategory.allCases.firstIndex(of: $0) } ?? Int.max }
        return out.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map(\.element)
    }()

    /// The words every name starts with ("HaGeZi Multi").
    static func commonTitle(_ names: [String]) -> String {
        guard var common = names.first?.split(separator: " ").map(String.init) else { return "" }
        for n in names.dropFirst() {
            let w = n.split(separator: " ").map(String.init)
            common = Array(zip(common, w).prefix { $0 == $1 }.map(\.0))
        }
        return common.joined(separator: " ")
    }

    private var f: FilterManager { model.filter }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header.padding(.horizontal, 32)
            ScrollView(showsIndicators: false) {
                VStack(alignment: .leading, spacing: 12) {
                    switch tab {
                    case .lists: listsTab
                    case .rules: rulesTab
                    case .test: testTab
                    case .options: optionsTab
                    }
                }
                .padding(.horizontal, 32).padding(.top, 4).padding(.bottom, 16)
            }
            .scrollEdgeFade()
        }
        .padding(.top, 14)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.plainText, .text, .data]) { r in
            if case .success(let url) = r { Task { error = await f.previewList(name: url.lastPathComponent, url: url.absoluteString) } }
        }
        .onAppear { rebindingText = f.settings.rebindingExceptions.joined(separator: "\n") }
    }

    // MARK: Header and tabs

    /// One row: where you came from, where you are, and the four sections.
    private var header: some View {
        HStack(spacing: 12) {
            Button { back() } label: { Label("Filtering", systemImage: "chevron.left") }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("listsBack")
            Text("Lists & rules").font(.system(size: 20, weight: .semibold, design: .rounded)).lineLimit(1)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 12)
            Picker("Section", selection: $tab) {
                ForEach(Tab.allCases) { Text(tabTitle($0)).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize().accessibilityIdentifier("listsTabs")
        }
    }

    private func tabTitle(_ t: Tab) -> String {
        func n(_ c: Int) -> String { c > 0 ? " · \(c)" : "" }
        switch t {
        case .lists: return "Lists" + n(f.settings.activeSources.count)
        case .rules: return "Rules" + n(ruleLineCount)
        case .test: return "Test"
        case .options: return "Options"
        }
    }

    /// Lines of the owner's rules that are rules (blank lines and comments left out).
    private var ruleLineCount: Int {
        f.settings.userRules.split(whereSeparator: \.isNewline).reduce(0) { c, l in
            let t = l.trimmingCharacters(in: .whitespaces)
            return c + (t.isEmpty || t.hasPrefix("!") || t.hasPrefix("#") ? 0 : 1)
        }
    }

    // MARK: Lists tab

    @ViewBuilder private var listsTab: some View {
        summaryStrip
        let shown = visibleFamilies
        HStack(alignment: .center, spacing: 10) {
            SectionTitle("Built-in lists")
            Text("\(Self.families.filter { selected($0) != nil }.count) of \(Self.families.count) on").font(.system(size: 11)).foregroundStyle(.white.opacity(0.4))
                .lineLimit(1)
            Spacer(minLength: 8)
            searchField
            filterMenu
        }
        .padding(.top, 4)
        if !f.settings.listsEditable { levelLock }
        if shown.isEmpty {
            note("No built-in list matches.").padding(.vertical, 6)
        } else {
            CardGrid { ForEach(shown) { familyCard($0) } }
        }
        if category == nil {
            let custom = f.settings.customLists.filter { s in matches(search, s.name + " " + s.url) && shows(s, on: !f.settings.disabledCustomLists.contains(s.id)) }
            sectionHeader("Added by you", f.settings.customLists.isEmpty ? "hosts files, domain lists and AdGuard DNS syntax" : "\(f.settings.customLists.count) added")
            CardGrid {
                ForEach(custom) { customCard($0) }
                addCard
            }
            pendingPanel
        }
    }

    private var summaryStrip: some View {
        @Bindable var f = model.filter
        let active = f.settings.activeSources
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 12) {
                iconTile("shield.lefthalf.filled", Tone.good.color, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(f.settings.preset.title) level").font(.system(size: 15, weight: .semibold))
                    Text(stripSummary(active)).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).lineLimit(2)
                }
                Spacer(minLength: 12)
                if f.isUpdating || f.measuringOverlap {
                    ProgressView().controlSize(.small).accessibilityLabel(f.isUpdating ? "Updating lists" : "Comparing lists")
                }
                Picker("Automatic updates", selection: $f.settings.refreshInterval) {
                    ForEach(ListRefreshInterval.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu).fixedSize().accessibilityIdentifier("refreshInterval")
                .help("Lists are checked while DNS Resolver is running, also from the menu bar with the window closed. A list that has not changed is not downloaded again. Nothing is downloaded while the app is quit; the filter in use keeps working.")
                Menu {
                    Button("Update all lists now") { Task { await f.updateNow() } }.disabled(f.isUpdating || active.isEmpty)
                    Button("Compare the lists in use") { f.measureOverlap() }
                        .disabled(f.measuringOverlap || active.count < 2).accessibilityIdentifier("compareLists")
                } label: { Self.menuGlyph("List actions", size: 16) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().help("List actions")
                .accessibilityLabel("List actions").accessibilityIdentifier("listActions")
            }
            if let m = f.overlapMessage {
                Text(m).font(.system(size: 11)).foregroundStyle(.white.opacity(0.7)).fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("overlapMessage")
                note("For each list in use: the entries no other list in use already covers. A list with few of them adds little. Entries a broader rule already covers are left out of the filter automatically.")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading).glassCard(padding: 14)
    }

    private func stripSummary(_ active: [FilterListSource]) -> String {
        let lists = "\(active.count) list\(active.count == 1 ? "" : "s") on"
        if f.builtAt != nil, f.ruleCount > 0 {
            return lists + " · " + FilteringView.rulesText(built: f.ruleCount, active: f.activeRules, inSync: f.activeMatchesBuilt)
        }
        let entries = active.reduce(0) { $0 + (FilterCatalog.info[$1.id]?.approxEntries ?? f.sources[$1.id]?.rules ?? 0) }
        return entries > 0 ? lists + " · about \(Self.compact(entries)) entries" : lists
    }

    private var searchField: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundStyle(.white.opacity(0.45)).accessibilityHidden(true)
            TextField("Search", text: $search).textFieldStyle(.plain).font(.system(size: 12)).accessibilityLabel("Search lists").accessibilityIdentifier("listSearch")
            if !search.isEmpty {
                Button { search = "" } label: { Image(systemName: "xmark.circle.fill") }.buttonStyle(.plain)
                    .foregroundStyle(.white.opacity(0.45)).accessibilityLabel("Clear search")
            }
        }
        .padding(.horizontal, 10).frame(width: 170, height: 26)
        .background(RoundedRectangle(cornerRadius: Metrics.fieldRadius, style: .continuous).fill(.white.opacity(0.07)))
    }

    /// Category and on/off in one dropdown; its title says what is filtered.
    private var filterMenu: some View {
        let filtered = category != nil || show != .all
        let title = [category?.shortTitle, show == .all ? nil : show.title].compactMap { $0 }.joined(separator: " · ")
        return Menu {
            Picker("Category", selection: $category) {
                Text("All categories").tag(FilterListCategory?.none)
                ForEach(FilterListCategory.allCases) { c in Label(c.title, systemImage: c.symbol).tag(Optional(c)) }
            }
            .pickerStyle(.inline)
            Picker("Show", selection: $show) { ForEach(Show.allCases) { Text($0.title).tag($0) } }.pickerStyle(.inline)
            if filtered {
                Divider()
                Button("Show all lists") { category = nil; show = .all }
            }
        } label: {
            Label(filtered ? title : "Filter", systemImage: filtered ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .menuStyle(.borderlessButton).fixedSize().help("Filter lists by category or state")
        .accessibilityLabel(filtered ? "Filter: \(title)" : "Filter lists").accessibilityIdentifier("listFilter")
    }

    private var visibleFamilies: [Family] {
        Self.families.filter { fam in
            let on = selected(fam)
            let shownMember = on ?? fam.members[0]
            return (category == nil || fam.category == category)
                && matches(search, ([fam.title] + fam.members.map { $0.name + " " + (FilterCatalog.info[$0.id]?.summary ?? "") }).joined(separator: " "))
                && shows(shownMember, on: on != nil)
        }
    }

    private func matches(_ q: String, _ text: String) -> Bool {
        let q = q.trimmingCharacters(in: .whitespaces)
        return q.isEmpty || text.localizedCaseInsensitiveContains(q)
    }

    private func shows(_ s: FilterListSource, on: Bool) -> Bool {
        switch show {
        case .all: return true
        case .on: return on
        case .off: return !on
        case .attention: return on && needsAttention(s)
        }
    }

    private func needsAttention(_ s: FilterListSource) -> Bool {
        switch f.health(s, on: true).state {
        case .damaged, .held, .usingSavedCopy, .notDownloaded: return true
        default: return f.sources[s.id]?.error != nil
        }
    }

    /// The member of `fam` that is on, if any.
    private func selected(_ fam: Family) -> FilterListSource? { fam.members.first { f.settings.catalogLists.contains($0.id) } }

    /// The member a card shows while off: the one last used here, else the Balanced level's choice, else the first.
    private func preferred(_ fam: Family) -> FilterListSource {
        let balanced = FilterPreset.balanced.lists ?? []
        return fam.members.first { $0.id == lastVariant[fam.id] } ?? fam.members.first { balanced.contains($0.id) } ?? fam.members[0]
    }

    private func setFamily(_ fam: Family, on: Bool, member: String) {
        if on { f.settings.setCatalogList(member, on: true); return }
        if let s = selected(fam) { lastVariant[fam.id] = s.id }
        var s = f.settings
        s.catalogLists.subtract(fam.members.map(\.id)); s.customLevel = true
        f.settings = s
    }

    /// Why the built-in lists cannot be changed here, and the one way to change them.
    private var levelLock: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.fill").font(.system(size: 12)).foregroundStyle(.white.opacity(0.5)).accessibilityHidden(true)
            Text("The \(f.settings.preset.title) level chooses the built-in lists. Lists you add and your own rules work at every level.")
                .font(.system(size: 11)).foregroundStyle(.white.opacity(0.7)).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Button("Customize") { f.settings.apply(.custom) }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("customizeLevel")
                .help("Switch to the Custom level, starting from the lists that are on now")
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous).fill(.white.opacity(0.05)))
        .accessibilityElement(children: .contain)
    }

    private func familyCard(_ fam: Family) -> some View {
        let chosen = selected(fam)
        let s = chosen ?? preferred(fam)
        let on = chosen != nil
        let tint = Self.tint(fam.category)
        let info = FilterCatalog.info[s.id]
        let editable = f.settings.listsEditable
        return listCard(on: on, tint: tint) {
            HStack(alignment: .top, spacing: 10) {
                iconTile(fam.category?.symbol ?? "list.bullet", tint)
                VStack(alignment: .leading, spacing: 3) {
                    Text(fam.title).font(.system(size: 13, weight: .semibold)).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                    if fam.isGroup {
                        Picker("\(fam.title) version", selection: Binding(get: { s.id }, set: { f.settings.setCatalogList($0, on: true) })) {
                            ForEach(fam.members) { m in
                                Text("\(fam.variant(m)) · \(Self.compact(FilterCatalog.info[m.id]?.approxEntries ?? 0))").tag(m.id)
                            }
                        }
                        .pickerStyle(.menu).labelsHidden().controlSize(.small).fixedSize().disabled(!editable)
                        .accessibilityLabel("\(fam.title) version").accessibilityIdentifier("variant.\(fam.id)")
                    } else if let c = fam.category {
                        Text(c.title).font(.system(size: 11)).foregroundStyle(tint.opacity(0.9))
                    }
                }
                Spacer(minLength: 4)
                Toggle("Use \(fam.title)", isOn: Binding(get: { on }, set: { setFamily(fam, on: $0, member: s.id) }))
                    .toggleStyle(.switch).controlSize(.small).labelsHidden().disabled(!editable)
                    .accessibilityIdentifier(fam.isGroup ? "family.\(fam.id)" : "catalog.\(s.id)")
                    .accessibilityHint(editable ? "" : "Set by the \(f.settings.preset.title) level. Choose Customize to change it.")
            }
            if let info {
                Text(info.summary).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true).help(info.summary)
            }
            Spacer(minLength: 0)
            if let info { metaRow(info) }
            footer(s, on: on, custom: false)
        }
        .opacity(!editable && !on ? 0.55 : 1)
    }

    private func metaRow(_ info: CatalogInfo) -> some View {
        let (short, tone): (String, Color) = switch info.breakage {
        case .minimal: ("Minimal breakage", .white.opacity(0.6))
        case .low: ("Low breakage", .white.opacity(0.6))
        case .moderate: ("Some breakage", Tone.warn.color)
        case .high: ("Frequent breakage", Tone.bad.color)
        }
        return HStack(spacing: 6) {
            Text("≈ \(Self.compact(info.approxEntries)) entries").font(.system(size: 11, weight: .medium)).foregroundStyle(.white.opacity(0.7))
                .accessibilityLabel("About \(info.approxEntries.formatted()) entries")
            Text(short).font(.system(size: 10, weight: .semibold)).foregroundStyle(tone)
                .padding(.horizontal, 7).padding(.vertical, 2).background(Capsule().fill(tone.opacity(0.14)))
                .help(info.breakage.title).accessibilityLabel(info.breakage.title)
        }
    }

    /// Health, the actions menu and (when a new copy was held back) the choice about it.
    @ViewBuilder private func footer(_ s: FilterListSource, on: Bool, custom: Bool) -> some View {
        Divider().overlay(.white.opacity(0.08))
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) { healthLines(s, on: on) }
            Spacer(minLength: 4)
            actionsMenu(s, on: on, custom: custom)
        }
        if on { heldPanel(s) }
    }

    private func customCard(_ s: FilterListSource) -> some View {
        let on = !f.settings.disabledCustomLists.contains(s.id)
        let tint = Self.tint(nil)
        return listCard(on: on, tint: tint) {
            HStack(alignment: .top, spacing: 10) {
                iconTile(s.url.hasPrefix("file:") ? "doc.text" : "link", tint)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: s.name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                    Text(verbatim: s.url).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).lineLimit(1).truncationMode(.middle).help(s.url)
                }
                Spacer(minLength: 4)
                Toggle("Enable \(s.name)", isOn: Binding(get: { on }, set: { v in
                    if v { f.settings.disabledCustomLists.remove(s.id) } else { f.settings.disabledCustomLists.insert(s.id) }
                }))
                .toggleStyle(.switch).controlSize(.small).labelsHidden()
            }
            Spacer(minLength: 0)
            footer(s, on: on, custom: true)
        }
    }

    private var addCard: some View {
        listCard(on: false, tint: Tone.neutral.color, dashed: true) {
            HStack(spacing: 10) {
                iconTile("plus", Tone.neutral.color)
                Text("Add a list").font(.system(size: 13, weight: .semibold))
            }
            TextField("https://…/list.txt", text: $newURL).textFieldStyle(CinematicFieldStyle())
                .accessibilityLabel("Address of the list to add").accessibilityIdentifier("newListURL").technicalTextInput().onSubmit { if !newURL.isEmpty, !f.previewing { add() } }
            HStack(spacing: 8) {
                Button("Check and add") { add() }.buttonStyle(QuietButtonStyle()).disabled(newURL.isEmpty || f.previewing).accessibilityIdentifier("addList")
                IconButton("doc.badge.plus", label: "Add a list from a file") { importing = true }.accessibilityIdentifier("addListFile")
            }
            if let error { Text(error).font(.system(size: 11)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true) }
            Spacer(minLength: 0)
            note("https:// or a local file. You see what it adds before it is added.")
        }
    }

    @ViewBuilder private func actionsMenu(_ s: FilterListSource, on: Bool, custom: Bool) -> some View {
        Group {
            if f.refreshing.contains(s.id) {
                ProgressView().controlSize(.small).accessibilityLabel("Updating \(s.name)")
            } else {
                Menu {
                    Button("Update now") { Task { await f.updateList(s.id) } }
                        .disabled(f.isUpdating || !f.settings.activeSources.contains { $0.id == s.id })
                    Button("Details…") { details = s.id }
                    scheduleMenu(s)
                    if let u = FilterCatalog.info[s.id].flatMap({ URL(string: $0.homepage) }) { Link("Open website", destination: u) }
                    if custom {
                        Divider()
                        Button("Remove list", role: .destructive) { f.removeList(s.id) }
                    }
                } label: { Self.menuGlyph("Actions for \(s.name)", size: 15) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().help("Actions for \(s.name)")
                .accessibilityLabel("Actions for \(s.name)")
            }
        }
        .popover(isPresented: Binding(get: { details == s.id }, set: { if !$0 { details = nil } }), arrowEdge: .bottom) { detailsView(s, on: on) }
    }

    /// Batch E: a list can apply only during a schedule. Its rules stay compiled; the DNS proxy switches them at the times set.
    @ViewBuilder private func scheduleMenu(_ s: FilterListSource) -> some View {
        let schedules = f.usableSchedules
        if schedules.isEmpty {
            Button("Apply during a schedule…") { if let id = f.addSchedule() { f.setListSchedule(s.id, id); tab = .rules } }
        } else {
            Picker("Applies", selection: Binding(get: { f.settings.listSchedules[s.id].flatMap { id in schedules.contains { $0.id == id } ? id : nil } ?? "" },
                                                 set: { f.setListSchedule(s.id, $0.isEmpty ? nil : $0) })) {
                Text("Always").tag("")
                ForEach(schedules) { Text("During \($0.name)").tag($0.id) }
            }
        }
    }

    private func detailsView(_ s: FilterListSource, on: Bool) -> some View {
        let info = FilterCatalog.info[s.id]
        let h = f.health(s, on: on)
        return VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: s.name).font(.system(size: 14, weight: .semibold))
            if let info {
                Text(info.summary).fixedSize(horizontal: false, vertical: true)
                Text("About \(info.approxEntries.formatted()) entries · \(info.breakage.title) · Licence: \(info.licence)")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Text(verbatim: s.url).font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                .lineLimit(3).fixedSize(horizontal: false, vertical: true)
            Divider()
            Text(h.status).fixedSize(horizontal: false, vertical: true)
            if let p = h.problem ?? (on ? f.sources[s.id]?.error : nil) { Text(p).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
        }
        .font(.system(size: 12)).padding(16).frame(width: 360, alignment: .leading)
    }

    private func sectionHeader(_ title: String, _ detail: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            SectionTitle(title)
            Text(detail).font(.system(size: 11)).foregroundStyle(.white.opacity(0.4)).lineLimit(1)
            Spacer(minLength: 0)
        }
        .padding(.top, 6)
    }

    private func listCard<C: View>(on: Bool, tint: Color, dashed: Bool = false, @ViewBuilder _ content: () -> C) -> some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        return VStack(alignment: .leading, spacing: 8) { content() }
            .padding(14)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(shape.fill(on ? tint.opacity(0.09) : .white.opacity(0.035)))
            .overlay(shape.strokeBorder(on ? tint.opacity(0.5) : .white.opacity(dashed ? 0.2 : 0.08),
                                        style: StrokeStyle(lineWidth: 1, dash: dashed ? [5, 4] : [])))
            .accessibilityElement(children: .contain)
    }

    private func iconTile(_ symbol: String, _ tint: Color, size: CGFloat = 32) -> some View {
        Image(systemName: symbol).font(.system(size: size * 0.44, weight: .semibold)).foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous).fill(tint.opacity(0.16)))
            .accessibilityHidden(true)
    }

    /// A hue per category, distinct from the status colours (green, amber, red) used for health.
    static func tint(_ c: FilterListCategory?) -> Color {
        switch c {
        case .allInOne: Color(red: 0.36, green: 0.82, blue: 0.86)
        case .ads: Color(red: 1.0, green: 0.62, blue: 0.36)
        case .trackers: Color(red: 0.72, green: 0.6, blue: 1.0)
        case .malware: Color(red: 1.0, green: 0.48, blue: 0.55)
        case .telemetry: Color(red: 0.45, green: 0.66, blue: 1.0)
        case .adult: Color(red: 1.0, green: 0.55, blue: 0.8)
        case .fingerprinting: Color(red: 0.5, green: 0.88, blue: 0.98)
        case nil: Color(white: 0.82)
        }
    }

    /// The "⋯" of a menu. AppKit takes a menu button's spoken name from its image, and the SF Symbol's own description ("More")
    /// wins over a SwiftUI label, so the image carries the menu's name itself.
    static func menuGlyph(_ name: String, size: CGFloat) -> Image {
        let symbol = NSImage(systemSymbolName: "ellipsis.circle", accessibilityDescription: name)?
            .withSymbolConfiguration(NSImage.SymbolConfiguration(pointSize: size, weight: .regular))
        return symbol.map { Image(nsImage: $0) } ?? Image(systemName: "ellipsis.circle")
    }

    static func compact(_ n: Int) -> String { n.formatted(.number.notation(.compactName).precision(.significantDigits(1...3))) }

    // MARK: Your rules tab

    @ViewBuilder private var rulesTab: some View {
        @Bindable var f = model.filter
        card("Your rules") {
            TextEditor(text: $f.settings.userRules)
                .font(.system(size: 12, design: .monospaced)).scrollContentBackground(.hidden)
                .frame(minHeight: 150).padding(8)
                .background(.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
                .overlay(alignment: .topLeading) {
                    if f.settings.userRules.isEmpty {
                        Text(verbatim: "||ads.example^\n@@||ok.example^\n! lines starting with ! are notes")
                            .font(.system(size: 12, design: .monospaced)).foregroundStyle(.white.opacity(0.25))
                            .padding(.leading, 13).padding(.top, 8).allowsHitTesting(false).accessibilityHidden(true)
                    }
                }
                .accessibilityLabel("Custom filtering rules").accessibilityIdentifier("userRules").technicalTextInput()
            issues
            if f.unsupportedLines > 0 { note("\(f.unsupportedLines) line\(f.unsupportedLines == 1 ? "" : "s") across your rules and lists use syntax that is not supported and were skipped (URL paths, $client, browser-only rules, or patterns over the limits).") }
            note("One rule per line. Lines starting with ! or # are comments. Changes apply as you type.")
        }
        RuleGroupsCard()
        SchedulesCard()
        card("Syntax") {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 5) {
                ForEach(Self.syntax, id: \.0) { what, example in
                    GridRow {
                        Text(what).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55))
                        Text(verbatim: example).font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.85)).textSelection(.enabled)
                    }
                }
            }
            note("A rewrite can also answer with an alias host name, NXDOMAIN, or NOERROR;TXT|MX|SRV|PTR;value. Order: rewrite, temporary exception, $important allow, $important block, allow, block.")
        }
    }

    static let syntax: [(String, String)] = [
        ("Block", "||ads.example^"), ("Allow", "@@||ok.example^"), ("Exact name only", "|example.org^"), ("Wildcard", "||ads*.example^"),
        ("Keyword", "*track*"), ("Regular expression", "/^ad[0-9]+\\./"), ("By answer address", "10.0.0.0/8"),
        ("Rewrite", "||home.example^$dnsrewrite=192.168.1.5"), ("Mapping", "nas.home = 192.168.1.5, fd00::5"),
        ("Modifiers", "$important  $dnstype=AAAA (~A excludes)  $denyallow=a.example  $badfilter"),
    ]

    // MARK: Test tab

    @ViewBuilder private var testTab: some View {
        card("Test a name") { tester }
        card("Temporary exceptions") { temporaryExceptions }
    }

    // MARK: Options tab

    @ViewBuilder private var optionsTab: some View {
        @Bindable var f = model.filter
        card("Answers") {
            HStack {
                Text("Blocked answer")
                Spacer(minLength: 12)
                Picker("Blocked answer", selection: $f.settings.blockMode) {
                    ForEach(BlockMode.allCases) { Text($0.title).tag($0) }
                }.pickerStyle(.menu).labelsHidden().fixedSize().accessibilityLabel("Blocked answer").accessibilityIdentifier("blockMode")
            }
            Toggle("Cache answers (respects TTL)", isOn: $f.settings.cacheEnabled).toggleStyle(TrailingSwitchStyle())
        }
        card("Encrypted DNS and Private Relay") {
            Toggle("Discourage built-in encrypted-DNS upgrades", isOn: $f.settings.keepFilteringEffective).toggleStyle(TrailingSwitchStyle())
                .accessibilityIdentifier("keepEffective")
            note("Tells macOS (_dns.resolver.arpa) there is no upgrade path, and tells Firefox’s automatic DoH to stay off (use-application-dns.net). It does not stop apps with their own DoH/DoT, a secure-DNS setting you turned on in a browser, or encrypted-DNS details a network hands out by DHCP or router advertisement. Those lookups never reach this filter.")
            Toggle("Let networks switch off iCloud Private Relay (optional)", isOn: $f.settings.privateRelayFallback).toggleStyle(TrailingSwitchStyle())
                .accessibilityIdentifier("privateRelay").padding(.top, 4)
            note("Off by default. Private Relay hides your lookups from every filter. If you turn this on, this filter answers “name not found” for mask.icloud.com and mask-h2.icloud.com, the way Apple documents for networks that filter. macOS then shows that Private Relay is off for the network, and Safari traffic is no longer relayed. Turn it off again to restore Private Relay.")
        }
        card("Local network") {
            Toggle("Rebinding protection (optional)", isOn: $f.settings.rebindingProtection).toggleStyle(TrailingSwitchStyle())
                .accessibilityIdentifier("rebindingProtection")
            note("Off by default. When on, an answer from the public resolver that points to this Mac or your local network (\(RebindingRanges.description)) is replaced by “no data”, so a website cannot use DNS to reach devices on your network. Private domains answered by your own encrypted resolvers, local names (.local, home.arpa) and rewrites are not affected. Names that should resolve to local addresses (for example plex.direct) go below, one per line, and cover their subdomains.")
            if f.settings.rebindingProtection {
                TextEditor(text: $rebindingText)
                    .font(.system(size: 12, design: .monospaced)).scrollContentBackground(.hidden)
                    .frame(height: 52).padding(8)
                    .background(.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
                    .accessibilityLabel("Rebinding protection exceptions").accessibilityIdentifier("rebindingExceptions").technicalTextInput()
                    .onChange(of: rebindingText) { _, t in rebindingError = f.setRebindingExceptions(t) }
                if let rebindingError { Text(rebindingError).font(.system(size: 11)).foregroundStyle(Tone.bad.color) }
            }
        }
        note("Names you look up are never stored. Only counts (total, allowed, blocked) are kept in memory and reset when you press Reset. The rule tester keeps nothing either.")
            .padding(.horizontal, 4)
    }

    // MARK: Phase 1 cards

    @ViewBuilder private var issues: some View {
        let list = f.ruleIssues
        if !list.isEmpty {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(list.prefix(6).enumerated()), id: \.offset) { _, i in
                    Label(i.message, systemImage: i.kind == .invalid ? "xmark.octagon" : (i.kind == .conflict ? "exclamationmark.triangle" : "doc.on.doc"))
                        .font(.system(size: 11)).foregroundStyle(i.kind == .invalid ? Tone.bad.color : Tone.warn.color)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if list.count > 6 { note("and \(list.count - 6) more") }
            }
            .accessibilityElement(children: .combine).accessibilityIdentifier("ruleIssues")
        }
    }

    static let testTypes: [(String, UInt16)] = [("A", 1), ("AAAA", 28), ("HTTPS", 65), ("CNAME", 5), ("TXT", 16), ("MX", 15), ("SRV", 33), ("PTR", 12), ("ANY", 255)]

    @ViewBuilder private var tester: some View {
        HStack(spacing: 8) {
            TextField("name to test, e.g. ads.example.com", text: $testName).textFieldStyle(CinematicFieldStyle())
                .accessibilityLabel("Name to test").accessibilityIdentifier("testName").onSubmit(runTest).technicalTextInput()
            Picker("Type", selection: $testType) { ForEach(Self.testTypes, id: \.1) { Text($0.0).tag($0.1) } }
                .pickerStyle(.menu).labelsHidden().frame(width: 90).accessibilityLabel("Record type").accessibilityIdentifier("testType")
            Button("Test", action: runTest).buttonStyle(QuietButtonStyle()).disabled(testName.trimmingCharacters(in: .whitespaces).isEmpty || f.inspecting)
                .accessibilityIdentifier("runTest")
        }
        TextField("optional: an answer to check, e.g. 192.168.1.10 or cdn.tracker.example", text: $testAnswer).textFieldStyle(CinematicFieldStyle())
            .accessibilityLabel("Answer to check, optional").accessibilityIdentifier("testAnswer").onSubmit(runTest).technicalTextInput()
        if let e = f.inspectionError { Text(e).font(.system(size: 11)).foregroundStyle(Tone.bad.color) }
        if let r = f.inspection { inspectionView(r) }
        else { note(model.proxyActive ? "Decided by the policy the DNS proxy holds now, with the same code that filters lookups. Nothing is looked up or stored." : "The DNS proxy is not running: the test uses a preview built from your own rules and rule groups only.") }
        if !f.settings.ruleGroups.isEmpty || !f.settings.listSchedules.isEmpty {
            note("Rule groups and scheduled lists count only while they apply: switched on, or within their schedule now.")
        }
    }

    private func runTest() {
        let answers = testAnswer.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init)
        Task { await f.inspect(name: testName, qtype: testType, answers: answers) }
    }

    private func inspectionView(_ r: FilterManager.InspectionResult) -> some View {
        let i = r.inspection
        let (title, tone): (String, Tone) = {
            switch i.decision {
            case .blocked: return ("Blocked" + (i.stage == .response ? " by its answer" : ""), .bad)
            case .allowed: return ("Allowed", .good)
            case .rewritten: return ("Answered by your rule", .good)
            case .notMatched: return ("No rule matches", .neutral)
            case .invalidName: return ("Not a valid name", .bad)
            case .protocolGuard: return ("Answered by a built-in guard", .neutral)
            }
        }()
        let type = Self.testTypes.first { $0.1 == i.qtype }?.0 ?? String(i.qtype)
        return VStack(alignment: .leading, spacing: 4) {
            Text("\(i.name) · \(type): \(title)").font(.system(size: 13, weight: .semibold)).foregroundStyle(tone.color)
            Text(i.reason).font(.system(size: 11)).foregroundStyle(.white.opacity(0.75)).fixedSize(horizontal: false, vertical: true)
            if !i.filteringEnabled { note("Local filtering is off, so nothing is applied now; this is what would happen with it on.") }
            if let d = i.decidingRule { ruleLine("Deciding rule", d, r.sources[d.rule], known: r.sourcesKnown) }
            if !i.rewrites.isEmpty { note("Answer: " + i.rewrites.joined(separator: ", ")) }
            let others = i.matches.filter { $0 != i.decidingRule }
            if !others.isEmpty {
                ForEach(others.prefix(5), id: \.self) { m in ruleLine("Also matches", m, r.sources[m.rule], known: r.sourcesKnown) }
                if others.count > 5 { note("and \(others.count - 5) more") }
            }
            if i.responseDependent { note("Depends on the answer: add an answer above to test it.") }
            note(i.source == .activePolicy ? "Policy version \(i.policyVersion.map(String.init) ?? "—")\(i.policyDigest.map { " · " + $0.prefix(12) } ?? "") in the DNS proxy." : "Preview from your own rules (the DNS proxy is not running).")
        }
        .padding(10).frame(maxWidth: .infinity, alignment: .leading)
        .background(.black.opacity(0.2), in: RoundedRectangle(cornerRadius: 10))
        .accessibilityElement(children: .combine).accessibilityIdentifier("testResult")
    }

    private func ruleLine(_ label: String, _ m: RuleMatch, _ from: [String]?, known: Bool) -> some View {
        let source = known ? (from.map { "from " + $0.prefix(3).joined(separator: ", ") + ($0.count > 3 ? "…" : "") } ?? "from a list (source not found)")
            : "source not shown: the DNS proxy has not applied the current lists and rules yet"
        let origin = "\(Self.tierTitle(m.tier)) · \(source)"
        return VStack(alignment: .leading, spacing: 1) {
            Text("\(label): \(m.rule)").font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.85)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Text(origin).font(.system(size: 10)).foregroundStyle(.white.opacity(0.5))
        }
        // Selectable text is left out of a combined accessibility element, so the rule itself is spoken through this label.
        .accessibilityElement(children: .ignore).accessibilityLabel("\(label): \(m.rule). \(origin)")
    }

    static func tierTitle(_ t: RuleTier) -> String {
        switch t {
        case .rewrite: "rewrite"; case .rewriteException: "rewrite exception"; case .importantAllow: "$important allow"
        case .important: "$important block"; case .allow: "allow"; case .block: "block"
        }
    }

    @ViewBuilder private var temporaryExceptions: some View {
        let now = Date()
        let active = f.settings.temporaryExceptions.filter { $0.until > now }
        ForEach(active) { e in
            HStack {
                Text(e.domain).font(.system(size: 12, design: .monospaced)).lineLimit(1)
                Spacer()
                Text("until \(e.until.formatted(date: .omitted, time: .shortened))").font(.system(size: 11)).foregroundStyle(.white.opacity(0.6))
                Button { f.removeTemporaryException(e.domain) } label: { Image(systemName: "xmark.circle") }.buttonStyle(QuietButtonStyle())
                    .accessibilityLabel("Remove the exception for \(e.domain)")
            }
        }
        HStack(spacing: 8) {
            TextField("domain to allow for a while", text: $exceptionDomain).textFieldStyle(CinematicFieldStyle()).accessibilityLabel("Domain to allow for a while").accessibilityIdentifier("exceptionDomain").technicalTextInput()
            Menu("Allow for…") {
                ForEach([("15 minutes", 900.0), ("1 hour", 3600.0), ("8 hours", 28_800.0), ("24 hours", 86_400.0)], id: \.1) { label, secs in
                    Button(label) { exceptionError = f.addTemporaryException(exceptionDomain, for: secs); if exceptionError == nil { exceptionDomain = "" } }
                }
            }
            .menuStyle(.borderlessButton).fixedSize()
            .padding(.horizontal, 14).frame(height: Metrics.buttonHeight).background(Capsule().fill(.white.opacity(0.08)))
            .disabled(exceptionDomain.trimmingCharacters(in: .whitespaces).isEmpty).accessibilityIdentifier("addException")
        }
        if let exceptionError { Text(exceptionError).font(.system(size: 11)).foregroundStyle(Tone.bad.color) }
        note("Allows the domain and its subdomains, overriding every block rule, until the time shown. Expired exceptions simply stop applying. Rebinding protection still applies.")
    }

    private func add() {
        let name = newName, url = newURL
        Task { error = await f.previewList(name: name, url: url) }
    }

    @ViewBuilder private func heldPanel(_ s: FilterListSource) -> some View {
        if let h = f.sources[s.id]?.record.flatMap({ $0.url == s.url ? $0 : nil })?.held {
            VStack(alignment: .leading, spacing: 4) {
                Text("The latest download has \(h.rules.formatted()) entries; the copy in use has \(h.previousRules.formatted()). A list rarely loses this many at once, so the new copy was held back. Use it only if you expect the change.")
                    .font(.system(size: 11)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 8) {
                    Button("Use the new copy") { Task { heldError = await f.acceptHeldUpdate(s.id) } }
                        .buttonStyle(QuietButtonStyle()).disabled(f.isUpdating).accessibilityIdentifier("acceptHeld-\(s.id)")
                    Button("Keep the current copy") { f.discardHeldUpdate(s.id) }
                        .buttonStyle(QuietButtonStyle()).disabled(f.isUpdating).accessibilityIdentifier("discardHeld-\(s.id)")
                }
                if let heldError { Text(heldError).font(.system(size: 11)).foregroundStyle(Tone.bad.color) }
            }
        }
    }

    /// Batch D: what a list would add, shown before it is added. Everything from the list is shown as plain text.
    @ViewBuilder private var pendingPanel: some View {
        if f.previewing {
            HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Checking the list…").font(.system(size: 11)).foregroundStyle(.white.opacity(0.6)) }
                .accessibilityElement(children: .combine)
        } else if let p = f.pending {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: p.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
                Text(verbatim: p.url).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).lineLimit(1).truncationMode(.middle)
                if let pv = p.preview {
                    Text("\(pv.rules.formatted()) rules the filter can use · \(pv.unsupported.formatted()) lines it cannot use · \(pv.bytes.formatted(.byteCount(style: .file)))")
                    let formats = ListPreview.Format.allCases.compactMap { fm in pv.formats[fm].map { "\(fm.title) (\($0.formatted()))" } }
                    if !formats.isEmpty { Text("Written as \(formats.joined(separator: ", ")).") }
                    if pv.entries > 0 {
                        Text("\(pv.covered.formatted()) of its \(pv.entries.formatted()) entries are already covered by the lists in use.")
                    }
                    if !pv.samples.isEmpty {
                        Text("Lines it cannot use:").padding(.top, 2)
                        ForEach(Array(pv.samples.enumerated()), id: \.offset) { _, x in
                            Text(verbatim: "Line \(x.line): \(x.text) (\(x.reason))").foregroundStyle(.white.opacity(0.5)).lineLimit(1).truncationMode(.tail)
                        }
                    }
                } else if let why = p.unavailable {
                    Text("It cannot be checked now: \(why) If you add it, it is downloaded and checked once protection is on.")
                        .foregroundStyle(Tone.warn.color).accessibilityIdentifier("pendingUnavailable")
                }
                HStack(spacing: 8) {
                    Button("Add list") { error = f.confirmPending(); if error == nil { newURL = ""; newName = "" } }
                        .buttonStyle(QuietButtonStyle()).accessibilityIdentifier("confirmAddList")
                    Button("Cancel") { f.cancelPending() }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("cancelAddList")
                }.padding(.top, 2)
            }
            .font(.system(size: 11)).foregroundStyle(.white.opacity(0.75)).fixedSize(horizontal: false, vertical: true)
            .padding(10).background(RoundedRectangle(cornerRadius: 8).fill(.white.opacity(0.05)))
        }
    }

    /// Batch D: a list's health. One status line ("N rules · checked … · in use") and, when something needs attention, why.
    @ViewBuilder private func healthLines(_ s: FilterListSource, on: Bool) -> some View {
        let h = f.health(s, on: on)
        let error = on ? f.sources[s.id]?.error : nil
        let problem = h.state == .damaged ? h.problem : (error ?? h.problem)
        Text(h.status).font(.system(size: 11)).foregroundStyle(h.state == .ok || h.state == .off ? .white.opacity(0.55) : Tone.warn.color)
            .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("health.\(s.id)")
        if let problem { Text(problem).font(.system(size: 11)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
        if let sc = f.settings.listSchedules[s.id].flatMap(f.settings.schedule) {
            ScheduleStateText(prefix: "Applies during \(sc.name): ", windows: sc.windows)
                .font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("schedule.\(s.id)")
        }
    }

    private func card<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 8) { SectionTitle(title); content() }
            .frame(maxWidth: .infinity, alignment: .leading).glassCard()
    }
    private func note(_ t: String) -> some View {
        Text(t).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).fixedSize(horizontal: false, vertical: true)
    }
}


/// Equal-width columns, as many as fit at `minWidth`, every card of a row as tall as the row's tallest. Not lazy: the lists screen
/// holds a few dozen cards at most, and every card stays in the accessibility tree.
struct CardGrid: Layout {
    var minWidth: CGFloat = 250
    var spacing: CGFloat = 12

    private func columns(_ width: CGFloat) -> (count: Int, width: CGFloat) {
        let n = max(1, Int((width + spacing) / (minWidth + spacing)))
        return (n, max(0, (width - spacing * CGFloat(n - 1)) / CGFloat(n)))
    }

    private func rowHeights(_ width: CGFloat, _ subviews: Subviews) -> [CGFloat] {
        let (n, w) = columns(width)
        return stride(from: 0, to: subviews.count, by: n).map { i in
            subviews[i..<min(i + n, subviews.count)].map { $0.sizeThatFits(ProposedViewSize(width: w, height: nil)).height }.max() ?? 0
        }
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? (minWidth * 2 + spacing)
        let rows = rowHeights(width, subviews)
        return CGSize(width: width, height: rows.reduce(0, +) + spacing * CGFloat(max(0, rows.count - 1)))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let (n, w) = columns(bounds.width)
        var y = bounds.minY
        for (r, h) in rowHeights(bounds.width, subviews).enumerated() {
            for c in 0..<n where r * n + c < subviews.count {
                subviews[r * n + c].place(at: CGPoint(x: bounds.minX + CGFloat(c) * (w + spacing), y: y), anchor: .topLeading,
                                          proposal: ProposedViewSize(width: w, height: h))
            }
            y += h + spacing
        }
    }
}

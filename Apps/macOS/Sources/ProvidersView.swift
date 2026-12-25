import DNSCore
import DNSProviders
import DesignSystem
import SwiftUI

struct ProvidersView: View {
    @Environment(AppModel.self) private var model
    /// System Default is the absence of a configuration, so it is a view of this screen rather than a stored mode.
    @State private var showingSystemDefault = false
    private let columns = [GridItem(.adaptive(minimum: 200), spacing: 14, alignment: .top)]

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Choose how DNS works").font(.system(size: 28, weight: .semibold, design: .rounded))
                modePicker
                if showingSystemDefault {
                    systemDefaultPanel
                } else {
                    Text(model.mode.summary)
                        .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                    LazyVGrid(columns: columns, spacing: 14) {
                        ForEach(model.entries(for: model.mode)) { e in card(e) }
                    }
                    .accessibilityElement(children: .contain).accessibilityLabel("Resolvers")
                }
            }
            .padding(.horizontal, 32).padding(.vertical, 16)
        }
        .scrollEdgeFade()
        .onAppear { showingSystemDefault = false }
    }

    private var modePicker: some View {
        let binding = Binding<String>(
            get: { showingSystemDefault ? "system" : model.mode.rawValue },
            set: { v in
                if v == "system" { showingSystemDefault = true } else if let m = ProtectionMode(rawValue: v) {
                    showingSystemDefault = false
                    model.setMode(m)
                }
            })
        return Picker("Mode", selection: binding) {
            Text("System Default").tag("system")
            ForEach(ProtectionMode.allCases) { Text($0.shortTitle).tag($0.rawValue) }
        }
        .pickerStyle(.segmented).labelsHidden().accessibilityLabel("DNS mode")
        .accessibilityIdentifier("modePicker")
    }

    private var systemDefaultPanel: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("System Default", systemImage: "arrow.uturn.backward.circle").font(.system(size: 17, weight: .semibold, design: .rounded))
            Text("Removes this app’s DNS configuration so macOS uses the DNS servers from your network, exactly as before.")
                .font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
            Button("Restore system DNS") { model.requestRestore() }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(model.state == .systemDefault || model.isWorking)
                .accessibilityIdentifier("restoreFromModes")
            if model.state == .systemDefault { Text("Already using system DNS.").font(.system(size: 12)).foregroundStyle(.white.opacity(0.5)) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard(padding: 18)
    }

    private func card(_ e: CatalogEntry) -> some View {
        let p = e.provider
        let selected = model.selectedCustom == nil && model.selection.providerID == p.id && model.selection.variantID == e.variant.id
        let single = model.entries(for: model.mode).filter { $0.provider.id == p.id }.count == 1
        return Button {
            model.choose(entry: e)
            model.section = .overview
        } label: {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Image(systemName: p.symbol).font(.system(size: 22))
                        .foregroundStyle(selected ? Tone.good.color : .white.opacity(0.85))
                    Text(p.name).font(.system(size: 17, weight: .semibold, design: .rounded)).lineLimit(1).minimumScaleFactor(0.8)
                    Spacer(minLength: 0)
                    if selected { Image(systemName: "checkmark.circle.fill").foregroundStyle(Tone.good.color) }
                }
                if e.variant.name != p.name {
                    Text(e.variant.name).font(.system(size: 12, weight: .semibold)).foregroundStyle(.white.opacity(0.85)).lineLimit(1)
                }
                Text(e.variant.summary).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)).lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if let f = p.facts {
                    // Where it answers from, and whether it is experimental; the operator's country and the rest are in Details.
                    HStack(spacing: 8) {
                        Label(f.place(for: e.variant), systemImage: f.reach == .global ? "globe" : "mappin.and.ellipse")
                            .font(.system(size: 11, weight: .medium)).foregroundStyle(.white.opacity(0.7)).lineLimit(1)
                        if f.maturity == .experimental {
                            Text("Experimental").font(.system(size: 10, weight: .semibold)).foregroundStyle(Tone.warn.color)
                                .help("Run in testing or with announced reductions: it may change or stop without notice.")
                        }
                    }
                }
                if e.variant.isFiltering {
                    FlowChips(items: e.variant.filters.map { ($0.title, $0.symbol) }, tint: Tone.good.color)
                }
                WrapLayout(spacing: 6) {
                    ForEach(e.transports.filter { !$0.needsProxy || model.advancedProtocolsAvailable }) { t in
                        Text(t.shortName).font(.system(size: 10, weight: .bold)).lineLimit(1).fixedSize()
                            .padding(.horizontal, 7).padding(.vertical, 3)
                            .background(t.needsProxy ? Tone.good.color.opacity(0.16) : .white.opacity(0.1), in: Capsule())
                            .help(t.needsProxy ? "\(t.longName): runs in the DNS proxy" : t.longName)
                            .accessibilityLabel(t.needsProxy ? "\(t.shortName), runs in the DNS proxy" : t.shortName)
                    }
                }
                if p.verifiedOn == nil {
                    Text("Unverified").font(.system(size: 10)).foregroundStyle(Tone.warn.color)
                        .help("Endpoints not yet re-checked against official documentation.")
                }
            }
            .frame(maxWidth: .infinity, minHeight: 120, maxHeight: .infinity, alignment: .topLeading)
            .glassCard()
            .overlay(RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous).strokeBorder(selected ? Tone.good.color.opacity(0.7) : .clear, lineWidth: 1.5))
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(e.spokenName). \(e.variant.summary)" + (p.facts.map { " " + $0.accessibilitySummary(for: e.variant) } ?? ""))
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityIdentifier(single ? "provider.\(p.id)" : "provider.\(p.id).\(e.variant.id)")
    }
}

/// Small capability chips (what a provider blocks). Visually distinct from the protocol capsules.
struct FlowChips: View {
    let items: [(String, String)]
    let tint: Color
    var body: some View {
        WrapLayout(spacing: 5) {
            ForEach(items, id: \.0) { title, symbol in
                Label(title, systemImage: symbol).labelStyle(.titleAndIcon)
                    .font(.system(size: 10, weight: .medium)).foregroundStyle(tint)
                    .padding(.horizontal, 6).padding(.vertical, 3)
                    .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .lineLimit(1).fixedSize()
            }
        }
        .accessibilityRepresentation { Text("Blocks: " + items.map(\.0).joined(separator: ", ")) }
    }
}

/// Left-to-right layout that wraps onto new rows.
struct WrapLayout: Layout {
    var spacing: CGFloat = 6
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width ?? .infinity, subviews: subviews).size
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let r = arrange(width: bounds.width, subviews: subviews)
        for (i, f) in r.frames.enumerated() {
            subviews[i].place(at: CGPoint(x: bounds.minX + f.minX, y: bounds.minY + f.minY), proposal: .unspecified)
        }
    }
    private func arrange(width: CGFloat, subviews: Subviews) -> (size: CGSize, frames: [CGRect]) {
        var x: CGFloat = 0, y: CGFloat = 0, rowH: CGFloat = 0, maxX: CGFloat = 0
        var frames: [CGRect] = []
        for v in subviews {
            let s = v.sizeThatFits(.unspecified)
            if x > 0, x + s.width > width { x = 0; y += rowH + spacing; rowH = 0 }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: s))
            x += s.width + spacing; rowH = max(rowH, s.height); maxX = max(maxX, x - spacing)
        }
        return (CGSize(width: maxX, height: y + rowH), frames)
    }
}

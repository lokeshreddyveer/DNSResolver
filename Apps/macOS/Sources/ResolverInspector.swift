import DNSCore
import DNSDiagnostics
import DNSProviders
import DesignSystem
import SwiftUI

// MARK: What the panel may say about the connection

/// The connection as the panel draws it, derived only from real state. "Verified" appears only when the DNS proxy itself has
/// proven the applied resolver and that resolver is the one selected here; nothing animates unless this value or a user action
/// changes it.
enum ResolverLink: Equatable {
    case idle          // nothing applied, or the selection shown is not the one applied
    case pending       // a change is in progress: switching, connecting, verifying, applying or restoring
    case applied       // applied, but not proven by this app (checked by macOS, or the simulated engine)
    case verified      // the proxy proved this resolver with an encrypted query
    case attention     // unverified, degraded, approval needed, input missing, or a switch that failed
    case failed        // the configuration itself failed or conflicts

    var tone: Tone {
        switch self {
        case .idle: .neutral
        case .pending: .busy
        case .applied, .verified: .good
        case .attention: .warn
        case .failed: .bad
        }
    }
    /// Strength of the ambient light behind the illustration.
    var glow: Double {
        switch self {
        case .idle: 0.07
        case .pending: 0.13
        case .applied: 0.12
        case .verified: 0.22
        case .attention, .failed: 0.15
        }
    }
}

// MARK: The Resolver panel (Overview, right side)

/// An editorial inspector in three layers: what is selected (the name, its protocol and settings), what is in use right now (one
/// route line from this Mac through the resolver to the internet, drawn only from real state), and every fact below. Static at
/// rest; motion only follows state changes and the user's own actions.
struct ResolverInspector: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @State private var moreBelow = false
    @State private var contentHeight: CGFloat = 2000

    private var highContrast: Bool { contrast == .increased }
    private var quiet: Color { .white.opacity(highContrast ? 0.8 : 0.5) }

    var body: some View {
        let link = self.link
        VStack(alignment: .leading, spacing: 0) {
            header.padding(.horizontal, 20).padding(.top, 14)
            ScrollViewReader { proxy in
                ScrollView(showsIndicators: false) {
                    content(link).padding(.horizontal, 20).padding(.top, 6).padding(.bottom, 20)
                    Color.clear.frame(height: 1).id("inspectorEnd")
                }
                .scrollBounceBehavior(.basedOnSize)
                // Never taller than its content: on a roomy window the panel ends where its facts end; on the default window it
                // fills the height in every state.
                .frame(maxHeight: contentHeight)
                .onScrollGeometryChange(for: CGFloat.self) { $0.contentSize.height } action: { _, h in
                    withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.22)) { contentHeight = h }
                }
                .onScrollGeometryChange(for: Bool.self) { g in g.contentSize.height - g.visibleRect.maxY > 6 } action: { _, v in
                    withAnimation(.easeOut(duration: 0.18)) { moreBelow = v }
                }
                // While more lies below, the last rows fade out and the bottom band (where the button's upper half sits) shows
                // nothing at all, so the button never lies on top of readable text.
                .mask(alignment: .bottom) {
                    VStack(spacing: 0) {
                        Rectangle()
                        LinearGradient(colors: [.black, .black.opacity(moreBelow ? 0 : 1)], startPoint: .top, endPoint: .bottom).frame(height: 36)
                        Rectangle().fill(.black.opacity(moreBelow ? 0 : 1)).frame(height: 18)
                    }
                }
                .overlay(alignment: .bottom) {
                    if moreBelow {
                        MoreBelowButton { withAnimation(reduceMotion ? nil : .smooth(duration: 0.35)) { proxy.scrollTo("inspectorEnd", anchor: .bottom) } }
                            .offset(y: 14)            // straddles the panel's lower edge, clear of the faded last row
                            .transition(.opacity)
                    }
                }
            }
        }
        .background { InspectorSurface(link: link, reduceTransparency: reduceTransparency, highContrast: highContrast) }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.22), value: link)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("resolverPanel")
    }

    private var header: some View {
        HStack(spacing: 8) {
            Text("RESOLVER").font(.system(size: 11, weight: .semibold)).tracking(1.4).foregroundStyle(quiet)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            InspectorIconButton("arrow.left.arrow.right", label: "Change provider") { model.section = .providers }
                .accessibilityIdentifier("changeProvider")
        }
    }

    @ViewBuilder private func content(_ link: ResolverLink) -> some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: 0) {
            // 1. What is selected, with the controls that shape it. The Use action stays with the status on the left.
            identity
            VStack(alignment: .leading, spacing: 10) {
                if model.selectedProvider != nil, model.selectedProviderVariants.count > 1 {
                    PillSegments(items: model.selectedProviderVariants.map { .init(id: $0.id, title: $0.name, help: $0.summary, identifier: "variant.\($0.id)") },
                                 selection: $model.selection.variantID, marked: nil, identifier: "variantPicker", label: "Filtering level")
                }
                if model.selectedProvider?.requiresConfigurationID == true {
                    // Same look as CinematicFieldStyle, built from public modifiers: the private `_body` style left the focused field
                    // editor outside the accessibility tree (audit: parent/child mismatch).
                    TextField("Configuration ID", text: $model.selection.nextDNSID, prompt: Text("Configuration ID (6 characters)"))
                        .textFieldStyle(.plain)
                        .font(.system(size: 13))
                        .padding(.horizontal, 12).padding(.vertical, 9)
                        .background(.white.opacity(0.07), in: RoundedRectangle(cornerRadius: Metrics.fieldRadius, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: Metrics.fieldRadius, style: .continuous)
                            .strokeBorder(.white.opacity(highContrast ? 0.35 : 0.14), lineWidth: 1))
                        .accessibilityLabel("Configuration ID")
                        .accessibilityIdentifier("configurationID")
                        .technicalTextInput()
                }
                if model.selectedCustom == nil {
                    ProtocolSelector(options: model.availableTransports, selection: $model.selection.transport, inUse: transportInUseHere)
                    if model.selectedProfile?.endpoint.needsProxy == true, !model.proxyActive {
                        Text("\(model.selection.transport.longName) runs in the DNS proxy. Pressing Use turns the proxy on.")
                            .font(.system(size: 11)).foregroundStyle(quiet).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .padding(.top, 14)
            // 2. What is in use right now, under its own heading so it is never read as a property of the selection above.
            divider.padding(.top, 16).padding(.bottom, 12)
            sectionLabel("IN USE NOW")
            RouteLine(link: link, resolverName: inUseName, protocolLabel: inUseProtocol, highContrast: highContrast)
                .padding(.top, 10)
                .accessibilityElement(children: .ignore)
                .accessibilityAddTraits(.isImage)
                .accessibilityLabel("In use now: this Mac to \(inUseName)\(inUseProtocol.map { " over \($0)" } ?? "") to the internet. \(caption(link))")
            Text(caption(link)).font(.system(size: 12, weight: .medium)).foregroundStyle(link.tone.color)
                .fixedSize(horizontal: false, vertical: true)
                .contentTransition(.opacity)
                .accessibilityIdentifier("resolverStatus")
                .accessibilityHidden(true)
                .padding(.top, 8)
            // 3. Every fact.
            divider.padding(.top, 16).padding(.bottom, 10)
            details
        }
    }

    private var divider: some View { Rectangle().fill(.white.opacity(highContrast ? 0.22 : 0.07)).frame(height: 1) }

    private func sectionLabel(_ text: String) -> some View {
        Text(text).font(.system(size: 11, weight: .semibold)).tracking(1.4).foregroundStyle(quiet).lineLimit(1)
            .accessibilityAddTraits(.isHeader)
    }

    /// The selection, set like a headline: its name, what it is, and how it relates to what is in use.
    private var identity: some View {
        let (symbol, name, subtitle) = identityText
        let (chipText, chipTone) = selectionChip
        return VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 10) {
                // Centred on the name and in its colour: the provider's mark, not a stray glyph on the baseline.
                Image(systemName: symbol).font(.system(size: 21, weight: .medium)).foregroundStyle(.primary)
                    .frame(width: 28, alignment: .center)
                    .contentTransition(reduceMotion ? .identity : .symbolEffect(.replace))
                    .accessibilityHidden(true)
                Text(name).font(.system(size: 26, weight: .semibold)).tracking(-0.4).lineLimit(2).minimumScaleFactor(0.75)
                    .contentTransition(.opacity)
                    .accessibilityIdentifier("resolverName")
            }
            Text(subtitle).font(.system(size: 12)).foregroundStyle(.white.opacity(highContrast ? 0.82 : 0.55))
                .fixedSize(horizontal: false, vertical: true)
                .contentTransition(.opacity)
            HStack(spacing: 6) {
                Circle().fill(chipTone.color).frame(width: 5, height: 5).accessibilityHidden(true)
                Text(chipText).font(.system(size: 11, weight: .medium)).foregroundStyle(chipTone.color)
                    .contentTransition(.opacity)
                    .accessibilityIdentifier("selectionState")
            }
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.26), value: name)
        .accessibilityElement(children: .combine)
    }

    private var identityText: (String, String, String) {
        if let c = model.selectedCustom { return ("slider.horizontal.3", c.name, "Custom profile") }
        if let p = model.selectedProvider { return (p.symbol, p.name, "\(model.mode.title) · \(model.selectedVariant?.summary ?? p.tagline)") }
        return ("network", "No resolver selected", "Choose a provider to continue")
    }

    /// How the selection relates to what is in use: the one place the name above is qualified.
    private var selectionChip: (String, Tone) {
        if model.selectionNeedsConfigurationID { return ("Selected · configuration ID needed", .warn) }
        if model.selectedProfile != nil, model.selectionIsApplied { return ("Selected · in use", .good) }
        return ("Selected · not applied", .neutral)
    }

    // MARK: What is in use

    /// The connection in use right now (not the selection), from real state only.
    private var link: ResolverLink {
        if model.lifecycle.isTransitional { return .pending }
        switch model.state {
        case .applying, .restoring: return .pending
        case .failed, .conflicting: return .failed
        default: break
        }
        if model.lifecycle.isFailure { return .attention }
        guard model.proxyActive || model.state.profileID != nil else { return .idle }
        switch model.proxyTruth {
        case .verified?: return .verified
        case .unverified?, .degraded?: return .attention
        case nil: break
        }
        switch model.state {
        case .awaitingApproval, .inactive, .degraded, .overriddenByVPN: return .attention
        default: return .applied
        }
    }

    private var inUseName: String {
        if model.lifecycle.isTransitional, let t = model.lifecycle.target { return t }
        if model.proxyActive, let c = model.proxyApplied { return c.displayName }
        if model.state.profileID != nil { return model.appliedName ?? "Saved profile" }
        return "Network DNS"
    }

    private var inUseProtocol: String? {
        if model.lifecycle.isTransitional { return nil }
        if model.proxyActive { return model.proxyApplied?.transport.shortName }
        if model.state.profileID != nil { return model.appliedTransport?.shortName }
        return nil
    }

    /// One short line about the connection in use; the full explanation stays in the status area and in the details below.
    private func caption(_ link: ResolverLink) -> String {
        switch link {
        case .pending:
            switch model.lifecycle.phase {
            case .switching: return "Switching…"
            case .connecting: return "Connecting…"
            case .verifying: return "Verifying with an encrypted query…"
            default: if case .restoring = model.state { return "Restoring system DNS…" }; return "Applying…"
            }
        case .verified: return "In use · verified with an encrypted query"
        case .applied:
            if model.proxyActive { return "In use · not verified by this app" }
            if case .configuredUnverified = model.state { return "In use · not checked yet" }
            return "In use · reported by macOS"
        case .attention:
            if model.lifecycle.isFailure { return "Not switched · the previous resolver is still in use" }
            switch model.proxyTruth {
            case .unverified?: return "In use · not verified"
            case .degraded?: return "In use · problem with this resolver"
            default: break
            }
            switch model.state {
            case .awaitingApproval: return "Approval needed in System Settings"
            case .inactive: return "Turned off in System Settings"
            case .overriddenByVPN: return "Overridden by a VPN"
            default: return "Degraded"
            }
        case .failed:
            if case .conflicting = model.state { return "Conflicts with another DNS setting" }
            return "Something went wrong"
        case .idle: return "No encrypted resolver in use · your network's DNS answers"
        }
    }

    /// The protocol in use for this same provider, when the selection differs from it (so both stay visible).
    private var transportInUseHere: DNSTransport? {
        guard !model.selectionIsApplied, let applied = model.appliedTransport, applied != model.selection.transport,
              model.proxyActive || model.state.profileID != nil,
              let name = model.selectedProfile?.name, name == (model.proxyActive ? model.proxyApplied?.displayName : model.appliedName) else { return nil }
        return applied
    }

    // MARK: Details

    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                sectionLabel("DETAILS")
                Spacer(minLength: 8)
                InspectorCopyButton(label: "Copy details") { model.detailsText }.accessibilityIdentifier("copyDetails")
                LatencyButton(probing: model.isProbing, milliseconds: model.latency?.milliseconds) { Task { await model.probeSelected() } }
                    .disabled(model.isProbing || model.selectedProfile == nil)
                    .accessibilityIdentifier("latencyButton")
            }
            VStack(alignment: .leading, spacing: 7) {
                if let l = model.latency {
                    if let ms = l.milliseconds {
                        row("Latency", l.warmMilliseconds.map { String(format: "%.0f ms · next %.0f ms", ms, $0) } ?? String(format: "%.0f ms", ms),
                            mono: true, tint: Tone.good.color)
                    } else {
                        row("Latency", l.error ?? "Failed", tint: Tone.bad.color)
                    }
                }
                statusRows
                if model.proxyActive, let c = model.proxyApplied {
                    if !c.serverName.isEmpty { row("Host", c.serverName, mono: true) }
                    ForEach(Array(c.addresses.prefix(1)), id: \.self) { row("Address", $0, mono: true) }
                    if !c.relay.isEmpty { row("Relay", c.relay) }
                    if !c.fallback.isEmpty { row("Fallback", c.fallback[0].displayProtocol) }
                } else if let e = model.selectedProfile?.endpoint {
                    if let u = e.dohURL { row("URL", u, mono: true) }
                    if let h = e.dotHostname { row("Host", h, mono: true) }
                    if let n = e.providerName { row("Provider", n) }
                    ForEach(Array(e.addresses.prefix(2)), id: \.self) { row(e.transport.isEncrypted ? "Bootstrap" : "Server", $0, mono: true) }
                    if let r = e.relay, !r.isEmpty { row("Relay", r, mono: true) }
                    if e.addresses.count > 2 {
                        Text("+ \(e.addresses.count - 2) more addresses").font(.system(size: 11)).foregroundStyle(.white.opacity(0.4))
                            .frame(maxWidth: .infinity, alignment: .trailing)
                    }
                    if e.addresses.isEmpty && !e.transport.isEncrypted { Text("—").foregroundStyle(.secondary) }
                } else if model.selectionNeedsConfigurationID {
                    Text("Enter your configuration ID to continue.").font(.system(size: 12)).foregroundStyle(Tone.warn.color)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // Static facts recorded from the operator's pages (Batch E providers); never fetched at run time.
                if let p = model.selectedProvider, let v = model.selectedVariant, let f = p.facts {
                    ForEach(f.detailRows(for: v), id: \.self) { r in row(r.key, r.value, tint: r.key == "Status" ? Tone.warn.color : nil) }
                }
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.18), value: model.detailsText)
        }
    }

    /// Selected, applied and verified are three different facts, and local filtering (this app, in the proxy) is separate from what
    /// the provider itself filters.
    @ViewBuilder private var statusRows: some View {
        let selectedText = model.selectedProfile.map { "\($0.name) · \($0.endpoint.transport.shortName)" }
        let appliedShort: String? = model.proxyActive ? model.proxyApplied.map { "\($0.displayName) · \($0.transport.shortName)" }
            : (model.state.profileID != nil ? "\(model.appliedName ?? "") · \(model.appliedTransport?.shortName ?? "")" : nil)
        // One row when what is selected is what is applied; two rows only when they differ.
        if let s = selectedText, s != appliedShort {
            row("Selected, not applied", "\(s) · \(model.selectedVariantFilterSummary.replacingOccurrences(of: "Upstream filtering: ", with: "filters "))",
                tint: Tone.neutral.color)
        }
        if model.proxyActive, let c = model.proxyApplied {
            row("Applied", "\(c.displayName) · \(c.protocolName)")
        } else if model.state.profileID != nil {
            row("Applied", "\(model.appliedName ?? "Saved profile") · \(model.appliedTransport?.shortName ?? "")")
        } else {
            row("Applied", "Nothing (system DNS)")
        }
        switch model.proxyTruth {
        case .verified(let a)?:
            row("Verified", "Encrypted resolver connection", tint: Tone.good.color)
            row("Protocol", a.relay == nil ? a.negotiated : "Oblivious DoH (RFC 9230)")
        case .unverified(let w)?: row("Verified", "No. \(w)", tint: Tone.warn.color)
        case .degraded(let w)?: row("Verified", "Problem. \(w)", tint: Tone.warn.color)
        case nil:
            row("Verified", model.proxyActive ? "Not applicable here"
                : (model.state.profileID == nil ? "Nothing applied to verify" : "Checked by macOS, not by this app"))
        }
        if let a = model.proxyReport?.applied {
            if let relay = a.relay { row("Relay", relay, mono: true) }
            if let t = a.target { row("Target", t, mono: true) }
        }
        if model.proxyActive {
            if let r = model.proxyReport { row("Local filter", r.filteringEnabled ? "On · \(r.filterRules) rules" : "Off") }
            if let f = model.proxyReport?.outcomes?.summary { row("Failures (this resolver)", f) }
            if let n = model.recoveryNote { row("Recovery", n) }
            if let e = model.extensionLine { row("DNS proxy", e) }
            if let ok = model.proxyReport?.lastUpstreamSuccess { row("Last answer", ok.formatted(date: .omitted, time: .standard)) }
        }
        let up = model.appliedUpstreamFilterSummary
        if up.hasPrefix("Upstream filtering: ") { row("Resolver filters", String(up.dropFirst("Upstream filtering: ".count))) } else if up != "Nothing applied" { row("Resolver filters", up) }
    }

    private func row(_ k: String, _ v: String, mono: Bool = false, tint: Color? = nil) -> some View {
        InspectorRow(key: k, value: v, mono: mono, tint: tint, highContrast: highContrast)
            .accessibilityIdentifier("detail.\(k)")     // for UI tests; VoiceOver reads the combined key and value
            // Selectable text makes the macOS accessibility audit report a parent/child mismatch, so copying is a context-menu action.
            .contextMenu { Button("Copy \(k)") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(v, forType: .string) } }
    }
}

// MARK: Surface

/// No border and no card chrome: a deep, slightly translucent field, the in-use state's light low and wide behind the route, and a
/// faint light catch along the top edge. Static; only a state change moves the light.
private struct InspectorSurface: View {
    let link: ResolverLink, reduceTransparency: Bool, highContrast: Bool
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        let obsidian = Color(red: 0.030, green: 0.038, blue: 0.068)
        ZStack {
            shape.fill(reduceTransparency ? AnyShapeStyle(obsidian)
                       : AnyShapeStyle(LinearGradient(colors: [obsidian.opacity(0.72), obsidian.opacity(0.50)], startPoint: .top, endPoint: .bottom)))
            shape.fill(EllipticalGradient(colors: [link.tone.color.opacity(link.glow), .clear], center: UnitPoint(x: 0.5, y: 0.30),
                                          startRadiusFraction: 0, endRadiusFraction: 0.62))
            if highContrast {
                shape.strokeBorder(.white.opacity(0.3), lineWidth: 1)
            } else {
                // Phase 7 Batch 7E: masked rather than stroked with the gradient, so the panel is not painted into a bitmap of its own.
                GradientEdge(shape, gradient: Gradient(stops: [.init(color: .white.opacity(0.10), location: 0), .init(color: .white.opacity(0), location: 0.28)]),
                             startPoint: .top, endPoint: .bottom, lineWidth: 1)
            }
        }
    }
}

// MARK: Route line: this Mac → the resolver in use → the internet

/// One hairline route, drawn with a single stroke weight. It says only what `link` says: dashes flow only while a change is
/// pending, the resolver's check is drawn once when verification arrives, and a gap toward the internet marks a connection that is
/// not proven. The protocol in use is written on the line.
struct RouteLine: View {
    let link: ResolverLink
    let resolverName: String
    let protocolLabel: String?
    let highContrast: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var reveal: CGFloat = 0

    var body: some View {
        VStack(spacing: 7) {
            GeometryReader { g in
                let w = g.size.width, y = g.size.height / 2
                let device = Color.white.opacity(highContrast ? 0.85 : 0.6)
                let mac = CGPoint(x: 13, y: y), res = CGPoint(x: w / 2, y: y), net = CGPoint(x: w - 11, y: y)
                let a0 = mac.x + 20, a1 = res.x - 19, b0 = res.x + 19, b1 = net.x - 17
                ZStack {
                    connector(from: a0, to: a1, y: y, leading: true)
                    connector(from: b0, to: b1, y: y, leading: false)
                    LaptopShape().stroke(device, style: StrokeStyle(lineWidth: 1.4, lineCap: .round, lineJoin: .round))
                        .frame(width: 26, height: 18).position(mac)
                    GlobeShape().stroke(device, style: StrokeStyle(lineWidth: 1.4, lineCap: .round, lineJoin: .round))
                        .frame(width: 22, height: 22).position(net)
                    node.position(res)
                    if let protocolLabel {
                        Text(protocolLabel).font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(linked ? link.tone.color : .white.opacity(0.7))
                            .padding(.horizontal, 7).padding(.vertical, 2)
                            .background(Color(red: 0.035, green: 0.045, blue: 0.075), in: Capsule())
                            .overlay(Capsule().strokeBorder(link.tone.color.opacity(linked ? 0.45 : 0.25), lineWidth: 0.8))
                            .position(x: (a0 + a1) / 2, y: y)
                            .transition(.opacity)
                    }
                }
            }
            .frame(height: 34)
            HStack(spacing: 0) {
                Text("This Mac").frame(maxWidth: .infinity, alignment: .leading)
                Text(resolverName).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .center)
                    .contentTransition(.opacity)
                Text("Internet").frame(maxWidth: .infinity, alignment: .trailing)
            }
            .font(.system(size: 10.5, weight: .medium))
            .foregroundStyle(.white.opacity(highContrast ? 0.8 : 0.48))
        }
        .onAppear { reveal = link == .verified ? 1 : 0 }
        .onChange(of: link) { _, now in
            guard now == .verified else { reveal = 0; return }
            if reduceMotion { reveal = 1; return }
            reveal = 0
            withAnimation(.easeOut(duration: 0.4)) { reveal = 1 }
        }
    }

    private var linked: Bool { link == .applied || link == .verified }

    /// The resolver in use: a small shield in a hairline ring, filled and checked only when the proxy proved it.
    private var node: some View {
        let tone = link.tone.color
        return ZStack {
            Circle().fill(Color(red: 0.035, green: 0.045, blue: 0.075)).frame(width: 34, height: 34)
            Circle().strokeBorder(tone.opacity(link == .verified ? 0.6 : (link == .idle ? 0.22 : 0.4)), lineWidth: 1).frame(width: 34, height: 34)
            Group {
                switch link {
                case .verified:
                    ShieldShape().fill(LinearGradient(colors: [tone.opacity(0.95), tone.opacity(0.6)], startPoint: .topLeading, endPoint: .bottomTrailing))
                case .applied:
                    ShieldShape().fill(tone.opacity(0.2))
                    ShieldShape().stroke(tone.opacity(0.9), style: StrokeStyle(lineWidth: 1.3, lineJoin: .round))
                case .idle:
                    ShieldShape().stroke(Color.white.opacity(0.35), style: StrokeStyle(lineWidth: 1.3, lineJoin: .round))
                default:
                    ShieldShape().fill(tone.opacity(0.12))
                    ShieldShape().stroke(tone.opacity(0.85), style: StrokeStyle(lineWidth: 1.3, lineJoin: .round))
                }
                CheckShape().trim(from: 0, to: reveal)
                    .stroke(Color.black.opacity(0.78), style: StrokeStyle(lineWidth: 1.9, lineCap: .round, lineJoin: .round))
                    .padding(.horizontal, 4.5).padding(.top, 6).padding(.bottom, 6.5)
                    .opacity(link == .verified ? 1 : 0)
                if let mark = innerSymbol {
                    Image(systemName: mark).font(.system(size: 7.5, weight: .bold)).foregroundStyle(tone).offset(y: -0.5).transition(.opacity)
                }
            }
            .frame(width: 15, height: 18)
        }
    }

    private var innerSymbol: String? {
        switch link {
        case .applied: "lock.fill"
        case .attention: "exclamationmark"
        case .failed: "xmark"
        default: nil
        }
    }

    @ViewBuilder private func connector(from x0: CGFloat, to x1: CGFloat, y: CGFloat, leading: Bool) -> some View {
        let tone = link.tone.color
        let line = HLine(x0: x0, x1: x1, y: y)
        switch link {
        case .pending:
            if reduceMotion || !leading { line.stroke(tone.opacity(leading ? 0.75 : 0.35), style: StrokeStyle(lineWidth: 1.3, lineCap: .round, dash: [3, 5])) }
            else { FlowingLine(line: line, color: tone) }
        case .applied, .verified:
            line.stroke(LinearGradient(colors: leading ? [.white.opacity(0.25), tone.opacity(0.9)] : [tone.opacity(0.9), .white.opacity(0.25)],
                                       startPoint: .leading, endPoint: .trailing), style: StrokeStyle(lineWidth: 1.3, lineCap: .round))
        case .attention, .failed:
            if leading { line.stroke(tone.opacity(0.6), style: StrokeStyle(lineWidth: 1.3, lineCap: .round)) }
            else { line.stroke(tone.opacity(0.5), style: StrokeStyle(lineWidth: 1.3, lineCap: .round, dash: [1.5, 4.5])) }
        case .idle:
            line.stroke(Color.white.opacity(0.22), style: StrokeStyle(lineWidth: 1.2, lineCap: .round, dash: [1.5, 4.5]))
        }
    }
}

/// Dashes that move toward the internet while a change is pending. It exists only in that state, so the animation stops with it.
private struct FlowingLine: View {
    let line: HLine, color: Color
    @State private var phase: CGFloat = 0
    var body: some View {
        line.stroke(color.opacity(0.85), style: StrokeStyle(lineWidth: 1.4, lineCap: .round, dash: [3, 5], dashPhase: phase))
            .onAppear { withAnimation(.linear(duration: 0.9).repeatForever(autoreverses: false)) { phase = -16 } }
    }
}

struct HLine: Shape {
    var x0: CGFloat, x1: CGFloat, y: CGFloat
    func path(in rect: CGRect) -> Path { var p = Path(); p.move(to: CGPoint(x: x0, y: y)); p.addLine(to: CGPoint(x: x1, y: y)); return p }
}

struct ShieldShape: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        let w = r.width, h = r.height, x = r.minX, y = r.minY
        p.move(to: CGPoint(x: x + w * 0.5, y: y))
        p.addCurve(to: CGPoint(x: x + w, y: y + h * 0.16), control1: CGPoint(x: x + w * 0.66, y: y + h * 0.09), control2: CGPoint(x: x + w * 0.84, y: y + h * 0.14))
        p.addLine(to: CGPoint(x: x + w, y: y + h * 0.48))
        p.addCurve(to: CGPoint(x: x + w * 0.5, y: y + h), control1: CGPoint(x: x + w, y: y + h * 0.76), control2: CGPoint(x: x + w * 0.74, y: y + h * 0.9))
        p.addCurve(to: CGPoint(x: x, y: y + h * 0.48), control1: CGPoint(x: x + w * 0.26, y: y + h * 0.9), control2: CGPoint(x: x, y: y + h * 0.76))
        p.addLine(to: CGPoint(x: x, y: y + h * 0.16))
        p.addCurve(to: CGPoint(x: x + w * 0.5, y: y), control1: CGPoint(x: x + w * 0.16, y: y + h * 0.14), control2: CGPoint(x: x + w * 0.34, y: y + h * 0.09))
        p.closeSubpath()
        return p
    }
}

struct CheckShape: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: r.minX, y: r.minY + r.height * 0.55))
        p.addLine(to: CGPoint(x: r.minX + r.width * 0.38, y: r.maxY))
        p.addLine(to: CGPoint(x: r.maxX, y: r.minY))
        return p
    }
}

struct LaptopShape: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        let screen = CGRect(x: r.minX + r.width * 0.12, y: r.minY, width: r.width * 0.76, height: r.height * 0.74)
        p.addRoundedRect(in: screen, cornerSize: CGSize(width: 3, height: 3), style: .continuous)
        p.move(to: CGPoint(x: r.minX, y: r.maxY))
        p.addLine(to: CGPoint(x: r.maxX, y: r.maxY))
        return p
    }
}

struct GlobeShape: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        p.addEllipse(in: r)
        p.addEllipse(in: r.insetBy(dx: r.width * 0.27, dy: 0))
        p.move(to: CGPoint(x: r.minX, y: r.midY)); p.addLine(to: CGPoint(x: r.maxX, y: r.midY))
        let dy = r.height * 0.24, half = r.width / 2
        let chord = (half * half - (half - dy) * (half - dy)).squareRoot()
        for yy in [r.minY + dy, r.maxY - dy] {
            p.move(to: CGPoint(x: r.midX - chord, y: yy)); p.addLine(to: CGPoint(x: r.midX + chord, y: yy))
        }
        return p
    }
}

// MARK: Protocol selector

/// A segmented choice with one indicator that slides to the selection. The protocol in use, when it is not the one selected,
/// keeps a small dot, so selected and applied stay distinguishable.
struct ProtocolSelector: View {
    let options: [DNSTransport]
    @Binding var selection: DNSTransport
    let inUse: DNSTransport?
    var body: some View {
        PillSegments(items: options.map { .init(id: $0, title: $0.shortName, help: $0.longName, identifier: "protocol.\($0.shortName)") },
                     selection: $selection, marked: inUse, identifier: "protocolPicker", label: "Protocol")
    }
}

/// The panel's one segmented control (protocol, filtering level): a neutral sliding pill, so colour stays reserved for status. A green
/// dot under a segment marks the one in use. Falls back to wrapping chips when the segments do not fit the width.
struct PillSegments<ID: Hashable>: View {
    struct Item: Identifiable { let id: ID; let title: String; let help: String; let identifier: String }
    let items: [Item]
    @Binding var selection: ID
    let marked: ID?
    let identifier: String
    let label: String
    @Namespace private var ns
    @State private var hovered: ID?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        ViewThatFits(in: .horizontal) {
            segmented
            WrapLayout(spacing: 6) { ForEach(items) { i in segment(i, matched: false).fixedSize() } }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(label)
        .accessibilityIdentifier(identifier)
    }

    private var segmented: some View {
        HStack(spacing: 2) {
            ForEach(items) { i in segment(i, matched: true).frame(maxWidth: .infinity) }
        }
        .padding(3)
        .background(.white.opacity(0.045), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(.white.opacity(contrast == .increased ? 0.28 : 0.06), lineWidth: 1))
        .animation(reduceMotion ? nil : .snappy(duration: 0.22), value: selection)
    }

    private func segment(_ i: Item, matched: Bool) -> some View {
        let on = selection == i.id
        return Button { selection = i.id } label: {
            VStack(spacing: 2) {
                Text(i.title).font(.system(size: 12, weight: on ? .semibold : .medium)).lineLimit(1).fixedSize()
                    .foregroundStyle(on ? .white : .white.opacity(contrast == .increased ? 0.85 : (hovered == i.id ? 0.85 : 0.55)))
                Circle().fill(Tone.good.color).frame(width: 3.5, height: 3.5).opacity(marked == i.id ? 1 : 0)
            }
            .padding(.top, 6).padding(.bottom, 3).padding(.horizontal, 10)
            .frame(maxWidth: matched ? .infinity : nil)
            .background {
                if on {
                    let r = RoundedRectangle(cornerRadius: 7, style: .continuous)
                    if matched {
                        r.fill(Color.white.opacity(0.12))
                            .overlay(r.strokeBorder(.white.opacity(0.10), lineWidth: 0.5))
                            .matchedGeometryEffect(id: "selection", in: ns)
                    } else { r.fill(Color.white.opacity(0.12)) }
                } else if hovered == i.id {
                    RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.white.opacity(0.045))
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(.easeOut(duration: 0.15)) { hovered = h ? i.id : (hovered == i.id ? nil : hovered) } }
        .help(i.help)
        .accessibilityLabel(i.help == i.title ? i.title : "\(i.title), \(i.help)")
        .accessibilityValue(marked == i.id ? "In use" : "")
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
        .accessibilityIdentifier(i.identifier)
    }
}

// MARK: Rows and buttons

/// One fact. Key and value share a line when they fit; a long value (a diagnostic, an IPv6 address, a URL) moves under its key
/// and wraps in full instead of being cut off.
struct InspectorRow: View {
    let key: String, value: String, mono: Bool, tint: Color?, highContrast: Bool
    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                keyText
                Spacer(minLength: 8)
                valueText.lineLimit(1).fixedSize()
            }
            VStack(alignment: .leading, spacing: 2) {
                keyText
                valueText.fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .accessibilityElement(children: .combine)
    }
    private var keyText: some View {
        Text(key).font(.system(size: 12)).foregroundStyle(.white.opacity(highContrast ? 0.75 : 0.48)).lineLimit(1).fixedSize()
    }
    private var valueText: some View {
        Text(value).font(mono ? .system(size: 11.5, design: .monospaced) : .system(size: 12, weight: .medium))
            .foregroundStyle(tint ?? .white.opacity(0.9))
            .contentTransition(.opacity)
    }
}

/// A borderless symbol button: quiet at rest, lit on hover, with a native tooltip.
struct InspectorIconButton<Label: View>: View {
    let label: String
    let action: () -> Void
    let content: (Bool) -> Label
    @State private var hovering = false
    @Environment(\.isEnabled) private var enabled
    init(label: String, action: @escaping () -> Void, @ViewBuilder content: @escaping (Bool) -> Label) {
        self.label = label; self.action = action; self.content = content
    }
    var body: some View {
        Button(action: action) {
            content(hovering)
                .frame(width: 30, height: 30)
                .background(.white.opacity(hovering && enabled ? 0.10 : 0), in: Circle())
                .opacity(enabled ? 1 : 0.4)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(.easeOut(duration: 0.15)) { hovering = h } }
        .help(label)
        .accessibilityLabel(label)
    }
}

extension InspectorIconButton where Label == AnyView {
    init(_ symbol: String, label: String, action: @escaping () -> Void) {
        self.init(label: label, action: action) { lit in
            AnyView(Image(systemName: symbol).font(.system(size: 13, weight: .medium)).foregroundStyle(.white.opacity(lit ? 0.95 : 0.62)))
        }
    }
}

/// Copies, and the symbol morphs into a checkmark for a moment so the copy is visibly confirmed.
struct InspectorCopyButton: View {
    let label: String
    let text: () -> String
    @State private var done = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        InspectorIconButton(label: done ? "Copied" : label, action: {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text(), forType: .string)
            withAnimation(.easeInOut(duration: 0.2)) { done = true }
            Task { try? await Task.sleep(for: .seconds(1.4)); withAnimation(.easeInOut(duration: 0.2)) { done = false } }
        }) { lit in
            Image(systemName: done ? "checkmark" : "square.on.square").font(.system(size: 13, weight: .medium))
                .foregroundStyle(done ? Tone.good.color : .white.opacity(lit ? 0.95 : 0.62))
                .contentTransition(reduceMotion ? .identity : .symbolEffect(.replace))
        }
        .accessibilityLabel(label)
    }
}

/// Latency test. The needle sweeps only while a test runs, then settles where the last result lies (0–200 ms across the dial).
struct LatencyButton: View {
    let probing: Bool, milliseconds: Double?
    let action: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var body: some View {
        InspectorIconButton(label: probing ? "Testing…" : "Test latency", action: action) { lit in
            let color = Color.white.opacity(lit ? 0.95 : 0.62)
            ZStack {
                GaugeArc().stroke(color, style: StrokeStyle(lineWidth: 1.4, lineCap: .round))
                if probing && !reduceMotion { SweepingNeedle(color: color) }
                else { Needle(angle: restAngle).stroke(color, style: StrokeStyle(lineWidth: 1.4, lineCap: .round)) }
                Circle().fill(color).frame(width: 2.6, height: 2.6).offset(y: 1.5)
            }
            .frame(width: 15, height: 15)
            .animation(reduceMotion ? nil : .spring(duration: 0.45, bounce: 0.2), value: restAngle)
        }
    }
    private var restAngle: Double { milliseconds.map { -110 + min($0, 200) / 200 * 220 } ?? -55 }
}

private struct SweepingNeedle: View {
    let color: Color
    @State private var angle: Double = -110
    var body: some View {
        Needle(angle: angle).stroke(color, style: StrokeStyle(lineWidth: 1.4, lineCap: .round))
            .onAppear { withAnimation(.easeInOut(duration: 0.6).repeatForever(autoreverses: true)) { angle = 110 } }
    }
}

struct GaugeArc: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        p.addArc(center: CGPoint(x: r.midX, y: r.midY + 1.5), radius: r.width / 2, startAngle: .degrees(150), endAngle: .degrees(30), clockwise: false)
        return p
    }
}

/// Angle in degrees from straight up; negative is left.
struct Needle: Shape {
    var angle: Double
    var animatableData: Double { get { angle } set { angle = newValue } }
    func path(in r: CGRect) -> Path {
        let c = CGPoint(x: r.midX, y: r.midY + 1.5), len = r.width * 0.42, a = (angle - 90) * .pi / 180
        var p = Path(); p.move(to: c); p.addLine(to: CGPoint(x: c.x + len * cos(a), y: c.y + len * sin(a))); return p
    }
}

/// Appears only while more details lie below the visible part of the panel; it scrolls to them.
private struct MoreBelowButton: View {
    let action: () -> Void
    @State private var hovering = false
    var body: some View {
        Button(action: action) {
            Image(systemName: "chevron.down").font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.white.opacity(hovering ? 0.95 : 0.7))
                .frame(width: 28, height: 28)
                .background(Color(red: 0.05, green: 0.06, blue: 0.10).opacity(0.95), in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(hovering ? 0.22 : 0.12), lineWidth: 0.8))
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { h in withAnimation(.easeOut(duration: 0.15)) { hovering = h } }
        .help("Show more details")
        .accessibilityLabel("Show more details")
        .accessibilityIdentifier("moreDetails")
    }
}

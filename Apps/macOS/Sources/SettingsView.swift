import DNSCore
import DNSFilterCore
import DNSProviders
import DNSProxyCore
import DesignSystem
import PlatformMacOS
import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var launchAtLogin = LoginItem.isEnabled
    @State private var error: String?

    var body: some View {
        ScrollView(showsIndicators: false) {
        VStack(alignment: .leading, spacing: 14) {
            Text("Settings").font(.system(size: 28, weight: .semibold, design: .rounded))
            card("General", symbol: "gearshape") {
                Toggle("Open at login", isOn: $launchAtLogin)
                    .toggleStyle(TrailingSwitchStyle())
                    .disabled(!LoginItem.isAvailable)
                    .accessibilityIdentifier("launchAtLogin")
                    .onChange(of: launchAtLogin) { _, on in
                        guard on != LoginItem.isEnabled else { return }
                        do { try LoginItem.set(on) }
                        catch { self.error = error.localizedDescription; launchAtLogin = LoginItem.isEnabled }
                    }
                if !LoginItem.isAvailable { note("Test build: it never opens at login and leaves the installed app's setting alone.") }
                if let error { Text(error).font(.system(size: 12)).foregroundStyle(Tone.bad.color) }
                note("DNS keeps working when this app is closed: macOS applies the configuration itself.")
            }
            card("Updates", symbol: "arrow.down.circle") { UpdatesCard() }
            card("DNS engine", symbol: "gearshape.2") {
                proxyCard
            }
            card("What applies now", symbol: "checklist") {
                CapabilitiesList(rows: model.capabilities)
                // One current report when the card is shown (no polling): states are confirmed by the extension running now.
                    .task(id: model.proxyActive) { if model.proxyActive { await model.refreshProxyReport() } }
            }
            if model.advancedProtocolsAvailable { card("Protocols", symbol: "lock.shield") { protocolsCard } }
            if model.routingCardAvailable { card("Domain routing", symbol: "building.2") { PrivateDomainsCard() } }
            card("Privacy", symbol: "hand.raised") {
                note("No accounts, analytics or telemetry. The app never records the names you look up.")
                note("Profiles, your last selection and your filtering choices (lists, rules, rule groups and schedules) are stored only on this Mac. Diagnostics send test queries only when you press a button, and only to the resolver you are testing.")
                note("Update checks ask GitHub for the latest release. They carry the app's version and nothing else, and you can turn them off above.")
            }
            card("About", symbol: "info.circle") {
                HStack {
                    Text("Version").font(.system(size: 13))
                    Spacer()
                    Text(Self.versionText)
                        .font(.system(size: 13, design: .monospaced)).foregroundStyle(.white.opacity(0.7))
                }
                note(Bundle.main.object(forInfoDictionaryKey: "NSHumanReadableCopyright") as? String ?? "")
                note("DNS only: no VPN, no tunnel, no HTTPS interception, no browser extension. The native engine configures DNS through macOS; the DNS proxy engine adds a small system extension.")
            }
        }
        .padding(.horizontal, 32).padding(.vertical, 16)
        }
        .scrollEdgeFade()
    }

    /// "0.1.0 (87)": the public version and the app's build, which is what tells one update from the next.
    static var versionText: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = info["CFBundleShortVersionString"] as? String ?? "—"
        guard let build = info["CFBundleVersion"] as? String else { return version }
        return "\(version) (\(build))"
    }

    private func card<C: View>(_ title: String, symbol: String, @ViewBuilder content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: symbol).font(.system(size: 15, weight: .semibold, design: .rounded))
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)).fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var protocolsCard: some View {
        @Bindable var model = model
        note("DoQ, DoH3 and Oblivious DoH run in the DNS proxy. Choose them on the Providers screen or in a saved profile.")
        Toggle("Use the provider’s DoH or DoT if an advanced protocol can’t connect", isOn: $model.protocolSettings.fallbackToEncrypted)
            .toggleStyle(TrailingSwitchStyle()).accessibilityIdentifier("fallbackToggle")
        note(model.protocolSettings.fallbackToEncrypted
             ? "Lookups stay encrypted but may use a different protocol of the same provider if the first one is blocked. Never falls back to unencrypted DNS."
             : "Strict: if the chosen protocol can’t connect, lookups fail instead of silently using another one.")
        Divider().overlay(.white.opacity(0.1))
        HStack {
            Text("Oblivious DoH relay").font(.system(size: 13))
            Spacer()
            Picker("Oblivious DoH relay", selection: $model.protocolSettings.odohRelayID) {
                Text("Automatic").tag("")
                ForEach(ODoHRelay.all) { Text($0.name).tag($0.id) }
            }.labelsHidden().frame(width: 200).accessibilityIdentifier("odohRelayPicker")
        }
        note("The relay sees who asks but not what; the resolver sees what is asked but not who. Pick a relay run by someone other than the resolver.")
        HStack {
            Text("Anonymized DNSCrypt relay").font(.system(size: 13))
            Spacer()
            Picker("Anonymized DNSCrypt relay", selection: $model.protocolSettings.anonymizedRelay) {
                Text("None (connect directly)").tag("")
                ForEach(AnonymizedRelay.all) { Text($0.name).tag($0.address) }
            }.labelsHidden().frame(width: 200).accessibilityIdentifier("dnscryptRelayPicker")
        }
        note("With a relay, a DNSCrypt resolver never learns your IP address. Some providers (such as AdGuard) don’t accept relayed queries.")
    }

    @ViewBuilder private var proxyCard: some View {
        @Bindable var model = model
        if model.proxyAvailable {
            Picker("Engine", selection: Binding(get: { model.selection.engine }, set: { model.setEngine($0) })) {
                ForEach(DNSEngine.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().accessibilityLabel("DNS engine").accessibilityIdentifier("enginePicker")
        }
        switch model.selection.engine {
        case .native:
            note("macOS sends DNS to your chosen resolver (standard, DoH or DoT). No extension runs. A connected VPN that supplies its own DNS can override it, and local filtering is not available.")
        case .proxy:
            note("Chosen automatically when you turn on Filtering. A small system extension carries every DNS lookup, keeps working alongside a VPN and filters for any resolver. macOS asks you to approve it once.")
        }
        if !model.proxyAvailable { note("The DNS proxy engine is not available in this build.") }
        if model.proxyActive { Label("DNS proxy is active", systemImage: "checkmark.circle.fill").font(.system(size: 12, weight: .semibold)).foregroundStyle(Tone.good.color) }
        if let m = model.engineMessage { note(m) }
        HelpLink(topic: .engines, title: "Which engine do I need?")
    }
}

/// Domain routing (P4-A02; crosswalk §5: the Private domains section becomes Domain routing). Split DNS without plaintext: private
/// names never go to the public resolver. Special-use names are answered locally; a VPN's or network's private domains are answered
/// only by an encrypted resolver chosen here, otherwise they fail instead of leaking. Every kind of route the DNS proxy applies is
/// reviewed, added, edited and removed here: private networks and public routes, each match, and carve-outs to the main resolver.
private struct PrivateDomainsCard: View {
    @Environment(AppModel.self) private var model
    @State private var domain = ""
    @State private var profileID = ""
    @State private var match: DomainRoute.Match = .domainAndSubdomains
    @State private var network: DomainRoute.Network = .privateNetwork
    /// P4-A01: off unless the person turns it on for this route.
    @State private var allowsPrivate = false
    /// The route being edited (nil: adding).
    @State private var editing: DomainRoute?
    /// P4-R07: a save that would replace another route, waiting for the person's confirmation.
    @State private var pendingReplace: PendingReplace?
    struct PendingReplace { let route: DomainRoute; let old: DomainRoute?; let other: DomainRoute }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            note("Names that belong to a private network (a VPN’s or office’s internal domains, .local, .home.arpa, .internal, private reverse lookups) are never sent to your public resolver. Internal domains are answered only by an encrypted resolver you choose for them; without one they fail rather than leak. Plain DNS is never used, not even inside a VPN. A route for an internet domain sends it to another encrypted resolver, or keeps it on your main resolver inside a broader route.")
            row("Detected from your VPN or network", model.discoveredPrivateDomains.isEmpty ? "None" : model.discoveredPrivateDomains.joined(separator: ", "))
                .accessibilityIdentifier("privateDomains.detected")
            if model.routes.isEmpty {
                Text("No routes.").font(.system(size: 12)).foregroundStyle(.white.opacity(0.5)).accessibilityIdentifier("routes.none")
            }
            ForEach(model.routes, id: \.self) { r in routeRow(r) }
            ForEach(model.unverifiedRouteProfiles, id: \.self) { id in
                HStack(alignment: .firstTextBaseline) {
                    Text("“\(model.profileName(id))” was edited; its domains keep using the settings verified earlier until the new ones are verified.")
                        .font(.system(size: 12)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Verify Again") { Task { await model.verifyRouteProfile(id) } }
                        .buttonStyle(QuietButtonStyle()).disabled(model.forwarderBusy)
                        .accessibilityIdentifier("privateDomains.verify.\(id)")
                }
            }
            editor
            if let m = model.forwarderMessage { Text(m).font(.system(size: 12)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
        }
    }

    private func routeRow(_ r: DomainRoute) -> some View {
        let id = "\(r.match.rawValue).\(r.domain)"
        return HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(r.domain).font(.system(size: 13, design: .monospaced))
                    Image(systemName: "arrow.right").font(.system(size: 10)).foregroundStyle(.white.opacity(0.5)).accessibilityHidden(true)
                    Text(r.target.map(model.targetName) ?? "Main resolver").font(.system(size: 13))
                }
                Text(Self.summary(r)).font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).fixedSize(horizontal: false, vertical: true)
                if let s = status(r) {
                    Text(s.text).font(.system(size: 11)).foregroundStyle(s.warn ? Tone.warn.color : .white.opacity(0.55))
                        .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("routes.status.\(id)")
                }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel([r.domain, r.target.map(model.targetName) ?? "main resolver", Self.summary(r), status(r)?.text].compactMap { $0 }.joined(separator: ", "))
            Spacer()
            Button("Edit") { load(r) }
                .buttonStyle(QuietButtonStyle()).disabled(model.forwarderBusy)
                .accessibilityLabel("Edit the route for \(r.domain)").accessibilityIdentifier("routes.edit.\(id)")
            Button("Remove") { Task { await model.removeRoute(r); if editing == r { reset() } } }
                .buttonStyle(QuietButtonStyle()).disabled(model.forwarderBusy)
                .accessibilityLabel("Remove the route for \(r.domain)").accessibilityIdentifier("routes.remove.\(id)")
        }
    }

    /// P4-R09: two separate facts. Whether the running DNS proxy confirmed the configuration, and, for a route to another resolver,
    /// what the queries it already handled showed of that resolver (reachable, failing or not yet tested). Nothing is probed to say it.
    private func status(_ r: DomainRoute) -> (text: String, warn: Bool)? {
        guard model.proxyActive else { return nil }
        guard model.routingApplied else { return ("Not confirmed by the DNS proxy yet.", false) }
        guard let key = r.target else { return ("Configuration applied. These names are answered by the main resolver.", false) }
        let reach = model.routeReachability(key)
        return (["Configuration applied.", reach.summary].compactMap { $0 }.joined(separator: " "), reach.isFailing)
    }

    /// The route's kind in words: its network, which names it covers and, for a private network, whether answers may hold private
    /// addresses.
    static func summary(_ r: DomainRoute) -> String {
        var parts = [r.network == .privateNetwork ? "Private network" : (r.target == nil ? "Kept on the main resolver" : "Internet domain"),
                     FilterListsView.matchTitle(r.match).lowercased()]
        if r.network == .privateNetwork { parts.append(r.allowsPrivateAddresses ? "private addresses accepted" : "rebinding protection applies") }
        return parts.joined(separator: " · ")
    }

    @ViewBuilder private var editor: some View {
        let targets = model.routeTargets(for: network)
        VStack(alignment: .leading, spacing: 8) {
            Text(editing == nil ? "Add a route" : "Edit the route for \(editing?.domain ?? "")")
                .font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
            HStack(spacing: 8) {
                TextField("internal.example.com", text: $domain).textFieldStyle(.roundedBorder).frame(maxWidth: 220)
                    .accessibilityLabel("Domain for the route").accessibilityIdentifier("privateDomains.domain").technicalTextInput()
                Picker("Applies to", selection: $match) {
                    ForEach(DomainRoute.Match.allCases, id: \.self) { Text(FilterListsView.matchTitle($0)).tag($0) }
                }
                .labelsHidden().fixedSize().accessibilityLabel("Which names the route covers").accessibilityIdentifier("routes.match")
            }
            HStack(spacing: 8) {
                Picker("Network", selection: $network) {
                    Text("Private network").tag(DomainRoute.Network.privateNetwork)
                    Text("Internet domain").tag(DomainRoute.Network.publicInternet)
                }
                .labelsHidden().fixedSize().accessibilityLabel("Where the domain belongs").accessibilityIdentifier("routes.network")
                Picker("Resolver", selection: $profileID) {
                    if network == .publicInternet { Text("Main resolver (no route)").tag("") }
                    ForEach(targets, id: \.key) { t in Text(t.name).tag(t.key) }
                }
                .labelsHidden().frame(maxWidth: 240).accessibilityLabel("Encrypted resolver for the route").accessibilityIdentifier("privateDomains.profile")
            }
            if network == .privateNetwork {
                Toggle("Accept private addresses in answers", isOn: $allowsPrivate)
                    .toggleStyle(TrailingSwitchStyle()).accessibilityIdentifier("routes.allowsPrivate")
                note("Off: rebinding protection (when it is on in Filtering) refuses answers that point to private addresses. Turn this on only for a network whose names resolve to private addresses, as most internal networks do. It applies to this route alone.")
                if targets.isEmpty {
                    note("To answer an internal domain, first add a custom profile for your organisation’s encrypted resolver (DoH, DoT or DoQ at fixed addresses) in Profiles.")
                }
            } else {
                note(profileID.isEmpty
                     ? "Keeps these names on your main resolver inside a broader route for another resolver."
                     : "Sends these names to the chosen resolver, encrypted. Rebinding protection still applies.")
            }
            HStack(spacing: 8) {
                Button(model.forwarderBusy ? "Verifying…" : (editing == nil ? "Add" : "Save")) {
                    let r = DomainRoute(domain: domain, match: match, network: network, target: profileID.isEmpty ? nil : profileID,
                                        allowsPrivateAddresses: network == .privateNetwork && allowsPrivate)
                    let old = editing
                    // P4-R07: another route for the same domain and match is replaced only once the person confirms it.
                    if let other = model.routeConflict(r, replacing: old) { pendingReplace = PendingReplace(route: r, old: old, other: other); return }
                    Task { await model.saveRoute(r, replacing: old); if model.forwarderMessage == nil { reset() } }
                }
                .buttonStyle(QuietButtonStyle())
                .disabled(model.forwarderBusy || PrivateDomains.normalize(domain) == nil || (network == .privateNetwork && profileID.isEmpty))
                .accessibilityIdentifier("privateDomains.add")
                if editing != nil {
                    Button("Cancel") { reset() }.buttonStyle(QuietButtonStyle()).accessibilityIdentifier("routes.cancel")
                }
            }
        }
        .onAppear { fitTarget(targets) }
        .confirmationDialog(pendingReplace.map { "Replace the route for \($0.other.domain)?" } ?? "",
                            isPresented: Binding(get: { pendingReplace != nil }, set: { if !$0 { pendingReplace = nil } }),
                            titleVisibility: .visible, presenting: pendingReplace) { p in
            // Not `.destructive`: its macOS dark-appearance colour is hard to read (Apple Developer Forums 799561).
            Button("Replace") {
                pendingReplace = nil
                Task { await model.saveRoute(p.route, replacing: p.old, confirmedReplacement: p.other); if model.forwarderMessage == nil { reset() } }
            }
            .accessibilityIdentifier("routes.replace.confirm")
            Button("Cancel", role: .cancel) { pendingReplace = nil }
        } message: { p in
            Text("\(p.other.domain) already has a route: \(Self.summary(p.other)), \(p.other.target.map(model.targetName) ?? "main resolver"). Saving replaces it\(p.old == nil ? "" : " and the route you are editing").")
        }
        .onChange(of: network) { _, n in
            if n == .publicInternet { allowsPrivate = false }
            fitTarget(model.routeTargets(for: n))
        }
    }

    /// Keeps the resolver choice valid for the network: a private network needs one of its resolvers; a public route may keep none.
    private func fitTarget(_ targets: [(key: String, name: String)]) {
        if network == .publicInternet, profileID.isEmpty { return }
        if !targets.contains(where: { $0.key == profileID }) { profileID = network == .publicInternet ? "" : targets.first?.key ?? "" }
    }
    private func load(_ r: DomainRoute) {
        editing = r; domain = r.domain; match = r.match; network = r.network; allowsPrivate = r.allowsPrivateAddresses
        profileID = r.target ?? ""
    }
    private func reset() {
        editing = nil; domain = ""; match = .domainAndSubdomains; network = .privateNetwork; allowsPrivate = false
        fitTarget(model.routeTargets(for: .privateNetwork))
    }

    private func row(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
            Text(value).font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
        }
    }
    private func note(_ text: String) -> some View {
        Text(text).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)).fixedSize(horizontal: false, vertical: true)
    }
}

/// Phase 4 Batch D: each part of the configuration and what it does with the engine in use. "Applied" only on the DNS proxy's word;
/// P4-R09: it says the configuration is in use, never that a resolver answers (each route and exception says that on its own line).
struct CapabilitiesList: View {
    let rows: [CapabilityMatrix.Row]

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(rows) { row in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Image(systemName: Self.symbol(row.state)).foregroundStyle(Self.tone(row.state).color)
                        .frame(width: 16).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(row.title).font(.system(size: 13))
                            if let c = row.configured { Text("· \(c)").font(.system(size: 12)).foregroundStyle(.white.opacity(0.5)) }
                            Spacer(minLength: 8)
                            Text(Self.label(row.state)).font(.system(size: 12, weight: .medium)).foregroundStyle(Self.tone(row.state).color)
                        }
                        if let why = Self.detail(row.state) {
                            Text(why).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel([row.title, row.configured, Self.label(row.state), Self.detail(row.state)].compactMap { $0 }.joined(separator: ", "))
                .accessibilityIdentifier("capability.\(row.id)")
            }
        }
    }

    static func label(_ s: CapabilityMatrix.State) -> String {
        switch s {
        case .inForce, .inForceNoted: "Applied"
        case .notUsed: "Not used"
        case .noEffect: "No effect"
        case .waiting: "Waiting"
        case .unavailable: "Not available"
        case .limited: "Limited"
        }
    }
    static func detail(_ s: CapabilityMatrix.State) -> String? {
        switch s {
        case .inForce, .notUsed: nil
        case .inForceNoted(let w), .noEffect(let w), .waiting(let w), .unavailable(let w), .limited(let w): w
        }
    }
    static func symbol(_ s: CapabilityMatrix.State) -> String {
        switch s {
        case .inForce, .inForceNoted: "checkmark.circle.fill"
        case .notUsed: "minus.circle"
        case .noEffect: "circle.dashed"
        case .waiting: "hourglass"
        case .unavailable: "xmark.circle"
        case .limited: "exclamationmark.triangle"
        }
    }
    static func tone(_ s: CapabilityMatrix.State) -> Tone {
        switch s {
        case .inForce, .inForceNoted: .good
        case .notUsed, .noEffect, .waiting: .neutral
        case .unavailable, .limited: .warn
        }
    }
}

/// Automatic checks, automatic installation and a manual check (Sparkle). Shown in a test build too, switched off.
private struct UpdatesCard: View {
    @State private var updater = AppUpdater.shared

    var body: some View {
        Toggle("Check for updates automatically", isOn: Binding(get: { updater.checksAutomatically },
                                                               set: { updater.setChecksAutomatically($0) }))
            .toggleStyle(TrailingSwitchStyle())
            .disabled(!updater.isAvailable)
            .accessibilityIdentifier("updates.autoCheck")
            .onAppear { updater.refresh() }
        Toggle("Download and install updates automatically", isOn: Binding(get: { updater.installsAutomatically },
                                                                          set: { updater.setInstallsAutomatically($0) }))
            .toggleStyle(TrailingSwitchStyle())
            .disabled(!updater.isAvailable || !updater.checksAutomatically)
            .accessibilityIdentifier("updates.autoInstall")
        HStack {
            Button("Check Now") { updater.checkForUpdates() }
                .disabled(!updater.canCheck)
                .accessibilityIdentifier("updates.checkNow")
            Spacer()
            if let last = updater.lastCheck {
                Text("Last checked \(last.formatted(.relative(presentation: .named)))")
                    .font(.system(size: 12)).foregroundStyle(.white.opacity(0.6))
                    .accessibilityIdentifier("updates.lastCheck")
            }
        }
        if updater.isAvailable {
            note("Checked once a day. Every update is signed by Reddy Apps and verified before it is installed; the app then reopens with your settings as they were.")
        } else {
            note("Test build: it never checks for or installs updates.")
        }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)).fixedSize(horizontal: false, vertical: true)
    }
}

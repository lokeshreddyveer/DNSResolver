import DNSCore
import DNSProviders
import DNSProxyCore
import DesignSystem
import ServiceManagement
import SwiftUI

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var launchAtLogin = SMAppService.mainApp.status == .enabled
    @State private var error: String?

    var body: some View {
        ScrollView(showsIndicators: false) {
        VStack(alignment: .leading, spacing: 14) {
            Text("Settings").font(.system(size: 28, weight: .semibold, design: .rounded))
            card("General", symbol: "gearshape") {
                Toggle("Open at login", isOn: $launchAtLogin)
                    .toggleStyle(TrailingSwitchStyle())
                    .onChange(of: launchAtLogin) { _, on in
                        do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } }
                        catch { self.error = error.localizedDescription; launchAtLogin = SMAppService.mainApp.status == .enabled }
                    }
                if let error { Text(error).font(.system(size: 12)).foregroundStyle(Tone.bad.color) }
                note("DNS keeps working when this app is closed: macOS applies the configuration itself.")
            }
            card("DNS engine", symbol: "gearshape.2") {
                proxyCard
            }
            if model.advancedProtocolsAvailable { card("Protocols", symbol: "lock.shield") { protocolsCard } }
            if model.proxyAvailable { card("Private domains", symbol: "building.2") { PrivateDomainsCard() } }
            card("Privacy", symbol: "hand.raised") {
                note("No accounts, analytics or telemetry. The app never records the names you look up.")
                note("Profiles, your last selection and your filtering choices (lists, rules, rule groups and schedules) are stored only on this Mac. Diagnostics send test queries only when you press a button, and only to the resolver you are testing.")
            }
            card("About", symbol: "info.circle") {
                HStack {
                    Text("Version").font(.system(size: 13))
                    Spacer()
                    Text(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—")
                        .font(.system(size: 13, design: .monospaced)).foregroundStyle(.white.opacity(0.7))
                }
                note("DNS only: no VPN, no tunnel, no HTTPS interception, no browser extension. The native engine configures DNS through macOS; the DNS proxy engine adds a small system extension.")
            }
        }
        .padding(.horizontal, 32).padding(.vertical, 16)
        }
        .scrollEdgeFade()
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

/// Split DNS without plaintext: private names never go to the public resolver. Special-use names are answered locally; a VPN's or
/// network's private domains are answered only by an encrypted resolver chosen here, otherwise they fail instead of leaking.
private struct PrivateDomainsCard: View {
    @Environment(AppModel.self) private var model
    @State private var domain = ""
    @State private var profileID = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            note("Names that belong to a private network (a VPN’s or office’s internal domains, .local, .home.arpa, .internal, private reverse lookups) are never sent to your public resolver. Internal domains are answered only by an encrypted resolver you choose for them; without one they fail rather than leak. Plain DNS is never used, not even inside a VPN.")
            row("Detected from your VPN or network", model.discoveredPrivateDomains.isEmpty ? "None" : model.discoveredPrivateDomains.joined(separator: ", "))
                .accessibilityIdentifier("privateDomains.detected")
            if !model.forwarders.isEmpty {
                ForEach(model.forwarders) { f in
                    HStack {
                        Text(f.domain).font(.system(size: 13, design: .monospaced))
                        Image(systemName: "arrow.right").font(.system(size: 10)).foregroundStyle(.white.opacity(0.5))
                        Text(model.profileName(f.profileID)).font(.system(size: 13))
                        Spacer()
                        Button("Remove") { Task { await model.removeForwarder(f.domain) } }
                            .buttonStyle(QuietButtonStyle()).disabled(model.forwarderBusy)
                            .accessibilityIdentifier("privateDomains.remove.\(f.domain)")
                    }
                }
            }
            if model.forwarderCandidates.isEmpty {
                note("To answer an internal domain, first add a custom profile for your organisation’s encrypted resolver (DoH, DoT or DoQ at fixed addresses) in Profiles.")
            } else {
                HStack {
                    TextField("internal.example.com", text: $domain).textFieldStyle(.roundedBorder).frame(maxWidth: 220)
                        .accessibilityIdentifier("privateDomains.domain").technicalTextInput()
                    Picker("Resolver", selection: $profileID) {
                        ForEach(model.forwarderCandidates) { p in Text(p.name).tag(p.id) }
                    }
                    .labelsHidden().frame(maxWidth: 200).accessibilityIdentifier("privateDomains.profile")
                    Button(model.forwarderBusy ? "Verifying…" : "Add") {
                        let d = domain, pid = profileID
                        Task { await model.addForwarder(domain: d, profileID: pid); if model.forwarderMessage == nil { domain = "" } }
                    }
                    .buttonStyle(QuietButtonStyle())
                    .disabled(model.forwarderBusy || PrivateDomains.normalize(domain) == nil || profileID.isEmpty)
                    .accessibilityIdentifier("privateDomains.add")
                }
                .onAppear { if profileID.isEmpty { profileID = model.forwarderCandidates.first?.id ?? "" } }
            }
            if let m = model.forwarderMessage { Text(m).font(.system(size: 12)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
        }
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

import AppKit
import DNSCore
import DesignSystem
import DNSFilterCore
import SwiftUI

/// The topics of Setup & Help. Contextual "How to" links open Help at one of these.
enum HelpTopic: String, CaseIterable, Identifiable {
    case start, engines, filtering, profiles, vpn, compatibility, verify, restore, troubleshooting, acknowledgements
    var id: String { rawValue }
    var title: String {
        switch self {
        case .start: "Set up encrypted DNS"
        case .engines: "Native or DNS proxy"
        case .filtering: "Local filtering and blocklists"
        case .profiles: "Custom resolvers"
        case .vpn: "Using a VPN"
        case .compatibility: "VPN, Private Relay and DNS engine"
        case .verify: "Check that it works"
        case .restore: "Go back to system DNS"
        case .troubleshooting: "Troubleshooting"
        case .acknowledgements: "Acknowledgements"
        }
    }
    var symbol: String {
        switch self {
        case .start: "lock.shield"
        case .engines: "gearshape.2"
        case .filtering: "shield.lefthalf.filled"
        case .profiles: "person.crop.rectangle.stack"
        case .vpn: "network.badge.shield.half.filled"
        case .compatibility: "square.grid.3x3"
        case .verify: "checkmark.seal"
        case .restore: "arrow.uturn.backward.circle"
        case .troubleshooting: "wrench.and.screwdriver"
        case .acknowledgements: "doc.text"
        }
    }
}

/// Setup & Help: short, step-by-step guidance that names the app's real controls. Static text; nothing runs in the background.
struct HelpView: View {
    @Environment(AppModel.self) private var model
    @State private var expanded: Set<HelpTopic> = []

    var body: some View {
        ScrollViewReader { reader in
            ScrollView(showsIndicators: false) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Setup & Help").font(.system(size: 28, weight: .semibold, design: .rounded))
                    Text(currentSetup).font(.system(size: 13)).foregroundStyle(.white.opacity(0.6))
                        .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("help.current")
                    ForEach(HelpTopic.allCases) { t in topicCard(t).id(t) }
                }
                .padding(.horizontal, 32).padding(.vertical, 16)
            }
            .scrollEdgeFade()
            .onAppear { open(model.helpTopic, reader) }
            .onChange(of: model.helpTopic) { _, t in open(t, reader) }
        }
    }

    /// Opens the licence text bundled with the list, in the default text viewer.
    private func showLicence() {
        guard let url = PublicSuffixList.licenceURL else { return }
        NSWorkspace.shared.open(url)
    }

    /// Opens a text file from the app's Resources in TextEdit, which shows any plain text whatever its extension.
    private func showBundled(_ name: String, _ ext: String?) {
        guard let url = Bundle.main.url(forResource: name, withExtension: ext) else { return }
        if let editor = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.TextEdit") {
            NSWorkspace.shared.open([url], withApplicationAt: editor, configuration: NSWorkspace.OpenConfiguration())
        } else {
            NSWorkspace.shared.open(url)
        }
    }

    private func open(_ t: HelpTopic?, _ reader: ScrollViewProxy) {
        guard let t else { if expanded.isEmpty { expanded = [.start] }; return }
        expanded.insert(t)
        reader.scrollTo(t, anchor: .top)
    }

    /// One line on what is in use now, so the steps below can be read against it.
    private var currentSetup: String {
        let engine = model.proxyActive ? "DNS proxy" : (model.state == .systemDefault ? nil : "Native")
        guard let engine else { return "Right now your Mac uses the DNS from your network. Start with “Set up encrypted DNS” below." }
        let name = model.appliedName.map { " with \($0)\(model.appliedTransport.map { " · \($0.shortName)" } ?? "")" } ?? ""
        return "Right now: \(engine) engine\(name). Help is always here: the ? button at the top right, Help in the menu bar icon’s menu, or the Help menu."
    }

    private func topicCard(_ t: HelpTopic) -> some View {
        DisclosureGroup(isExpanded: Binding(get: { expanded.contains(t) }, set: { if $0 { expanded.insert(t) } else { expanded.remove(t) } })) {
            VStack(alignment: .leading, spacing: 8) { content(t) }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 8)
        } label: {
            // On macOS only the chevron toggles a DisclosureGroup; the whole title row should, as users expect.
            Button { if expanded.contains(t) { expanded.remove(t) } else { expanded.insert(t) } } label: {
                Label(t.title, systemImage: t.symbol).font(.system(size: 15, weight: .semibold, design: .rounded))
                    .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHidden(true)      // VoiceOver uses the disclosure control itself, which carries the same title
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .glassCard()
        .accessibilityElement(children: .contain)       // the card is the container; its rows keep their own identity
        .accessibilityIdentifier("help.\(t.rawValue)")
    }

    @ViewBuilder private func content(_ t: HelpTopic) -> some View {
        switch t {
        case .start:
            Steps([
                "Open **Providers** and pick **Encrypted** (unfiltered resolvers) or **Server-side** (resolvers that block on their own servers).",
                "Click a provider. The app returns to **Overview** with it selected.",
                "In the **Resolver** panel, choose a **Protocol** (and a **Filtering level** or **Configuration ID** if the provider has one).",
                "Press **Use** followed by the provider’s name.",
                "If macOS asks, allow DNS Resolver’s system extension and its DNS proxy configuration. If Overview shows **Approval needed**, press **Open System Settings** and approve it there; see **Approval needed** in Troubleshooting for the exact steps.",
                "Done when Overview shows **Active** and **Encrypted connection verified.**",
            ])
            Para("DNS keeps working when the window is closed. The menu bar icon shows the status and switches resolvers.")
        case .engines:
            Para("The engine decides how your lookups reach the resolver. A new install uses the **DNS proxy**. Change it in **Settings** (the gear button or ⌘,) under **DNS engine**, then press **Use** on Overview.")
            EngineTable()
            Para("Choosing DoQ, DoH3 or ODoH, a custom profile that uses them, or turning on **Local filtering** switches to the DNS proxy for you. The first time, macOS asks you to allow the system extension.")
            Para("To go back to Native, choose **Native** under **DNS engine**, pick DoH or DoT on Overview, and press **Use**. macOS then asks you to approve the change in System Settings, every time you switch to Native; see **Approval needed** in Troubleshooting. Local filtering stops until the DNS proxy is used again.")
        case .filtering:
            Steps([
                "Open **Filtering** and turn on **Local filtering**. This uses the DNS proxy; if Overview asks, press **Use**.",
                "Under **Protection level**, choose **Light**, **Balanced** or **Strict**; each sets the built-in lists for you. Choose **Custom** to pick what to block yourself. Lists download over an encrypted connection.",
                "Press **Lists & rules…** to see each list’s health and rule count (**Lists**), add a list of your own (an https:// address or a file), or write **Your rules** and **Rule groups** (**Rules**).",
                "Press **Update filter lists now** (the circular arrows) to download updates at once.",
            ])
            Para("Lists update by themselves once a day; **Automatic updates** in Lists & rules sets how often, or turns it off. Only lists that changed are downloaded again. Each list shows when it was last checked and changed; if an update fails, or a list suddenly loses most of its entries, the saved copy stays in use and the list says why. A list you add is checked first: you see how many of its lines can be used before it is added.")
            Para("Rules: block `||ads.example^`, allow `@@||ok.example^`, rewrite `||home.example^$dnsrewrite=192.168.1.5`. Wildcards (`||ads*.example^`), keywords (`*track*`), regular expressions (`/^ad[0-9]+\\./`), rules on answer addresses (`10.0.0.0/8`) and mappings (`nas.home = 192.168.1.5`) work too.")
            Para("Each lookup meets your rules first, on this Mac. A name your rules block or rewrite is answered here and never reaches your resolver. Any other name goes, encrypted, to the resolver you chose (a provider or your own profile), which can block it too. The answer is then checked here again: its aliases and addresses, and rebinding protection. So both layers apply: your rules and lists, and your resolver’s own blocking.")
            Para("When rules disagree: a rewrite wins, then an exception, then `$important` allow, `$important` block, allow, block. An answer whose alias or address is blocked is blocked too, unless the name itself was allowed.")
            Para("An allow rule here stops only this Mac’s filter. If your resolver blocks a name itself, its blocked answer still comes back; unblock it in the resolver’s own settings (for example the provider’s dashboard).")
            Para("**Rule groups** keep related rules together and switch them as one: on, off, on for a while, or during a **schedule** (weekly times, such as weekday evenings). A list can follow a schedule too, from its ⋯ menu. Schedules follow this Mac’s clock and time zone, including daylight-saving changes, and keep working while the app is closed; the DNS proxy switches them by itself.")
            Para("**Test** in Lists & rules shows what this Mac’s filter would do with a name, which rule decides and where that rule comes from (a list, your rules or a rule group); it does not ask your resolver. **Exceptions** (under **Test** too) let one domain past this Mac’s filter, send it to another encrypted resolver, or both, for a set time or until you remove them; an exception for a whole public suffix (such as `co.uk`) is refused. An exception ends on time across sleep, app restarts and clock changes. After the Mac itself restarts, its time left is read from the clock, but never from earlier than the latest time the DNS proxy had already seen, so a clock set back while the Mac was off can lengthen it by at most that much; if the saved end times cannot be read after the restart, exceptions made before it end at once. The end shown in the list is the one the DNS proxy enforces, and is marked as not confirmed until the DNS proxy has reported it. **Rebinding protection** (off by default, under **Options**) stops public names from resolving to addresses on your own network.")
            Para("**Settings → What applies now** reports each part on the running DNS proxy’s word. **Applied**: the extension confirmed exactly the routes and exceptions the app holds. Applied is about the configuration only: it does not say that a resolver answers. Each route (Settings → Domain routing) and each exception that uses another resolver says that on its own line, from the queries the DNS proxy has already sent through it: **reachable** (its latest encrypted exchange succeeded), **failing** (its latest exchanges failed; its names fail and nothing is sent elsewhere) or **not yet tested** (no query has used it since it was applied). Nothing is sent just to find out. Where a more specific route or exception, another entry for the same name, or a private network or VPN-declared domain decides some of an entry’s names, the row stays **Applied** and names them: that is the intended order, not a fault. **Waiting**: not confirmed yet, for example just after a change or a restart of the extension. **Limited** means a fault: a resolver that a route or exception uses is unavailable (missing from the configuration), so its names are refused, or the extension could not restore the saved routes as saved.")
            Para("With **Let networks switch off iCloud Private Relay** on (under **Options**, while filtering is on), `mask.icloud.com` and `mask-h2.icloud.com` are answered “name not found” before any route or exception; the rest of `icloud.com` follows your routes. What applies now does not list these two names.")
            Para("Local filtering works with any resolver and alongside a VPN. Apps or browsers that use their own encrypted DNS bypass every filter on the Mac, and so does Safari while iCloud Private Relay is on without a VPN; see **Options** in Lists & rules and **VPN, Private Relay and DNS engine** below.")
            Para("The **Server-side** resolvers on Providers filter on the provider’s servers instead and work with either engine.")
        case .profiles:
            Steps([
                "Open **Profiles** and press **New profile**.",
                "Enter a **Name**. To fill everything in at once, paste a DNS stamp (sdns://…).",
                "Choose the **Protocol** and enter the URL or hostname, plus the resolver’s **IP addresses** (required, so the resolver is reached without plain DNS).",
                "Press **Save**, then **Use** on the profile, then **Use** on Overview.",
            ])
            Para("DoQ, DoH3 and ODoH profiles run in the DNS proxy. Import and export profiles as a file with the buttons beside **New profile**. NextDNS needs your **Configuration ID**, entered in the Resolver panel on Overview.")
            Para("A DNS stamp can say that its resolver keeps no logs, does not filter, or validates DNSSEC. Those are the statements of whoever published the stamp; DNS Resolver cannot check them.")
        case .vpn:
            Para("With the **Native** engine, a VPN that supplies its own DNS takes over and Overview shows **VPN is overriding**. Switch to the **DNS proxy** engine: it carries every lookup to your resolver, encrypted, alongside the VPN.")
            Para("Internal domains that a VPN or office network announces to macOS (split DNS) are never sent to your public resolver. To resolve them, add a custom profile for the organisation’s encrypted resolver, then add the domain under **Settings → Domain routing** as a **Private network**. Without one, those names fail instead of leaking.")
            Para("A route covers a **domain and its subdomains**, the **exact name only**, or **subdomains only**; the most specific route decides, except that a private network’s names always stay private. A **Private network** route is answered only by a custom profile, and rebinding protection still checks its answers unless you turn on **Accept private addresses in answers** for that route (most internal networks need it; routes from build 66 and earlier keep it on). An **Internet domain** route sends a domain to another encrypted resolver, or, with **Main resolver (no route)**, keeps names inside a broader route on your main resolver. A route’s resolver is checked before it is used; if it later becomes unavailable, its names are refused, never sent elsewhere. Routes need the DNS proxy engine.")
            Para("Some VPN servers and modes (for example multi-hop, rotating addresses or stealth modes) slow down or drop DNS over TLS on port 853. If DoT does not connect, choose DoH, DoH3 or DoQ for the same provider. The app keeps the previous resolver when a new one does not answer, and never falls back to unencrypted DNS.")
        case .compatibility:
            Para("How well lookups are filtered with each combination, as tested on a Mac with a VPN that carries all traffic.")
            CompatibilityTable()
            Para("¹ A VPN that carries only some apps can leave Safari on Private Relay, which limits Safari filtering. ² Filtering comes from the resolver’s own servers, so it depends on the provider; whether Safari uses it with Private Relay on is not verified.")
            Bullets([
                "**Stronger ad and tracker blocking:** use the **DNS proxy**. Local filtering adds to what the resolver blocks.",
                "**Using a VPN:** use the **DNS proxy**. With the Native engine, a VPN that sets its own DNS takes over.",
                "**Better filtering in Safari:** consider turning off **iCloud Private Relay**, or **Hide IP address** in Safari’s Privacy settings. With Private Relay on and no VPN, Safari sends its lookups through Apple’s relay, around every DNS filter on the Mac.",
                "**Safari IP privacy:** keep Private Relay on, and expect weaker filtering in Safari. Other apps are still filtered.",
                "**Lightweight encrypted DNS:** use **Native**. No system extension, no local filtering; any blocking is done by the resolver.",
            ])
            Para("DNS Resolver never turns Private Relay or a VPN on or off for you. These results describe behaviour seen on one Mac; other VPNs, networks and macOS versions can differ.")
        case .verify:
            Steps([
                "**Overview**: **Active** with **Encrypted connection verified.** means the resolver answered over its encrypted protocol.",
                "The **Resolver** panel shows what is in use now. **Test latency** measures it, and **Copy details** copies the configuration.",
                "**Diagnostics → Run check** lists what is selected, saved, enabled, effective and reachable, each as a separate result.",
                "With Local filtering on, **Filtering** counts allowed and blocked lookups.",
            ])
            Para("**Degraded** means that, of at least 20 lookups in the last minute, one in five or more failed to reach the resolver, or half or more were refused or failed by the resolver itself. It clears by itself once fewer than one in ten fail (one in four for the resolver’s own refusals), for example within a minute after a VPN connects.")
            Para("**DNSSEC** is checked by your resolver, not on this Mac: DNS Resolver passes on the resolver’s result and does not validate signatures itself.")
            Para("With the **DNS proxy**, ordinary encrypted lookups are padded so their size says less about the name, and an app’s Client Subnet (part of its network address) and DNS cookie are removed before the lookup leaves the Mac. Your resolver still sees every name you look up and when; this does not make lookups anonymous or hide them from it.")
        case .restore:
            Steps([
                "Press **Restore system DNS** on Overview, or in the menu bar, or choose **System Default** on Providers.",
                "Confirm with **Restore system DNS**.",
            ])
            Para("This removes DNS Resolver’s configuration and stops the DNS proxy. Your Mac then uses the DNS from your network or VPN again, which may be unencrypted. Encrypted-only protection and local filtering stop until you press **Use** again.")
            Para("**Installing an earlier version** (build 66 or older): your routes and exceptions stay saved and apply again when you update. Until then, that version leaves some of them out:")
            Bullets([
                "**Routes:** private networks for a whole domain keep their resolver. Routes for internet domains, and private routes for one name only or only its subdomains, are not applied: their names go to your main resolver, or are refused when a VPN declares the domain private.",
                "**Rebinding protection** no longer checks answers from private networks, even where you turned it on.",
                "**Exceptions:** only exceptions that let a whole domain past your filters for a set time are kept (up to 32). Exceptions set to **Until removed**, for one name only or only its subdomains, or that use another resolver are not applied: those names are filtered again and go to your main resolver.",
            ])
        case .troubleshooting:
            Bullets([
                "**Approval needed** with the DNS proxy engine: press **Open System Settings**. Allow the extension in **General → Login Items & Extensions**, then press **Use** again.",
                "**Approval needed** with the Native engine: in **Network → Filters & Proxies**, set DNS Resolver’s **DNS Settings** to **Enabled**. If DNS Resolver’s **DNS Proxy** is on, macOS first asks you to set it to **Disabled**: macOS allows only one of the two. The DNS proxy keeps protecting DNS until you do. Between the two changes your Mac uses your network’s DNS, which may be unencrypted, so make the second change right away. The switch then finishes by itself.",
                "**Turned off**: DNS Resolver’s DNS configuration was switched off in System Settings. Press **Open System Settings** on Overview and turn it back on in **Network**.",
                "**Not switched · the previous resolver is still in use**: the new resolver didn’t answer in time, so nothing changed. Check that the network allows the port (TCP 853 for DoT, TCP 443 for DoH and ODoH, UDP 853 or 443 for DoQ and DoH3), or choose another protocol.",
                "**Certificate did not verify**: check that the hostname or URL matches the resolver exactly, and that the network isn’t intercepting encrypted connections.",
                "**Restart the DNS proxy** appears when its control channel stops answering. If it keeps appearing, restart the Mac.",
                "**The network changed and the resolver could not be verified on the new route**: the first lookup the resolver answers on the new network clears this. If it stays, the new network may block the resolver’s port (see above).",
                "**No IPv6 route** or **No IPv4 route**: the network has only the other address family and the resolver could not be reached over it. If the profile lists addresses of one family only, add the resolver’s other addresses, or choose a resolver that has them.",
                "**Recovery** on Overview: the resolver failed lookups in the last minute but has answered every lookup since. Those failures stay counted; the status is healthy again.",
                "**Observed on this network** in Diagnostics: the chosen resolver failed its last tries on this network while your fallback answered. Nothing is switched for you; the chosen resolver is still tried first.",
                "**Lists not downloaded** or a list shows an error: press **Update filter lists now** on Filtering, or check that list in **Lists & rules…**.",
                "**Still stuck**: **Diagnostics → Activity log → Copy sanitized log** gives a log without the names you looked up.",
            ])
        case .acknowledgements:
            Para("DNS Resolver © 2026 Reddy Apps. All rights reserved. Your use of it is covered by the licence that comes with the app.")
            Button("Show licence") { showBundled("LICENSE", nil) }
                .accessibilityIdentifier("help.acknowledgements.licence")
            Para("It is built with **SwiftNIO**, **SwiftNIO HTTP/2** and **SwiftNIO Transport Services** (Apache License 2.0), **Swift Atomics** and **Swift Collections** (Apache License 2.0 with the Runtime Library Exception), and **llhttp** (MIT), which SwiftNIO includes. Updates use **Sparkle** (MIT), with the bsdiff, sais-lite, Ed25519 and signature-verifier code it includes. Their licences and notices are in the third-party notices.")
            Button("Show third-party notices") { showBundled("THIRD_PARTY_NOTICES", "md") }
                .accessibilityIdentifier("help.acknowledgements.notices")
            Para("It includes a copy of the **Public Suffix List** (publicsuffix.org), retrieved on 16 December 2026 (upstream version 2026-12-13_18-26-49_UTC), which it uses to refuse exceptions that would cover a whole public suffix. The list is licensed under the Mozilla Public License 2.0; its source is available at publicsuffix.org/list/public_suffix_list.dat. The copy in DNS Resolver differs only in having its comment lines removed; that copy, uncompressed, is public_suffix_list.dat in the app’s Resources folder. The list is never downloaded or updated by the app; new copies arrive with app updates.")
            Button("Show Mozilla Public License 2.0") { showLicence() }
                .accessibilityIdentifier("help.acknowledgements.mpl")
        }
    }
}

/// Which features each engine offers. Derived from the same flags the app enforces.
private struct EngineTable: View {
    private let rows: [(String, String, String)] = [
        ("Protocols", "DoH, DoT", "DoH, DoT, DoQ, DoH3, ODoH"),
        ("Local filtering and statistics", "—", "Yes"),
        ("Works when a VPN sets its own DNS", "No (VPN is overriding)", "Yes"),
        ("Private domains", "—", "Yes"),
        ("System extension", "None", "One, approved once"),
    ]
    var body: some View {
        HelpTable(header: ["", "Native", "DNS proxy"], rows: rows.map { [$0.0, $0.1, $0.2] }) { r in
            "\(r[0]): Native, \(r[1] == "—" ? "no" : r[1]). DNS proxy, \(r[2])."
        }
    }
}

/// VPN, iCloud Private Relay and engine combinations, as guidance rather than measurements: no scores or counts.
private struct CompatibilityTable: View {
    private let rows: [[String]] = [
        ["Off", "Off", "DNS proxy", "Recommended"],
        ["On", "Off", "DNS proxy", "Recommended"],
        ["On", "On", "DNS proxy", "Strong filtering ¹"],
        ["Off", "On", "DNS proxy", "Limited in Safari"],
        ["Off", "Off", "Native", "Resolver’s own filtering"],
        ["On", "Off", "Native", "VPN may override DNS"],
        ["On", "On", "Native", "VPN may override DNS"],
        ["Off", "On", "Native", "Works with Private Relay ²"],
    ]
    var body: some View {
        HelpTable(header: ["VPN", "Private Relay", "Engine", "Filtering"], rows: rows) { r in
            "VPN \(r[0]), Private Relay \(r[1]), \(r[2]): \(r[3].replacingOccurrences(of: " ¹", with: "").replacingOccurrences(of: " ²", with: ""))."
        }
    }
}

/// The help screen's table style: a bold header row, a hairline, then rows read by VoiceOver as one sentence each.
private struct HelpTable: View {
    let header: [String]
    let rows: [[String]]
    let spoken: ([String]) -> String
    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
            GridRow { ForEach(Array(header.enumerated()), id: \.offset) { _, h in Text(h).font(.system(size: 12, weight: .semibold)) } }
            Divider().overlay(.white.opacity(0.12)).gridCellUnsizedAxes(.horizontal)
            ForEach(Array(rows.enumerated()), id: \.offset) { _, r in
                GridRow {
                    ForEach(Array(r.enumerated()), id: \.offset) { i, c in
                        Text(c).foregroundStyle(i == 0 && header.first == "" ? AnyShapeStyle(.white.opacity(0.6)) : AnyShapeStyle(.primary))
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(spoken(r))
            }
        }
        .font(.system(size: 12))
        .fixedSize(horizontal: false, vertical: true)
    }
}

private struct Para: View {
    let text: String
    init(_ t: String) { text = t }
    var body: some View {
        Text(LocalizedStringKey(text)).font(.system(size: 12)).foregroundStyle(.white.opacity(0.75)).fixedSize(horizontal: false, vertical: true)
    }
}

private struct Steps: View {
    let items: [String]
    init(_ items: [String]) { self.items = items }
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(items.enumerated()), id: \.offset) { i, s in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("\(i + 1).").font(.system(size: 12, weight: .semibold)).monospacedDigit().foregroundStyle(.white.opacity(0.5))
                    Text(LocalizedStringKey(s)).font(.system(size: 12)).foregroundStyle(.white.opacity(0.8)).fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
            }
        }
    }
}

private struct Bullets: View {
    let items: [String]
    init(_ items: [String]) { self.items = items }
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(items, id: \.self) { s in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("•").foregroundStyle(.white.opacity(0.5)).accessibilityHidden(true)
                    Text(LocalizedStringKey(s)).font(.system(size: 12)).foregroundStyle(.white.opacity(0.8)).fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
            }
        }
    }
}

/// A small contextual link that opens Help at one topic.
struct HelpLink: View {
    @Environment(AppModel.self) private var model
    let topic: HelpTopic
    var title = "How this works"
    var body: some View {
        Button { model.showHelp(topic) } label: { Label(title, systemImage: "questionmark.circle") }
            .buttonStyle(QuietButtonStyle())
            .accessibilityIdentifier("helpLink.\(topic.rawValue)")
    }
}

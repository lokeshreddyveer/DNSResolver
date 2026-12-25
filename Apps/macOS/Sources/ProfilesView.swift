import DNSCore
import DesignSystem
import SwiftUI
import UniformTypeIdentifiers

struct ProfilesView: View {
    @Environment(AppModel.self) private var model
    @State private var editing: DNSProfile?
    @State private var importing = false
    @State private var exporting = false
    @State private var message: String?
    @State private var deleting: DNSProfile?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("Custom profiles").font(.system(size: 28, weight: .semibold, design: .rounded))
                Spacer()
                IconButton("square.and.arrow.down", label: "Import profiles") { importing = true }
                IconButton("square.and.arrow.up", label: "Export profiles") { exporting = true }.disabled(model.customProfiles.isEmpty)
                Button("New profile") {
                    editing = DNSProfile(name: "", endpoint: .doh(""))
                }.buttonStyle(PrimaryButtonStyle()).accessibilityIdentifier("newProfile")
            }
            if let message { Text(message).font(.system(size: 12)).foregroundStyle(.white.opacity(0.7)) }
            if model.customProfiles.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "person.crop.rectangle.stack").font(.system(size: 36)).foregroundStyle(.white.opacity(0.4))
                    Text("No custom profiles yet").font(.system(size: 15, weight: .medium))
                    Text("Add your own encrypted resolver: DoH, DoT, DoQ, DoH3 or ODoH, with its IP addresses.").font(.system(size: 12)).foregroundStyle(.white.opacity(0.55))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 10) {
                        ForEach(model.customProfiles) { p in row(p) }
                    }
                }
                .scrollEdgeFade()
            }
        }
        .padding(.horizontal, 32).padding(.vertical, 16)
        .sheet(item: $editing) { p in ProfileEditor(profile: p) { editing = nil } }
        .sheet(item: $deleting) { p in
            DeleteProfileDialog(profile: p, routedDomains: model.routedDomains(using: p.id),
                                confirm: { model.deleteCustom(p.id); deleting = nil }, cancel: { deleting = nil })
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            do {
                let url = try result.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                let n = try model.importData(Data(contentsOf: url))
                message = "Imported \(n) profile\(n == 1 ? "" : "s")."
            } catch { message = error.localizedDescription }
        }
        .fileExporter(isPresented: $exporting, document: ProfilesDocument(data: (try? model.exportData()) ?? Data()),
                      contentType: .json, defaultFilename: "DNS Profiles") { r in
            if case .failure(let e) = r { message = e.localizedDescription } else { message = "Exported." }
        }
    }

    private func row(_ p: DNSProfile) -> some View {
        let applied = model.isApplied(profileID: p.id)
        let selected = model.selection.customProfileID == p.id
        return HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(p.name).font(.system(size: 15, weight: .semibold))
                    if applied {
                        Label("In use", systemImage: "checkmark.circle.fill")
                            .font(.system(size: 11, weight: .semibold)).foregroundStyle(Tone.good.color)
                            .padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Tone.good.color.opacity(0.14), in: Capsule())
                            .accessibilityIdentifier("inUse.\(p.id)")
                    }
                }
                Text("\(p.endpoint.transport.longName) · \(p.endpoint.dohURL ?? p.endpoint.dotHostname ?? p.endpoint.addresses.joined(separator: ", "))")
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(.white.opacity(0.55)).lineLimit(1)
                if let issue = p.policyIssue {
                    Label(issue, systemImage: "exclamationmark.triangle.fill").font(.system(size: 11)).foregroundStyle(Tone.warn.color)
                        .lineLimit(2).fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("policyIssue.\(p.id)")
                }
            }
            Spacer()
            // The applied profile has nothing to "use"; a selected-but-not-applied one goes to Overview to apply.
            if !applied {
                Button(selected ? "Selected" : "Use") { model.choose(custom: p); model.section = .overview }
                    .buttonStyle(QuietButtonStyle())
                    .disabled(p.policyIssue != nil)
                    .accessibilityIdentifier("use.\(p.id)")
            }
            IconButton("pencil", label: "Edit") { editing = p }
            IconButton("plus.square.on.square", label: "Duplicate") { model.duplicate(p) }
            Button(role: .destructive) { deleting = p } label: { Image(systemName: "trash") }
                .buttonStyle(QuietButtonStyle()).help("Delete profile").accessibilityLabel("Delete \(p.name)")
        }
        .glassCard(padding: Metrics.rowPadding)
        .overlay(RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous)
            .strokeBorder(applied ? Tone.good.color.opacity(0.7) : .clear, lineWidth: 1.5))
    }
}

struct ProfilesDocument: FileDocument {
    static let readableContentTypes: [UTType] = [.json]
    var data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }
    /// The export holds resolver addresses and profile identifiers: it is written readable by this account only.
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        let w = FileWrapper(regularFileWithContents: data)
        w.fileAttributes[FileAttributeKey.posixPermissions.rawValue] = Int(PrivateFiles.fileMode)
        return w
    }
}

struct ProfileEditor: View {
    @Environment(AppModel.self) private var model
    @State var profile: DNSProfile
    @State private var addresses = ""
    @State private var relayAddresses = ""
    @State private var stampText = ""
    @State private var stampNote: StampNote?
    @State private var error: String?
    let done: () -> Void

    struct StampNote: Equatable { var text: String; var ok: Bool }

    private func text(_ keyPath: WritableKeyPath<ResolverEndpoint, String?>) -> Binding<String> {
        Binding(get: { profile.endpoint[keyPath: keyPath] ?? "" }, set: { profile.endpoint[keyPath: keyPath] = $0.isEmpty ? nil : $0 })
    }

    private var portText: Binding<String> {
        Binding(get: { profile.endpoint.port.map(String.init) ?? "" }, set: { profile.endpoint.port = UInt16($0.trimmingCharacters(in: .whitespaces)) })
    }

    var body: some View {
        CinematicDialog(title: profile.name.isEmpty ? "New profile" : "Edit profile",
                        message: "Your own resolver, saved on this Mac.", symbol: "person.crop.rectangle.stack") {
            VStack(alignment: .leading, spacing: 12) {
                TextField("Name", text: $profile.name).accessibilityLabel("Profile name")
                TextField("Paste a DNS stamp (sdns://…) to fill this in", text: $stampText)
                    .accessibilityLabel("DNS stamp").accessibilityIdentifier("stampField").technicalTextInput()
                    .onChange(of: stampText) { _, v in importStamp(v) }
                if let n = stampNote {
                    Label(n.text, systemImage: n.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 11)).foregroundStyle((n.ok ? Tone.good : Tone.warn).color)
                        .fixedSize(horizontal: false, vertical: true).accessibilityIdentifier("stampNote")
                }
                Picker("Protocol", selection: $profile.endpoint.transport) {
                    SwiftUI.Section("Standard") { ForEach(DNSTransport.standardCases) { Text($0.longName).tag($0) } }
                    if model.advancedProtocolsAvailable {
                        SwiftUI.Section("Advanced (uses the DNS proxy)") { ForEach(DNSTransport.advancedCases) { Text($0.longName).tag($0) } }
                    }
                }.pickerStyle(.menu).labelsHidden().accessibilityLabel("Protocol").accessibilityIdentifier("profileProtocol")
                fields
                if profile.endpoint.needsProxy {
                    Text("\(profile.endpoint.transport.longName) runs in the DNS proxy. Using this profile turns the proxy on; macOS asks you to approve its system extension once.")
                        .font(.system(size: 11)).foregroundStyle(.white.opacity(0.55)).fixedSize(horizontal: false, vertical: true)
                }
            }
            .textFieldStyle(CinematicFieldStyle())
            if let error { Text(error).font(.system(size: 12)).foregroundStyle(Tone.bad.color).accessibilityIdentifier("profileError") }
            HStack(spacing: 10) {
                Spacer()
                Button("Cancel", action: done).buttonStyle(QuietButtonStyle()).keyboardShortcut(.cancelAction)
                Button("Save") { save() }.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).accessibilityIdentifier("saveProfile")
            }
        }
        .frame(width: 460)
        .onAppear {
            addresses = profile.endpoint.addresses.joined(separator: ", ")
            relayAddresses = (profile.endpoint.relayAddresses ?? []).joined(separator: ", ")
        }
    }

    @ViewBuilder private var fields: some View {
        switch profile.endpoint.transport {
        case .cleartext:
            Label(StrictPolicy.refusal(for: .cleartext) ?? "", systemImage: "exclamationmark.triangle.fill")
                .font(.system(size: 11)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true)
        case .https:
            TextField("https://resolver.example/dns-query", text: text(\.dohURL)).accessibilityLabel("DoH URL").technicalTextInput()
            TextField("Resolver IP addresses (required), comma separated", text: $addresses).accessibilityLabel("Resolver addresses").technicalTextInput()
        case .tls:
            TextField("resolver.example", text: text(\.dotHostname)).accessibilityLabel("TLS hostname").technicalTextInput()
            TextField("Resolver IP addresses (required), comma separated", text: $addresses).accessibilityLabel("Resolver addresses").technicalTextInput()
        case .doq:
            TextField("resolver.example", text: text(\.dotHostname)).accessibilityLabel("QUIC hostname").technicalTextInput()
            TextField("Resolver IP addresses (required)", text: $addresses).accessibilityLabel("Resolver addresses").technicalTextInput()
            TextField("Port (default 853)", text: portText).accessibilityLabel("Port").technicalTextInput()
        case .doh3:
            TextField("https://resolver.example/dns-query", text: text(\.dohURL)).accessibilityLabel("DoH3 URL").technicalTextInput()
            TextField("Resolver IP addresses (required)", text: $addresses).accessibilityLabel("Resolver addresses").technicalTextInput()
        case .dnscrypt:
            TextField("Provider name, e.g. 2.dnscrypt-cert.example.com", text: text(\.providerName)).accessibilityLabel("Provider name").technicalTextInput()
            TextField("Provider public key (64 hex characters)", text: text(\.publicKey)).accessibilityLabel("Provider public key").technicalTextInput()
            TextField("Resolver IP addresses (required)", text: $addresses).accessibilityLabel("Resolver addresses").technicalTextInput()
            TextField("Port (default 443)", text: portText).accessibilityLabel("Port").technicalTextInput()
            TextField("Optional anonymizing relay, ip:port", text: text(\.relay)).accessibilityLabel("Relay").technicalTextInput()
        case .odoh:
            TextField("Target, https://target.example/dns-query", text: text(\.dohURL)).accessibilityLabel("Target URL").technicalTextInput()
            TextField("Target IP addresses (required)", text: $addresses).accessibilityLabel("Target addresses").technicalTextInput()
            TextField("Relay, https://relay.example/proxy", text: text(\.relay)).accessibilityLabel("Relay URL").technicalTextInput()
            TextField("Relay IP addresses (required)", text: $relayAddresses).accessibilityLabel("Relay addresses").technicalTextInput()
        }
    }

    /// Fills the form from a pasted stamp. Nothing is saved until the profile is saved.
    private func importStamp(_ raw: String) {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { stampNote = nil; return }
        do {
            let st = try DNSStamp.parse(t)
            guard let e = st.endpoint() else {
                stampNote = .init(text: "This stamp describes a relay or a target, not a resolver. Use it as a relay in Settings → Protocols or in the relay field.", ok: false)
                return
            }
            if e.transport.needsProxy && !model.advancedProtocolsAvailable {
                stampNote = .init(text: "\(e.transport.longName) needs the DNS proxy, which isn’t available in this build.", ok: false); return
            }
            profile.endpoint = e
            addresses = e.addresses.joined(separator: ", ")
            relayAddresses = ""
            if profile.name.trimmingCharacters(in: .whitespaces).isEmpty { profile.name = e.dotHostname ?? e.providerName ?? URL(string: e.dohURL ?? "")?.host ?? "Imported resolver" }
            let host = e.dotHostname ?? e.providerName ?? URL(string: e.dohURL ?? "")?.host ?? e.addresses.first ?? ""
            let flags = [st.properties.contains(.noLogs) ? "no logs" : nil, st.properties.contains(.noFilter) ? "no filtering" : nil, st.properties.contains(.dnssec) ? "DNSSEC" : nil].compactMap { $0 }
            // Phase 5 Batch D: these are the stamp publisher's statements about the resolver, not facts this app has checked.
            let claims = flags.isEmpty ? "" : " The stamp states: " + flags.joined(separator: ", ") + "."
            stampNote = .init(text: "\(e.transport.longName) · \(host).\(claims) Review the fields, then Save.", ok: true)
        } catch {
            stampNote = .init(text: error.localizedDescription, ok: false)
        }
    }

    private func save() {
        profile.endpoint.addresses = addresses.split(whereSeparator: { ", \n".contains($0) }).map(String.init)
        if profile.endpoint.transport == .odoh {
            profile.endpoint.relayAddresses = relayAddresses.split(whereSeparator: { ", \n".contains($0) }).map(String.init)
        } else { profile.endpoint.relayAddresses = nil }
        do { try model.saveCustom(profile); done() } catch { self.error = error.localizedDescription }
    }
}

/// Confirmation shown before a saved profile is deleted.
struct DeleteProfileDialog: View {
    let profile: DNSProfile
    /// Private domains answered by this profile: refused once it is deleted (never sent to another resolver).
    var routedDomains: [String] = []
    let confirm: () -> Void
    let cancel: () -> Void

    private var message: String {
        let base = "This removes the profile from this Mac. It can’t be undone."
        guard !routedDomains.isEmpty else { return base }
        let shown = routedDomains.prefix(3).joined(separator: ", ") + (routedDomains.count > 3 ? " and \(routedDomains.count - 3) more" : "")
        return base + " It answers \(shown): \(routedDomains.count == 1 ? "that domain is" : "those domains are") refused from then on, never sent to another resolver, until you choose a resolver for \(routedDomains.count == 1 ? "it" : "them") in Settings."
    }

    var body: some View {
        CinematicDialog(title: "Delete “\(profile.name)”?", message: message,
                        symbol: "trash", tone: .bad) {
            HStack(spacing: 10) {
                Spacer()
                Button("Cancel", action: cancel).buttonStyle(QuietButtonStyle()).keyboardShortcut(.cancelAction)
                Button("Delete", action: confirm).buttonStyle(PrimaryButtonStyle(tone: .bad)).keyboardShortcut(.defaultAction)
                    .accessibilityIdentifier("confirmDelete")
            }
        }
        .frame(width: 420)
    }
}

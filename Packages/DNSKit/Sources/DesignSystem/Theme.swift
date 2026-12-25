import DNSCore
import SwiftUI
#if canImport(AppKit)
import AppKit
#endif

public enum Tone: Sendable {
    case neutral, good, warn, bad, busy

    public var color: Color {
        switch self {
        case .neutral: Color(red: 0.45, green: 0.62, blue: 1.0)
        case .good: Color(red: 0.18, green: 0.89, blue: 0.65)
        case .warn: Color(red: 1.0, green: 0.72, blue: 0.27)
        case .bad: Color(red: 1.0, green: 0.38, blue: 0.42)
        case .busy: Color(red: 0.66, green: 0.55, blue: 1.0)
        }
    }
}

public struct StatusPresentation: Sendable, Equatable {
    public let title: String
    public let detail: String
    public let symbol: String
    public let tone: Tone

    public init(title: String, detail: String, symbol: String, tone: Tone) {
        self.title = title; self.detail = detail; self.symbol = symbol; self.tone = tone
    }

    public init(_ state: DNSState) {
        switch state {
        case .systemDefault:
            title = "System DNS"; detail = "Using the DNS your network provides."
            symbol = "network"; tone = .neutral
        case .applying:
            title = "Applying"; detail = "Updating the system configuration."
            symbol = "arrow.triangle.2.circlepath"; tone = .busy
        case .awaitingApproval:
            title = "Approval needed"; detail = "Enable this DNS configuration in System Settings to finish."
            symbol = "hand.tap"; tone = .warn
        case .configuredUnverified:
            title = "Configured"; detail = "Saved and enabled. Run a check to confirm."
            symbol = "checkmark.circle"; tone = .good
        case .activeVerified:
            title = "Active"; detail = "macOS reports this resolver as in use."
            symbol = "checkmark.shield.fill"; tone = .good
        case .inactive:
            title = "Turned off"; detail = "The configuration is saved but disabled in System Settings."
            symbol = "pause.circle"; tone = .warn
        case .degraded(_, let reason):
            title = "Degraded"; detail = reason
            symbol = "exclamationmark.triangle"; tone = .warn
        case .overriddenByVPN(_, let interface, let servers):
            title = "VPN is overriding"
            detail = "A VPN (\(interface)) is answering DNS with its own servers (\(servers.prefix(2).joined(separator: ", "))). This resolver is saved, but not used while the VPN is connected."
            symbol = "network.badge.shield.half.filled"; tone = .warn
        case .conflicting(let reason):
            title = "Conflict"; detail = reason
            symbol = "arrow.triangle.branch"; tone = .bad
        case .protectedByProxy(let name):
            title = "Active"; detail = "\(name) is answering DNS through the DNS proxy."
            symbol = "checkmark.shield.fill"; tone = .good
        case .restoring:
            title = "Restoring"; detail = "Returning to system DNS."
            symbol = "arrow.uturn.backward.circle"; tone = .busy
        case .failed(let reason):
            title = "Something went wrong"; detail = reason
            symbol = "xmark.octagon"; tone = .bad
        }
    }
}

/// Static, layered backdrop: no timers, no continuous animation.
public struct CinematicBackdrop: View {
    public var tone: Tone
    public init(tone: Tone) { self.tone = tone }

    public var body: some View {
        ZStack {
            Color(red: 0.027, green: 0.035, blue: 0.063)
            RadialGradient(colors: [tone.color.opacity(0.30), .clear], center: .init(x: 0.18, y: 0.0), startRadius: 10, endRadius: 520)
            RadialGradient(colors: [Color(red: 0.36, green: 0.22, blue: 0.95).opacity(0.28), .clear], center: .init(x: 0.95, y: 1.0), startRadius: 10, endRadius: 560)
            LinearGradient(colors: [.clear, .black.opacity(0.35)], startPoint: .top, endPoint: .bottom)
        }
        .animation(.easeInOut(duration: 0.8), value: tone)
        .ignoresSafeArea()
    }
}

extension Tone: Equatable {}

/// Shared measurements so every card, row, button and field lines up.
public enum Metrics {
    public static let cardRadius: CGFloat = 20
    public static let cardPadding: CGFloat = 18
    public static let rowPadding: CGFloat = 14
    public static let fieldRadius: CGFloat = 10
    public static let buttonHeight: CGFloat = 34
}

public extension Color {
    /// Tint for native controls (segmented pickers, switches): deep enough for white labels to stay readable.
    static let controlTint = Color(red: 0.34, green: 0.40, blue: 0.92)
}

public struct GlassCard: ViewModifier {
    public var padding: CGFloat
    public func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Metrics.cardRadius, style: .continuous)
        content
            .padding(padding)
            .background(.ultraThinMaterial.opacity(0.55), in: shape)
            .background(Color.white.opacity(0.03), in: shape)
            .overlay { GradientEdge(shape, gradient: Gradient(colors: [.white.opacity(0.22), .white.opacity(0.04)]), startPoint: .topLeading, endPoint: .bottomTrailing, lineWidth: 0.8) }
    }
}

/// A hairline edge lit by a gradient. Phase 7 Batch 7E: the gradient is masked by a plain stroke instead of being the stroke's own
/// style. Stroking a shape with a gradient made SwiftUI paint the whole shape into a bitmap of its own (3–11 MB for each card, about
/// 40 MB on Settings, even with the window hidden); a plain stroke as the mask stays vector work for the render server. Same colours,
/// same geometry. Decorative: it takes no clicks and is not read by VoiceOver.
public struct GradientEdge<S: InsettableShape>: View {
    let shape: S, gradient: Gradient, startPoint: UnitPoint, endPoint: UnitPoint, lineWidth: CGFloat
    public init(_ shape: S, gradient: Gradient, startPoint: UnitPoint, endPoint: UnitPoint, lineWidth: CGFloat) {
        self.shape = shape; self.gradient = gradient; self.startPoint = startPoint; self.endPoint = endPoint; self.lineWidth = lineWidth
    }
    public var body: some View {
        LinearGradient(gradient: gradient, startPoint: startPoint, endPoint: endPoint)
            .mask(shape.strokeBorder(Color.white, lineWidth: lineWidth))
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

public extension View {
    func glassCard(padding: CGFloat = Metrics.cardPadding) -> some View { modifier(GlassCard(padding: padding)) }
}

/// A settings row as macOS lays it out: the label on the leading side, the switch at the trailing edge. The label stays the switch's
/// own label, so VoiceOver and identifiers are unchanged.
public struct TrailingSwitchStyle: ToggleStyle {
    public init() {}
    public func makeBody(configuration: Configuration) -> some View {
        Toggle(isOn: configuration.$isOn) { configuration.label.frame(maxWidth: .infinity, alignment: .leading) }
            .toggleStyle(.switch)
    }
}

public struct StatusOrb: View {
    public let presentation: StatusPresentation
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(_ presentation: StatusPresentation) { self.presentation = presentation }

    public var body: some View {
        let c = presentation.tone.color
        ZStack {
            Circle().fill(RadialGradient(colors: [c.opacity(0.45), c.opacity(0.0)], center: .center, startRadius: 4, endRadius: 90))
                .frame(width: 180, height: 180)
            Circle().strokeBorder(LinearGradient(colors: [c.opacity(0.9), c.opacity(0.15)], startPoint: .top, endPoint: .bottom), lineWidth: 1.5)
                .frame(width: 112, height: 112)
            Circle().fill(.black.opacity(0.35)).frame(width: 104, height: 104)
            Image(systemName: presentation.symbol)
                .font(.system(size: 40, weight: .semibold))
                .foregroundStyle(c)
                .symbolRenderingMode(.hierarchical)
                .contentTransition(reduceMotion ? .identity : .symbolEffect(.replace))
        }
        .animation(reduceMotion ? nil : .smooth(duration: 0.6), value: presentation.symbol)
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isImage)
        .accessibilityLabel("DNS status: \(presentation.title)")
    }
}

public struct PrimaryButtonStyle: ButtonStyle {
    public var tone: Tone
    @Environment(\.isEnabled) private var enabled
    public init(tone: Tone = .neutral) { self.tone = tone }
    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(.black.opacity(0.85))
            .padding(.horizontal, 20).frame(minHeight: Metrics.buttonHeight)
            .background(tone.color.opacity(enabled ? 1 : 0.35), in: Capsule())
            .shadow(color: tone.color.opacity(enabled ? 0.4 : 0), radius: configuration.isPressed ? 4 : 14)
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
    }
}

public struct QuietButtonStyle: ButtonStyle {
    public init() {}
    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .medium))
            .padding(.horizontal, 16).frame(minHeight: Metrics.buttonHeight)
            .background(.white.opacity(configuration.isPressed ? 0.16 : 0.08), in: Capsule())
            .overlay(Capsule().strokeBorder(.white.opacity(0.12), lineWidth: 0.6))
    }
}

// MARK: Dialogs

/// Dark glass text field that matches the cards.
public struct CinematicFieldStyle: TextFieldStyle {
    public init() {}
    public func _body(configuration: TextField<Self._Label>) -> some View {
        configuration
            .textFieldStyle(.plain)
            .font(.system(size: 13))
            .padding(.horizontal, 12).padding(.vertical, 9)
            .background(.white.opacity(0.07), in: RoundedRectangle(cornerRadius: Metrics.fieldRadius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Metrics.fieldRadius, style: .continuous).strokeBorder(.white.opacity(0.14), lineWidth: 1))
    }
}

/// Sheet and dialog container with the same backdrop, glass and typography as the main window.
public struct CinematicDialog<Content: View>: View {
    private let title: String
    private let message: String?
    private let symbol: String
    private let tone: Tone
    private let content: Content

    public init(title: String, message: String? = nil, symbol: String, tone: Tone = .neutral, @ViewBuilder content: () -> Content) {
        self.title = title; self.message = message; self.symbol = symbol; self.tone = tone; self.content = content()
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: symbol).font(.system(size: 18, weight: .semibold)).foregroundStyle(tone.color)
                    .frame(width: 38, height: 38)
                    .background(tone.color.opacity(0.16), in: Circle())
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.system(size: 20, weight: .semibold, design: .rounded))
                    if let message { Text(message).font(.system(size: 12)).foregroundStyle(.white.opacity(0.6)) }
                }
            }
            content
        }
        .padding(24)
        .background { CinematicBackdrop(tone: tone) }
        .tint(Color.controlTint)
        .preferredColorScheme(.dark)
    }
}

/// Row button for menus and lists: no chrome until hovered, then the same glass as the quiet button.
public struct RowButtonStyle: ButtonStyle {
    @State private var hovering = false
    @Environment(\.isEnabled) private var enabled
    public init() {}
    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, 10).padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.white.opacity(configuration.isPressed ? 0.16 : (hovering ? 0.09 : 0)), in: RoundedRectangle(cornerRadius: Metrics.fieldRadius, style: .continuous))
            .opacity(enabled ? 1 : 0.4)
            .contentShape(Rectangle())
            .onHover { hovering = $0 }
    }
}

/// Pill used for selectable chips (benchmark picker, filters).
public struct PillToggleStyle: ButtonStyle {
    public var on: Bool
    public init(on: Bool) { self.on = on }
    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .lineLimit(1).fixedSize()
            .padding(.horizontal, 12).padding(.vertical, 6)
            .background(on ? Tone.good.color.opacity(0.28) : .white.opacity(configuration.isPressed ? 0.16 : 0.08), in: Capsule())
            .overlay(Capsule().strokeBorder(on ? Tone.good.color.opacity(0.6) : .white.opacity(0.12), lineWidth: 0.6))
    }
}

public extension View {
    /// Softens the hard edge where scrolled content meets the header.
    func scrollEdgeFade(_ height: CGFloat = 16) -> some View {
        mask(VStack(spacing: 0) {
            LinearGradient(colors: [.clear, .black], startPoint: .top, endPoint: .bottom).frame(height: height)
            Rectangle().fill(.black)
        })
    }
}


// MARK: Reusable components (the design system: use these instead of ad-hoc buttons and rows)

/// Compact symbol button with a native hover tooltip. For secondary, unambiguous actions only; primary, destructive and
/// ambiguous actions keep a text label.
public struct IconButton: View {
    public let symbol: String, label: String
    public var tone: Tone? = nil
    public let action: () -> Void
    @State private var hovering = false
    @Environment(\.isEnabled) private var enabled
    public init(_ symbol: String, label: String, tone: Tone? = nil, action: @escaping () -> Void) {
        self.symbol = symbol; self.label = label; self.tone = tone; self.action = action
    }
    public var body: some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(tone?.color ?? .white.opacity(hovering ? 0.95 : 0.75))
                .frame(width: 30, height: 30)
                .background(.white.opacity(hovering ? 0.14 : 0.07), in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(0.12), lineWidth: 0.6))
                .opacity(enabled ? 1 : 0.4)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(label)
        .accessibilityLabel(label)
    }
}

/// Copies text and shows a brief checkmark so the action is visibly confirmed.
public struct CopyButton: View {
    public let label: String
    public let text: () -> String
    private let preparing: (@MainActor () -> @Sendable () -> String)?
    @State private var done = false
    @State private var making = false
    public init(_ label: String = "Copy", text: @escaping () -> String) { self.label = label; self.text = text; preparing = nil }
    /// For text that takes a while to make: `preparing` runs on the press and returns the work, which runs off the main thread; the
    /// result is copied when it is ready. A press while it is being made does nothing.
    public init(_ label: String = "Copy", preparing: @escaping @MainActor () -> @Sendable () -> String) {
        self.label = label; text = { "" }; self.preparing = preparing
    }
    public var body: some View {
        IconButton(done ? "checkmark" : "doc.on.doc", label: done ? "Copied" : label, tone: done ? .good : nil) {
            guard let preparing else { copy(text()); return }
            guard !making else { return }
            making = true
            let work = preparing()
            Task {
                let made = await Task.detached(priority: .userInitiated) { work() }.value
                making = false
                copy(made)
            }
        }
        .accessibilityLabel(label)
    }
    private func copy(_ s: String) {
        #if canImport(AppKit)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
        #endif
        done = true
        Task { try? await Task.sleep(for: .seconds(1.4)); done = false }
    }
}

/// One labelled fact: a quiet key column and a wrapping value (monospaced only for technical values).
public struct DetailRow: View {
    public let key: String, value: String, mono: Bool
    public init(_ key: String, _ value: String, mono: Bool = false) { self.key = key; self.value = value; self.mono = mono }
    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            // Labels wrap instead of truncating ("Selected, not applied", "Resolver filters"); the full label is always readable.
            Text(key).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5))
                .fixedSize(horizontal: false, vertical: true).frame(width: 96, alignment: .leading)
            Text(value).font(.system(size: 12, design: mono ? .monospaced : .default))
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}

/// Section header with trailing actions, used by every card so headings never truncate.
public struct CardHeader<Trailing: View>: View {
    public let title: String
    private let trailing: Trailing
    public init(_ title: String, @ViewBuilder trailing: () -> Trailing) { self.title = title; self.trailing = trailing() }
    public var body: some View {
        HStack(spacing: 8) {
            Text(title.uppercased()).font(.system(size: 11, weight: .semibold)).tracking(1.2)
                .foregroundStyle(.white.opacity(0.45)).lineLimit(1).fixedSize()
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            trailing
        }
    }
}

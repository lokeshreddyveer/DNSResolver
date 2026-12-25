import AppKit
import SwiftUI
import Testing

/// Phase 7 Batch 7E: a card's gradient edge must not make SwiftUI paint the whole card into a bitmap of its own. With the gradient as
/// the stroke's style, every card on Settings and Diagnostics held a full-size layer bitmap (3–11 MB each at 2x, about 40 MB on
/// Settings, even with the window hidden). The fix draws the same gradient masked by a plain stroke (`GradientEdge` in DesignSystem).
/// The first test draws both ways in an off-screen window and looks at the layers SwiftUI made: a layer that holds bitmap contents is
/// memory the size of that layer. The second keeps the app's cards and the Resolver panel on the masked way.
@Suite(.serialized) @MainActor struct Phase7RenderingTests {
    /// Points² of layers holding bitmap contents, for layers of at least `minimum` points² (smaller ones are glyphs and icons).
    static func bitmapArea(_ layer: CALayer, minimum: CGFloat = 20_000) -> CGFloat {
        let own = layer.contents != nil && layer.bounds.width * layer.bounds.height >= minimum ? layer.bounds.width * layer.bounds.height : 0
        return (layer.sublayers ?? []).reduce(own) { $0 + bitmapArea($1, minimum: minimum) }
    }

    /// The bitmap area SwiftUI made for `content` drawn in an off-screen window (800 × 420 points).
    static func bitmapAreaWhenDrawn<V: View>(_ content: V) -> CGFloat {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: -4000, y: -4000, width: 800, height: 420), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: content.frame(width: 800, height: 420))
        window.orderFrontRegardless()
        for _ in 0..<6 {
            window.contentView?.layoutSubtreeIfNeeded()
            window.displayIfNeeded()
            CATransaction.flush()
            RunLoop.current.run(until: Date().addingTimeInterval(0.05))
        }
        let area = window.contentView?.layer.map { bitmapArea($0) } ?? -1
        window.orderOut(nil)
        window.contentView = nil
        return area
    }

    static func card(_ edge: some View) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Card").font(.system(size: 15, weight: .semibold))
            Text("A note that wraps across the card, as the settings notes do.").font(.system(size: 12))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .padding(18)
        .overlay { edge }
        .padding(20)
        .background(Color(red: 0.027, green: 0.035, blue: 0.063))
        .preferredColorScheme(.dark)
    }

    @Test func aGradientMaskedByAPlainStrokeIsNotPaintedIntoABitmap() {
        let shape = RoundedRectangle(cornerRadius: 20, style: .continuous)
        let gradient = LinearGradient(colors: [.white.opacity(0.22), .white.opacity(0.04)], startPoint: .topLeading, endPoint: .bottomTrailing)
        let stroked = Self.bitmapAreaWhenDrawn(Self.card(shape.strokeBorder(gradient, lineWidth: 0.8)))
        let masked = Self.bitmapAreaWhenDrawn(Self.card(gradient.mask(shape.strokeBorder(Color.white, lineWidth: 0.8)).allowsHitTesting(false)))
        // The card is 760 × 380 points (4.6 MB at 2x): the old way must be seen as a bitmap, or this measure proves nothing.
        #expect(stroked >= 760 * 380, "the gradient stroke must show as a card-sized bitmap (saw \(stroked) points²)")
        #expect(masked < stroked / 8, "masked edge: \(masked) points² of bitmap against \(stroked) for the stroked one")
    }

    @Test func cardsAndTheResolverPanelUseTheMaskedEdge() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../..").standardized
        func read(_ path: String) throws -> String { try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8) }
        let theme = try read("Packages/DNSKit/Sources/DesignSystem/Theme.swift")
        let card = String(theme[try #require(theme.range(of: "public struct GlassCard"))
            .lowerBound...].prefix(700))
        #expect(card.contains("GradientEdge("))
        #expect(!card.contains("strokeBorder(LinearGradient"))
        // Decorative, as the stroked edge was: a click reaches the card's content and VoiceOver does not stop on it.
        let edge = String(theme[try #require(theme.range(of: "public struct GradientEdge")).lowerBound...].prefix(900))
        #expect(edge.contains(".mask(shape.strokeBorder(Color.white"))
        #expect(edge.contains(".allowsHitTesting(false)"))
        #expect(edge.contains(".accessibilityHidden(true)"))
        let panel = try read("Apps/macOS/Sources/ResolverInspector.swift")
        let surface = String(panel[try #require(panel.range(of: "private struct InspectorSurface")).lowerBound...].prefix(1600))
        #expect(surface.contains("GradientEdge("))
        #expect(!surface.contains("strokeBorder(LinearGradient"))
    }
}

import AppKit
import SwiftUI

/// Resizable window with 760×540 as the minimum and default size.
struct WindowConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { ConfiguringView() }
    func updateNSView(_ nsView: NSView, context: Context) {}

    final class ConfiguringView: NSView {
        /// A restored frame can land on a display that is gone or below its edge. Re-centre when less
        /// than 60% of the window is visible on any screen.
        static func ensureOnScreen(_ w: NSWindow) {
            let f = w.frame
            let visible = NSScreen.screens.map { s -> CGFloat in
                let i = s.visibleFrame.intersection(f)
                return i.isNull ? 0 : i.width * i.height
            }.max() ?? 0
            if visible < f.width * f.height * 0.6 { w.center() }
        }

        #if DEBUG
        /// Centres the window on the menu-bar display (`NSScreen.screens[0]`).
        static func placeOnPrimaryScreen(_ w: NSWindow) {
            guard let s = NSScreen.screens.first else { return }
            let v = s.visibleFrame, f = w.frame
            w.setFrameOrigin(NSPoint(x: (v.midX - f.width / 2).rounded(), y: (v.midY - f.height / 2).rounded()))
        }

        /// Places the window once more the first time it becomes key, then stops observing.
        @MainActor final class PrimaryScreenPlacement {
            private weak var window: NSWindow?
            private var token: NSObjectProtocol?
            init(window: NSWindow) {
                self.window = window
                token = NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window,
                                                               queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.fire() }
                }
            }
            private func fire() {
                if let w = window { ConfiguringView.placeOnPrimaryScreen(w) }
                if let t = token { NotificationCenter.default.removeObserver(t); token = nil }
            }
        }
        private var placement: PrimaryScreenPlacement?
        #endif

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard let w = window else { return }
            w.setAccessibilityLabel("DNS Resolver")
            w.contentView?.setAccessibilityLabel("DNS Resolver")
            w.styleMask.insert(.resizable)
            w.contentMinSize = NSSize(width: 760, height: 540)
            w.setContentSize(NSSize(width: 760, height: 540))     // default size; the content's own ideal size can be larger
            #if DEBUG
            // Test hook: DNSRESOLVER_WINDOW=WxH sets the content size so screens can be inspected at several sizes.
            if let v = ProcessInfo.processInfo.environment["DNSRESOLVER_WINDOW"] {
                let p = v.split(separator: "x").compactMap { Double($0) }
                if p.count == 2 { w.setContentSize(NSSize(width: p[0], height: p[1])) }
            }
            // Test hook: DNSRESOLVER_WINDOW_SCREEN=primary centres the window on the menu-bar display.
            // New windows otherwise open on whichever display is active, and XCTest window
            // screenshots there fail with "Image creation failed".
            // SwiftUI places the window after this call, so the placement is applied again once it is
            // shown and the first time it becomes key.
            if ProcessInfo.processInfo.environment["DNSRESOLVER_WINDOW_SCREEN"] == "primary" {
                Self.placeOnPrimaryScreen(w)
                DispatchQueue.main.async { Self.placeOnPrimaryScreen(w) }
                placement = PrimaryScreenPlacement(window: w)
                return
            }
            #endif
            Self.ensureOnScreen(w)
        }
    }
}

import AppKit
import SwiftUI

/// Resizable window: 760×540 at least; opens at 960×680 (less on a small display) until the owner resizes it, and then at the size
/// they chose, kept across relaunches.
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

        /// Where the size the owner chose is kept (content points, [width, height]). In the simulated store for UI tests and
        /// unsigned builds, like every other setting.
        static let savedSizeKey = "windowContentSize"
        static func savedSize() -> CGSize? {
            guard let a = appDefaults.array(forKey: savedSizeKey) as? [Double], a.count == 2 else { return nil }
            return CGSize(width: a[0], height: a[1])
        }
        /// False while a test hook sets the size: a test's size is never saved.
        static var remembersSize: Bool {
            #if DEBUG
            if ProcessInfo.processInfo.environment["DNSRESOLVER_WINDOW"] != nil { return false }
            #endif
            return true
        }
        private var sizeObservers: [NSObjectProtocol] = []
        /// The size this view gave the window at launch: kept only if the owner changed it.
        private var launchSize: CGSize?
        /// Saved when the owner finishes a drag, and when the window closes or the app quits (that covers Zoom, tiling and Window ›
        /// Move & Resize, which resize without a live resize). Never on every frame, never in full screen, and never the launch size
        /// itself, so a size fitted to a small display is not carried to a larger one.
        private func rememberResizes(of w: NSWindow) {
            sizeObservers.forEach { NotificationCenter.default.removeObserver($0) }
            let save: @MainActor (NSWindow?, Bool) -> Void = { [weak self] w, always in
                guard let w, !w.styleMask.contains(.fullScreen) else { return }
                let s = w.contentRect(forFrameRect: w.frame).size
                guard always || s != self?.launchSize else { return }
                appDefaults.set([Double(s.width), Double(s.height)], forKey: ConfiguringView.savedSizeKey)
            }
            let center = NotificationCenter.default
            sizeObservers = [
                center.addObserver(forName: NSWindow.didEndLiveResizeNotification, object: w, queue: .main) { [weak w] _ in
                    MainActor.assumeIsolated { save(w, true) }
                },
                center.addObserver(forName: NSWindow.willCloseNotification, object: w, queue: .main) { [weak w] _ in
                    MainActor.assumeIsolated { save(w, false) }
                },
                center.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak w] _ in
                    MainActor.assumeIsolated { save(w, false) }
                },
            ]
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
            w.contentMinSize = RootView.minimumWindowSize
            // The size the owner last chose, or the opening size, within the display the window is on (a small display gets a
            // smaller window, never below the minimum).
            let visible = (w.screen ?? NSScreen.main)?.visibleFrame
            let size = RootView.restoredSize(Self.remembersSize ? Self.savedSize() : nil,
                                             fitting: visible.map { w.contentRect(forFrameRect: $0).size }, visible: visible?.size)
            if w.contentRect(forFrameRect: w.frame).size != size { w.setContentSize(size); w.center() }
            launchSize = size
            if Self.remembersSize { rememberResizes(of: w) }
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

/// Phase 6 Batch B: whether the window holding this view is on screen, from AppKit's occlusion state: false while it is closed,
/// minimised, hidden with the app, on another Space or fully covered. Updated by AppKit's notification, never polled, so a screen can
/// refresh only while someone can see it.
struct WindowVisibilityReader: NSViewRepresentable {
    @Binding var visible: Bool
    func makeNSView(context: Context) -> Probe { Probe(report: report) }
    func updateNSView(_ nsView: Probe, context: Context) { nsView.report = report }
    private func report(_ v: Bool) { if visible != v { visible = v } }

    final class Probe: NSView {
        var report: (Bool) -> Void
        private var token: NSObjectProtocol?
        init(report: @escaping (Bool) -> Void) { self.report = report; super.init(frame: .zero) }
        required init?(coder: NSCoder) { fatalError("not used") }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let token { NotificationCenter.default.removeObserver(token); self.token = nil }
            guard let w = window else { publish(false); return }
            publish(w.occlusionState.contains(.visible))
            token = NotificationCenter.default.addObserver(forName: NSWindow.didChangeOcclusionStateNotification, object: w, queue: .main) { [weak self, weak w] _ in
                MainActor.assumeIsolated { if let w { self?.publish(w.occlusionState.contains(.visible)) } }
            }
        }
        /// After the current view update: state is never changed while SwiftUI is laying out.
        private func publish(_ v: Bool) { Task { @MainActor [weak self] in self?.report(v) } }
    }
}

import AppKit
import SwiftUI

extension View {
    /// Marks a text field or text editor that takes technical text (a domain name, rule, address, URL, port, key, ID or a
    /// literal log search). While it is edited, macOS text replacement, spelling correction and smart substitutions are off.
    /// Every other field keeps the user's system settings. See `TechnicalTextInput`.
    func technicalTextInput() -> some View {
        background(TechnicalTextInput.Marker().accessibilityHidden(true))
    }
}

/// B59-01: macOS text replacement and auto-correction changed technical text silently. With a system text replacement for
/// "ok", the rule tester tested "okay.allow.example" when "ok.allow.example" was typed. SwiftUI's `autocorrectionDisabled()`
/// does not cover text replacement on macOS. These are per-instance `NSTextView` settings, so they are set on the text view
/// that does the editing (a text field's field editor, or a text editor's own view) when it begins editing, before a typed
/// word can be replaced.
///
/// Only fields marked with `technicalTextInput()` are changed. A window's text fields share one field editor, so when an
/// unmarked field (such as a profile name) is edited after a marked one, the editor gets back the settings it had before
/// this type first changed it.
///
/// A marked field is found by position: the marker is the field's background, so it covers the field. The field being
/// edited is the field editor's delegate (the `NSTextField`), or for a text editor its scroll view.
@MainActor enum TechnicalTextInput {
    private static var observer: NSObjectProtocol?
    private static let markers = NSHashTable<NSView>.weakObjects()
    /// The settings each text view had before it was first changed here, to give back to unmarked fields.
    private static let originals = NSMapTable<NSTextView, Settings>.weakToStrongObjects()

    static func install() {
        guard observer == nil else { return }
        observer = NotificationCenter.default.addObserver(forName: NSText.didBeginEditingNotification, object: nil, queue: .main) { note in
            nonisolated(unsafe) let view = note.object as? NSTextView
            MainActor.assumeIsolated { if let view { beganEditing(view) } }
        }
    }

    private static func beganEditing(_ v: NSTextView) {
        let field: NSView = v.isFieldEditor ? ((v.delegate as? NSView) ?? v) : (v.enclosingScrollView ?? v)
        if isTechnical(field) {
            if originals.object(forKey: v) == nil { originals.setObject(Settings(v), forKey: v) }
            Settings.technical.apply(to: v)
        } else if let saved = originals.object(forKey: v) {
            saved.apply(to: v)
        }
    }

    private static func isTechnical(_ field: NSView) -> Bool {
        guard let window = field.window else { return false }
        let r = field.convert(field.bounds, to: nil)
        let center = CGPoint(x: r.midX, y: r.midY)
        return markers.allObjects.contains { $0.window === window && $0.convert($0.bounds, to: nil).contains(center) }
    }

    struct Marker: NSViewRepresentable {
        func makeNSView(context: Context) -> NSView {
            let v = MarkerView()
            TechnicalTextInput.markers.add(v)
            return v
        }
        func updateNSView(_ nsView: NSView, context: Context) {}
    }

    /// Takes no clicks and is not an accessibility element.
    private final class MarkerView: NSView {
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
        override func isAccessibilityElement() -> Bool { false }
    }

    @MainActor private final class Settings: NSObject {
        let replacement, spelling, quotes, dashes, links, data, completion, smartInsert: Bool

        init(replacement: Bool, spelling: Bool, quotes: Bool, dashes: Bool, links: Bool, data: Bool, completion: Bool, smartInsert: Bool) {
            (self.replacement, self.spelling, self.quotes, self.dashes) = (replacement, spelling, quotes, dashes)
            (self.links, self.data, self.completion, self.smartInsert) = (links, data, completion, smartInsert)
        }

        convenience init(_ v: NSTextView) {
            self.init(replacement: v.isAutomaticTextReplacementEnabled, spelling: v.isAutomaticSpellingCorrectionEnabled,
                      quotes: v.isAutomaticQuoteSubstitutionEnabled, dashes: v.isAutomaticDashSubstitutionEnabled,
                      links: v.isAutomaticLinkDetectionEnabled, data: v.isAutomaticDataDetectionEnabled,
                      completion: v.isAutomaticTextCompletionEnabled, smartInsert: v.smartInsertDeleteEnabled)
        }

        static let technical = Settings(replacement: false, spelling: false, quotes: false, dashes: false,
                                        links: false, data: false, completion: false, smartInsert: false)

        func apply(to v: NSTextView) {
            v.isAutomaticTextReplacementEnabled = replacement
            v.isAutomaticSpellingCorrectionEnabled = spelling
            v.isAutomaticQuoteSubstitutionEnabled = quotes
            v.isAutomaticDashSubstitutionEnabled = dashes
            v.isAutomaticLinkDetectionEnabled = links
            v.isAutomaticDataDetectionEnabled = data
            v.isAutomaticTextCompletionEnabled = completion
            v.smartInsertDeleteEnabled = smartInsert
        }
    }
}

import AppKit

// Renders the app icon set (no external assets).
func render(_ px: Int) -> Data {
    let s = CGFloat(px)
    let img = NSImage(size: NSSize(width: s, height: s))
    img.lockFocus()
    let rect = NSRect(x: s * 0.05, y: s * 0.05, width: s * 0.9, height: s * 0.9)
    let path = NSBezierPath(roundedRect: rect, xRadius: s * 0.2, yRadius: s * 0.2)
    path.addClip()
    NSGradient(colors: [NSColor(red: 0.07, green: 0.09, blue: 0.20, alpha: 1), NSColor(red: 0.02, green: 0.03, blue: 0.07, alpha: 1)])!
        .draw(in: rect, angle: -70)
    NSGradient(colors: [NSColor(red: 0.36, green: 0.22, blue: 0.95, alpha: 0.55), .clear])!
        .draw(fromCenter: NSPoint(x: s * 0.85, y: s * 0.1), radius: 0, toCenter: NSPoint(x: s * 0.85, y: s * 0.1), radius: s * 0.7, options: [])
    NSGradient(colors: [NSColor(red: 0.18, green: 0.89, blue: 0.65, alpha: 0.45), .clear])!
        .draw(fromCenter: NSPoint(x: s * 0.2, y: s * 0.95), radius: 0, toCenter: NSPoint(x: s * 0.2, y: s * 0.95), radius: s * 0.6, options: [])
    // ring
    NSColor(red: 0.45, green: 0.85, blue: 1.0, alpha: 0.9).setStroke()
    let ring = NSBezierPath(ovalIn: NSRect(x: s * 0.27, y: s * 0.27, width: s * 0.46, height: s * 0.46))
    ring.lineWidth = s * 0.02
    ring.stroke()
    if let sym = NSImage(systemSymbolName: "checkmark.shield.fill", accessibilityDescription: nil)?
        .withSymbolConfiguration(.init(pointSize: s * 0.3, weight: .semibold)) {
        let tinted = NSImage(size: sym.size, flipped: false) { r in
            sym.draw(in: r)
            NSColor(red: 0.18, green: 0.89, blue: 0.65, alpha: 1).set()
            r.fill(using: .sourceAtop)
            return true
        }
        tinted.draw(in: NSRect(x: (s - sym.size.width) / 2, y: (s - sym.size.height) / 2, width: sym.size.width, height: sym.size.height))
    }
    img.unlockFocus()
    let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
    return rep.representation(using: .png, properties: [:])!
}

let out = CommandLine.arguments[1]
try? FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
for (name, px) in [("icon_16x16", 16), ("icon_16x16@2x", 32), ("icon_32x32", 32), ("icon_32x32@2x", 64), ("icon_128x128", 128),
                   ("icon_128x128@2x", 256), ("icon_256x256", 256), ("icon_256x256@2x", 512), ("icon_512x512", 512), ("icon_512x512@2x", 1024)] {
    try! render(px).write(to: URL(fileURLWithPath: "\(out)/\(name).png"))
}

import AppKit

// Renders the app icon set from paths drawn here; no symbols, fonts or images.
// Usage: swift Scripts/make-icon.swift <out.iconset>, then iconutil -c icns.

let mint = NSColor(red: 0.18, green: 0.89, blue: 0.65, alpha: 1)
let mintShade = NSColor(red: 0.14, green: 0.78, blue: 0.57, alpha: 1)
let ink = NSColor(red: 0.05, green: 0.07, blue: 0.16, alpha: 1)

// Shield outline in unit space (y up): a shallow dip at the top centre,
// rounded shoulders, straight flanks, then curves meeting in a soft point.
func shield(_ s: CGFloat) -> NSBezierPath {
    func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: x * s, y: y * s) }
    let path = NSBezierPath()
    path.move(to: p(0.500, 0.636))
    path.curve(to: p(0.612, 0.664), controlPoint1: p(0.540, 0.652), controlPoint2: p(0.578, 0.664))
    path.curve(to: p(0.636, 0.640), controlPoint1: p(0.627, 0.664), controlPoint2: p(0.636, 0.655))
    path.line(to: p(0.636, 0.535))
    path.curve(to: p(0.506, 0.344), controlPoint1: p(0.636, 0.440), controlPoint2: p(0.575, 0.378))
    path.curve(to: p(0.494, 0.344), controlPoint1: p(0.502, 0.342), controlPoint2: p(0.498, 0.342))
    path.curve(to: p(0.364, 0.535), controlPoint1: p(0.425, 0.378), controlPoint2: p(0.364, 0.440))
    path.line(to: p(0.364, 0.640))
    path.curve(to: p(0.388, 0.664), controlPoint1: p(0.364, 0.655), controlPoint2: p(0.373, 0.664))
    path.curve(to: p(0.500, 0.636), controlPoint1: p(0.422, 0.664), controlPoint2: p(0.460, 0.652))
    path.close()
    return path
}

func render(_ px: Int) -> Data {
    let s = CGFloat(px)
    // Display P3 context: the same output the icon has had since Build 66.
    let cg = CGContext(data: nil, width: px, height: px, bitsPerComponent: 8, bytesPerRow: 0,
                       space: CGColorSpace(name: CGColorSpace.displayP3)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(cgContext: cg, flipped: false)

    let rect = NSRect(x: s * 0.05, y: s * 0.05, width: s * 0.9, height: s * 0.9)
    NSBezierPath(roundedRect: rect, xRadius: s * 0.2, yRadius: s * 0.2).addClip()
    NSGradient(colors: [NSColor(red: 0.07, green: 0.09, blue: 0.20, alpha: 1), NSColor(red: 0.02, green: 0.03, blue: 0.07, alpha: 1)])!
        .draw(in: rect, angle: -70)
    NSGradient(colors: [NSColor(red: 0.36, green: 0.22, blue: 0.95, alpha: 0.55), .clear])!
        .draw(fromCenter: NSPoint(x: s * 0.85, y: s * 0.1), radius: 0, toCenter: NSPoint(x: s * 0.85, y: s * 0.1), radius: s * 0.7, options: [])
    NSGradient(colors: [mint.withAlphaComponent(0.45), .clear])!
        .draw(fromCenter: NSPoint(x: s * 0.2, y: s * 0.95), radius: 0, toCenter: NSPoint(x: s * 0.2, y: s * 0.95), radius: s * 0.6, options: [])

    NSColor(red: 0.45, green: 0.85, blue: 1.0, alpha: 0.9).setStroke()
    let ring = NSBezierPath(ovalIn: NSRect(x: s * 0.27, y: s * 0.27, width: s * 0.46, height: s * 0.46))
    ring.lineWidth = s * 0.02
    ring.stroke()

    // Two-tone shield: the right half a shade deeper, split down the middle.
    let body = shield(s)
    mint.setFill()
    body.fill()
    NSGraphicsContext.saveGraphicsState()
    body.addClip()
    mintShade.setFill()
    NSRect(x: s * 0.5, y: 0, width: s * 0.5, height: s).fill()
    NSGraphicsContext.restoreGraphicsState()

    let check = NSBezierPath()
    check.move(to: NSPoint(x: s * 0.438, y: s * 0.508))
    check.line(to: NSPoint(x: s * 0.484, y: s * 0.460))
    check.line(to: NSPoint(x: s * 0.566, y: s * 0.566))
    check.lineWidth = max(1.5, s * 0.036)
    check.lineCapStyle = .round
    check.lineJoinStyle = .round
    ink.setStroke()
    check.stroke()

    NSGraphicsContext.restoreGraphicsState()
    return NSBitmapImageRep(cgImage: cg.makeImage()!).representation(using: .png, properties: [:])!
}

let out = CommandLine.arguments[1]
try? FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
for (name, px) in [("icon_16x16", 16), ("icon_16x16@2x", 32), ("icon_32x32", 32), ("icon_32x32@2x", 64), ("icon_128x128", 128),
                   ("icon_128x128@2x", 256), ("icon_256x256", 256), ("icon_256x256@2x", 512), ("icon_512x512", 512), ("icon_512x512@2x", 1024)] {
    try! render(px).write(to: URL(fileURLWithPath: "\(out)/\(name).png"))
}

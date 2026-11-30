// Draws the app icon and writes Resources/AppIcon.icns.
// Run from the repo root:  swift Icon/make_icon.swift
import AppKit

func drawIcon(size s: CGFloat) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(s), pixelsHigh: Int(s),
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext
    let u = s / 1024 // design on a 1024 grid

    // Background: macOS-style rounded square with a deep blue→indigo gradient.
    let inset = 100 * u
    let rect = CGRect(x: inset, y: inset, width: s - 2 * inset, height: s - 2 * inset)
    let bg = NSBezierPath(roundedRect: rect, xRadius: 185 * u, yRadius: 185 * u)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10 * u), blur: 28 * u, color: NSColor.black.withAlphaComponent(0.35).cgColor)
    NSColor.black.setFill(); bg.fill()
    ctx.restoreGState()
    bg.addClip()
    NSGradient(colors: [NSColor(red: 0.07, green: 0.10, blue: 0.24, alpha: 1),
                        NSColor(red: 0.20, green: 0.18, blue: 0.55, alpha: 1)])!
        .draw(in: rect, angle: 90)

    // Faint radar rings.
    let c = CGPoint(x: s / 2, y: s / 2)
    NSColor.white.withAlphaComponent(0.07).setStroke()
    for r in [150.0, 250.0, 350.0] {
        let ring = NSBezierPath(ovalIn: CGRect(x: c.x - r * u, y: c.y - r * u, width: 2 * r * u, height: 2 * r * u))
        ring.lineWidth = 6 * u
        ring.stroke()
    }

    // Eye outline (almond shape).
    let w = 300 * u, h = 175 * u
    let eye = NSBezierPath()
    eye.move(to: CGPoint(x: c.x - w, y: c.y))
    eye.curve(to: CGPoint(x: c.x + w, y: c.y), controlPoint1: CGPoint(x: c.x - w * 0.45, y: c.y + h * 1.55),
              controlPoint2: CGPoint(x: c.x + w * 0.45, y: c.y + h * 1.55))
    eye.curve(to: CGPoint(x: c.x - w, y: c.y), controlPoint1: CGPoint(x: c.x + w * 0.45, y: c.y - h * 1.55),
              controlPoint2: CGPoint(x: c.x - w * 0.45, y: c.y - h * 1.55))
    eye.close()
    NSColor.white.setFill()
    eye.fill()

    // Iris with an amber "alert" gradient, pupil and highlight.
    ctx.saveGState()
    eye.addClip()
    let ir = 128 * u
    let iris = NSBezierPath(ovalIn: CGRect(x: c.x - ir, y: c.y - ir, width: 2 * ir, height: 2 * ir))
    NSGradient(colors: [NSColor(red: 1.0, green: 0.72, blue: 0.18, alpha: 1),
                        NSColor(red: 0.95, green: 0.38, blue: 0.10, alpha: 1)])!
        .draw(in: iris, relativeCenterPosition: NSPoint(x: 0, y: 0.3))
    let pr = 58 * u
    NSColor(red: 0.07, green: 0.08, blue: 0.18, alpha: 1).setFill()
    NSBezierPath(ovalIn: CGRect(x: c.x - pr, y: c.y - pr, width: 2 * pr, height: 2 * pr)).fill()
    NSColor.white.withAlphaComponent(0.9).setFill()
    NSBezierPath(ovalIn: CGRect(x: c.x + 18 * u, y: c.y + 22 * u, width: 34 * u, height: 34 * u)).fill()
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep
}

let fm = FileManager.default
let iconset = "build-icon/AppIcon.iconset"
try? fm.removeItem(atPath: "build-icon")
try! fm.createDirectory(atPath: iconset, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let px = CGFloat(base * scale)
        let name = scale == 1 ? "icon_\(base)x\(base).png" : "icon_\(base)x\(base)@2x.png"
        let data = drawIcon(size: px).representation(using: .png, properties: [:])!
        try! data.write(to: URL(fileURLWithPath: "\(iconset)/\(name)"))
    }
}
try! drawIcon(size: 1024).representation(using: .png, properties: [:])!
    .write(to: URL(fileURLWithPath: "Icon/AppIcon-1024.png"))
try? fm.createDirectory(atPath: "Resources", withIntermediateDirectories: true)
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", iconset, "-o", "Resources/AppIcon.icns"]
try! p.run(); p.waitUntilExit()
try? fm.removeItem(atPath: "build-icon")
print(p.terminationStatus == 0 ? "Wrote Resources/AppIcon.icns and Icon/AppIcon-1024.png" : "iconutil failed")

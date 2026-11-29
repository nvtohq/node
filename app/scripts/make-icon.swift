// Draws an app icon: the white NVTO mark, split as in the menu bar, on a tile. Run by
// scripts/make-icon.sh together with Sources/*/MenuBarMark.swift (which holds
// the mark). Arguments: OUTPUT.png TILE [avatar]. TILE is one hex colour, or
// two ("#2FA8F0,#2E5FE0") for a gradient from top left to bottom right, as on
// the website's tiles. "avatar" fills the whole
// square, for places that crop the picture themselves; otherwise it is a macOS
// icon, a rounded tile with room around it.
import AppKit

let args = CommandLine.arguments
func color(_ s: Substring) -> CGColor {
    let hex = Int(s.dropFirst(), radix: 16)!
    return CGColor(srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255, blue: CGFloat(hex & 255) / 255, alpha: 1)
}
let tileColors = args[2].split(separator: ",").map(color)
let avatar = args.count > 3 && args[3] == "avatar"

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 1024, pixelsHigh: 1024, bitsPerSample: 8, samplesPerPixel: 4,
                           hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
let ctx = NSGraphicsContext(bitmapImageRep: rep)!.cgContext
ctx.translateBy(x: 0, y: 1024); ctx.scaleBy(x: 1, y: -1) // y down, as SVG

let tile = avatar ? CGRect(x: 0, y: 0, width: 1024, height: 1024) : CGRect(x: 100, y: 100, width: 824, height: 824)
if !avatar {
    // The soft shadow macOS icons sit on.
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: 10), blur: 24, color: CGColor(gray: 0, alpha: 0.28))
    ctx.addPath(CGPath(roundedRect: tile, cornerWidth: 186, cornerHeight: 186, transform: nil))
    ctx.setFillColor(tileColors[0]); ctx.fillPath()
    ctx.restoreGState()
    ctx.addPath(CGPath(roundedRect: tile, cornerWidth: 186, cornerHeight: 186, transform: nil))
} else {
    ctx.addRect(tile)
}
ctx.saveGState()
ctx.clip()
if tileColors.count > 1 {
    let g = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB), colors: tileColors as CFArray, locations: nil)!
    ctx.drawLinearGradient(g, start: CGPoint(x: tile.minX, y: tile.minY), end: CGPoint(x: tile.maxX, y: tile.maxY), options: [])
} else {
    ctx.setFillColor(tileColors[0]); ctx.fill(tile)
}
ctx.restoreGState()
let markSize = tile.width * (avatar ? 0.42 : 0.56)
ctx.setFillColor(CGColor(gray: 1, alpha: 1))
// Split on its diagonal as in the menu bar (MenuBarMark): the NVTO Node app solid below.
MenuBarMark.split(CGRect(x: tile.midX - markSize / 2, y: tile.midY - markSize / 2, width: markSize, height: markSize), solidBelow: true, context: ctx)

try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: args[1]))

import AppKit

/// The NVTO mark: a chip with its corners cut, split into four pieces by
/// three cuts that draw an N. The four paths are copied from the site's
/// master drawing (web/public/mark.svg, a 1024 × 1024 box). The same file is
/// in the Node and Connect apps.
public enum NVTOMark {
    static let paths = [
        "M170.7 53.3 L224 0 L653 0 L653 535.6Z",
        "M819 19 L1024 224 L1024 800 L970.7 853.3 L819 701.6Z",
        "M853.3 970.7 L800 1024 L371 1024 L371 488.4Z",
        "M205 1005 L0 800 L0 224 L53.3 170.7 L205 322.4Z"
    ]

    /// Fills the mark into `rect` in the current colour. The context must be
    /// flipped (y down), as SVG is.
    public static func fill(in rect: CGRect, context ctx: CGContext) {
        ctx.saveGState()
        ctx.translateBy(x: rect.minX, y: rect.minY)
        ctx.scaleBy(x: rect.width / 1024, y: rect.height / 1024)
        for d in paths {
            ctx.addPath(path(d))
            ctx.fillPath()
        }
        ctx.restoreGState()
    }

    /// Reads SVG path data using absolute M, L, C, H, V and Z only.
    static func path(_ d: String) -> CGPath {
        let p = CGMutablePath()
        var nums: [CGFloat] = []
        var cmd: Character = " "
        var cur = CGPoint.zero
        func flush() {
            switch cmd {
            case "M": cur = CGPoint(x: nums[0], y: nums[1]); p.move(to: cur)
            case "C":
                var i = 0
                while i + 5 < nums.count {
                    cur = CGPoint(x: nums[i + 4], y: nums[i + 5])
                    p.addCurve(to: cur, control1: CGPoint(x: nums[i], y: nums[i + 1]), control2: CGPoint(x: nums[i + 2], y: nums[i + 3]))
                    i += 6
                }
            case "L":
                var i = 0
                while i + 1 < nums.count {
                    cur = CGPoint(x: nums[i], y: nums[i + 1]); p.addLine(to: cur)
                    i += 2
                }
            case "H": cur.x = nums[0]; p.addLine(to: cur)
            case "V": cur.y = nums[0]; p.addLine(to: cur)
            case "Z": p.closeSubpath()
            default: break
            }
            nums = []
        }
        var num = ""
        for ch in d + " " {
            if ch.isLetter {
                if !num.isEmpty { nums.append(CGFloat(Double(num)!)); num = "" }
                flush(); cmd = ch
            } else if ch == " " || ch == "," || (ch == "-" && !num.isEmpty) {
                if !num.isEmpty { nums.append(CGFloat(Double(num)!)); num = "" }
                if ch == "-" { num = "-" }
            } else {
                num.append(ch)
            }
        }
        flush()
        return p
    }
}

/// The mark for the menu bar, in one colour as a template image so macOS
/// tints it for light and dark menu bars. The two apps sit side by side in
/// the menu bar, so each shows the mark split along its diagonal, one half
/// solid and the other a field of squares over the chip's whole outline:
/// the Node app solid below (the half that stands on the desk), Connect
/// solid above. The squares are 1 pt on a 2 pt pitch, so they fall on whole
/// pixels on Retina and non-Retina screens alike and stay crisp; dots or
/// finer patterns there turn grey (compared at 16 pt before choosing).
public enum MenuBarMark {
    /// none: working normally. dot: in use (a connection or a lease).
    /// ring: waiting on the platform (a new node not yet approved).
    /// dimmed: off or not working.
    public enum Badge { case none, dot, ring, dimmed }
    /// plain: the bare mark. node: solid below the diagonal, squares above.
    /// connect: squares below, solid above.
    public enum Style { case plain, node, connect }

    public static func image(style: Style = .plain, badge: Badge = .none, height: CGFloat = 16) -> NSImage {
        let size = NSSize(width: height, height: height)
        let img = NSImage(size: size, flipped: true) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            let alpha: CGFloat = badge == .dimmed ? 0.45 : 1
            ctx.setFillColor(NSColor.black.withAlphaComponent(alpha).cgColor)
            let box = CGRect(origin: .zero, size: size)
            switch style {
            case .plain:
                NVTOMark.fill(in: box, context: ctx)
            case .node:
                split(box, solidBelow: true, context: ctx)
            case .connect:
                split(box, solidBelow: false, context: ctx)
            }
            if badge == .dot {
                // A connection or a lease: a solid dot on the cut top-right
                // corner, with a clear ring so it reads against the chip.
                let s = height / 1024
                ctx.setBlendMode(.clear)
                ctx.fillEllipse(in: CGRect(x: (930 - 150) * s, y: (150 - 150) * s, width: 300 * s, height: 300 * s))
                ctx.setBlendMode(.normal)
                ctx.setFillColor(NSColor.black.cgColor)
                ctx.fillEllipse(in: CGRect(x: (930 - 100) * s, y: (150 - 100) * s, width: 200 * s, height: 200 * s))
            }
            if badge == .ring {
                // Waiting: in the dot's place, a larger hollow ring, so the
                // two read apart at menu bar size.
                let s = height / 1024
                func disc(_ r: CGFloat) -> CGRect { CGRect(x: (860 - r) * s, y: (164 - r) * s, width: 2 * r * s, height: 2 * r * s) }
                ctx.setBlendMode(.clear)
                ctx.fillEllipse(in: disc(250))
                ctx.setBlendMode(.normal)
                ctx.setFillColor(NSColor.black.cgColor)
                ctx.fillEllipse(in: disc(185))
                ctx.setBlendMode(.clear)
                ctx.fillEllipse(in: disc(95))
                ctx.setBlendMode(.normal)
            }
            return true
        }
        img.isTemplate = true
        return img
    }

    /// The diagonal runs from the top-left corner to the bottom-right (the
    /// context is flipped, y down); "below" is the side with y > x.
    public static func split(_ box: CGRect, solidBelow: Bool, context ctx: CGContext) {
        func half(below: Bool) {
            let p = CGMutablePath()
            if below {
                p.addLines(between: [CGPoint(x: box.minX, y: box.minY), CGPoint(x: box.maxX, y: box.maxY), CGPoint(x: box.minX, y: box.maxY)])
            } else {
                p.addLines(between: [CGPoint(x: box.minX, y: box.minY), CGPoint(x: box.maxX, y: box.minY), CGPoint(x: box.maxX, y: box.maxY)])
            }
            p.closeSubpath()
            ctx.addPath(p)
            ctx.clip()
        }
        // The solid half: the mark itself, its cuts and all.
        ctx.saveGState()
        half(below: solidBelow)
        NVTOMark.fill(in: box, context: ctx)
        ctx.restoreGState()
        // The other half: squares over the chip's outline (the mark without
        // its inner cuts), kept a point clear of the diagonal.
        ctx.saveGState()
        half(below: !solidBelow)
        let k = box.width / 1024
        let outline: [(CGFloat, CGFloat)] = [(224, 0), (800, 0), (1024, 224), (1024, 800), (800, 1024), (224, 1024), (0, 800), (0, 224)]
        let chip = CGMutablePath()
        chip.addLines(between: outline.map { CGPoint(x: box.minX + $0.0 * k, y: box.minY + $0.1 * k) })
        chip.closeSubpath()
        ctx.addPath(chip)
        ctx.clip()
        // In units of a sixteenth of the box, so a 16 pt menu bar mark has
        // 1 pt squares and an app icon the same pattern, larger.
        let u = box.width / 16
        let gap: CGFloat = 1.41421 * u
        let clear = CGMutablePath()
        if solidBelow {
            clear.addLines(between: [CGPoint(x: box.minX + gap, y: box.minY), CGPoint(x: box.maxX + gap, y: box.minY), CGPoint(x: box.maxX + gap, y: box.maxY)])
        } else {
            clear.addLines(between: [CGPoint(x: box.minX, y: box.minY + gap), CGPoint(x: box.maxX, y: box.maxY + gap), CGPoint(x: box.minX, y: box.maxY + gap)])
        }
        clear.closeSubpath()
        ctx.addPath(clear)
        ctx.clip()
        var y = box.minY
        while y < box.maxY {
            var x = box.minX
            while x < box.maxX {
                ctx.fill(CGRect(x: x, y: y, width: u, height: u))
                x += 2 * u
            }
            y += 2 * u
        }
        ctx.restoreGState()
    }
}

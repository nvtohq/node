import Foundation

/// Goes back to the last release that ran well when a new one cannot stay
/// up. An update that ends the app at every launch (0.1.27 did, in its
/// menu) cannot replace itself: it is gone before the updater looks. So
/// each launch is counted before anything else runs, a launch that lasts
/// `stable` clears the count, and a release that ran for `keep` is copied
/// aside as the one to go back to. A release that fails `failures` launches
/// in a row is put back to that copy, and marked so that the updater does
/// not install it again (a newer release is installed as usual).
public struct LaunchGuard {
    public static let failures = 3
    public static let stable: TimeInterval = 180
    public static let keep: TimeInterval = 600

    struct History: Codable, Equatable {
        var version: String
        var launches: Int
    }

    public enum Decision: Equatable {
        /// Start as usual.
        case run
        /// Put the kept copy (of that release) back and start it.
        case rollBack(to: String)
    }

    let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    /// The app's own: ~/Library/Application Support/NVTO/rollback.
    public static var standard: LaunchGuard {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return LaunchGuard(directory: base.appendingPathComponent("NVTO/rollback"))
    }

    var historyFile: URL { directory.appendingPathComponent("launches.json") }
    var badFile: URL { directory.appendingPathComponent("bad-versions.json") }
    /// The kept copy of the last release that ran for `keep`.
    public var keptApp: URL { directory.appendingPathComponent("NVTO Node.app") }
    var keptVersionFile: URL { directory.appendingPathComponent("kept-version") }

    /// The release kept to go back to, if any.
    public var keptVersion: String? {
        guard FileManager.default.fileExists(atPath: keptApp.path) else { return nil }
        return (try? String(contentsOf: keptVersionFile, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Releases that failed and were rolled back from.
    public var badVersions: Set<String> {
        guard let data = try? Data(contentsOf: badFile) else { return [] }
        return (try? JSONDecoder().decode(Set<String>.self, from: data)) ?? []
    }

    /// Counts this launch of version and says whether to go back.
    public func launch(version: String) -> Decision {
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var h = (try? Data(contentsOf: historyFile)).flatMap { try? JSONDecoder().decode(History.self, from: $0) } ?? History(version: version, launches: 0)
        if h.version != version { h = History(version: version, launches: 0) }
        if h.launches >= Self.failures, let kept = keptVersion, kept != version {
            mark(bad: version)
            write(History(version: kept, launches: 0))
            return .rollBack(to: kept)
        }
        h.launches += 1
        write(h)
        return .run
    }

    /// The launch lasted: it no longer counts as a failure.
    public func stayedUp(version: String) {
        write(History(version: version, launches: 0))
    }

    func write(_ h: History) {
        if let data = try? JSONEncoder().encode(h) { try? data.write(to: historyFile, options: .atomic) }
    }

    func mark(bad version: String) {
        var bad = badVersions
        bad.insert(version)
        if let data = try? JSONEncoder().encode(bad) { try? data.write(to: badFile, options: .atomic) }
    }

    /// Keeps app (the running bundle, of version) as the one to go back to,
    /// unless that release is kept already.
    public func keep(app: URL, version: String) throws {
        guard keptVersion != version else { return }
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        let staging = directory.appendingPathComponent("NVTO Node.app.new")
        try? fm.removeItem(at: staging)
        try Self.ditto(app, staging)
        try? fm.removeItem(at: keptApp)
        try fm.moveItem(at: staging, to: keptApp)
        try version.write(to: keptVersionFile, atomically: true, encoding: .utf8)
    }

    /// Puts the kept copy in place of installed (the app's bundle).
    public func restore(over installed: URL) throws {
        let fm = FileManager.default
        let staging = installed.deletingLastPathComponent().appendingPathComponent(".NVTO Node.app.rollback")
        let old = installed.deletingLastPathComponent().appendingPathComponent(".NVTO Node.app.failed")
        try? fm.removeItem(at: staging)
        try? fm.removeItem(at: old)
        try Self.ditto(keptApp, staging)
        try fm.moveItem(at: installed, to: old)
        do {
            try fm.moveItem(at: staging, to: installed)
        } catch {
            try? fm.moveItem(at: old, to: installed)
            throw error
        }
        try? fm.removeItem(at: old)
    }

    /// ditto keeps the bundle's signature, extended attributes and links.
    static func ditto(_ from: URL, _ to: URL) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        p.arguments = [from.path, to.path]
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw CocoaError(.fileWriteUnknown) }
    }
}

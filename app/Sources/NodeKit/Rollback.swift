import Foundation

/// Goes back to the last release that ran well when a new one cannot stay
/// up. An update that ends the app at every launch (0.1.27 did, in its
/// menu) cannot replace itself: it is gone before the updater looks. So
/// each launch is counted before anything else runs, a launch that lasts
/// `stable` and does its work (LaunchHealth) clears the count, and a
/// release that ran for `keep` and served, or was able to, is copied aside
/// as the one to go back to. A release that only stays alive is not enough. A release that fails `failures` launches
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

/// Whether this launch of a release is doing its work, for LaunchGuard: a
/// release that stays alive but cannot serve (its core does not run, or the
/// renter's machine never comes up) must neither clear its failed launches
/// nor be kept as the one to go back to.
///
/// The rule, chosen to blame the release only for what is the release's:
/// - The core must have been running without a break for `coreSteady`. The
///   core runs whether or not the network or the platform is there (it
///   retries them), and exits only for a crash or a broken state of its
///   own; so a core that cannot stay up is held against the release.
/// - The machine is judged only while it is wanted: a lease is held and
///   confirmed, the machine is not cut off for abuse, and there is a base to
///   make it from. Waiting for a confirmation (suspended, paused), no lease
///   (idle) and no base are nothing to run, not failures; a lost network or
///   a platform that is down lead there (the lease is suspended), so they
///   never count against the release.
/// - A wanted machine has `machineGrace` to become ready (its boot waits up
///   to 3 minutes for SSH, and failures are retried); once it has been
///   ready in this launch, the release has shown it can run one.
/// - During setup (enrolling, downloading or installing macOS, its first
///   run) there is nothing yet to judge: the launch clears its failures, as
///   before, but is not kept, as it has not shown that it can serve.
///
/// An unhealthy launch does nothing by itself: it is not counted as up, so
/// its failures stay and the next launches (a restart, the watchdog, a
/// reboot) count on towards going back; and it is never kept. It is checked
/// again as it runs, so a launch that comes good later (a lease arrives and
/// its machine is ready) counts then.
public struct LaunchHealth: Equatable, Sendable {
    public static let coreSteady: TimeInterval = 120
    public static let machineGrace: TimeInterval = 900

    public enum Machine: Equatable, Sendable {
        /// Nothing to run: no lease, waiting for its confirmation, no base,
        /// or cut off for abuse.
        case idle
        /// A machine is wanted and is not ready (starting, or failed and
        /// being retried).
        case wanted
        case ready
    }

    public struct Sample: Equatable, Sendable {
        /// Still being set up: not yet hosting.
        public var setup: Bool
        public var coreRunning: Bool
        public var machine: Machine

        public init(setup: Bool, coreRunning: Bool, machine: Machine) {
            self.setup = setup
            self.coreRunning = coreRunning
            self.machine = machine
        }
    }

    public enum Verdict: Equatable, Sendable {
        /// Serving, or able to: counts as up, and may be kept.
        case healthy
        /// Being set up: counts as up, never kept.
        case setup
        /// Not (yet) shown to work, and why.
        case unproven(String)
    }

    public private(set) var last: Sample?
    public private(set) var coreUpSince: Date?
    public private(set) var machineWantedSince: Date?
    public private(set) var machineWasReady = false

    public init() {}

    /// Records the state at now; called on every change of it.
    public mutating func observe(_ sample: Sample, at now: Date) {
        last = sample
        if sample.coreRunning { if coreUpSince == nil { coreUpSince = now } } else { coreUpSince = nil }
        switch sample.machine {
        case .ready: machineWasReady = true; machineWantedSince = nil
        case .wanted: if machineWantedSince == nil { machineWantedSince = now }
        case .idle: machineWantedSince = nil
        }
    }

    /// The launch as it stands at now, from what was observed.
    public func verdict(at now: Date) -> Verdict {
        guard let last else { return .unproven("nothing observed yet") }
        if last.setup { return .setup }
        guard let up = coreUpSince, now.timeIntervalSince(up) >= Self.coreSteady else {
            return .unproven("the core has not stayed running for \(Int(Self.coreSteady)) s")
        }
        if machineWasReady { return .healthy }
        if let wanted = machineWantedSince {
            return now.timeIntervalSince(wanted) >= Self.machineGrace
                ? .unproven("the machine has not become ready in \(Int(Self.machineGrace)) s")
                : .unproven("the machine is starting")
        }
        return .healthy
    }
}

extension LaunchGuard {
    /// What to do about a launch that has run for uptime, judged verdict.
    public struct Steps: Equatable, Sendable {
        /// Clear its failed launches (stayedUp).
        public var stayedUp: Bool
        /// Keep it as the release to go back to.
        public var keep: Bool
    }

    /// Nothing before `stable`; then a healthy launch, or one being set up,
    /// counts as up, and a healthy one that has run for `keep` is kept.
    public static func steps(uptime: TimeInterval, verdict: LaunchHealth.Verdict) -> Steps {
        guard uptime >= stable else { return Steps(stayedUp: false, keep: false) }
        switch verdict {
        case .healthy: return Steps(stayedUp: true, keep: uptime >= keep)
        case .setup: return Steps(stayedUp: true, keep: false)
        case .unproven: return Steps(stayedUp: false, keep: false)
        }
    }
}

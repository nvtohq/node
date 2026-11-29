import Foundation
import XCTest
@testable import NodeKit

final class LaunchGuardTests: XCTestCase {
    var dir: URL!

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("launchguard-\(UUID().uuidString)")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: dir)
    }

    func makeApp(_ name: String, version: String) throws -> URL {
        let app = dir.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try version.write(to: app.appendingPathComponent("Contents/version"), atomically: true, encoding: .utf8)
        return app
    }

    /// Without a kept release there is nothing to go back to.
    func testNoKeptReleaseRunsOn() {
        let g = LaunchGuard(directory: dir.appendingPathComponent("guard"))
        for _ in 0..<6 { XCTAssertEqual(g.launch(version: "0.1.29"), .run) }
    }

    /// A launch that lasts clears the count.
    func testStayingUpClears() throws {
        let g = LaunchGuard(directory: dir.appendingPathComponent("guard"))
        try g.keep(app: try makeApp("Good.app", version: "0.1.29"), version: "0.1.29")
        for _ in 0..<LaunchGuard.failures { XCTAssertEqual(g.launch(version: "0.1.30"), .run) }
        g.stayedUp(version: "0.1.30")
        XCTAssertEqual(g.launch(version: "0.1.30"), .run)
        XCTAssertTrue(g.badVersions.isEmpty)
    }

    /// A release that fails its launches goes back to the kept one, which
    /// is put in place, and is marked bad.
    func testFailingReleaseGoesBack() throws {
        let g = LaunchGuard(directory: dir.appendingPathComponent("guard"))
        try g.keep(app: try makeApp("Good.app", version: "0.1.29"), version: "0.1.29")
        XCTAssertEqual(g.keptVersion, "0.1.29")
        let installed = try makeApp("NVTO Node.app", version: "0.1.30")
        for _ in 0..<LaunchGuard.failures { XCTAssertEqual(g.launch(version: "0.1.30"), .run) }
        XCTAssertEqual(g.launch(version: "0.1.30"), .rollBack(to: "0.1.29"))
        XCTAssertEqual(g.badVersions, ["0.1.30"])
        try g.restore(over: installed)
        XCTAssertEqual(try String(contentsOf: installed.appendingPathComponent("Contents/version"), encoding: .utf8), "0.1.29")
        // The kept copy stays, and the kept release starts afresh.
        XCTAssertEqual(g.keptVersion, "0.1.29")
        XCTAssertEqual(g.launch(version: "0.1.29"), .run)
    }

    /// The kept release itself is never rolled back from.
    func testKeptReleaseIsNotRolledBack() throws {
        let g = LaunchGuard(directory: dir.appendingPathComponent("guard"))
        try g.keep(app: try makeApp("Good.app", version: "0.1.29"), version: "0.1.29")
        for _ in 0..<6 { XCTAssertEqual(g.launch(version: "0.1.29"), .run) }
    }

    // MARK: - Whether a launch works (LaunchHealth)

    let t0 = Date(timeIntervalSince1970: 1_000_000)
    func at(_ seconds: TimeInterval) -> Date { t0.addingTimeInterval(seconds) }
    func sample(core: Bool = true, machine: LaunchHealth.Machine = .idle, setup: Bool = false) -> LaunchHealth.Sample {
        .init(setup: setup, coreRunning: core, machine: machine)
    }

    /// Core up, nothing to run: healthy once the core has held.
    func testIdleNodeWithRunningCoreIsHealthy() {
        var h = LaunchHealth()
        h.observe(sample(), at: at(5))
        XCTAssertEqual(h.verdict(at: at(60)), .unproven("the core has not stayed running for 120 s"))
        XCTAssertEqual(h.verdict(at: at(180)), .healthy)
        XCTAssertEqual(LaunchGuard.steps(uptime: 180, verdict: h.verdict(at: at(180))), .init(stayedUp: true, keep: false))
        XCTAssertEqual(LaunchGuard.steps(uptime: 600, verdict: h.verdict(at: at(600))), .init(stayedUp: true, keep: true))
    }

    /// An app alive with its core not running is not up, and not kept.
    func testCoreNotRunningIsNotUp() {
        var h = LaunchHealth()
        h.observe(sample(core: false), at: at(1))
        for t in [180.0, 600, 3600] {
            XCTAssertEqual(LaunchGuard.steps(uptime: t, verdict: h.verdict(at: at(t))), .init(stayedUp: false, keep: false))
        }
    }

    /// A core that keeps dying never holds for coreSteady.
    func testCrashingCoreIsNotUp() {
        var h = LaunchHealth()
        var t = 0.0
        while t < 900 {
            h.observe(sample(core: true), at: at(t))
            h.observe(sample(core: false), at: at(t + 90))
            t += 100
            if case .healthy = h.verdict(at: at(t)) { XCTFail("healthy at \(t)") }
        }
    }

    /// A lease whose machine never becomes ready: unproven, starting at
    /// first and then failing after the grace.
    func testMachineNeverReadyIsNotUp() {
        var h = LaunchHealth()
        h.observe(sample(), at: at(0))
        h.observe(sample(machine: .wanted), at: at(100))
        XCTAssertEqual(h.verdict(at: at(300)), .unproven("the machine is starting"))
        XCTAssertEqual(h.verdict(at: at(1000)), .unproven("the machine has not become ready in 900 s"))
        XCTAssertEqual(LaunchGuard.steps(uptime: 1000, verdict: h.verdict(at: at(1000))), .init(stayedUp: false, keep: false))
        // A retry that fails again is still the same wait, not a new one.
        h.observe(sample(machine: .wanted), at: at(1100))
        XCTAssertEqual(h.verdict(at: at(1100)), .unproven("the machine has not become ready in 900 s"))
    }

    /// A machine that was ready once in this launch shows the release can
    /// run one, whatever it does later (a renter shuts it down).
    func testMachineReadyOnceIsHealthy() {
        var h = LaunchHealth()
        h.observe(sample(), at: at(0))
        h.observe(sample(machine: .wanted), at: at(10))
        h.observe(sample(machine: .ready), at: at(90))
        h.observe(sample(machine: .wanted), at: at(150))
        XCTAssertEqual(h.verdict(at: at(2000)), .healthy)
    }

    /// No network or the platform down: the lease is suspended (or never
    /// confirmed), so there is nothing to run, and the release is not
    /// blamed. A machine wanted again gets its grace afresh.
    func testWaitingForThePlatformIsNotAFailure() {
        var h = LaunchHealth()
        h.observe(sample(), at: at(0))
        h.observe(sample(machine: .wanted), at: at(10))
        h.observe(sample(machine: .idle), at: at(500))
        XCTAssertEqual(h.verdict(at: at(2000)), .healthy)
        h.observe(sample(machine: .wanted), at: at(2000))
        XCTAssertEqual(h.verdict(at: at(2500)), .unproven("the machine is starting"))
    }

    /// A launch that comes good later (the lease ends, its machine is
    /// ready) is judged again and counts then.
    func testLateRecoveryCounts() {
        var h = LaunchHealth()
        h.observe(sample(core: false), at: at(0))
        XCTAssertFalse(LaunchGuard.steps(uptime: 600, verdict: h.verdict(at: at(600))).stayedUp)
        h.observe(sample(core: true), at: at(700))
        XCTAssertEqual(LaunchGuard.steps(uptime: 830, verdict: h.verdict(at: at(830))), .init(stayedUp: true, keep: true))
    }

    /// Setup (enrolling, downloading macOS) clears the count but is not
    /// kept: it has not shown that it can serve.
    func testSetupCountsAsUpButIsNotKept() {
        var h = LaunchHealth()
        h.observe(sample(core: false, setup: true), at: at(0))
        XCTAssertEqual(h.verdict(at: at(3600)), .setup)
        XCTAssertEqual(LaunchGuard.steps(uptime: 3600, verdict: .setup), .init(stayedUp: true, keep: false))
    }

    /// Nothing is decided before `stable`, whatever the verdict.
    func testNothingBeforeStable() {
        XCTAssertEqual(LaunchGuard.steps(uptime: LaunchGuard.stable - 1, verdict: .healthy), .init(stayedUp: false, keep: false))
        XCTAssertEqual(LaunchHealth().verdict(at: t0), .unproven("nothing observed yet"))
    }

    /// End to end with the guard: a release that stays alive but never
    /// serves is not counted up, so its relaunches go back to the kept one.
    func testAliveButUnhealthyReleaseGoesBack() throws {
        let g = LaunchGuard(directory: dir.appendingPathComponent("guard"))
        try g.keep(app: try makeApp("Good.app", version: "0.1.29"), version: "0.1.29")
        for _ in 0..<LaunchGuard.failures {
            XCTAssertEqual(g.launch(version: "0.1.30"), .run)
            var h = LaunchHealth()
            h.observe(sample(core: false), at: at(0))
            let steps = LaunchGuard.steps(uptime: 3600, verdict: h.verdict(at: at(3600)))
            if steps.stayedUp { g.stayedUp(version: "0.1.30") }
            XCTAssertFalse(steps.keep)
        }
        XCTAssertEqual(g.launch(version: "0.1.30"), .rollBack(to: "0.1.29"))
    }
}

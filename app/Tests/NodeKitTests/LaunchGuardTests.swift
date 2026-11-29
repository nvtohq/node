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
}

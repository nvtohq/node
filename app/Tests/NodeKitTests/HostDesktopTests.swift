import CommonCrypto
import Darwin
import XCTest
@testable import NodeKit

/// The host's VNC server is private API; these tests check that what the
/// code relies on is there on this macOS, and run the server itself (with
/// no machine behind it) to see it ask for the password and listen only on
/// loopback.
@MainActor
final class HostDesktopTests: XCTestCase {
    func testPasswordsAreEightUnambiguousCharacters() {
        var seen = Set<String>()
        for _ in 0..<200 {
            let p = HostDesktop.newPassword()
            XCTAssertEqual(p.count, 8)
            XCTAssertNil(p.rangeOfCharacter(from: CharacterSet(charactersIn: "0O1lIio")))
            seen.insert(p)
        }
        XCTAssertEqual(seen.count, 200)
    }

    func testPasswordIsKeptWithTheMachine() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("host-desktop-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let bundle = VMBundle(directory: dir)
        let first = try HostDesktop.password(for: bundle)
        XCTAssertEqual(try HostDesktop.password(for: bundle), first)
        let mode = try FileManager.default.attributesOfItem(atPath: bundle.desktopPassword.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
    }

    func testServerAsksForThePasswordOnLoopbackOnly() async throws {
        if let why = HostDesktop.unavailableReason { throw XCTSkip(why) }
        let port = UInt16.random(in: 40000...49000)
        let password = HostDesktop.newPassword()
        let desktop = try await HostDesktop.start(.init(port: port, password: password), machine: nil, timeout: 2)
        defer { desktop.stop() }
        XCTAssertEqual(desktop.port, port)
        // Every listening socket is bound to lo0.
        let restriction = HostDesktop.restrictToLoopback(port: port)
        XCTAssertTrue(restriction.complete, "\(restriction)")
        XCTAssertGreaterThan(restriction.listeners, 0)

        let result = try await Task.detached { try Self.vncLogin(port: port, password: password) }.value
        XCTAssertEqual(result.types, [2], "only VNC authentication is offered")
        XCTAssertTrue(result.accepted)
        let wrong = try await Task.detached { try Self.vncLogin(port: port, password: "wrong-pw") }.value
        XCTAssertFalse(wrong.accepted)
    }

    /// Made-up sockets: fd -> (family, port, listening, binds).
    struct FakeSocket { var family: Int32; var port: UInt16; var listening = true; var binds = true }

    nonisolated static func sockets(_ table: [Int32: FakeSocket], bound: @escaping @Sendable (Int32) -> Void = { _ in }) -> HostDesktop.Sockets {
        HostDesktop.Sockets(
            descriptors: { Array(0..<Int32(16)) },
            local: { fd in table[fd].map { ($0.family, $0.port) } },
            listening: { fd in table[fd]?.listening ?? false },
            bind: { fd, family, interface in
                guard let s = table[fd], s.family == family, interface == 1 else { return false }
                if s.binds { bound(fd) }
                return s.binds
            })
    }

    func testEveryListenerMustBeRestricted() {
        // IPv6 and IPv4 listeners on the port, both bound.
        let both = Self.sockets([3: .init(family: AF_INET6, port: 25901), 4: .init(family: AF_INET, port: 25901)])
        XCTAssertEqual(HostDesktop.restrictToLoopback(port: 25901, sockets: both, loopback: 1), .init(listeners: 2, restricted: 2))
        XCTAssertTrue(HostDesktop.restrictToLoopback(port: 25901, sockets: both, loopback: 1).complete)

        // The IPv4 one cannot be bound: the server would still be open on
        // every interface over IPv4, so it is not restricted.
        let half = Self.sockets([3: .init(family: AF_INET6, port: 25901), 4: .init(family: AF_INET, port: 25901, binds: false)])
        let r = HostDesktop.restrictToLoopback(port: 25901, sockets: half, loopback: 1)
        XCTAssertEqual(r, .init(listeners: 2, restricted: 1))
        XCTAssertFalse(r.complete)
    }

    func testViewersOtherPortsAndOtherFamiliesAreNotListeners() {
        let table: [Int32: FakeSocket] = [
            3: .init(family: AF_INET6, port: 25901),
            // A viewer's connection on the same port, unbindable: not counted.
            5: .init(family: AF_INET6, port: 25901, listening: false, binds: false),
            // Another listener of this process.
            6: .init(family: AF_INET, port: 22022, binds: false),
            // A Unix socket cannot carry a port, but should one look like it.
            7: .init(family: AF_UNIX, port: 25901, binds: false),
        ]
        let r = HostDesktop.restrictToLoopback(port: 25901, sockets: Self.sockets(table), loopback: 1)
        XCTAssertEqual(r, .init(listeners: 1, restricted: 1))
        XCTAssertTrue(r.complete)
    }

    func testNothingFoundOrNoLoopbackIsNotRestricted() {
        let none = HostDesktop.restrictToLoopback(port: 25901, sockets: Self.sockets([:]), loopback: 1)
        XCTAssertEqual(none, .init(listeners: 0, restricted: 0))
        XCTAssertFalse(none.complete)
        let noLoopback = HostDesktop.restrictToLoopback(port: 25901, sockets: Self.sockets([3: .init(family: AF_INET6, port: 25901)]), loopback: 0)
        XCTAssertEqual(noLoopback, .init(listeners: 1, restricted: 0))
        XCTAssertFalse(noLoopback.complete)
    }

    /// The real descriptor table: a socket of the test's own that listens
    /// on all interfaces is found and bound to lo0.
    func testRealSocketsAreFoundAndBound() throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(listener) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = INADDR_ANY
        addr.sin_port = 0
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        XCTAssertEqual(Darwin.listen(listener, 1), 0)
        var bound = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        _ = withUnsafeMutablePointer(to: &bound) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listener, $0, &length) } }
        let port = try XCTUnwrap(HostDesktop.localPort(bound))
        let r = HostDesktop.restrictToLoopback(port: port)
        XCTAssertEqual(r, .init(listeners: 1, restricted: 1))
        var index: UInt32 = 0
        var indexLength = socklen_t(MemoryLayout<UInt32>.size)
        XCTAssertEqual(getsockopt(listener, IPPROTO_IP, IP_BOUND_IF, &index, &indexLength), 0)
        XCTAssertEqual(index, if_nametoindex("lo0"))
    }

    func testBusyPortIsReported() async throws {
        if let why = HostDesktop.unavailableReason { throw XCTSkip(why) }
        let holder = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(holder) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(holder, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        Darwin.listen(holder, 1)
        var bound = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        _ = withUnsafeMutablePointer(to: &bound) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(holder, $0, &length) } }
        let port = try XCTUnwrap(HostDesktop.localPort(bound))
        do {
            let desktop = try await HostDesktop.start(.init(port: port, password: "abcdefgh"), machine: nil, timeout: 0.5)
            desktop.stop()
            XCTFail("started on a port in use")
        } catch HostDesktop.Failure.notStarted {}
    }

    /// The client half of RFB 3.8 up to the security result.
    nonisolated static func vncLogin(port: UInt16, password: String) throws -> (types: [UInt8], accepted: Bool) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = port.bigEndian
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard ok == 0 else { throw POSIXError(.ECONNREFUSED) }
        func read(_ n: Int) -> [UInt8]? {
            var out = [UInt8]()
            while out.count < n {
                var buf = [UInt8](repeating: 0, count: n - out.count)
                let got = recv(fd, &buf, buf.count, 0)
                if got <= 0 { return nil }
                out += buf[0..<got]
            }
            return out
        }
        func write(_ bytes: [UInt8]) { _ = bytes.withUnsafeBytes { send(fd, $0.baseAddress, bytes.count, 0) } }
        guard let version = read(12), String(decoding: version, as: UTF8.self).hasPrefix("RFB 003.") else { throw POSIXError(.EPROTO) }
        write(Array("RFB 003.008\n".utf8))
        guard let count = read(1), let types = read(Int(count[0])) else { throw POSIXError(.EPROTO) }
        guard types.contains(2) else { return (types, false) }
        write([2])
        guard let challenge = read(16) else { throw POSIXError(.EPROTO) }
        write(desResponse(password: password, challenge: challenge))
        // A wrong password closes the connection without a result.
        guard let result = read(4) else { return (types, false) }
        return (types, result == [0, 0, 0, 0])
    }

    /// VNC authentication: the challenge encrypted with DES, keyed by the
    /// first eight bytes of the password with each byte's bits reversed.
    nonisolated static func desResponse(password: String, challenge: [UInt8]) -> [UInt8] {
        var key = [UInt8](repeating: 0, count: 8)
        for (i, b) in password.utf8.prefix(8).enumerated() {
            var r: UInt8 = 0
            for bit in 0..<8 { r = r << 1 | (b >> bit) & 1 }
            key[i] = r
        }
        var out = [UInt8](repeating: 0, count: 16)
        var moved = 0
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionECBMode), key, 8, nil, challenge, 16, &out, 16, &moved)
        return out
    }
}

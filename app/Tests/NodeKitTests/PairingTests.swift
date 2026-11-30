import XCTest
@testable import NodeKit

/// A stand-in for the platform's pairing API, served through URLProtocol so
/// that nothing leaves the process.
final class PairingStub: URLProtocol {
    struct Seen: Sendable {
        let method: String
        let path: String
        let secret: String?
        let body: Data
    }
    typealias Handler = @Sendable (Seen) -> (Int, Any?)

    private static let lock = NSLock()
    nonisolated(unsafe) private static var handler: Handler = { _ in (500, nil) }
    nonisolated(unsafe) private static var seen: [Seen] = []
    /// Which test's sessions are served. A flow an earlier test stopped can
    /// still have a request on its way; it is refused, not served by (and
    /// counted in) the next test's platform.
    nonisolated(unsafe) private static var generation = 0
    private static let generationHeader = "X-Stub-Generation"

    static func serve(_ handler: @escaping Handler) {
        lock.lock(); defer { lock.unlock() }
        self.handler = handler
        seen = []
        generation += 1
    }

    static var requests: [Seen] {
        lock.lock(); defer { lock.unlock() }
        return seen
    }

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [PairingStub.self]
        lock.lock()
        config.httpAdditionalHeaders = [generationHeader: String(generation)]
        lock.unlock()
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buffer, maxLength: buffer.count)
                if n <= 0 { break }
                body.append(buffer, count: n)
            }
            stream.close()
        }
        let seen = Seen(method: request.httpMethod ?? "GET", path: request.url?.path ?? "",
                        secret: request.value(forHTTPHeaderField: "X-Pairing-Secret"), body: body)
        Self.lock.lock()
        let current = request.value(forHTTPHeaderField: Self.generationHeader) == String(Self.generation)
        if current { Self.seen.append(seen) }
        let handler = Self.handler
        Self.lock.unlock()
        guard current else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        let (status, json) = handler(seen)
        if status < 0 {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if let json { client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: json)) }
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// The platform's side of a few pairings, as the contract has it.
final class FakePlatform: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var created = 0
    /// What GET answers for each pairing, in turn; the last one repeats.
    var script: [String: [String]] = [:]
    var expiresIn: TimeInterval = 600
    var token = "enroll-token-SECRET-1"
    var unreachable = false
    /// So many requests for a new pairing are refused as rate limited.
    var refuseCreates = 0
    /// So many confirmations are carried out, but their answer is lost.
    var loseConfirmReplies = 0
    /// So many confirmations are answered with something garbled.
    var garbleConfirmReplies = 0
    /// What a confirmation is refused with, if it is.
    var refuseConfirm: (Int, Any)?
    /// The pairings confirmed, and the device key each confirmation named.
    private(set) var confirmed: Set<String> = []
    private(set) var confirmKeys: [String?] = []

    static func pollSecret(_ n: Int) -> String { "poll-secret-\(n)-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }
    static func qrSecret(_ n: Int) -> String { "qr-secret-\(n)-BBBBBBBBBBBBBBBB" }
    static func code(_ n: Int) -> String { "KQ7M-4TX\(n)" }

    private func iso(_ date: Date) -> String { ISO8601DateFormatter().string(from: date) }

    func handle(_ r: PairingStub.Seen) -> (Int, Any?) {
        lock.lock(); defer { lock.unlock() }
        if unreachable { return (-1, nil) }
        let parts = r.path.split(separator: "/").map(String.init) // v1, pairings, id?, action?
        guard parts.count >= 2, parts[0] == "v1", parts[1] == "pairings" else { return (404, ["error": "not_found"]) }
        if parts.count == 2, r.method == "POST" {
            if refuseCreates > 0 { refuseCreates -= 1; return (429, ["error": "rate_limited"]) }
            created += 1
            let n = created
            return (201, ["id": "pairing-\(n)", "poll_secret": Self.pollSecret(n), "qr_secret": Self.qrSecret(n),
                          "code": Self.code(n), "pair_url": "https://app.nvto.com/pair#s=\(Self.qrSecret(n))",
                          "expires_at": iso(Date().addingTimeInterval(expiresIn))])
        }
        let id = parts[2]
        guard let n = Int(id.dropFirst("pairing-".count)), r.secret == Self.pollSecret(n) else { return (404, ["error": "not_found"]) }
        if parts.count == 3, r.method == "GET" {
            var steps = script[id] ?? ["pending"]
            let status = steps.count > 1 ? steps.removeFirst() : steps[0]
            script[id] = steps
            var reply: [String: Any] = ["status": status, "expires_at": iso(Date().addingTimeInterval(expiresIn))]
            if status == "approved" { reply["account"] = "p•••@gmail.com" }
            return (200, reply)
        }
        if parts.count == 4, r.method == "POST", parts[3] == "confirm" {
            let body = (try? JSONSerialization.jsonObject(with: r.body)) as? [String: Any]
            confirmKeys.append(body?["public_key"] as? String)
            if let refusal = refuseConfirm { return refusal }
            // As the platform does: a retry of a confirmation gets the same token.
            confirmed.insert(id)
            if loseConfirmReplies > 0 { loseConfirmReplies -= 1; return (-1, nil) }
            if garbleConfirmReplies > 0 { garbleConfirmReplies -= 1; return (200, ["unexpected": true]) }
            return (200, ["enroll_token": token, "expires_at": iso(Date().addingTimeInterval(1800))])
        }
        if parts.count == 4, r.method == "POST", parts[3] == "cancel" {
            script[id] = ["cancelled"]
            return (204, nil)
        }
        return (404, ["error": "not_found"])
    }
}

@MainActor
final class PairingTests: XCTestCase {
    private var platform = FakePlatform()
    private var logs: [String] = []
    private let machine = PairingMachine(name: "Studio of P", chip: "Apple M2 Max", memoryGB: 32, cpuCores: 12, macos: "15.5")

    override func setUp() async throws {
        platform = FakePlatform()
        logs = []
        let platform = platform
        PairingStub.serve { platform.handle($0) }
    }

    private var client: PairingClient {
        PairingClient(base: URL(string: "https://app.nvto.com")!, session: PairingStub.session())
    }

    private func flow(now: @escaping () -> Date = Date.init, deviceKey: String? = nil) -> PairingFlow {
        var timing = PairingFlow.Timing()
        timing.poll = 0.01
        timing.busy = 0.01
        timing.rateLimited = 0.01
        timing.confirmRetries = [0.01, 0.01, 0.01]
        let machine = machine
        return PairingFlow(client: client, machine: { machine }, deviceKey: { deviceKey }, timing: timing, now: now, log: { [weak self] in self?.logs.append($0) })
    }

    /// Waits until condition holds, or fails.
    private func until(_ what: String, timeout: TimeInterval = 5, _ condition: () -> Bool) async {
        let end = Date().addingTimeInterval(timeout)
        while !condition() {
            if Date() > end { XCTFail("timed out waiting for \(what)"); return }
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
    }

    private func ticket(of flow: PairingFlow) -> PairingTicket? {
        switch flow.state {
        case .waiting(let t), .approved(let t, _), .confirming(let t, _): return t
        default: return nil
        }
    }

    private func isApproved(_ flow: PairingFlow) -> Bool {
        if case .approved = flow.state { return true }
        return false
    }

    // MARK: - The client

    func testCreatingAPairingSendsThisMacAndReadsTheTicket() async throws {
        let ticket = try await client.create(machine)
        XCTAssertEqual(ticket.id, "pairing-1")
        XCTAssertEqual(ticket.code, "KQ7M-4TX1")
        XCTAssertEqual(ticket.qrSecret, FakePlatform.qrSecret(1))
        XCTAssertEqual(ticket.pollSecret, FakePlatform.pollSecret(1))
        XCTAssertEqual(ticket.pairURL.absoluteString, "https://app.nvto.com/pair#s=\(FakePlatform.qrSecret(1))")
        XCTAssertEqual(ticket.pairPage, "app.nvto.com/pair")
        XCTAssertGreaterThan(ticket.expiresAt, Date().addingTimeInterval(500))

        let request = try XCTUnwrap(PairingStub.requests.first)
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.path, "/v1/pairings")
        XCTAssertNil(request.secret)
        let body = try XCTUnwrap(JSONSerialization.jsonObject(with: request.body) as? [String: Any])
        XCTAssertEqual(body["name"] as? String, "Studio of P")
        XCTAssertEqual(body["chip"] as? String, "Apple M2 Max")
        XCTAssertEqual(body["memory_gb"] as? Int, 32)
        XCTAssertEqual(body["cpu_cores"] as? Int, 12)
        XCTAssertEqual(body["macos"] as? String, "15.5")
        XCTAssertEqual(Set(body.keys), ["name", "chip", "memory_gb", "cpu_cores", "macos"])
    }

    func testThisMacIsDescribedWithinTheLimits() {
        let mac = PairingMachine.thisMac()
        XCTAssertFalse(mac.name.isEmpty)
        XCTAssertFalse(mac.chip.isEmpty)
        XCTAssertGreaterThan(mac.memoryGB, 0)
        XCTAssertGreaterThan(mac.cpuCores, 0)
        XCTAssertFalse(mac.macos.isEmpty)
        let long = PairingMachine(name: String(repeating: "n", count: 100), chip: String(repeating: "c", count: 100), memoryGB: 8, cpuCores: 8, macos: String(repeating: "m", count: 50))
        XCTAssertEqual(long.name.count, 64)
        XCTAssertEqual(long.chip.count, 64)
        XCTAssertEqual(long.macos.count, 32)
    }

    func testTimesWithFractionalSecondsAndOffsetsAreRead() throws {
        struct T: Decodable { let at: Date }
        for s in ["2026-11-28T10:00:00Z", "2026-11-28T10:00:00.123456789Z", "2026-11-28T11:00:00+01:00"] {
            let t = try PairingClient.decoder.decode(T.self, from: Data("{\"at\":\"\(s)\"}".utf8))
            XCTAssertEqual(t.at.timeIntervalSince1970, 1_795_860_000, accuracy: 1, s)
        }
    }

    func testRefusalsAreTold() async {
        PairingStub.serve { _ in (429, ["error": "rate_limited"]) }
        do { _ = try await client.create(machine); XCTFail("created") } catch { XCTAssertEqual(error as? PairingError, .rateLimited) }
        PairingStub.serve { _ in (503, ["error": "busy"]) }
        do { _ = try await client.create(machine); XCTFail("created") } catch { XCTAssertEqual(error as? PairingError, .busy) }
    }

    func testThePollSecretIsSentOnEveryCallAboutThePairing() async throws {
        let ticket = try await client.create(machine)
        _ = try await client.status(ticket)
        _ = try await client.confirm(ticket)
        try await client.cancel(ticket)
        let about = PairingStub.requests.dropFirst()
        XCTAssertEqual(about.map(\.method), ["GET", "POST", "POST"])
        XCTAssertEqual(about.map(\.path), ["/v1/pairings/pairing-1", "/v1/pairings/pairing-1/confirm", "/v1/pairings/pairing-1/cancel"])
        XCTAssertTrue(about.allSatisfy { $0.secret == FakePlatform.pollSecret(1) })
        // Nothing secret travels in the address.
        XCTAssertFalse(about.contains { $0.path.contains("secret") })
    }

    func testAWrongSecretIsNotFound() async throws {
        let ticket = try await client.create(machine)
        let forged = PairingTicket(id: ticket.id, pollSecret: "guess", qrSecret: ticket.qrSecret, code: ticket.code, pairURL: ticket.pairURL, expiresAt: ticket.expiresAt)
        do { _ = try await client.status(forged); XCTFail("answered") } catch { XCTAssertEqual(error as? PairingError, .notFound) }
    }

    /// A refusal carries the platform's own words, from its error shape
    /// {"error": {"code", "message"}}.
    func testARefusalCarriesThePlatformsMessage() async throws {
        let ticket = try await client.create(machine)
        PairingStub.serve { _ in (409, ["error": ["code": "not_approved", "message": "this pairing is not approved"]]) }
        do { _ = try await client.confirm(ticket); XCTFail("confirmed") } catch {
            XCTAssertEqual(error as? PairingError, .refused(status: 409, reason: "this pairing is not approved"))
        }
    }

    // MARK: - The flow

    func testPendingThenApprovedThenConfirmGivesTheToken() async {
        platform.script["pairing-1"] = ["pending", "pending", "approved"]
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("the code") { ticket(of: flow) != nil }
        XCTAssertEqual(ticket(of: flow)?.code, "KQ7M-4TX1")
        XCTAssertFalse(flow.codeChanged)
        await until("approval") { isApproved(flow) }
        XCTAssertEqual(flow.state, .approved(ticket(of: flow)!, account: "p•••@gmail.com"))
        flow.confirm()
        await until("the token") { !tokens.isEmpty }
        XCTAssertEqual(tokens, [platform.token])
        XCTAssertEqual(flow.state, .confirmed)
        XCTAssertFalse(flow.running)
        XCTAssertEqual(platform.created, 1)
        // Polling stopped with the confirmation.
        let count = PairingStub.requests.count
        try? await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(PairingStub.requests.count, count)
        XCTAssertTrue(PairingStub.requests.dropFirst().allSatisfy { $0.secret == FakePlatform.pollSecret(1) })
    }

    /// The platform carried out the confirmation, but its answer was lost:
    /// the app asks again and gets the token, without a new pairing.
    func testALostConfirmReplyIsAskedAgainForTheSameToken() async {
        platform.script["pairing-1"] = ["approved"]
        platform.loseConfirmReplies = 2
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("the token") { !tokens.isEmpty }
        XCTAssertEqual(tokens, [platform.token])
        XCTAssertEqual(flow.state, .confirmed)
        XCTAssertNil(flow.message)
        XCTAssertEqual(platform.created, 1)
        let confirms = PairingStub.requests.filter { $0.path == "/v1/pairings/pairing-1/confirm" }
        XCTAssertEqual(confirms.count, 3)
        XCTAssertTrue(confirms.allSatisfy { $0.secret == FakePlatform.pollSecret(1) })
        XCTAssertFalse(PairingStub.requests.contains { $0.path.hasSuffix("/cancel") })
    }

    func testAGarbledConfirmReplyIsAskedAgain() async {
        platform.script["pairing-1"] = ["approved"]
        platform.garbleConfirmReplies = 1
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("the token") { !tokens.isEmpty }
        XCTAssertEqual(tokens, [platform.token])
        XCTAssertEqual(platform.created, 1)
    }

    /// Retries used up: the same pairing stays, and Confirm can be chosen
    /// again, which gets the token.
    func testConfirmIsOfferedAgainWhenNoAnswerComes() async {
        platform.script["pairing-1"] = ["approved"]
        platform.loseConfirmReplies = 4 // the first and three retries
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("Confirm offered again") { flow.message != nil }
        XCTAssertTrue(isApproved(flow))
        XCTAssertEqual(ticket(of: flow)?.id, "pairing-1")
        XCTAssertEqual(tokens, [])
        flow.confirm()
        await until("the token") { !tokens.isEmpty }
        XCTAssertEqual(tokens, [platform.token])
        XCTAssertEqual(platform.created, 1)
        XCTAssertEqual(PairingStub.requests.filter { $0.path == "/v1/pairings/pairing-1/confirm" }.count, 5)
    }

    /// A definite refusal is not asked again: a new pairing is offered.
    func testARefusedConfirmationStartsANewPairing() async {
        platform.script["pairing-1"] = ["approved"]
        platform.refuseConfirm = (409, ["error": ["code": "enroll_token_used", "message": "its enroll token has been used"]])
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("the second pairing") { ticket(of: flow)?.id == "pairing-2" }
        XCTAssertEqual(PairingStub.requests.filter { $0.path == "/v1/pairings/pairing-1/confirm" }.count, 1)
        XCTAssertEqual(tokens, [])
        XCTAssertNotNil(flow.message)
        flow.stop()
    }

    func testTheDeviceKeyIsSentWithEveryConfirmation() async {
        let key = Data(repeating: 7, count: 32).base64EncodedString()
        platform.script["pairing-1"] = ["approved"]
        platform.loseConfirmReplies = 1
        let flow = flow(deviceKey: key)
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("the token") { !tokens.isEmpty }
        XCTAssertEqual(platform.confirmKeys, [key, key])
    }

    func testAPairingAfterEnrollingAsksForTheNewKey() async {
        // Unpaired after enrolling: the core made a new key, which the next
        // confirmation must name, not the one the first enrollment used.
        platform.script["pairing-1"] = ["approved"]
        platform.script["pairing-2"] = ["approved"]
        let keys = KeySource()
        var timing = PairingFlow.Timing()
        timing.poll = 0.01
        let machine = machine
        let flow = PairingFlow(client: client, machine: { machine }, deviceKey: { await keys.next() }, timing: timing, log: { _ in })
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("the token") { tokens.count == 1 }
        flow.abandon()
        flow.start()
        await until("the second approval") { isApproved(flow) }
        flow.confirm()
        await until("the second token") { tokens.count == 2 }
        XCTAssertEqual(platform.confirmKeys, ["key-1", "key-2"])
        flow.stop()
    }

    func testMayRetryConfirm() {
        for error: PairingError in [.unreachable("timed out"), .badReply, .busy, .refused(status: 502, reason: nil)] {
            XCTAssertTrue(PairingFlow.mayRetryConfirm(error), "\(error)")
        }
        for error: PairingError in [.notFound, .refused(status: 409, reason: "used"), .refused(status: 400, reason: nil)] {
            XCTAssertFalse(PairingFlow.mayRetryConfirm(error), "\(error)")
        }
    }

    func testAnExpiredPairingIsReplaced() async {
        platform.script["pairing-1"] = ["pending", "expired"]
        let flow = flow()
        flow.start()
        await until("the second pairing") { ticket(of: flow)?.id == "pairing-2" }
        XCTAssertTrue(flow.codeChanged)
        XCTAssertEqual(ticket(of: flow)?.code, "KQ7M-4TX2")
        flow.stop()
    }

    /// Codes that keep expiring with nobody approving stop after three:
    /// no more requests until the owner asks for a new code.
    func testCodesStopAfterThreeUnused() async {
        for n in 1...5 { platform.script["pairing-\(n)"] = ["pending", "expired"] }
        let flow = flow()
        flow.start()
        await until("paused") { flow.state == .paused }
        XCTAssertFalse(flow.running)
        let made = platform.created
        try? await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(platform.created, made, "a code was asked for while paused")
        flow.start() // the window shown again does not start it
        XCTAssertEqual(flow.state, .paused)
        flow.resume()
        await until("a new code") { ticket(of: flow) != nil }
        flow.stop()
    }

    /// An approval resets the count: a code used is not an unused one.
    func testAnApprovalResetsTheUnusedCount() async {
        platform.script["pairing-1"] = ["pending", "expired"]
        platform.script["pairing-2"] = ["pending", "expired"]
        platform.script["pairing-3"] = ["approved"]
        let flow = flow()
        flow.start()
        await until("approved") { if case .approved = flow.state { return true } else { return false } }
        flow.notMe()
        await until("a new code after Not me") { ticket(of: flow)?.id == "pairing-4" }
        XCTAssertNotEqual(flow.state, .paused)
        flow.stop()
    }

    func testACancelledPairingIsReplaced() async {
        platform.script["pairing-1"] = ["cancelled"]
        let flow = flow()
        flow.start()
        await until("the second pairing") { ticket(of: flow)?.id == "pairing-2" }
        XCTAssertTrue(flow.codeChanged)
        flow.stop()
    }

    func testAPairingPastItsTimeIsReplacedWithoutAsking() async {
        platform.expiresIn = 600
        var clock = Date()
        let flow = flow(now: { clock })
        flow.start()
        await until("the first pairing") { ticket(of: flow)?.id == "pairing-1" }
        clock = clock.addingTimeInterval(3600)
        // Every pairing the fake platform makes expires by this clock, so
        // the second is replaced in turn within a poll or two: a slow runner
        // can miss it while it is current. That a new one was asked for, and
        // why, is what counts.
        await until("a second pairing") { platform.created >= 2 }
        XCTAssertTrue(logs.contains { $0.contains("pairing-1 expired; starting a new one") }, "\(logs)")
        flow.stop()
    }

    func testNotMeCancelsAndStartsANewPairing() async {
        platform.script["pairing-1"] = ["approved"]
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        flow.notMe()
        await until("the second pairing") { ticket(of: flow)?.id == "pairing-2" }
        XCTAssertTrue(flow.codeChanged)
        let calls = PairingStub.requests.map { "\($0.method) \($0.path)" }
        let cancel = calls.firstIndex(of: "POST /v1/pairings/pairing-1/cancel")
        XCTAssertNotNil(cancel)
        XCTAssertFalse(calls.contains("POST /v1/pairings/pairing-1/confirm"))
        // The cancel went before the new pairing was asked for.
        let creates = calls.indices.filter { calls[$0] == "POST /v1/pairings" }
        XCTAssertEqual(creates.count, 2)
        XCTAssertLessThan(cancel!, creates[1])
        flow.stop()
        XCTAssertEqual(tokens, [])
    }

    func testNetworkFailuresAreToldAfterAFewAndThenCleared() async {
        let flow = flow()
        flow.start()
        await until("the first pairing") { ticket(of: flow) != nil }
        platform.unreachable = true
        await until("being told") { flow.unreachable }
        // The pairing on screen stays.
        XCTAssertEqual(ticket(of: flow)?.id, "pairing-1")
        platform.unreachable = false
        await until("recovering") { !flow.unreachable }
        XCTAssertEqual(ticket(of: flow)?.id, "pairing-1")
        flow.stop()
    }

    func testStoppingStopsPollingAndStartingResumesTheSamePairing() async {
        let flow = flow()
        flow.start()
        await until("the first pairing") { ticket(of: flow) != nil }
        flow.stop()
        try? await Task.sleep(nanoseconds: 30_000_000)
        let count = PairingStub.requests.count
        try? await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(PairingStub.requests.count, count)
        flow.start()
        await until("polling again") { PairingStub.requests.count > count + 2 }
        XCTAssertEqual(platform.created, 1)
        flow.stop()
    }

    func testARateLimitIsShownAndRetried() async {
        platform.refuseCreates = 2
        let flow = flow()
        flow.start()
        await until("being told") { if case .blocked = flow.state { return true }; return false }
        await until("a pairing") { ticket(of: flow) != nil }
        flow.stop()
    }

    func testNothingSecretIsLoggedOrPrinted() async {
        platform.script["pairing-1"] = ["pending", "approved"]
        platform.script["pairing-2"] = ["expired"]
        let flow = flow()
        var tokens: [String] = []
        flow.onEnrollToken = { tokens.append($0) }
        flow.start()
        await until("approval") { isApproved(flow) }
        let shown = ticket(of: flow)!
        flow.notMe()
        await until("the second pairing") { ticket(of: flow)?.id == "pairing-2" }
        await until("the third pairing") { ticket(of: flow)?.id == "pairing-3" }
        platform.unreachable = true
        await until("being told") { flow.unreachable }
        platform.unreachable = false
        platform.script["pairing-3"] = ["approved"]
        await until("approval") { isApproved(flow) }
        flow.confirm()
        await until("the token") { !tokens.isEmpty }
        XCTAssertFalse(logs.isEmpty)

        var secrets = [platform.token]
        for n in 1...3 {
            secrets += [FakePlatform.pollSecret(n), FakePlatform.qrSecret(n), FakePlatform.code(n), FakePlatform.code(n).replacingOccurrences(of: "-", with: "")]
        }
        var printed = logs
        printed.append(String(describing: shown))
        printed.append(String(reflecting: shown))
        var dumped = ""
        dump(shown, to: &dumped)
        printed.append(dumped)
        printed.append(String(describing: flow.state))
        printed.append(String(describing: PairingFlow.State.waiting(shown)))
        printed.append(String(reflecting: PairingFlow.State.approved(shown, account: "p•••@gmail.com")))
        for line in printed {
            for secret in secrets {
                XCTAssertFalse(line.contains(secret), "\(line) gives away a secret")
            }
        }
    }
}

private actor KeySource {
    private var n = 0
    func next() -> String? {
        n += 1
        return "key-\(n)"
    }
}

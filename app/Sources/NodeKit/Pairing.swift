import Combine
import Foundation
import SystemConfiguration

// Pairing: the owner adds this Mac to their account without signing in to
// NVTO on it. The app asks the platform for a pairing and shows its QR code
// and short code; the owner, signed in on a phone or another computer,
// approves it there; this Mac then asks whether the account shown is theirs,
// and only a click here completes it, giving an ordinary enroll token that
// is used exactly as a pasted enroll code is.
//
// Secrets: the poll secret is the only thing that can fetch the enroll
// token, so it stays in this process's memory, never shown and never
// written anywhere. The QR secret and the code are shown on screen but are
// still never logged; neither is the enroll token.

/// What the owner is shown of this Mac when they approve the pairing.
public struct PairingMachine: Codable, Sendable, Equatable {
    public var name: String
    public var chip: String
    public var memoryGB: Int
    public var cpuCores: Int
    public var macos: String

    enum CodingKeys: String, CodingKey {
        case name, chip, macos
        case memoryGB = "memory_gb"
        case cpuCores = "cpu_cores"
    }

    /// Strings are cut to the lengths the platform accepts.
    public init(name: String, chip: String, memoryGB: Int, cpuCores: Int, macos: String) {
        self.name = String(name.prefix(64))
        self.chip = String(chip.prefix(64))
        self.memoryGB = memoryGB
        self.cpuCores = cpuCores
        self.macos = String(macos.prefix(32))
    }

    /// This Mac. It reads only local settings (no name lookup on the
    /// network), but is still best called off the main thread.
    public static func thisMac() -> PairingMachine {
        let info = ProcessInfo.processInfo
        let v = info.operatingSystemVersion
        let macos = v.patchVersion == 0 ? "\(v.majorVersion).\(v.minorVersion)" : "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        return PairingMachine(
            name: computerName(),
            chip: sysctlString("machdep.cpu.brand_string") ?? "Apple silicon",
            memoryGB: Int(info.physicalMemory >> 30),
            cpuCores: info.processorCount,
            macos: macos)
    }

    /// The name in System Settings › General › Sharing.
    static func computerName() -> String {
        if let name = SCDynamicStoreCopyComputerName(nil, nil) as String?, !name.isEmpty { return name }
        return Host.current().localizedName ?? "Mac"
    }

    static func sysctlString(_ name: String) -> String? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return nil }
        let s = String(cString: buffer).trimmingCharacters(in: .whitespaces)
        return s.isEmpty ? nil : s
    }
}

/// A pairing the platform has started for this Mac. Its description says
/// nothing secret, so it cannot leak into a log by being printed.
public struct PairingTicket: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let id: String
    /// Only this lets anyone fetch the enroll token. Never shown or logged.
    let pollSecret: String
    public let qrSecret: String
    /// As the platform gives it, with the dash: "KQ7M-4TXD".
    public let code: String
    /// What the QR code holds.
    public let pairURL: URL
    public internal(set) var expiresAt: Date

    public init(id: String, pollSecret: String, qrSecret: String, code: String, pairURL: URL, expiresAt: Date) {
        self.id = id
        self.pollSecret = pollSecret
        self.qrSecret = qrSecret
        self.code = code
        self.pairURL = pairURL
        self.expiresAt = expiresAt
    }

    public var description: String { "pairing \(id)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["id": id, "expiresAt": expiresAt]) }

    /// Where a signed-in owner enters the code by hand: the pair page of
    /// the platform that gave the QR code ("app.nvto.com/pair").
    public var pairPage: String {
        guard let host = pairURL.host else { return "app.nvto.com/pair" }
        return host + (pairURL.port.map { ":\($0)" } ?? "") + "/pair"
    }
}

public struct PairingStatusReply: Sendable, Equatable {
    public enum Status: String, Sendable {
        case pending, approved, confirmed, cancelled, expired
    }
    public let status: Status
    /// Masked: "p•••@gmail.com". Only when approved.
    public let account: String?
    public let expiresAt: Date?
}

public enum PairingError: Error, Equatable, CustomStringConvertible {
    /// 429: too many pairings started from this network.
    case rateLimited
    /// 503: too many pairings waiting on the platform.
    case busy
    /// 404: no such pairing (or it is no longer this Mac's to ask about).
    case notFound
    case refused(status: Int, reason: String?)
    case unreachable(String)
    case badReply

    public var description: String {
        switch self {
        case .rateLimited: return "too many pairing requests from this network"
        case .busy: return "NVTO is busy"
        case .notFound: return "the pairing is no longer valid"
        case .refused(let status, let reason): return reason.map { "NVTO refused (\($0))" } ?? "NVTO refused (HTTP \(status))"
        case .unreachable(let why): return "NVTO could not be reached (\(why))"
        case .badReply: return "NVTO gave an answer the app does not understand"
        }
    }
}

/// The pairing calls of the platform's API.
public struct PairingClient: Sendable {
    public let base: URL
    let session: URLSession

    public init(base: URL, session: URLSession = .shared) {
        self.base = base
        self.session = session
    }

    static let secretHeader = "X-Pairing-Secret"

    /// POST /v1/pairings.
    public func create(_ machine: PairingMachine) async throws -> PairingTicket {
        var request = URLRequest(url: base.appendingPathComponent("v1/pairings"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(machine)
        let data = try await send(request, expect: [200, 201])
        struct Reply: Decodable {
            let id, poll_secret, qr_secret, code, pair_url: String
            let expires_at: Date
        }
        guard let r = try? Self.decoder.decode(Reply.self, from: data), let url = URL(string: r.pair_url),
              !r.id.isEmpty, !r.poll_secret.isEmpty else { throw PairingError.badReply }
        return PairingTicket(id: r.id, pollSecret: r.poll_secret, qrSecret: r.qr_secret, code: r.code, pairURL: url, expiresAt: r.expires_at)
    }

    /// GET /v1/pairings/{id}.
    public func status(_ ticket: PairingTicket) async throws -> PairingStatusReply {
        let data = try await send(request(ticket, method: "GET"), expect: [200])
        struct Reply: Decodable {
            let status: String
            let account: String?
            let expires_at: Date?
        }
        guard let r = try? Self.decoder.decode(Reply.self, from: data), let status = PairingStatusReply.Status(rawValue: r.status) else {
            throw PairingError.badReply
        }
        return PairingStatusReply(status: status, account: r.account, expiresAt: r.expires_at)
    }

    /// POST /v1/pairings/{id}/confirm: the enroll token. Asked again with
    /// the same ticket (and key), as when the answer was lost, the platform
    /// gives the same token while it is unused and unexpired. With a
    /// publicKey (base64 Ed25519, the key this Mac will enroll with) the
    /// token enrolls only that key.
    public func confirm(_ ticket: PairingTicket, publicKey: String? = nil) async throws -> String {
        var request = request(ticket, method: "POST", action: "confirm")
        if let publicKey { request.httpBody = try JSONEncoder().encode(["public_key": publicKey]) }
        let data = try await send(request, expect: [200, 201])
        struct Reply: Decodable { let enroll_token: String }
        guard let r = try? Self.decoder.decode(Reply.self, from: data), !r.enroll_token.isEmpty else { throw PairingError.badReply }
        return r.enroll_token
    }

    /// POST /v1/pairings/{id}/cancel.
    public func cancel(_ ticket: PairingTicket) async throws {
        _ = try await send(request(ticket, method: "POST", action: "cancel"), expect: [200, 204])
    }

    private func request(_ ticket: PairingTicket, method: String, action: String? = nil) -> URLRequest {
        var url = base.appendingPathComponent("v1/pairings").appendingPathComponent(ticket.id)
        if let action { url.appendPathComponent(action) }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(ticket.pollSecret, forHTTPHeaderField: Self.secretHeader)
        if method == "POST" {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data("{}".utf8)
        }
        return request
    }

    private func send(_ request: URLRequest, expect: Set<Int>) async throws -> Data {
        var request = request
        request.timeoutInterval = 15
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let data: Data, response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as URLError {
            if error.code == .cancelled { throw CancellationError() }
            // The code's words only: a URLError's description carries the
            // address asked for.
            throw PairingError.unreachable(Self.words(error.code))
        } catch {
            throw PairingError.unreachable("network error")
        }
        guard let http = response as? HTTPURLResponse else { throw PairingError.badReply }
        if expect.contains(http.statusCode) { return data }
        switch http.statusCode {
        case 429: throw PairingError.rateLimited
        case 503: throw PairingError.busy
        case 404: throw PairingError.notFound
        default:
            // The platform's errors are {"error": {"code": ..., "message": ...}}.
            struct Problem: Decodable {
                struct Detail: Decodable { let code: String?; let message: String? }
                let error: Detail?
            }
            let detail = (try? JSONDecoder().decode(Problem.self, from: data))?.error
            let reason = detail?.message ?? detail?.code
            throw PairingError.refused(status: http.statusCode, reason: reason.map { String($0.prefix(200)) })
        }
    }

    static func words(_ code: URLError.Code) -> String {
        switch code {
        case .notConnectedToInternet: return "not connected to the internet"
        case .timedOut: return "timed out"
        case .cannotFindHost, .dnsLookupFailed: return "address not found"
        case .cannotConnectToHost: return "connection refused"
        case .networkConnectionLost: return "connection lost"
        case .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateNotYetValid:
            return "secure connection failed"
        default: return "network error \(code.rawValue)"
        }
    }

    /// RFC 3339, with or without fractional seconds (Go writes them when
    /// they are not zero).
    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { d in
            let s = try d.singleValueContainer().decode(String.self)
            if let date = try? Date(s, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)) { return date }
            if let date = try? Date(s, strategy: Date.ISO8601FormatStyle()) { return date }
            throw DecodingError.dataCorrupted(.init(codingPath: d.codingPath, debugDescription: "not an RFC 3339 time"))
        }
        return decoder
    }()
}

/// The pairing step of the setup window: keeps a pairing on offer while it
/// is shown, follows it every two seconds, replaces it when it expires or
/// is cancelled, and hands the enroll token over once the owner confirms
/// on this Mac.
@MainActor
public final class PairingFlow: ObservableObject {
    public enum State: Equatable {
        case idle
        /// Asking the platform for a pairing.
        case starting
        /// The QR code and the code are shown; nobody has approved yet.
        case waiting(PairingTicket)
        /// Approved by a signed-in owner; this Mac asks whether the
        /// account is theirs.
        case approved(PairingTicket, account: String)
        case confirming(PairingTicket, account: String)
        /// The enroll token went to onEnrollToken.
        case confirmed
        /// The platform will not start a pairing now; it is asked again later.
        case blocked(String)
        /// No new codes are made: maxUnusedCodes expired in a row with no
        /// one approving one (nobody is at the window). resume() starts again.
        case paused
    }

    @Published public private(set) var state: State = .idle
    /// The code on screen replaced one that expired or was cancelled.
    @Published public private(set) var codeChanged = false
    /// Several requests in a row failed; still trying.
    @Published public private(set) var unreachable = false
    /// Something the owner should read, such as why a confirmation failed.
    @Published public private(set) var message: String?

    /// Called once, on the main actor, with the enroll token.
    public var onEnrollToken: ((String) -> Void)?

    public struct Timing: Sendable {
        public var poll: TimeInterval = 2
        public var rateLimited: TimeInterval = 60
        public var busy: TimeInterval = 30
        /// Failures in a row before the owner is told NVTO cannot be reached.
        public var unreachableAfter = 3
        /// How long to wait before each retry of a confirmation that got no
        /// answer; once they are used up, the owner may choose Confirm again.
        public var confirmRetries: [TimeInterval] = [1, 2, 4, 8]
        /// Codes that may expire unused in a row before no more are made: a
        /// Mac left at the setup window would otherwise ask the platform for
        /// a new code every ten minutes for as long as it runs.
        public var maxUnusedCodes = 3
        public init() {}
    }

    private let client: PairingClient
    private let machine: @Sendable () async -> PairingMachine
    private let deviceKey: @Sendable () async -> String?
    /// The key this Mac will enroll with, once asked for. Enrolling uses it
    /// up (the core keeps it as the node's key), so it is forgotten when the
    /// pairing is abandoned or an enrollment fails: a later pairing, after
    /// the Mac is unpaired, asks the core for its new one.
    private var knownDeviceKey: String??
    private let timing: Timing
    private let now: () -> Date
    private let log: (String) -> Void
    private var loop: Task<Void, Never>?
    private var ticket: PairingTicket?
    /// A pairing to cancel on the platform before the next is started.
    private var toCancel: PairingTicket?
    private var replacing = false
    private var failures = 0
    /// Codes that expired in a row with nobody approving one.
    private var unusedCodes = 0
    private var knownMachine: PairingMachine?

    public init(client: PairingClient,
                machine: @escaping @Sendable () async -> PairingMachine = { await Task.detached { PairingMachine.thisMac() }.value },
                deviceKey: @escaping @Sendable () async -> String? = { nil },
                timing: Timing = Timing(),
                now: @escaping () -> Date = Date.init,
                log: @escaping (String) -> Void = { NSLog("%@", $0) }) {
        self.client = client
        self.machine = machine
        self.deviceKey = deviceKey
        self.timing = timing
        self.now = now
        self.log = log
    }

    public var running: Bool { loop != nil }

    /// Starts (or resumes) offering a pairing. A pairing that has not
    /// expired is kept across stop and start, so that opening the window
    /// again does not use up the platform's allowance.
    public func start() {
        guard loop == nil else { return }
        if case .paused = state { return }
        if case .confirmed = state { state = .idle }
        if case .blocked = state { state = .idle }
        loop = Task { [weak self] in await self?.run() }
    }

    /// The owner asked for a new code after codes stopped (paused).
    public func resume() {
        guard case .paused = state else { return }
        unusedCodes = 0
        codeChanged = false
        state = .idle
        start()
    }

    /// A code expired unused: counts towards maxUnusedCodes, and past it
    /// stops making codes. Returns true when it stopped.
    private func expiredUnused() -> Bool {
        unusedCodes += 1
        guard unusedCodes >= timing.maxUnusedCodes else { return false }
        log("NVTO pairing: \(unusedCodes) codes expired unused; no new ones until the owner asks")
        ticket = nil
        replacing = false
        codeChanged = false
        state = .paused
        loop?.cancel()
        loop = nil
        return true
    }

    /// Asks the core again for the key to enroll with at the next
    /// confirmation.
    public func forgetDeviceKey() {
        knownDeviceKey = nil
    }

    /// Stops following the pairing (the step is no longer shown).
    public func stop() {
        loop?.cancel()
        loop = nil
    }

    /// Stops, and cancels the pairing on the platform: this Mac no longer
    /// needs one.
    public func abandon() {
        stop()
        forgetDeviceKey()
        if let ticket {
            let client = client
            Task { try? await client.cancel(ticket) }
        }
        ticket = nil
        state = .idle
        codeChanged = false
        unreachable = false
        message = nil
    }

    /// The owner confirmed on this Mac that the account shown is theirs.
    /// A confirmation that gets no answer (the network, or a reply lost or
    /// garbled on the way) is asked again a few times: the platform gives
    /// the same token to a retry, so the owner need not scan again. Only a
    /// definite refusal starts a new pairing.
    public func confirm() {
        guard case .approved(let ticket, let account) = state, self.ticket?.id == ticket.id else { return }
        state = .confirming(ticket, account: account)
        message = nil
        Task {
            let key: String?
            if let known = knownDeviceKey { key = known } else {
                key = await deviceKey()
                knownDeviceKey = .some(key)
            }
            var retries = timing.confirmRetries[...]
            while true {
                guard case .confirming(let current, _) = state, current.id == ticket.id else { return }
                do {
                    let token = try await client.confirm(ticket, publicKey: key)
                    guard case .confirming(let current, _) = state, current.id == ticket.id else { return }
                    log("NVTO pairing: \(ticket.id) confirmed on this Mac")
                    stop()
                    self.ticket = nil
                    codeChanged = false
                    unreachable = false
                    state = .confirmed
                    onEnrollToken?(token)
                    return
                } catch {
                    guard case .confirming(let current, _) = state, current.id == ticket.id else { return }
                    if Self.mayRetryConfirm(error) {
                        if let wait = retries.popFirst() {
                            log("NVTO pairing: confirming \(ticket.id) got no answer (\(error)); asking again")
                            try? await Task.sleep(nanoseconds: UInt64(max(wait, 0.001) * 1_000_000_000))
                            continue
                        }
                        // Confirm can be chosen again, and gets the same token.
                        log("NVTO pairing: confirming \(ticket.id) got no answer: \(error)")
                        state = .approved(ticket, account: account)
                        message = "Can't reach NVTO. Check the connection and choose Confirm again."
                        return
                    }
                    log("NVTO pairing: \(ticket.id) could not be confirmed: \(error)")
                    message = "This Mac was not added: \(error). Here is a new code to try again."
                    replace(cancelling: nil)
                    return
                }
            }
        }
    }

    /// Whether a confirmation that failed so may be asked again: it got no
    /// answer, or one that says nothing about the pairing (a garbled reply,
    /// or the platform or a proxy in front of it failing). A refusal of the
    /// pairing (404, 409, any other 4xx) is final.
    static func mayRetryConfirm(_ error: Error) -> Bool {
        switch error as? PairingError {
        case .unreachable, .badReply, .busy, .rateLimited: return true
        case .refused(let status, _): return status >= 500
        case .notFound, nil: return false
        }
    }

    /// The owner said the account shown is not theirs: the pairing is
    /// cancelled and a new one offered.
    public func notMe() {
        let ticket: PairingTicket
        switch state {
        case .approved(let t, _), .waiting(let t): ticket = t
        default: return
        }
        log("NVTO pairing: \(ticket.id) declined on this Mac")
        message = nil
        replace(cancelling: ticket)
    }

    /// Drops the current pairing and has the loop start a new one at once.
    private func replace(cancelling: PairingTicket?) {
        toCancel = cancelling
        ticket = nil
        replacing = true
        state = .starting
        if loop != nil {
            loop?.cancel()
            loop = Task { [weak self] in await self?.run() }
        }
    }

    private func run() async {
        while !Task.isCancelled {
            let wait = await step()
            if Task.isCancelled { return }
            try? await Task.sleep(nanoseconds: UInt64(max(wait, 0.001) * 1_000_000_000))
        }
    }

    /// One round: start a pairing if there is none, otherwise ask how it
    /// stands. Returns how long to wait before the next.
    private func step() async -> TimeInterval {
        if let old = toCancel {
            toCancel = nil
            try? await client.cancel(old)
            if Task.isCancelled { return 0 }
        }
        // A confirmation under way owns the pairing, even past its expiry:
        // a confirmed pairing's token lasts longer than its approval.
        if case .confirming = state { return timing.poll }
        guard let ticket, now() < ticket.expiresAt else {
            if let ticket {
                log("NVTO pairing: \(ticket.id) expired; starting a new one")
                self.ticket = nil
                replacing = true
                if expiredUnused() { return timing.poll }
            }
            return await begin()
        }
        do {
            let reply = try await client.status(ticket)
            guard !Task.isCancelled, self.ticket?.id == ticket.id else { return timing.poll }
            if case .confirming = state { return timing.poll }
            reached()
            if let expires = reply.expiresAt { self.ticket?.expiresAt = expires }
            let current = self.ticket ?? ticket
            switch reply.status {
            case .pending:
                state = .waiting(current)
            case .approved:
                unusedCodes = 0
                if case .approved = state {} else { log("NVTO pairing: \(ticket.id) approved; asking the owner on this Mac") }
                state = .approved(current, account: reply.account ?? "an unknown account")
            case .expired, .cancelled, .confirmed:
                log("NVTO pairing: \(ticket.id) is \(reply.status.rawValue); starting a new one")
                self.ticket = nil
                replacing = true
                if reply.status == .expired, expiredUnused() { return timing.poll }
                return await begin()
            }
        } catch is CancellationError {
        } catch PairingError.notFound {
            guard self.ticket?.id == ticket.id else { return timing.poll }
            log("NVTO pairing: \(ticket.id) is no longer known; starting a new one")
            self.ticket = nil
            replacing = true
            return await begin()
        } catch {
            failed(error)
        }
        return timing.poll
    }

    private func begin() async -> TimeInterval {
        if case .waiting = state { state = .starting }
        if case .approved = state { state = .starting }
        if case .idle = state { state = .starting }
        do {
            let info: PairingMachine
            if let knownMachine { info = knownMachine } else {
                info = await machine()
                knownMachine = info
            }
            let ticket = try await client.create(info)
            guard !Task.isCancelled else { return 0 }
            reached()
            self.ticket = ticket
            codeChanged = replacing
            replacing = false
            state = .waiting(ticket)
            log("NVTO pairing: started \(ticket.id)")
            return timing.poll
        } catch is CancellationError {
            return 0
        } catch PairingError.rateLimited {
            reached()
            log("NVTO pairing: the platform refused a new pairing: rate limited")
            state = .blocked("Too many pairing requests from this network. A new code will be asked for in a minute, or use an enroll code instead.")
            return timing.rateLimited
        } catch PairingError.busy {
            reached()
            log("NVTO pairing: the platform is busy")
            state = .blocked("NVTO is busy. A new code will be asked for shortly, or use an enroll code instead.")
            return timing.busy
        } catch PairingError.unreachable(let why) {
            failed(PairingError.unreachable(why))
            if case .blocked = state { state = .starting }
            return timing.poll
        } catch {
            reached()
            log("NVTO pairing: could not start: \(error)")
            state = .blocked("A pairing could not be started: \(error). Trying again shortly, or use an enroll code instead.")
            return timing.busy
        }
    }

    private func reached() {
        failures = 0
        unreachable = false
    }

    private func failed(_ error: Error) {
        failures += 1
        if failures == 1 || failures == timing.unreachableAfter { log("NVTO pairing: \(error)") }
        if failures >= timing.unreachableAfter { unreachable = true }
    }
}

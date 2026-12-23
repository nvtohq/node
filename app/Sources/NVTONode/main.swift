import AppKit
import CoreImage
import CoreImage.CIFilterBuiltins
import NodeKit
import ServiceManagement
import Sparkle
import SwiftUI
import Virtualization

// The menu-bar app: it takes a Mac from nothing to a working node, then
// runs the Go core, keeps a virtual machine ready, and shows the owner what
// the node is doing.

@MainActor
final class NodeModel: ObservableObject {
    /// Where the owner is on the way to a running node.
    enum Phase: Equatable {
        case checking
        /// Not enrolled: a code from the dashboard is needed.
        case enroll
        case enrolling
        /// Enrolled, but there is no machine to rent out yet.
        case machineIntro
        case downloading(Double)
        case installing(Double)
        /// macOS is installed in the machine and waits for its first-run setup.
        case guestSetup
        case finishing
        case running
        case failed(String)
    }

    @Published var phase: Phase = .checking { didSet { noteHealth() } }
    @Published var note = ""
    @Published var coreRunning = false { didSet { noteHealth() } }
    @Published var nodeStatus = "unknown"
    @Published var gate = "off"
    @Published var lease: String? { didSet { noteHealth() } }
    @Published var leaseEnds: Date?
    @Published var machine = "not started"
    @Published var lastLog = ""
    /// The machine shown in the setup window during its first-run setup.
    @Published var setupMachine: VZVirtualMachine?
    /// The machine was cut off the network for abuse, and what has come of
    /// telling the platform.
    @Published var abuse: AbuseRecord? { didSet { noteHealth() } }
    @Published var abuseStatus = ""
    /// The owner's emergency stop: the lease it is for (fixed when the
    /// window opens), and how it went.
    enum StopState: Equatable {
        case confirming
        case stopping
        case done(StopLeaseReply)
        case failed(String)
    }
    @Published var stopLease: String?
    @Published var stopState: StopState = .confirming
    /// An emergency stop switched hosting off; the owner turns it on again in
    /// the dashboard. Until then the node gets no new leases (and if one
    /// comes, hosting is evidently on again).
    @Published var hostingOff = false
    @Published var pausedUntil: Date?
    /// Why the Mac is back at pairing, when it was paired before (unpaired
    /// here, or removed in the dashboard).
    @Published var pairNotice: String?
    /// Bumped to have the setup window open by itself.
    @Published var setupRequest = 0
    @Published var unpairing = false
    private var reporter: AbuseReporter?

    /// The model of this launch, for the launch check (LaunchGuard) at the
    /// bottom of this file.
    static weak var current: NodeModel?
    /// The machine's state as the controller last reported it.
    private var machineState: MachineController.State? { didSet { noteHealth() } }
    /// How this launch is doing: whether it serves, or could (LaunchHealth).
    private(set) var launchHealth = LaunchHealth()

    private func noteHealth() { launchHealth.observe(healthSample, at: Date()) }

    /// What LaunchHealth judges, from what the model knows now.
    var healthSample: LaunchHealth.Sample {
        let machine: LaunchHealth.Machine
        switch machineState {
        case .ready: machine = .ready
        // Wanted only for a confirmed lease: the controller leaves its
        // machine suspended until the platform confirms one. A machine cut
        // off for abuse is refused on purpose, which is no failure.
        case .starting, .failed, nil: machine = lease != nil && abuse == nil ? .wanted : .idle
        case .noBase, .suspended, .paused: machine = .idle
        }
        // Setup waits on the owner or on a download; but an app without its
        // core cannot get anywhere, which is the release's doing.
        let setup = phase != .running && Self.coreBinary() != nil
        return LaunchHealth.Sample(setup: setup, coreRunning: coreRunning, machine: machine)
    }

    /// The menu bar mark's badge: a dot while rented, a hollow ring while
    /// the platform has yet to approve the node, plain while it is open to
    /// renters, dimmed otherwise (off, quarantined, not working).
    var badge: MenuBarMark.Badge {
        if lease != nil { return .dot }
        if coreRunning && nodeStatus == "pending" { return .ring }
        return coreRunning && nodeStatus == "active" && gate == "open" ? .none : .dimmed
    }

    /// The first line of the menu: what state the node is in, in words an
    /// owner can act on.
    var statusLine: String {
        guard coreRunning else { return "Not running" }
        switch nodeStatus {
        case "pending": return "Waiting for approval"
        case "active": return gate == "open" ? "Online, open to renters" : "Online, not open to renters yet"
        case "quarantined": return "Quarantined: takes no orders"
        case "retired": return "Retired"
        default: return "Connecting to the platform…"
        }
    }

    /// A second line where the first needs explaining.
    var statusDetail: String? {
        guard coreRunning else { return nil }
        switch nodeStatus {
        case "pending": return "Automatic, about 30 minutes after setup"
        case "quarantined": return "See the hosting dashboard"
        case "active" where gate != "open": return "Remote access: \(gate)"
        default: return nil
        }
    }

    /// The core's latest log line, short enough not to widen the menu (menu
    /// items do not wrap), without its timestamp, and left out while it only
    /// says what the status line already does.
    var shownLog: String? {
        var line = lastLog.trimmingCharacters(in: .whitespaces)
        if line.isEmpty { return nil }
        if nodeStatus == "pending" && line.contains("node_not_approved") { return nil }
        // Go's log prefix: "2006/01/02 15:04:05 ".
        if line.count > 20, line.prefix(20).allSatisfy({ $0.isNumber || "/: ".contains($0) }) {
            line = String(line.dropFirst(20))
        }
        let max = 60
        return line.count > max ? String(line.prefix(max - 1)) + "…" : line
    }

    private let store = VMStore.standard
    private var core: CoreSupervisor?
    private var machines: MachineController?
    private var leaseSupervisor: LeaseSupervisor?
    private var coreGeneration = UUID()
    private var sleepObserver: NSObjectProtocol?
    private var setupRunner: VMRunner?
    let updates = Updates()
    private var started = false
    /// Renter connections open, and when that last changed: an update
    /// during a lease waits until nobody has been connected for a while.
    @Published var sessions = 0
    var sessionsChanged = Date()
    /// Whether a renter could be cut off by restarting now.
    var renterActive: Bool {
        lease != nil && (sessions > 0 || Date().timeIntervalSince(sessionsChanged) < 600)
    }
    /// Keeps the Mac from sleeping while the node runs.
    private var awake: NSObjectProtocol?
    private var triedEnvironmentCode = false

    private var environment: [String: String] { ProcessInfo.processInfo.environment }
    /// NVTO_NODE_DIR keeps a development run away from the node this Mac
    /// is really enrolled as.
    private var stateDirectory: URL? { environment["NVTO_NODE_DIR"].map { URL(fileURLWithPath: $0, isDirectory: true) } }
    private var api: String { environment["NVTO_API"] ?? "https://app.nvto.com" }

    /// Pairing, the main way to connect this Mac: the setup window shows a
    /// QR code and a code, the owner approves on a phone or computer where
    /// they are signed in, then confirms here. The enroll token it gives is
    /// used exactly as a pasted enroll code.
    private(set) lazy var pairing: PairingFlow = {
        let base = URL(string: api) ?? URL(string: "https://app.nvto.com")!
        // The token a confirmation gives enrolls only the key the core
        // will enroll with.
        let binary = Self.coreBinary(), dir = stateDirectory
        let flow = PairingFlow(client: PairingClient(base: base), deviceKey: {
            guard let binary else { return nil }
            return await Task.detached { CoreCLI(binary: binary, stateDirectory: dir).enrollPublicKey() }.value
        })
        flow.onEnrollToken = { [weak self] token in self?.enroll(code: token) }
        return flow
    }()

    /// What the machine's disk will be on this Mac, for the setup window.
    var diskPlan: String {
        let free = store.freeGB()
        guard let disk = VMResources.diskGB(forFreeGB: free) else { return "\(VMError.notEnoughDisk(freeGB: free))".prefix(1).uppercased() + "\(VMError.notEnoughDisk(freeGB: free))".dropFirst() + "." }
        return "This Mac has \(free) GB free. The machine's disk will be \(disk) GB, which leaves room for your own macOS even if a renter fills theirs."
    }

    var needsWindow: Bool {
        switch phase {
        case .checking, .running: return false
        default: return true
        }
    }

    /// Works out what is missing and either asks for it or starts hosting.
    func start() {
        guard !started else { return }
        started = true
        Self.current = self
        noteHealth()
        Watchdog.arm()
        updates.start(model: self)
        advance()
    }

    private func advance() {
        guard let binary = Self.coreBinary() else {
            phase = .failed("The nvto-node program was not found inside the app.")
            return
        }
        let cli = CoreCLI(binary: binary, stateDirectory: stateDirectory)
        guard cli.isEnrolled else {
            // A code in the environment enrolls without a window, for
            // setting up a Mac from a script. It is tried once.
            if let code = environment["NVTO_ENROLL_CODE"], !code.isEmpty, !triedEnvironmentCode {
                triedEnvironmentCode = true
                enroll(code: code)
            } else {
                phase = .enroll
            }
            return
        }
        guard store.base.exists else {
            phase = .machineIntro
            return
        }
        if Provisioning.account(store: store) == nil {
            // Installed, perhaps set up; preparing it tells which.
            phase = .finishing
            let store = store
            Task.detached {
                let result = Result { try Provisioning.prepareBase(store: store) }
                await MainActor.run {
                    if case .success = result { self.advance() } else { self.beginAutomaticSetup() }
                }
            }
            return
        }
        run(binary: binary)
    }

    func enroll(code: String) {
        guard let binary = Self.coreBinary(), !code.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        phase = .enrolling
        note = ""
        let cli = CoreCLI(binary: binary, stateDirectory: stateDirectory)
        let api = api, force = environment["NVTO_ENROLL_FORCE"] != nil
        Task.detached {
            let result = cli.enroll(code: code, api: api, force: force)
            await MainActor.run {
                if result.succeeded {
                    // Enrolled: a pairing still on offer is not needed.
                    self.pairing.abandon()
                    self.pairNotice = nil
                    self.advance()
                } else {
                    // The next pairing names the key the core has now.
                    self.pairing.forgetDeviceKey()
                    self.note = result.message
                    self.phase = .enroll
                }
            }
        }
    }

    /// Downloads macOS from Apple and installs it in a new machine.
    func createMachine() {
        phase = .downloading(0)
        note = ""
        Task {
            do {
                // Decided before 17 GB are downloaded for nothing.
                let resources = try VMInstaller.resources(for: store)
                let image = try await VMInstaller.restoreImage(store: store) { fraction in
                    Task { @MainActor in self.phase = .downloading(fraction) }
                }
                phase = .installing(0)
                try await VMInstaller.install(image: image, into: store.base, resources: resources) { fraction in
                    Task { @MainActor in self.phase = .installing(fraction) }
                }
                // The image is 17 GB and has done its job.
                try? FileManager.default.removeItem(at: store.restoreImage)
                beginAutomaticSetup()
            } catch {
                // A half-made machine is of no use; the next attempt starts clean.
                try? FileManager.default.removeItem(at: store.base.directory)
                phase = .failed("The machine could not be created: \(error)")
            }
        }
    }

    /// How long the machine is given to set itself up before a person is
    /// asked to do it.
    static let automaticSetupLimit: TimeInterval = 20 * 60
    private var triedAutomaticSetup = false

    /// The machine's first-run setup without a person: the host writes a
    /// script onto the stopped machine's disk, the machine runs it at its
    /// first boot and shuts down. Tried once per launch; if the machine has
    /// not shut down in time, or cannot be prepared, the owner is shown the
    /// machine and asked to do the steps by hand, as before.
    func beginAutomaticSetup() {
        guard !triedAutomaticSetup, setupRunner == nil else { phase = .guestSetup; return }
        triedAutomaticSetup = true
        phase = .finishing
        let store = store
        Task {
            let prepared = await Task.detached { (try? Provisioning.prepareFirstRun(store: store)) ?? false }.value
            guard prepared, let runner = try? VMRunner(bundle: store.base, resources: .forThisHost()) else {
                phase = .guestSetup
                return
            }
            runner.onStop = { [weak self] _ in
                guard let self, self.setupRunner === runner else { return }
                self.setupRunner = nil
                self.finishGuestSetup()
            }
            setupRunner = runner
            do { try await runner.start() } catch {
                setupRunner = nil
                phase = .guestSetup
                return
            }
            try? await Task.sleep(nanoseconds: UInt64(Self.automaticSetupLimit * 1_000_000_000))
            guard setupRunner === runner else { return }
            NSLog("NVTO machine: automatic first-run setup did not finish; asking the owner")
            runner.onStop = nil
            await runner.stop()
            setupRunner = nil
            note = "The machine could not set itself up. Start it and do the steps below."
            phase = .guestSetup
        }
    }

    /// Boots the new machine in the setup window for its first-run setup.
    func beginGuestSetup() {
        guard setupRunner == nil else { return }
        do {
            let runner = try VMRunner(bundle: store.base, resources: .forThisHost())
            runner.onStop = { [weak self] _ in
                guard let self else { return }
                self.setupRunner = nil
                self.setupMachine = nil
                self.finishGuestSetup()
            }
            setupRunner = runner
            setupMachine = runner.machine
            Task {
                do { try await runner.start() } catch {
                    self.setupRunner = nil
                    self.setupMachine = nil
                    self.phase = .failed("The machine did not start: \(error.localizedDescription)")
                }
            }
        } catch {
            phase = .failed("\(error)")
        }
    }

    private func finishGuestSetup() {
        phase = .finishing
        let store = store
        Task.detached {
            let result = Result { try Provisioning.prepareBase(store: store) }
            await MainActor.run {
                switch result {
                case .success: self.advance()
                case .failure(let error):
                    self.note = "The machine is not ready yet: \(error). Start it again and finish the steps."
                    self.phase = .guestSetup
                }
            }
        }
    }

    func retry() {
        note = ""
        advance()
    }

    private func run(binary: URL) {
        guard core == nil else { return }
        phase = .running
        StartWithMac.defaultOn()
        StartWithMac.refresh()
        // A node that falls asleep is offline to renters. While the node
        // runs, idle sleep is held off (the display may still sleep). It is
        // released when the app quits; macOS ends it if the app crashes.
        if awake == nil {
            awake = ProcessInfo.processInfo.beginActivity(
                options: [.idleSystemSleepDisabled, .suddenTerminationDisabled],
                reason: "NVTO Node is serving renters")
        }
        do {
            let controller = try MachineController(store: store)
            controller.onChange = { [weak self] state in
                self?.machine = Self.describe(state)
                self?.machineState = state
            }
            // A machine cut off for abuse is reported to the platform, which
            // ends the lease; the machine is discarded on its word, like any
            // lease that ends.
            let cli = CoreCLI(binary: binary, stateDirectory: stateDirectory)
            let reporter = AbuseReporter(store: store) { record in
                await Task.detached {
                    AbuseOutcome(cli.reportAbuse(lease: record.lease, reason: record.reason, detail: record.detail))
                }.value
            }
            reporter.onOutcome = { [weak self] _, outcome in self?.abuseStatus = Self.describe(outcome) }
            controller.onNetworkAbuse = { [weak self] record in
                self?.abuse = record
                self?.abuseStatus = "telling the platform"
                reporter.reportPending()
            }
            if let pending = AbuseRecord.load(store), !pending.reported {
                abuse = pending
                abuseStatus = "telling the platform"
            }
            reporter.reportPending()
            self.reporter = reporter
            machines = controller
            // Old renter disks remain powered off until the platform has
            // confirmed which lease (if any) is currently entitled to run.
            leaseSupervisor = LeaseSupervisor(machine: controller)
        } catch {
            machine = "unavailable: \(error)"
        }
        // Renters are sent to the virtual machine through the controller's
        // ports, never to this Mac's own SSH or screen sharing.
        let supervisor = CoreSupervisor(options: .init(
            binary: binary,
            stateDirectory: stateDirectory,
            sshTarget: "127.0.0.1:\(MachineController.sshPort)",
            vncTarget: "127.0.0.1:\(MachineController.vncPort)",
            machine: machines?.machineSize,
            machineStats: MachineController.networkStatsFile(store)))
        let generation = UUID()
        coreGeneration = generation
        // Preserve callback delivery order: unstructured MainActor tasks
        // can overtake one another around a core exit/restart.
        supervisor.onRunning = { [weak self] running in DispatchQueue.main.async {
            guard let self, self.coreGeneration == generation else { return }
            self.coreRunning = running
            if !running {
                self.gate = "off"
                self.leaseSupervisor?.suspend()
            }
        } }
        supervisor.onLog = { [weak self] line in DispatchQueue.main.async {
            guard let self, self.coreGeneration == generation else { return }
            self.lastLog = line
        } }
        supervisor.onEvent = { [weak self] event in DispatchQueue.main.async {
            guard let self, self.coreGeneration == generation else { return }
            self.handle(event)
        } }
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.leaseSupervisor?.suspend() }
        }
        core = supervisor
        supervisor.start()
    }

    /// The disk a rebuilt machine would have on this Mac now, in GB.
    var rebuiltDiskGB: UInt64? {
        // The base counts as free: it is replaced. (The current machine is
        // an APFS copy of it and shares its blocks, so it is not added.)
        let machines = (try? FileManager.default.allocatedSizeOfDirectory(at: store.base.directory)) ?? 0
        return VMResources.diskGB(forFreeGB: store.freeGB() + machines >> 30)
    }

    /// The disk the current machine has, in GB.
    var currentDiskGB: Int? { machines?.machineSize?.diskGB }

    /// Throws away the base machine and builds a new one, for instance to
    /// give renters the larger disk this version of the app allows. Only
    /// between leases. macOS is downloaded again unless an image is at hand,
    /// and the new machine needs its first-run setup again.
    func rebuildMachine() {
        guard lease == nil, phase == .running else { return }
        let alert = NSAlert()
        alert.messageText = "Rebuild the renters' machine?"
        let size = rebuiltDiskGB.map { "\($0) GB" } ?? "the size this Mac allows"
        alert.informativeText = "The machine renters get is deleted and made again, with a disk of \(size)" + (currentDiskGB.map { " instead of \($0) GB" } ?? "") + ". This downloads macOS again (about 17 GB) unless a .ipsw file is in /Users/Shared or Downloads, and you will set up the new machine once more (an account, then Remote Login and Screen Sharing), from Continue setup in this menu. The node takes no orders until it is done."
        alert.addButton(withTitle: "Rebuild")
        alert.addButton(withTitle: "Cancel")
        NSApplication.shared.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        Task {
            await stop()
            try? FileManager.default.removeItem(at: store.current.directory)
            try? FileManager.default.removeItem(at: store.base.directory)
            try? FileManager.default.removeItem(at: store.root.appendingPathComponent("account"))
            started = true
            phase = .machineIntro
            NSLog("NVTO machine: rebuilding at the owner's request")
        }
    }

    func stop() async {
        coreGeneration = UUID()
        core?.stop()
        core = nil
        coreRunning = false
        if let sleepObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(sleepObserver)
            self.sleepObserver = nil
        }
        await leaseSupervisor?.stop()
        leaseSupervisor = nil
        machines = nil
        await setupRunner?.stop()
        machine = "stopped"
    }

    private func handle(_ event: CoreEvent) {
        switch event.event {
        case "node":
            nodeStatus = event.state ?? "unknown"
        case "gate":
            gate = event.state ?? "off"
            if event.state == "suspended" { leaseSupervisor?.suspend() }
        case "sessions":
            sessions = event.sessions ?? 0
            sessionsChanged = Date()
        case "bandwidth":
            MachineController.setBandwidth(upMbps: event.upMbps ?? 0, downMbps: event.downMbps ?? 0, store: store)
        case "update_required":
            if let min = event.minVersion { updates.required(min, urgent: event.urgent ?? false) }
        case "retired":
            // Removed in the dashboard: the core has forgotten the
            // enrollment and stopped.
            NSLog("NVTO: this node was removed from its owner's account; back to pairing")
            Task { await returnToPairing("This Mac was removed from its NVTO account. Pair it again, with the same account or another, to host with it.") }
        case "lease_state":
            guard coreRunning, leaseSupervisor?.receive(event) == true else { return }
            let previous = lease
            lease = event.lease
            leaseEnds = event.endsAt
            if previous != nil, lease == nil {
                updates.leaseEnded()
                abuse = nil
            }
            // A new lease means hosting is on again.
            if let lease, lease != previous { hostingOff = false; pausedUntil = nil }
        default: break
        }
    }

    /// Unpairs this Mac, between leases: before selling or giving it away,
    /// or to pair it with another account.
    func unpair() {
        guard lease == nil, phase == .running, !unpairing, let binary = Self.coreBinary() else { return }
        let alert = NSAlert()
        alert.messageText = "Unpair this Mac?"
        alert.informativeText = "This Mac is removed from your NVTO account and takes no more orders. What it has earned stays in your account. The renters' machine is kept, so pairing this Mac again, with your account or another, needs no new download. Do this before you sell or give away the Mac."
        alert.addButton(withTitle: "Unpair")
        alert.addButton(withTitle: "Cancel")
        NSApplication.shared.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        unpairing = true
        let cli = CoreCLI(binary: binary, stateDirectory: stateDirectory)
        Task.detached {
            let result = cli.unpair()
            await MainActor.run {
                self.unpairing = false
                if result.succeeded {
                    NSLog("NVTO: the owner unpaired this Mac")
                    Task { await self.returnToPairing("This Mac was unpaired. Pair it with any NVTO account to host with it again.") }
                    return
                }
                let failed = NSAlert()
                failed.messageText = "This Mac was not unpaired"
                failed.informativeText = result.nodeLeased
                    ? "A lease is in force. Unpair once it has ended."
                    : "\(result.message). Nothing was changed; try again, or remove the node in the hosting dashboard."
                failed.runModal()
            }
        }
    }

    /// The Mac's enrollment is gone: stop serving, erase the renters'
    /// current machine (the base is kept), and offer pairing again.
    private func returnToPairing(_ why: String) async {
        guard phase != .enroll else { return }
        await stop()
        pairing.abandon()
        try? FileManager.default.removeItem(at: store.current.directory)
        if let awake {
            ProcessInfo.processInfo.endActivity(awake)
            self.awake = nil
        }
        nodeStatus = "unknown"
        gate = "off"
        lease = nil
        leaseEnds = nil
        hostingOff = false
        pausedUntil = nil
        abuse = nil
        note = ""
        pairNotice = why
        phase = .enroll
        setupRequest += 1
    }

    /// Opens the emergency stop for the lease now running.
    func beginStop() {
        guard let lease else { return }
        stopLease = lease
        stopState = .confirming
    }

    /// The owner confirmed the emergency stop.
    func confirmStop(reason: String) {
        guard let lease = stopLease, stopState == .confirming, let binary = Self.coreBinary() else { return }
        stopState = .stopping
        let cli = CoreCLI(binary: binary, stateDirectory: stateDirectory)
        Task.detached {
            let outcome = StopLeaseOutcome(cli.stopLease(lease: lease, reason: reason))
            await MainActor.run { self.stopped(outcome) }
        }
    }

    private func stopped(_ outcome: StopLeaseOutcome) {
        switch outcome {
        case .stopped(let reply):
            NSLog("NVTO: the owner stopped lease %@; the renter was refunded %@", reply.leaseID, reply.refunded)
            stopState = .done(reply)
            hostingOff = !reply.hosting
            pausedUntil = reply.pausedUntil
            // The lease ends, and its machine is erased, on the next
            // heartbeat: the platform reports no lease.
        case .leaseEnded:
            stopState = .failed("The lease has already ended.")
        case .failed(let why):
            stopState = .failed("The lease was not stopped: \(why). Try again, or stop it from the hosting dashboard.")
        }
    }

    static func describe(_ outcome: AbuseOutcome) -> String {
        switch outcome {
        case .reported: return "reported; the platform ended the lease"
        case .leaseEnded: return "the lease had already ended"
        case .refused(let why): return "the platform refused the report: \(why)"
        case .failed(let why): return "not reported yet (\(why)); trying again"
        }
    }

    static func describe(_ state: MachineController.State) -> String {
        switch state {
        case .noBase: return "no base machine prepared"
        case .starting: return "starting a fresh machine"
        case .suspended: return "stopped, waiting for lease confirmation"
        case .paused: return "paused, waiting for lease confirmation"
        case .ready: return "ready, on its own filtered network"
        case .failed(let why): return "failed: \(why)"
        }
    }

    /// The core is shipped inside the app; NVTO_NODE_BIN overrides it
    /// during development.
    static func coreBinary() -> URL? {
        let fm = FileManager.default
        if let override = ProcessInfo.processInfo.environment["NVTO_NODE_BIN"], fm.isExecutableFile(atPath: override) {
            return URL(fileURLWithPath: override)
        }
        let bundled = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/nvto-node")
        if fm.isExecutableFile(atPath: bundled.path) { return bundled }
        let beside = Bundle.main.bundleURL.appendingPathComponent("nvto-node")
        return fm.isExecutableFile(atPath: beside.path) ? beside : nil
    }
}

/// Keeps the app up to date. Updates are found, downloaded and installed
/// without asking, because a node is a machine nobody sits at; but an update
/// restarts the app, and the app is what keeps a renter's machine running,
/// so nothing is installed while a lease is on.
@MainActor
final class Updates: NSObject, SPUUpdaterDelegate, ObservableObject {
    private var controller: SPUStandardUpdaterController?
    private weak var model: NodeModel?
    private var resume: (() -> Void)?
    /// The version of an update that is ready but waiting for the lease to
    /// end, shown in the menu with a way to install it now.
    @Published private(set) var waiting: String?

    /// False for a build that carries no feed address (a development run).
    var available: Bool { controller != nil }

    func start(model: NodeModel) {
        self.model = model
        // A waiting update goes ahead once no renter has been connected for
        // ten minutes: a restart then costs a renter nothing, and their
        // machine and its disk come back as they were.
        Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.waiting != nil, !self.shouldWait() else { return }
                self.installNow()
            }
        }
        guard controller == nil, Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil else { return }
        controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: self, userDriverDelegate: nil)
        // Sparkle's first check comes some time after launch; a test of
        // the update path asks for one at once.
        if ProcessInfo.processInfo.environment["NVTO_CHECK_UPDATES_NOW"] != nil {
            controller?.updater.checkForUpdatesInBackground()
        }
    }

    /// The release the platform requires now, while this one is older:
    /// raised for a security fix. An urgent requirement does not wait for
    /// a renter (their connection drops for the minute an update takes,
    /// and their machine carries on), and it is checked for at once rather
    /// than at the next hourly check.
    @Published private(set) var required: String?
    private var requiredUrgent = false

    func required(_ version: String, urgent: Bool) {
        let mine = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        guard Self.older(mine, than: version) else { return }
        NSLog("NVTO: the platform requires NVTO Node %@ or later%@", version, urgent ? ", now" : "")
        required = version
        requiredUrgent = urgent
        if waiting != nil {
            if urgent { installNow() }
            return
        }
        controller?.updater.checkForUpdatesInBackground()
    }

    /// Whether release a is older than b, reading their numbers (0.1.9 is
    /// older than 0.1.10). One that cannot be read is older.
    nonisolated static func older(_ a: String, than b: String) -> Bool {
        func parts(_ s: String) -> [Int]? {
            let core = s.trimmingCharacters(in: .whitespaces).drop(while: { $0 == "v" }).prefix(while: { $0.isNumber || $0 == "." })
            let p = core.split(separator: ".").map { Int($0) }
            return p.isEmpty || p.contains(nil) ? nil : p.map { $0! }
        }
        guard let y = parts(b) else { return false }
        guard let x = parts(a) else { return true }
        for i in 0..<max(x.count, y.count) {
            let l = i < x.count ? x[i] : 0, r = i < y.count ? y[i] : 0
            if l != r { return l < r }
        }
        return false
    }

    func check() {
        // The owner asked: what they then choose to install goes in now.
        ownerAskedAt = Date()
        controller?.checkForUpdates(nil)
    }

    /// When the owner last checked for updates from the menu. An update they
    /// install from that check (within half an hour) is not held back for a
    /// renter: they chose the moment. Later, automatic updates wait again.
    private var ownerAskedAt: Date?
    private var ownerAsked: Bool { ownerAskedAt.map { Date().timeIntervalSince($0) < 1800 } ?? false }
    /// When an update first had to wait for a renter.
    private var waitingSince: Date?

    /// Whether an update should wait now. Not when the owner asked for it;
    /// otherwise while a renter is active, but no longer than a day: after
    /// that it goes in during the small hours (03:00 to 05:00, this Mac's
    /// time), because a renter's machine and disk survive the restart and
    /// a connection that looks open may be one that died without saying so.
    private func shouldWait() -> Bool {
        if ownerAsked { return false }
        if required != nil && requiredUrgent { return false }
        guard model?.renterActive == true else { return false }
        let since = waitingSince ?? Date()
        waitingSince = since
        if Date().timeIntervalSince(since) > 24 * 3600 {
            let hour = Calendar.current.component(.hour, from: Date())
            if (3..<5).contains(hour) { return false }
        }
        return true
    }

    /// The lease ended: an update that was waiting may go ahead.
    func leaseEnded() {
        installNow()
    }

    /// Installs a waiting update at once, relaunching the app. During a lease
    /// the renter's connection drops for the minute this takes.
    func installNow() {
        waiting = nil
        waitingSince = nil
        resume?()
        resume = nil
    }

    /// An update is downloaded and would wait for the app to quit. A node
    /// never quits on its own, so it is installed, with a relaunch, as
    /// soon as no renter would be cut off: now, or when the lease ends.
    nonisolated func updater(_ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem, immediateInstallationBlock immediateInstallHandler: @escaping () -> Void) -> Bool {
        MainActor.assumeIsolated {
            if shouldWait() {
                resume = immediateInstallHandler
                waiting = item.displayVersionString
            } else {
                DispatchQueue.main.async { immediateInstallHandler() }
            }
            return true
        }
    }

    /// The newest release in the feed that has not been rolled back from
    /// (see LaunchGuard); nil leaves the choice to Sparkle, as when no
    /// release ever failed.
    nonisolated func bestValidUpdate(in appcast: SUAppcast, for updater: SPUUpdater) -> SUAppcastItem? {
        let bad = LaunchGuard.standard.badVersions
        guard !bad.isEmpty else { return nil }
        let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        let newer = appcast.items.filter { !bad.contains($0.displayVersionString) && Self.older(current, than: $0.displayVersionString) }
        let best = newer.reduce(nil as SUAppcastItem?) { best, item in
            guard let best else { return item }
            return Self.older(best.displayVersionString, than: item.displayVersionString) ? item : best
        }
        return best ?? SUAppcastItem.empty()
    }

    nonisolated func updater(_ updater: SPUUpdater, shouldPostponeRelaunchForUpdate item: SUAppcastItem, untilInvokingBlock installHandler: @escaping () -> Void) -> Bool {
        MainActor.assumeIsolated {
            guard shouldWait() else { return false }
            resume = installHandler
            waiting = item.displayVersionString
            return true
        }
    }
}

/// The framework's view of a running machine, for the setup window.
struct MachineView: NSViewRepresentable {
    let machine: VZVirtualMachine

    func makeNSView(context: Context) -> VZVirtualMachineView {
        let view = VZVirtualMachineView()
        view.capturesSystemKeys = true
        view.virtualMachine = machine
        return view
    }

    func updateNSView(_ view: VZVirtualMachineView, context: Context) {
        view.virtualMachine = machine
    }
}

struct SetupView: View {
    @ObservedObject var model: NodeModel
    @State private var code = ""
    /// The owner chose to paste an enroll code rather than pair.
    @State private var useCode = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if model.setupMachine == nil {
                HStack(spacing: 10) {
                    Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(width: 36, height: 36)
                    Text("NVTO Node").font(.headline)
                }
            }
            switch model.phase {
            case .checking, .finishing:
                ProgressView(model.phase == .finishing ? "Preparing the machine" : "Checking this Mac")
            case .enroll, .enrolling:
                Text("Connect this Mac").font(.title2).bold()
                if let notice = model.pairNotice {
                    Text(notice).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if useCode {
                    Text("Open the hosting dashboard at app.nvto.com, choose Add a node, and paste the code it gives you. The code works once.")
                    TextField("Enroll code", text: $code).textFieldStyle(.roundedBorder).disabled(model.phase == .enrolling)
                    HStack {
                        Button("Open the dashboard") { NSWorkspace.shared.open(URL(string: "https://app.nvto.com/hosting")!) }
                        Spacer()
                        Button(model.phase == .enrolling ? "Connecting" : "Connect") { model.enroll(code: code) }
                            .keyboardShortcut(.defaultAction).disabled(model.phase == .enrolling || code.isEmpty)
                    }
                    Button("Pair with a QR code instead") { useCode = false }
                        .buttonStyle(.link).disabled(model.phase == .enrolling)
                } else if model.phase == .enrolling {
                    ProgressView("Connecting this Mac to NVTO")
                } else {
                    PairingStep(flow: model.pairing)
                    Button("Use an enroll code instead") { useCode = true }.buttonStyle(.link)
                }
            case .machineIntro:
                Text("Create the machine renters will use").font(.title2).bold()
                Text("A renter never uses your macOS. They get a virtual machine that is created for their lease and erased when it ends. NVTO Node downloads macOS from Apple for it, about 17 GB.")
                Text(model.diskPlan).foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Download and create") { model.createMachine() }.keyboardShortcut(.defaultAction)
                }
            case .downloading(let fraction):
                ProgressView("Downloading macOS from Apple", value: fraction)
                Text("\(Int(fraction * 100))%. This can take a while; you can keep using your Mac.").foregroundStyle(.secondary)
            case .installing(let fraction):
                ProgressView("Installing macOS in the machine", value: fraction)
                Text("\(Int(fraction * 100))%").foregroundStyle(.secondary)
            case .guestSetup:
                if let machine = model.setupMachine {
                    Text("In the machine below: create an account (any name and password; skip Apple Account and everything optional), then open System Settings › General › Sharing and turn on Remote Login and Screen Sharing. Then choose Shut Down from its Apple menu.")
                        .fixedSize(horizontal: false, vertical: true)
                    MachineView(machine: machine).frame(minWidth: 960, minHeight: 600)
                } else {
                    Text("Set up the machine, once").font(.title2).bold()
                    Text("macOS is installed. It needs its first-run setup, which only a person can do: create an account, then turn on Remote Login and Screen Sharing in System Settings › General › Sharing, and shut the machine down. It takes about three minutes and is never needed again.")
                    HStack {
                        Spacer()
                        Button("Start the machine") { model.beginGuestSetup() }.keyboardShortcut(.defaultAction)
                    }
                }
            case .failed(let why):
                Text("Something went wrong").font(.title2).bold()
                Text(why).textSelection(.enabled)
                HStack {
                    Spacer()
                    Button("Try again") { model.retry() }.keyboardShortcut(.defaultAction)
                }
            case .running:
                Text("This Mac is an NVTO node").font(.title2).bold()
                Text("NVTO Node keeps running in the menu bar. You can close this window.")
            }
            if !model.note.isEmpty {
                Text(model.note).foregroundStyle(.red).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(24)
        .frame(minWidth: 520, alignment: .leading)
    }
}

/// The pairing step: a QR code and a code while the pairing waits, then
/// the question whether the account that approved it is the owner's.
/// Pairing is followed only while this is on screen.
struct PairingStep: View {
    @ObservedObject var flow: PairingFlow

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            switch flow.state {
            case .idle, .starting:
                ProgressView("Getting a code from NVTO")
                    .frame(maxWidth: .infinity, minHeight: 200)
            case .waiting(let ticket):
                Text("Scan the QR code with your phone, or open \(ticket.pairPage) on a computer where you are signed in to NVTO and enter the code.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack(alignment: .center, spacing: 28) {
                    QRCodeView(text: ticket.pairURL.absoluteString)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(ticket.code)
                            .font(.system(size: 36, weight: .semibold, design: .monospaced))
                            .textSelection(.enabled)
                        Text("Works until \(ticket.expiresAt.formatted(date: .omitted, time: .shortened))")
                            .foregroundStyle(.secondary)
                    }
                }
                if flow.codeChanged {
                    Text("This is a new code; the previous one no longer works.").foregroundStyle(.secondary)
                }
            case .approved(_, let account), .confirming(_, let account):
                let confirming: Bool = { if case .confirming = flow.state { return true } else { return false } }()
                Text("Add this Mac to the NVTO account \(account)?").font(.title3).bold()
                Text("This Mac was approved by someone signed in to NVTO as \(account). Confirm only if that is your account.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Not me") { flow.notMe() }.disabled(confirming)
                    Button(confirming ? "Confirming" : "Confirm") { flow.confirm() }
                        .keyboardShortcut(.defaultAction).disabled(confirming)
                }
            case .confirmed:
                ProgressView("Connecting this Mac to NVTO")
            case .blocked(let why):
                Text(why).fixedSize(horizontal: false, vertical: true)
            case .paused:
                Text("No one used the last three codes, so no new ones are being made. Choose Get a new code when you are ready to scan it.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Get a new code") { flow.resume() }.keyboardShortcut(.defaultAction)
                }
            }
            if flow.unreachable {
                Text("Can't reach NVTO. Still trying…").foregroundStyle(.orange)
            }
            if let message = flow.message {
                Text(message).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
        }
        // As wide as the rest of the setup window, not as the longest line.
        .frame(maxWidth: 520, alignment: .leading)
        .onAppear { flow.start() }
        .onDisappear { flow.stop() }
    }
}

/// A QR code, black on white whatever the appearance, drawn module for
/// module (whole pixels, no smoothing) so that a phone reads it easily.
struct QRCodeView: View {
    let text: String
    @State private var image: CGImage?
    private static let side = 200

    var body: some View {
        let modules = image?.width ?? 1
        let scale = max(1, Self.side / modules)
        let side = CGFloat(image == nil ? Self.side : modules * scale)
        ZStack {
            Color.white
            if let image {
                Image(decorative: image, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: side, height: side)
            }
        }
        .frame(width: side + 24, height: side + 24)
        .clipShape(RoundedRectangle(cornerRadius: 6))
        .accessibilityLabel("QR code for pairing this Mac")
        .task(id: text) { image = QRCode.image(text) }
    }
}

enum QRCode {
    @MainActor private static let context = CIContext(options: [.useSoftwareRenderer: false])

    /// One pixel per module.
    @MainActor static func image(_ text: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        return context.createCGImage(output, from: output.extent)
    }
}

struct MenuContent: View {
    @ObservedObject var model: NodeModel
    @ObservedObject var updates: Updates
    @Environment(\.openWindow) private var openWindow
    @State private var startsAtLogin = SMAppService.mainApp.status == .enabled

    /// The version, so an owner can see an update arrive.
    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development build"
    }

    var body: some View {
        Text("NVTO Node \(version)")
        Divider()
        if model.phase == .running {
            Text(model.statusLine)
            if let detail = model.statusDetail {
                Text(detail)
            }
            if !model.coreRunning {
                Text("Core: stopped")
            }
            Text("Machine: \(model.machine)")
            if let lease = model.lease {
                Text("Rented: lease \(lease.prefix(8))" + (model.leaseEnds.map { ", until \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""))
            } else {
                Text("Not rented")
            }
            if let abuse = model.abuse {
                Text("The renter's machine was cut off the network for abuse (\(abuse.reason.replacingOccurrences(of: "_", with: " "))): \(model.abuseStatus)")
                    .lineLimit(3)
            }
            if model.hostingOff {
                Text("Hosting is off. Turn it on again in the hosting dashboard"
                     + (model.pausedUntil.map { "; new orders resume \($0.formatted(date: .abbreviated, time: .shortened))" } ?? "") + ".")
                    .lineLimit(3)
            }
            if let log = model.shownLog {
                Divider()
                Text(log)
            }
        } else {
            Text("Setup is not finished")
            Button("Continue setup") {
                openWindow(id: "setup")
                NSApplication.shared.activate(ignoringOtherApps: true)
            }
        }
        Divider()
        if model.phase == .running && model.lease != nil {
            Button("Stop this lease now…") {
                model.beginStop()
                openWindow(id: "stop-lease")
                NSApplication.shared.activate(ignoringOtherApps: true)
            }
        }
        if model.phase == .running && model.lease == nil {
            Button("Rebuild the renters' machine…") { model.rebuildMachine() }
            Button(model.unpairing ? "Unpairing…" : "Unpair this Mac…") { model.unpair() }.disabled(model.unpairing)
        }
        Button("Open the hosting dashboard") { NSWorkspace.shared.open(URL(string: "https://app.nvto.com/hosting")!) }
        if let version = updates.required {
            Text("Security update to \(version) required: installing now")
        }
        if let version = updates.waiting {
            // Ready, but held back so that a renter is not cut off.
            Text("Update \(version) will install once no renter has been connected for 10 minutes")
            Button("Install update now (the renter reconnects in a minute)") { updates.installNow() }
        }
        if model.updates.available {
            Button("Check for Updates…") { model.updates.check() }
        }
        Toggle("Start at login", isOn: Binding(
            get: { startsAtLogin },
            set: { on in
                // A node is of use only while it is on: starting with the
                // Mac is the normal state, and the owner's to switch off.
                StartWithMac.set(on)
                startsAtLogin = SMAppService.mainApp.status == .enabled
            }))
            .onAppear { startsAtLogin = SMAppService.mainApp.status == .enabled }
        // macOS may hold a new login item until the owner allows it in
        // System Settings: the app is registered but will not start, and
        // the toggle above reads off. Say so, and open the page.
        if SMAppService.mainApp.status == .requiresApproval {
            Text("Start at login is waiting for your approval in System Settings > General > Login Items.").lineLimit(3)
            Button("Open Login Items Settings…") { SMAppService.openSystemSettingsLoginItems() }
        }
        if let warning = StartWithMac.loginWarning {
            Text(warning).lineLimit(3)
        }
        Divider()
        Button("Quit NVTO Node") {
            Task {
                await model.stop()
                NSApplication.shared.terminate(nil)
            }
        }
    }
}

/// The owner's emergency stop: what it costs, said plainly, before it is done.
struct StopLeaseView: View {
    @ObservedObject var model: NodeModel
    @State private var reason = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            switch model.stopState {
            case .confirming, .stopping:
                Text("Stop this lease now?").font(.title2).bold()
                if let lease = model.stopLease {
                    Text("Lease \(lease.prefix(8)) ends at once, and the renter's machine is erased.")
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("• The renter gets this period's rent back in full.")
                    Text("• You are paid nothing for this period.")
                    Text("• Hosting on this node is switched off until you turn it back on in the hosting dashboard.")
                    Text("• Two stops within 30 days pause this node for 7 days.")
                }
                .fixedSize(horizontal: false, vertical: true)
                TextField("Reason (optional)", text: $reason, axis: .vertical)
                    .lineLimit(3...5)
                    .textFieldStyle(.roundedBorder)
                    .disabled(model.stopState == .stopping)
                HStack {
                    Spacer()
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.stopState == .stopping)
                    Button(model.stopState == .stopping ? "Stopping…" : "Stop the lease") { model.confirmStop(reason: reason) }
                        .disabled(model.stopState == .stopping || model.stopLease == nil)
                }
            case .done(let reply):
                Text("The lease is stopped").font(.title2).bold()
                Text("The renter was refunded $\(reply.refunded), this period's rent in full. You are paid nothing for it.")
                Text("Hosting on this node is now off. Turn it on again in the hosting dashboard when you are ready.")
                if let until = reply.pausedUntil {
                    Text("This node was stopped twice within 30 days: it takes no new orders until \(until.formatted(date: .abbreviated, time: .shortened)).")
                }
                Text("The renter's machine is erased as soon as the platform confirms the lease has ended, within a minute.")
                    .foregroundStyle(.secondary)
                HStack {
                    Button("Open the hosting dashboard") { NSWorkspace.shared.open(URL(string: "https://app.nvto.com/hosting")!) }
                    Spacer()
                    Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            case .failed(let why):
                Text("The lease was not stopped").font(.title2).bold()
                Text(why).textSelection(.enabled)
                HStack {
                    Spacer()
                    Button("Close") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(24)
        .frame(width: 480, alignment: .leading)
    }
}

/// Opens the setup window at launch when there is setup to do.
struct Launcher: View {
    @ObservedObject var model: NodeModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        // The NVTO mark: with a dot while rented, dimmed while the node
        // is not open to renters.
        Image(nsImage: MenuBarMark.image(style: .node, badge: model.badge))
            .onAppear {
                model.start()
                if model.needsWindow {
                    openWindow(id: "setup")
                    NSApplication.shared.activate(ignoringOtherApps: true)
                }
            }
            .onChange(of: model.setupRequest) {
                openWindow(id: "setup")
                NSApplication.shared.activate(ignoringOtherApps: true)
            }
    }
}

struct NodeApp: App {
    @StateObject private var model = NodeModel()

    var body: some Scene {
        MenuBarExtra {
            MenuContent(model: model, updates: model.updates)
        } label: {
            Launcher(model: model)
        }
        Window("NVTO Node", id: "setup") {
            SetupView(model: model)
        }
        .windowResizability(.contentSize)
        Window("Stop this lease", id: "stop-lease") {
            StopLeaseView(model: model)
        }
        .windowResizability(.contentSize)
    }
}

/// Starting the node with the Mac, so that it is back after a restart or a
/// power cut without the owner. The app is a login item by default: it
/// turns itself on once, when the node first runs, and never again after
/// the owner switches it in the menu either way. A login item starts only
/// once someone logs in, so the menu also says when this Mac waits at the
/// login window after a restart (no automatic login, or FileVault on, with
/// which macOS ignores automatic login).
enum StartWithMac {
    static let chosenKey = "StartAtLoginChosen"

    static func defaultOn() {
        guard !UserDefaults.standard.bool(forKey: chosenKey) else { return }
        UserDefaults.standard.set(true, forKey: chosenKey)
        guard SMAppService.mainApp.status != .enabled else { return }
        do { try SMAppService.mainApp.register() } catch { NSLog("NVTO: could not start with the Mac: \(error)") }
        if SMAppService.mainApp.status == .requiresApproval {
            NSLog("NVTO: start at login waits for the owner's approval in System Settings > General > Login Items")
        }
    }

    static func set(_ on: Bool) {
        UserDefaults.standard.set(true, forKey: chosenKey)
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            NSLog("NVTO: could not change the login item: \(error)")
        }
    }

    /// Why the node will not be back by itself after a restart, if it
    /// will not; nil if it will. Read while the menu is drawn, so it only
    /// reads what is at hand: FileVault's state is found once, off the main
    /// thread, at launch (refresh). Asking fdesetup here, as 0.1.27 did,
    /// let the menu be drawn again while it waited, which asked again from
    /// inside the first question and ended the app at every launch.
    @MainActor static var loginWarning: String? {
        if SMAppService.mainApp.status != .enabled { return nil }
        if fileVaultOn == true { return "After a restart this Mac waits for a password (FileVault is on), and the node stays offline until someone logs in." }
        if !autoLogin { return "After a restart this Mac waits at the login window, and the node stays offline until someone logs in. To avoid that, turn on automatic login in System Settings > Users & Groups." }
        return nil
    }

    static var autoLogin: Bool {
        let user = CFPreferencesCopyValue("autoLoginUser" as CFString, "com.apple.loginwindow" as CFString, kCFPreferencesAnyUser, kCFPreferencesCurrentHost) as? String
            ?? (NSDictionary(contentsOfFile: "/Library/Preferences/com.apple.loginwindow.plist")?["autoLoginUser"] as? String)
        return user == NSUserName()
    }

    /// Whether FileVault is on, once refresh has found out; nil until then.
    @MainActor static var fileVaultOn: Bool?

    /// Finds FileVault's state in the background.
    @MainActor static func refresh() {
        Task.detached {
            let on = isFileVaultOn()
            await MainActor.run { fileVaultOn = on }
        }
    }

    nonisolated static func isFileVaultOn() -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/fdesetup")
        p.arguments = ["isactive"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return false }
        p.waitUntilExit()
        return p.terminationStatus == 0
    }
}

/// Brings the app back after a crash. While the app runs, a launch agent
/// of the owner's checks once a minute that it is running and opens it
/// again if not: a crash otherwise left the node offline, and the renter's
/// machine off, until the owner noticed (it happened twice, in
/// Virtualization's VNC server). The app takes the agent away whenever it
/// quits by itself (from the menu, for an update, at logout), so an owner
/// who quits it is not overruled; only an end the app does not see (a
/// crash, a force quit) leaves the agent to start it again.
enum Watchdog {
    static let label = "com.nvto.node.watchdog"

    static var plist: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/\(label).plist")
    }

    static var domain: String { "gui/\(getuid())" }

    /// The agent: the app's path goes in as $0, never into the script.
    static func agent(appPath: String) -> [String: Any] {
        [
            "Label": label,
            "ProgramArguments": ["/bin/sh", "-c", "/usr/bin/pgrep -xq NVTONode || exec /usr/bin/open -g \"$0\"", appPath],
            "StartInterval": 60,
            "LimitLoadToSessionType": "Aqua",
            "ProcessType": "Background",
        ]
    }

    static func arm() {
        let path = Bundle.main.bundlePath
        // Only the installed app: not a copy run from a disk image or a build.
        guard path.hasPrefix("/Applications/") else { return }
        do {
            try FileManager.default.createDirectory(at: plist.deletingLastPathComponent(), withIntermediateDirectories: true)
            let data = try PropertyListSerialization.data(fromPropertyList: agent(appPath: path), format: .xml, options: 0)
            try data.write(to: plist, options: .atomic)
        } catch {
            NSLog("NVTO: no watchdog: %@", "\(error)")
            return
        }
        launchctl(["bootout", "\(domain)/\(label)"])
        launchctl(["bootstrap", domain, plist.path])
    }

    static func disarm() {
        launchctl(["bootout", "\(domain)/\(label)"])
        try? FileManager.default.removeItem(at: plist)
    }

    private static func launchctl(_ arguments: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = arguments
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try? p.run()
        p.waitUntilExit()
    }
}

let watchdogDisarm = NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: nil) { _ in
    Watchdog.disarm()
}

// Counted before anything else runs, so that a release that ends the app
// at once is still seen to (see LaunchGuard). Only the installed app.
let launchGuard = LaunchGuard.standard
let launchVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
if Bundle.main.bundlePath.hasPrefix("/Applications/"), !launchVersion.isEmpty {
    if case .rollBack(let kept) = launchGuard.launch(version: launchVersion) {
        NSLog("NVTO: NVTO Node %@ did not stay up %d times; going back to %@", launchVersion, LaunchGuard.failures, kept)
        do {
            try launchGuard.restore(over: Bundle.main.bundleURL)
            // Started once this process has gone: opened while it runs,
            // the app would only be brought forward.
            let relaunch = Process()
            relaunch.executableURL = URL(fileURLWithPath: "/bin/sh")
            relaunch.arguments = ["-c", "sleep 2; exec /usr/bin/open -g \"$0\"", Bundle.main.bundlePath]
            try relaunch.run()
            exit(0)
        } catch {
            NSLog("NVTO: could not go back to %@: %@", kept, "\(error)")
        }
    }
    // From `stable` on, the launch is judged every 30 s until it has both
    // counted as up and been kept: alive is not enough, it must serve or be
    // able to (LaunchHealth). One that does not keeps its failed launches,
    // so the next launches count on towards going back, and is not kept.
    let launchedAt = Date()
    Task { @MainActor in
        try? await Task.sleep(nanoseconds: UInt64(LaunchGuard.stable * 1_000_000_000))
        var countedUp = false
        var lastReason: String?
        while true {
            let verdict = NodeModel.current?.launchHealth.verdict(at: Date()) ?? .unproven("the app has not started")
            let steps = LaunchGuard.steps(uptime: Date().timeIntervalSince(launchedAt), verdict: verdict)
            if steps.stayedUp, !countedUp {
                countedUp = true
                launchGuard.stayedUp(version: launchVersion)
                NSLog("NVTO: NVTO Node %@ counts as up (%@)", launchVersion, verdict == .setup ? "being set up" : "serving")
            }
            if steps.keep {
                // Tried once, as before: a copy that cannot be made now is
                // not retried every 30 s.
                await Task.detached(priority: .utility) {
                    do { try launchGuard.keep(app: Bundle.main.bundleURL, version: launchVersion) }
                    catch { NSLog("NVTO: could not keep this release to go back to: %@", "\(error)") }
                }.value
                break
            }
            if case .unproven(let why) = verdict, why != lastReason {
                lastReason = why
                NSLog("NVTO: NVTO Node %@ not yet shown to work: %@", launchVersion, why)
            }
            try? await Task.sleep(nanoseconds: 30_000_000_000)
        }
    }
}

// Stopping the app by signal (a logout, a script) must stop what it
// started, just as quitting from the menu does.
signal(SIGTERM, SIG_IGN)
let terminationSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
terminationSource.setEventHandler { NSApplication.shared.terminate(nil) }
terminationSource.resume()

NodeApp.main()

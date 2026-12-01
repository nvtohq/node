import Foundation
import Network
import Virtualization

/// Where the virtual machines live on disk.
///
///     <root>/base/        the prepared machine every lease starts from
///     <root>/current/     the machine now running, a copy of base
///     <root>/restore.ipsw the macOS image base was installed from
///
/// A machine is a directory with its disk, its auxiliary storage and the
/// identifiers macOS expects to find unchanged from boot to boot.
public struct VMStore: Sendable {
    public let root: URL

    public init(root: URL) {
        self.root = root
    }

    public static var standard: VMStore {
        // NVTO_VM_DIR keeps a test away from the machines this Mac serves.
        if let dir = ProcessInfo.processInfo.environment["NVTO_VM_DIR"], !dir.isEmpty {
            return VMStore(root: URL(fileURLWithPath: dir, isDirectory: true))
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return VMStore(root: support.appendingPathComponent("NVTO/Machines", isDirectory: true))
    }

    public var base: VMBundle { VMBundle(directory: root.appendingPathComponent("base", isDirectory: true)) }
    public var current: VMBundle { VMBundle(directory: root.appendingPathComponent("current", isDirectory: true)) }
    public var restoreImage: URL { root.appendingPathComponent("restore.ipsw") }

    /// Free space on the machines' volume, in GB, counting the macOS image
    /// as free: it is deleted once the base machine is installed.
    public func freeGB() -> UInt64 {
        let fm = FileManager.default
        try? fm.createDirectory(at: root, withIntermediateDirectories: true)
        let values = try? root.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        var free = UInt64(max(0, values?.volumeAvailableCapacityForImportantUsage ?? 0))
        if let image = try? fm.attributesOfItem(atPath: restoreImage.path)[.size] as? UInt64 { free += image }
        return free >> 30
    }

    /// The lease the current machine belongs to, if a renter has had it.
    /// Kept in the machine's own directory, so a fresh copy has none.
    public var currentLease: String? {
        get {
            (try? String(contentsOf: current.directory.appendingPathComponent("lease"), encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        }
    }

    /// Persist ownership before boot; a failed write must never leave a
    /// renter's disk looking like an unused machine on the next restart.
    public func assignCurrentLease(_ id: String?) throws {
        let file = current.directory.appendingPathComponent("lease")
        if let id {
            try id.write(to: file, atomically: true, encoding: .utf8)
        } else if FileManager.default.fileExists(atPath: file.path) {
            try FileManager.default.removeItem(at: file)
        }
    }

    /// Deletes the current machine. The next lease gets a fresh copy.
    public func discardCurrent() throws {
        if FileManager.default.fileExists(atPath: current.directory.path) {
            try FileManager.default.removeItem(at: current.directory)
        }
    }

    /// Replaces the current machine with a fresh copy of the base. On APFS
    /// the copy shares the base's blocks until the renter writes to it.
    public func resetCurrent() throws {
        let fm = FileManager.default
        guard base.exists else { throw VMError.noBaseImage }
        if fm.fileExists(atPath: current.directory.path) { try fm.removeItem(at: current.directory) }
        try fm.copyItem(at: base.directory, to: current.directory)
        // Each lease's machine gets its own remote desktop password.
        try? fm.removeItem(at: current.desktopPassword)
    }
}

public struct VMBundle: Sendable {
    public let directory: URL

    public var disk: URL { directory.appendingPathComponent("disk.img") }
    public var auxiliary: URL { directory.appendingPathComponent("aux.img") }
    public var hardwareModel: URL { directory.appendingPathComponent("hardware-model") }
    public var machineIdentifier: URL { directory.appendingPathComponent("machine-identifier") }
    public var macAddress: URL { directory.appendingPathComponent("mac-address") }
    /// The password of the machine's remote desktop when the host serves
    /// it (HostDesktop); made for each lease's machine.
    public var desktopPassword: URL { directory.appendingPathComponent("desktop-password") }

    public var exists: Bool { FileManager.default.fileExists(atPath: disk.path) }
}

public enum VMError: Error, CustomStringConvertible {
    case noBaseImage
    case unsupportedHost(String)
    case damagedBundle(String)
    case noAddress
    case notEnoughDisk(freeGB: UInt64)
    case badRestoreImage

    public var description: String {
        switch self {
        case .noBaseImage: return "there is no base machine yet; prepare one first"
        case .badRestoreImage: return "the downloaded macOS image could not be read; it was removed and will be downloaded again"
        case .unsupportedHost(let why): return "this Mac cannot run the virtual machine: \(why)"
        case .damagedBundle(let what): return "the machine on disk is incomplete: \(what)"
        case .noAddress: return "the virtual machine did not get a network address"
        case .notEnoughDisk(let free): return "there is not enough free disk space for a machine: \(free) GB free, and \(VMResources.hostReserveGB + VMResources.guestUpdateGB + VMResources.minimumDiskGB) GB are needed"
        }
    }
}

public struct VMResources: Sendable {
    public var cpuCount: Int
    public var memoryBytes: UInt64
    public var diskBytes: UInt64

    public init(cpuCount: Int, memoryBytes: UInt64, diskBytes: UInt64) {
        self.cpuCount = cpuCount
        self.memoryBytes = memoryBytes
        self.diskBytes = diskBytes
    }

    /// What installing a machine costs on disk besides the machine's own
    /// disk: the installed base, and room the host keeps for itself (system
    /// updates, logs, the owner's own use).
    static let baseGB: UInt64 = 25
    static let hostReserveGB: UInt64 = 30
    /// Room for the guest's own macOS updates, which write new system blocks
    /// beside the ones it shares with the base.
    static let guestUpdateGB: UInt64 = 10
    /// Below this the guest's macOS leaves a renter too little to work in.
    static let minimumDiskGB: UInt64 = 80
    static let maximumDiskGB: UInt64 = 500

    /// The size of disk a new machine can be given on a volume with this
    /// much free space (measured before the base is installed), in GB, or
    /// nil if there is not enough.
    ///
    /// A lease's machine is an APFS copy of the base and shares its blocks:
    /// the guest's macOS (some 25 GB) is on disk once, in the base, however
    /// many copies there are. What a renter can add is what is free inside
    /// their machine, its size less that shared system. So the base plus a
    /// full machine take about the machine's size, and the machine may have
    /// all the free space but the host's reserve and room for the guest's
    /// own updates, rounded down to 10 GB. A renter who fills their disk
    /// still cannot fill the owner's.
    public static func diskGB(forFreeGB free: UInt64) -> UInt64? {
        guard free > max(baseGB, guestUpdateGB) + hostReserveGB else { return nil }
        let size = min((free - hostReserveGB - guestUpdateGB) / 10 * 10, maximumDiskGB)
        return size >= minimumDiskGB ? size : nil
    }

    /// What a rented machine gets: all but two of the host's cores and all
    /// but 4 GB of its memory, within what the framework allows. diskGB is
    /// used only when a machine is installed; a machine that exists keeps
    /// the disk it was made with.
    public static func forThisHost(diskGB: UInt64 = 128) -> VMResources {
        let cores = ProcessInfo.processInfo.processorCount
        let memory = ProcessInfo.processInfo.physicalMemory
        let gb: UInt64 = 1 << 30
        let cpu = max(VZVirtualMachineConfiguration.minimumAllowedCPUCount, min(VZVirtualMachineConfiguration.maximumAllowedCPUCount, cores - 2))
        let mem = max(VZVirtualMachineConfiguration.minimumAllowedMemorySize, min(VZVirtualMachineConfiguration.maximumAllowedMemorySize, memory > 8 * gb ? memory - 4 * gb : memory / 2))
        var resources = VMResources(cpuCount: cpu, memoryBytes: mem, diskBytes: diskGB * gb)
        // On a Mac that is also somebody's workstation, give the machine
        // less than everything: NVTO_VM_CPUS and NVTO_VM_MEMORY_GB.
        let env = ProcessInfo.processInfo.environment
        if let cpus = env["NVTO_VM_CPUS"].flatMap(Int.init), cpus >= 1 { resources.cpuCount = min(cpus, cpu) }
        if let limit = env["NVTO_VM_MEMORY_GB"].flatMap(UInt64.init), limit >= 4 { resources.memoryBytes = min(limit * gb, mem) }
        return resources
    }
}

/// Builds the framework's configuration for a machine on disk.
@MainActor
public enum VMConfiguration {
    public static func make(bundle: VMBundle, resources: VMResources, display: Bool = true, network guestNetwork: GuestNetwork? = nil) throws -> VZVirtualMachineConfiguration {
        guard let modelData = try? Data(contentsOf: bundle.hardwareModel), let model = VZMacHardwareModel(dataRepresentation: modelData) else {
            throw VMError.damagedBundle("hardware model")
        }
        guard model.isSupported else { throw VMError.unsupportedHost("the machine was made for a different kind of Mac") }
        guard let idData = try? Data(contentsOf: bundle.machineIdentifier), let identifier = VZMacMachineIdentifier(dataRepresentation: idData) else {
            throw VMError.damagedBundle("machine identifier")
        }

        let platform = VZMacPlatformConfiguration()
        platform.hardwareModel = model
        platform.machineIdentifier = identifier
        platform.auxiliaryStorage = VZMacAuxiliaryStorage(contentsOf: bundle.auxiliary)

        let config = VZVirtualMachineConfiguration()
        config.platform = platform
        config.bootLoader = VZMacOSBootLoader()
        config.cpuCount = resources.cpuCount
        config.memorySize = resources.memoryBytes

        // A renter's machine (the one with a guest network) is a copy that
        // is erased when the lease ends, so its disk trades the last
        // seconds of writes on a power cut for speed: the host's cache
        // holds the writes, and a flush the guest asks for is an fsync,
        // not a full flush through the drive's cache. Builds and package
        // installs write many small files and are much slower with every
        // flush made full. The guest's file system stays consistent across
        // a crash of the app; only a power cut can lose what was not yet
        // flushed. The base machine, which every lease starts from, keeps
        // the safe default.
        let attachment = guestNetwork == nil
            ? try VZDiskImageStorageDeviceAttachment(url: bundle.disk, readOnly: false)
            : try VZDiskImageStorageDeviceAttachment(url: bundle.disk, readOnly: false, cachingMode: .cached, synchronizationMode: .fsync)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: attachment)]

        // With a guest network every frame passes through the helper and
        // its rules. Without one the machine gets the system's NAT, which
        // lets it reach the owner's local network: for preparing the base
        // machine only, never for a renter.
        let network = VZVirtioNetworkDeviceConfiguration()
        if let guestNetwork {
            network.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: guestNetwork.machineEnd)
        } else {
            network.attachment = VZNATNetworkDeviceAttachment()
        }
        if let text = try? String(contentsOf: bundle.macAddress, encoding: .utf8), let mac = VZMACAddress(string: text.trimmingCharacters(in: .whitespacesAndNewlines)) {
            network.macAddress = mac
        }
        config.networkDevices = [network]

        if display {
            let graphics = VZMacGraphicsDeviceConfiguration()
            graphics.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1920, heightInPixels: 1200, pixelsPerInch: 80)]
            config.graphicsDevices = [graphics]
            config.keyboards = [VZUSBKeyboardConfiguration()]
            config.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
        }
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
        try config.validate()
        return config
    }
}

/// Creates the base machine: downloads the macOS image Apple offers for this
/// Mac and installs it onto a new disk. What cannot be done here is the
/// first-run setup inside the guest (an account, Remote Login, Screen
/// Sharing): that is done once by hand, in a window, before the base is used.
@MainActor
public enum VMInstaller {
    /// The image for this host: one already in the store, or one the owner
    /// already has (in /Users/Shared or Downloads, for instance copied from
    /// another Mac), or else downloaded from Apple, picking up a download
    /// that was interrupted. An image that cannot be read is removed and
    /// fetched again.
    public static func restoreImage(store: VMStore, progress: @escaping @Sendable (Double) -> Void) async throws -> VZMacOSRestoreImage {
        let fm = FileManager.default
        try fm.createDirectory(at: store.root, withIntermediateDirectories: true)
        if fm.fileExists(atPath: store.restoreImage.path) {
            if let image = await usable(store.restoreImage) { return image }
            try? fm.removeItem(at: store.restoreImage)
        }
        // Used where it is, and left there: it is the owner's file.
        for url in existingImages() {
            if let image = await usable(url) { return image }
        }
        let latest = try await VZMacOSRestoreImage.latestSupported
        let partial = store.root.appendingPathComponent("restore.ipsw.partial")
        try await ResumableDownload.fetch(latest.url, to: store.restoreImage, partial: partial, progress: progress)
        if let image = await usable(store.restoreImage) { return image }
        try? fm.removeItem(at: store.restoreImage)
        throw VMError.badRestoreImage
    }

    /// The image at url, if it can be read and this Mac can run it.
    static func usable(_ url: URL) async -> VZMacOSRestoreImage? {
        guard let image = try? await VZMacOSRestoreImage.image(from: url),
              let config = image.mostFeaturefulSupportedConfiguration, config.hardwareModel.isSupported else { return nil }
        return image
    }

    /// macOS images the owner already has, newest first.
    nonisolated static func existingImages(in directories: [URL]? = nil) -> [URL] {
        let fm = FileManager.default
        let dirs = directories ?? ([URL(fileURLWithPath: "/Users/Shared")] + fm.urls(for: .downloadsDirectory, in: .userDomainMask))
        var found: [(URL, Date)] = []
        for dir in dirs {
            let items = (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles])) ?? []
            for url in items where url.pathExtension.lowercased() == "ipsw" {
                let date = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                found.append((url, date))
            }
        }
        return found.sorted { $0.1 > $1.1 }.map(\.0)
    }

    /// Lays out an empty machine for the image and installs macOS on it.
    /// The resources for a machine about to be installed in this store:
    /// this host's cores and memory, and a disk sized to the free space.
    public static func resources(for store: VMStore) throws -> VMResources {
        let free = store.freeGB()
        guard let disk = VMResources.diskGB(forFreeGB: free) else { throw VMError.notEnoughDisk(freeGB: free) }
        return .forThisHost(diskGB: disk)
    }

    public static func install(image: VZMacOSRestoreImage, into bundle: VMBundle, resources: VMResources, progress: @escaping @Sendable (Double) -> Void) async throws {
        guard let requirements = image.mostFeaturefulSupportedConfiguration else {
            throw VMError.unsupportedHost("this version of macOS cannot be virtualized here")
        }
        guard requirements.hardwareModel.isSupported else { throw VMError.unsupportedHost("hardware model not supported") }
        let fm = FileManager.default
        try fm.createDirectory(at: bundle.directory, withIntermediateDirectories: true)

        // A sparse file: it takes space only as the guest writes.
        fm.createFile(atPath: bundle.disk.path, contents: nil)
        let handle = try FileHandle(forWritingTo: bundle.disk)
        try handle.truncate(atOffset: resources.diskBytes)
        try handle.close()

        try requirements.hardwareModel.dataRepresentation.write(to: bundle.hardwareModel)
        try VZMacMachineIdentifier().dataRepresentation.write(to: bundle.machineIdentifier)
        try VZMACAddress.randomLocallyAdministered().string.write(to: bundle.macAddress, atomically: true, encoding: .utf8)
        _ = try VZMacAuxiliaryStorage(creatingStorageAt: bundle.auxiliary, hardwareModel: requirements.hardwareModel)

        var needed = resources
        needed.cpuCount = max(needed.cpuCount, requirements.minimumSupportedCPUCount)
        needed.memoryBytes = max(needed.memoryBytes, requirements.minimumSupportedMemorySize)
        let config = try VMConfiguration.make(bundle: bundle, resources: needed)
        let machine = VZVirtualMachine(configuration: config)
        let installer = VZMacOSInstaller(virtualMachine: machine, restoringFromImageAt: image.url)
        let observation = installer.progress.observe(\.fractionCompleted) { p, _ in progress(p.fractionCompleted) }
        defer { observation.invalidate() }
        try await installer.install()
    }
}

/// Downloads a file into a partial file and then moves it into place. A
/// partial file left by an earlier attempt is continued with an HTTP range
/// request, so an interrupted 17 GB download does not start over.
final class ResumableDownload: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let partial: URL
    private let report: @Sendable (Double) -> Void
    private var handle: FileHandle?
    private var written: Int64
    private var total: Int64 = 0
    private var failure: Error?
    private var continuation: CheckedContinuation<Void, Error>?

    private init(partial: URL, written: Int64, report: @escaping @Sendable (Double) -> Void) {
        self.partial = partial
        self.written = written
        self.report = report
    }

    static func fetch(_ url: URL, to destination: URL, partial: URL, configuration: URLSessionConfiguration = .default,
                      progress: @escaping @Sendable (Double) -> Void) async throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: partial.path) { fm.createFile(atPath: partial.path, contents: nil) }
        let have = (try? fm.attributesOfItem(atPath: partial.path)[.size] as? Int64) ?? 0
        let download = ResumableDownload(partial: partial, written: have, report: progress)
        var request = URLRequest(url: url)
        if have > 0 { request.setValue("bytes=\(have)-", forHTTPHeaderField: "Range") }
        let session = URLSession(configuration: configuration, delegate: download, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            download.continuation = c
            session.dataTask(with: request).resume()
        }
        try? fm.removeItem(at: destination)
        try fm.moveItem(at: partial, to: destination)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let expected = max(response.expectedContentLength, 0)
        do {
            switch status {
            case 206: // continuing
                total = written + expected
            case 200: // the server sent it all: start the file again
                written = 0
                total = expected
                try FileHandle(forWritingTo: partial).truncate(atOffset: 0)
            case 416: // nothing left to send: the partial file is complete
                completionHandler(.cancel)
                return
            default:
                throw URLError(.badServerResponse)
            }
            let h = try FileHandle(forWritingTo: partial)
            try h.seekToEnd()
            handle = h
            completionHandler(.allow)
        } catch {
            failure = error
            completionHandler(.cancel)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        do {
            try handle?.write(contentsOf: data)
            written += Int64(data.count)
            if total > 0 { report(min(1, Double(written) / Double(total))) }
        } catch {
            failure = error
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        try? handle?.close()
        handle = nil
        let c = continuation
        continuation = nil
        if let failure {
            c?.resume(throwing: failure)
        } else if let error, (error as? URLError)?.code != .cancelled {
            c?.resume(throwing: error)
        } else {
            c?.resume()
        }
    }
}

/// A running machine.
@MainActor
public final class VMRunner: NSObject, VZVirtualMachineDelegate {
    public let machine: VZVirtualMachine
    public let bundle: VMBundle
    /// Called when the guest stops, whether it shut down or failed.
    public var onStop: ((Error?) -> Void)?

    /// The machine's filtered network, if it has one.
    public let network: GuestNetwork?
    /// The remote desktop the host serves for the machine, if it does
    /// (HostDesktop); otherwise renters reach the guest's own Screen Sharing.
    public let desktop: HostDesktop.Config?
    private var hostDesktop: HostDesktop?
    /// Set once a host desktop has been attached to this machine. It is
    /// never attached again: Virtualization's VNC server stops the whole
    /// app on an assertion (in -[_VZVirtualMachineAccessor
    /// addAccessorObserver:]) when a second server is given a machine a
    /// stopped one was given, as happened when a lease's network was held
    /// and let go. While the network is held the network helper cuts and
    /// refuses viewers instead (vmnet, desktopGate).
    private var desktopAttached = false
    /// Set while the machine's network is held. The desktop stays up; the
    /// helper keeps viewers out.
    var desktopHeld = false
    private var desktopTask: Task<Void, Never>?
    private var startTask: Task<Void, Error>?
    private var stopTask: Task<Void, Never>?

    public init(bundle: VMBundle, resources: VMResources, display: Bool = true, network: GuestNetwork? = nil, desktop: HostDesktop.Config? = nil) throws {
        self.bundle = bundle
        self.network = network
        self.desktop = desktop
        machine = VZVirtualMachine(configuration: try VMConfiguration.make(bundle: bundle, resources: resources, display: display || desktop != nil, network: network))
        super.init()
        machine.delegate = self
    }

    public func start() async throws {
        guard stopTask == nil else { throw CancellationError() }
        let start = Task { try await machine.start() }
        startTask = start
        defer { startTask = nil }
        try await start.value
        openDesktop()
    }

    /// Starts the host's remote desktop if the machine should have one and
    /// it is not up. A failure is logged and leaves the machine without a
    /// remote desktop; SSH is unaffected.
    func openDesktop() {
        guard let desktop, stopTask == nil, !desktopAttached, desktopTask == nil else { return }
        desktopAttached = true
        desktopTask = Task {
            defer { desktopTask = nil }
            do {
                let served = try await HostDesktop.start(desktop, machine: machine)
                if stopTask == nil {
                    hostDesktop = served
                    NSLog("NVTO machine: remote desktop served by the host on 127.0.0.1:%d", served.port)
                } else {
                    served.stop()
                }
            } catch {
                NSLog("NVTO machine: no remote desktop: %@", "\(error)")
            }
        }
    }

    /// Stops the host's remote desktop, cutting off whoever is connected,
    /// when the machine stops. Only then: see desktopAttached.
    func closeDesktop() {
        hostDesktop?.stop()
        hostDesktop = nil
    }

    /// Freezes the machine with its memory, for a lease that may be
    /// confirmed again; false if it cannot be paused now (it is starting or
    /// stopping), in which case the caller powers it off.
    public func pause() async -> Bool {
        guard stopTask == nil, startTask == nil, machine.canPause else { return false }
        do { try await machine.pause(); return true }
        catch { NSLog("NVTO machine: could not pause: %@", "\(error)"); return false }
    }

    public func resume() async -> Bool {
        guard stopTask == nil, machine.canResume else { return false }
        do { try await machine.resume(); openDesktop(); return true }
        catch { NSLog("NVTO machine: could not resume: %@", "\(error)"); return false }
    }

    /// Cuts networking, then power. Return only once the stopped machine
    /// has released its disk, so the caller can safely replace it.
    public func stop() async {
        network?.stop()
        closeDesktop()
        if let stopTask { await stopTask.value; return }
        let starting = startTask
        let stop = Task {
            // Virtualization cannot stop a guest in the middle of starting.
            // Its network is already dead; wait before releasing its disk.
            _ = try? await starting?.value
            while machine.state != .stopped && machine.state != .error {
                // A paused machine that cannot be stopped as it is is
                // resumed first; its network is already gone.
                if machine.state == .paused, !machine.canStop, machine.canResume {
                    try? await machine.resume()
                }
                if machine.canStop {
                    do { try await machine.stop() }
                    catch { NSLog("NVTO machine: power-off failed, keeping network off and retrying: %@", "\(error)") }
                }
                if machine.state != .stopped && machine.state != .error {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                }
            }
        }
        stopTask = stop
        await stop.value
    }

    /// Where the host reaches the machine's SSH: a loopback port when the
    /// machine is on a guest network, its own address otherwise.
    public struct Endpoint: Sendable, Equatable {
        public let host: String
        public let port: UInt16
    }

    /// Waits until the machine's SSH answers and returns where.
    public func sshEndpoint(timeout: TimeInterval = 180) async throws -> Endpoint {
        guard let network else { return Endpoint(host: try await address(timeout: timeout), port: 22) }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await GuestNetwork.sshGreets(port: network.sshPort) { return Endpoint(host: "127.0.0.1", port: network.sshPort) }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        throw VMError.noAddress
    }

    /// The guest's address on the host's NAT network, read from the DHCP
    /// leases macOS keeps, once the guest's SSH port answers there. That
    /// takes some seconds after the guest boots.
    public func address(timeout: TimeInterval = 180) async throws -> String {
        guard let text = try? String(contentsOf: bundle.macAddress, encoding: .utf8) else { throw VMError.damagedBundle("MAC address") }
        let wanted = Self.normalize(text)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            // A lease can be left over from the last machine with this
            // MAC address, so the address counts only once the guest
            // answers on it.
            if let found = Self.leasedAddress(for: wanted), await Self.answers(found, port: 22) { return found }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        throw VMError.noAddress
    }

    /// Whether something accepts a TCP connection at host:port within two
    /// seconds.
    nonisolated static func answers(_ host: String, port: UInt16) async -> Bool {
        await withCheckedContinuation { continuation in
            let connection = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
            let once = Once()
            let finish: @Sendable (Bool) -> Void = { ok in
                guard once.first() else { return }
                connection.cancel()
                continuation.resume(returning: ok)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                default: break
                }
            }
            connection.start(queue: .global())
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { finish(false) }
        }
    }

    /// /var/db/dhcpd_leases writes each octet without its leading zero
    /// ("1,a:b:c:d:e:f"), so both sides are compared in that form.
    nonisolated static func normalize(_ mac: String) -> String {
        mac.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().split(separator: ":").map { part in
            let trimmed = part.drop { $0 == "0" }
            return trimmed.isEmpty ? "0" : String(trimmed)
        }.joined(separator: ":")
    }

    nonisolated static func leasedAddress(for mac: String, leases: String? = nil) -> String? {
        guard let text = leases ?? (try? String(contentsOfFile: "/var/db/dhcpd_leases", encoding: .utf8)) else { return nil }
        var address: String?
        var found: String?
        for raw in text.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line == "{" { address = nil }
            if line.hasPrefix("ip_address=") { address = String(line.dropFirst("ip_address=".count)) }
            if line.hasPrefix("hw_address="), let comma = line.firstIndex(of: ",") {
                // The newest lease for an address is listed first.
                if normalize(String(line[line.index(after: comma)...])) == mac, found == nil { found = address }
            }
        }
        return found
    }

    public nonisolated func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        Task { @MainActor in self.onStop?(nil) }
    }

    public nonisolated func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        Task { @MainActor in self.onStop?(error) }
    }
}

/// Lets exactly one caller through.
final class Once: @unchecked Sendable {
    private var done = false
    private let lock = NSLock()

    func first() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

extension FileManager {
    /// The space the files under a directory take on disk, in bytes; files
    /// that share blocks (APFS copies) are each counted in full.
    public func allocatedSizeOfDirectory(at url: URL) throws -> UInt64 {
        var total: UInt64 = 0
        let keys: [URLResourceKey] = [.totalFileAllocatedSizeKey, .isRegularFileKey]
        guard let walk = enumerator(at: url, includingPropertiesForKeys: keys) else { return 0 }
        for case let file as URL in walk {
            let v = try file.resourceValues(forKeys: Set(keys))
            if v.isRegularFile == true { total += UInt64(v.totalFileAllocatedSize ?? 0) }
        }
        return total
    }
}

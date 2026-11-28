import Foundation

/// What the host does to a machine without anyone sitting in front of it.
///
/// Two channels are used. A machine that is not running can have its disk
/// mounted on the host, and files written into it: that is how the base
/// machine is prepared. A machine that is running is reached over SSH with a
/// key only this host holds, which the preparation put into the guest: that
/// is how each renter's keys are installed.
public enum Provisioning {
    public struct Failure: Error, CustomStringConvertible {
        public let description: String
    }

    /// The host's own key for logging in to its machines. It never leaves
    /// this Mac and is not the renter's key.
    public static func hostKey(store: VMStore) throws -> URL {
        let key = store.root.appendingPathComponent("provision_key")
        if !FileManager.default.fileExists(atPath: key.path) {
            try FileManager.default.createDirectory(at: store.root, withIntermediateDirectories: true)
            try run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "nvto-host", "-f", key.path])
        }
        return key
    }

    /// The line that lets the guest's administrators use sudo without a
    /// password. The renter is the administrator of a machine that exists
    /// only for them, and the host needs it to configure the guest.
    static let sudoRule = "%admin ALL=(ALL) NOPASSWD: ALL"

    /// Prepares a stopped base machine: the host's key goes into the
    /// account's authorized_keys and administrators get password-less sudo.
    /// It can be run again; it changes nothing that is already in place.
    /// Returns the name of the guest account.
    @discardableResult
    public static func prepareBase(store: VMStore) throws -> String {
        guard store.base.exists else { throw VMError.noBaseImage }
        let publicKey = try String(contentsOf: try hostKey(store: store).appendingPathExtension("pub"), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let account: String = try withGuestData(of: store.base) { data in
            let fm = FileManager.default
            // What the automatic first-run setup left: its trigger and
            // script have done their job and must not reach a renter.
            for leftover in ["private/etc/crontab", "private/var/db/nvto-firstboot.sh"] {
                try? fm.removeItem(at: data.appendingPathComponent(leftover))
            }
            // A machine that set itself up must have passed its own check.
            // (One set up by hand has neither marker.)
            let db = data.appendingPathComponent("private/var/db")
            if fm.fileExists(atPath: db.appendingPathComponent(".nvto-firstboot-done").path),
               !fm.fileExists(atPath: db.appendingPathComponent(".nvto-firstboot-ok").path) {
                throw Failure(description: "the machine's own setup did not pass its check (see /var/log/nvto-firstboot.log in the machine)")
            }
            let users = try fm.contentsOfDirectory(atPath: data.appendingPathComponent("Users").path).filter { $0 != "Shared" && !$0.hasPrefix(".") }
            guard users.count == 1, let account = users.first else {
                throw Failure(description: "expected one account in the base machine, found \(users.sorted())")
            }
            let ssh = data.appendingPathComponent("Users/\(account)/.ssh")
            try fm.createDirectory(at: ssh, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let authorized = ssh.appendingPathComponent("authorized_keys")
            let existing = (try? String(contentsOf: authorized, encoding: .utf8)) ?? ""
            if !existing.contains(publicKey) {
                try (existing + (existing.isEmpty || existing.hasSuffix("\n") ? "" : "\n") + publicKey + "\n").write(to: authorized, atomically: false, encoding: .utf8)
            }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: authorized.path)

            // sudoers must stay owned by root, so it is edited in place: a
            // file the host created would belong to the wrong user and sudo
            // would refuse it.
            let sudoers = data.appendingPathComponent("private/etc/sudoers")
            let rules = try String(contentsOf: sudoers, encoding: .utf8)
            if !rules.contains(sudoRule) {
                // The file is read-only even for its owner; sudo insists on
                // that mode, so it is put back afterwards.
                try fm.setAttributes([.posixPermissions: 0o640], ofItemAtPath: sudoers.path)
                defer { try? fm.setAttributes([.posixPermissions: 0o440], ofItemAtPath: sudoers.path) }
                let handle = try FileHandle(forWritingTo: sudoers)
                defer { try? handle.close() }
                try handle.seekToEnd()
                try handle.write(contentsOf: Data(((rules.hasSuffix("\n") ? "" : "\n") + sudoRule + "\n").utf8))
            }
            return account
        }
        try account.write(to: accountFile(store: store), atomically: true, encoding: .utf8)
        return account
    }

    /// The account the automatic first-run setup makes in the base machine.
    /// It is the host's way in (by key only); its password is random and
    /// kept by nobody. Renters get their own account.
    static let setupAccount = "nvto"

    /// Where the base machine keeps the installers of the remote desktops
    /// offered to renters (Jump Desktop Connect, UU Remote).
    static let installersDirectory = "/Users/Shared/NVTO"

    /// The access lists Remote Login and Screen Sharing ask. An account
    /// that is not on them is refused even with the right key or password.
    static let accessLists = "com.apple.access_ssh com.apple.access_screensharing"

    /// What a new machine runs once, as root, at its first boot: it makes
    /// the account, turns on Remote Login and Screen Sharing, marks Setup
    /// Assistant as done, removes its own trigger and shuts down. It logs
    /// to /var/log/nvto-firstboot.log in the machine.
    static let firstRunScript = """
    #!/bin/sh
    exec >>/private/var/log/nvto-firstboot.log 2>&1
    [ -e /private/var/db/.nvto-firstboot-done ] && exit 0
    mkdir /private/var/db/.nvto-firstboot-lock 2>/dev/null || exit 0
    date
    U=\(setupAccount)
    # Before the commands are echoed to the log: the password must not be
    # written anywhere.
    if ! /usr/bin/id $U >/dev/null 2>&1; then
      /usr/sbin/sysadminctl -addUser $U -fullName NVTO -admin -password "$(/usr/bin/openssl rand -base64 24)" 2>&1 | /usr/bin/grep -v -i password
    fi
    set -x
    /usr/sbin/createhomedir -c -u $U
    /bin/launchctl enable system/com.openssh.sshd
    /bin/launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist
    /bin/launchctl enable system/com.apple.screensharing
    /bin/launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.screensharing.plist
    # Turned on this way, each service still asks its access list, which
    # System Settings would have filled in: without it sshd accepts the
    # key and then refuses the account. The account is added by name (a
    # nested administrators group is not honoured); each renter's account
    # is added when it is made.
    for g in \(accessLists); do
      /usr/sbin/dseditgroup -o read $g >/dev/null 2>&1 || /usr/sbin/dseditgroup -o create -q $g
      /usr/sbin/dseditgroup -o edit -a $U -t user $g
    done
    # The renter should not meet an account they do not know at the login
    # window: this one is the host's, and is kept out of sight.
    /usr/bin/dscl . -create /Users/$U IsHidden 1
    # A machine that is rented does not sleep or blank its display (a remote
    # desktop would find it dark), and does not fetch macOS updates on the
    # owner's line or restart itself for them.
    /usr/bin/pmset -a sleep 0 displaysleep 0 disksleep 0
    /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool false
    /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool false
    /usr/bin/defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool false
    # Remote desktops that do well on a slow line, for renters who want one:
    # the vendors' own installers, fetched from them and kept only if they
    # carry the vendor's Apple-notarized signature. Each renter's machine
    # installs them when it is made, so no two share a device identity.
    D=\(installersDirectory)
    /bin/mkdir -p $D
    keep() { # file, vendor's team
      if /usr/sbin/pkgutil --check-signature "$1" | /usr/bin/grep -q "($2)" && /usr/sbin/spctl -a -t install "$1"; then
        /bin/chmod 644 "$1"
      else
        /bin/rm -f "$1"
      fi
    }
    if /usr/bin/curl -fsSL --retry 2 -m 240 -o /tmp/jump.dmg https://jumpdesktop.com/downloads/connect/mac &&
       /usr/bin/hdiutil attach -nobrowse -readonly -quiet /tmp/jump.dmg -mountpoint /tmp/jump; then
      /bin/cp /tmp/jump/.jdc.sparkle_guided.pkg "$D/JumpDesktopConnect.pkg" || /bin/cp /tmp/jump/*.pkg "$D/JumpDesktopConnect.pkg"
      /usr/bin/hdiutil detach -quiet /tmp/jump
      keep "$D/JumpDesktopConnect.pkg" 2HCKV38EEC
    fi
    /bin/rm -f /tmp/jump.dmg
    if /usr/bin/curl -fsSL --retry 2 -m 240 -o "$D/UURemote.pkg" "https://api.nrd.nie.163.com/api/v1/release/dl/4?channel=gwqd"; then
      keep "$D/UURemote.pkg" PU9BNSBJW7
    fi
    ls -l $D
    /usr/bin/touch /private/var/db/.AppleSetupDone
    # The crontab cannot be removed from in here (the host wrote it); the
    # host removes it once the machine is off. Until then the marker below
    # keeps this from running twice.
    /usr/bin/touch /private/var/db/.nvto-firstboot-done
    # The machine checks its own work, and says so only if the host will be
    # able to log in: the account exists, is on both access lists, and
    # Remote Login is loaded. The host does not call the base ready without it.
    ok=1
    /usr/bin/id $U >/dev/null 2>&1 || ok=
    for g in \(accessLists); do
      /usr/sbin/dseditgroup -o checkmember -m $U $g >/dev/null 2>&1 || ok=
    done
    /bin/launchctl print system/com.openssh.sshd >/dev/null 2>&1 || ok=
    if [ -n "$ok" ]; then /usr/bin/touch /private/var/db/.nvto-firstboot-ok; fi
    /bin/rmdir /private/var/db/.nvto-firstboot-lock
    /sbin/shutdown -h now

    """

    /// Arranges for a freshly installed, stopped base machine to do its own
    /// first-run setup, so that nobody has to click through Setup Assistant:
    /// the script above goes onto its disk with a system crontab that runs
    /// it (cron starts on its own when /etc/crontab exists, and runs before
    /// anyone has logged in). Returns false, changing nothing, if the
    /// machine has already been set up or has an account.
    @discardableResult
    public static func prepareFirstRun(store: VMStore) throws -> Bool {
        guard store.base.exists else { throw VMError.noBaseImage }
        return try withGuestData(of: store.base) { data in
            let fm = FileManager.default
            let users = ((try? fm.contentsOfDirectory(atPath: data.appendingPathComponent("Users").path)) ?? []).filter { $0 != "Shared" && !$0.hasPrefix(".") }
            guard users.isEmpty, !fm.fileExists(atPath: data.appendingPathComponent("private/var/db/.AppleSetupDone").path) else { return false }
            try firstRunScript.write(to: data.appendingPathComponent("private/var/db/nvto-firstboot.sh"), atomically: false, encoding: .utf8)
            try "* * * * * root /bin/sh /private/var/db/nvto-firstboot.sh\n".write(to: data.appendingPathComponent("private/etc/crontab"), atomically: false, encoding: .utf8)
            return true
        }
    }

    static func accountFile(store: VMStore) -> URL { store.root.appendingPathComponent("account") }

    /// The guest account the base machine was prepared with, or nil if it
    /// has not been prepared.
    public static func account(store: VMStore) -> String? {
        (try? String(contentsOf: accountFile(store: store), encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Mounts the data volume of a stopped machine's disk on the host for
    /// the length of the closure.
    static func withGuestData<T>(of bundle: VMBundle, _ body: (URL) throws -> T) throws -> T {
        let attached = try run("/usr/bin/hdiutil", ["attach", "-nomount", "-imagekey", "diskimage-class=CRawDiskImage", bundle.disk.path])
        guard let whole = attached.split(separator: "\n").first?.split(whereSeparator: { $0 == " " || $0 == "\t" }).first.map(String.init) else {
            throw Failure(description: "could not attach \(bundle.disk.path)")
        }
        defer { _ = try? run("/usr/bin/hdiutil", ["detach", whole]) }
        guard let store = attached.split(separator: "\n").first(where: { $0.contains("Apple_APFS ") })?.split(whereSeparator: { $0 == " " || $0 == "\t" }).first.map({ $0.replacingOccurrences(of: "/dev/", with: "") }) else {
            throw Failure(description: "the disk has no macOS container")
        }
        // The volume with the Data role, in the container on that store.
        let listing = try run("/usr/sbin/diskutil", ["apfs", "list"])
        var inContainer = false
        var volume: String?
        for line in listing.split(separator: "\n") {
            if line.contains("APFS Physical Store Disk") { inContainer = line.contains(store) }
            if inContainer, line.contains("(Data)"), let name = line.split(separator: " ").dropLast().last { volume = String(name) }
        }
        guard let volume else { throw Failure(description: "the disk has no data volume") }
        let mountPoint = FileManager.default.temporaryDirectory.appendingPathComponent("nvto-guest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: mountPoint, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: mountPoint) }
        try run("/usr/sbin/diskutil", ["mount", "-mountPoint", mountPoint.path, volume])
        defer { _ = try? run("/usr/sbin/diskutil", ["unmount", mountPoint.path]) }
        return try body(mountPoint)
    }

    /// Runs a command in a running guest as its account, feeding it input,
    /// and returns what it printed.
    @discardableResult
    public static func guest(_ command: String, at endpoint: VMRunner.Endpoint, account: String, store: VMStore, input: String = "") throws -> String {
        try run("/usr/bin/ssh", [
            "-i", try hostKey(store: store).path, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10",
            "-p", String(endpoint.port), "\(account)@\(endpoint.host)", command,
        ], input: input)
    }

    /// The account a renter gets in the machine. It is made for the lease,
    /// apart from the account the host manages the machine with, so the
    /// renter can be given its password without learning the host's.
    public static let renterAccount = "renter"

    /// Makes exactly these keys the renter's way in to a running machine,
    /// creating the renter's account the first time. An empty list leaves
    /// the account with no keys: only the host can log in.
    ///
    /// A new account logs itself in (see makeRenterAccount), and the
    /// machine's user space is restarted once for that before the keys go
    /// in, so the renter never meets the login window and their client
    /// never finds the machine restarting under it.
    public static func authorize(renterKeys: [String], at endpoint: VMRunner.Endpoint, account: String, store: VMStore) throws {
        if try makeRenterAccount(at: endpoint, account: account, store: store) {
            startRenterSession(at: endpoint, account: account, store: store)
        }
        let keys = renterKeys.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter(isPublicKey).joined(separator: "\n") + "\n"
        let user = renterAccount
        let script = """
        set -e
        for g in \(accessLists); do
          if /usr/sbin/dseditgroup -o read $g >/dev/null 2>&1; then sudo -n /usr/sbin/dseditgroup -o edit -a \(user) -t user $g; fi
        done
        sudo -n /bin/mkdir -p /Users/\(user)/.ssh
        sudo -n /usr/bin/tee /Users/\(user)/.ssh/authorized_keys >/dev/null
        sudo -n /usr/sbin/chown -R \(user):staff /Users/\(user)/.ssh
        sudo -n /bin/chmod 700 /Users/\(user)/.ssh
        sudo -n /bin/chmod 600 /Users/\(user)/.ssh/authorized_keys
        """
        try guest(script, at: endpoint, account: account, store: store, input: keys)
    }

    /// Where the renter's account finds its own password, relative to its
    /// home. Connect reads it over SSH with the renter's key and shows it
    /// as the account's password: the desktop does not ask for it (the
    /// account logs itself in), but System Settings and installers do, and
    /// so does the login window if the renter logs out.
    public static let accountPasswordFile = ".nvto/account-password"

    /// Makes the renter's account if the machine does not have it yet, and
    /// returns whether it did. Nothing about an existing account changes.
    ///
    /// The account gets a password made here, which the machine keeps in
    /// two places only: the account's own ~/.nvto/account-password, for
    /// Connect, and /etc/kcpassword, the obfuscated copy the login window
    /// needs to log the account in by itself at startup (FileVault is off
    /// in these machines; with it on, macOS ignores automatic login). The
    /// host keeps no copy. Both are readable by the guest's administrators,
    /// which the host is: the password guards nothing against the host, as
    /// the account itself does not. `sysadminctl -autologin set` would do
    /// the same, but fails on macOS 26 (SACSetAutoLoginPassword error 22),
    /// so the file is written directly. It travels on standard input.
    static func makeRenterAccount(at endpoint: VMRunner.Endpoint, account: String, store: VMStore) throws -> Bool {
        let password = newAccountPassword()
        let input = password + "\n" + kcpassword(password).base64EncodedString() + "\n"
        return try guest(renterAccountScript, at: endpoint, account: account, store: store, input: input).contains("made")
    }

    /// What makeRenterAccount runs in the guest. It reads the password and
    /// the kcpassword contents (base64) from standard input, one line each,
    /// and prints "made" once it made the account.
    static var renterAccountScript: String {
        let user = renterAccount
        return """
        set -e
        IFS= read -r p
        IFS= read -r kc
        if /usr/bin/id \(user) >/dev/null 2>&1; then exit 0; fi
        sudo -n /usr/sbin/sysadminctl -addUser \(user) -fullName Renter -admin -password "$p" >/dev/null 2>&1
        /usr/bin/id \(user) >/dev/null
        \(lowBandwidthDefaults(user))
        \(setupAssistantDefaults(user))
        sudo -n /usr/bin/install -d -o \(user) -g staff -m 700 /Users/\(user)/.nvto
        sudo -n /usr/bin/install -o \(user) -g staff -m 600 /dev/null /Users/\(user)/\(accountPasswordFile)
        printf '%s\\n' "$p" | sudo -n /usr/bin/tee /Users/\(user)/\(accountPasswordFile) >/dev/null
        sudo -n /usr/bin/install -o root -g wheel -m 600 /dev/null /etc/kcpassword
        printf '%s' "$kc" | /usr/bin/base64 -D | sudo -n /usr/bin/tee /etc/kcpassword >/dev/null
        sudo -n /usr/bin/defaults write /Library/Preferences/com.apple.loginwindow autoLoginUser \(user)
        # The remote desktops kept in the base are installed for a new
        # renter: a few seconds each. (Started in the background they died
        # with this session and were never installed.) They are found with
        # find, not a pattern: the account's shell is zsh, which stops at a
        # pattern that matches nothing, as when the base has no installers.
        for pkg in $(/usr/bin/find \(installersDirectory) -maxdepth 1 -name '*.pkg' 2>/dev/null); do
          if [ -f "$pkg" ]; then sudo -n /usr/sbin/installer -pkg "$pkg" -target / >/dev/null 2>&1 || true; fi
        done
        \(quietAgents(user))
        echo made
        """
    }

    /// Logs the new renter account in. The login window came up before the
    /// account existed, and reads the automatic login only when it first
    /// starts: restarting the login window alone does not do it (tried on
    /// macOS 26.6), a restart of the machine's user space does, in about
    /// half a minute, without restarting the kernel, so the virtual
    /// machine, its network and the host's remote desktop carry on. Nobody
    /// is using the machine yet: the renter's keys go in afterwards. Waits
    /// until the renter is logged in, or two minutes; if that does not
    /// happen the renter meets the login window, and Connect gives them the
    /// password.
    static func startRenterSession(at endpoint: VMRunner.Endpoint, account: String, store: VMStore) {
        let console = "/usr/bin/stat -f%Su /dev/console"
        // The restart ends this session, so its result says nothing.
        _ = try? guest("if [ \"$(\(console))\" = root ]; then sudo -n /bin/launchctl reboot userspace; fi", at: endpoint, account: account, store: store)
        let deadline = Date().addingTimeInterval(120)
        repeat {
            Thread.sleep(forTimeInterval: 5)
            if let user = try? guest(console, at: endpoint, account: account, store: store).trimmingCharacters(in: .whitespacesAndNewlines),
               !user.isEmpty, user != "root" {
                return
            }
        } while Date() < deadline
        NSLog("NVTO: the renter's account did not log itself in; the renter will meet the login window")
    }

    /// Launch agents of the remote desktops kept in the base that start in
    /// every login session by themselves: Jump Desktop Connect's opens its
    /// setup window over the renter's desktop at each login, and UU
    /// Remote's runs for good. The node's own remote desktop needs neither,
    /// so they are turned off for the renter's account only (launchctl
    /// disable, kept by launchd across restarts); the apps' services and
    /// the apps themselves are untouched, and a renter who opens one gets
    /// it as before (tried on macOS 27.2). They are turned off in the
    /// account's user domain: its gui domain, where the agents run, exists
    /// only once the account is logged in, and refuses until then
    /// ("Domain does not support specified action", which 0.1.24 met),
    /// while the gui domain reads the user domain's choice when it starts.
    static let quietedAgents = ["com.p5sys.jump.connect.agent", "com.netease.uuremote.agent"]

    /// What turns quietedAgents off for an account. Best effort.
    static func quietAgents(_ user: String) -> String {
        let uid = "$(/usr/bin/id -u \(user))"
        return quietedAgents.map { "sudo -n /bin/launchctl disable user/\(uid)/\($0) >/dev/null 2>&1 || true" }
            .joined(separator: "\n")
    }

    /// A password a person can read and type, for the renter's account:
    /// twenty characters in groups of five, without the ones easy to
    /// confuse (as Connect made them before nodes did).
    static func newAccountPassword() -> String {
        let alphabet = Array("abcdefghjkmnpqrstuvwxyz23456789")
        var out = ""
        for i in 0..<20 {
            if i > 0, i % 5 == 0 { out.append("-") }
            out.append(alphabet.randomElement()!)
        }
        return out
    }

    /// The contents of /etc/kcpassword for a password: its bytes, ended
    /// with a zero and padded with zeros to a multiple of twelve, XORed
    /// with the fixed key loginwindow uses.
    static func kcpassword(_ password: String) -> Data {
        let key: [UInt8] = [0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F]
        var bytes = Array(password.utf8) + [0]
        if bytes.count % 12 != 0 { bytes += Array(repeating: 0, count: 12 - bytes.count % 12) }
        return Data(bytes.enumerated().map { $0.element ^ key[$0.offset % key.count] })
    }

    /// Marks the per-account part of Setup Assistant as done for a new
    /// account, so that logging in lands on the desktop instead of a
    /// series of questions (accessibility, Apple Account, Siri, Screen
    /// Time and more) the renter would have to click through. Unknown keys
    /// are ignored by older and newer versions alike. Best effort.
    static func setupAssistantDefaults(_ user: String) -> String {
        let seen = [
            "DidSeeAccessibility", "DidSeeActivationLock", "DidSeeAppStore", "DidSeeAppearanceSetup", "DidSeeApplePaySetup",
            "DidSeeCloudSetup", "DidSeeiCloudLoginForStorageServices", "DidSeeIntelligence", "DidSeeLockdownMode", "DidSeePrivacy",
            "DidSeeScreenTime", "DidSeeSiriSetup", "DidSeeSyncSetup", "DidSeeSyncSetup2", "DidSeeTermsOfAddress", "DidSeeTouchIDSetup",
            "SkipFirstLoginOptimization",
        ]
        let versions = [
            "LastSeenCloudProductVersion", "LastSeenDiagnosticsProductVersion", "LastSeenSiriProductVersion",
            "LastSeenIntelligenceProductVersion", "LastSeenAgeRangeSelectionProductVersion", "LastPreLoginTasksPerformedVersion",
        ]
        let builds = ["LastSeenBuddyBuildVersion", "LastPreLoginTasksPerformedBuild"]
        let write = "sudo -n -H -u \(user) /usr/bin/defaults write com.apple.SetupAssistant"
        var lines = ["v=$(/usr/bin/sw_vers -productVersion); b=$(/usr/bin/sw_vers -buildVersion)"]
        // macOS 27 runs its new-account setup (an Apple Account sign-in
        // over the desktop) for any new account, whatever the keys below
        // say, unless the account's home holds a .skipbuddy file: its log
        // reads "SkipBuddy cookie state" before deciding.
        lines.append("sudo -n /usr/sbin/createhomedir -c -u \(user) >/dev/null 2>&1 || true")
        lines.append("sudo -n /usr/bin/install -o \(user) -g staff -m 644 /dev/null /Users/\(user)/.skipbuddy")
        lines += seen.map { "\(write) \($0) -bool true >/dev/null 2>&1 || true" }
        lines += versions.map { "\(write) \($0) -string \"$v\" >/dev/null 2>&1 || true" }
        lines += builds.map { "\(write) \($0) -string \"$b\" >/dev/null 2>&1 || true" }
        lines.append("\(write) LastPrivacyBundleVersion -string 2 >/dev/null 2>&1 || true")
        return lines.joined(separator: "\n")
    }

    /// Where the renter's account finds the password of the remote desktop
    /// the host serves (HostDesktop), relative to its home. Connect reads it
    /// over SSH with the renter's key, with the account's password.
    public static let desktopPasswordFile = ".nvto/desktop-password"

    /// Puts the host desktop's password where only the renter's account
    /// (and the guest's administrators, which the renter is) can read it.
    /// It travels on standard input, never on a command line, and is not
    /// logged. The renter's account must exist (authorize makes it).
    public static func shareDesktopPassword(_ password: String, at endpoint: VMRunner.Endpoint, account: String, store: VMStore) throws {
        let user = renterAccount
        let dir = "/Users/\(user)/" + (desktopPasswordFile as NSString).deletingLastPathComponent
        let script = """
        set -e
        sudo -n /usr/bin/install -d -o \(user) -g staff -m 700 \(dir)
        sudo -n /usr/bin/touch /Users/\(user)/\(desktopPasswordFile)
        sudo -n /usr/sbin/chown \(user):staff /Users/\(user)/\(desktopPasswordFile)
        sudo -n /bin/chmod 600 /Users/\(user)/\(desktopPasswordFile)
        sudo -n /usr/bin/tee /Users/\(user)/\(desktopPasswordFile) >/dev/null
        """
        try guest(script, at: endpoint, account: account, store: store, input: password + "\n")
    }

    /// Settings for a new renter account that spare the remote desktop's
    /// bandwidth: renters often connect over slow or lossy lines, and a
    /// machine for development does not need animations or a screen saver.
    /// Each is best effort (the accessibility two are protected on some
    /// macOS versions) and none can stop the account being made.
    static func lowBandwidthDefaults(_ user: String) -> String {
        let writes = [
            "-g NSAutomaticWindowAnimationsEnabled -bool false",
            "-g NSWindowResizeTime -float 0.001",
            "-g NSScrollAnimationEnabled -bool false",
            "-g QLPanelAnimationDuration -float 0",
            "com.apple.dock launchanim -bool false",
            "com.apple.dock expose-animation-duration -float 0.1",
            "com.apple.dock mineffect -string scale",
            "com.apple.finder DisableAllAnimations -bool true",
            "com.apple.universalaccess reduceTransparency -bool true",
            "com.apple.universalaccess reduceMotion -bool true",
        ]
        var lines = ["sudo -n /usr/sbin/createhomedir -c -u \(user) >/dev/null 2>&1 || true"]
        lines += writes.map { "sudo -n -H -u \(user) /usr/bin/defaults write \($0) >/dev/null 2>&1 || true" }
        // No screen saver: -currentHost goes before the verb (after it, as
        // first written, the setting silently went nowhere).
        lines.append("sudo -n -H -u \(user) /usr/bin/defaults -currentHost write com.apple.screensaver idleTime -int 0 >/dev/null 2>&1 || true")
        // A solid black desktop: the remote desktop sends the whole screen
        // when a viewer connects and whenever a window moves off part of
        // the desktop, and macOS's default photograph makes that about 3.4
        // MB at 1920x1200 against 0.18 MB for a solid colour (measured on
        // the host's VNC server, whose best encoding is ZRLE; it offers no
        // JPEG). The renter can choose another in System Settings.
        let store = "/Users/\(user)/Library/Application Support/com.apple.wallpaper/Store"
        lines.append("sudo -n -H -u \(user) /bin/mkdir -p \"\(store)\" >/dev/null 2>&1 && echo \(solidWallpaper) | /usr/bin/base64 -D | sudo -n -H -u \(user) /usr/bin/tee \"\(store)/Index.plist\" >/dev/null 2>&1 || true")
        return lines.joined(separator: "\n  ")
    }

    /// The wallpaper store of an account set to the solid black colour, as
    /// System Settings writes it on macOS 27.2 (base64 of Index.plist; it
    /// names no machine or account). Read when the account first logs in.
    static let solidWallpaper = "YnBsaXN0MDDUAQIDBAUcIiNfEBRBbGxTcGFjZXNBbmREaXNwbGF5c11TeXN0ZW1EZWZhdWx0VlNwYWNlc1hEaXNwbGF5c9IGBwgJVFR5cGVWTGlua2VkVmxpbmtlZNMKCwwNDQ5XTGFzdFNldFdMYXN0VXNlV0NvbnRlbnQzQchdxIDT20TTDxAREhobV0Nob2ljZXNXU2h1ZmZsZV8QE0VuY29kZWRPcHRpb25WYWx1ZXOhE9MUFRYXGBlYUHJvdmlkZXJVRmlsZXNdQ29uZmlndXJhdGlvbl8QIGNvbS5hcHBsZS53YWxscGFwZXIuY2hvaWNlLmNvbG9yoE8QTmJwbGlzdDAw0gECAgNUdHlwZVtzeXN0ZW1Db2xvctEEBVVibGFja9AIDRIeIScAAAAAAAABAQAAAAAAAAAGAAAAAAAAAAAAAAAAAAAAKFUkbnVsbE8QNmJwbGlzdDAw0QECVnZhbHVlc9AICxIAAAAAAAABAQAAAAAAAAADAAAAAAAAAAAAAAAAAAAAE9IGBwgd0woLDA0NHtMPEBEfGhuhINMUFRYXIRmg0NAACAARACgANgA9AEYASwBQAFcAXgBlAG0AdQB9AIYAjQCVAJ0AswC1ALwAxQDLANkA/AD9AU4BVAGNAZIBmQGgAaIBqQGqAasAAAAAAAACAQAAAAAAAAAkAAAAAAAAAAAAAAAAAAABrA=="

    /// A single line that looks like an OpenSSH public key, so that nothing
    /// else can be smuggled into authorized_keys.
    static func isPublicKey(_ line: String) -> Bool {
        let parts = line.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2, !line.contains("\n"), !line.contains("\r") else { return false }
        let kinds = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"]
        return kinds.contains(String(parts[0])) && Data(base64Encoded: String(parts[1])) != nil
    }

    @discardableResult
    static func run(_ tool: String, _ arguments: [String], input: String = "") throws -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = arguments
        let out = Pipe(), err = Pipe(), stdin = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = stdin
        try p.run()
        stdin.fileHandleForWriting.write(Data(input.utf8))
        try? stdin.fileHandleForWriting.close()
        let output = out.fileHandleForReading.readDataToEndOfFile()
        let errors = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw Failure(description: "\(URL(fileURLWithPath: tool).lastPathComponent) failed: \(String(data: errors, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "status \(p.terminationStatus)")")
        }
        return String(data: output, encoding: .utf8) ?? ""
    }
}

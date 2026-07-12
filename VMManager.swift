// VMManager.swift
// AVM — Accessible Virtual Machine
// Launches QEMU as a child process (Process) and controls it via QMP.
// Optionally launches swtpm before QEMU to provide TPM 2.0 emulation for Windows 11.
// SPICE display is exposed on a Unix socket for CocoaSpice to connect to.
//
// BOOT + DISPLAY STATUS (confirmed working end-to-end IN THE APP):
// Windows 11 ARM64 Setup boots from the install ISO AND renders its graphical
// installer to the framebuffer (screendump shows the real Setup UI). The fixes:
//   - usb-kbd device present  (REQUIRED for the firmware "Press any key" prompt)
//   - boot keypress task      (sends Enter across the prompt window; needs usb-kbd)
//   - nvme install disk        (target disk; bootindex=1)
//   - INSTALL MEDIA = usb-storage,removable=on (NOT scsi-cd): WinPE in this 25H2
//       ISO has no in-box virtio-scsi driver, so a scsi-cd install medium made
//       Setup stop at "Install driver to show hardware — a media driver is
//       missing". Attaching the ISO as removable usb-storage (which WinPE always
//       has a driver for) makes Setup proceed normally. Removable media is ALSO
//       where Setup scans for autounattend.xml. bootindex=0.
//   - DISPLAY = ramfb + virtio-gpu-pci TOGETHER, ramfb declared FIRST:
//       * ramfb ALONE: boots, but Windows never draws to it (placeholder forever).
//       * virtio-gpu-pci ALONE: would render, but STALLS the Windows optical boot
//         loader before "Press any key" (GOP setup hang; NOT fixable via romfile=).
//       * BOTH (ramfb first): boots cleanly AND Windows draws the EFI GOP
//         framebuffer — the graphical Setup renders (confirmed by screendump).
//         This mirrors UTM's "virtio-ramfb" device. virtio-gpu-pci is also what
//         Windows' viogpudo driver binds to post-install for higher resolutions.
//   - serialized QMP access    (keypress task + screendump were desyncing the socket)
//   - NVRAM from edk2-arm-vars.fd padded to 64MB (the code .fd is firmware, not vars)
//   - machine `virt` (no highmem), cpu `host`  (match UTM)
//   - UNIQUE HARDWARE IDENTITY per VM (-uuid + -smbios serial): REQUIRED — see
//     the identity block in buildQEMUArguments for the Autopilot story.
//   - firmware/ROM (edk2-aarch64-code.fd, edk2-arm-vars.fd, vgabios-ramfb.bin) now
//     staged from the sysroot by the Run Script, so a CLEAN build no longer wipes them.
//
// INSTALL MEDIA PIPELINE (wired in — the unattended-install integration):
//   When a configuration has an installISOPath and the VM runtime dir does NOT
//   yet contain the AVM-built media (install-avm.iso + autounattend.img),
//   startVM runs WindowsInstallPipeline FIRST — the six-stage build that
//   produces a modified bootable ISO (winpeshl.ini /legacy ConX bypass +
//   $WinPEDriver$ virtio drivers) and the FAT answer image. The pipeline's
//   output is BOOT-PROVEN (blank disk → silent install → OOBE with the
//   accessibility button). Progress is published via installProgress (spoken
//   text for VoiceOver) and mirrored to the console. Artifacts are REUSED on
//   subsequent starts (the build is ~12s on a fast machine, multi-minute on
//   slower ones). After a fresh media build, any stale nvram.fd is removed so
//   the first boot gets fresh NVRAM (stale boot order falls to the UEFI shell).
//   At launch, the AVM-BUILT ISO attaches as removable usb-storage bootindex=0
//   (NOT the user's original ISO — ConX would ignore the answer file), and the
//   answer image attaches as removable usb-storage (Setup scans removable media
//   for autounattend.xml; it was previously nvme, which Setup never scanned).
//
//   ANNOUNCEMENTS (2026-07-12): pipeline failure, pipeline completion, and
//   unexpected QEMU death fire Announcer.shared.announce — sound + system
//   voice, unconditional, frontmost or not. Motivated by the wrong-ISO
//   incident: the validation gate failed in <1s with the right message, but
//   nothing ANNOUNCED it, and half an hour passed before the debug log was
//   read. The announcement is the non-visual glance.
//
//   INSTALL WATCHDOG (2026-07-12): while an install is in flight (install
//   media attached, marker not yet written), a background task samples every
//   20s: the guest framebuffer (QMP screendump to watchdog-screen.ppm — its
//   own file, so it does not fight the debug screendump timer) and QEMU's
//   vCPU% (ps). NINE consecutive samples (~3 minutes) of identical frame +
//   CPU >= 90% is the wedge signature observed live on 2026-07-12: a
//   stochastic firmware hang at the mid-install reboot (edk2 splash frozen,
//   one core pegged at ~100%, serial console silent after re-init, no marker;
//   evidence in ~/Desktop/avm-evidence-firmwedge). On detection the watchdog
//   announces recovery guidance (stop + restart — the reinstall guard
//   correctly allows a reinstall because the marker is absent and the disk
//   holds nothing worth protecting), once per run. The marker appearing
//   stands the watchdog down. FAIL-SAFE: a false positive costs only a
//   restarted install; the threshold is conservative because normal install
//   phases either animate the screen or idle the CPU, while the observed
//   wedge held its signature for 30+ minutes.
//
//   REINSTALL GUARD (IMPLEMENTED 2026-07-11 — closes the disk-wipe hazard):
//   the answer file's specialize pass writes AVMDONE.TAG to the writable
//   UNATTEND volume (autounattend.img) the moment Windows is on the disk (the
//   specialize pass only runs after the image is applied; guest-proven through
//   the app on a fresh install). At EVERY start, checkInstallCompleteMarker()
//   reads the image with bundled mdir (MTOOLS_SKIP_CHECK=1; DYLD_LIBRARY_PATH
//   deliberately stripped — it poisons mtools); if the marker is present,
//   startVM skips the media build, does NOT attach install-avm.iso, and does
//   NOT start the boot keypress task — so a fresh AVM start after a completed
//   install boots the installed disk instead of re-entering Setup and letting
//   the answer file WIPE it (which happened in anger on 2026-07-11 before this
//   guard existed). Mid-session guest reboots were already safe — the keypress
//   window is long closed, so the prompt times out and the installed disk
//   boots; proven by serial log. The check costs milliseconds and runs every
//   start, so nulling installISOPath in configurations.json is no longer
//   REQUIRED for safety (still harmless). The autounattend image itself stays
//   attached always — it is the marker's home and the guest→host file courier.
//
//   FIELD NOTE from the first true end-to-end run (2026-07-08): install reached
//   OOBE with Narrator working, but NetKVM did NOT bind during the first OOBE
//   session (network screen demanded a driver; manual install from the media
//   said "no driver found") — then bound successfully after a restart
//   ("installing updates" pass, network alive at the next screen). RESOLVED
//   (2026-07-11): root cause was $WinPEDriver$ being stored mangled
//   (_WINPEDRIVER_) in the plain ISO 9660 namespace of the Stage 5 rebuild;
//   fixed by adding Joliet (-J -joliet-long) to the rebuild — guest-proven
//   (fresh install passed OOBE networking with no driver prompt).
//
// NEXT PHASE:
//   1. Wire the rendered framebuffer through CocoaSpice into VMView's MTKView and
//      the accessibility bridge.

import Foundation
import Combine

// MARK: - Runtime State

enum VMRuntimeState: Equatable {
    case stopped
    case starting
    case running
    case paused
    case stopping
    case error(String)
}

// MARK: - QMP Response Types

private struct QMPGreeting: Decodable {
    struct QMP: Decodable {
        struct Version: Decodable {
            struct QEMU: Decodable {
                let major: Int
                let minor: Int
                let micro: Int
            }
            let qemu: QEMU
        }
        let version: Version
    }
    let QMP: QMP
}

private struct QMPReturn: Decodable {
    let returnValue: AnyCodable
    enum CodingKeys: String, CodingKey {
        case returnValue = "return"
    }
}

private struct QMPError: Decodable {
    struct ErrorDetail: Decodable {
        let `class`: String
        let desc: String
    }
    let error: ErrorDetail
}

private struct QMPEvent: Decodable {
    let event: String
    let timestamp: QMPTimestamp?
    struct QMPTimestamp: Decodable {
        let seconds: Int
        let microseconds: Int
    }
}

private struct AnyCodable: Decodable {
    let value: Any
    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let dict = try? container.decode([String: AnyCodableLeaf].self) {
            value = dict
        } else if let arr = try? container.decode([AnyCodableLeaf].self) {
            value = arr
        } else if let str = try? container.decode(String.self) {
            value = str
        } else if let int = try? container.decode(Int.self) {
            value = int
        } else if let bool = try? container.decode(Bool.self) {
            value = bool
        } else {
            value = ()
        }
    }
}

private struct AnyCodableLeaf: Decodable {
    let value: Any
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let s = try? c.decode(String.self) { value = s }
        else if let i = try? c.decode(Int.self) { value = i }
        else if let b = try? c.decode(Bool.self) { value = b }
        else { value = () }
    }
}

// MARK: - Debug Logging

private let avmLogPath = NSHomeDirectory() + "/Desktop/avm_debug.log"

private func avmLog(_ msg: String) {
    let line = "\(Date()): \(msg)\n"
    if let data = line.data(using: .utf8) {
        if FileManager.default.fileExists(atPath: avmLogPath) {
            if let handle = try? FileHandle(forWritingTo: URL(fileURLWithPath: avmLogPath)) {
                handle.seekToEndOfFile()
                handle.write(data)
                try? handle.close()
            }
        } else {
            try? data.write(to: URL(fileURLWithPath: avmLogPath))
        }
    }
}

// MARK: - VMManager

@MainActor
final class VMManager: ObservableObject {

    // MARK: Published State

    @Published private(set) var state: VMRuntimeState = .stopped
    @Published private(set) var qemuVersion: String = ""
    @Published private(set) var consoleOutput: String = ""

    /// Install-media pipeline progress: the SPOKEN form of the current stage
    /// ("Extracting the Windows installer. Step 1 of 6."), published so the UI
    /// can show it and announce it via VoiceOver. Empty when no build is running.
    /// (Also mirrored to the console in visible form.)
    @Published private(set) var installProgress: String = ""

    // MARK: Public read-only properties

    private(set) var spiceSocketPath: String = ""

    /// Called when the install-media pipeline's validation gate returns a
    /// WARNING (e.g. the requested edition isn't on the ISO). Return true to
    /// proceed, false to abort the VM start. The UI can set this to present a
    /// VoiceOver alert. If unset, AVM notes the warning in the console and
    /// proceeds (matching the pipeline's own headless default).
    var installWarningHandler: ((String) async -> Bool)?

    // MARK: Private — swtpm process

    private var swtpmProcess: Process?

    // MARK: Private — QEMU process

    private var qemuProcess: Process?
    private var qemuStdErrPipe: Pipe?

    // MARK: Private — QMP

    private var qmpSocket: FileHandle?
    private var qmpConnected = false
    private var qmpReadSource: DispatchSourceRead?

    // Serializes QMP command/response pairs. The QMP socket carries one
    // request→response exchange at a time; if two callers (e.g. the boot keypress
    // task and the screendump timer) interleave sendQMPCommand, their responses
    // get mismatched and the protocol desyncs (commands then fail/hang). This
    // flag + waiter queue ensures only one sendQMPCommand runs at once.
    private var qmpBusy = false
    private var qmpWaiters: [CheckedContinuation<Void, Never>] = []

    // MARK: Private — working directory

    private var vmRuntimeDir: URL?
    private var vmSocketDir: URL?

    // DEBUG (remove before ship): timer that periodically writes the guest
    // framebuffer to a PPM via QMP screendump, so the guest screen can be
    // inspected non-visually (upload the file). KEPT for now: the display-
    // rendering phase needs guest-screen visibility. The captureScreendump()
    // method itself is keepable; only this auto-firing timer is debug scaffold.
    private var screendumpTimer: Timer?

    // Boot keypress: an async Task (NOT a Timer) that sends Enter repeatedly
    // across the early boot window to satisfy Windows' "Press any key to boot
    // from CD or DVD..." prompt. REQUIRED (see startBootKeypressTask). A Timer was
    // torn down by the SwiftUI auto-lock view transition ~3s in; a Task is
    // view-independent and survives.
    private var bootKeypressTask: Task<Void, Never>?

    // INSTALL WATCHDOG (permanent feature — see header): detects the wedge
    // signature (frozen frame + pegged vCPU + no marker) during an install and
    // announces recovery guidance. View-independent Task, same pattern as the
    // boot keypress task.
    private var installWatchdogTask: Task<Void, Never>?

    // MARK: Private — configuration reference

    private var activeConfiguration: VMConfiguration?

    // MARK: - Binary Discovery

    private func bundledBinaryURL(named name: String) -> URL? {
        guard let resourcePath = Bundle.main.resourcePath else {
            avmLog("bundledBinaryURL: no resourcePath")
            return nil
        }
        let url = URL(fileURLWithPath: resourcePath).appendingPathComponent(name)
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else {
            avmLog("bundledBinaryURL: \(name) not found at \(url.path)")
            return nil
        }
        let needsExecutable = !name.hasSuffix(".fd") && !name.hasSuffix(".rom") && !name.hasSuffix(".dylib") && !name.hasSuffix(".bin")
        if needsExecutable {
            var isExec = false
            if let attrs = try? fm.attributesOfItem(atPath: url.path),
               let perms = attrs[.posixPermissions] as? Int {
                isExec = (perms & 0o111) != 0
            }
            if !isExec {
                avmLog("bundledBinaryURL: \(name) not executable")
                return nil
            }
        }
        avmLog("bundledBinaryURL: found \(name) at \(url.path)")
        return url
    }

    private var swtpmBinaryURL: URL? {
        bundledBinaryURL(named: "swtpm")
    }

    private var qemuBinaryURL: URL? {
        bundledBinaryURL(named: "qemu-system-aarch64")
    }

    // MARK: - Orphan Reaper (QEMU)

    /// Kills any QEMU process orphaned from a prior run that is still holding
    /// THIS VM's disk image or sockets, so a stale process (e.g. after an Xcode
    /// SIGKILL or an AVM crash, where deinit/terminate never ran) cannot block a
    /// fresh launch with a "Failed to get write lock" / QMP timeout.
    ///
    /// Scoped strictly to this VM's UUID — every orphan's argv contains the UUID
    /// via its disk path and socket paths — so starting one VM never kills an
    /// unrelated VM that happens to be running.
    private func reapOrphanedQEMU(for vmID: UUID) {
        let uuid = vmID.uuidString

        let pgrep = Process()
        pgrep.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        pgrep.arguments = ["-f", "qemu-system-aarch64.*\(uuid)"]
        let outPipe = Pipe()
        pgrep.standardOutput = outPipe
        pgrep.standardError = FileHandle.nullDevice

        do {
            try pgrep.run()
            pgrep.waitUntilExit()
        } catch {
            avmLog("reapOrphanedQEMU: pgrep failed to run: \(error)")
            return
        }

        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return }
        let pids = text
            .split(whereSeparator: { $0 == "\n" || $0 == " " })
            .compactMap { Int32($0) }
            .filter { $0 > 0 && $0 != ProcessInfo.processInfo.processIdentifier }

        guard !pids.isEmpty else {
            avmLog("reapOrphanedQEMU: no orphaned QEMU found for \(uuid)")
            return
        }

        for pid in pids {
            avmLog("reapOrphanedQEMU: killing orphaned QEMU pid \(pid) for \(uuid)")
            appendConsole("AVM: Found orphaned QEMU (pid \(pid)) from a previous run — terminating it.\n")
            kill(pid, SIGKILL)
        }

        usleep(500_000)
    }

    // MARK: - Orphan Reaper (swtpm)

    /// Kills any swtpm process orphaned from a prior run that is still bound to
    /// THIS VM's TPM control socket and holding the TPM-state lock.
    private func reapOrphanedSwtpm(for vmID: UUID) {
        let uuid = vmID.uuidString

        let pgrep = Process()
        pgrep.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        pgrep.arguments = ["-f", "swtpm.*\(uuid)"]
        let outPipe = Pipe()
        pgrep.standardOutput = outPipe
        pgrep.standardError = FileHandle.nullDevice

        do {
            try pgrep.run()
            pgrep.waitUntilExit()
        } catch {
            avmLog("reapOrphanedSwtpm: pgrep failed to run: \(error)")
            return
        }

        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        guard let text = String(data: data, encoding: .utf8) else { return }
        let pids = text
            .split(whereSeparator: { $0 == "\n" || $0 == " " })
            .compactMap { Int32($0) }
            .filter { $0 > 0 && $0 != ProcessInfo.processInfo.processIdentifier }

        if pids.isEmpty {
            avmLog("reapOrphanedSwtpm: no orphaned swtpm found for \(uuid)")
        } else {
            for pid in pids {
                avmLog("reapOrphanedSwtpm: killing orphaned swtpm pid \(pid) for \(uuid)")
                appendConsole("AVM: Found orphaned swtpm (pid \(pid)) from a previous run — terminating it.\n")
                kill(pid, SIGKILL)
            }
            usleep(300_000)
        }

        if let appSupport = try? FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: false
        ) {
            let lockPath = appSupport
                .appendingPathComponent("AVM")
                .appendingPathComponent("vms")
                .appendingPathComponent(uuid)
                .appendingPathComponent("tpm-state")
                .appendingPathComponent(".lock")
            if FileManager.default.fileExists(atPath: lockPath.path) {
                try? FileManager.default.removeItem(at: lockPath)
                avmLog("reapOrphanedSwtpm: removed stale TPM-state lock at \(lockPath.path)")
            }
        }
    }

    // MARK: - Directory Setup

    private func prepareRuntimeDirectory(for vmID: UUID) throws -> URL {
        let appSupport = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let dir = appSupport
            .appendingPathComponent("AVM")
            .appendingPathComponent("vms")
            .appendingPathComponent(vmID.uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        avmLog("prepareRuntimeDirectory: \(dir.path)")
        return dir
    }

    // MARK: - Install Media Pipeline

    /// REINSTALL GUARD: returns true if the answer file's specialize pass has
    /// written the install-complete marker (AVMDONE.TAG) to the UNATTEND volume
    /// (autounattend.img), which definitionally means Windows is installed on
    /// this VM's disk — the specialize pass only runs after the OS image is
    /// applied. Guest-proven end to end (marker landed on a fresh in-app
    /// install; verified with mdir on the host).
    ///
    /// Reads the FAT image with the bundled mdir symlink (mtools dispatches by
    /// argv[0], so the symlink must be invoked directly). MTOOLS_SKIP_CHECK=1
    /// suppresses the geometry warning; DYLD_LIBRARY_PATH is deliberately
    /// STRIPPED — it poisons mtools with wrong dylib versions (proven).
    ///
    /// Fail-open design: any inability to check (no installISOPath, no image
    /// yet — the normal fresh-VM case — mdir missing, mdir failing) returns
    /// false, meaning the normal install path proceeds. The marker can only
    /// exist if a prior install reached specialize, and a pipeline-built FAT
    /// image that mdir cannot read has never been observed; failures are logged
    /// loudly so an unexpected one is visible.
    ///
    /// Also used by the INSTALL WATCHDOG as its stand-down signal (marker
    /// appearing mid-run means the danger zone is past).
    private func checkInstallCompleteMarker(configuration: VMConfiguration, runtimeDir: URL) -> Bool {
        // No install ISO configured -> this VM never had the hazard; nothing to check.
        guard let iso = configuration.installISOPath, !iso.isEmpty else { return false }

        let imgPath = runtimeDir.appendingPathComponent("autounattend.img").path
        guard FileManager.default.fileExists(atPath: imgPath) else {
            avmLog("checkInstallCompleteMarker: no autounattend.img yet — fresh VM, normal install path")
            return false
        }

        guard let mdirURL = bundledBinaryURL(named: "mdir") else {
            avmLog("checkInstallCompleteMarker: WARNING — mdir not found in bundle; cannot check marker; treating as absent")
            appendConsole("AVM: WARNING — could not check whether Windows is already installed (mdir missing from the app bundle). Proceeding as a new install.\n")
            return false
        }

        let process = Process()
        process.executableURL = mdirURL
        process.arguments = ["-i", imgPath, "::"]

        // Inherit the environment but add MTOOLS_SKIP_CHECK and STRIP
        // DYLD_LIBRARY_PATH (it poisons mtools — proven; never set it for
        // pipeline child processes).
        var env = ProcessInfo.processInfo.environment
        env["MTOOLS_SKIP_CHECK"] = "1"
        env.removeValue(forKey: "DYLD_LIBRARY_PATH")
        process.environment = env

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        do {
            try process.run()
        } catch {
            avmLog("checkInstallCompleteMarker: mdir failed to launch: \(error) — treating marker as absent")
            return false
        }
        process.waitUntilExit()

        let output = String(
            data: pipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8
        ) ?? ""

        if process.terminationStatus != 0 {
            avmLog("checkInstallCompleteMarker: mdir exited \(process.terminationStatus); output: \(output) — treating marker as absent")
            return false
        }

        let found = output.uppercased().contains("AVMDONE")
        avmLog("checkInstallCompleteMarker: marker \(found ? "PRESENT" : "absent") on \(imgPath)")
        return found
    }

    /// Ensure the AVM-built install media (install-avm.iso + autounattend.img)
    /// exists in the runtime dir for a VM that has an install ISO configured.
    /// Runs the six-stage WindowsInstallPipeline (off the main actor — it's
    /// @concurrent internally; progress hops back here) on the FIRST start; on
    /// subsequent starts the artifacts are reused, so the multi-minute build cost
    /// is paid once. A VM with no installISOPath (already installed) is a no-op.
    ///
    /// After a FRESH build, any stale nvram.fd is removed so the first boot of
    /// the new media gets fresh NVRAM — a reused NVRAM has stale boot entries
    /// and can fall to the UEFI shell (proven).
    ///
    /// ANNOUNCEMENTS: completion and failure both announce via Announcer
    /// (sound + system voice, frontmost or not) — the multi-minute build is
    /// exactly when the user Cmd-Tabs away, and a silent failure here cost
    /// half an hour once (wrong-ISO incident, 2026-07-11).
    private func ensureInstallMedia(configuration: VMConfiguration, runtimeDir: URL) async throws {
        guard let iso = configuration.installISOPath, !iso.isEmpty else { return }

        let fm = FileManager.default
        let rebuiltISO = runtimeDir.appendingPathComponent("install-avm.iso")
        let answerImage = runtimeDir.appendingPathComponent("autounattend.img")
        if fm.fileExists(atPath: rebuiltISO.path), fm.fileExists(atPath: answerImage.path) {
            avmLog("ensureInstallMedia: reusing existing install media in \(runtimeDir.path)")
            appendConsole("AVM: Using previously built install media.\n")
            return
        }

        avmLog("ensureInstallMedia: building install media from \(iso)")
        appendConsole("AVM: Building unattended install media. This can take several minutes on some Macs.\n")
        installProgress = "Preparing the Windows install media."

        let pipeline = WindowsInstallPipeline()
        pipeline.onProgress = { [weak self] progress in
            // Delivered ON the main actor by the pipeline's emit().
            self?.installProgress = progress.spoken
            self?.appendConsole("AVM: \(progress.visible)\n")
        }

        let input = PipelineInput(
            vmID: configuration.id,
            sourceISOPath: iso,
            runtimeDir: runtimeDir,
            editionName: "",      // empty -> pipeline's Windows 11 Pro defaults
            productKey: "",       // (edition-picker UI fills these later)
            confirmWarning: { [weak self] reason in
                // Invoked OFF the main actor (pipeline contract); hop to the
                // main-actor handler, which asks the UI or defaults to proceed.
                guard let self else { return true }
                return await self.handleInstallWarning(reason)
            }
        )

        do {
            let output = try await pipeline.run(input)
            avmLog("ensureInstallMedia: pipeline complete — \(output.rebuiltISOPath)")
            appendConsole("AVM: Install media ready.\n")
            installProgress = "Install media ready."
            Announcer.shared.announce(
                "Install media ready. Starting the virtual machine.",
                tone: .success
            )
        } catch {
            installProgress = ""
            avmLog("ensureInstallMedia: pipeline FAILED: \(error.localizedDescription)")
            appendConsole("AVM: Install media build failed: \(error.localizedDescription)\n")
            Announcer.shared.announce(
                "Install media build failed. \(error.localizedDescription)",
                tone: .failure
            )
            throw error
        }

        // Fresh NVRAM for the first boot of newly built media (stale boot order
        // falls to the UEFI shell — proven; buildQEMUArguments recreates it from
        // the padded edk2-arm-vars.fd template).
        let nvram = runtimeDir.appendingPathComponent("nvram.fd")
        if fm.fileExists(atPath: nvram.path) {
            try? fm.removeItem(at: nvram)
            avmLog("ensureInstallMedia: removed stale nvram.fd for a fresh first boot")
        }
    }

    /// Main-actor warning gate for the pipeline's validation WARN tier. Asks the
    /// UI via installWarningHandler if one is set; otherwise notes the warning in
    /// the console and proceeds (the pipeline's own headless default).
    private func handleInstallWarning(_ reason: String) async -> Bool {
        if let handler = installWarningHandler {
            return await handler(reason)
        }
        appendConsole("AVM: WARNING — \(reason) Proceeding.\n")
        avmLog("handleInstallWarning: no UI handler set; proceeding past: \(reason)")
        return true
    }

    // MARK: - Public API

    func startVM(configuration: VMConfiguration) async throws {
        avmLog("startVM: called for \(configuration.name)")

        guard case .stopped = state else {
            avmLog("startVM: not stopped, aborting")
            throw AVMError.vmAlreadyRunning
        }

        guard let qemuURL = qemuBinaryURL else {
            let msg = "qemu-system-aarch64 was not found in AVM.app/Contents/Resources."
            avmLog("startVM: \(msg)")
            state = .error(msg)
            throw AVMError.binaryNotFound("qemu-system-aarch64")
        }
        avmLog("startVM: found QEMU executable at \(qemuURL.path)")

        reapOrphanedQEMU(for: configuration.id)
        reapOrphanedSwtpm(for: configuration.id)

        activeConfiguration = configuration
        state = .starting
        appendConsole("AVM: Starting VM \"\(configuration.name)\"…\n")

        let runtimeDir = try prepareRuntimeDirectory(for: configuration.id)
        vmRuntimeDir = runtimeDir

        // REINSTALL GUARD: check for the install-complete marker BEFORE any
        // install-media work. If the answer file's specialize pass has written
        // AVMDONE.TAG to the UNATTEND volume, Windows is on this VM's disk —
        // skip the media build, do not attach install media, and do not start
        // the boot keypress task, so this start cannot re-enter Setup and let
        // the answer file wipe the installed disk.
        let installComplete = checkInstallCompleteMarker(configuration: configuration, runtimeDir: runtimeDir)

        if installComplete {
            avmLog("startVM: install-complete marker PRESENT — skipping media build/attach and boot keypress")
            appendConsole("AVM: Windows is already installed on this VM. Booting from the installed disk; install media will not be attached.\n")
        } else {
            // Build the unattended install media FIRST if this VM has an install ISO
            // and the media doesn't exist yet (six-stage pipeline; reused thereafter).
            // A failure surfaces as .error with the pipeline's actionable message
            // (and an interrupting announcement from ensureInstallMedia).
            do {
                try await ensureInstallMedia(configuration: configuration, runtimeDir: runtimeDir)
            } catch {
                state = .error(error.localizedDescription)
                throw error
            }
        }

        let socketDir = URL(fileURLWithPath: "/tmp/avm/\(configuration.id.uuidString)")
        try FileManager.default.createDirectory(at: socketDir, withIntermediateDirectories: true)
        vmSocketDir = socketDir

        let spicePath = socketDir.appendingPathComponent("spice.sock").path
        let qmpPath   = socketDir.appendingPathComponent("qmp.sock").path
        let tpmPath   = socketDir.appendingPathComponent("tpm.sock").path
        spiceSocketPath = spicePath
        avmLog("startVM: QMP socket path: \(qmpPath)")
        avmLog("startVM: SPICE socket path: \(spicePath)")

        for path in [spicePath, qmpPath, tpmPath] {
            try? FileManager.default.removeItem(atPath: path)
        }

        var tpmArgs: [String] = []
        if let swtpmURL = swtpmBinaryURL {
            avmLog("startVM: launching swtpm")
            try await launchSwtpm(binaryURL: swtpmURL, socketPath: tpmPath, runtimeDir: runtimeDir)
            tpmArgs = buildTPMArguments(socketPath: tpmPath)
            appendConsole("AVM: swtpm started for TPM 2.0 emulation.\n")
        } else {
            avmLog("startVM: swtpm not found, skipping TPM")
            appendConsole("AVM: swtpm not found in bundle — TPM emulation disabled.\n")
        }

        let args = buildQEMUArguments(
            configuration: configuration,
            spiceSocketPath: spicePath,
            qmpSocketPath: qmpPath,
            tpmArguments: tpmArgs,
            runtimeDir: runtimeDir,
            attachInstallMedia: !installComplete
        )
        avmLog("startVM: built QEMU args: \(args.joined(separator: " "))")
        appendConsole("AVM: QEMU args: \(args.joined(separator: " "))\n")

        avmLog("startVM: launching QEMU child process")
        try launchQEMU(executableURL: qemuURL, arguments: args)
        avmLog("startVM: QEMU launched, connecting to QMP")

        try await connectToQMP(socketPath: qmpPath)
        avmLog("startVM: QMP connected, performing handshake")

        try await performQMPHandshake()
        avmLog("startVM: handshake complete, VM is running")

        state = .running
        appendConsole("AVM: VM is running.\n")
        beginQMPEventMonitoring()

        // Tap Enter across the boot window to satisfy Windows' "Press any key to
        // boot from CD or DVD..." prompt (REQUIRED — see startBootKeypressTask).
        // Started BEFORE the screendump timer so the keypress task gets first,
        // uncontended use of QMP during the brief prompt window.
        // REINSTALL GUARD: suppressed when the install-complete marker is
        // present — no install media is attached, and answering a phantom
        // prompt is the other half of the reinstall hazard.
        if installComplete {
            avmLog("startVM: boot keypress task NOT started (install-complete marker present)")
        } else {
            startBootKeypressTask()
            // INSTALL WATCHDOG: an install is in flight — watch for the wedge
            // signature until the marker appears or the VM stops.
            startInstallWatchdog(configuration: configuration, runtimeDir: runtimeDir)
        }

        // DEBUG (remove before ship): begin periodic guest-screen capture, after a
        // delay so it does not contend with the boot keypress task on QMP during
        // the prompt window. (QMP access is serialized in sendQMPCommand, so it is
        // safe either way; the delay just keeps the keypress cadence clean.)
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 30_000_000_000) // 30s: after the boot window
            await MainActor.run { self?.startScreendumpTimer() }
        }
    }

    func stopVM() async throws {
        guard case .running = state else { return }
        state = .stopping
        try await sendQMPCommand("system_powerdown", arguments: nil)
    }

    func forceStopVM() {
        stopScreendumpTimer()     // DEBUG (remove before ship)
        stopBootKeypressTask()
        stopInstallWatchdog()
        qemuProcess?.terminate()
        swtpmProcess?.terminate()
        cleanUp()
        state = .stopped
        appendConsole("AVM: VM force-stopped.\n")
    }

    func pauseVM() async throws {
        guard case .running = state else { return }
        try await sendQMPCommand("stop", arguments: nil)
        state = .paused
        appendConsole("AVM: VM paused.\n")
    }

    func resumeVM() async throws {
        guard case .paused = state else { return }
        try await sendQMPCommand("cont", arguments: nil)
        state = .running
        appendConsole("AVM: VM resumed.\n")
    }

    func resetVM() async throws {
        try await sendQMPCommand("system_reset", arguments: nil)
        appendConsole("AVM: VM reset.\n")
    }

    // MARK: - Guest Screen Capture (screendump)

    /// Captures the current guest framebuffer to a PPM using QMP `screendump`.
    /// QEMU writes its OWN framebuffer to disk, independent of the SPICE display
    /// path / CocoaSpice — works regardless of GL state. Writes guest-screen.ppm
    /// in the VM runtime dir (AVM-owned, no TCC prompt). Our QEMU was built WITHOUT
    /// libpng so PNG is unavailable; PPM is the dependency-free fallback (convert
    /// with `sips` on the host if needed).
    ///
    /// With the ramfb + virtio-gpu-pci display pairing, Windows DOES render to the
    /// framebuffer (the graphical Setup is captured as a real RGB frame). A blank
    /// "Guest has not initialized the display" placeholder means the guest has not
    /// yet brought the framebuffer up (very early boot) — not a permanent failure.
    @discardableResult
    func captureScreendump() async -> String? {
        guard case .running = state else { return nil }
        guard let runtimeDir = vmRuntimeDir else { return nil }
        let ppmPath = runtimeDir.appendingPathComponent("guest-screen.ppm").path
        do {
            try await sendQMPCommand("screendump", arguments: [
                "filename": ppmPath,
                "format": "ppm"
            ])
            avmLog("captureScreendump: wrote \(ppmPath)")
            return ppmPath
        } catch {
            avmLog("captureScreendump: failed: \(error)")
            return nil
        }
    }

    // DEBUG (remove before ship): drive captureScreendump() on a timer so the
    // guest screen file is continuously refreshed for non-visual inspection.
    private func startScreendumpTimer() {
        stopScreendumpTimer()
        let timer = Timer(timeInterval: 4.0, repeats: true) { [weak self] _ in
            guard let self else { return }
            Task { @MainActor in
                await self.captureScreendump()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        screendumpTimer = timer
        avmLog("startScreendumpTimer: DEBUG screendump timer started (every 4s).")
    }

    // DEBUG (remove before ship): stop the periodic capture.
    private func stopScreendumpTimer() {
        screendumpTimer?.invalidate()
        screendumpTimer = nil
    }

    // MARK: - Install Watchdog

    /// INSTALL WATCHDOG (permanent feature): while an install is in flight,
    /// samples every 20s — guest framebuffer (QMP screendump to
    /// watchdog-screen.ppm, its own file so it never fights the DEBUG
    /// screendump timer's guest-screen.ppm; QMP access is serialized either
    /// way) and QEMU's total CPU%% (ps). NINE consecutive samples (~3 min) of
    /// byte-identical frame + CPU >= 90%% is the wedge signature observed live
    /// 2026-07-12 (stochastic firmware hang at the mid-install reboot: frozen
    /// edk2 splash, one core pegged, serial silent, no marker — evidence in
    /// ~/Desktop/avm-evidence-firmwedge). On detection: failure announcement
    /// with recovery guidance, ONCE per run (further detections log only).
    ///
    /// Stand-down conditions: the marker appears (specialize ran — the danger
    /// zone is past), the VM leaves .running, or the task is cancelled.
    ///
    /// FAIL-SAFE: a false positive tells the user to restart an unfinished
    /// install — the marker is absent, so the reinstall guard correctly allows
    /// the reinstall, and the half-installed disk holds nothing worth
    /// protecting. Cost is time, never data. The threshold is conservative:
    /// normal install phases either animate the screen (spinners, progress
    /// text) or idle the CPU; the observed wedge held its signature 30+ min.
    private func startInstallWatchdog(configuration: VMConfiguration, runtimeDir: URL) {
        stopInstallWatchdog()
        installWatchdogTask = Task { [weak self] in
            let sampleNanoseconds: UInt64 = 20_000_000_000  // 20s
            let requiredConsecutive = 9                     // 9 × 20s ≈ 3 min
            var previousFrame: Data? = nil
            var consecutiveWedgeSamples = 0
            var announcedThisRun = false

            avmLog("installWatchdog: started (20s samples; \(requiredConsecutive) consecutive frozen-frame + >=90% CPU samples = wedge)")

            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: sampleNanoseconds)
                if Task.isCancelled { return }
                guard let self else { return }

                let stillRunning = await MainActor.run { () -> Bool in
                    if case .running = self.state { return true }
                    return false
                }
                if !stillRunning {
                    avmLog("installWatchdog: VM no longer running — standing down")
                    return
                }

                // Stand down the moment the marker appears: specialize has run,
                // Windows is on the disk, the wedge window is behind us.
                let markerPresent = await MainActor.run {
                    self.checkInstallCompleteMarker(configuration: configuration, runtimeDir: runtimeDir)
                }
                if markerPresent {
                    avmLog("installWatchdog: install-complete marker PRESENT — standing down")
                    return
                }

                // Sample the frame and the CPU.
                let frame = await self.captureWatchdogFrame(runtimeDir: runtimeDir)
                let cpu = await MainActor.run { self.sampleQEMUCPUPercent() }

                guard let frame, let cpu else {
                    // Can't sample -> can't judge. Reset the streak (fail toward
                    // silence: an unjudgeable sample must not count toward an
                    // alarm) and try again next tick.
                    consecutiveWedgeSamples = 0
                    avmLog("installWatchdog: sample unavailable (frame: \(frame != nil), cpu: \(cpu != nil)) — streak reset")
                    previousFrame = frame ?? previousFrame
                    continue
                }

                let frameFrozen = (previousFrame != nil && frame == previousFrame)
                previousFrame = frame

                if frameFrozen && cpu >= 90.0 {
                    consecutiveWedgeSamples += 1
                    avmLog("installWatchdog: wedge-signature sample \(consecutiveWedgeSamples)/\(requiredConsecutive) (frame frozen, cpu \(cpu)%)")
                } else {
                    if consecutiveWedgeSamples > 0 {
                        avmLog("installWatchdog: signature broken (frame frozen: \(frameFrozen), cpu \(cpu)%) — streak reset")
                    }
                    consecutiveWedgeSamples = 0
                }

                if consecutiveWedgeSamples >= requiredConsecutive && !announcedThisRun {
                    announcedThisRun = true
                    avmLog("installWatchdog: WEDGE DETECTED — announcing recovery guidance")
                    await MainActor.run {
                        self.appendConsole("AVM: The Windows installation appears to be stuck (screen frozen with high CPU for about 3 minutes). To retry: stop the virtual machine, then start it again. Setup will start over from the beginning.\n")
                        Announcer.shared.announce(
                            "The Windows installation appears to be stuck. To retry, stop the virtual machine, then start it again. Setup will start over from the beginning.",
                            tone: .failure
                        )
                    }
                    // Keep sampling (log-only) so the debug log records whether
                    // the wedge persists or the guest recovers on its own.
                }
            }
        }
    }

    /// Cancel the install watchdog.
    private func stopInstallWatchdog() {
        installWatchdogTask?.cancel()
        installWatchdogTask = nil
    }

    /// Watchdog frame sample: QMP screendump to watchdog-screen.ppm (separate
    /// from the DEBUG timer's guest-screen.ppm), read back as Data for a
    /// byte-identical comparison against the previous sample.
    private func captureWatchdogFrame(runtimeDir: URL) async -> Data? {
        guard case .running = state else { return nil }
        let path = runtimeDir.appendingPathComponent("watchdog-screen.ppm").path
        do {
            try await sendQMPCommand("screendump", arguments: [
                "filename": path,
                "format": "ppm"
            ])
            return try? Data(contentsOf: URL(fileURLWithPath: path))
        } catch {
            avmLog("captureWatchdogFrame: screendump failed: \(error)")
            return nil
        }
    }

    /// Watchdog CPU sample: QEMU's current CPU%% via ps (same host-tool pattern
    /// as the orphan reapers). Returns nil if the process is gone or ps fails.
    private func sampleQEMUCPUPercent() -> Double? {
        guard let proc = qemuProcess, proc.isRunning else { return nil }
        let ps = Process()
        ps.executableURL = URL(fileURLWithPath: "/bin/ps")
        ps.arguments = ["-o", "pcpu=", "-p", "\(proc.processIdentifier)"]
        let pipe = Pipe()
        ps.standardOutput = pipe
        ps.standardError = FileHandle.nullDevice
        do {
            try ps.run()
        } catch {
            avmLog("sampleQEMUCPUPercent: ps failed to launch: \(error)")
            return nil
        }
        ps.waitUntilExit()
        let out = String(
            data: pipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8
        ) ?? ""
        return Double(out.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    // MARK: - Boot Keypress ("Press any key to boot from CD")

    /// Sends a single Enter keypress into the guest via QMP `send-key`. The
    /// firmware reads it from the VM's usb-kbd device, so it works during
    /// firmware/boot before any guest input stack is up. REQUIRED to get past
    /// Windows' "Press any key to boot from CD or DVD..." prompt (the optical boot
    /// loader times out and fails to boot otherwise).
    @discardableResult
    func sendBootKeypress() async -> Bool {
        guard case .running = state else { return false }
        do {
            try await sendQMPCommand("send-key", arguments: [
                "keys": [["type": "qcode", "data": "ret"]]
            ])
            return true
        } catch {
            avmLog("sendBootKeypress: failed: \(error)")
            return false
        }
    }

    /// Sends Ctrl+Alt+Delete to the guest via QMP send-key — the Windows secure
    /// attention sequence (lock screen, sign-out, Task Manager, password
    /// changes). PERMANENT FEATURE, first member of the "send system key"
    /// family, exposed as a menu command. This chord CANNOT be typed from the
    /// host: Alt is Option on a Mac keyboard, so the chord is Control+Option+
    /// Forward Delete — and Control+Option is the VoiceOver modifier, so
    /// VoiceOver consumes it before AVM ever sees a keydown (verified by test
    /// 2026-07-11: VO pings and nothing transits, even with the VO pass-through
    /// command). QMP injects at the virtual-hardware level via the usb-kbd
    /// device (same path as the boot keypress), bypassing macOS keyboard
    /// forwarding entirely. send-key presses the listed keys together and
    /// releases them as a chord, so no stuck keys are possible.
    @discardableResult
    func sendCtrlAltDel() async -> Bool {
        guard case .running = state else {
            appendConsole("AVM: Can't send Ctrl Alt Delete — the VM isn't running.\n")
            return false
        }
        do {
            try await sendQMPCommand("send-key", arguments: [
                "keys": [
                    ["type": "qcode", "data": "ctrl"],
                    ["type": "qcode", "data": "alt"],
                    ["type": "qcode", "data": "delete"]
                ]
            ])
            avmLog("sendCtrlAltDel: sent")
            appendConsole("AVM: Sent Ctrl Alt Delete to the VM.\n")
            return true
        } catch {
            avmLog("sendCtrlAltDel: failed: \(error)")
            appendConsole("AVM: Sending Ctrl Alt Delete failed: \(error.localizedDescription)\n")
            return false
        }
    }

    /// Send Enter every 0.4s for ~24 seconds after the VM reaches running, to
    /// land densely inside the brief "press any key" window. View-independent
    /// async Task (a RunLoop Timer was torn down by the SwiftUI auto-lock view
    /// transition); QMP access serialized in sendQMPCommand so these sends cannot
    /// collide with the screendump capture. Relies on a usb-kbd device.
    private func startBootKeypressTask() {
        stopBootKeypressTask()
        bootKeypressTask = Task { [weak self] in
            for i in 1 ... 60 {
                if Task.isCancelled { return }
                guard let self else { return }
                let stillRunning = await MainActor.run { () -> Bool in
                    if case .running = self.state { return true }
                    return false
                }
                if !stillRunning { return }
                let ok = await self.sendBootKeypress()
                if i == 1 || i % 10 == 0 {
                    avmLog("startBootKeypressTask: sent Enter (#\(i), ok=\(ok)).")
                }
                try? await Task.sleep(nanoseconds: 400_000_000) // 0.4s
            }
            avmLog("startBootKeypressTask: boot keypress window ended (60 taps over ~24s).")
        }
        avmLog("startBootKeypressTask: started (Enter every 0.4s for ~24s, view-independent Task).")
    }

    /// Cancel the boot keypress task.
    private func stopBootKeypressTask() {
        bootKeypressTask?.cancel()
        bootKeypressTask = nil
    }

    // MARK: - swtpm Launch

    private func launchSwtpm(binaryURL: URL, socketPath: String, runtimeDir: URL) async throws {
        let tpmStateDir = runtimeDir.appendingPathComponent("tpm-state")
        try FileManager.default.createDirectory(at: tpmStateDir, withIntermediateDirectories: true)

        let process = Process()
        process.executableURL = binaryURL
        process.arguments = [
            "socket",
            "--tpmstate", "dir=\(tpmStateDir.path)",
            "--ctrl", "type=unixio,path=\(socketPath)",
            "--tpm2",
            "--log", "level=0"
        ]
        process.standardOutput = FileHandle.nullDevice
        process.standardError  = FileHandle.nullDevice

        try process.run()
        swtpmProcess = process

        for _ in 0 ..< 20 {
            if FileManager.default.fileExists(atPath: socketPath) { return }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw AVMError.swtpmDidNotStart
    }

    // MARK: - QEMU Argument Builder

    private func buildQEMUArguments(
        configuration: VMConfiguration,
        spiceSocketPath: String,
        qmpSocketPath: String,
        tpmArguments: [String],
        runtimeDir: URL,
        attachInstallMedia: Bool
    ) -> [String] {

        var args: [String] = []

        if let resourcePath = Bundle.main.resourcePath {
            args += ["-L", resourcePath]
        }

        // Machine: plain `virt` with NO highmem flag, matching UTM's working
        // Windows ARM command line.
        args += ["-machine", "virt,accel=hvf"]

        // CPU: `host`, matching UTM's working Windows ARM command line.
        args += ["-cpu", "host"]

        // UNIQUE HARDWARE IDENTITY (-uuid + -smbios) — REQUIRED. DO NOT REMOVE.
        // Without these, every AVM VM presents QEMU's DEFAULT identity (including
        // the all-zeros system UUID shared by every default-configured QEMU VM in
        // the world). During OOBE's "Please keep your PC on" phase, Windows sends
        // a hardware hash derived from SMBIOS to Microsoft's Autopilot service —
        // and an organization's Intune tenant has REGISTERED the default QEMU
        // identity, so any default-identity VM gets THEIR Autopilot profile
        // (isForcedEnrollmentEnabled=1) and OOBE forces "work or school" sign-in
        // with NO personal-account path. Root-caused 2026-07-11: the tenant
        // profile (TenantId, MDM ID, LAPTOP-%SERIAL% naming) was read out of the
        // guest's own registry at HKLM\SOFTWARE\Microsoft\Provisioning\
        // Diagnostics\AutoPilot. A unique per-VM identity produces a unique
        // hardware hash that matches no tenant, so OOBE behaves like a genuinely
        // new PC (stock consumer flow — AVM's deliberate OOBE policy).
        // The identity derives from the VM's existing UUID: deterministic (same
        // VM presents the same hardware every boot — Windows licensing/activation
        // cares), unique per VM, and no new state to store. The manufacturer/
        // product strings are honest and make AVM VMs identifiable in the guest's
        // System Information.
        let vmUUID = configuration.id.uuidString
        args += ["-uuid", vmUUID]
        args += ["-smbios", "type=1,manufacturer=AVM,product=AVM Virtual Machine,serial=\(vmUUID)"]

        args += ["-smp", "\(max(1, configuration.cpuCount))"]
        args += ["-m", "\(configuration.ramSizeGB * 1024)M"]

        if let firmware = bundledBinaryURL(named: "edk2-aarch64-code.fd") {
            let nvramPath = runtimeDir.appendingPathComponent("nvram.fd").path

            // Build the writable NVRAM from the PROPER vars template (edk2-arm-vars.fd,
            // note "arm", shared across arm/aarch64 per the 60-edk2-aarch64.json
            // firmware descriptor), padded to the 64MB pflash size. The code .fd is
            // the firmware executable, NOT a variable store.
            if !FileManager.default.fileExists(atPath: nvramPath) {
                let pflashSize = 67108864 // 64 MiB, the aarch64 virt pflash size
                if let varsTemplate = bundledBinaryURL(named: "edk2-arm-vars.fd"),
                   let templateData = try? Data(contentsOf: URL(fileURLWithPath: varsTemplate.path)) {
                    var nvramData = templateData
                    if nvramData.count < pflashSize {
                        nvramData.append(Data(count: pflashSize - nvramData.count))
                    }
                    do {
                        try nvramData.write(to: URL(fileURLWithPath: nvramPath))
                        avmLog("buildQEMUArguments: created padded NVRAM (\(nvramData.count) bytes) from edk2-arm-vars.fd")
                    } catch {
                        avmLog("buildQEMUArguments: FAILED to write NVRAM: \(error)")
                    }
                } else {
                    let blank = Data(count: pflashSize)
                    try? blank.write(to: URL(fileURLWithPath: nvramPath))
                    avmLog("buildQEMUArguments: WARNING — edk2-arm-vars.fd not bundled; wrote blank 64MB NVRAM")
                    appendConsole("AVM: WARNING — edk2-arm-vars.fd missing; using blank NVRAM.\n")
                }
            }

            args += [
                "-drive", "if=pflash,format=raw,file=\(firmware.path),readonly=on",
                "-drive", "if=pflash,format=raw,file=\(nvramPath)"
            ]
        } else {
            appendConsole("AVM: WARNING — edk2-aarch64-code.fd not found in bundle.\n")
        }

        // USB controller + INPUT DEVICES. usb-kbd is REQUIRED: without it the
        // firmware's "Press any key to boot from CD or DVD..." prompt can never
        // receive the keypress that boots the Windows installer (QMP send-key has
        // nothing to deliver the key to), and the optical boot loader times out
        // and fails to boot. usb-tablet is for pointer input. Declared BEFORE the
        // drives so bus=usb.0 resolves.
        args += ["-device", "qemu-xhci,id=usb"]
        args += ["-device", "usb-kbd,bus=usb.0"]
        args += ["-device", "usb-tablet,bus=usb.0"]

        // INSTALL DISK: nvme (target disk Windows installs onto). bootindex=1 so
        // the install media (bootindex=0) boots first.
        if !configuration.diskImagePath.isEmpty {
            args += [
                "-drive",
                "if=none,id=disk0,file=\(configuration.diskImagePath),format=qcow2,cache=writeback,discard=unmap,detect-zeroes=unmap",
                "-device", "nvme,drive=disk0,serial=avmdisk0,bootindex=1"
            ]
        }

        // REINSTALL GUARD: attachInstallMedia is false when the install-complete
        // marker (AVMDONE.TAG) was found on the UNATTEND volume — Windows is on
        // the disk, so attaching bootindex=0 install media would re-enter Setup
        // and the answer file would WIPE it. With no install media attached, the
        // nvme disk (bootindex=1) boots the installed Windows.
        if !attachInstallMedia {
            avmLog("buildQEMUArguments: install media attach suppressed (install-complete marker present)")
        } else if let iso = configuration.installISOPath, !iso.isEmpty {
            // INSTALL MEDIA: the AVM-BUILT install ISO (install-avm.iso in the
            // runtime dir — the winpeshl /legacy + $WinPEDriver$ + rebuilt image
            // produced by WindowsInstallPipeline), NOT the user's original ISO:
            // 25H2's ConX setup on the original media silently ignores the answer
            // file, so attaching the original would run an interactive install a
            // blind user can't see. ensureInstallMedia guarantees the rebuilt ISO
            // exists before launch. Attached as REMOVABLE usb-storage bootindex=0
            // (boot-proven attach): WinPE always has a usb-storage driver, and
            // removable media is where Setup scans for autounattend.xml. The
            // "press any key" prompt is handled by the boot keypress task.
            let rebuiltISOPath = runtimeDir.appendingPathComponent("install-avm.iso").path
            if FileManager.default.fileExists(atPath: rebuiltISOPath) {
                args += [
                    "-drive", "if=none,id=cdrom0,file=\(rebuiltISOPath),media=cdrom,readonly=on",
                    "-device", "usb-storage,drive=cdrom0,bootindex=0,removable=on"
                ]
                avmLog("buildQEMUArguments: attached AVM-built install ISO at \(rebuiltISOPath)")
            } else {
                // Should be unreachable (ensureInstallMedia runs first and throws
                // on failure). Deliberately attach NOTHING rather than fall back
                // to the original ISO — the original boots ConX, ignores the
                // answer file, and strands a blind user in an interactive Setup.
                avmLog("buildQEMUArguments: ERROR — install-avm.iso missing at \(rebuiltISOPath); attaching no install media")
                appendConsole("AVM: ERROR — built install media is missing; not attaching install media.\n")
            }
        }

        // AUTOUNATTEND: FAT image with autounattend.xml, built by the pipeline
        // into the runtime dir. Attached as REMOVABLE usb-storage (boot-proven
        // attach) — Windows Setup scans REMOVABLE media for autounattend.xml, so
        // the previous fixed-nvme attachment was outside its search path and the
        // answer file was never applied. NOTE: attach is keyed on the FILE
        // existing (not installISOPath, and NOT gated by the reinstall guard), so
        // the writable UNATTEND volume stays available after install — it is the
        // install-complete marker's home and the guest→host file courier.
        let autounattendImagePath = runtimeDir.appendingPathComponent("autounattend.img").path
        if FileManager.default.fileExists(atPath: autounattendImagePath) {
            args += [
                "-drive", "if=none,id=unattend,file=\(autounattendImagePath),format=raw,cache=writeback",
                "-device", "usb-storage,drive=unattend,removable=on"
            ]
            avmLog("buildQEMUArguments: attached autounattend image at \(autounattendImagePath)")
            appendConsole("AVM: Attached autounattend.xml image for unattended install.\n")
        } else {
            avmLog("buildQEMUArguments: no autounattend image at \(autounattendImagePath) — normal (attended) install")
        }

        // NETWORK: explicit user-mode netdev + virtio-net-pci (the NetKVM driver
        // the pipeline injects binds to this device). Because the network config
        // is EXPLICIT, QEMU adds no implicit default NIC — so the unbundled
        // efi-virtio.rom default-NIC failure seen in bare `-nodefaults`-less
        // Terminal runs does not apply here; this exact line has booted VMs
        // in-app across sessions.
        args += ["-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0"]

        args += [
            "-spice",
            "unix=on,addr=\(spiceSocketPath),disable-ticketing=on,agent-mouse=off"
        ]

        // DISPLAY: ramfb + virtio-gpu-pci TOGETHER, ramfb declared FIRST. This is
        // the pairing that both BOOTS and RENDERS (confirmed by screendump — the
        // graphical Windows Setup draws as a real RGB frame).
        //   - ramfb FIRST satisfies the Windows optical boot loader's GOP setup, so
        //     it does NOT stall (virtio-gpu-pci ALONE stalls the CD boot loader
        //     before the "Press any key" prompt — confirmed by bisection, and NOT
        //     fixable via romfile=).
        //   - virtio-gpu-pci present alongside is what lets Windows initialize the
        //     EFI GOP framebuffer and actually draw (ramfb ALONE boots but Windows
        //     never draws to it — screendump returns the placeholder forever).
        //   - This mirrors UTM's "virtio-ramfb" device, which is this exact pair.
        //   - virtio-gpu-pci is also the device Windows' viogpudo driver binds to
        //     post-install for resolutions above the EFI framebuffer default.
        // A harmless "vgabios-ramfb.bin not found" warning prints unless that ROM
        // is bundled into Resources (now staged by the Run Script). The "Setting
        // device address ... Not a PCI device" note is ramfb (not a PCI device)
        // and is harmless. Do NOT drop ramfb (boot regresses) and do NOT drop
        // virtio-gpu-pci (display regresses).
        args += ["-device", "ramfb"]
        args += ["-device", "virtio-gpu-pci"]

        args += ["-audiodev", "spice,id=spiceaudio"]
        args += ["-device", "intel-hda"]
        args += ["-device", "hda-duplex,audiodev=spiceaudio"]

        args += [
            "-device", "virtio-serial-pci",
            "-chardev", "spicevmc,id=vdagent,name=vdagent",
            "-device", "virtserialport,chardev=vdagent,name=com.redhat.spice.0"
        ]

        args += ["-chardev", "socket,id=char-qmp,path=\(qmpSocketPath),server=on,wait=off"]
        args += ["-qmp", "chardev:char-qmp"]

        args += tpmArguments
        args += ["-rtc", "base=localtime,clock=host"]

        // DEBUG (remove before ship): capture the firmware's (edk2) serial debug
        // output to a file for non-visual boot inspection.
        let firmwareSerialLog = runtimeDir.appendingPathComponent("firmware-serial.log").path
        args += ["-serial", "file:\(firmwareSerialLog)"]
        avmLog("buildQEMUArguments: firmware serial log -> \(firmwareSerialLog)")

        args += ["-display", "none"]
        args += ["-monitor", "none"]

        return args
    }

    private func buildTPMArguments(socketPath: String) -> [String] {
        return [
            "-chardev", "socket,id=chrtpm,path=\(socketPath)",
            "-tpmdev",  "emulator,id=tpm0,chardev=chrtpm",
            "-device",  "tpm-tis-device,tpmdev=tpm0"
        ]
    }

    // MARK: - QEMU Launch via child process

    private func launchQEMU(executableURL: URL, arguments: [String]) throws {
        avmLog("launchQEMU: executable=\(executableURL.path) argc=\(arguments.count)")
        appendConsole("AVM: Launching QEMU…\n")

        let process = Process()
        process.executableURL = executableURL
        process.arguments = arguments
        process.environment = ProcessInfo.processInfo.environment

        let errPipe = Pipe()
        process.standardOutput = FileHandle.nullDevice
        process.standardError  = errPipe
        qemuStdErrPipe = errPipe

        let qemuLogPath = NSHomeDirectory() + "/Desktop/qemu_stderr.log"
        FileManager.default.createFile(atPath: qemuLogPath, contents: nil)
        let logHandle = try? FileHandle(forWritingTo: URL(fileURLWithPath: qemuLogPath))

        let errHandle = errPipe.fileHandleForReading
        errHandle.readabilityHandler = { handle in
            let data = handle.availableData
            guard !data.isEmpty else { return }
            try? logHandle?.write(contentsOf: data)
            if let text = String(data: data, encoding: .utf8) {
                avmLog("QEMU stderr: \(text)")
                Task { @MainActor in
                    VMManager.shared?.appendConsole("QEMU: \(text)")
                }
            }
        }

        process.terminationHandler = { proc in
            let code = proc.terminationStatus
            Task { @MainActor in
                VMManager.shared?.handleQEMUProcessExit(exitCode: code)
            }
        }

        do {
            try process.run()
        } catch {
            avmLog("launchQEMU: process.run() threw: \(error)")
            throw AVMError.qemuLaunchFailed
        }

        qemuProcess = process
        avmLog("launchQEMU: QEMU process started, pid=\(process.processIdentifier)")
        appendConsole("AVM: QEMU process started (pid \(process.processIdentifier)).\n")
    }

    func handleQEMUProcessExit(exitCode: Int32) {
        let wasRunning: Bool
        switch state {
        case .running, .paused, .starting: wasRunning = true
        default: wasRunning = false
        }

        stopScreendumpTimer()     // DEBUG (remove before ship)
        stopBootKeypressTask()
        stopInstallWatchdog()
        cleanUp()
        qemuProcess = nil

        if exitCode == 0 {
            state = .stopped
            appendConsole("AVM: QEMU exited normally.\n")
        } else if wasRunning {
            let msg = "QEMU exited with code \(exitCode). Check qemu_stderr.log for details."
            state = .error(msg)
            appendConsole("AVM: \(msg)\n")
            // ANNOUNCE: the VM dying mid-session is the worst silent failure
            // for a blind user — the machine just vanishes. Interrupt with
            // sound + system voice regardless of which app is frontmost.
            Announcer.shared.announce(
                "The virtual machine stopped unexpectedly.",
                tone: .failure
            )
        } else {
            state = .stopped
        }
    }

    // MARK: - Shared instance (needed for handlers)

    static weak var shared: VMManager?

    // MARK: - QMP Connection

    private func connectToQMP(socketPath: String) async throws {
        for attempt in 1 ... 50 {
            avmLog("connectToQMP: attempt \(attempt)")
            if let proc = qemuProcess, !proc.isRunning {
                avmLog("connectToQMP: QEMU process is no longer running")
                throw AVMError.qemuLaunchFailed
            }
            if connectQMPSocket(path: socketPath) { return }
            if attempt == 50 { break }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        throw AVMError.qmpConnectionFailed
    }

    private func connectQMPSocket(path: String) -> Bool {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)

        let pathBytes = path.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return false }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            pathBytes.withUnsafeBytes { src in
                buf.copyMemory(from: src)
            }
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }

        let connectResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }

        guard connectResult == 0 else {
            Darwin.close(fd)
            return false
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        qmpSocket = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        qmpConnected = true
        return true
    }

    // MARK: - QMP Handshake

    private func performQMPHandshake() async throws {
        let greetingData = try await readQMPLine()
        if let json = try? JSONDecoder().decode(QMPGreeting.self, from: greetingData) {
            let v = json.QMP.version.qemu
            qemuVersion = "\(v.major).\(v.minor).\(v.micro)"
            appendConsole("AVM: Connected to QEMU \(qemuVersion) via QMP.\n")
        }
        try await sendRawQMPCommand(#"{"execute":"qmp_capabilities"}"#)
        _ = try await readQMPLine()
    }

    // MARK: - QMP Command Sending (serialized)

    /// Acquire exclusive QMP access. If another sendQMPCommand is in flight, wait
    /// until it finishes. Prevents two callers (boot keypress task + screendump
    /// timer) interleaving request/response on the single socket, which desynced
    /// the protocol and silently broke the keypress sends.
    private func qmpAcquire() async {
        while qmpBusy {
            await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                qmpWaiters.append(c)
            }
        }
        qmpBusy = true
    }

    /// Release QMP access and wake the next waiter, if any.
    private func qmpRelease() {
        qmpBusy = false
        if !qmpWaiters.isEmpty {
            let next = qmpWaiters.removeFirst()
            next.resume()
        }
    }

    @discardableResult
    func sendQMPCommand(
        _ execute: String,
        arguments: [String: Any]?
    ) async throws -> Any? {
        guard qmpConnected, let _ = qmpSocket else {
            throw AVMError.qmpNotConnected
        }

        await qmpAcquire()
        defer { qmpRelease() }

        var commandDict: [String: Any] = ["execute": execute]
        if let args = arguments { commandDict["arguments"] = args }

        let commandData = try JSONSerialization.data(withJSONObject: commandDict)
        guard let commandString = String(data: commandData, encoding: .utf8) else {
            throw AVMError.qmpEncodingFailed
        }

        try await sendRawQMPCommand(commandString)
        let responseData = try await readQMPLine()

        if let errorResponse = try? JSONDecoder().decode(QMPError.self, from: responseData) {
            throw AVMError.qmpCommandFailed(errorResponse.error.desc)
        }

        if let returnResponse = try? JSONDecoder().decode(QMPReturn.self, from: responseData) {
            return returnResponse.returnValue.value
        }

        return nil
    }

    private func sendRawQMPCommand(_ command: String) async throws {
        guard let socket = qmpSocket else { throw AVMError.qmpNotConnected }
        let data = (command + "\n").data(using: .utf8)!
        try data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) throws -> Void in
            guard let ptr = bytes.baseAddress else { return }
            let written = Darwin.write(socket.fileDescriptor, ptr, data.count)
            if written < 0 { throw AVMError.qmpWriteFailed }
        }
    }

    // MARK: - QMP Reading

    private func readQMPLine() async throws -> Data {
        guard let socket = qmpSocket else { throw AVMError.qmpNotConnected }
        var result = Data()
        var buf = [UInt8](repeating: 0, count: 1)
        var timeoutIterations = 0

        while true {
            let n = Darwin.read(socket.fileDescriptor, &buf, 1)
            if n > 0 {
                result.append(buf[0])
                if buf[0] == UInt8(ascii: "\n") { return result }
                timeoutIterations = 0
            } else if n == 0 {
                throw AVMError.qmpSocketClosed
            } else {
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    timeoutIterations += 1
                    if timeoutIterations > 500 { throw AVMError.qmpTimeout }
                    try await Task.sleep(nanoseconds: 10_000_000)
                } else {
                    throw AVMError.qmpReadFailed
                }
            }
        }
    }

    // MARK: - QMP Event Monitoring

    private func beginQMPEventMonitoring() {
        // Intentionally a no-op: a separate background reader on the same QMP fd
        // would race readQMPLine in sendQMPCommand and steal command responses
        // (which desynced the protocol and broke the boot keypress sends). The
        // single-reader model lives in sendQMPCommand. Async events (RESET etc.)
        // are not surfaced live; install progress is detected via disk growth.
        // (Next phase: a single dedicated QMP reader that demuxes events vs.
        // command responses would restore live event handling safely.)
    }

    @MainActor
    private func handleQMPLine(_ data: Data) {
        guard let event = try? JSONDecoder().decode(QMPEvent.self, from: data) else { return }
        avmLog("QMP event: \(event.event)")
        appendConsole("AVM: QMP event: \(event.event)\n")
        switch event.event {
        case "SHUTDOWN":
            appendConsole("AVM: Guest issued a shutdown.\n")
        case "RESET":
            appendConsole("AVM: VM reset (rebooting).\n")
        case "POWERDOWN":
            appendConsole("AVM: Guest requested power-down.\n")
        case "SUSPEND":
            if case .running = state { state = .paused }
        case "RESUME":
            if case .paused = state { state = .running }
        case "GUEST_PANICKED":
            state = .error("The guest OS encountered a fatal error (GUEST_PANICKED).")
        default:
            break
        }
    }

    // MARK: - Disk Image Creation

    func createDiskImage(at path: String, sizeGB: Int) async throws {
        guard let imgURL = bundledBinaryURL(named: "qemu-img") else {
            throw AVMError.binaryNotFound("qemu-img")
        }
        let process = Process()
        process.executableURL = imgURL
        process.arguments = ["create", "-f", "qcow2", path, "\(sizeGB)G"]

        if let resourcePath = Bundle.main.resourcePath {
            process.environment = ProcessInfo.processInfo.environment.merging([
                "DYLD_LIBRARY_PATH": resourcePath
            ]) { _, new in new }
        }

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError  = pipe

        try process.run()
        process.waitUntilExit()

        let output = String(
            data: pipe.fileHandleForReading.readDataToEndOfFile(),
            encoding: .utf8
        ) ?? ""
        if process.terminationStatus != 0 {
            throw AVMError.diskCreationFailed(output)
        }
        appendConsole("AVM: Created disk image at \(path) (\(sizeGB) GB).\n")
    }

    // MARK: - Snapshots via QMP

    func listSnapshots() async throws -> [[String: Any]] {
        let result = try await sendQMPCommand("query-block-snapshots", arguments: nil)
        return (result as? [[String: Any]]) ?? []
    }

    func createSnapshot(name: String) async throws {
        try await sendQMPCommand(
            "blockdev-snapshot-internal-sync",
            arguments: ["device": "disk0", "name": name]
        )
        appendConsole("AVM: Snapshot \"\(name)\" created.\n")
    }

    func deleteSnapshot(name: String) async throws {
        try await sendQMPCommand(
            "blockdev-snapshot-delete-internal-sync",
            arguments: ["device": "disk0", "name": name]
        )
        appendConsole("AVM: Snapshot \"\(name)\" deleted.\n")
    }

    // MARK: - Cleanup

    private func cleanUp() {
        qmpConnected = false
        qmpReadSource?.cancel()
        qmpReadSource = nil
        try? qmpSocket?.close()
        qmpSocket = nil
        qemuStdErrPipe?.fileHandleForReading.readabilityHandler = nil
        qemuStdErrPipe = nil
        swtpmProcess?.terminate()
        swtpmProcess = nil
        // Wake any QMP waiters so they don't hang after teardown.
        qmpBusy = false
        let waiters = qmpWaiters
        qmpWaiters.removeAll()
        for w in waiters { w.resume() }
        if let dir = vmSocketDir {
            for name in ["spice.sock", "qmp.sock", "tpm.sock"] {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
            }
        }
    }

    deinit {
        qemuProcess?.terminate()
        swtpmProcess?.terminate()
    }

    // MARK: - Console Helpers

    fileprivate func appendConsole(_ text: String) {
        consoleOutput += text
        if consoleOutput.count > 50_000 {
            consoleOutput = String(consoleOutput.suffix(50_000))
        }
    }
}

// MARK: - Error Types

enum AVMError: LocalizedError {
    case vmAlreadyRunning
    case binaryNotFound(String)
    case qemuLaunchFailed
    case swtpmDidNotStart
    case qmpConnectionFailed
    case qmpNotConnected
    case qmpSocketClosed
    case qmpTimeout
    case qmpReadFailed
    case qmpWriteFailed
    case qmpEncodingFailed
    case qmpCommandFailed(String)
    case diskCreationFailed(String)

    var errorDescription: String? {
        switch self {
        case .vmAlreadyRunning:
            return "A VM is already running. Stop it before starting a new one."
        case .binaryNotFound(let name):
            return "\(name) was not found in AVM.app/Contents/Resources."
        case .qemuLaunchFailed:
            return "QEMU failed to start as a child process."
        case .swtpmDidNotStart:
            return "swtpm failed to create its control socket within the timeout."
        case .qmpConnectionFailed:
            return "Could not connect to QEMU's QMP socket after 10 seconds."
        case .qmpNotConnected:
            return "QMP is not connected."
        case .qmpTimeout:
            return "Timed out waiting for a QMP response."
        case .qmpSocketClosed:
            return "The QMP socket was closed unexpectedly."
        case .qmpReadFailed:
            return "A read error occurred on the QMP socket."
        case .qmpWriteFailed:
            return "A write error occurred on the QMP socket."
        case .qmpEncodingFailed:
            return "Failed to encode a QMP command as UTF-8 JSON."
        case .qmpCommandFailed(let desc):
            return "QMP command failed: \(desc)"
        case .diskCreationFailed(let output):
            return "QEMU disk image creation failed: \(output)"
        }
    }
}

import Foundation
import Darwin

/// Orchestrates a wireless capture in a UTM Linux guest (e.g. Kali with the Alfa passed
/// through) via `utmctl`. The capture itself runs in the guest — the radio and its driver
/// live in the Linux kernel — but Wampum drives the whole sequence and stays the evidence
/// custodian: it generates the RoE-bounded guest scope file, runs the capture script, pulls
/// the results back, and re-checks every returned manifest against the wireless scope before
/// anything becomes evidence.
///
/// This type is pure: it builds the exact `utmctl` argument vectors and verifies data. The
/// app layer runs the commands (they need stdin/stdout piping for `file push`/`pull`).
/// `exec`, `file` and `ip-address` require the QEMU guest agent in the guest; SSH is the
/// documented fallback when it is not installed.
public enum UTMControl {
    public static func detect() -> URL? {
        let path = "/Applications/UTM.app/Contents/MacOS/utmctl"
        return FileManager.default.isExecutableFile(atPath: path) ? URL(fileURLWithPath: path) : nil
    }

    /// A guest path Wampum writes to / reads from. Constrained to avoid surprises.
    public static func isSafeGuestPath(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.contains("..") && !path.contains("\0") && !path.contains("\n") && path.count <= 4096
    }

    /// Safely single-quote a guest path for non-interactive SSH commands.
    public static func shellQuoteSingle(_ path: String) -> String {
        "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public enum Step {
        case start, stop, status, ipAddress
        case exec(cmd: String)
        case filePush(guestPath: String)
        case filePull(guestPath: String)
    }

    /// The utmctl argument vector for a step against the given VM (UUID or exact name).
    /// `--hide` keeps the capture from stealing the UTM window.
    public static func argv(vm: String, _ step: Step) throws -> [String] {
        guard !vm.isEmpty, !vm.contains("\0"), !vm.contains("\n") else { throw WorkbenchError.invalid("Invalid VM identifier.") }
        switch step {
        case .start:     return ["start", "--hide", vm]
        case .stop:      return ["stop", vm]
        case .status:    return ["status", vm]
        case .ipAddress: return ["ip-address", "--hide", vm]
        case .exec(let cmd):
            guard !cmd.isEmpty, !cmd.contains("\0") else { throw WorkbenchError.invalid("Empty or invalid guest command.") }
            return ["exec", "--hide", vm, "--cmd", cmd]
        case .filePush(let path):
            guard isSafeGuestPath(path) else { throw WorkbenchError.invalid("Unsafe guest destination path.") }
            return ["file", "push", "--hide", vm, path]
        case .filePull(let path):
            guard isSafeGuestPath(path) else { throw WorkbenchError.invalid("Unsafe guest source path.") }
            return ["file", "pull", "--hide", vm, path]
        }
    }

    // MARK: - Guest scope file

    private struct GuestScope: Encodable {
        struct Target: Encodable { let bssid: String; let channel: Int; let essid: String? }
        let engagement_id: String
        let `operator`: String
        let authorization: String
        let adapter_vid_pid: String
        let duration_seconds: Int
        let targets: [Target]
    }

    /// Build the scope.json bytes the guest capture script consumes. Every selected target is
    /// re-authorized against the wireless scope here; an out-of-scope selection fails closed.
    public static func guestScopeData(engagementID: String, operator op: String, authorization: String,
                                      durationSeconds: Int, scope: WirelessScope, select bssids: [String],
                                      adapterID: String = "0BDA:8812") throws -> Data {
        guard !engagementID.isEmpty else { throw WorkbenchError.invalid("Engagement id is required.") }
        guard !authorization.isEmpty else { throw WorkbenchError.invalid("Authorization basis is required (the RoE / ownership record).") }
        guard durationSeconds >= 1, durationSeconds <= 86_400 else { throw WorkbenchError.invalid("Duration must be 1…86400 seconds.") }
        guard adapterID.range(of: "^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}$", options: .regularExpression) != nil else {
            throw WorkbenchError.invalid("Wireless adapter must be a USB VID:PID, such as 0BDA:8812.")
        }
        let targets = try scope.select(bssids)
        guard !targets.isEmpty else { throw WorkbenchError.invalid("Select at least one in-scope BSSID to capture.") }
        let guest = GuestScope(engagement_id: engagementID, operator: op, authorization: authorization,
                               adapter_vid_pid: adapterID.lowercased(), duration_seconds: durationSeconds,
                               targets: targets.map { .init(bssid: $0.bssid, channel: $0.channel, essid: $0.essid) })
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        return try encoder.encode(guest)
    }

    // MARK: - Manifest verification

    public struct GuestManifest: Decodable {
        public struct Target: Decodable { public let bssid: String; public let channel: Int; public let essid: String? }
        public struct File: Decodable, Equatable { public let path: String; public let sha256: String; public let bytes: Int64 }
        public let engagement_id: String
        public let adapter_vid_pid: String?
        public let scope_sha256: String?
        public let targets: [Target]
        public let files: [File]
    }

    /// Parse and verify a guest manifest. Fail-closed: the engagement must match and EVERY
    /// captured target must be inside the wireless scope, or nothing is accepted as evidence.
    /// Returns the capture files to pin (after the host copies them locally).
    public static func verify(manifest data: Data, scope: WirelessScope, engagementID: String,
                              selectedTargets: [WirelessTarget]? = nil,
                              expectedScopeSHA256: String? = nil,
                              expectedAdapterID: String? = nil) throws -> [GuestManifest.File] {
        guard data.count <= 1_048_576 else { throw WorkbenchError.invalid("Guest manifest exceeds the 1 MB limit.") }
        let manifest: GuestManifest
        do { manifest = try JSONDecoder().decode(GuestManifest.self, from: data) }
        catch { throw WorkbenchError.invalid("Guest manifest is not readable: \(error.localizedDescription)") }
        guard manifest.engagement_id == engagementID else {
            throw WorkbenchError.invalid("Manifest engagement '\(manifest.engagement_id)' does not match this case '\(engagementID)'.")
        }
        if let expectedAdapterID {
            guard manifest.adapter_vid_pid?.lowercased() == expectedAdapterID.lowercased() else {
                throw WorkbenchError.invalid("Manifest USB adapter id does not match the selected adapter.")
            }
        }
        if let scopeHash = manifest.scope_sha256 {
            guard scopeHash.count == 64, scopeHash.allSatisfy({ "0123456789abcdef".contains($0) }) else {
                throw WorkbenchError.invalid("Manifest scope hash is malformed.")
            }
        }
        if let expectedScopeSHA256 {
            guard manifest.scope_sha256 == expectedScopeSHA256 else {
                throw WorkbenchError.invalid("Manifest scope hash does not match the exact scope sent to the guest.")
            }
        }
        guard !manifest.targets.isEmpty, !manifest.files.isEmpty else {
            throw WorkbenchError.invalid("Manifest has no captured targets or files.")
        }
        guard Set(manifest.targets.map { WirelessScope.normalize($0.bssid) }).count == manifest.targets.count else {
            throw WorkbenchError.invalid("Manifest repeats a captured BSSID.")
        }
        for target in manifest.targets {
            let bssid = try scope.authorize(bssid: target.bssid)
            guard WirelessScope.isValidChannel(target.channel),
                  let scopedTarget = scope.targets.first(where: { $0.bssid == bssid }),
                  scopedTarget.channel == target.channel,
                  scopedTarget.essid == target.essid else {
                throw WorkbenchError.invalid("Manifest channel or ESSID does not match the authorized scope for \(bssid).")
            }
        }
        if let selectedTargets {
            let expected = try scope.select(selectedTargets.map(\.bssid))
            guard Set(expected.map(\.bssid)) == Set(manifest.targets.map { WirelessScope.normalize($0.bssid) }),
                  expected.count == manifest.targets.count else {
                throw WorkbenchError.invalid("Manifest targets do not match the selected in-scope BSSIDs.")
            }
        }
        guard manifest.files.count <= manifest.targets.count * 2 else {
            throw WorkbenchError.invalid("Manifest has more capture files than the selected targets allow.")
        }
        guard Set(manifest.files.map(\.path)).count == manifest.files.count else {
            throw WorkbenchError.invalid("Manifest repeats a capture file.")
        }
        let targetNames = Set(manifest.targets.map {
            WirelessScope.normalize($0.bssid).replacingOccurrences(of: ":", with: "")
        })
        var captureNames = Set<String>()
        for file in manifest.files {
            let fileExtension = URL(fileURLWithPath: file.path).pathExtension.lowercased()
            let components = file.path.split(separator: "-", omittingEmptySubsequences: false)
            guard file.sha256.count == 64, file.sha256.allSatisfy({ "0123456789abcdef".contains($0) }),
                  file.bytes > 0, file.bytes <= 1_073_741_824,
                  file.path.range(of: "^cap-[0-9]{2,3}-[0-9A-Fa-f]{12}-01\\.(cap|csv)$", options: .regularExpression) != nil,
                  components.count == 4,
                  ["cap", "csv"].contains(fileExtension),
                  targetNames.contains(String(components[2]).uppercased()) else {
                throw WorkbenchError.invalid("Manifest file entry is malformed: \(file.path)")
            }
            if fileExtension == "cap" {
                guard captureNames.insert(String(components[2]).uppercased()).inserted else {
                    throw WorkbenchError.invalid("Manifest repeats a pcap for one BSSID.")
                }
            }
        }
        guard captureNames == targetNames else {
            throw WorkbenchError.invalid("Manifest must contain one non-empty pcap for every captured BSSID.")
        }
        return manifest.files
    }
}

public enum GuestReadiness {
    public static func wait(
        maxSeconds: Int,
        channel: String,
        retryInterval: TimeInterval = 5,
        probeTimeout: TimeInterval = 8,
        probe: (TimeInterval) async throws -> String
    ) async throws -> Int {
        guard (1...600).contains(maxSeconds), retryInterval.isFinite, retryInterval > 0,
              probeTimeout.isFinite, probeTimeout > 0 else {
            throw GuestProcess.Failure(message: "Invalid \(channel) readiness timeout or retry interval.")
        }
        let deadline = DispatchTime.now() + .seconds(maxSeconds)
        var attempts = 0
        var lastFailure = "probe returned no readiness marker"
        while DispatchTime.now() < deadline {
            attempts += 1
            let now = DispatchTime.now().uptimeNanoseconds
            let remainingNanos = deadline.uptimeNanoseconds > now ? deadline.uptimeNanoseconds - now : 0
            let remaining = Double(remainingNanos) / 1_000_000_000
            guard remaining > 0 else { break }
            do {
                let output = try await probe(min(probeTimeout, remaining))
                if output.contains("WAMPUM_READY") { return attempts }
                lastFailure = "probe returned no WAMPUM_READY marker"
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                lastFailure = error.localizedDescription
            }
            let nowAfterProbe = DispatchTime.now().uptimeNanoseconds
            let remainingAfterProbe = deadline.uptimeNanoseconds > nowAfterProbe ? deadline.uptimeNanoseconds - nowAfterProbe : 0
            let delay = min(retryInterval, Double(remainingAfterProbe) / 1_000_000_000)
            if delay > 0 {
                try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            }
        }
        throw GuestProcess.Failure(message: "\(channel) guest readiness timed out after \(maxSeconds)s and \(attempts) probe(s). Last result: \(lastFailure)")
    }
}

private final class BoundedProcessRunState: @unchecked Sendable {
    private let lock = NSLock()
    private var didTimeOut = false
    private var inputFailure: String?

    func markTimedOut() { lock.lock(); didTimeOut = true; lock.unlock() }
    func recordInputFailure(_ message: String) { lock.lock(); inputFailure = message; lock.unlock() }
    func snapshot() -> (timedOut: Bool, inputFailure: String?) {
        lock.lock(); defer { lock.unlock() }
        return (didTimeOut, inputFailure)
    }
}

private final class BoundedProcessOutput: @unchecked Sendable {
    private let lock = NSLock()
    private var stdout = Data()
    private var stderr = Data()

    func append(_ data: Data, toStandardError: Bool) {
        lock.lock(); defer { lock.unlock() }
        if toStandardError { stderr.append(data) } else { stdout.append(data) }
    }
    func snapshot() -> (stdout: Data, stderr: Data) {
        lock.lock(); defer { lock.unlock() }
        return (stdout, stderr)
    }
}

public enum BoundedProcess {
    public struct Failure: LocalizedError, Sendable {
        public let message: String
        public init(message: String) { self.message = message }
        public var errorDescription: String? { message }
    }

    @discardableResult
    public static func run(_ executable: URL, _ args: [String], stdin: Data? = nil, timeout: TimeInterval = 40) async throws -> Data {
        guard timeout.isFinite, timeout > 0 else { throw Failure(message: "Process timeout must be a positive finite duration.") }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = executable
                process.arguments = args
                let outPipe = Pipe(); let errPipe = Pipe(); let inPipe = stdin == nil ? nil : Pipe()
                process.standardOutput = outPipe; process.standardError = errPipe
                if let inPipe { process.standardInput = inPipe }
                else { process.standardInput = FileHandle.nullDevice }
                let processExited = DispatchSemaphore(value: 0)
                process.terminationHandler = { _ in processExited.signal() }
                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: Failure(message: "\(executable.lastPathComponent) failed to launch: \(error.localizedDescription)"))
                    return
                }

                let state = BoundedProcessRunState()
                let output = BoundedProcessOutput()
                let readers = DispatchGroup()
                func drain(_ handle: FileHandle, standardError: Bool) {
                    readers.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        while true {
                            let chunk = handle.availableData
                            if chunk.isEmpty { break }
                            output.append(chunk, toStandardError: standardError)
                        }
                        readers.leave()
                    }
                }
                drain(outPipe.fileHandleForReading, standardError: false)
                drain(errPipe.fileHandleForReading, standardError: true)

                let writers = DispatchGroup()
                if let stdin, let inPipe {
                    writers.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        do {
                            try inPipe.fileHandleForWriting.write(contentsOf: stdin)
                            try inPipe.fileHandleForWriting.close()
                        } catch {
                            state.recordInputFailure(error.localizedDescription)
                            try? inPipe.fileHandleForWriting.close()
                        }
                        writers.leave()
                    }
                }

                let deadline = DispatchTime.now() + timeout
                var exited = processExited.wait(timeout: deadline) == .success
                let timedOut = !exited
                if timedOut && process.isRunning {
                    state.markTimedOut()
                    process.terminate()
                    exited = processExited.wait(timeout: .now() + 1) == .success
                    if !exited && process.isRunning {
                        _ = kill(process.processIdentifier, SIGKILL)
                        exited = processExited.wait(timeout: .now() + 1) == .success
                    }
                }
                let drainStart = DispatchTime.now().uptimeNanoseconds
                let drainRemaining = deadline.uptimeNanoseconds > drainStart
                    ? Double(deadline.uptimeNanoseconds - drainStart) / 1_000_000_000
                    : 0
                let didDrain = readers.wait(timeout: .now() + drainRemaining) == .success
                if !didDrain {
                    outPipe.fileHandleForReading.closeFile()
                    errPipe.fileHandleForReading.closeFile()
                    _ = readers.wait(timeout: .now() + 1)
                }
                let didWrite = writers.wait(timeout: .now() + 1) == .success
                if !didWrite, let inPipe { inPipe.fileHandleForWriting.closeFile() }
                let result = output.snapshot()
                let processState = state.snapshot()
                let stderr = String(decoding: result.stderr, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)

                if timedOut || processState.timedOut {
                    let timeoutText = String(format: "%.1f", timeout)
                    let exitDetail = exited ? "" : " The process did not exit after termination."
                    continuation.resume(throwing: Failure(message: "\(executable.lastPathComponent) timed out after \(timeoutText)s.\(exitDetail)"))
                } else if !exited {
                    continuation.resume(throwing: Failure(message: "\(executable.lastPathComponent) did not exit within the bounded wait."))
                } else if !didDrain {
                    continuation.resume(throwing: Failure(message: "\(executable.lastPathComponent) exited but its output stream did not close; a child process may still be running."))
                } else if process.terminationStatus != 0 {
                    continuation.resume(throwing: Failure(message: stderr.isEmpty
                        ? "\(executable.lastPathComponent) exited \(process.terminationStatus)"
                        : stderr))
                } else if let inputFailure = processState.inputFailure {
                    continuation.resume(throwing: Failure(message: "\(executable.lastPathComponent) stdin failed: \(inputFailure)"))
                } else if !didWrite {
                    continuation.resume(throwing: Failure(message: "\(executable.lastPathComponent) stdin did not close after the process exited."))
                } else {
                    continuation.resume(returning: result.stdout)
                }
            }
        }
    }
}

public enum GuestProcess {
    public struct Failure: LocalizedError, Sendable {
        public let message: String
        public init(message: String) { self.message = message }
        public var errorDescription: String? { message }
    }

    @discardableResult
    public static func run(_ executable: URL, _ args: [String], stdin: Data? = nil, timeout: TimeInterval = 40) async throws -> Data {
        do { return try await BoundedProcess.run(executable, args, stdin: stdin, timeout: timeout) }
        catch { throw Failure(message: error.localizedDescription) }
    }
}

import Foundation
import Darwin
import WorkbenchCore

/// A channel for running commands and moving files in the capture guest. The UTM guest agent
/// (`utmctl exec`/`file`) is the default; SSH is the fallback when the agent is not installed.
/// VM lifecycle (start) and USB attach are NOT part of this — those always go through utmctl.
protocol GuestTransport {
    func waitForReady(maxSeconds: Int) async throws -> Int
    @discardableResult func exec(_ script: String, timeout: TimeInterval) async throws -> String
    func push(_ data: Data, to guestPath: String) async throws
    func pull(_ guestPath: String) async throws -> Data
}

enum GuestReadiness {
    static func wait(maxSeconds: Int, channel: String, retryInterval: TimeInterval = 5,
                     probeTimeout: TimeInterval = 8,
                     probe: (TimeInterval) async throws -> String) async throws -> Int {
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

private final class ProcessRunState {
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

private final class ProcessOutput {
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

enum BoundedProcess {
    struct Failure: LocalizedError { let message: String; var errorDescription: String? { message } }

    @discardableResult
    static func run(_ executable: URL, _ args: [String], stdin: Data? = nil, timeout: TimeInterval = 40) async throws -> Data {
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

                let state = ProcessRunState()
                let output = ProcessOutput()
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

/// Shared bounded process executor used by both transports.
enum GuestProcess {
    struct Failure: LocalizedError { let message: String; var errorDescription: String? { message } }

    @discardableResult
    static func run(_ executable: URL, _ args: [String], stdin: Data? = nil, timeout: TimeInterval = 40) async throws -> Data {
        do { return try await BoundedProcess.run(executable, args, stdin: stdin, timeout: timeout) }
        catch { throw Failure(message: error.localizedDescription) }
    }
}

/// SSH/SCP transport to the guest. Runs the same guest-side work as the utmctl transport,
/// so the capture flow is identical; only the channel differs. Non-interactive only
/// (BatchMode); set up key auth in the guest first.
struct SSHRunner: GuestTransport {
    let host: String
    let port: Int
    let user: String
    let identity: String?   // path to a private key, optional

    private let ssh = URL(fileURLWithPath: "/usr/bin/ssh")

    private func sshArgs(_ remote: [String]) -> [String] {
        var args = ["-p", String(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10"]
        if let identity, !identity.isEmpty { args += ["-i", identity] }
        args += ["\(user)@\(host)"]
        args += remote
        return args
    }

    // Build a safely-quoted remote path (guest paths are already validated to be simple).
    static func quote(_ path: String) -> String { "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    func waitForReady(maxSeconds: Int) async throws -> Int {
        try await GuestReadiness.wait(maxSeconds: maxSeconds, channel: "SSH") { timeout in
            try await self.exec("echo WAMPUM_READY", timeout: timeout)
        }
    }

    @discardableResult
    func exec(_ script: String, timeout: TimeInterval = 20) async throws -> String {
        guard !script.contains("\0") else { throw GuestProcess.Failure(message: "Invalid guest script.") }
        let out = try await GuestProcess.run(ssh, sshArgs(["bash", "-lc", script]), timeout: timeout)
        return String(decoding: out, as: UTF8.self)
    }

    func push(_ data: Data, to guestPath: String) async throws {
        guard UTMControl.isSafeGuestPath(guestPath) else { throw GuestProcess.Failure(message: "Unsafe guest destination path.") }
        // Stream stdin to a remote file; avoids a temp file on either side.
        _ = try await GuestProcess.run(ssh, sshArgs(["cat > \(SSHRunner.quote(guestPath))"]), stdin: data)
    }

    func pull(_ guestPath: String) async throws -> Data {
        guard UTMControl.isSafeGuestPath(guestPath) else { throw GuestProcess.Failure(message: "Unsafe guest source path.") }
        return try await GuestProcess.run(ssh, sshArgs(["cat \(SSHRunner.quote(guestPath))"]), timeout: 60)
    }
}

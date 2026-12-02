import Foundation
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
    static func quote(_ path: String) -> String { UTMControl.shellQuoteSingle(path) }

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
        _ = try await GuestProcess.run(ssh, sshArgs(["cat > \(SSHRunner.quote(guestPath))"]), stdin: data)
    }

    func pull(_ guestPath: String) async throws -> Data {
        guard UTMControl.isSafeGuestPath(guestPath) else { throw GuestProcess.Failure(message: "Unsafe guest source path.") }
        return try await GuestProcess.run(ssh, sshArgs(["cat \(SSHRunner.quote(guestPath))"]), timeout: 60)
    }
}

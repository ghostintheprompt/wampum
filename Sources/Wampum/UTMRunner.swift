import Foundation
import WorkbenchCore

/// Host-side executor for `utmctl`. The pure command/verification logic lives in
/// `UTMControl` (WorkbenchCore); this runs the commands with `Process`, including the
/// stdin (file push) and stdout-to-file (file pull) paths. Learned from live use: `exec`
/// runs a program directly, so guest shell work goes through `/bin/bash -lc`, and `exec`
/// has a short stdout timeout, so slow work is backgrounded in the guest and its result is
/// retrieved with `file pull` rather than read from exec stdout.
struct UTMRunner {
    let utmctl: URL
    let vm: String

    enum RunError: LocalizedError { case failed(String)
        var errorDescription: String? { if case .failed(let m) = self { return m }; return nil } }

    /// Run utmctl with the given args. Optional stdin data (for `file push`). Returns stdout.
    @discardableResult
    func run(_ args: [String], stdin: Data? = nil, timeout: TimeInterval = 40) async throws -> Data {
        do { return try await BoundedProcess.run(utmctl, args, stdin: stdin, timeout: timeout) }
        catch { throw RunError.failed(error.localizedDescription) }
    }

    /// Run a bash command in the guest via `exec --cmd /bin/bash -lc "..."`. For fast commands.
    @discardableResult
    func guestBash(_ script: String, timeout: TimeInterval = 20) async throws -> String {
        guard !vm.isEmpty, !vm.contains("\0"), !vm.contains("\n") else { throw RunError.failed("Invalid VM identifier.") }
        guard !script.isEmpty, !script.contains("\0") else { throw RunError.failed("Empty guest script.") }
        // exec runs a program directly, so the shell is explicit: --cmd /bin/bash -lc "<script>".
        let args = ["exec", "--hide", vm, "--cmd", "/bin/bash", "-lc", script]
        let out = try await run(args, timeout: timeout)
        return String(decoding: out, as: UTF8.self)
    }

    func start() async throws { _ = try await run(try UTMControl.argv(vm: vm, .start)) }
    /// Retry only the transient AppleEvent timeout seen when UTM is first contacted.
    @MainActor
    func startResilient(retries: Int = 3, onRetry: (Int, String) -> Void = { _, _ in }) async throws {
        let attempts = min(max(1, retries), 3)
        for attempt in 1...attempts {
            do {
                try await start()
                return
            } catch {
                let message = error.localizedDescription
                let normalized = message.lowercased()
                let transient = normalized.contains("-1712") || normalized.contains("timed out") || normalized.contains("timeout")
                guard transient, attempt < attempts else {
                    throw RunError.failed("utmctl start failed on attempt \(attempt)/\(attempts): \(message)")
                }
                onRetry(attempt, message)
                try await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }
    func usbConnect(_ device: String) async throws { _ = try await run(["usb", "connect", "--hide", vm, device]) }
    func push(_ data: Data, to guestPath: String) async throws { _ = try await run(try UTMControl.argv(vm: vm, .filePush(guestPath: guestPath)), stdin: data) }
    func pull(_ guestPath: String) async throws -> Data { try await run(try UTMControl.argv(vm: vm, .filePull(guestPath: guestPath)), timeout: 60) }

    /// Wait until the guest agent answers and report how many probes were needed.
    func waitForAgent(maxSeconds: Int = 180) async throws -> Int {
        try await GuestReadiness.wait(maxSeconds: maxSeconds, channel: "UTM guest agent") { timeout in
            try await self.guestBash("echo WAMPUM_READY", timeout: timeout)
        }
    }
}

extension UTMRunner: GuestTransport {
    func waitForReady(maxSeconds: Int) async throws -> Int { try await waitForAgent(maxSeconds: maxSeconds) }
    func exec(_ script: String, timeout: TimeInterval) async throws -> String { try await guestBash(script, timeout: timeout) }
}

import Foundation

public struct GitReviewSnapshot: Equatable, Sendable {
    public let repositoryRoot: String?
    public let status: String
    public let unstagedDiff: String
    public let stagedDiff: String
    public let statusTruncated: Bool
    public let unstagedDiffTruncated: Bool
    public let stagedDiffTruncated: Bool
    public let capturedAt: Date

    public static func capture(projectRoot: URL) throws -> GitReviewSnapshot {
        let root = projectRoot.standardizedFileURL
        let repository = try runGit(["rev-parse", "--show-toplevel"], at: root, limit: 4_096)
        guard repository.exitCode == 0 else {
            if repository.text.localizedCaseInsensitiveContains("not a git repository") {
                return GitReviewSnapshot(
                    repositoryRoot: nil,
                    status: "Not a Git repository; no existing Git status or diff is available.",
                    unstagedDiff: "",
                    stagedDiff: "",
                    statusTruncated: false,
                    unstagedDiffTruncated: false,
                    stagedDiffTruncated: false,
                    capturedAt: Date()
                )
            }
            throw commandError("repository detection", repository)
        }

        let status = try checked(
            ["status", "--short", "--branch", "--untracked-files=normal", "--ignored=matching", "--", "."],
            action: "status",
            at: root,
            limit: 256 * 1_024
        )
        let unstaged = try checked(
            ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--", "."],
            action: "unstaged diff",
            at: root,
            limit: 512 * 1_024
        )
        let staged = try checked(
            ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "--", "."],
            action: "staged diff",
            at: root,
            limit: 512 * 1_024
        )

        return GitReviewSnapshot(
            repositoryRoot: repository.text.trimmingCharacters(in: .whitespacesAndNewlines),
            status: status.text,
            unstagedDiff: unstaged.text,
            stagedDiff: staged.text,
            statusTruncated: status.truncated,
            unstagedDiffTruncated: unstaged.truncated,
            stagedDiffTruncated: staged.truncated,
            capturedAt: Date()
        )
    }

    private struct CommandOutput {
        let text: String
        let exitCode: Int32
        let truncated: Bool
    }

    private static func checked(
        _ arguments: [String],
        action: String,
        at root: URL,
        limit: Int
    ) throws -> CommandOutput {
        let output = try runGit(arguments, at: root, limit: limit)
        guard output.exitCode == 0 else { throw commandError(action, output) }
        return output
    }

    private static func commandError(_ action: String, _ output: CommandOutput) -> WorkbenchError {
        let detail = String(output.text.prefix(2_000)).trimmingCharacters(in: .whitespacesAndNewlines)
        let suffix = detail.isEmpty ? "" : ": \(detail)"
        return .invalid("Git \(action) failed (exit \(output.exitCode))\(suffix)")
    }

    private static func runGit(_ arguments: [String], at root: URL, limit: Int) throws -> CommandOutput {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["--no-pager", "-c", "core.fsmonitor=false"] + arguments
        process.currentDirectoryURL = root

        var environment = ProcessInfo.processInfo.environment
        environment["GIT_OPTIONAL_LOCKS"] = "0"
        environment["GIT_PAGER"] = "cat"
        environment["GIT_TERMINAL_PROMPT"] = "0"
        environment["PAGER"] = "cat"
        process.environment = environment

        let outputPipe = Pipe()
        process.standardOutput = outputPipe
        process.standardError = outputPipe
        try process.run()

        var data = Data()
        var truncated = false
        while let chunk = try outputPipe.fileHandleForReading.read(upToCount: 64 * 1_024), !chunk.isEmpty {
            let remaining = max(0, limit - data.count)
            if remaining > 0 { data.append(chunk.prefix(remaining)) }
            if chunk.count > remaining { truncated = true }
        }
        process.waitUntilExit()

        return CommandOutput(
            text: String(decoding: data, as: UTF8.self),
            exitCode: process.terminationStatus,
            truncated: truncated
        )
    }
}

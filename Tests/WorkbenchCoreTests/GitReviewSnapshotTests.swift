import Foundation
import XCTest
@testable import WorkbenchCore

final class GitReviewSnapshotTests: XCTestCase {
    func testCapturesExistingStagedUnstagedUntrackedAndIgnoredWorkReadOnly() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try runGit(["init", "-q"], at: root)
        try Data("before\n".utf8).write(to: root.appendingPathComponent("tracked.txt"))
        try Data("ignored.txt\n".utf8).write(to: root.appendingPathComponent(".gitignore"))
        try runGit(["add", "tracked.txt", ".gitignore"], at: root)
        try commit(at: root, message: "fixture")

        try Data("staged change\n".utf8).write(to: root.appendingPathComponent("tracked.txt"))
        try runGit(["add", "tracked.txt"], at: root)
        try Data("unstaged change\n".utf8).write(to: root.appendingPathComponent("tracked.txt"))
        try Data("untracked\n".utf8).write(to: root.appendingPathComponent("new.txt"))
        try Data("ignored\n".utf8).write(to: root.appendingPathComponent("ignored.txt"))
        let indexBefore = try Data(contentsOf: root.appendingPathComponent(".git/index"))

        let snapshot = try GitReviewSnapshot.capture(projectRoot: root)

        XCTAssertEqual(
            URL(fileURLWithPath: snapshot.repositoryRoot ?? "").resolvingSymlinksInPath().standardizedFileURL.path,
            root.resolvingSymlinksInPath().standardizedFileURL.path
        )
        XCTAssertTrue(snapshot.status.contains("tracked.txt"))
        XCTAssertTrue(snapshot.status.contains("new.txt"))
        XCTAssertTrue(snapshot.status.contains("ignored.txt"))
        XCTAssertTrue(snapshot.stagedDiff.contains("staged change"))
        XCTAssertTrue(snapshot.unstagedDiff.contains("unstaged change"))
        XCTAssertFalse(snapshot.statusTruncated)
        XCTAssertFalse(snapshot.stagedDiffTruncated)
        XCTAssertFalse(snapshot.unstagedDiffTruncated)
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent(".git/index")), indexBefore)
        XCTAssertEqual(try String(contentsOf: root.appendingPathComponent("tracked.txt"), encoding: .utf8), "unstaged change\n")
    }

    func testReportsProjectOutsideGitRepository() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let snapshot = try GitReviewSnapshot.capture(projectRoot: root)

        XCTAssertNil(snapshot.repositoryRoot)
        XCTAssertTrue(snapshot.status.contains("Not a Git repository"))
        XCTAssertTrue(snapshot.stagedDiff.isEmpty)
        XCTAssertTrue(snapshot.unstagedDiff.isEmpty)
    }

    func testBoundsLargeDiffOutput() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try runGit(["init", "-q"], at: root)
        try Data("before\n".utf8).write(to: root.appendingPathComponent("large.txt"))
        try runGit(["add", "large.txt"], at: root)
        try commit(at: root, message: "fixture")
        try Data(String(repeating: "x", count: 600_000).utf8).write(to: root.appendingPathComponent("large.txt"))

        let snapshot = try GitReviewSnapshot.capture(projectRoot: root)

        XCTAssertTrue(snapshot.unstagedDiffTruncated)
        XCTAssertLessThanOrEqual(snapshot.unstagedDiff.utf8.count, 512 * 1_024)
    }

    private func commit(at directory: URL, message: String) throws {
        try runGit([
            "-c", "user.name=Test",
            "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=/dev/null",
            "commit", "-m", message
        ], at: directory)
    }

    private func runGit(_ arguments: [String], at directory: URL) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = arguments
        process.currentDirectoryURL = directory
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        try process.run()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
    }
}

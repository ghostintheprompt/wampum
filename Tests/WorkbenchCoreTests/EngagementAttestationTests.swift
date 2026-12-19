import CryptoKit
import XCTest
@testable import WorkbenchCore

final class EngagementAttestationTests: XCTestCase {
    private struct Fixture {
        let root: URL
        let bundle: URL
        let envelope: EngagementAttestation.SignedEnvelope
        let sarif: Data
        let report: FindingReport.Report
    }

    private func makeFixture() throws -> Fixture {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let bundle = root.appendingPathComponent("bundle", isDirectory: true)
        let bundleEvidence = bundle.appendingPathComponent("evidence", isDirectory: true)
        try FileManager.default.createDirectory(at: bundleEvidence, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root.appendingPathComponent("capture.json")) }

        let capture = root.appendingPathComponent("capture.json")
        try Data(#"{"status":200,"owner":"alice"}"#.utf8).write(to: capture)
        let caseID = "ENG-SARIF-01"
        let contractHash = String(repeating: "a", count: 64)
        var ledger = ResearchEvidence.Ledger(caseID: caseID, contractHash: contractHash)
        try ledger.addEvidence(try .pin(id: "ev-1", caseID: caseID, contractHash: contractHash, kind: .hostReceipt, path: capture.path))
        let fact = ResearchEvidence.Fact(
            id: "F-1",
            content: "CWE-639: cross-tenant invoice read returned HTTP 200.",
            meaning: .observation,
            evidenceIDs: ["ev-1"]
        )
        try ledger.propose(fact)
        try ledger.recordOperatorReview(.init(factID: fact.id, contentHash: fact.contentHash, evidenceIDs: fact.evidenceIDs, state: .approved, reviewer: "operator"))
        let annotations = ["F-1": FindingAnnotation(factID: "F-1", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")]
        let report = try FindingReport.generate(ledger: ledger, caseID: caseID, contractHash: contractHash, annotations: annotations)
        let sarif = try SARIFExporter.generate(report: report, contractHash: contractHash, ledger: ledger, annotations: annotations)
        let signed = try EngagementAttestation.sign(
            engagementID: caseID,
            contractSHA256: contractHash,
            report: report,
            ledger: ledger,
            receipts: [],
            sarif: sarif,
            privateKey: Curve25519.Signing.PrivateKey()
        )

        try Data(report.markdown.utf8).write(to: bundle.appendingPathComponent("report.md"))
        try Data(report.html.utf8).write(to: bundle.appendingPathComponent("report.html"))
        try sarif.write(to: bundle.appendingPathComponent("report.sarif.json"))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
        try encoder.encode(signed).write(to: bundle.appendingPathComponent("attestation.sig.json"))
        try FileManager.default.copyItem(at: capture, to: bundleEvidence.appendingPathComponent("ev-1-capture.json"))
        return Fixture(root: root, bundle: bundle, envelope: signed, sarif: sarif, report: report)
    }

    private func runPythonVerifier(_ bundle: URL) throws -> (Int32, String) {
        let script = bundle.appendingPathComponent("verify-bundle.py")
        try Data(EngagementAttestation.portableVerifierScript.utf8).write(to: script)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["python3", script.path, bundle.path]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }

    func testAttestationBindsSARIFAndHTMLDigests() throws {
        let fixture = try makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let verification = try EngagementAttestation.verify(fixture.envelope, bundleDirectory: fixture.bundle)
        XCTAssertTrue(verification.valid)
        XCTAssertEqual(verification.evidenceVerifiedOnDisk, 1)
        XCTAssertEqual(fixture.envelope.payload.reportSARIFSHA256, EngagementAttestation.sha256Hex(fixture.sarif))
        XCTAssertEqual(fixture.envelope.payload.reportHTMLSHA256, EngagementAttestation.sha256Hex(Data(fixture.report.html.utf8)))
    }

    func testBundleVerifierReadsEnvelopeAndVerifiesEvidence() throws {
        let fixture = try makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let report = try AttestationBundleVerifier.verify(bundleDirectory: fixture.bundle)
        XCTAssertTrue(report.valid)
        XCTAssertEqual(report.evidenceVerifiedOnDisk, 1)
        XCTAssertEqual(report.bundlePath, fixture.bundle.path)
        XCTAssertFalse(report.keyFingerprint.isEmpty)
    }

    func testBundleVerifierRejectsMissingEnvelope() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertThrowsError(try AttestationBundleVerifier.verify(bundleDirectory: root))
    }

    func testTamperedSARIFAndHTMLAreRejected() throws {
        let fixture = try makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        var tamperedSARIF = fixture.sarif
        tamperedSARIF[0] ^= 0xFF
        try tamperedSARIF.write(to: fixture.bundle.appendingPathComponent("report.sarif.json"))
        XCTAssertThrowsError(try EngagementAttestation.verify(fixture.envelope, bundleDirectory: fixture.bundle))

        try fixture.sarif.write(to: fixture.bundle.appendingPathComponent("report.sarif.json"))
        try Data("<html>tampered</html>".utf8).write(to: fixture.bundle.appendingPathComponent("report.html"))
        XCTAssertThrowsError(try EngagementAttestation.verify(fixture.envelope, bundleDirectory: fixture.bundle))
    }

    func testMissingSARIFIsRejected() throws {
        let fixture = try makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        try FileManager.default.removeItem(at: fixture.bundle.appendingPathComponent("report.sarif.json"))
        XCTAssertThrowsError(try EngagementAttestation.verify(fixture.envelope, bundleDirectory: fixture.bundle))
    }

    func testPortableVerifierScriptMatchesRepositoryScript() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let script = try String(contentsOf: root.appendingPathComponent("scripts/verify-bundle.py"), encoding: .utf8)
        XCTAssertEqual(EngagementAttestation.portableVerifierScript, script)
        XCTAssertTrue(EngagementAttestation.portableVerifierScript.contains("validate_sarif"))
        XCTAssertTrue(EngagementAttestation.portableVerifierScript.contains("partialFingerprints"))
        XCTAssertTrue(EngagementAttestation.portableVerifierScript.contains("hostReceipts"))
    }

    func testPortablePythonVerifierAcceptsValidBundleAndRejectsTamperedSARIF() throws {
        let fixture = try makeFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }
        let (validStatus, validOutput) = try runPythonVerifier(fixture.bundle)
        XCTAssertEqual(validStatus, 0, validOutput)
        XCTAssertTrue(validOutput.contains("VERIFIED:"))
        XCTAssertTrue(validOutput.contains("SARIF 2.1.0 structurally valid"))

        var tampered = fixture.sarif
        tampered[0] ^= 0xFF
        try tampered.write(to: fixture.bundle.appendingPathComponent("report.sarif.json"))
        let (tamperedStatus, tamperedOutput) = try runPythonVerifier(fixture.bundle)
        XCTAssertNotEqual(tamperedStatus, 0, tamperedOutput)
        XCTAssertTrue(tamperedOutput.contains("report.sarif.json tampered") || tamperedOutput.contains("SARIF"))
    }
}

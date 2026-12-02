import XCTest
@testable import WorkbenchCore

final class FindingReportTests: XCTestCase {
    private func contract() -> ResearchCaseContract {
        .init(id: "bounty-report", objective: "Report the access-control claim", roles: ["operator"],
              allowedActions: ["Review captured evidence"], requiredUnits: ["analysis"], rubricSHA256: String(repeating: "a", count: 64))
    }

    /// A ledger with one approved, host-backed finding plus one unapproved hypothesis.
    private func populatedLedger(root: URL) throws -> (ResearchEvidence.Ledger, String) {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let hash = try contract().digest()
        var ledger = ResearchEvidence.Ledger(caseID: contract().id, contractHash: hash)

        let cap = root.appendingPathComponent("capture.jpg")
        try Data("CAPTURED CROSS-TENANT RESPONSE BYTES".utf8).write(to: cap)
        try ledger.addEvidence(try .pin(id: "cap-1", caseID: contract().id, contractHash: hash, kind: .hostReceipt, path: cap.path))
        let scanner = root.appendingPathComponent("scanner.json")
        try Data("{\"issue\":\"candidate\"}".utf8).write(to: scanner)
        try ledger.addEvidence(try .pin(id: "report-1", caseID: contract().id, contractHash: hash, kind: .sourceReport, path: scanner.path))
        let model = root.appendingPathComponent("proposal.txt")
        try Data("model-suggested claim".utf8).write(to: model)
        try ledger.addEvidence(try .pin(id: "model-1", caseID: contract().id, contractHash: hash, kind: .modelProposal, path: model.path))
        let good = "Observed: the export endpoint returned account 0002's records for the attacker session, captured in the receipt."
        try ledger.propose(.init(id: "finding-good", content: good, meaning: .observation, evidenceIDs: ["cap-1"]))
        try ledger.recordOperatorReview(.init(factID: "finding-good", contentHash: ResearchEvidence.hash(good), evidenceIDs: ["cap-1"], state: .approved, reviewer: "operator"))

        try ledger.propose(.init(id: "hyp-open", content: "Possible IDOR on the invoice endpoint.", meaning: .inference, evidenceIDs: ["report-1"]))
        try ledger.propose(.init(id: "model-open", content: "The model suggests a possible IDOR.", meaning: .inference, evidenceIDs: ["model-1"]))
        return (ledger, hash)
    }

    func testReportContainsOnlyPromotedFindings() throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let (ledger, hash) = try populatedLedger(root: root)

        let report = try FindingReport.generate(ledger: ledger, caseID: contract().id, contractHash: hash, program: "HackerOne: acme")
        XCTAssertEqual(report.findings.count, 1)
        XCTAssertEqual(report.findings.first?.factID, "finding-good")
        XCTAssertEqual(report.findings.first?.receipts.first?.id, "cap-1")
        XCTAssertEqual(report.findings.first?.receipts.first?.kind, .hostReceipt)
        XCTAssertEqual(report.excluded.count, 2)
        XCTAssertEqual(report.excluded.first?.factID, "hyp-open")
        XCTAssertEqual(report.excluded.first?.evidenceKinds, [.sourceReport])
        XCTAssertEqual(report.excluded.last?.factID, "model-open")
        XCTAssertEqual(report.excluded.last?.evidenceKinds, [.modelProposal])
        XCTAssertFalse(report.excluded.first?.blockers.isEmpty ?? true)

        // The markdown reports the finding and its receipt hash, and does not present the excluded claim as a finding.
        XCTAssertTrue(report.markdown.contains("finding-good"))
        XCTAssertTrue(report.markdown.contains(report.findings.first!.receipts.first!.sha256))
        XCTAssertTrue(report.markdown.contains("Program: HackerOne: acme"))
        XCTAssertTrue(report.markdown.contains("Excluded (did not meet the Finding bar)"))
        XCTAssertTrue(report.markdown.contains("sourceReport (imported tool or scanner lead)"))
        XCTAssertTrue(report.markdown.contains("modelProposal (model-generated)"))
        XCTAssertTrue(report.markdown.contains("SHA-256 digests verified on disk at report generation"))
        // Never fabricates severity/impact when unannotated.
        XCTAssertTrue(report.markdown.contains("_operator to assess_"))
    }

    func testTamperedEvidenceDropsFindingFromReport() throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let (ledger, hash) = try populatedLedger(root: root)
        // Tamper the pinned capture after approval — the finding must fall out of the report.
        try Data("DIFFERENT BYTES".utf8).write(to: root.appendingPathComponent("capture.jpg"))

        let report = try FindingReport.generate(ledger: ledger, caseID: contract().id, contractHash: hash)
        XCTAssertTrue(report.findings.isEmpty, "a tampered receipt must demote its claim")
        XCTAssertTrue(report.markdown.contains("No promoted findings"))
        XCTAssertEqual(report.excluded.count, 3)
    }

    func testEmptyLedgerReportsNothing() throws {
        let hash = try contract().digest()
        let ledger = ResearchEvidence.Ledger(caseID: contract().id, contractHash: hash)
        let report = try FindingReport.generate(ledger: ledger, caseID: contract().id, contractHash: hash)
        XCTAssertTrue(report.findings.isEmpty)
        XCTAssertTrue(report.excluded.isEmpty)
        XCTAssertTrue(report.markdown.contains("No promoted findings"))
    }

    func testExcludedUnknownAndUnsupportedClaimsRetainMeaningAndEvidenceKinds() throws {
        let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let hash = try contract().digest()
        var ledger = ResearchEvidence.Ledger(caseID: contract().id, contractHash: hash)
        let noteURL = root.appendingPathComponent("operator-note.txt")
        try Data("Unverified operator note".utf8).write(to: noteURL)
        try ledger.addEvidence(try .pin(id: "note-1", caseID: contract().id, contractHash: hash,
                                        kind: .operatorNote, path: noteURL.path))
        try ledger.propose(.init(id: "unknown-claim", content: "Unknown: status of the behavior.", meaning: .unknown,
                                 evidenceIDs: ["note-1"]))
        try ledger.propose(.init(id: "unsupported-claim", content: "Possible issue without evidence.", meaning: .inference,
                                 evidenceIDs: []))

        let report = try FindingReport.generate(ledger: ledger, caseID: contract().id, contractHash: hash)
        let unknown = try XCTUnwrap(report.excluded.first { $0.factID == "unknown-claim" })
        XCTAssertEqual(unknown.meaning, ResearchEvidence.Meaning.unknown.rawValue)
        XCTAssertEqual(unknown.evidenceKinds, [.operatorNote])
        let unsupported = try XCTUnwrap(report.excluded.first { $0.factID == "unsupported-claim" })
        XCTAssertEqual(unsupported.meaning, ResearchEvidence.Meaning.inference.rawValue)
        XCTAssertTrue(unsupported.evidenceKinds.isEmpty)
        XCTAssertFalse(unsupported.blockers.isEmpty)
        XCTAssertTrue(report.markdown.contains("Claim meaning: unknown"))
        XCTAssertTrue(report.markdown.contains("operatorNote (operator-supplied)"))
        XCTAssertTrue(report.markdown.contains("Evidence types cited: none"))
    }
}

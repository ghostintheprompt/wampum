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
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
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
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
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
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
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
        let secondNoteURL = root.appendingPathComponent("operator-note-2.txt")
        try Data("Second unverified operator note".utf8).write(to: secondNoteURL)
        try ledger.addEvidence(try .pin(id: "note-2", caseID: contract().id, contractHash: hash,
                                        kind: .operatorNote, path: secondNoteURL.path))
        try ledger.propose(.init(id: "unsupported-claim", content: "Possible issue without host evidence.", meaning: .inference,
                                 evidenceIDs: ["note-2"]))

        let report = try FindingReport.generate(ledger: ledger, caseID: contract().id, contractHash: hash)
        let unknown = try XCTUnwrap(report.excluded.first { $0.factID == "unknown-claim" })
        XCTAssertEqual(unknown.meaning, ResearchEvidence.Meaning.unknown.rawValue)
        XCTAssertEqual(unknown.evidenceKinds, [.operatorNote])
        let unsupported = try XCTUnwrap(report.excluded.first { $0.factID == "unsupported-claim" })
        XCTAssertEqual(unsupported.meaning, ResearchEvidence.Meaning.inference.rawValue)
        XCTAssertEqual(unsupported.evidenceKinds, [.operatorNote])
        XCTAssertFalse(unsupported.blockers.isEmpty)
        XCTAssertTrue(report.markdown.contains("Claim meaning: unknown"))
        XCTAssertTrue(report.markdown.contains("operatorNote (operator-supplied)"))
        XCTAssertTrue(report.markdown.contains("Evidence types cited: operatorNote (operator-supplied)"))
    }
}

extension FindingReportTests {
    func testReproductionsAreSanitizedInMarkdownAndHTML() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let (ledger, hash) = try populatedLedger(root: root)
        let reproduction = FindingReport.Reproduction(
            method: "POST",
            url: "https://api.client.test:8443/api/v2/orders/123?token=SUPERSECRET&name=caf%C3%A9",
            headerNames: ["Authorization", "Content-Type"],
            body: #"{"id":1,"password":"hunter2","nested":{"access_token":"tok_live_123"}}"#,
            note: "Replay with the tenant-B session token=NOTE_SECRET"
        )
        let report = try FindingReport.generate(
            ledger: ledger,
            caseID: contract().id,
            contractHash: hash,
            program: "<script>alert(1)</script>",
            annotations: ["finding-good": FindingAnnotation(factID: "finding-good", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")],
            reproductions: ["finding-good": [reproduction]]
        )
        let entry = try XCTUnwrap(report.findings.first)
        let sanitized = try XCTUnwrap(entry.reproductions.first)
        XCTAssertFalse(sanitized.url.contains("SUPERSECRET"))
        XCTAssertTrue(sanitized.url.contains("{redacted}"))
        XCTAssertFalse(sanitized.body?.contains("hunter2") ?? true)
        XCTAssertFalse(sanitized.body?.contains("tok_live_123") ?? true)
        XCTAssertTrue(sanitized.body?.contains("{redacted}") == true)
        XCTAssertTrue(sanitized.curlCommand.contains("Authorization: <redacted>"))
        XCTAssertTrue(sanitized.curlCommand.contains("--path-as-is"))
        XCTAssertFalse(sanitized.note?.contains("NOTE_SECRET") ?? true)
        XCTAssertTrue(sanitized.note?.contains("{redacted}") == true)

        for output in [report.markdown, report.html] {
            XCTAssertFalse(output.contains("SUPERSECRET"))
            XCTAssertFalse(output.contains("hunter2"))
            XCTAssertFalse(output.contains("tok_live_123"))
            XCTAssertFalse(output.contains("NOTE_SECRET"))
            XCTAssertTrue(output.contains("Authorization"))
            XCTAssertTrue(output.contains("Note: Replay with the tenant-B session token={redacted}"))
        }
        XCTAssertTrue(report.markdown.contains("```sh"))
        XCTAssertTrue(report.markdown.contains("curl -sS"))
        XCTAssertTrue(report.html.contains("language-sh"))
        XCTAssertTrue(report.html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
        XCTAssertFalse(report.html.contains("<script>alert(1)</script>"))
    }

    func testExploitChainsRenderInMarkdownHTMLAndSARIF() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let (ledger, hash) = try populatedLedger(root: root)
        let chain = ExploitChainSynthesizer.Chain(
            id: "chain:test",
            kind: .objectAccess,
            title: "Confirmed cross-tenant object-access chain",
            host: "api.client.test",
            priority: .critical,
            score: 99,
            rationale: "A low-severity exposure and a confirmed BOLA signal share the same parameterized endpoint.",
            cwe: "CWE-639",
            steps: [
                .init(id: "step:service", kind: .service, target: "api.client.test:8443", rationale: "Non-standard HTTPS service."),
                .init(id: "step:endpoint", kind: .endpoint, target: "https://api.client.test:8443/api/v2/orders/{redacted}", rationale: "Parameterized order endpoint."),
                .init(id: "step:auth", kind: .authDifferential, target: "https://api.client.test:8443/api/v2/orders/{id}", rationale: "Peer tenant received the owner's object.", signalIDs: ["auth:1"])
            ],
            signalIDs: ["auth:1"],
            receiptSHA256: String(repeating: "a", count: 64)
        )
        let report = try FindingReport.generate(
            ledger: ledger,
            caseID: contract().id,
            contractHash: hash,
            chains: [chain]
        )
        XCTAssertEqual(report.chains.count, 1)
        XCTAssertTrue(report.markdown.contains("Exploit chain proposals (LEADS)"))
        XCTAssertTrue(report.markdown.contains("Confirmed cross-tenant object-access chain"))
        XCTAssertTrue(report.markdown.contains("scope checked: true"))
        XCTAssertTrue(report.html.contains("Exploit chain proposals (LEADS)"))
        XCTAssertTrue(report.html.contains("Confirmed cross-tenant object-access chain"))

        let sarifData = try SARIFExporter.generate(report: report, contractHash: hash, ledger: ledger)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: sarifData) as? [String: Any])
        let run = try XCTUnwrap((object["runs"] as? [[String: Any]])?.first)
        let results = try XCTUnwrap(run["results"] as? [[String: Any]])
        let chainResult = try XCTUnwrap(results.first { $0["ruleId"] as? String == "WAMPUM-EXPLOIT-CHAIN" })
        XCTAssertEqual((chainResult["properties"] as? [String: Any])?["kind"] as? String, "objectAccess")
        let properties = try XCTUnwrap(run["properties"] as? [String: Any])
        XCTAssertEqual((properties["exploitChainsCount"] as? NSNumber)?.intValue, 1)
        XCTAssertEqual((properties["exploitChains"] as? [[String: Any]])?.first?["id"] as? String, "chain:test")
    }

    func testInvalidReproductionFailsClosed() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let (ledger, hash) = try populatedLedger(root: root)
        let badMethod = FindingReport.Reproduction(method: "TRACE", url: "https://api.client.test/")
        XCTAssertThrowsError(try FindingReport.generate(
            ledger: ledger, caseID: contract().id, contractHash: hash,
            reproductions: ["finding-good": [badMethod]]
        ))
        let badURL = FindingReport.Reproduction(url: "https://user:pass@api.client.test/")
        XCTAssertThrowsError(try FindingReport.generate(
            ledger: ledger, caseID: contract().id, contractHash: hash,
            reproductions: ["finding-good": [badURL]]
        ))
        let badHeader = FindingReport.Reproduction(url: "https://api.client.test/", headerNames: ["Bad Header"])
        XCTAssertThrowsError(try FindingReport.generate(
            ledger: ledger, caseID: contract().id, contractHash: hash,
            reproductions: ["finding-good": [badHeader]]
        ))
    }

    func testSARIFEmbedsStrictStructureFingerprintsAndHostReceipts() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: root.path) }
        let (ledger, hash) = try populatedLedger(root: root)
        let annotations = ["finding-good": FindingAnnotation(factID: "finding-good", cwe: "CWE-639", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")]
        let report = try FindingReport.generate(ledger: ledger, caseID: contract().id, contractHash: hash, annotations: annotations)
        let sarifData = try SARIFExporter.generate(report: report, contractHash: hash, ledger: ledger, annotations: annotations)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: sarifData) as? [String: Any])
        XCTAssertEqual(object["version"] as? String, "2.1.0")
        XCTAssertTrue((object["$schema"] as? String)?.contains("sarif-2.1.0") == true)
        let runs = try XCTUnwrap(object["runs"] as? [[String: Any]])
        let run = try XCTUnwrap(runs.first)
        let driver = try XCTUnwrap((run["tool"] as? [String: Any])?["driver"] as? [String: Any])
        XCTAssertEqual(driver["name"] as? String, "Wampum Security Workbench")
        let rules = try XCTUnwrap(driver["rules"] as? [[String: Any]])
        XCTAssertFalse(rules.isEmpty)
        let results = try XCTUnwrap(run["results"] as? [[String: Any]])
        let result = try XCTUnwrap(results.first)
        XCTAssertEqual(result["ruleId"] as? String, "CWE-639")
        XCTAssertEqual(result["ruleIndex"] as? Int, 0)
        XCTAssertEqual(result["level"] as? String, "warning")

        let fingerprints = try XCTUnwrap(result["partialFingerprints"] as? [String: String])
        let entry = try XCTUnwrap(report.findings.first)
        let primary = try XCTUnwrap(entry.receipts.first)
        XCTAssertEqual(fingerprints["contractSha256"], hash)
        XCTAssertEqual(fingerprints["primaryReceiptSha256"], primary.sha256)
        XCTAssertEqual(fingerprints["receiptSha256"], primary.sha256)
        XCTAssertEqual(fingerprints["hostReceiptsSha256"]?.count, 64)

        let properties = try XCTUnwrap(result["properties"] as? [String: Any])
        XCTAssertEqual(properties["cwe"] as? String, "CWE-639")
        XCTAssertFalse((properties["owaspAPI2023"] as? String)?.isEmpty ?? true)
        XCTAssertFalse((properties["owaspWeb2021"] as? String)?.isEmpty ?? true)
        let hostReceipts = try XCTUnwrap(properties["hostReceipts"] as? [[String: Any]])
        XCTAssertEqual(hostReceipts.count, 1)
        XCTAssertEqual(hostReceipts.first?["kind"] as? String, "hostReceipt")
        XCTAssertEqual(hostReceipts.first?["sha256"] as? String, primary.sha256)
        XCTAssertEqual(hostReceipts.first?["file"] as? String, primary.file)
    }
}

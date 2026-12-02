import XCTest
@testable import Wampum
@testable import WorkbenchCore

final class ReconRunAppTests: XCTestCase {
    @MainActor func fixture(scope: [String]) throws -> (URL, WorkbenchModel) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let model = WorkbenchModel(stateDirectory: root.appendingPathComponent("state"))
        let contract = ResearchCaseContract(id: "recon-eng", objective: "Authorized client test", roles: ["operator"],
                                            allowedActions: ["scan"], requiredUnits: ["report"], rubricSHA256: String(repeating: "a", count: 64),
                                            authorizedScope: scope)
        model.session.researchCase = try .init(contract: contract)
        return (root, model)
    }

    @MainActor func testReconOutOfScopeBlocksAndNeverFreezes() throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        // Out-of-scope host must be refused before any plan is frozen for review — even if nmap exists.
        model.prepareReconRun(tool: .nmap, target: "evil.example", extraArgs: ["-sV"])
        XCTAssertFalse(model.showReconConfirmation)
        XCTAssertNil(model.pendingReconPlan)
        XCTAssertNotNil(model.error)
    }

    @MainActor func testReconInScopeFreezesForReview() throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        guard ReconControl.detect(.nmap) != nil else {
            throw XCTSkip("nmap not installed; plan construction needs a real executable.")
        }
        model.prepareReconRun(tool: .nmap, target: "host.client.test", extraArgs: ["-sV", "-Pn"])
        XCTAssertTrue(model.showReconConfirmation)
        XCTAssertNotNil(model.pendingReconPlan)
        XCTAssertEqual(model.pendingReconPlan?.arguments, ["-sV", "-Pn", "host.client.test"])
        XCTAssertEqual(model.pendingReconPlan?.receipt.targets, ["host.client.test"])
        // Reviewing but cancelling runs nothing.
        model.cancelReconRun()
        XCTAssertFalse(model.showReconConfirmation)
        XCTAssertNil(model.pendingReconPlan)
        XCTAssertFalse(model.running)
    }

    @MainActor func testReconApprovalIsInvalidatedWhenCaseScopeChanges() throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        guard ReconControl.detect(.nmap) != nil else {
            throw XCTSkip("nmap not installed; plan construction needs a real executable.")
        }
        model.prepareReconRun(tool: .nmap, target: "host.client.test", extraArgs: ["-sV"])
        XCTAssertTrue(model.showReconConfirmation)

        let changedContract = ResearchCaseContract(id: "recon-eng", objective: "Authorized client test", roles: ["operator"],
                                                   allowedActions: ["scan"], requiredUnits: ["report"],
                                                   rubricSHA256: String(repeating: "a", count: 64), authorizedScope: ["*.other.test"])
        model.session.researchCase = try .init(contract: changedContract)
        model.allowReconRun()

        XCTAssertFalse(model.running)
        XCTAssertNil(model.pendingReconPlan)
        XCTAssertTrue(model.toolStatus.contains("Nothing was run"))
    }

    @MainActor func testNmapImportPinsServicesAsSourceReportLeads() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let xml = """
        <?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host>
            <address addr="10.0.0.5" addrtype="ipv4"/>
            <hostnames><hostname name="host.client.test" type="PTR"/></hostnames>
            <ports>
              <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>
              <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
            </ports>
          </host>
        </nmaprun>
        """
        let file = root.appendingPathComponent("scan.xml")
        try Data(xml.utf8).write(to: file)

        model.importNmapResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline { try await Task.sleep(nanoseconds: 50_000_000) }
        XCTAssertNil(model.error, model.error ?? "")

        let evidence = model.session.researchCase!.ledger.evidence
        let leads = evidence.filter { $0.kind == .sourceReport }
        XCTAssertEqual(leads.count, 2)
        XCTAssertTrue(evidence.allSatisfy { $0.kind == .sourceReport }, "nmap services must import as leads, never hostReceipts")
        XCTAssertEqual(model.rankedReconLeadCount, 2)
        XCTAssertEqual(model.rankedReconLeads.map(\.rank), [1, 2])
        XCTAssertTrue(model.rankedReconLeads.allSatisfy { $0.rankLabel == "OPEN SERVICE" })
        XCTAssertTrue(model.rankedReconLeads.allSatisfy { ranked in leads.contains { $0.id == ranked.id } })
        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "nmap" })
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))

        // A claim citing only an nmap lead cannot promote to a Finding.
        var state = model.session.researchCase!
        let hash = try state.contract.digest()
        let claim = "The SSH service on host.client.test is exploitable."
        try state.ledger.propose(.init(id: "nmap-lead", content: claim, meaning: .reported, evidenceIDs: [leads[0].id]))
        try state.ledger.recordOperatorReview(.init(factID: "nmap-lead", contentHash: ResearchEvidence.hash(claim), evidenceIDs: [leads[0].id], state: .approved, reviewer: "operator"))
        XCTAssertFalse(try FindingVerification.verify(factID: "nmap-lead", ledger: state.ledger, caseID: state.contract.id, contractHash: hash).isFinding,
                       "a scanner lead alone must not satisfy the finding gate")
    }

    @MainActor func testFfufImportDisplaysStrongLeadsBeforeCatchAlls() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let results = (0..<5).map { index in
            #"{"url":"https://host.client.test/\#(index)","status":200,"length":1000,"input":{"FUZZ":"\#(index)"}}"#
        }
        let json = #"{"results":[\#(results.joined(separator: ",")),{"url":"https://user:secret@host.client.test/admin?token=hidden","status":403,"length":80,"input":{"FUZZ":"admin"}}]}"#
        let file = root.appendingPathComponent("ffuf.json")
        try Data(json.utf8).write(to: file)

        model.importFfufResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")
        XCTAssertEqual(model.rankedReconLeadCount, 6)
        XCTAssertEqual(model.rankedReconLeads.first?.rankLabel, "STRONG")
        XCTAssertEqual(model.rankedReconLeads.last?.rankLabel, "WEAK")
        XCTAssertEqual(model.session.researchCase?.ledger.evidence.count, 6)
        XCTAssertTrue(model.session.researchCase?.ledger.evidence.allSatisfy { $0.kind == .sourceReport } == true)
        let receipt = model.toolReceipts.first { $0.tool == "ffuf" }
        XCTAssertEqual(receipt?.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertFalse(receipt?.detail.contains("secret") ?? true)
        XCTAssertFalse(receipt?.detail.contains("token=hidden") ?? true)
    }

    @MainActor func testSemgrepImportReceiptHashesOriginalReportBytes() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let report = #"{"results":[{"check_id":"python.lang.security.audit.dangerous-exec","path":"app/run.py","start":{"line":42},"extra":{"message":"Detected exec() with user input","severity":"ERROR"}}],"errors":[]}"#
        let file = root.appendingPathComponent("semgrep.json")
        try Data(report.utf8).write(to: file)

        model.importSemgrepResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")

        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "semgrep" })
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertEqual(receipt.operatorDecision, .reportImported)
    }

    @MainActor func testHTTPXImportPinsOnlyScopedMetadataAsSourceReportLeads() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let jsonl = #"{"url":"https://user:secret@api.client.test/private/path?token=hidden","status_code":200,"content_length":42,"response":"sensitive response"}"#
        let file = root.appendingPathComponent("httpx.jsonl")
        try Data((jsonl + "\n").utf8).write(to: file)

        model.importHTTPXResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")

        let evidence = try XCTUnwrap(model.session.researchCase?.ledger.evidence.first)
        XCTAssertEqual(evidence.kind, .sourceReport)
        let storedManifest = try String(contentsOfFile: evidence.path, encoding: .utf8)
        XCTAssertTrue(storedManifest.contains("api.client.test"))
        XCTAssertFalse(storedManifest.contains("secret"))
        XCTAssertFalse(storedManifest.contains("token"))
        XCTAssertFalse(storedManifest.contains("/private/path"))
        XCTAssertFalse(storedManifest.contains("sensitive response"))
        XCTAssertEqual(model.rankedReconLeadCount, 1)
        XCTAssertEqual(model.rankedReconLeads.first?.tool, "httpx")
        XCTAssertEqual(model.rankedReconLeads.first?.rankLabel, "HTTP RESPONDER")
        XCTAssertEqual(model.rankedReconLeads.first?.summary, "api.client.test:443 · https · HTTP 200 · 42 bytes")
        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "httpx" })
        XCTAssertEqual(receipt.operatorDecision, .reportImported)
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertFalse(receipt.detail.contains("secret"))
        XCTAssertFalse(receipt.detail.contains("token"))
    }

    @MainActor func testHTTPXImportRejectsOutOfScopeOutputWithoutPinningEvidence() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("httpx.jsonl")
        try Data(#"{"url":"https://outside.example","status_code":200}"#.utf8).write(to: file)

        model.importHTTPXResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while model.error == nil && Date() < deadline { try await Task.sleep(nanoseconds: 50_000_000) }

        XCTAssertTrue(model.error?.contains("outside the case's authorized scope") == true)
        XCTAssertTrue(model.session.researchCase?.ledger.evidence.isEmpty == true)
        XCTAssertTrue(model.toolReceipts.allSatisfy { $0.tool != "httpx" })
    }

    @MainActor func testNucleiImportPinsSanitizedMetadataAsUnverifiedLead() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let jsonl = #"{"template-id":"CVE-2025-example","matched-at":"https://user:secret@api.client.test/private/path?token=hidden","info":{"name":"Example check","severity":"HIGH"},"request":"Authorization: Bearer secret","response":"private response"}"#
        let file = root.appendingPathComponent("nuclei.jsonl")
        try Data((jsonl + "\n").utf8).write(to: file)

        model.importNucleiResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")

        let evidence = try XCTUnwrap(model.session.researchCase?.ledger.evidence.first)
        XCTAssertEqual(evidence.kind, .sourceReport)
        let storedManifest = try String(contentsOfFile: evidence.path, encoding: .utf8)
        XCTAssertTrue(storedManifest.contains("api.client.test"))
        XCTAssertTrue(storedManifest.contains("CVE-2025-example"))
        XCTAssertFalse(storedManifest.contains("secret"))
        XCTAssertFalse(storedManifest.contains("token"))
        XCTAssertFalse(storedManifest.contains("/private/path"))
        XCTAssertFalse(storedManifest.contains("Authorization"))
        XCTAssertFalse(storedManifest.contains("private response"))
        XCTAssertEqual(model.rankedReconLeadCount, 1)
        XCTAssertEqual(model.rankedReconLeads.first?.tool, "nuclei")
        XCTAssertEqual(model.rankedReconLeads.first?.rankLabel, "NUCLEI HIGH")
        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "nuclei" })
        XCTAssertEqual(receipt.operatorDecision, .reportImported)
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertTrue(receipt.detail.contains("unverified"))
        XCTAssertFalse(receipt.detail.contains("secret"))
    }

    @MainActor func testKatanaImportPinsSanitizedEndpointAsReviewOnlyLead() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let jsonl = #"{"request":{"endpoint":"https://api.client.test/api/users/123?token=hidden","method":"GET"},"response":{"status_code":200,"body":"private response"}}"#
        let file = root.appendingPathComponent("katana.jsonl")
        try Data((jsonl + "\n").utf8).write(to: file)

        model.importKatanaResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")

        let evidence = try XCTUnwrap(model.session.researchCase?.ledger.evidence.first)
        XCTAssertEqual(evidence.kind, .sourceReport)
        let storedManifest = try String(contentsOfFile: evidence.path, encoding: .utf8)
        XCTAssertTrue(storedManifest.contains("api.client.test"))
        XCTAssertTrue(storedManifest.contains("/api/users/{redacted}"))
        XCTAssertFalse(storedManifest.contains("token"))
        XCTAssertFalse(storedManifest.contains("private response"))
        XCTAssertEqual(model.rankedReconLeadCount, 1)
        XCTAssertEqual(model.rankedReconLeads.first?.tool, "katana")
        XCTAssertEqual(model.rankedReconLeads.first?.rankLabel, "KATANA REVIEW")
        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "katana" })
        XCTAssertEqual(receipt.operatorDecision, .reportImported)
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertTrue(receipt.detail.contains("review-only"))
        XCTAssertTrue(receipt.detail.contains("not a finding"))
        XCTAssertFalse(receipt.detail.contains("hidden"))
    }

    @MainActor func testDalfoxImportPinsOnlyAllowlistedReviewMetadata() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let report = #"{"meta":{"targets":["https://api.client.test"]},"findings":[{"data":"https://api.client.test/search/123?payload=hidden","type":"V","cwe":"CWE-79","severity":"high","confidence":"high","inject_type":"HTML","payload":"payload-secret","evidence":"evidence-secret","request":"request-secret","response":"response-secret"}]}"#
        let file = root.appendingPathComponent("dalfox.json")
        try Data(report.utf8).write(to: file)

        model.importDalfoxResults(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")

        let evidence = try XCTUnwrap(model.session.researchCase?.ledger.evidence.first)
        XCTAssertEqual(evidence.kind, .sourceReport)
        let storedManifest = try String(contentsOfFile: evidence.path, encoding: .utf8)
        XCTAssertTrue(storedManifest.contains("api.client.test"))
        XCTAssertTrue(storedManifest.contains("CWE-79"))
        XCTAssertFalse(storedManifest.contains("payload"))
        XCTAssertFalse(storedManifest.contains("evidence"))
        XCTAssertFalse(storedManifest.contains("request"))
        XCTAssertFalse(storedManifest.contains("response"))
        XCTAssertFalse(storedManifest.contains("hidden"))
        XCTAssertEqual(model.rankedReconLeadCount, 1)
        XCTAssertEqual(model.rankedReconLeads.first?.tool, "dalfox")
        XCTAssertEqual(model.rankedReconLeads.first?.rankLabel, "DALFOX REVIEW")
        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "dalfox" })
        XCTAssertEqual(receipt.operatorDecision, .reportImported)
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertTrue(receipt.detail.contains("not a finding"))
        XCTAssertFalse(receipt.detail.contains("payload-secret"))
    }

    @MainActor func testGauImportPinsDeduplicatedSanitizedUrlsAsReviewOnlyLeads() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let urls = [
            "https://user:secret@api.client.test/users/123?token=hidden",
            "https://api.client.test/users/456?token=other"
        ].joined(separator: "\n")
        let file = root.appendingPathComponent("gau.txt")
        try Data(urls.utf8).write(to: file)

        model.importGauURLs(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while !model.toolStatus.contains("Imported") && model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(model.error, model.error ?? "")

        let evidence = try XCTUnwrap(model.session.researchCase?.ledger.evidence.first)
        XCTAssertEqual(evidence.kind, .sourceReport)
        let storedManifest = try String(contentsOfFile: evidence.path, encoding: .utf8)
        XCTAssertTrue(storedManifest.contains("api.client.test"))
        XCTAssertTrue(storedManifest.contains("/users/{redacted}"))
        XCTAssertFalse(storedManifest.contains("secret"))
        XCTAssertFalse(storedManifest.contains("token"))
        XCTAssertFalse(storedManifest.contains("123"))
        XCTAssertFalse(storedManifest.contains("456"))
        XCTAssertEqual(model.rankedReconLeadCount, 1)
        XCTAssertEqual(model.rankedReconLeads.first?.tool, "gau")
        XCTAssertEqual(model.rankedReconLeads.first?.rankLabel, "GAU REVIEW")
        let receipt = try XCTUnwrap(model.toolReceipts.first { $0.tool == "gau" })
        XCTAssertEqual(receipt.operatorDecision, .reportImported)
        XCTAssertEqual(receipt.sourceReportSHA256, ToolReceipt.hash(try Data(contentsOf: file)))
        XCTAssertTrue(receipt.detail.contains("no archive service or target was contacted"))
        XCTAssertFalse(receipt.detail.contains("hidden"))
    }

    @MainActor func testGauImportRejectsOutOfScopeUrlsWithoutPinningEvidence() async throws {
        let (root, model) = try fixture(scope: ["*.client.test"]); defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("gau.txt")
        try Data("https://outside.example/private".utf8).write(to: file)

        model.importGauURLs(resultsPath: file.path)
        let deadline = Date().addingTimeInterval(20)
        while model.error == nil && Date() < deadline {
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        XCTAssertTrue(model.error?.contains("outside the case's authorized scope") == true)
        XCTAssertTrue(model.session.researchCase?.ledger.evidence.isEmpty == true)
        XCTAssertTrue(model.toolReceipts.allSatisfy { $0.tool != "gau" })
    }
}

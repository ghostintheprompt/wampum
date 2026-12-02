import XCTest
@testable import WorkbenchCore

final class ToolReceiptTests: XCTestCase {
    func testExecutionMetadataRoundTrips() throws {
        var receipt = ToolReceipt(
            tool: "nmap",
            action: "scan",
            targets: ["127.0.0.1"],
            argument: "/usr/bin/nmap -sV 127.0.0.1",
            outcome: .failed,
            detail: "Nonzero exit.",
            operatorDecision: .exactActionApproved,
            toolVersion: "7.98"
        )
        receipt.exitCode = 2
        receipt.engagement = "case-a"
        receipt.caseContractSHA256 = String(repeating: "a", count: 64)
        receipt.sourceReportSHA256 = ToolReceipt.hash("original report")

        let restored = try JSONDecoder().decode(ToolReceipt.self, from: JSONEncoder().encode(receipt))
        XCTAssertEqual(restored.argumentSHA256, receipt.argumentSHA256)
        XCTAssertEqual(restored.operatorDecision, .exactActionApproved)
        XCTAssertEqual(restored.toolVersion, "7.98")
        XCTAssertEqual(restored.exitCode, 2)
        XCTAssertEqual(restored.outcome, .failed)
        XCTAssertEqual(restored.engagement, "case-a")
        XCTAssertEqual(restored.caseContractSHA256, String(repeating: "a", count: 64))
        XCTAssertEqual(restored.sourceReportSHA256, ToolReceipt.hash("original report"))
    }

    func testLegacyReceiptDecodesWithoutNewMetadata() throws {
        let receipt = ToolReceipt(tool: "fixture", action: "inspect", targets: [], argument: "local")
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(receipt)) as? [String: Any])
        object.removeValue(forKey: "operatorDecision")
        object.removeValue(forKey: "toolVersion")
        object.removeValue(forKey: "exitCode")
        object.removeValue(forKey: "caseContractSHA256")
        object.removeValue(forKey: "sourceReportSHA256")

        let restored = try JSONDecoder().decode(ToolReceipt.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(restored.operatorDecision)
        XCTAssertNil(restored.toolVersion)
        XCTAssertNil(restored.exitCode)
        XCTAssertNil(restored.caseContractSHA256)
        XCTAssertNil(restored.sourceReportSHA256)
    }

    func testEvidenceManifestHashIsOrderIndependentAndChangesWithPinnedContent() throws {
        let first = ResearchEvidence.Evidence(id: "a", caseID: "case-a", contractHash: "contract",
            kind: .hostReceipt, path: "/tmp/a", sha256: "hash-a", bytes: 3)
        let second = ResearchEvidence.Evidence(id: "b", caseID: "case-a", contractHash: "contract",
            kind: .hostReceipt, path: "/tmp/b", sha256: "hash-b", bytes: 4)
        let changed = ResearchEvidence.Evidence(id: "b", caseID: "case-a", contractHash: "contract",
            kind: .hostReceipt, path: "/tmp/b", sha256: "different", bytes: 4)

        XCTAssertEqual(try ToolReceipt.evidenceManifestSHA256([first, second]),
                       try ToolReceipt.evidenceManifestSHA256([second, first]))
        XCTAssertNotEqual(try ToolReceipt.evidenceManifestSHA256([first, second]),
                          try ToolReceipt.evidenceManifestSHA256([first, changed]))
    }
}

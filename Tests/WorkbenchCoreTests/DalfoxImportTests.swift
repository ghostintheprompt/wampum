import XCTest
@testable import WorkbenchCore

final class DalfoxImportTests: XCTestCase {
    private let scope = AuthorizedScope(["*.client.test"])

    func testImportsJsonWithReviewOnlyLabelsAndDiscardsPocAndEvidence() throws {
        let report = #"""
        {
          "meta": {
            "targets": ["https://api.client.test"],
            "target_summary": [{"target": "https://api.client.test"}]
          },
          "findings": [{
            "data": "https://api.client.test/search/123?payload=query-secret",
            "type": "V",
            "cwe": "CWE-79",
            "severity": "high",
            "confidence": "high",
            "inject_type": "HTML",
            "payload": "payload-secret",
            "evidence": "evidence-secret",
            "request": "request-secret",
            "response": "response-secret"
          }]
        }
        """#
        let results = try DalfoxImport.results(from: Data(report.utf8), scope: scope)

        XCTAssertEqual(results, [
            DalfoxResult(
                host: "api.client.test",
                scheme: "https",
                port: 443,
                pathShape: "/search/{redacted}",
                findingType: "V",
                cwe: "CWE-79",
                reportedSeverity: "high",
                confidence: "high",
                injectType: "HTML"
            )
        ])
        let storedMetadata = String(decoding: try JSONEncoder().encode(results[0]), as: UTF8.self)
        XCTAssertFalse(storedMetadata.contains("payload"))
        XCTAssertFalse(storedMetadata.contains("evidence"))
        XCTAssertFalse(storedMetadata.contains("request"))
        XCTAssertFalse(storedMetadata.contains("response"))
        XCTAssertFalse(storedMetadata.contains("query-secret"))
    }

    func testImportsJsonlAndUsesOneScopedTargetWhenFindingHasNoPocUrl() throws {
        let report = [
            #"{"meta":{"targets":["https://api.client.test"]}}"#,
            #"{"type":"R","severity":"medium","data":"","payload":"secret"}"#
        ].joined(separator: "\n")

        let results = try DalfoxImport.results(from: Data(report.utf8), scope: scope)

        XCTAssertEqual(results.count, 1)
        XCTAssertEqual(results[0].host, "api.client.test")
        XCTAssertEqual(results[0].findingType, "R")
        XCTAssertEqual(results[0].reportedSeverity, "medium")
        XCTAssertEqual(results[0].displayTarget, "https://api.client.test/")
    }

    func testRejectsOutOfScopeTargetsMalformedReportsAndOversizedInputs() throws {
        let outOfScope = #"{"meta":{"targets":["https://outside.example"]},"findings":[]}"#
        XCTAssertThrowsError(try DalfoxImport.results(from: Data(outOfScope.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"))
        }

        XCTAssertThrowsError(
            try DalfoxImport.results(from: Data(#"{"meta":{},"findings":{}}"#.utf8), scope: scope)
        )
        XCTAssertThrowsError(try DalfoxImport.results(from: Data("{bad json}".utf8), scope: scope))
        XCTAssertThrowsError(
            try DalfoxImport.results(from: Data(repeating: 0x78, count: DalfoxImport.maxInputBytes + 1), scope: scope)
        )
        let tooManyFindings = try JSONSerialization.data(withJSONObject: [
            "meta": ["targets": ["https://api.client.test"]],
            "findings": Array(repeating: [String: String](), count: DalfoxImport.maxResults + 1)
        ])
        XCTAssertThrowsError(try DalfoxImport.results(from: tooManyFindings, scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds \(DalfoxImport.maxResults) findings"))
        }
    }
}

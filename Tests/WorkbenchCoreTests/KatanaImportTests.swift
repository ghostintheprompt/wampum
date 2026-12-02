import XCTest
@testable import WorkbenchCore

final class KatanaImportTests: XCTestCase {
    private let scope = AuthorizedScope(["*.client.test"])

    func testImportsScopedEndpointShapeAndDiscardsSecretsAndExchanges() throws {
        let line = #"{"request":{"endpoint":"https://user:secret@api.client.test/api/token/secret-value?token=query-secret","method":"post","headers":{"Authorization":"secret"},"body":"private"},"response":{"status_code":200,"body":"response-secret","headers":{"Set-Cookie":"secret"}}}"#
        let results = try KatanaImport.results(from: Data((line + "\n").utf8), scope: scope)

        XCTAssertEqual(results, [
            KatanaResult(
                host: "api.client.test",
                scheme: "https",
                port: 443,
                pathShape: "/api/token/{redacted}",
                method: "POST",
                statusCode: 200
            )
        ])
        let storedMetadata = String(decoding: try JSONEncoder().encode(results[0]), as: UTF8.self)
        XCTAssertFalse(storedMetadata.contains("secret-value"))
        XCTAssertFalse(storedMetadata.contains("query-secret"))
        XCTAssertFalse(storedMetadata.contains("Authorization"))
        XCTAssertFalse(storedMetadata.contains("private"))
        XCTAssertFalse(storedMetadata.contains("response-secret"))
    }

    func testRejectsOutOfScopeAndMalformedRecordsInsteadOfPartiallyImporting() {
        let outOfScope = #"{"request":{"endpoint":"https://outside.example/","method":"GET"}}"#
        XCTAssertThrowsError(try KatanaImport.results(from: Data(outOfScope.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"))
        }

        let malformed = #"{"request":{"endpoint":"https://api.client.test/"},"response":"not-an-object"}"#
        XCTAssertThrowsError(try KatanaImport.results(from: Data(malformed.utf8), scope: scope))
    }

    func testRejectsMalformedJsonAndOversizedInputOrRecordCount() {
        XCTAssertThrowsError(try KatanaImport.results(from: Data("{bad json}".utf8), scope: scope))
        XCTAssertThrowsError(
            try KatanaImport.results(from: Data(repeating: 0x78, count: KatanaImport.maxInputBytes + 1), scope: scope)
        )

        let line = #"{"request":{"endpoint":"https://api.client.test/"}}"#
        let oversized = String(repeating: line + "\n", count: KatanaImport.maxResults + 1)
        XCTAssertThrowsError(try KatanaImport.results(from: Data(oversized.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds \(KatanaImport.maxResults) records"))
        }
    }

    func testRedactsOverlongPathsToKeepStoredMetadataBounded() throws {
        let endpoint = "https://api.client.test/" + String(repeating: "segment/", count: 600)
        let line = try JSONSerialization.data(withJSONObject: [
            "request": ["endpoint": endpoint, "method": "GET"]
        ])
        let result = try XCTUnwrap(KatanaImport.results(from: line, scope: scope).first)

        XCTAssertEqual(result.pathShape, "/{redacted}")
        XCTAssertLessThanOrEqual(result.pathShape.utf8.count, 16)
    }
}

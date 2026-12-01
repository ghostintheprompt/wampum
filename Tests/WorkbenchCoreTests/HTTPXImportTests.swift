import XCTest
@testable import WorkbenchCore

final class HTTPXImportTests: XCTestCase {
    private let scope = AuthorizedScope(["*.client.test"])

    func testImportsOnlyScopedMetadataAndDropsSensitiveURLAndResponseFields() throws {
        let line = #"{"url":"https://user:secret@api.client.test:8443/private/path?token=hidden","input":"api.client.test","status_code":200,"content_length":42,"response":"sensitive response"}"#
        let results = try HTTPXImport.results(from: Data((line + "\n").utf8), scope: scope)

        XCTAssertEqual(results, [
            HTTPXResult(host: "api.client.test", scheme: "https", port: 8443, statusCode: 200, contentLength: 42)
        ])
        let storedMetadata = String(decoding: try JSONEncoder().encode(results[0]), as: UTF8.self)
        XCTAssertFalse(storedMetadata.contains("secret"))
        XCTAssertFalse(storedMetadata.contains("token"))
        XCTAssertFalse(storedMetadata.contains("private"))
        XCTAssertFalse(storedMetadata.contains("sensitive response"))
    }

    func testRejectsAnyOutOfScopeHostInsteadOfPartiallyImporting() {
        let lines = [
            #"{"url":"https://api.client.test","status_code":200}"#,
            #"{"url":"https://other.example","status_code":200}"#
        ].joined(separator: "\n")

        XCTAssertThrowsError(try HTTPXImport.results(from: Data(lines.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"))
        }
    }

    func testRejectsMalformedJsonAndOversizedRecordSets() {
        XCTAssertThrowsError(try HTTPXImport.results(from: Data("{bad json}".utf8), scope: scope))

        let line = #"{"url":"https://api.client.test"}"#
        let oversized = String(repeating: line + "\n", count: HTTPXImport.maxResults + 1)
        XCTAssertThrowsError(try HTTPXImport.results(from: Data(oversized.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds \(HTTPXImport.maxResults) records"))
        }
    }
}

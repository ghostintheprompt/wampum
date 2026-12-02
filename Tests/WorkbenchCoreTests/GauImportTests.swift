import XCTest
@testable import WorkbenchCore

final class GauImportTests: XCTestCase {
    private let scope = AuthorizedScope(["*.client.test"])

    func testRemovesQueriesRedactsPathsAndDeduplicatesArchivedUrls() throws {
        let urls = [
            "https://user:secret@api.client.test/users/123?token=query-secret",
            "https://api.client.test/users/456?token=other-secret",
            "https://api.client.test/users/123?different=query-value",
            "https://api.client.test/v1/token/secret-value"
        ].joined(separator: "\n")

        let results = try GauImport.results(from: Data(urls.utf8), scope: scope)

        XCTAssertEqual(results, [
            GauResult(host: "api.client.test", scheme: "https", port: 443, pathShape: "/users/{redacted}"),
            GauResult(host: "api.client.test", scheme: "https", port: 443, pathShape: "/v1/token/{redacted}")
        ])
        let storedMetadata = String(decoding: try JSONEncoder().encode(results), as: UTF8.self)
        XCTAssertFalse(storedMetadata.contains("secret"))
        XCTAssertFalse(storedMetadata.contains("query"))
        XCTAssertFalse(storedMetadata.contains("123"))
        XCTAssertFalse(storedMetadata.contains("456"))
    }

    func testRejectsOutOfScopeAndMalformedUrlsInsteadOfPartiallyImporting() {
        let urls = [
            "https://api.client.test/safe",
            "https://outside.example/path"
        ].joined(separator: "\n")
        XCTAssertThrowsError(try GauImport.results(from: Data(urls.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"))
        }

        XCTAssertThrowsError(try GauImport.results(from: Data("not-a-url".utf8), scope: scope))
        XCTAssertThrowsError(try GauImport.results(from: Data("ftp://api.client.test/path".utf8), scope: scope))
    }

    func testRejectsInvalidEncodingOversizedInputAndRecordCount() {
        XCTAssertThrowsError(try GauImport.results(from: Data([0xff]), scope: scope))
        XCTAssertThrowsError(
            try GauImport.results(from: Data(repeating: 0x78, count: GauImport.maxInputBytes + 1), scope: scope)
        )

        let record = "https://api.client.test/same/123\n"
        XCTAssertThrowsError(
            try GauImport.results(from: Data(String(repeating: record, count: GauImport.maxResults + 1).utf8), scope: scope)
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds \(GauImport.maxResults) records"))
        }
    }
}

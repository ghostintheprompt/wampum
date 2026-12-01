import XCTest
@testable import WorkbenchCore

final class NucleiImportTests: XCTestCase {
    private let scope = AuthorizedScope(["*.client.test"])

    func testImportsScopedLeadMetadataAndDiscardsMatchedURLAndRawExchanges() throws {
        let line = #"{"template-id":"CVE-2025-example","matched-at":"https://user:secret@api.client.test/private/path?token=hidden","info":{"name":"Example check","severity":"HIGH"},"request":"Authorization: Bearer secret","response":"private response","extracted-results":["secret-value"]}"#
        let results = try NucleiImport.results(from: Data((line + "\n").utf8), scope: scope)

        XCTAssertEqual(results, [
            NucleiResult(host: "api.client.test", templateID: "CVE-2025-example", name: "Example check", severity: .high)
        ])
        let storedMetadata = String(decoding: try JSONEncoder().encode(results[0]), as: UTF8.self)
        XCTAssertFalse(storedMetadata.contains("secret"))
        XCTAssertFalse(storedMetadata.contains("token"))
        XCTAssertFalse(storedMetadata.contains("private"))
        XCTAssertFalse(storedMetadata.contains("Authorization"))
        XCTAssertFalse(storedMetadata.contains("private response"))
    }

    func testRejectsOutOfScopeHostInsteadOfPartiallyImporting() {
        let lines = [
            #"{"template-id":"one","host":"api.client.test"}"#,
            #"{"template-id":"two","host":"outside.example"}"#
        ].joined(separator: "\n")

        XCTAssertThrowsError(try NucleiImport.results(from: Data(lines.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"))
        }
    }

    func testRejectsMalformedJsonAndOversizedRecordSets() {
        XCTAssertThrowsError(try NucleiImport.results(from: Data("{bad json}".utf8), scope: scope))

        let line = #"{"template-id":"x","host":"api.client.test"}"#
        let oversized = String(repeating: line + "\n", count: NucleiImport.maxResults + 1)
        XCTAssertThrowsError(try NucleiImport.results(from: Data(oversized.utf8), scope: scope)) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds \(NucleiImport.maxResults) records"))
        }
    }
}

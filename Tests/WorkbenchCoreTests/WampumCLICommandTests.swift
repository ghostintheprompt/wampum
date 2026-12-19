import XCTest
@testable import WorkbenchCore

final class WampumCLICommandTests: XCTestCase {
    func testParsesCorrelateAndIngestFlowsCommands() throws {
        XCTAssertEqual(
            try WampumCLICommand.parse(["correlate", "--sources", "sources.json", "--scope", "scope.json", "--output", "out.json"]),
            .correlate(sources: "sources.json", scope: "scope.json", output: "out.json")
        )
        XCTAssertEqual(
            try WampumCLICommand.parse(["ingest-flows", "--format", "HAR", "--file", "flows.har", "--scope", "scope.json"]),
            .ingestFlows(format: .har, input: "flows.har", scope: "scope.json", output: nil)
        )
    }

    func testParsesGraphQLAuditAndOOBCommands() throws {
        XCTAssertEqual(
            try WampumCLICommand.parse([
                "graphql-audit", "--endpoint", "https://api.client.test/graphql",
                "--introspection", "introspection.json", "--traffic", "traffic.jsonl",
                "--production", "--scope", "scope.json", "--object-ids", "1,2,3",
                "--max-operations", "12"
            ]),
            .graphQLAudit(
                endpoint: "https://api.client.test/graphql",
                introspection: "introspection.json",
                traffic: "traffic.jsonl",
                production: true,
                scope: "scope.json",
                objectIDs: ["1", "2", "3"],
                maxOperations: 12,
                output: nil
            )
        )
        XCTAssertEqual(
            try WampumCLICommand.parse([
                "oob-correlate", "--interactions", "interactsh.jsonl", "--probes", "probes.json",
                "--scope", "scope.json", "--window-start", "2026-12-18T00:00:00Z",
                "--window-end", "2026-12-19T00:00:00Z"
            ]),
            .oobCorrelate(
                interactions: "interactsh.jsonl",
                probes: "probes.json",
                scope: "scope.json",
                windowStart: "2026-12-18T00:00:00Z",
                windowEnd: "2026-12-19T00:00:00Z",
                output: nil
            )
        )
    }

    func testParsesAuthMatrixAndChainCommands() throws {
        XCTAssertEqual(
            try WampumCLICommand.parse(["auth-matrix", "--sources", "sources.json", "--scope", "scope.json", "--max-cells", "64"]),
            .authMatrix(sources: "sources.json", scope: "scope.json", objectIDs: [], maxCells: 64, output: nil)
        )
        XCTAssertEqual(
            try WampumCLICommand.parse(["synthesize-chains", "--sources", "sources.json", "--signals", "signals.json", "--scope", "scope.json", "--max-chains", "5"]),
            .synthesizeChains(sources: "sources.json", signals: "signals.json", scope: "scope.json", maxChains: 5, output: nil)
        )
    }

    func testParsesBundleAndSARIFVerificationWithPositionalPaths() throws {
        XCTAssertEqual(
            try WampumCLICommand.parse(["verify-bundle", "/tmp/wampum-bundle"]),
            .verifyBundle(bundle: "/tmp/wampum-bundle", output: nil)
        )
        XCTAssertEqual(
            try WampumCLICommand.parse(["verify-sarif", "--file", "report.sarif.json"]),
            .verifySARIF(file: "report.sarif.json", output: nil)
        )
    }

    func testRejectsUnknownCommandsOptionsAndMissingRequiredValues() {
        XCTAssertThrowsError(try WampumCLICommand.parse(["nope"]))
        XCTAssertThrowsError(try WampumCLICommand.parse(["correlate", "--sources", "s.json", "--scope", "scope.json", "--bogus", "x"]))
        XCTAssertThrowsError(try WampumCLICommand.parse(["correlate", "--sources", "s.json"]))
        XCTAssertThrowsError(try WampumCLICommand.parse(["ingest-flows", "--format", "curl", "--input", "x", "--scope", "scope.json"]))
    }

    func testHelpAndSARIFVerifier() throws {
        XCTAssertEqual(try WampumCLICommand.parse([]), .help)
        XCTAssertEqual(try WampumCLICommand.parse(["help"]), .help)
        XCTAssertEqual(try WampumCLICommand.parse(["-h"]), .help)

        let valid = Data(#"""
        {"$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"Wampum"}},"results":[{"ruleId":"CWE-639","message":{"text":"verified"}}]}]}
        """#.utf8)
        let report = try SARIFVerifier.verify(valid)
        XCTAssertTrue(report.valid)
        XCTAssertEqual(report.runCount, 1)
        XCTAssertEqual(report.resultCount, 1)
        XCTAssertEqual(report.driverNames, ["Wampum"])

        let wrongVersion = Data(#"{"$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-schema-2.1.0.json","version":"2.0.0","runs":[]}"#.utf8)
        XCTAssertThrowsError(try SARIFVerifier.verify(wrongVersion))
        let missingMessage = Data(#"{"$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-schema-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"Wampum"}},"results":[{"ruleId":"CWE-1"}]}]}"#.utf8)
        XCTAssertThrowsError(try SARIFVerifier.verify(missingMessage))
    }
}

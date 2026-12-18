import Foundation
import XCTest
@testable import WorkbenchCore

final class ScanIngestTests: XCTestCase {
    func testIngestsFiveToolFixtureIntoNormalizedCorpusWithoutSecretValues() throws {
        let corpus = try ScanCorrelationFixtures.corpus()

        XCTAssertEqual(corpus.hosts, ["api.client.test", "app.client.test"])

        let service = try XCTUnwrap(corpus.services.first {
            $0.host == "api.client.test" && $0.port == 8443
        })
        XCTAssertEqual(service.proto, "tcp")
        XCTAssertEqual(service.state, "open")
        XCTAssertEqual(service.service, "https")
        XCTAssertEqual(service.product, "nginx 1.25")
        XCTAssertEqual(service.sources, [.nmap])

        let endpoint = try XCTUnwrap(corpus.endpoints.first {
            $0.host == "api.client.test" && $0.port == 8443 &&
                $0.pathShape == "/api/v2/orders/{redacted}"
        })
        XCTAssertEqual(endpoint.scheme, "https")
        XCTAssertEqual(endpoint.sources, [.httpx, .katana, .nuclei])
        XCTAssertEqual(endpoint.methods, ["POST"])
        XCTAssertEqual(endpoint.statusCodes, [200])
        XCTAssertTrue(endpoint.isPathParameterized)

        let parameterNames = corpus.parameters(for: endpoint).map(\.name)
        XCTAssertTrue(parameterNames.contains("{path}"))
        XCTAssertTrue(parameterNames.contains("orderId"))
        XCTAssertTrue(parameterNames.contains("access_token"))
        XCTAssertTrue(parameterNames.contains("redirect"))

        let finding = try XCTUnwrap(corpus.findings.first {
            $0.templateID == "wampum-missing-security-headers"
        })
        XCTAssertEqual(finding.host, "api.client.test")
        XCTAssertEqual(finding.port, 8443)
        XCTAssertEqual(finding.pathShape, "/api/v2/orders/{redacted}")
        XCTAssertEqual(finding.severity, .low)

        let encoded = String(decoding: try JSONEncoder().encode(corpus), as: UTF8.self)
        for secret in [
            "SECRET-TOKEN", "SECRET-SESSION", "SECRET-BODY", "SECRET-RESPONSE",
            "SECRET-SPEC", "Bearer", "evil.example"
        ] {
            XCTAssertFalse(encoded.contains(secret), "corpus retained sensitive value: \(secret)")
        }
    }

    func testDeduplicatesObservationsDiscoveredByMultipleTools() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let matching = corpus.endpoints.filter {
            $0.host == "api.client.test" && $0.port == 8443 &&
                $0.pathShape == "/api/v2/orders/{redacted}"
        }
        XCTAssertEqual(matching.count, 1)
        XCTAssertEqual(corpus.assets.map(\.host), ["api.client.test", "app.client.test"])
    }

    func testRejectsOutOfScopeHostsForEveryTool() {
        let cases: [(ScanSourceTool, String)] = [
            (.nuclei, #"{"template-id":"x","matched-at":"https://outside.example/"}"#),
            (.httpx, #"{"url":"https://outside.example/","status_code":200}"#),
            (.katana, #"{"request":{"endpoint":"https://outside.example/","method":"GET"}}"#),
            (.ffuf, #"{"results":[{"url":"https://outside.example/admin","status":200}]}"#),
            (.nmap, """
            <nmaprun><host>
              <address addr="10.99.0.1" addrtype="ipv4"/>
              <hostnames><hostname name="outside.example"/></hostnames>
              <ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>
            </host></nmaprun>
            """)
        ]

        for (tool, body) in cases {
            XCTAssertThrowsError(
                try ScanIngest.corpus(
                    from: [ScanSource(tool: tool, data: Data(body.utf8))],
                    scope: ScanCorrelationFixtures.scope
                ),
                "\(tool.rawValue) accepted an out-of-scope host"
            ) { error in
                XCTAssertTrue(
                    error.localizedDescription.contains("outside the case's authorized scope"),
                    "\(tool.rawValue) -> \(error.localizedDescription)"
                )
            }
        }
    }

    func testNmapPortAllowlistFailsClosed() {
        let xml = """
        <nmaprun><host>
          <address addr="10.20.0.9" addrtype="ipv4"/>
          <hostnames><hostname name="api.client.test"/></hostnames>
          <ports><port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port></ports>
        </host></nmaprun>
        """

        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .nmap, data: Data(xml.utf8))],
                scope: ScanCorrelationFixtures.scope
            )
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("Port 3306"), error.localizedDescription)
        }
    }

    func testNmapProtectedGovernmentTLDFailsClosedEvenWithInScopeAddress() {
        let xml = """
        <nmaprun><host>
          <address addr="10.20.0.9" addrtype="ipv4"/>
          <hostnames><hostname name="agency.gov"/></hostnames>
          <ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>
        </host></nmaprun>
        """

        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .nmap, data: Data(xml.utf8))],
                scope: ScanCorrelationFixtures.scope
            )
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("protected government TLD"), error.localizedDescription)
        }
    }

    func testEnforcesPerSourceRecordCapAndByteCap() {
        let line = #"{"template-id":"x","matched-at":"https://api.client.test/"}"#
        let oversized = String(repeating: line + "\n", count: ScanIngest.maxRecordsPerSource + 1)
        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .nuclei, data: Data(oversized.utf8))],
                scope: ScanCorrelationFixtures.scope
            )
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds \(ScanIngest.maxRecordsPerSource) records"))
        }

        let tooBig = Data(repeating: 0x78, count: ScanIngest.maxInputBytes + 1)
        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .httpx, data: tooBig)],
                scope: ScanCorrelationFixtures.scope
            )
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("exceeds 32 MB"))
        }
    }

    func testRejectsMalformedJSONLAndNonNmapInput() {
        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .katana, data: Data("{bad json}".utf8))],
                scope: ScanCorrelationFixtures.scope
            )
        )
        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .ffuf, data: Data("{}".utf8))],
                scope: ScanCorrelationFixtures.scope
            )
        )
        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanSource(tool: .nmap, data: Data("<other><thing/></other>".utf8))],
                scope: ScanCorrelationFixtures.scope
            )
        )
    }

    func testFfufDominantCatchAllBucketDoesNotManufactureDiscoveredPaths() throws {
        var results: [[String: Any]] = (0..<18).map {
            [
                "url": "https://api.client.test/f\($0)",
                "status": 200,
                "length": 1500,
                "input": ["FUZZ": "f\($0)"]
            ]
        }
        results.append([
            "url": "https://api.client.test/admin",
            "status": 403,
            "length": 90,
            "input": ["FUZZ": "admin"]
        ])
        let data = try JSONSerialization.data(withJSONObject: ["results": results])

        let corpus = try ScanIngest.corpus(
            from: [ScanSource(tool: .ffuf, data: data)],
            scope: ScanCorrelationFixtures.scope
        )

        XCTAssertNil(corpus.endpoints.first { $0.pathShape == "/f0" })
        XCTAssertNotNil(corpus.endpoints.first { $0.pathShape == "/admin" })
    }

    func testRejectsEmptySourceListAndEmptyScope() {
        XCTAssertThrowsError(try ScanIngest.corpus(from: [], scope: ScanCorrelationFixtures.scope))

        XCTAssertThrowsError(
            try ScanIngest.corpus(
                from: [ScanCorrelationFixtures.source(.nuclei)],
                scope: AuthorizedScope([])
            )
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("No authorized scope"))
        }
    }
}

import XCTest
@testable import WorkbenchCore

final class LiveFlowIngestorTests: XCTestCase {
    private let scope = AuthorizedScope(["api.client.test"], allowedPorts: [443])

    private func harFixture() -> Data {
        Data(#"""
        {
          "log": {
            "version": "1.2",
            "entries": [
              {
                "startedDateTime": "2026-12-18T12:00:00.000Z",
                "request": {
                  "method": "GET",
                  "url": "https://api.client.test/v1/users/12345?token=SECRET-QUERY&page=2",
                  "headers": [
                    {"name": "Authorization", "value": "Bearer SECRET-AUTH"},
                    {"name": "Cookie", "value": "session=SECRET-COOKIE"},
                    {"name": "X-Api-Key", "value": "SECRET-API-KEY"},
                    {"name": "Accept", "value": "application/json"}
                  ]
                },
                "response": {
                  "status": 200,
                  "headers": [{"name": "Set-Cookie", "value": "sid=SECRET-RESPONSE-COOKIE"}],
                  "content": {"text": "RESPONSE-BODY-SECRET"}
                }
              },
              {
                "startedDateTime": "2026-12-18T12:01:00.000Z",
                "request": {
                  "method": "POST",
                  "url": "https://api.client.test/graphql",
                  "headers": [{"name": "Authorization", "value": "Bearer SECRET-GRAPHQL"}],
                  "postData": {
                    "mimeType": "application/json",
                    "text": "{\"query\":\"query Users { users { passwordHash role isAdmin } }\"}"
                  }
                },
                "response": {"status": 200, "content": {"text": "GRAPHQL-RESPONSE-SECRET"}}
              }
            ]
          }
        }
        """#.utf8)
    }

    func testHARIngestionExtractsEndpointsParametersGraphQLAndAuthNames() throws {
        let report = try LiveFlowIngestor.ingest(data: harFixture(), format: .har, scope: scope)

        XCTAssertEqual(report.flows.count, 2)
        XCTAssertEqual(report.corpus.hosts, ["api.client.test"])
        XCTAssertTrue(report.corpus.endpoints.contains { $0.pathShape == "/v1/users/{redacted}" })
        XCTAssertTrue(report.corpus.endpoints.contains { $0.pathShape == "/graphql" })
        XCTAssertTrue(report.corpus.parameters.contains { $0.name == "token" && $0.location == .query })
        XCTAssertTrue(report.corpus.parameters.contains { $0.name == "page" && $0.location == .query })
        XCTAssertTrue(report.corpus.parameters.contains { $0.name == "{path}" && $0.location == .path })

        XCTAssertTrue(report.authHeaderNames.contains("authorization"))
        XCTAssertTrue(report.authHeaderNames.contains("cookie"))
        XCTAssertTrue(report.authHeaderNames.contains("x-api-key"))
        XCTAssertTrue(report.authHeaderNames.contains("set-cookie"))
        XCTAssertFalse(report.authHeaderNames.contains("accept"))

        XCTAssertFalse(report.graphQLOperations.isEmpty)
        XCTAssertTrue(report.graphQLOperations.contains { operation in
            operation.sensitiveFields.contains { $0.fieldName == "passwordHash" }
        })
        XCTAssertEqual(report.personaDiscovery.count, AuthContextMatrix.Role.allCases.count)
        XCTAssertEqual(report.personaDiscovery.first { $0.role == .unauthenticated }?.observedHeaderNames, [])
        XCTAssertTrue(report.personaDiscovery.first { $0.role == .highPrivilege }?.observedHeaderNames.contains("authorization") == true)
    }

    func testHARSecretsAndResponseBodiesAreNotSerialized() throws {
        let report = try LiveFlowIngestor.ingest(data: harFixture(), format: .har, scope: scope)
        let encoded = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)

        for secret in ["SECRET-AUTH", "SECRET-COOKIE", "SECRET-API-KEY", "SECRET-QUERY", "SECRET-GRAPHQL", "RESPONSE-BODY-SECRET", "GRAPHQL-RESPONSE-SECRET"] {
            XCTAssertFalse(encoded.contains(secret), "report leaked \(secret)")
        }
        XCTAssertFalse(encoded.contains("Bearer "))
        XCTAssertFalse(encoded.contains("session="))
        XCTAssertFalse(report.rawPayloadsRetained)
        XCTAssertFalse(report.autoExecute)
        XCTAssertTrue(report.requiresOperatorApproval)
        XCTAssertFalse(report.createsEvidence)
        XCTAssertFalse(report.promotesFindings)
    }

    func testFlowsFeedCorrelationAndAuthMatrixPlanning() throws {
        let report = try LiveFlowIngestor.ingest(data: harFixture(), format: .har, scope: scope)
        let correlation = report.correlation()
        XCTAssertTrue(correlation.paths.contains { $0.ruleID == "parameterizedLiveSurface" })

        let plan = try report.authMatrixPlan(scope: scope)
        XCTAssertFalse(plan.cells.isEmpty)
        XCTAssertTrue(plan.cells.allSatisfy { $0.url.hasPrefix("https://api.client.test") })

        let audit = try report.auditGraphQL(
            endpoint: GraphQLAuditor.Endpoint(url: "https://api.client.test/graphql"),
            introspection: nil,
            scope: scope
        )
        XCTAssertTrue(audit.report.operations.contains { $0.sensitiveFields.contains { $0.fieldName == "passwordHash" } })
    }

    func testBurpXMLIngestionStripsRequestAndResponseSecrets() throws {
        let request = "GET /v1/orders/98765?api_key=SECRET-QUERY HTTP/1.1\r\nHost: api.client.test\r\nAuthorization: Bearer SECRET-AUTH\r\nCookie: sid=SECRET-COOKIE\r\n\r\n"
        let xml = """
        <items>
          <item>
            <url>https://api.client.test/v1/orders/98765?api_key=SECRET-QUERY</url>
            <host>api.client.test</host>
            <port>443</port>
            <protocol>https</protocol>
            <method>GET</method>
            <path>/v1/orders/98765?api_key=SECRET-QUERY</path>
            <status>200</status>
            <time>2026-12-18T12:05:00Z</time>
            <request base64="false"><![CDATA[\(request)]]></request>
            <response base64="false"><![CDATA[HTTP/1.1 200 OK\r\n\r\nRESPONSE-BODY-SECRET]]></response>
          </item>
        </items>
        """
        let report = try LiveFlowIngestor.ingest(data: Data(xml.utf8), format: .burp, scope: scope)

        XCTAssertEqual(report.flows.count, 1)
        XCTAssertEqual(report.flows.first?.pathShape, "/v1/orders/{redacted}")
        XCTAssertTrue(report.corpus.parameters.contains { $0.name == "api_key" })
        XCTAssertTrue(report.authHeaderNames.contains("authorization"))
        XCTAssertTrue(report.authHeaderNames.contains("cookie"))

        let encoded = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        XCTAssertFalse(encoded.contains("SECRET-AUTH"))
        XCTAssertFalse(encoded.contains("SECRET-COOKIE"))
        XCTAssertFalse(encoded.contains("SECRET-QUERY"))
        XCTAssertFalse(encoded.contains("RESPONSE-BODY-SECRET"))
    }

    func testMitmproxyJSONLAndTimeWindowFiltering() throws {
        let inside = #"{"request":{"method":"GET","scheme":"https","host":"api.client.test","port":443,"path":"/api/items/12345?q=test","headers":{"Authorization":"Bearer SECRET-AUTH","Accept":"application/json"}},"response":{"status_code":200},"timestamp":"2026-12-18T12:10:00Z"}"#
        let outside = #"{"request":{"method":"GET","scheme":"https","host":"api.client.test","port":443,"path":"/api/outside","headers":{}},"response":{"status_code":200},"timestamp":"2026-12-18T15:10:00Z"}"#
        let window = DateInterval(
            start: try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-12-18T12:00:00Z")),
            end: try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-12-18T13:00:00Z"))
        )
        let report = try LiveFlowIngestor.ingest(
            data: Data((inside + "\n" + outside).utf8),
            format: .mitmproxy,
            scope: scope,
            window: window
        )

        XCTAssertEqual(report.flows.count, 1)
        XCTAssertEqual(report.ignoredRecordCount, 1)
        XCTAssertEqual(report.flows.first?.pathShape, "/api/items/{redacted}")
        XCTAssertTrue(report.corpus.parameters.contains { $0.name == "q" })
        XCTAssertTrue(report.authHeaderNames.contains("authorization"))
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(report), as: UTF8.self).contains("SECRET-AUTH"))
    }

    func testOutOfScopeHostFailsClosedAndOversizedInputIsRejected() throws {
        let outOfScope = Data(#"{"log":{"entries":[{"request":{"method":"GET","url":"https://evil.test/","headers":[]},"response":{"status":200}}]}}"#.utf8)
        XCTAssertThrowsError(try LiveFlowIngestor.ingest(data: outOfScope, format: .har, scope: scope))

        let oversized = Data(repeating: 0x20, count: LiveFlowIngestor.maxInputBytes + 1)
        XCTAssertThrowsError(try LiveFlowIngestor.ingest(data: oversized, format: .har, scope: scope))
    }

    func testOutOfScopeRecordOutsideWindowStillFailsClosed() throws {
        let window = DateInterval(
            start: try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-12-18T12:00:00Z")),
            end: try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-12-18T13:00:00Z"))
        )
        let outOfScope = Data(#"{"log":{"entries":[{"startedDateTime":"2026-12-18T15:00:00Z","request":{"method":"GET","url":"https://evil.test/","headers":[]},"response":{"status":200}}]}}"#.utf8)
        XCTAssertThrowsError(
            try LiveFlowIngestor.ingest(data: outOfScope, format: .har, scope: scope, window: window)
        )
    }
}

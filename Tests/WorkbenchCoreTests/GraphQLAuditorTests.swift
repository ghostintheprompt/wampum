import XCTest
@testable import WorkbenchCore

final class GraphQLAuditorTests: XCTestCase {
    private static let introspectionJSON = #"""
    {
      "data": {
        "__schema": {
          "queryType": {"name": "Query"},
          "mutationType": {"name": "Mutation"},
          "subscriptionType": {"name": "Subscription"},
          "types": [
            {
              "kind": "OBJECT",
              "name": "Query",
              "fields": [
                {
                  "name": "user",
                  "args": [
                    {"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}}
                  ],
                  "type": {"kind": "OBJECT", "name": "User"}
                },
                {
                  "name": "search",
                  "args": [],
                  "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}
                }
              ]
            },
            {
              "kind": "OBJECT",
              "name": "Mutation",
              "fields": [
                {
                  "name": "updateUser",
                  "args": [
                    {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}
                  ],
                  "type": {"kind": "OBJECT", "name": "User"}
                }
              ]
            },
            {
              "kind": "OBJECT",
              "name": "Subscription",
              "fields": [
                {
                  "name": "userUpdated",
                  "args": [],
                  "type": {"kind": "OBJECT", "name": "User"}
                }
              ]
            },
            {
              "kind": "OBJECT",
              "name": "User",
              "fields": [
                {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
                {"name": "passwordHash", "type": {"kind": "SCALAR", "name": "String"}},
                {"name": "token", "type": {"kind": "SCALAR", "name": "String"}},
                {"name": "role", "type": {"kind": "SCALAR", "name": "String"}},
                {"name": "isAdmin", "type": {"kind": "SCALAR", "name": "Boolean"}},
                {
                  "name": "friends",
                  "args": [],
                  "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}
                }
              ]
            }
          ]
        }
      }
    }
    """#

    private func audit(
        production: Bool = true,
        traffic: String? = nil
    ) throws -> GraphQLAuditor.Audit {
        try GraphQLAuditor.audit(
            endpoint: GraphQLAuditor.Endpoint(
                url: "https://api.client.test/graphql",
                production: production
            ),
            introspection: Data(Self.introspectionJSON.utf8),
            traffic: traffic.map { Data($0.utf8) },
            scope: AuthorizedScope(["api.client.test"], allowedPorts: [443]),
            objectIDs: ["1", "2"]
        )
    }

    func testParsesIntrospectionAndSensitiveFields() throws {
        let parsed = try GraphQLAuditor.parseIntrospection(Data(Self.introspectionJSON.utf8))
        XCTAssertEqual(parsed.queryType, "Query")
        XCTAssertEqual(parsed.mutationType, "Mutation")
        XCTAssertEqual(parsed.subscriptionType, "Subscription")
        XCTAssertEqual(parsed.types.count, 4)
        XCTAssertTrue(parsed.sensitiveFields.contains { $0.typeName == "User" && $0.fieldName == "passwordHash" && $0.category == .credential })
        XCTAssertTrue(parsed.sensitiveFields.contains { $0.fieldName == "token" && $0.category == .token })
        XCTAssertTrue(parsed.sensitiveFields.contains { $0.fieldName == "role" && $0.category == .authorization })
        XCTAssertTrue(parsed.sensitiveFields.contains { $0.fieldName == "isAdmin" && $0.category == .authorization })
        XCTAssertGreaterThanOrEqual(parsed.batchableEdges, 1)
    }

    func testAuditDetectsProductionIntrospectionAndBuildsFivePersonaPlans() throws {
        let result = try audit()
        XCTAssertTrue(result.report.introspectionPresent)
        XCTAssertTrue(result.report.introspectionExposed)
        XCTAssertTrue(result.report.findings.contains { $0.kind == .exposedIntrospection && $0.cwe == "CWE-200" })
        XCTAssertTrue(result.report.findings.contains { $0.kind == .sensitiveFieldExposed })
        XCTAssertTrue(result.report.findings.contains { $0.kind == .fieldAuthorizationGap })
        XCTAssertTrue(result.report.findings.contains { $0.kind == .subscriptionSurface })
        XCTAssertFalse(result.report.autoExecute)
        XCTAssertTrue(result.report.requiresOperatorApproval)
        XCTAssertFalse(result.report.createsEvidence)
        XCTAssertFalse(result.report.promotesFindings)

        XCTAssertFalse(result.requestPlan.probes.isEmpty)
        XCTAssertEqual(Set(result.requestPlan.probes.map(\.role)), Set(AuthContextMatrix.Role.allCases))
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.method == "POST" })
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.followRedirects == false })
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.autoExecute == false })
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.requiresOperatorApproval })
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.createsEvidence == false })
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.promotesFindings == false })
        XCTAssertTrue(result.requestPlan.probes.allSatisfy { $0.bodyTemplate.contains("passwordHash") })

        XCTAssertFalse(result.authMatrixPlan.autoExecute)
        XCTAssertTrue(result.authMatrixPlan.requiresOperatorApproval)
        XCTAssertFalse(result.authMatrixPlan.createsEvidence)
        XCTAssertFalse(result.authMatrixPlan.promotesFindings)
        XCTAssertEqual(result.authMatrixPlan.redirectPolicy, "refuse")
        XCTAssertTrue(result.authMatrixPlan.cells.allSatisfy { !$0.followRedirects })
        XCTAssertTrue(result.authMatrixPlan.cells.contains { $0.method == "POST" && ($0.body?.contains("passwordHash") ?? false) })

        let encoded = String(decoding: try JSONEncoder().encode(result), as: UTF8.self)
        XCTAssertFalse(encoded.contains("SECRET"))
        XCTAssertFalse(encoded.contains("Bearer "))
    }

    func testTrafficParsingDetectsDeepNestingAliasesAndSensitiveFields() throws {
        let traffic = #"""
        {"query":"query Deep { a: user(id: \"1\") { passwordHash friends { friends { friends { friends { friends { role } } } } } } b: user(id: \"2\") { token } }"}
        """#
        let operations = try GraphQLAuditor.parseOperations(Data(traffic.utf8))
        XCTAssertEqual(operations.count, 1)
        let operation = try XCTUnwrap(operations.first)
        XCTAssertEqual(operation.kind, .query)
        XCTAssertEqual(operation.name, "Deep")
        XCTAssertGreaterThanOrEqual(operation.depth, GraphQLAuditor.deepNestingThreshold)
        XCTAssertEqual(operation.aliasCount, 2)
        XCTAssertGreaterThanOrEqual(operation.repeatedFieldCount, 5)
        XCTAssertTrue(operation.sensitiveFields.contains { $0.fieldName == "passwordHash" })
        XCTAssertTrue(operation.sensitiveFields.contains { $0.fieldName == "token" })
        XCTAssertTrue(operation.sensitiveFields.contains { $0.fieldName == "role" })

        let result = try audit(production: false, traffic: traffic)
        XCTAssertTrue(result.report.findings.contains { $0.kind == .deepNesting })
        XCTAssertFalse(result.report.introspectionExposed)

        let aliases = (1...20).map { "a\($0): user(id: \"\($0)\") { token }" }.joined(separator: " ")
        let aliasResult = try audit(production: false, traffic: "query Batch { \(aliases) }")
        XCTAssertTrue(aliasResult.report.findings.contains { $0.kind == .aliasBatching })
    }

    func testParsesRawGraphQLTextWithoutJSONEnvelope() throws {
        let operations = try GraphQLAuditor.parseOperations(Data("mutation UpdateUser { updateUser { role isAdmin } }".utf8))
        XCTAssertEqual(operations.count, 1)
        let operation = try XCTUnwrap(operations.first)
        XCTAssertEqual(operation.kind, .mutation)
        XCTAssertEqual(operation.name, "UpdateUser")
        XCTAssertTrue(operation.sensitiveFields.contains { $0.fieldName == "role" })
        XCTAssertTrue(operation.sensitiveFields.contains { $0.fieldName == "isAdmin" })
    }

    func testGraphQLAuditFailsClosedOutsideScope() throws {
        XCTAssertThrowsError(try GraphQLAuditor.audit(
            endpoint: GraphQLAuditor.Endpoint(url: "https://other.test/graphql", production: true),
            introspection: Data(Self.introspectionJSON.utf8),
            traffic: nil,
            scope: AuthorizedScope(["api.client.test"])
        )) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"), error.localizedDescription)
        }
    }

    func testGraphQLAuditRequiresIntrospectionOrTraffic() throws {
        XCTAssertThrowsError(try GraphQLAuditor.audit(
            endpoint: GraphQLAuditor.Endpoint(url: "https://api.client.test/graphql"),
            introspection: nil,
            traffic: nil,
            scope: AuthorizedScope(["api.client.test"])
        ))
    }

    func testAuthMatrixPostBodyIsRedactedFromReceiptMaterial() throws {
        let scope = AuthorizedScope(["api.client.test"], allowedPorts: [443])
        let target = try AuthContextMatrix.Target(
            method: "POST",
            urlTemplate: "https://api.client.test/graphql",
            body: #"{"query":"query { user(id: "{id}") { passwordHash } }"}"#,
            objectIDs: ["1", "2"]
        )
        let roles = try AuthContextMatrix.RolePersona.standard(credentials: [
            .highPrivilege: ["Authorization": "Bearer TOPSECRET"]
        ])
        let plan = try AuthContextMatrix.plan(targets: [target], roles: roles, scope: scope)
        XCTAssertEqual(plan.cells.count, 10)
        XCTAssertTrue(plan.cells.allSatisfy { $0.method == "POST" })
        XCTAssertTrue(plan.cells.allSatisfy { ($0.body?.contains("passwordHash") ?? false) })
        let encoded = String(decoding: try JSONEncoder().encode(plan), as: UTF8.self)
        XCTAssertFalse(encoded.contains("TOPSECRET"))
        let redacted = try JSONSerialization.data(withJSONObject: plan.redactedMaterial(), options: [.sortedKeys])
        let redactedText = String(decoding: redacted, as: UTF8.self)
        XCTAssertTrue(redactedText.contains("body_sha256"))
        XCTAssertFalse(redactedText.contains("passwordHash"))
    }
}

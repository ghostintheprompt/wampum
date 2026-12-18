import XCTest
@testable import WorkbenchCore

final class PayloadMutatorTests: XCTestCase {
    private func scope() -> AuthorizedScope {
        AuthorizedScope(["api.client.test"], allowedPorts: [8443])
    }

    private func template(
        method: String = "POST",
        url: String = "https://api.client.test:8443/api/v2/orders/{id}?token=SUPERSECRET&name=caf%C3%A9",
        headers: [String] = ["Authorization", "Content-Type"],
        body: String? = #"{"id":1,"name":"café","password":"hunter2"}"#
    ) -> PayloadMutator.Template {
        PayloadMutator.Template(method: method, urlTemplate: url, headerNames: headers, jsonBody: body)
    }

    func testDeterministicReadOnlyPlan() throws {
        let plan = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 64)
        let again = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 64)

        XCTAssertEqual(plan, again)
        XCTAssertFalse(plan.autoExecute)
        XCTAssertTrue(plan.requiresOperatorApproval)
        XCTAssertFalse(plan.createsEvidence)
        XCTAssertFalse(plan.promotesFindings)
        XCTAssertFalse(plan.secretValuesIncluded)
        XCTAssertFalse(plan.mutations.isEmpty)
        XCTAssertEqual(plan.mutations.map(\.id), plan.mutations.map(\.id).sorted())
        XCTAssertEqual(Set(plan.mutations.map(\.id)).count, plan.mutations.count)
        XCTAssertTrue(plan.mutations.allSatisfy { !$0.autoExecute && $0.requiresOperatorApproval })
        XCTAssertTrue(plan.detail.contains("No request was sent"))
    }

    func testAllMutationFamiliesAreGenerated() throws {
        let plan = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 64)
        let kinds = Set(plan.mutations.map(\.kind))
        XCTAssertEqual(kinds, Set(PayloadMutator.MutationKind.allCases))

        let encoded = plan.mutations.first { $0.kind == .urlEncoding }
        XCTAssertNotNil(encoded)
        XCTAssertTrue(encoded?.urlTemplate.contains("%") == true)

        let doubleEncoded = plan.mutations.first { $0.kind == .doubleURLEncoding }
        XCTAssertNotNil(doubleEncoded)
        XCTAssertTrue(doubleEncoded?.urlTemplate.contains("%25") == true)

        let unicode = plan.mutations.first { $0.kind == .unicodeNormalization }
        XCTAssertNotNil(unicode)
        XCTAssertTrue(unicode?.jsonBody?.unicodeScalars.contains { $0.value == 0x301 } == true)

        let casing = plan.mutations.filter { $0.kind == .headerCasing }
        XCTAssertTrue(casing.contains { $0.headerNames == ["authorization", "content-type"] })
        XCTAssertTrue(casing.contains { $0.headerNames == ["AUTHORIZATION", "CONTENT-TYPE"] })

        let hopByHop = plan.mutations.filter { $0.kind == .hopByHopHeaders }
        XCTAssertTrue(hopByHop.contains { $0.addedHeaders["Connection"] == "close" })
        XCTAssertTrue(hopByHop.contains { $0.addedHeaders["Transfer-Encoding"] == "chunked" })

        let json = plan.mutations.filter { $0.kind == .jsonTypeConfusion }
        XCTAssertTrue(json.contains { $0.jsonBody?.contains(#""id":null"#) == true })
        XCTAssertTrue(json.contains { $0.jsonBody?.contains(#""id":[]"#) == true })
        XCTAssertTrue(json.contains { $0.jsonBody?.contains(#""id":{}"#) == true })

        let traversal = plan.mutations.filter { $0.kind == .pathTraversal }
        XCTAssertEqual(traversal.count, PayloadMutator.maxPathTraversalMutations)
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("../") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("%2e%2e") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("%252e%252e") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("..%2f") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("%2e%2e%2f") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("....//") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("..%5c") })
        XCTAssertTrue(traversal.contains { $0.urlTemplate.contains("%2e%2e%5c") })
    }

    func testEveryMutationPreservesScope() throws {
        let plan = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 64)
        XCTAssertFalse(plan.mutations.isEmpty)
        XCTAssertEqual(plan.skippedOutOfScope, 0)
        for mutation in plan.mutations {
            let concrete = mutation.urlTemplate
                .replacingOccurrences(of: "{id}", with: "1")
                .replacingOccurrences(of: "{redacted}", with: "1")
            let url = try XCTUnwrap(URL(string: concrete), mutation.urlTemplate)
            XCTAssertNoThrow(
                try scope().authorize(url, explicitPort: url.port, explicitPath: url.path),
                mutation.urlTemplate
            )
        }
    }

    func testOutOfScopeAndExcludedPathsFailClosed() throws {
        XCTAssertThrowsError(
            try PayloadMutator.plan(
                template: template(url: "https://evil.test/api/v2/orders/{id}"),
                scope: scope()
            )
        )

        let excluded = AuthorizedScope(["api.client.test"], allowedPorts: [8443], excludedPaths: ["/admin"])
        XCTAssertThrowsError(
            try PayloadMutator.plan(
                template: template(url: "https://api.client.test:8443/admin/orders/{id}"),
                scope: excluded
            )
        )
    }

    func testZeroSecretLeakage() throws {
        let secretBody = #"{"id":1,"name":"café","password":"hunter2","nested":{"access_token":"tok_live_123","csrf_token":"csrf_live_456"}}"#
        let plan = try PayloadMutator.plan(
            template: template(
                url: "https://api.client.test:8443/api/v2/orders/{id}?token=SUPERSECRET&api_key=APIKEY123&name=caf%C3%A9",
                headers: ["Authorization", "Cookie", "X-Api-Key"],
                body: secretBody
            ),
            scope: scope(),
            maxMutations: 64
        )

        let encoded = try XCTUnwrap(String(data: JSONEncoder().encode(plan), encoding: .utf8))
        for secret in ["SUPERSECRET", "APIKEY123", "hunter2", "tok_live_123", "csrf_live_456"] {
            XCTAssertFalse(encoded.contains(secret), "plan leaked \(secret)")
        }
        XCTAssertFalse(plan.secretValuesIncluded)
        XCTAssertTrue(plan.mutations.allSatisfy { $0.headerNames.allSatisfy { !$0.contains("hunter2") } })
    }

    func testContextAwareFamilies() throws {
        let noBodyNoHeaders = try PayloadMutator.plan(
            template: PayloadMutator.Template(urlTemplate: "https://api.client.test:8443/"),
            scope: scope(),
            maxMutations: 64
        )
        XCTAssertFalse(noBodyNoHeaders.mutations.contains { $0.kind == .jsonTypeConfusion })
        XCTAssertFalse(noBodyNoHeaders.mutations.contains { $0.kind == .headerCasing })
        XCTAssertFalse(noBodyNoHeaders.mutations.contains { $0.kind == .pathTraversal })

        let bodyOnly = try PayloadMutator.plan(
            template: PayloadMutator.Template(
                urlTemplate: "https://api.client.test:8443/api/v2/orders/{id}",
                jsonBody: #"{"id":1,"active":true}"#
            ),
            scope: scope(),
            maxMutations: 64
        )
        XCTAssertTrue(bodyOnly.mutations.contains { $0.kind == .jsonTypeConfusion })
        XCTAssertTrue(bodyOnly.mutations.contains { $0.kind == .pathTraversal })
    }

    func testJSONTypeConfusionPayloads() throws {
        let plan = try PayloadMutator.plan(
            template: PayloadMutator.Template(
                urlTemplate: "https://api.client.test:8443/api/v2/orders/{id}",
                jsonBody: #"{"id":1,"active":true}"#
            ),
            scope: scope(),
            maxMutations: 64
        )
        let bodies = plan.mutations.filter { $0.kind == .jsonTypeConfusion }.compactMap(\.jsonBody)
        for expected in [#""id":null"#, #""id":[]"#, #""id":{}"#, #""id":true"#, #""id":0"#, #""id":"1""#] {
            XCTAssertTrue(bodies.contains { $0.contains(expected) }, "missing \(expected)")
        }
    }

    func testHeaderCasingAndHopByHopVariants() throws {
        let plan = try PayloadMutator.plan(
            template: PayloadMutator.Template(
                method: "GET",
                urlTemplate: "https://api.client.test:8443/api/v2/orders/{id}",
                headerNames: ["authorization", "x-api-key"]
            ),
            scope: scope(),
            maxMutations: 64
        )
        let casing = plan.mutations.filter { $0.kind == .headerCasing }
        XCTAssertTrue(casing.contains { $0.headerNames == ["AUTHORIZATION", "X-API-KEY"] })
        XCTAssertTrue(casing.contains { $0.headerNames == ["Authorization", "X-Api-Key"] })
        let hopByHop = plan.mutations.filter { $0.kind == .hopByHopHeaders }
        XCTAssertTrue(hopByHop.contains { $0.addedHeaders["Connection"] == "close" })
        XCTAssertTrue(hopByHop.contains { $0.addedHeaders["Upgrade"] == "websocket" })
    }

    func testMutationBoundAndEmptyPlan() throws {
        let three = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 3)
        XCTAssertEqual(three.mutations.count, 3)

        let zero = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 0)
        XCTAssertTrue(zero.mutations.isEmpty)

        let capped = try PayloadMutator.plan(template: template(), scope: scope(), maxMutations: 10_000)
        XCTAssertLessThanOrEqual(capped.mutations.count, PayloadMutator.maxMutationsPerPlan)
    }

    func testInvalidInputsFailClosed() throws {
        XCTAssertThrowsError(
            try PayloadMutator.plan(template: template(method: "TRACE"), scope: scope())
        )
        XCTAssertThrowsError(
            try PayloadMutator.plan(template: template(url: "ftp://api.client.test/file"), scope: scope())
        )
        XCTAssertThrowsError(
            try PayloadMutator.plan(template: template(url: "https://user:pass@api.client.test/api"), scope: scope())
        )
        XCTAssertThrowsError(
            try PayloadMutator.plan(
                template: template(headers: ["Bad Header"]),
                scope: scope()
            )
        )
        XCTAssertThrowsError(
            try PayloadMutator.plan(
                template: template(body: "not json"),
                scope: scope()
            )
        )
        XCTAssertThrowsError(
            try PayloadMutator.plan(
                template: template(headers: (0..<33).map { "X-Header-\($0)" }),
                scope: scope()
            )
        )
    }
}

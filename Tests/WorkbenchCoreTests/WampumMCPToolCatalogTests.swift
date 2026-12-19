import XCTest
@testable import WorkbenchCore

final class WampumMCPToolCatalogTests: XCTestCase {
    func testCatalogHasNineteenWellFormedTools() throws {
        XCTAssertEqual(WampumMCPToolCatalog.tools.count, 19)
        let names = Set(WampumMCPToolCatalog.tools.map(\.name))
        XCTAssertTrue(names.contains("wampum_correlate_scans"))
        XCTAssertTrue(names.contains("wampum_plan_lead_probes"))
        XCTAssertTrue(names.contains("wampum_mutate_probe"))
        XCTAssertTrue(names.contains("wampum_plan_auth_matrix"))
        XCTAssertTrue(names.contains("wampum_audit_graphql"))
        XCTAssertTrue(names.contains("wampum_correlate_oob"))
        XCTAssertTrue(names.contains("wampum_synthesize_chains"))
        XCTAssertTrue(names.contains("wampum_ingest_flows"))
        XCTAssertTrue(names.contains("wampum_verify_bundle"))

        for tool in WampumMCPToolCatalog.tools {
            let data = try JSONEncoder().encode(tool)
            let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(object["name"] as? String, tool.name)
            let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
            XCTAssertEqual(schema["type"] as? String, "object", tool.name)
            let properties = try XCTUnwrap(schema["properties"] as? [String: Any], tool.name)
            XCTAssertFalse(properties.isEmpty, tool.name)
            if let required = schema["required"] as? [String] {
                for key in required {
                    XCTAssertNotNil(properties[key], "\(tool.name) required property \(key) is missing")
                }
            }
        }
    }

    func testCorrelationSchemasRequireSourcesAndExposeScope() throws {
        for name in ["wampum_correlate_scans", "wampum_plan_lead_probes"] {
            let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == name })
            let data = try JSONEncoder().encode(tool)
            let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
            let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
            XCTAssertEqual(schema["required"] as? [String], ["sources"], name)

            let sources = try XCTUnwrap(properties["sources"] as? [String: Any], name)
            XCTAssertEqual(sources["type"] as? String, "array", name)
            XCTAssertEqual((sources["minItems"] as? NSNumber)?.intValue, 1, name)
            let items = try XCTUnwrap(sources["items"] as? [String: Any], name)
            XCTAssertEqual(items["type"] as? String, "object", name)
            XCTAssertEqual(items["required"] as? [String], ["tool", "content"], name)
            let itemProperties = try XCTUnwrap(items["properties"] as? [String: Any], name)
            XCTAssertNotNil(itemProperties["tool"], name)
            XCTAssertNotNil(itemProperties["content"], name)
            XCTAssertNotNil(itemProperties["label"], name)

            for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
                XCTAssertNotNil(properties[scopeKey], "\(name) is missing scope property \(scopeKey)")
            }
        }

        let planTool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_plan_lead_probes" })
        let planData = try JSONEncoder().encode(planTool)
        let planObject = try XCTUnwrap(JSONSerialization.jsonObject(with: planData) as? [String: Any])
        let planSchema = try XCTUnwrap(planObject["inputSchema"] as? [String: Any])
        let planProperties = try XCTUnwrap(planSchema["properties"] as? [String: Any])
        XCTAssertEqual((planProperties["max_leads"] as? [String: Any])?["type"] as? String, "integer")
    }

    func testMutateProbeSchemaIsReadOnlyAndScopeGated() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_mutate_probe" })
        XCTAssertTrue(tool.description?.contains("Read-only") == true)
        XCTAssertTrue(tool.description?.contains("header values are never accepted") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["url_template"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        XCTAssertEqual((properties["method"] as? [String: Any])?["type"] as? String, "string")
        XCTAssertEqual((properties["url_template"] as? [String: Any])?["type"] as? String, "string")
        XCTAssertEqual((properties["header_names"] as? [String: Any])?["type"] as? String, "array")
        XCTAssertEqual((properties["json_body"] as? [String: Any])?["type"] as? String, "string")
        XCTAssertEqual((properties["max_mutations"] as? [String: Any])?["type"] as? String, "integer")
        for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
            XCTAssertNotNil(properties[scopeKey], "wampum_mutate_probe is missing scope property \(scopeKey)")
        }
    }

    func testAuthMatrixSchemaIsPlanningOnlyAndScopeGated() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_plan_auth_matrix" })
        XCTAssertTrue(tool.description?.contains("autoExecute=false") == true)
        XCTAssertTrue(tool.description?.contains("requiresOperatorApproval=true") == true)
        XCTAssertTrue(tool.description?.contains("createsEvidence=false") == true)
        XCTAssertTrue(tool.description?.contains("promotesFindings=false") == true)
        XCTAssertTrue(tool.description?.contains("Credential values are never accepted") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["sources"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        XCTAssertNotNil(properties["sources"])
        XCTAssertEqual((properties["object_ids"] as? [String: Any])?["type"] as? String, "array")
        XCTAssertEqual((properties["max_cells"] as? [String: Any])?["type"] as? String, "integer")
        for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
            XCTAssertNotNil(properties[scopeKey], "wampum_plan_auth_matrix is missing scope property \(scopeKey)")
        }
        XCTAssertFalse(properties.keys.contains("authorization"))
        XCTAssertFalse(properties.keys.contains("token"))
    }

    func testSynthesizeChainsSchemaIsPlanningOnlyAndScopeGated() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_synthesize_chains" })
        XCTAssertTrue(tool.description?.contains("autoExecute=false") == true)
        XCTAssertTrue(tool.description?.contains("requiresOperatorApproval=true") == true)
        XCTAssertTrue(tool.description?.contains("createsEvidence=false") == true)
        XCTAssertTrue(tool.description?.contains("promotesFindings=false") == true)
        XCTAssertTrue(tool.description?.contains("credential values are never accepted") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["sources"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        XCTAssertNotNil(properties["sources"])
        XCTAssertEqual((properties["max_chains"] as? [String: Any])?["type"] as? String, "integer")
        let signals = try XCTUnwrap(properties["signals"] as? [String: Any])
        let items = try XCTUnwrap(signals["items"] as? [String: Any])
        XCTAssertEqual(items["type"] as? String, "object")
        XCTAssertEqual(items["required"] as? [String], ["source", "kind", "host", "target"])
        let signalProperties = try XCTUnwrap(items["properties"] as? [String: Any])
        for key in ["source", "kind", "host", "target", "title", "detail", "tier", "cwe", "evidence_ids"] {
            XCTAssertNotNil(signalProperties[key], "wampum_synthesize_chains is missing signal property \(key)")
        }
        for key in ["token", "authorization", "cookie", "password"] {
            XCTAssertNil(signalProperties[key], "wampum_synthesize_chains must not accept \(key)")
        }
        for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
            XCTAssertNotNil(properties[scopeKey], "wampum_synthesize_chains is missing scope property \(scopeKey)")
        }
    }


    func testGraphQLAuditSchemaIsPlanningOnlyAndScopeGated() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_audit_graphql" })
        XCTAssertTrue(tool.description?.contains("autoExecute=false") == true)
        XCTAssertTrue(tool.description?.contains("requiresOperatorApproval=true") == true)
        XCTAssertTrue(tool.description?.contains("createsEvidence=false") == true)
        XCTAssertTrue(tool.description?.contains("promotesFindings=false") == true)
        XCTAssertTrue(tool.description?.contains("credential values are never accepted") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["endpoint"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        for key in ["endpoint", "introspection", "traffic", "production", "object_ids", "max_operations"] {
            XCTAssertNotNil(properties[key], "wampum_audit_graphql is missing \(key)")
        }
        for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
            XCTAssertNotNil(properties[scopeKey], "wampum_audit_graphql is missing scope property \(scopeKey)")
        }
        XCTAssertFalse(properties.keys.contains("authorization"))
        XCTAssertFalse(properties.keys.contains("token"))
    }

    func testOOBCorrelationSchemaStripsPayloadsAndRequiresCanaries() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_correlate_oob" })
        XCTAssertTrue(tool.description?.contains("payloads are stripped") == true)
        XCTAssertTrue(tool.description?.contains("autoExecute=false") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["interactions", "probes"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        let probes = try XCTUnwrap(properties["probes"] as? [String: Any])
        let items = try XCTUnwrap(probes["items"] as? [String: Any])
        XCTAssertEqual(items["required"] as? [String], ["probe_id", "source", "kind", "canary_id", "host", "target"])
        let itemProperties = try XCTUnwrap(items["properties"] as? [String: Any])
        for key in ["probe_id", "source", "kind", "canary_id", "host", "target", "method", "cwe", "evidence_ids"] {
            XCTAssertNotNil(itemProperties[key], "wampum_correlate_oob is missing probe property \(key)")
        }
        for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
            XCTAssertNotNil(properties[scopeKey], "wampum_correlate_oob is missing scope property \(scopeKey)")
        }
    }

    func testIngestFlowsSchemaStripsPayloadsAndExposesScope() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_ingest_flows" })
        XCTAssertTrue(tool.description?.contains("autoExecute=false") == true)
        XCTAssertTrue(tool.description?.contains("requiresOperatorApproval=true") == true)
        XCTAssertTrue(tool.description?.contains("createsEvidence=false") == true)
        XCTAssertTrue(tool.description?.contains("promotesFindings=false") == true)
        XCTAssertTrue(tool.description?.contains("Raw payloads are stripped") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["format", "content"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        for key in ["format", "content", "window_start", "window_end"] {
            XCTAssertNotNil(properties[key], "wampum_ingest_flows is missing \(key)")
        }
        for scopeKey in ["allowed_domains", "allowed_cidrs", "allowed_ports", "excluded_paths", "valid_from", "valid_until"] {
            XCTAssertNotNil(properties[scopeKey], "wampum_ingest_flows is missing scope property \(scopeKey)")
        }
        XCTAssertFalse(properties.keys.contains("authorization"))
        XCTAssertFalse(properties.keys.contains("cookie"))
    }

    func testVerifyBundleSchemaIsLocalAndReadOnly() throws {
        let tool = try XCTUnwrap(WampumMCPToolCatalog.tools.first { $0.name == "wampum_verify_bundle" })
        XCTAssertTrue(tool.description?.contains("offline") == true)
        XCTAssertTrue(tool.description?.contains("Read-only") == true)
        let data = try JSONEncoder().encode(tool)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let schema = try XCTUnwrap(object["inputSchema"] as? [String: Any])
        XCTAssertEqual(schema["required"] as? [String], ["bundle_path"])
        let properties = try XCTUnwrap(schema["properties"] as? [String: Any])
        XCTAssertEqual((properties["bundle_path"] as? [String: Any])?["type"] as? String, "string")
    }

    func testCallToolResultEnvelopeMatchesMCPConvention() throws {
        let success = MCPCallToolResult.success(["ok": true, "count": 2])
        XCTAssertEqual(success["isError"] as? Bool, false)
        let successContent = try XCTUnwrap(success["content"] as? [[String: Any]])
        XCTAssertEqual(successContent.first?["type"] as? String, "text")
        let successText = try XCTUnwrap(successContent.first?["text"] as? String)
        let decoded = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(successText.utf8)) as? [String: Any])
        XCTAssertEqual(decoded["ok"] as? Bool, true)
        XCTAssertEqual((decoded["count"] as? NSNumber)?.intValue, 2)
        let structured = try XCTUnwrap(success["structuredContent"] as? [String: Any])
        XCTAssertEqual((structured["count"] as? NSNumber)?.intValue, 2)

        let failure = MCPCallToolResult.failure("blocked by scope")
        XCTAssertEqual(failure["isError"] as? Bool, true)
        let failureContent = try XCTUnwrap(failure["content"] as? [[String: Any]])
        let failureText = try XCTUnwrap(failureContent.first?["text"] as? String)
        let failurePayload = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(failureText.utf8)) as? [String: Any])
        XCTAssertEqual(failurePayload["ok"] as? Bool, false)
        XCTAssertEqual(failurePayload["error"] as? String, "blocked by scope")
    }
}

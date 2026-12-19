import Foundation

/// Single source of truth for the native WampumMCP tool surface. Keeping the catalog in
/// WorkbenchCore lets tests validate the exact JSON Schema and CallToolResult envelope without
/// launching the executable, while `WampumMCP` remains a thin stdio transport.
public enum WampumMCPToolCatalog {
    public static let tools: [MCPTool] = [
        MCPTool(
            name: "wampum_scope_check",
            description: "Authorize a target URL/host/port/path against an RoE scope, CIDR/port/path rules, and protected government TLD gate.",
            inputSchema: schema([
                "target": string("Target URL or hostname to evaluate."),
                "port": integer("Optional explicit port override."),
                "path": string("Optional explicit URL path override.")
            ], required: ["target"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_audit_jwt",
            description: "Offline JWT header, claim, key-header (jku/x5u/jwk/x5c/kid), and clock-skew analyzer (claim values redacted).",
            inputSchema: schema([
                "token": string("Compact three-part JWT string.")
            ], required: ["token"])
        ),
        MCPTool(
            name: "wampum_scan_bundle",
            description: "Offline JS/HTTP bundle exposure scanner (credentials redacted, sourcemaps, stack traces, debug flags, GraphQL, internal hosts).",
            inputSchema: schema([
                "content": string("JavaScript bundle, HTML body, or config snippet.")
            ], required: ["content"])
        ),
        MCPTool(
            name: "wampum_audit_headers",
            description: "Passive HTTP response security-header, wildcard-CORS, cookie-flag, banner, and redirect auditor.",
            inputSchema: schema([
                "status": integer("HTTP status code (default 200)."),
                "headers": objectSchema(
                    properties: [:],
                    additionalProperties: string("Header value."),
                    description: "Response header map."
                ),
                "is_https": boolean("Whether the response arrived over HTTPS (default true).")
            ], required: ["headers"])
        ),
        MCPTool(
            name: "wampum_calculate_cvss",
            description: "Deterministic FIRST.org CVSS v3.1 Base Score calculator and 39-CWE OWASP Web/API/LLM Top 10 mapper.",
            inputSchema: schema([
                "vector": string("CVSS:3.1 vector string."),
                "cwe": string("CWE identifier (e.g. CWE-639).")
            ], required: ["vector"])
        ),
        MCPTool(
            name: "wampum_finding_gate",
            description: "Deterministic security-claim lint checking premature severity, self-assigned CVEs, invented taxonomy, and unbacked impact claims.",
            inputSchema: schema([
                "claim": string("Candidate security claim or report paragraph.")
            ], required: ["claim"])
        ),
        MCPTool(
            name: "wampum_triage_cname",
            description: "Classify dangling CNAME reclaimability vs non-reclaimable DNS hygiene.",
            inputSchema: schema([
                "subdomain": string("In-scope subdomain pointing to a CNAME."),
                "cname_target": string("Target hostname of the CNAME record."),
                "nxdomain": boolean("Whether the CNAME target currently returns NXDOMAIN.")
            ], required: ["subdomain", "cname_target"])
        ),
        MCPTool(
            name: "wampum_artex_plan",
            description: "Derive deduplicated, noise-governed 5-stage exploration intents from RoE scope and discovered assets without executing binaries.",
            inputSchema: schema([
                "http_origins": array(of: string("Known in-scope HTTP(S) origin."), description: "Known in-scope HTTP(S) origins."),
                "endpoint_shapes": array(of: string("Known parameterized endpoint template."), description: "Known parameterized endpoint templates."),
                "max_intents": integer("Maximum proposed intents (default 20)."),
                "max_noise": integer("Maximum noise budget units (default 40).")
            ], includeScope: true)
        ),
        MCPTool(
            name: "wampum_plan_recon",
            description: "Build and validate a fail-closed scope-gated CLI command plan (nmap, ffuf, subfinder, gau, httpx, katana, nuclei, dalfox, sqlmap) without executing it.",
            inputSchema: schema([
                "tool": string("CLI tool name (nmap, ffuf, subfinder, gau, httpx, katana, nuclei, dalfox, sqlmap)."),
                "target": string("Single authorized target host or URL."),
                "extra_args": array(of: string("Optional policy-validated CLI flag."), description: "Optional policy-validated CLI flags."),
                "template_path": string("Optional Nuclei template path.")
            ], required: ["tool", "target"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_import_report",
            description: "Validate and sanitize saved recon/proxy output (gau, httpx, nuclei, katana, dalfox, ffuf, nmap, semgrep, caido, mitmproxy) against RoE scope.",
            inputSchema: schema([
                "format": string("Report format identifier."),
                "content": string("Raw report file text.")
            ], required: ["format", "content"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_correlate_scans",
            description: "Correlate saved Nuclei, Nmap, ffuf, Katana, and HTTPX outputs into scope-gated assets, services, endpoints, parameters, findings, and LEAD paths. Read-only; no probe is executed.",
            inputSchema: schema([
                "sources": scanSourcesSchema()
            ], required: ["sources"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_plan_lead_probes",
            description: "Plan operator-reviewable, non-redirecting RequestReplayer/BolaSweep probe templates for high-priority correlation LEADS. Planning only; no probe is executed, no evidence is created, and no finding is promoted.",
            inputSchema: schema([
                "sources": scanSourcesSchema(),
                "max_leads": integer("Maximum high-priority LEADS to turn into probe templates (default 20).")
            ], required: ["sources"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_mutate_probe",
            description: "Generate deterministic, scope-preserving URL, Unicode, header, JSON type-confusion, and path-traversal mutations for a RequestReplayer template. Read-only: header values are never accepted, no probe is executed, no evidence is created, and no finding is promoted.",
            inputSchema: schema([
                "method": string("HTTP method (default GET)."),
                "url_template": string("Authorized HTTP(S) RequestReplayer URL template; {id} and {redacted} placeholders are preserved."),
                "header_names": array(of: string("Header name only; values are never accepted."), description: "Optional header names to vary; values are never accepted."),
                "json_body": string("Optional JSON object or array template; sensitive values are redacted."),
                "max_mutations": integer("Maximum mutations to return (default 32, capped at 64).")
            ], required: ["url_template"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_plan_auth_matrix",
            description: "Plan a multi-role authorization differential matrix across unauthenticated, lowPrivilege, peerTenant, highPrivilege, and revokedSession personas. Read-only planning/analysis: autoExecute=false, requiresOperatorApproval=true, createsEvidence=false, promotesFindings=false. Credential values are never accepted; only header names and memory-only/Keychain handles are used, and AuthorizedScope plus redirect refusal are enforced.",
            inputSchema: schema([
                "sources": scanSourcesSchema(),
                "object_ids": array(of: string("Object identifier to test across peer tenants."), description: "Optional object IDs for horizontal BOLA/IDOR comparisons (default 1,2)."),
                "max_cells": integer("Maximum role/object cells to plan (default 256, capped at 512).")
            ], required: ["sources"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_audit_graphql",
            description: "Offline GraphQL introspection and raw query/mutation audit. Extracts types, root operations, sensitive fields, and deep/aliased selections; emits review-only RequestReplayer and AuthContextMatrix probe plans across five personas. Read-only: autoExecute=false, requiresOperatorApproval=true, createsEvidence=false, promotesFindings=false; credential values are never accepted.",
            inputSchema: schema([
                "endpoint": string("Authorized GraphQL HTTP(S) endpoint."),
                "introspection": string("Optional raw GraphQL introspection JSON."),
                "traffic": string("Optional raw GraphQL query/mutation JSONL or document text."),
                "production": boolean("Mark the endpoint as production-labelled (default false)."),
                "object_ids": array(of: string("Object identifier to test across peer tenants."), description: "Optional object IDs for body placeholders (default 1,2)."),
                "max_operations": integer("Maximum parsed/generated operations (default 40, capped at 200).")
            ], required: ["endpoint"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_correlate_oob",
            description: "Correlate payload-stripped interactsh-client JSONL callbacks with registered LeadProbePlanner/PayloadMutator canaries inside AuthorizedScope and the engagement window. Confirmed OOB matches become ProbeResponseAnalyzer confirmedSignal LEADS and can feed ExploitChainSynthesizer. Read-only: autoExecute=false, requiresOperatorApproval=true, createsEvidence=false, promotesFindings=false; payloads are stripped.",
            inputSchema: schema([
                "interactions": string("Raw interactsh-client -json JSONL; raw payloads are stripped on import."),
                "probes": array(
                    of: objectSchema(
                        properties: [
                            "probe_id": string("LeadProbePlanner or PayloadMutator probe ID."),
                            "source": enumeration(["leadProbe", "payloadMutation"], "Probe producer."),
                            "kind": enumeration(["blindSSRF", "blindXXE", "blindCommandInjection", "blindTemplateInjection"], "Blind OOB class."),
                            "canary_id": string("Unique correlation ID embedded in the probe."),
                            "host": string("In-scope target host."),
                            "target": string("Authorized URL or URL template."),
                            "method": string("HTTP method (default GET)."),
                            "cwe": string("Optional CWE override."),
                            "evidence_ids": array(of: string("Opaque evidence or receipt ID."), description: "Optional opaque evidence identifiers.")
                        ],
                        description: "One registered probe canary.",
                        required: ["probe_id", "source", "kind", "canary_id", "host", "target"]
                    ),
                    description: "Registered LeadProbePlanner or PayloadMutator canaries."
                ),
                "window_start": string("Optional ISO-8601 callback window start; defaults to scope valid_from or now-24h."),
                "window_end": string("Optional ISO-8601 callback window end; defaults to scope valid_until or now.")
            ], required: ["interactions", "probes"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_ingest_flows",
            description: "Ingest bounded HAR 1.2, Caido, mitmproxy, or Burp flow exports inside AuthorizedScope and the engagement window. Extracts REST endpoints, parameter shapes, authentication header names, and /graphql operations. Raw payloads are stripped: credential values, cookies, API keys, query values, and response bodies are discarded. Read-only: autoExecute=false, requiresOperatorApproval=true, createsEvidence=false, promotesFindings=false.",
            inputSchema: schema([
                "format": enumeration(["har", "caido", "mitmproxy", "burp"], "Flow export format."),
                "content": string("Raw HAR/JSON/JSONL/Burp XML export text; raw payloads are stripped on import."),
                "window_start": string("Optional ISO-8601 flow window start; defaults to scope valid_from."),
                "window_end": string("Optional ISO-8601 flow window end; defaults to scope valid_until.")
            ], required: ["format", "content"], includeScope: true)
        ),
        MCPTool(
            name: "wampum_verify_bundle",
            description: "Verify a local wampum-attestation/v1 bundle offline: Ed25519 signature, canonical payload hash, RFC 6962 Merkle root, report digests, and bundled evidence bytes. Read-only; no network request is made.",
            inputSchema: schema([
                "bundle_path": string("Path to the bundle directory containing attestation.sig.json.")
            ], required: ["bundle_path"])
        ),
        MCPTool(
            name: "wampum_synthesize_chains",
            description: "Synthesize multi-step exploit-chain proposals from scope-gated correlation paths and redacted signals produced by AuthContextMatrix, JWTInspector, and ProbeResponseAnalyzer. Read-only: autoExecute=false, requiresOperatorApproval=true, createsEvidence=false, promotesFindings=false. Every step is AuthorizedScope-checked; credential values are never accepted.",
            inputSchema: schema([
                "sources": scanSourcesSchema(),
                "signals": array(
                    of: objectSchema(
                        properties: [
                            "source": enumeration(["correlation", "authMatrix", "jwtInspector", "probeAnalyzer", "oobCorrelator"], "Signal producer."),
                            "kind": enumeration(["correlationLead", "horizontalBOLA", "verticalBFLA", "brokenRevocation", "jwtUnsigned", "jwtKeyInjection", "jwtWeakAlgorithm", "probeReflection", "probeTiming", "probeDifferential", "oobBlindSSRF", "oobBlindXXE", "oobCommandInjection", "oobTemplateInjection"], "Redacted signal kind."),
                            "host": string("Observed host for the signal."),
                            "target": string("Authorized URL or URL template; credential values are redacted."),
                            "title": string("Short redacted signal title."),
                            "detail": string("Optional redacted signal detail; credential values are redacted."),
                            "tier": enumeration(["confirmedSignal", "ambiguous", "noise"], "Optional ProbeResponseAnalyzer confidence tier."),
                            "cwe": string("Optional CWE identifier."),
                            "evidence_ids": array(of: string("Opaque evidence or receipt ID."), description: "Optional opaque evidence identifiers.")
                        ],
                        description: "One redacted signal from correlation, auth-matrix, JWT, or probe analysis.",
                        required: ["source", "kind", "host", "target"]
                    ),
                    description: "Redacted signals to link with correlation paths. Credential values are never accepted."
                ),
                "max_chains": integer("Maximum chains to return (default 20, capped at 100).")
            ], required: ["sources"], includeScope: true)
        )
    ]

    /// JSON-Serialization-compatible definitions for the stdio server. The schema is encoded
    /// from the same Codable values the tests inspect, so the two surfaces cannot drift.
    public static var jsonDefinitions: [[String: Any]] {
        guard let data = try? JSONEncoder().encode(tools),
              let definitions = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return definitions
    }

    private static let scopeProperties: [String: JSONValue] = [
        "allowed_domains": array(of: string("Authorized domain or *.wildcard pattern."), description: "Authorized domains or *.wildcard patterns."),
        "allowed_cidrs": array(of: string("Authorized IPv4/IPv6 CIDR block."), description: "Authorized IPv4/IPv6 CIDR blocks."),
        "allowed_ports": array(of: integer("Authorized TCP/UDP port."), description: "Authorized TCP/UDP ports (empty = any standard port)."),
        "excluded_paths": array(of: string("Path prefix excluded by RoE."), description: "Path prefixes excluded by RoE."),
        "valid_from": string("Optional ISO-8601 start timestamp."),
        "valid_until": string("Optional ISO-8601 expiration timestamp.")
    ]

    private static func schema(
        _ properties: [String: JSONValue],
        required: [String] = [],
        includeScope: Bool = false
    ) -> JSONValue {
        var merged = includeScope ? scopeProperties : [:]
        for (key, value) in properties { merged[key] = value }
        var object: [String: JSONValue] = [
            "type": .string("object"),
            "properties": .object(merged)
        ]
        if !required.isEmpty {
            object["required"] = .array(required.map { .string($0) })
        }
        return .object(object)
    }

    private static func string(_ description: String) -> JSONValue {
        .object(["type": .string("string"), "description": .string(description)])
    }

    private static func integer(_ description: String) -> JSONValue {
        .object(["type": .string("integer"), "description": .string(description)])
    }

    private static func boolean(_ description: String) -> JSONValue {
        .object(["type": .string("boolean"), "description": .string(description)])
    }

    private static func enumeration(_ values: [String], _ description: String) -> JSONValue {
        .object([
            "type": .string("string"),
            "enum": .array(values.map { .string($0) }),
            "description": .string(description)
        ])
    }

    private static func array(of items: JSONValue, description: String) -> JSONValue {
        .object([
            "type": .string("array"),
            "items": items,
            "description": .string(description)
        ])
    }

    private static func objectSchema(
        properties: [String: JSONValue],
        additionalProperties: JSONValue? = nil,
        description: String
    ) -> JSONValue {
        var object: [String: JSONValue] = [
            "type": .string("object"),
            "properties": .object(properties),
            "description": .string(description)
        ]
        if let additionalProperties { object["additionalProperties"] = additionalProperties }
        return .object(object)
    }

    private static func scanSourcesSchema() -> JSONValue {
        let source = objectSchema(
            properties: [
                "tool": .object([
                    "type": .string("string"),
                    "enum": .array([.string("nuclei"), .string("nmap"), .string("ffuf"), .string("katana"), .string("httpx")]),
                    "description": .string("Saved scanner output format.")
                ]),
                "content": string("Raw saved output text."),
                "label": string("Optional operator label for this source.")
            ],
            description: "One saved scanner output.",
            required: ["tool", "content"]
        )
        return .object([
            "type": .string("array"),
            "minItems": .number(1),
            "items": source,
            "description": .string("Saved Nuclei, Nmap, ffuf, Katana, or HTTPX outputs to correlate.")
        ])
    }

    private static func objectSchema(
        properties: [String: JSONValue],
        description: String,
        required: [String]
    ) -> JSONValue {
        var object: [String: JSONValue] = [
            "type": .string("object"),
            "properties": .object(properties),
            "description": .string(description)
        ]
        if !required.isEmpty { object["required"] = .array(required.map { .string($0) }) }
        return .object(object)
    }
}

/// Exact MCP `CallToolResult` envelope used by the native stdio server. Keeping it in
/// WorkbenchCore makes the success and error shapes testable alongside the tool catalog.
public enum MCPCallToolResult {
    public static func success(_ payload: [String: Any]) -> [String: Any] {
        envelope(payload, isError: false)
    }

    public static func failure(_ message: String) -> [String: Any] {
        envelope(["ok": false, "error": message], isError: true)
    }

    private static func envelope(_ payload: [String: Any], isError: Bool) -> [String: Any] {
        let data = (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data("{}".utf8)
        let text = String(decoding: data, as: UTF8.self)
        return [
            "content": [["type": "text", "text": text]],
            "structuredContent": payload,
            "isError": isError
        ]
    }
}

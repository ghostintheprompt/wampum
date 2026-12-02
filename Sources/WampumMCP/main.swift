import Foundation
import WorkbenchCore

/// Native Swift JSON-RPC 2.0 stdio MCP server exposing Wampum's scope-gated and offline security tools.
let toolDefinitions: [[String: Any]] = [
    ["name": "wampum_scope_check", "description": "Authorize a target URL/host/port/path against an RoE scope, CIDR/port/path rules, and protected government TLD gate."],
    ["name": "wampum_audit_jwt", "description": "Offline JWT header, claim, key-header (jku/x5u/jwk/x5c/kid), and clock-skew analyzer (claim values redacted)."],
    ["name": "wampum_scan_bundle", "description": "Offline JS/HTTP bundle exposure scanner (credentials redacted, sourcemaps, stack traces, debug flags, GraphQL, internal hosts)."],
    ["name": "wampum_audit_headers", "description": "Passive HTTP response security-header, wildcard-CORS, cookie-flag, banner, and redirect auditor."],
    ["name": "wampum_calculate_cvss", "description": "Deterministic FIRST.org CVSS v3.1 Base Score calculator and 39-CWE OWASP Web/API/LLM Top 10 mapper."],
    ["name": "wampum_finding_gate", "description": "Deterministic security-claim lint checking premature severity, self-assigned CVEs, invented taxonomy, and unbacked impact claims."],
    ["name": "wampum_triage_cname", "description": "Classify dangling CNAME reclaimability vs non-reclaimable DNS hygiene."],
    ["name": "wampum_artex_plan", "description": "Derive deduplicated, noise-governed 5-stage exploration intents from RoE scope and discovered assets without executing binaries."],
    ["name": "wampum_plan_recon", "description": "Build and validate a fail-closed scope-gated CLI command plan (nmap, ffuf, subfinder, gau, httpx, katana, nuclei, dalfox, sqlmap) without executing it."],
    ["name": "wampum_import_report", "description": "Validate and sanitize saved recon/proxy output (gau, httpx, nuclei, katana, dalfox, ffuf, nmap, semgrep, caido, mitmproxy) against RoE scope."]
]

func writeJSON(_ dict: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]) else { return }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0A]))
}

func makeScope(from args: [String: Any]) -> AuthorizedScope {
    let hosts = (args["allowed_domains"] as? [String]) ?? (args["scope"] as? [String]) ?? []
    let cidrs = (args["allowed_cidrs"] as? [String]) ?? []
    let ports = (args["allowed_ports"] as? [Int]) ?? []
    let excluded = (args["excluded_paths"] as? [String]) ?? []
    let validFrom = args["valid_from"] as? String
    let validUntil = args["valid_until"] as? String
    return AuthorizedScope(hosts, allowedCIDRs: cidrs, allowedPorts: ports, excludedPaths: excluded, validFrom: validFrom, validUntil: validUntil)
}

while let line = readLine() {
    let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty { continue }
    guard trimmed.utf8.count <= 34_000_000,
          let reqData = trimmed.data(using: .utf8),
          let req = (try? JSONSerialization.jsonObject(with: reqData)) as? [String: Any] else {
        continue
    }
    let reqID: Any = req["id"] ?? NSNull()
    let method = (req["method"] as? String) ?? ""
    let params = (req["params"] as? [String: Any]) ?? [:]

    if method == "initialize" {
        writeJSON([
            "jsonrpc": "2.0",
            "id": reqID,
            "result": [
                "protocolVersion": "2025-03-26",
                "capabilities": ["tools": [:]],
                "serverInfo": ["name": "WampumMCP", "version": "2.2.0"]
            ]
        ])
        continue
    }
    if method == "ping" {
        writeJSON(["jsonrpc": "2.0", "id": reqID, "result": [:]])
        continue
    }
    if method == "tools/list" {
        writeJSON(["jsonrpc": "2.0", "id": reqID, "result": ["tools": toolDefinitions]])
        continue
    }
    if method == "tools/call" {
        let name = (params["name"] as? String) ?? ""
        let args = (params["arguments"] as? [String: Any]) ?? [:]

        do {
            let resultPayload: [String: Any]
            switch name {
            case "wampum_scope_check":
                let scope = makeScope(from: args)
                let rawTarget = (args["target"] as? String) ?? ""
                let urlStr = rawTarget.contains("://") ? rawTarget : "https://\(rawTarget)"
                guard let url = URL(string: urlStr) else {
                    throw WorkbenchError.invalid("Malformed target URL.")
                }
                let scheme = url.scheme?.lowercased()
                let port = (args["port"] as? Int) ?? url.port ?? (rawTarget.contains("://") ? (scheme == "http" ? 80 : 443) : nil)
                let path = args["path"] as? String
                do {
                    let host = try scope.authorize(url, explicitPort: port, explicitPath: path)
                    resultPayload = ["allowed": true, "authorized_host": host]
                } catch {
                    resultPayload = ["allowed": false, "reason": error.localizedDescription]
                }

            case "wampum_audit_jwt":
                let token = (args["token"] as? String) ?? ""
                let rep = try JWTInspector.inspect(token)
                resultPayload = [
                    "ok": true,
                    "algorithm": rep.algorithm,
                    "signature_present": rep.signaturePresent,
                    "expiration": rep.expiration.rawValue,
                    "issues": rep.issues.map { ["code": $0.code, "severity": $0.severity.rawValue, "title": $0.title, "detail": $0.detail] },
                    "playbook": rep.testPlaybook
                ]

            case "wampum_scan_bundle":
                let content = (args["content"] as? String) ?? ""
                let exposures = BundleExposureScanner.scan(content)
                resultPayload = [
                    "ok": true,
                    "count": exposures.count,
                    "exposures": exposures.map { ["id": $0.ruleID, "cwe": $0.cwe, "severity": $0.severity, "match_redacted": $0.redactedMatch] }
                ]

            case "wampum_audit_headers":
                let status = (args["status"] as? Int) ?? 200
                let headers = (args["headers"] as? [String: String]) ?? [:]
                let isHTTPS = (args["is_https"] as? Bool) ?? true
                let obs = PassiveHTTPHeaderAuditor.audit(status: status, headers: headers, isHTTPS: isHTTPS)
                resultPayload = [
                    "ok": true,
                    "observations": obs.map { ["code": $0.code, "cwe": $0.cwe, "severity": $0.severity, "detail": $0.detail] }
                ]

            case "wampum_calculate_cvss":
                let vector = (args["vector"] as? String) ?? ""
                let cwe = (args["cwe"] as? String) ?? "CWE-200"
                let calc = try CVSSv31.calculate(vector)
                let owasp = OWASPCompliance.map(cwe: cwe)
                resultPayload = [
                    "ok": true,
                    "vector": calc.vector,
                    "base_score": calc.baseScore,
                    "severity": calc.severity,
                    "owasp_web": owasp.owaspWeb2021,
                    "owasp_api": owasp.owaspAPI2023,
                    "owasp_llm": owasp.owaspLLM2025
                ]

            case "wampum_finding_gate":
                let text = (args["claim"] as? String) ?? (args["text"] as? String) ?? ""
                let verdict = FindingGate.review(text)
                resultPayload = [
                    "ok": true,
                    "blocked": verdict.blocked,
                    "summary": verdict.summary,
                    "issues": verdict.issues.map { ["rule": $0.rule, "level": $0.level.rawValue, "message": $0.message] }
                ]

            case "wampum_triage_cname":
                let host = (args["subdomain"] as? String) ?? ""
                let cname = (args["cname_target"] as? String) ?? ""
                let resolves = !((args["nxdomain"] as? Bool) ?? true)
                let verdict = TakeoverProbe.classify(host: host, cnameTarget: cname, targetResolves: resolves, body: "")
                resultPayload = [
                    "host": verdict.host,
                    "cname": verdict.cnameTarget,
                    "confidence": verdict.confidence.rawValue,
                    "service": verdict.service.isEmpty ? "none" : verdict.service,
                    "detail": verdict.detail
                ]

            case "wampum_artex_plan":
                let scope = makeScope(from: args)
                try scope.validate()
                var state = ArtexWorkflow.DualGraphState(
                    governor: .init(
                        maxIntentsPerSession: (args["max_intents"] as? Int) ?? 20,
                        maxNoiseBudget: (args["max_noise"] as? Int) ?? 40
                    )
                )
                if let rawOrigins = args["http_origins"] as? [String] {
                    for orig in rawOrigins {
                        if let u = URL(string: orig), let h = u.host {
                            _ = state.upsertAsset(.init(kind: .httpOrigin, host: h, value: orig), scope: scope)
                        }
                    }
                }
                if let rawEndpoints = args["endpoint_shapes"] as? [String] {
                    for ep in rawEndpoints {
                        if let u = URL(string: ep), let h = u.host {
                            _ = state.upsertAsset(.init(kind: .endpointShape, host: h, value: ep), scope: scope)
                        }
                    }
                }
                let intents = state.proposeNextIntents(scope: scope)
                resultPayload = [
                    "ok": true,
                    "assets": state.assets.count,
                    "intents": intents.map { [
                        "id": $0.id,
                        "stage": $0.stage.rawValue,
                        "tool": $0.tool,
                        "target": $0.target,
                        "noise": $0.noiseUnits,
                        "state": $0.state.rawValue,
                        "rationale": $0.rationale
                    ] }
                ]

            case "wampum_plan_recon":
                let scope = makeScope(from: args)
                let toolRaw = ((args["tool"] as? String) ?? "httpx").lowercased()
                guard let tool = ReconControl.Tool(rawValue: toolRaw) else {
                    throw WorkbenchError.invalid("Unsupported tool: \(toolRaw)")
                }
                let target = (args["target"] as? String) ?? ""
                let extra = (args["extra_args"] as? [String]) ?? []
                let tpl = args["template_path"] as? String
                let exec = ReconControl.detect(tool) ?? URL(fileURLWithPath: "/usr/bin/true")
                let plan = try ReconControl.plan(tool: tool, executable: exec, target: target, extraArgs: extra, scope: scope, templatePath: tpl)
                resultPayload = [
                    "ok": true,
                    "status": "planned_only_awaiting_operator_approval",
                    "tool": plan.tool.rawValue,
                    "arguments": plan.arguments,
                    "targets": plan.receipt.targets,
                    "argument_sha256": plan.receipt.argumentSHA256
                ]

            case "wampum_import_report":
                let scope = makeScope(from: args)
                let format = ((args["format"] as? String) ?? "gau").lowercased()
                let content = (args["content"] as? String) ?? ""
                let data = Data(content.utf8)
                let sourceHash = ToolReceipt.hash(data)
                let count: Int
                switch format {
                case "gau": count = try GauImport.results(from: data, scope: scope).count
                case "httpx": count = try HTTPXImport.results(from: data, scope: scope).count
                case "nuclei": count = try NucleiImport.results(from: data, scope: scope).count
                case "katana": count = try KatanaImport.results(from: data, scope: scope).count
                case "dalfox": count = try DalfoxImport.results(from: data, scope: scope).count
                case "ffuf": count = try FfufImport.results(from: data).count
                case "nmap": count = try NmapImport.results(from: data).count
                case "semgrep": count = try SemgrepImport.findings(from: data).count
                case "caido", "mitmproxy": count = try ProxyExportImport.results(from: data, source: format, scope: scope).count
                default: throw WorkbenchError.invalid("Unsupported format: \(format)")
                }
                resultPayload = ["ok": true, "format": format, "sanitized_records": count, "source_sha256": sourceHash]

            default:
                throw WorkbenchError.invalid("Unknown MCP tool: \(name)")
            }
            writeJSON(["jsonrpc": "2.0", "id": reqID, "result": resultPayload])
        } catch {
            writeJSON(["jsonrpc": "2.0", "id": reqID, "result": ["ok": false, "error": error.localizedDescription]])
        }
        continue
    }

    writeJSON(["jsonrpc": "2.0", "id": reqID, "error": ["code": -32601, "message": "Unknown method: \(method)"]])
}

import Foundation
import WorkbenchCore

/// Native Swift JSON-RPC 2.0 stdio MCP server exposing Wampum's scope-gated and offline security tools.
let toolDefinitions: [[String: Any]] = WampumMCPToolCatalog.jsonDefinitions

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

func scanSources(from args: [String: Any]) throws -> [ScanSource] {
    guard let raw = args["sources"] as? [[String: Any]], !raw.isEmpty else {
        throw WorkbenchError.invalid("sources must be a non-empty array.")
    }
    return try raw.map { item in
        guard let toolName = (item["tool"] as? String)?.lowercased(),
              let tool = ScanSourceTool(rawValue: toolName) else {
            throw WorkbenchError.invalid("Each source needs a tool of nuclei, nmap, ffuf, katana, or httpx.")
        }
        guard let content = item["content"] as? String else {
            throw WorkbenchError.invalid("Each source needs raw saved output content.")
        }
        return ScanSource(tool: tool, data: Data(content.utf8), label: (item["label"] as? String) ?? "")
    }
}

func synthesizerSignals(from args: [String: Any]) throws -> [ExploitChainSynthesizer.Signal] {
    guard let raw = args["signals"] as? [[String: Any]] else { return [] }
    return try raw.map { item in
        guard let sourceRaw = item["source"] as? String,
              let source = ExploitChainSynthesizer.SignalSource(rawValue: sourceRaw) else {
            throw WorkbenchError.invalid("Each signal needs a source of correlation, authMatrix, jwtInspector, probeAnalyzer, or oobCorrelator.")
        }
        guard let kindRaw = item["kind"] as? String,
              let kind = ExploitChainSynthesizer.SignalKind(rawValue: kindRaw) else {
            throw WorkbenchError.invalid("Each signal needs a valid redacted signal kind.")
        }
        guard let host = item["host"] as? String, !host.isEmpty,
              let target = item["target"] as? String, !target.isEmpty else {
            throw WorkbenchError.invalid("Each signal needs a host and target.")
        }
        let tier = (item["tier"] as? String).flatMap { ProbeResponseAnalyzer.ConfidenceTier(rawValue: $0) }
        return ExploitChainSynthesizer.Signal(
            id: "",
            source: source,
            kind: kind,
            host: host,
            target: target,
            title: (item["title"] as? String) ?? "\(kind.rawValue) signal",
            detail: (item["detail"] as? String) ?? "",
            tier: tier,
            cwe: item["cwe"] as? String,
            evidenceIDs: (item["evidence_ids"] as? [String]) ?? []
        )
    }
}


func isoDate(_ raw: String?) -> Date? {
    guard let raw, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = fractional.date(from: raw) { return date }
    let standard = ISO8601DateFormatter()
    standard.formatOptions = [.withInternetDateTime]
    return standard.date(from: raw)
}

func oobProbes(from args: [String: Any]) throws -> [OOBSignalCorrelator.ProbeReference] {
    guard let raw = args["probes"] as? [[String: Any]], !raw.isEmpty else {
        throw WorkbenchError.invalid("probes must be a non-empty array of registered canaries.")
    }
    return try raw.map { item in
        guard let probeID = item["probe_id"] as? String,
              let sourceRaw = item["source"] as? String,
              let source = OOBSignalCorrelator.Source(rawValue: sourceRaw),
              let kindRaw = item["kind"] as? String,
              let kind = OOBSignalCorrelator.BlindKind(rawValue: kindRaw),
              let canary = item["canary_id"] as? String,
              let host = item["host"] as? String,
              let target = item["target"] as? String else {
            throw WorkbenchError.invalid("Each OOB probe needs probe_id, source, kind, canary_id, host, and target.")
        }
        return try OOBSignalCorrelator.ProbeReference(
            id: item["id"] as? String,
            probeID: probeID,
            source: source,
            kind: kind,
            canaryID: canary,
            host: host,
            target: target,
            method: (item["method"] as? String) ?? "GET",
            cwe: item["cwe"] as? String,
            evidenceIDs: (item["evidence_ids"] as? [String]) ?? []
        )
    }
}

func jsonObject<T: Encodable>(_ value: T) throws -> Any {
    let data = try JSONEncoder().encode(value)
    return try JSONSerialization.jsonObject(with: data)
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

            case "wampum_correlate_scans":
                let scope = makeScope(from: args)
                try scope.validate()
                let sources = try scanSources(from: args)
                let corpus = try ScanIngest.corpus(from: sources, scope: scope)
                let report = AttackPathCorrelation.correlate(corpus)
                resultPayload = [
                    "ok": true,
                    "hosts": corpus.allHosts.count,
                    "observations": corpus.observationCount,
                    "source_count": sources.count,
                    "correlation": try jsonObject(report)
                ]

            case "wampum_plan_lead_probes":
                let scope = makeScope(from: args)
                try scope.validate()
                let sources = try scanSources(from: args)
                let corpus = try ScanIngest.corpus(from: sources, scope: scope)
                let plan = try LeadProbePlanner.plan(
                    corpus: corpus,
                    scope: scope,
                    maxLeads: (args["max_leads"] as? Int) ?? 20
                )
                resultPayload = [
                    "ok": true,
                    "source_count": sources.count,
                    "plan": try jsonObject(plan)
                ]

            case "wampum_mutate_probe":
                let scope = makeScope(from: args)
                try scope.validate()
                let template = PayloadMutator.Template(
                    method: (args["method"] as? String) ?? "GET",
                    urlTemplate: (args["url_template"] as? String) ?? "",
                    headerNames: (args["header_names"] as? [String]) ?? [],
                    jsonBody: args["json_body"] as? String
                )
                let plan = try PayloadMutator.plan(
                    template: template,
                    scope: scope,
                    maxMutations: (args["max_mutations"] as? Int) ?? 32
                )
                resultPayload = [
                    "ok": true,
                    "plan": try jsonObject(plan)
                ]

            case "wampum_plan_auth_matrix":
                let scope = makeScope(from: args)
                try scope.validate()
                let sources = try scanSources(from: args)
                let corpus = try ScanIngest.corpus(from: sources, scope: scope)
                let graph = AttackPathCorrelation.correlate(corpus).graph
                let roles = try AuthContextMatrix.RolePersona.standard()
                let plan = try AuthContextMatrix.plan(
                    graph: graph,
                    roles: roles,
                    scope: scope,
                    objectIDs: (args["object_ids"] as? [String]) ?? ["1", "2"],
                    maxCells: (args["max_cells"] as? Int) ?? 256
                )
                resultPayload = [
                    "ok": true,
                    "source_count": sources.count,
                    "plan": try jsonObject(plan)
                ]

            case "wampum_audit_graphql":
                let scope = makeScope(from: args)
                try scope.validate()
                let endpoint = GraphQLAuditor.Endpoint(
                    url: (args["endpoint"] as? String) ?? "",
                    production: (args["production"] as? Bool) ?? false
                )
                let introspection = (args["introspection"] as? String).map { Data($0.utf8) }
                let traffic = (args["traffic"] as? String).map { Data($0.utf8) }
                let audit = try GraphQLAuditor.audit(
                    endpoint: endpoint,
                    introspection: introspection,
                    traffic: traffic,
                    scope: scope,
                    objectIDs: (args["object_ids"] as? [String]) ?? ["1", "2"],
                    maxOperations: (args["max_operations"] as? Int) ?? 40
                )
                resultPayload = [
                    "ok": true,
                    "audit": try jsonObject(audit)
                ]

            case "wampum_correlate_oob":
                let scope = makeScope(from: args)
                try scope.validate()
                guard let interactions = args["interactions"] as? String else {
                    throw WorkbenchError.invalid("interactions must be raw interactsh-client JSONL.")
                }
                let probes = try oobProbes(from: args)
                let now = Date()
                let start = isoDate(args["window_start"] as? String)
                    ?? isoDate(scope.validFrom)
                    ?? now.addingTimeInterval(-86_400)
                let end = isoDate(args["window_end"] as? String)
                    ?? isoDate(scope.validUntil)
                    ?? now
                guard start <= end else {
                    throw WorkbenchError.invalid("OOB correlation window start must not be after its end.")
                }
                let report = try OOBSignalCorrelator.correlate(
                    interactionData: Data(interactions.utf8),
                    probes: probes,
                    scope: scope,
                    window: DateInterval(start: start, end: end),
                    now: now
                )
                resultPayload = [
                    "ok": true,
                    "report": try jsonObject(report),
                    "chain_signals": try jsonObject(report.chainSignals())
                ]

            case "wampum_ingest_flows":
                let scope = makeScope(from: args)
                try scope.validate()
                guard let rawFormat = (args["format"] as? String)?.lowercased(),
                      let format = LiveFlowIngestor.Source(rawValue: rawFormat) else {
                    throw WorkbenchError.invalid("format must be har, caido, mitmproxy, or burp.")
                }
                guard let content = args["content"] as? String else {
                    throw WorkbenchError.invalid("content must be the raw flow export text.")
                }
                let now = Date()
                let start = isoDate(args["window_start"] as? String)
                let end = isoDate(args["window_end"] as? String)
                var window: DateInterval?
                if start != nil || end != nil {
                    let lower = start ?? isoDate(scope.validFrom) ?? now.addingTimeInterval(-86_400)
                    let upper = end ?? isoDate(scope.validUntil) ?? now
                    guard lower <= upper else {
                        throw WorkbenchError.invalid("Flow window start must not be after its end.")
                    }
                    window = DateInterval(start: lower, end: upper)
                }
                let report = try LiveFlowIngestor.ingest(
                    data: Data(content.utf8),
                    format: format,
                    scope: scope,
                    window: window,
                    now: now
                )
                resultPayload = [
                    "ok": true,
                    "report": try jsonObject(report),
                    "correlation": try jsonObject(report.correlation())
                ]

            case "wampum_verify_bundle":
                guard let rawPath = args["bundle_path"] as? String,
                      !rawPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw WorkbenchError.invalid("bundle_path must point to a local attestation bundle directory.")
                }
                let bundle = URL(fileURLWithPath: rawPath, isDirectory: true)
                let verification = try AttestationBundleVerifier.verify(bundleDirectory: bundle)
                resultPayload = [
                    "ok": true,
                    "verification": try jsonObject(verification)
                ]

            case "wampum_synthesize_chains":
                let scope = makeScope(from: args)
                try scope.validate()
                let sources = try scanSources(from: args)
                let corpus = try ScanIngest.corpus(from: sources, scope: scope)
                let correlation = AttackPathCorrelation.correlate(corpus)
                let synthesis = try ExploitChainSynthesizer.synthesize(
                    graph: correlation.graph,
                    paths: correlation.paths,
                    signals: synthesizerSignals(from: args),
                    scope: scope,
                    maxChains: (args["max_chains"] as? Int) ?? 20
                )
                resultPayload = [
                    "ok": true,
                    "source_count": sources.count,
                    "synthesis": try jsonObject(synthesis)
                ]

            default:
                throw WorkbenchError.invalid("Unknown MCP tool: \(name)")
            }
            writeJSON([
                "jsonrpc": "2.0",
                "id": reqID,
                "result": MCPCallToolResult.success(resultPayload)
            ])
        } catch {
            writeJSON([
                "jsonrpc": "2.0",
                "id": reqID,
                "result": MCPCallToolResult.failure(error.localizedDescription)
            ])
        }
        continue
    }

    writeJSON(["jsonrpc": "2.0", "id": reqID, "error": ["code": -32601, "message": "Unknown method: \(method)"]])
}

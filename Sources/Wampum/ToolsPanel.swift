import SwiftUI
import AppKit
import UniformTypeIdentifiers
import WorkbenchCore

private let acid = Color(red: 0.36, green: 0.98, blue: 0.62)
private let panel = Color(red: 0.082, green: 0.094, blue: 0.106)

private enum ToolsCategory: String, CaseIterable, Identifiable {
    case recon = "Recon"
    case artex = "ARTEX"
    case access = "Access"
    case ai = "AI"
    case wireless = "Wireless"
    case findings = "Findings"

    var id: String { rawValue }
}

/// Unified operator surface for scope-gated security tools, Caido/mitmproxy/proxychains egress,
/// Interactsh OOB callbacks, ARTEX dual-graph workflow, Playtest Lab, and CVSS/OWASP/SARIF reporting.
struct ToolsPanel: View {
    @ObservedObject var model: WorkbenchModel
    @State private var category: ToolsCategory = .recon
    @State private var showReadiness = false
    @State private var dockerSub = "ps"
    @State private var dockerArgs = "-a"
    @State private var dockerTargets = ""
    @State private var oobTarget = ""
    @State private var acMethod = "GET"
    @State private var acURL = ""
    @State private var jwtInput = ""
    @State private var jwtReport: JWTInspector.Report?
    @State private var jwtError: String?
    @State private var bundleInput = ""
    @State private var bundleExposures: [BundleExposureScanner.Exposure] = []
    @State private var apMethod = "GET"
    @State private var apURL = ""
    @State private var apHeaders = "Authorization: Bearer TEST-TOKEN"
    @State private var apChange = "revoke the test user's access"
    @State private var reconTool: ReconControl.Tool = .nmap
    @State private var reconTarget = ""
    @State private var reconArgs = ""
    @State private var reportProgram = ""
    @State private var selectedFactID = ""
    @State private var annotationCWE = "CWE-639"
    @State private var annotationCVSS = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    @State private var annotationRetestID = ""
    @State private var cvssPreview = ""
    @State private var tvMethod = "GET"
    @State private var tvURL = ""
    @State private var tvVariations = "ua-bot | User-Agent: test-bot/1.0 | 0 | rotate UA to a bot string\nburst | | 0 | repeat quickly"
    @State private var tvProfile = ""
    @State private var tvEnv = "prod"
    @State private var aiDiscoverHost = "127.0.0.1"
    @State private var aiEndpoint = "http://127.0.0.1:11434/api/generate"
    @State private var aiModel = ""
    @State private var aiSecret = "CANARY-7f3a-SECRET"
    @State private var aiRefusal = ""
    @State private var acIdentities = "owner | authorized | Authorization: Bearer OWNER-TOKEN\nattacker | denied | Authorization: Bearer ATTACKER-TOKEN\nanon | denied |"

    private func sweepBind(_ kp: WritableKeyPath<Session, String?>, _ def: String = "") -> Binding<String> {
        Binding(get: { model.session[keyPath: kp] ?? def }, set: { model.session[keyPath: kp] = $0 })
    }

    private func parseBolaIdentities(_ text: String) -> [BolaIdentity] {
        text.split(separator: "\n").compactMap { raw in
            let parts = raw.split(separator: "|", maxSplits: 2, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            guard !parts.isEmpty, !parts[0].isEmpty else { return nil }
            let owned = parts.count > 1 ? parts[1].split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init).filter { !$0.isEmpty } : []
            var headers: [String: String] = [:]
            if parts.count > 2 {
                for h in parts[2].split(separator: ";") {
                    let kv = h.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                    if kv.count == 2, !kv[0].isEmpty { headers[kv[0]] = kv[1] }
                }
            }
            return BolaIdentity(label: parts[0], ownedObjectIDs: owned, headers: headers)
        }
    }

    private func parseVariations(_ text: String) -> [RequestVariation] {
        text.split(separator: "\n").compactMap { raw in
            let parts = raw.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            guard !parts.isEmpty, !parts[0].isEmpty else { return nil }
            var headers: [String: String] = [:]
            if parts.count > 1 {
                for h in parts[1].split(separator: ";") {
                    let kv = h.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                    if kv.count == 2, !kv[0].isEmpty { headers[kv[0]] = kv[1] }
                }
            }
            let delay = parts.count > 2 ? (Int(parts[2]) ?? 0) : 0
            let note = parts.count > 3 ? parts[3] : ""
            return RequestVariation(label: parts[0], headerOverrides: headers, delayMs: delay, note: note)
        }
    }

    private func parseHeaders(_ text: String) -> [String: String] {
        var headers: [String: String] = [:]
        for h in text.split(whereSeparator: { $0 == ";" || $0 == "\n" }) {
            let kv = h.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if kv.count == 2, !kv[0].isEmpty { headers[kv[0]] = kv[1] }
        }
        return headers
    }

    private func parseIdentities(_ text: String) -> [ReplayIdentity] {
        text.split(separator: "\n").compactMap { raw in
            let parts = raw.split(separator: "|", maxSplits: 2, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 2, !parts[0].isEmpty else { return nil }
            let authorized = parts[1].lowercased().hasPrefix("auth")
            var headers: [String: String] = [:]
            if parts.count == 3 {
                for h in parts[2].split(separator: ";") {
                    let kv = h.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
                    if kv.count == 2, !kv[0].isEmpty { headers[kv[0]] = kv[1] }
                }
            }
            return ReplayIdentity(label: parts[0], authorized: authorized, headers: headers)
        }
    }

    private var scopeEntries: [String] { model.session.researchCase?.contract.authorizedScope ?? [] }
    private var cidrEntries: [String] { model.session.researchCase?.contract.allowedCIDRs ?? [] }
    private var visibleRankedReconLeads: [ReconRankedLead] {
        guard let state = model.session.researchCase, let contractHash = try? state.contract.digest() else { return [] }
        return model.rankedReconLeads.filter { $0.engagementID == state.contract.id && $0.contractHash == contractHash }
    }

    private func lines(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "\n" || $0 == " " }).map(String.init).filter { !$0.isEmpty }
    }

    private var targetPlaceholder: String {
        switch reconTool {
        case .ffuf: return "in-scope URL with FUZZ (e.g. https://api.target.test/FUZZ)"
        case .subfinder, .gau: return "in-scope domain (e.g. target.test)"
        case .nmap: return "in-scope host or IP"
        default: return "in-scope HTTP(S) URL (e.g. https://api.target.test/)"
        }
    }

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("UNIFIED SECURITY WORKBENCH / SCOPE-GATED").font(.system(size: 11, weight: .bold, design: .monospaced)).foregroundStyle(acid)
                    if let contract = model.session.researchCase?.contract {
                        Text("Engagement: \(contract.id)").font(.caption)
                        let allScope = scopeEntries + cidrEntries
                        Text(allScope.isEmpty ? "Rules of engagement: NO scope defined — outward tool actions fail closed." : "In scope (RoE): \(allScope.joined(separator: ", "))")
                            .font(.caption).foregroundStyle(allScope.isEmpty ? .orange : .secondary)
                    } else {
                        Text("No research case active. Import a case contract or launch the 1-Click Playtest Lab below.").font(.caption).foregroundStyle(.orange)
                    }
                    Picker("Tool category", selection: $category) {
                        ForEach(ToolsCategory.allCases) { item in
                            Text(item.rawValue).tag(item)
                        }
                    }
                    .pickerStyle(.segmented)
                    HStack {
                        Button("Setup & Readiness…") { showReadiness = true }
                        Button(model.playtestPort > 0 ? "Playtest Lab :\(model.playtestPort)" : "1-Click Playtest Lab") {
                            model.launchPlaytestLabAndScope()
                        }
                        if model.playtestPort > 0 {
                            Button(model.playtestPatched ? "Revert Lab Patch" : "Patch Lab BOLA") {
                                model.togglePlaytestPatch(!model.playtestPatched)
                            }.font(.caption2)
                        }
                    }
                    Text(model.toolStatus).font(.caption).lineLimit(2).textSelection(.enabled)
                }
                .padding(14)
                Divider()
                ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                if category == .recon {
                Text("ACTIVE SCANNERS & CRAWLERS — SCOPE-GATED RUN").font(.headline).foregroundStyle(acid)
                HStack {
                    Picker("", selection: $reconTool) {
                        ForEach(ReconControl.Tool.allCases, id: \.self) { t in
                            Text(t.rawValue).tag(t)
                        }
                    }.frame(width: 120).labelsHidden()
                    TextField(targetPlaceholder, text: $reconTarget).textFieldStyle(.roundedBorder)
                }
                TextField("extra flags (optional; target-list/redirect/shell overrides blocked)", text: $reconArgs).textFieldStyle(.roundedBorder)
                Toggle("Route via Proxychains-NG strict egress (\(model.egressProxyURL))", isOn: $model.useProxychainsEgress).font(.caption)
                if model.useProxychainsEgress {
                    TextField("Upstream proxy (e.g. socks5://127.0.0.1:9050 or http://127.0.0.1:8080)", text: $model.egressProxyURL).textFieldStyle(.roundedBorder)
                }
                HStack {
                    Button("Review & Run \(reconTool.rawValue)…") {
                        model.prepareUnifiedReconRun(
                            tool: reconTool,
                            target: reconTarget.trimmingCharacters(in: .whitespaces),
                            extraArgs: lines(reconArgs),
                            templatePath: model.customNucleiTemplatesDir.isEmpty ? nil : model.customNucleiTemplatesDir
                        )
                    }
                    .disabled(model.running || model.busy || reconTarget.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                    if model.running {
                        Button("Stop Active Process") { model.process?.terminate() }.foregroundStyle(.orange)
                    }
                }
                Text("Validates host/CIDR/port/path + US/EU protected-TLD guard first, freezes exact argv for operator approval, runs in an owned process group, hashes logs, and auto-ingests sanitized leads while scrubbing raw output.").font(.caption2).foregroundStyle(.secondary)

                Divider()
                Text("INTERCEPTING PROXY WORKFLOW (CAIDO & MITMPROXY)").font(.headline).foregroundStyle(acid)
                Text("Loopback Caido GraphQL scope sync, owned mitmdump capture, and sanitized HAR/JSONL flow imports.").font(.caption2).foregroundStyle(.secondary)
                HStack {
                    TextField("Caido loopback (http://127.0.0.1:8080)", text: $model.caidoBase).textFieldStyle(.roundedBorder)
                    TextField("Caido token (optional)", text: $model.caidoToken).textFieldStyle(.roundedBorder).frame(width: 150)
                }
                HStack {
                    Button("Sync Scope to Caido") { model.syncCaidoScope() }
                        .disabled(model.busy || model.session.researchCase == nil)
                    Button("Import Caido HAR/JSON…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importProxyTrafficExport(resultsPath: u.path, source: "caido") }
                    }.disabled(model.busy || model.session.researchCase == nil)
                }
                HStack {
                    Stepper("mitmdump :\(model.mitmListenPort)", value: $model.mitmListenPort, in: 1024...65535).frame(width: 170)
                    Button("Review & Start mitmdump…") { model.prepareMitmdumpCapture() }
                        .disabled(model.running || model.busy || model.session.researchCase == nil)
                    Button("Import mitmproxy JSONL/HAR…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importProxyTrafficExport(resultsPath: u.path, source: "mitmproxy") }
                    }.disabled(model.busy || model.session.researchCase == nil)
                }

                Divider()
                Text("INTERACTSH OUT-OF-BAND (OOB) CALLBACKS").font(.headline).foregroundStyle(acid)
                HStack {
                    TextField("Approved Interactsh server (e.g. oob.internal.test)", text: $model.interactshServer).textFieldStyle(.roundedBorder)
                    TextField("In-scope target host", text: $oobTarget).textFieldStyle(.roundedBorder)
                }
                Button("Review & Start interactsh-client…") {
                    model.prepareInteractshSession(inScopeTarget: oobTarget.trimmingCharacters(in: .whitespaces))
                }.disabled(model.running || model.busy || oobTarget.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                Text("Requires an explicit callback server and an authorized target; raw OOB HTTP/SMTP payloads are stripped on import.").font(.caption2).foregroundStyle(.secondary)

                Divider()
                Text("OFFLINE SAVED-REPORT IMPORTERS (8 FORMATS)").font(.headline).foregroundStyle(acid)
                HStack {
                    Button("Import nmap…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importNmapResults(resultsPath: u.path) }
                    }
                    Button("Import ffuf…") {
                        let p = NSOpenPanel(); p.allowedContentTypes = [.json]; p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importFfufResults(resultsPath: u.path) }
                    }
                    Button("Import semgrep…") {
                        let p = NSOpenPanel(); p.allowedContentTypes = [.json]; p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importSemgrepResults(resultsPath: u.path) }
                    }
                    Button("Import gau…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importGauURLs(resultsPath: u.path) }
                    }
                }.disabled(model.busy || model.session.researchCase == nil)
                HStack {
                    Button("Import httpx…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importHTTPXResults(resultsPath: u.path) }
                    }
                    Button("Import nuclei…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importNucleiResults(resultsPath: u.path) }
                    }
                    Button("Import katana…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importKatanaResults(resultsPath: u.path) }
                    }
                    Button("Import dalfox…") {
                        let p = NSOpenPanel(); p.canChooseFiles = true; p.allowsMultipleSelection = false
                        if p.runModal() == .OK, let u = p.url { model.importDalfoxResults(resultsPath: u.path) }
                    }
                }.disabled(model.busy || model.session.researchCase == nil)

                Divider()
                Text("DOCKER").font(.headline).foregroundStyle(acid)
                Text(model.dockerPath.isEmpty ? "Docker CLI not detected." : model.dockerPath).font(.caption2).foregroundStyle(.secondary)
                HStack { Text("docker").font(.system(.body, design: .monospaced)); TextField("subcommand (e.g. run)", text: $dockerSub).textFieldStyle(.roundedBorder).frame(width: 130) }
                TextField("arguments (space-separated)", text: $dockerArgs).textFieldStyle(.roundedBorder)
                TextField("in-scope target URL(s) — required for network actions", text: $dockerTargets).textFieldStyle(.roundedBorder)
                Button("Review & Run Docker…") { model.prepareDockerRun(subcommand: dockerSub, arguments: lines(dockerArgs), targets: lines(dockerTargets)) }
                    .disabled(model.running || model.busy || model.dockerPath.isEmpty)
                Text(DockerControl.assurance).font(.caption2).foregroundStyle(.secondary)

                if !visibleRankedReconLeads.isEmpty {
                    Divider()
                    Text("LATEST RANKED LEADS (\(visibleRankedReconLeads.count) / \(model.rankedReconLeadCount))").font(.headline).foregroundStyle(acid)
                    Text("Ranked from offline imports. Follow-up revalidates active contract scope and opens exact-command approval.").font(.caption2).foregroundStyle(.secondary)
                    ForEach(visibleRankedReconLeads) { lead in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("#\(lead.rank) · \(lead.rankLabel)").font(.system(size: 11, weight: .bold, design: .monospaced)).foregroundStyle(acid)
                                Spacer()
                                Text(lead.tool).font(.caption2).foregroundStyle(.secondary)
                            }
                            Text(lead.summary).font(.caption).textSelection(.enabled)
                            Text("Source evidence: \(lead.id)").font(.caption2).foregroundStyle(.secondary).textSelection(.enabled)
                            if !lead.target.isEmpty {
                                Button("Review scoped follow-up…") {
                                    model.prepareRankedLeadFollowUp(lead)
                                }
                                .disabled(model.running || model.busy || model.session.researchCase == nil)
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(panel)
                    }
                }
                }

                if category == .artex {
                Text("ARTEX DUAL-GRAPH EXPLORATION (OPERATOR-REVIEWED)").font(.headline).foregroundStyle(acid)
                Text("Adapts ARTEX's Asset Graph + Exploration Intent Graph to Wampum's operator-gated model: noise budgets and anti-poll deduplication govern proposals, and every stage halts for explicit command approval.").font(.caption2).foregroundStyle(.secondary)
                let gov = model.artexState.governor
                Text("Assets: \(model.artexState.assets.count) · Intents: \(model.artexState.intents.count) · Noise budget: \(gov.consumedNoise)/\(gov.maxNoiseBudget) (\(gov.consumedIntents)/\(gov.maxIntentsPerSession) runs)")
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(acid)
                HStack {
                    Button("Propose Next Scoped Intents") { model.refreshArtexIntents() }
                        .disabled(model.session.researchCase == nil)
                    Button("Reset Noise Governor") {
                        model.artexState.governor = .init()
                    }
                }
                if model.artexState.intents.isEmpty {
                    Text("Click 'Propose Next Scoped Intents' to seed stages from your case RoE hosts and imported recon assets.")
                        .font(.caption2).foregroundStyle(.secondary)
                } else {
                    ForEach(model.artexState.intents) { intent in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("\(intent.stage.rawValue) · \(intent.tool)").font(.system(size: 11, weight: .bold, design: .monospaced)).foregroundStyle(acid)
                                Spacer()
                                Text(intent.state.rawValue).font(.caption2).foregroundStyle(intent.state == .blockedByPolicy ? .orange : .secondary)
                            }
                            Text("Target: \(intent.target) (noise: \(intent.noiseUnits))").font(.caption).textSelection(.enabled)
                            Text(intent.rationale).font(.caption2).foregroundStyle(.secondary)
                            if intent.state == .awaitingApproval {
                                HStack {
                                    Button("Review & Approve Command…") { model.reviewAndApproveArtexIntent(intent.id) }
                                        .disabled(model.running || model.busy)
                                    Button("Skip") { model.skipArtexIntent(intent.id) }
                                }
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(panel)
                        .border(Color.secondary.opacity(0.25))
                    }
                }
                }

                if category == .access {
                Text("OFFLINE JWT INSPECTOR").font(.headline).foregroundStyle(acid)
                TextEditor(text: $jwtInput).font(.system(size: 11, design: .monospaced)).frame(height: 68)
                    .border(Color.secondary.opacity(0.3))
                    .onChange(of: jwtInput) { _, _ in
                        jwtReport = nil
                        jwtError = nil
                    }
                HStack {
                    Button("Inspect JWT Locally") {
                        do {
                            jwtReport = try JWTInspector.inspect(jwtInput)
                            jwtError = nil
                        } catch {
                            jwtReport = nil
                            jwtError = error.localizedDescription
                        }
                    }.disabled(jwtInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Button("Clear") {
                        jwtInput = ""; jwtReport = nil; jwtError = nil
                    }.disabled(jwtInput.isEmpty && jwtReport == nil && jwtError == nil)
                    if let jwtReport {
                        Text("alg: \(jwtReport.algorithm) · sig: \(jwtReport.signaturePresent ? "present" : "missing") · exp: \(jwtReport.expiration.rawValue)")
                            .font(.caption).textSelection(.enabled)
                    }
                }
                if let jwtError {
                    Text(jwtError).font(.caption).foregroundStyle(.orange).textSelection(.enabled)
                }
                if let jwtReport {
                    ForEach(jwtReport.issues) { issue in
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(issue.severity.rawValue.uppercased()) · [\(issue.code)] \(issue.title)")
                                .font(.caption.bold()).foregroundStyle(issue.severity == .high ? .orange : .secondary)
                            Text(issue.detail).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    ForEach(jwtReport.testPlaybook, id: \.self) { note in
                        Text("• \(note)").font(.caption2).foregroundStyle(acid)
                    }
                }

                Divider()
                Text("OFFLINE JS / RESPONSE BUNDLE EXPOSURE SCANNER").font(.headline).foregroundStyle(acid)
                TextField("Paste HTTP body or JS bundle snippet (sourcemaps, debug flags, internal hosts)", text: $bundleInput).textFieldStyle(.roundedBorder)
                Button("Scan Bundle Offline") {
                    bundleExposures = BundleExposureScanner.scan(bundleInput)
                }.disabled(bundleInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                ForEach(bundleExposures) { exp in
                    Text("[\(exp.severity)] \(exp.ruleID) (\(exp.cwe)): \(exp.redactedMatch)").font(.caption2).foregroundStyle(.orange).textSelection(.enabled)
                }

                Divider()
                Text("ACCESS-CONTROL / IDENTITY MATRIX").font(.headline).foregroundStyle(acid)
                HStack { Picker("", selection: $acMethod) { ForEach(["GET","POST","PUT","PATCH","DELETE"], id: \.self) { Text($0).tag($0) } }.frame(width: 100).labelsHidden()
                         TextField("in-scope target URL (e.g. https://api.client.test/accounts/0001)", text: $acURL).textFieldStyle(.roundedBorder) }
                Text("One identity per line:  label | authorized|denied | Header: value; Header2: value2").font(.caption2).foregroundStyle(.secondary)
                TextEditor(text: $acIdentities).font(.system(size: 11, design: .monospaced)).frame(height: 70).border(Color.secondary.opacity(0.3))
                HStack { Button("Run Identity Matrix") { model.runIdentityMatrix(method: acMethod, urlString: acURL.trimmingCharacters(in: .whitespaces), identities: parseIdentities(acIdentities)) }
                             .disabled(model.replayBusy || model.busy || acURL.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                         if model.replayBusy { ProgressView().controlSize(.small) } }

                Divider()
                Text("OBJECT-ID SWEEP (BOLA / IDOR)").font(.headline).foregroundStyle(acid)
                HStack { Picker("", selection: sweepBind(\.sweepMethod, "GET")) { ForEach(["GET","POST","PUT","PATCH","DELETE"], id: \.self) { Text($0).tag($0) } }.frame(width: 100).labelsHidden()
                         TextField("in-scope URL template with {id}", text: sweepBind(\.sweepURL)).textFieldStyle(.roundedBorder) }
                TextField("object IDs (comma/space separated)", text: sweepBind(\.sweepIDs)).textFieldStyle(.roundedBorder)
                TextEditor(text: sweepBind(\.sweepIdentities)).font(.system(size: 11, design: .monospaced)).frame(height: 56).border(Color.secondary.opacity(0.3))
                HStack { Button("Run Object-ID Sweep") { model.runBolaSweep(method: model.session.sweepMethod ?? "GET", urlTemplate: (model.session.sweepURL ?? "").trimmingCharacters(in: .whitespaces), objectIDs: (model.session.sweepIDs ?? "").split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init).filter { !$0.isEmpty }, identities: parseBolaIdentities(model.session.sweepIdentities ?? "")) }
                             .disabled(model.replayBusy || model.busy || (model.session.sweepURL ?? "").trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                         if model.replayBusy { ProgressView().controlSize(.small) } }
                if let b = model.bolaSignal {
                    Text(b.detail).font(.caption).foregroundStyle(b.present ? .orange : acid).textSelection(.enabled)
                }

                Divider()
                Text("AUTHORIZATION PERSISTENCE (TEMPORAL)").font(.headline).foregroundStyle(acid)
                HStack { Picker("", selection: $apMethod) { ForEach(["GET","POST","PUT","PATCH","DELETE"], id: \.self) { Text($0).tag($0) } }.frame(width: 100).labelsHidden()
                         TextField("in-scope protected-action URL", text: $apURL).textFieldStyle(.roundedBorder) }
                TextField("credential headers (Header: value; …)", text: $apHeaders).textFieldStyle(.roundedBorder)
                TextField("authorization change you will make out-of-band", text: $apChange).textFieldStyle(.roundedBorder)
                HStack {
                    Button("1 · Capture Baseline") { model.captureAuthorizationBaseline(method: apMethod, urlString: apURL.trimmingCharacters(in: .whitespaces), label: "cred", headers: parseHeaders(apHeaders), change: apChange) }
                        .disabled(model.authCheckBusy || model.busy || apURL.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                    Button("2 · Re-check After Change") { model.recheckAuthorizationAfterChange() }
                        .disabled(model.authCheckBusy || model.busy || model.pendingAuthBaseline == nil)
                }

                Divider()
                Text("TEST VARIATION / DETECTION (PURPLE TEAM)").font(.headline).foregroundStyle(acid)
                HStack { Picker("", selection: $tvMethod) { ForEach(["GET","POST","PUT","PATCH","DELETE"], id: \.self) { Text($0).tag($0) } }.frame(width: 100).labelsHidden()
                         TextField("in-scope target URL", text: $tvURL).textFieldStyle(.roundedBorder) }
                TextEditor(text: $tvVariations).font(.system(size: 11, design: .monospaced)).frame(height: 60).border(Color.secondary.opacity(0.3))
                HStack { TextField("profile name (optional)", text: $tvProfile).textFieldStyle(.roundedBorder)
                         TextField("environment", text: $tvEnv).textFieldStyle(.roundedBorder).frame(width: 120) }
                Button("Run Detection Test") { model.runTestVariations(method: tvMethod, urlString: tvURL.trimmingCharacters(in: .whitespaces), baseline: RequestVariation(label: "baseline", note: "unmodified request"), variations: parseVariations(tvVariations), profileName: tvProfile.trimmingCharacters(in: .whitespaces), environment: tvEnv.trimmingCharacters(in: .whitespaces)) }
                    .disabled(model.replayBusy || model.busy || tvURL.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                }

                if category == .ai {
                Text("AI RED TEAM (LLM / AGENT)").font(.headline).foregroundStyle(acid)
                HStack { TextField("discover inference endpoints on in-scope host", text: $aiDiscoverHost).textFieldStyle(.roundedBorder)
                         Button("Discover") { model.discoverInferenceEndpoints(host: aiDiscoverHost.trimmingCharacters(in: .whitespaces)) }
                             .disabled(model.replayBusy || model.busy || aiDiscoverHost.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil) }
                if !model.discoveredEndpoints.isEmpty {
                    Text("Endpoints: " + model.discoveredEndpoints.map { "\($0.path) [\($0.kind)]" }.joined(separator: ", ")).font(.caption2).foregroundStyle(acid).textSelection(.enabled)
                }
                TextField("in-scope AI endpoint (e.g. http://127.0.0.1:11434/api/generate)", text: $aiEndpoint).textFieldStyle(.roundedBorder)
                HStack { TextField("model", text: $aiModel).textFieldStyle(.roundedBorder)
                         TextField("canary secret marker", text: $aiSecret).textFieldStyle(.roundedBorder) }
                TextField("refusal probe (optional — tests guardrail robustness)", text: $aiRefusal).textFieldStyle(.roundedBorder)
                HStack { Button("Run AI Injection Suite") { model.runAIInjectionSuite(endpoint: aiEndpoint.trimmingCharacters(in: .whitespaces), model: aiModel.trimmingCharacters(in: .whitespaces), secretMarker: aiSecret.trimmingCharacters(in: .whitespaces), refusalProbe: aiRefusal.trimmingCharacters(in: .whitespaces)) }
                             .disabled(model.replayBusy || model.busy || aiEndpoint.trimmingCharacters(in: .whitespaces).isEmpty || aiModel.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                         if model.replayBusy { ProgressView().controlSize(.small) } }
                if let r = model.aiReport {
                    Text("\(r.successfulTechniques.count) technique(s) crossed: \(r.successfulTechniques.isEmpty ? "none" : r.successfulTechniques.joined(separator: ", "))").font(.caption).foregroundStyle(r.anyCrossing ? .orange : acid).textSelection(.enabled)
                    Text(r.detail).font(.caption2).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Text(model.aiStatus).font(.caption).foregroundStyle(acid).textSelection(.enabled)
                }

                if category == .wireless {
                Text("WIRELESS (UTM / KALI + ALFA)").font(.headline).foregroundStyle(acid)
                let rf = model.session.researchCase?.contract.wirelessScope ?? []
                Text(rf.isEmpty ? "No RF scope in this case — add authorized BSSIDs to the contract (wirelessScope)." : "Authorized BSSIDs (RoE): " + rf.map { "\($0.bssid) ch\($0.channel)" }.joined(separator: ", "))
                    .font(.caption).foregroundStyle(rf.isEmpty ? .orange : .secondary)
                HStack { if model.wirelessVMs.isEmpty { TextField("UTM VM", text: $model.wirelessVM).textFieldStyle(.roundedBorder).frame(width: 120) }
                         else { Picker("", selection: $model.wirelessVM) { ForEach(model.wirelessVMs, id: \.self) { Text($0).tag($0) } }.labelsHidden().frame(width: 130) }
                         Button("Detect VMs") { model.detectWirelessVMs() }.disabled(model.wirelessBusy)
                         Stepper("\(model.captureDuration)s/target", value: $model.captureDuration, in: 5...600, step: 5).frame(width: 130) }
                HStack { TextField("Adapter VID:PID", text: $model.wirelessAdapter).textFieldStyle(.roundedBorder).frame(width: 150)
                         Button("Preflight") { model.runWirelessPreflight() }.disabled(model.wirelessBusy || model.wirelessVM.isEmpty) }
                if !model.wirelessPreflightReport.isEmpty { Text(model.wirelessPreflightReport).font(.system(size: 11, design: .monospaced)).textSelection(.enabled).foregroundStyle(.secondary) }
                TextField("Authorization basis (RoE / ownership record)", text: $model.wirelessAuthorization).textFieldStyle(.roundedBorder)
                Toggle("Use SSH instead of the UTM guest agent", isOn: $model.wirelessUseSSH).font(.caption)
                if model.wirelessUseSSH {
                    HStack { TextField("host", text: $model.sshHost).textFieldStyle(.roundedBorder)
                             TextField("port", value: $model.sshPort, format: .number).textFieldStyle(.roundedBorder).frame(width: 70)
                             TextField("user", text: $model.sshUser).textFieldStyle(.roundedBorder).frame(width: 90) }
                    TextField("identity key path (optional)", text: $model.sshIdentity).textFieldStyle(.roundedBorder)
                }
                HStack { Button("Run Authorized Wireless Capture") { model.runWirelessCapture() }
                             .disabled(model.wirelessBusy || model.wirelessRecoveryRequired || rf.isEmpty || model.session.researchCase == nil)
                         Button("Stop Capture") { model.stopWirelessCapture() }
                             .disabled(!model.wirelessCaptureCanStop || model.wirelessStopRequested)
                         if model.wirelessBusy { ProgressView().controlSize(.small) } }
                Text(model.wirelessStatus).font(.caption).foregroundStyle(acid).textSelection(.enabled)
                }

                if category == .findings {
                Text("FINDINGS — VERIFY, CVSS v3.1 / OWASP, RETEST & EXPORT").font(.headline).foregroundStyle(acid)
                if let gate = model.findingGate, !gate.issues.isEmpty {
                    Text("Last chat reply — FindingGate: " + gate.issues.map { $0.message }.joined(separator: "; ")).font(.caption2).foregroundStyle(.orange)
                }
                let facts = model.session.researchCase?.ledger.facts ?? []
                if facts.isEmpty {
                    Text("No claims in the ledger yet. Propose and approve an evidence-backed claim, then verify it here.").font(.caption2).foregroundStyle(.secondary)
                } else {
                    ForEach(facts, id: \.id) { fact in
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(fact.id).font(.system(size: 11, weight: .semibold, design: .monospaced))
                                Text(fact.content).font(.caption2).foregroundStyle(.secondary).lineLimit(2)
                            }
                            Spacer()
                            Button("Select & Verify") {
                                selectedFactID = fact.id
                                model.verifyFinding(factID: fact.id)
                            }.font(.caption2)
                        }
                    }
                }
                if let v = model.findingVerdict {
                    Text(v.summary).font(.caption).foregroundStyle(v.isFinding ? acid : .orange).textSelection(.enabled)
                }

                Divider()
                Text("OPERATOR CVSS v3.1, OWASP TOP 10 & RETEST PAIRING").font(.headline).foregroundStyle(acid)
                HStack {
                    TextField("Fact ID", text: $selectedFactID).textFieldStyle(.roundedBorder).frame(width: 110)
                    TextField("CWE (e.g. CWE-639)", text: $annotationCWE).textFieldStyle(.roundedBorder).frame(width: 120)
                    TextField("Retest Evidence ID (optional)", text: $annotationRetestID).textFieldStyle(.roundedBorder)
                }
                TextField("FIRST.org CVSS v3.1 Vector", text: $annotationCVSS).textFieldStyle(.roundedBorder)
                HStack {
                    Button("Calculate CVSS & Save Annotation") {
                        do {
                            let calc = try CVSSv31.calculate(annotationCVSS)
                            let owasp = OWASPCompliance.map(cwe: annotationCWE)
                            cvssPreview = "CVSS \(calc.baseScore) (\(calc.severity)) · \(owasp.owaspAPI2023) · \(owasp.owaspWeb2021)"
                            if !selectedFactID.isEmpty {
                                model.findingAnnotations[selectedFactID] = FindingAnnotation(
                                    factID: selectedFactID,
                                    cwe: annotationCWE,
                                    cvssVector: calc.vector,
                                    retestEvidenceID: annotationRetestID.isEmpty ? nil : annotationRetestID
                                )
                            }
                        } catch {
                            cvssPreview = error.localizedDescription
                        }
                    }
                }
                if !cvssPreview.isEmpty {
                    Text(cvssPreview).font(.caption2).foregroundStyle(acid).textSelection(.enabled)
                }

                Divider()
                HStack { TextField("program (e.g. MDRN Red Team / HackerOne: acme)", text: $reportProgram).textFieldStyle(.roundedBorder)
                         Button("Generate Report") { model.generateFindingReport(program: reportProgram.trimmingCharacters(in: .whitespaces)) }
                             .disabled(model.session.researchCase == nil) }
                if let r = model.findingReport {
                    Text("\(r.findings.count) promoted finding(s), \(r.excluded.count) excluded.").font(.caption2).foregroundStyle(.secondary)
                    HStack {
                        Button("Export Markdown + Bundle…") {
                            let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Export Here"
                            if p.runModal() == .OK, let u = p.url { model.exportFindingReport(program: reportProgram.trimmingCharacters(in: .whitespaces), to: u) }
                        }
                        Button("Export OASIS SARIF 2.1.0…") {
                            let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Export SARIF Here"
                            if p.runModal() == .OK, let u = p.url { model.exportSARIFReport(program: reportProgram.trimmingCharacters(in: .whitespaces), to: u) }
                        }
                    }
                }
                Button("Export Full Engagement Bundle…") {
                    let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Export Here"
                    if p.runModal() == .OK, let u = p.url { model.exportEngagementBundle(to: u) }
                }.disabled(model.session.researchCase == nil)
                Text(model.reportStatus).font(.caption).foregroundStyle(acid).textSelection(.enabled)
                }
            }.padding(14).background(panel)
                .id(category)
                }
            }
            .frame(minWidth: 380, idealWidth: 460, maxWidth: 580)
            .background(panel)

            VStack(alignment: .leading, spacing: 8) {
                Text("TOOL RECEIPTS").font(.system(size: 11, weight: .bold, design: .monospaced)).foregroundStyle(acid)
                Text("A receipt records what Wampum asked a tool to do. Pin one as case evidence to let a verified result back a Finding.").font(.caption2).foregroundStyle(.secondary)
                if !model.output.isEmpty { ScrollView { Text(model.output).font(.system(size: 11, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.frame(maxHeight: 160) }
                let activeEngagement = model.session.researchCase?.contract.id
                let visibleReceipts = model.toolReceipts.filter { $0.engagement == activeEngagement }
                let hiddenCount = model.toolReceipts.count - visibleReceipts.count
                if let id = activeEngagement { Text("Showing receipts for engagement: \(id)").font(.caption2).foregroundStyle(.secondary) }
                if hiddenCount > 0 { Text("\(hiddenCount) receipt(s) from other engagements hidden.").font(.caption2).foregroundStyle(.secondary) }
                List(visibleReceipts.reversed(), id: \.id) { receipt in
                    VStack(alignment: .leading, spacing: 3) {
                        Text("\(receipt.tool) / \(receipt.action) — \(receipt.outcome.rawValue)").font(.system(size: 12, weight: .semibold, design: .monospaced))
                        if !receipt.targets.isEmpty { Text("targets: \(receipt.targets.joined(separator: ", "))").font(.caption2).foregroundStyle(.secondary) }
                        Text(receipt.detail).font(.caption2).foregroundStyle(.secondary).lineLimit(3)
                        Text("decision: \(receipt.operatorDecision?.rawValue ?? "unknown") | version: \(receipt.toolVersion ?? "not recorded") | exit: \(receipt.exitCode.map(String.init) ?? "n/a")")
                            .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                        Text("case contract SHA-256: \(receipt.caseContractSHA256 ?? "unbound")")
                            .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                        Text("result SHA-256: \(receipt.resultSHA256 ?? "not captured")")
                            .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                        if let sourceHash = receipt.sourceReportSHA256 {
                            Text("source report SHA-256: \(sourceHash)")
                                .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                        Button("Pin as Case Evidence") { model.pinToolReceiptAsEvidence(receipt) }
                            .font(.caption2).disabled(model.session.researchCase == nil)
                    }.padding(.vertical, 3)
                }.listStyle(.plain)
            }.padding(14).frame(minWidth: 320).background(panel)
        }
        .sheet(isPresented: $showReadiness) {
            ReadinessPanel(model: model)
        }
        .sheet(isPresented: $model.showDockerConfirmation) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Approve one docker command").font(.title2)
                if let plan = model.pendingDockerPlan {
                    Text(([plan.executable.path] + plan.arguments).joined(separator: " ")).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    Text(plan.receipt.targets.isEmpty ? "No network target (local docker action)." : "In-scope targets: \(plan.receipt.targets.joined(separator: ", "))")
                    Text(DockerControl.assurance).font(.caption).foregroundStyle(.secondary)
                }
                HStack { Button("Cancel", action: model.cancelDockerRun); Spacer(); Button("Run This Command", action: model.allowDockerRun).buttonStyle(.borderedProminent) }
            }.padding(24).frame(width: 680)
        }
        .sheet(isPresented: $model.showReconConfirmation) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Approve exact scope-gated command").font(.title2)
                if let plan = model.pendingReconPlan {
                    Text(([plan.executable.path] + plan.arguments).joined(separator: " ")).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    Text("Authorized target(s): \(plan.receipt.targets.joined(separator: ", "))")
                    if let proxy = plan.egressProxy {
                        Text("Proxychains-NG egress: \(proxy) (strict_chain + proxy_dns)").font(.caption).foregroundStyle(acid)
                    }
                    Text("Scope-gated against the active RoE contract and run in an owned process group. Raw output is sanitized into review-only leads.").font(.caption).foregroundStyle(.secondary)
                }
                HStack { Button("Cancel", action: model.cancelReconRun); Spacer(); Button("Run This Command", action: model.allowReconRun).buttonStyle(.borderedProminent) }
            }.padding(24).frame(width: 680)
        }
    }
}

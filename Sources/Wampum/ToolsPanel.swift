import SwiftUI
import AppKit
import UniformTypeIdentifiers
import WorkbenchCore

private enum ReconSubTab: String, CaseIterable, Identifiable {
    case scanners = "Scanners"
    case planner = "ARTEX Planner"
    case proxies = "Proxies & OOB"
    case imports = "Import & Leads"
    case docker = "Docker"
    var id: String { rawValue }
}

private enum AccessSubTab: String, CaseIterable, Identifiable {
    case tokens = "Tokens, Headers & Bundles"
    case sweeps = "Identity & BOLA"
    case matrix = "Auth Context Matrix"
    case temporal = "Temporal & Detection"
    var id: String { rawValue }
}

private enum AISubTab: String, CaseIterable, Identifiable {
    case swarm = "Swarm (Red vs Blue)"
    case probes = "Endpoint & Injection Probes"
    var id: String { rawValue }
}

struct ToolsPanel: View {
    @ObservedObject var model: WorkbenchModel
    var activeSurface: WorkbenchSurface = .recon
    var showReceiptsDrawer: Bool = true

    @State private var reconSubTab: ReconSubTab = .scanners
    @State private var accessSubTab: AccessSubTab = .tokens
    @State private var aiSubTab: AISubTab = .swarm
    @State private var selectedSwarmTier: AdversarialSwarm.Tier = .tier1Bola
    @State private var importFormat = "auto"
    @State private var liveFlowFormat: LiveFlowIngestor.Source = .har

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
    @State private var headerURLInput = ""
    @State private var headerRawInput = ""
    @State private var headerIsHTTPS = true
    @State private var newClaimID = ""
    @State private var newClaimText = ""
    @State private var selectedEvidenceIDs: Set<String> = []
    @State private var attachScoringOnApprove = true
    @State private var retestURL = ""
    @State private var retestHeaders = ""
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
    @State private var tvVariations = "ua-bot | User-Agent: test-bot/1.0 | 0 | rotate UA\nburst | | 0 | immediate repeat"
    @State private var tvProfile = ""
    @State private var tvEnv = "staging"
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
        case .ffuf: return "https://api.target.test/FUZZ"
        case .subfinder, .gau: return "target.test"
        case .nmap: return "target.test or 10.20.0.10"
        default: return "https://api.target.test/"
        }
    }

    private func authMatrixTarget(_ plan: AuthContextMatrix.Plan, id: String) -> AuthContextMatrix.Target? {
        plan.targets.first { $0.id == id }
    }

    private func authMatrixCell(_ plan: AuthContextMatrix.Plan, id: String) -> AuthContextMatrix.Cell? {
        plan.cells.first { $0.id == id }
    }

    private func authMatrixSignal(_ comparisonID: String) -> AuthContextMatrix.Signal? {
        model.activeAuthMatrixAnalysis?.signals.first { $0.comparisonID == comparisonID }
    }

    private func authMatrixPath(_ target: AuthContextMatrix.Target?) -> String {
        guard let target else { return "unknown target" }
        let concrete = target.urlTemplate
            .replacingOccurrences(of: "{id}", with: "1")
            .replacingOccurrences(of: "{redacted}", with: "1")
        return URLComponents(string: concrete)?.path ?? target.urlTemplate
    }

    private func differentialLabel(_ kind: AuthContextMatrix.DifferentialKind) -> String {
        switch kind {
        case .horizontalPrivilegeEscalation: return "BOLA / IDOR"
        case .verticalPrivilegeEscalation: return "BFLA"
        case .brokenTokenRevocation: return "Broken revocation"
        }
    }

    private func confidenceTone(_ tier: ProbeResponseAnalyzer.ConfidenceTier?) -> StatusPill.Tone {
        switch tier {
        case .confirmedSignal: return .danger
        case .ambiguous: return .warn
        case .noise: return .neutral
        case nil: return .neutral
        }
    }

    private func priorityTone(_ priority: AttackPathCorrelation.Priority) -> StatusPill.Tone {
        switch priority {
        case .critical, .high: return .danger
        case .medium: return .warn
        case .low: return .info
        case .informational: return .neutral
        }
    }

    private func chainSignalSource(_ signalID: String) -> String {
        if signalID.hasPrefix("auth:") { return "AuthContextMatrix" }
        if signalID.hasPrefix("jwt:") { return "JWTInspector" }
        if signalID.hasPrefix("probe:") { return "ProbeResponseAnalyzer" }
        if signalID.hasPrefix("oob:") { return "OOBSignalCorrelator" }
        return "Correlation"
    }

    private func chainSignalSourceTone(_ source: String) -> StatusPill.Tone {
        switch source {
        case "AuthContextMatrix": return .danger
        case "ProbeResponseAnalyzer": return .warn
        case "OOBSignalCorrelator": return .danger
        case "JWTInspector": return .info
        default: return .neutral
        }
    }

    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                engagementBanner
                Rectangle().fill(WampumPalette.border).frame(height: 1)

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        switch activeSurface {
                        case .recon:
                            reconWorkspace
                        case .access:
                            accessWorkspace
                        case .swarm:
                            aiWorkspace
                        case .wireless:
                            wirelessWorkspace
                        case .findings:
                            findingsWorkspace
                        default:
                            reconWorkspace
                        }
                    }
                    .padding(16)
                    .frame(maxWidth: 920, alignment: .leading)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
            .frame(minWidth: 480, maxWidth: .infinity, maxHeight: .infinity)

            if showReceiptsDrawer {
                Rectangle().fill(WampumPalette.border).frame(width: 1)
                receiptsDrawer
            }
        }
        .background(WampumPalette.canvas)
        .sheet(isPresented: $model.showDockerConfirmation) { dockerApprovalSheet }
        .sheet(isPresented: $model.showReconConfirmation) { reconApprovalSheet }
    }

    // MARK: - Top Engagement Banner

    private var engagementBanner: some View {
        HStack(spacing: 12) {
            Image(systemName: activeSurface.icon)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(WampumPalette.accent)

            Text(activeSurface.rawValue)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(WampumPalette.textPrimary)

            if model.session.researchCase?.contract != nil {
                let allScope = scopeEntries + cidrEntries
                StatusPill(
                    text: allScope.isEmpty ? "No Outbound Scope" : "RoE: \(allScope.joined(separator: ", "))",
                    tone: allScope.isEmpty ? .warn : .ok,
                    icon: "checkmark.shield"
                )
            } else {
                StatusPill(text: "No Case Contract", tone: .warn, icon: "exclamationmark.triangle")
            }

            Spacer()

            if model.session.researchCase == nil {
                Button("New Engagement…") { model.showNewEngagementSheet = true }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                Button("Import JSON…", action: model.importResearchContract)
                    .controlSize(.small)
            }
            if model.playtestPort == 0 {
                Button("1-Click Playtest Lab") {
                    model.launchPlaytestLabAndScope()
                }
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(WampumPalette.sidebar)
    }

    // MARK: - 1. Recon Workspace

    private var reconWorkspace: some View {
        VStack(alignment: .leading, spacing: 14) {
            SubTabBar(tabs: ReconSubTab.allCases, selection: $reconSubTab, label: { $0.rawValue })

            switch reconSubTab {
            case .scanners:
                WorkbenchCard(
                    "Active Scanner & Crawler Execution",
                    subtitle: "Validates RoE host/CIDR/port/path + protected TLDs, freezes exact argv for approval, and scrubs raw output into sanitized leads.",
                    icon: "bolt.shield"
                ) {
                    HStack(spacing: 8) {
                        Picker("Tool", selection: $reconTool) {
                            ForEach(ReconControl.Tool.allCases, id: \.self) { t in
                                Text(t.rawValue).tag(t)
                            }
                        }
                        .labelsHidden()
                        .frame(width: 125)
                        TextField(targetPlaceholder, text: $reconTarget)
                            .font(.system(size: 12.5, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }

                    TextField("Extra CLI flags (optional)", text: $reconArgs)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)

                    HStack(spacing: 12) {
                        Toggle("Proxychains-NG strict egress", isOn: $model.useProxychainsEgress)
                            .font(.system(size: 12))
                        if model.useProxychainsEgress {
                            TextField("socks5://127.0.0.1:9050", text: $model.egressProxyURL)
                                .font(.system(size: 12, design: .monospaced))
                                .textFieldStyle(.roundedBorder)
                        }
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
                        .buttonStyle(.borderedProminent)
                        .disabled(model.running || model.busy || reconTarget.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)

                        if model.running {
                            Button("Stop Process") { model.process?.terminate() }
                                .foregroundStyle(WampumPalette.amber)
                        }
                    }
                }

            case .planner:
                artexWorkspace

            case .proxies:
                WorkbenchCard("Caido Loopback Sync", subtitle: "Synchronizes active RoE hosts to a local Caido GraphQL listener", icon: "arrow.triangle.2.circlepath") {
                    HStack(spacing: 8) {
                        TextField("http://127.0.0.1:8080", text: $model.caidoBase)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                        SecureField("Bearer token (optional)", text: $model.caidoToken)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 190)
                        Button("Sync Scope") { model.syncCaidoScope() }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.busy || model.session.researchCase == nil)
                    }
                }

                WorkbenchCard("Owned mitmdump Loopback Capture", subtitle: "Captures in-scope HTTP(S) flows on a local loopback listener", icon: "wave.3.right") {
                    HStack(spacing: 10) {
                        Stepper("Port \(model.mitmListenPort)", value: $model.mitmListenPort, in: 1024...65535)
                            .font(.system(size: 12, design: .monospaced))
                            .frame(width: 155)
                        Button("Review & Start mitmdump…") { model.prepareMitmdumpCapture() }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.running || model.busy || model.session.researchCase == nil)
                    }
                }

                WorkbenchCard("Interactsh Out-of-Band (OOB) Listener", subtitle: "Approved OOB callback polling with automatic HTTP/SMTP payload stripping", icon: "dot.radiowaves.left.and.right") {
                    HStack(spacing: 8) {
                        TextField("Approved OOB host (e.g. oob.internal.test)", text: $model.interactshServer)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                        TextField("In-scope target host", text: $oobTarget)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    Button("Review & Start interactsh-client…") {
                        model.prepareInteractshSession(inScopeTarget: oobTarget.trimmingCharacters(in: .whitespaces))
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.running || model.busy || oobTarget.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                }

            case .imports:
                WorkbenchCard(
                    "Import Saved Scanner or Proxy Report",
                    subtitle: "Offline, scope-checked ingestion with dual source-byte and sanitized-lead SHA-256 receipts.",
                    icon: "square.and.arrow.down"
                ) {
                    HStack(spacing: 10) {
                        Picker("Format", selection: $importFormat) {
                            Text("Auto-Detect Format").tag("auto")
                            Divider()
                            Text("nmap (XML / Grepable)").tag("nmap")
                            Text("ffuf (JSON)").tag("ffuf")
                            Text("nuclei (JSONL)").tag("nuclei")
                            Text("httpx (JSONL)").tag("httpx")
                            Text("katana (JSONL)").tag("katana")
                            Text("dalfox (JSON / JSONL)").tag("dalfox")
                            Text("gau (URL List)").tag("gau")
                            Text("semgrep (JSON)").tag("semgrep")
                            Divider()
                            Text("Caido (HAR / JSON / JSONL)").tag("caido")
                            Text("mitmproxy (HAR / JSONL)").tag("mitmproxy")
                        }
                        .frame(width: 240)

                        Button("Choose Report File…") {
                            let p = NSOpenPanel()
                            p.canChooseFiles = true
                            p.allowsMultipleSelection = false
                            if p.runModal() == .OK, let u = p.url {
                                model.importSavedReport(resultsPath: u.path, format: importFormat)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy || model.session.researchCase == nil)
                    }
                }

                WorkbenchCard(
                    "Live Flow Ingest",
                    subtitle: "Bounded HAR 1.2 / Caido / mitmproxy / Burp ingestion inside AuthorizedScope and the engagement window. Raw credential values, query values, cookies, API keys, and response bodies are discarded.",
                    icon: "waveform.path.ecg",
                    trailing: {
                        if model.liveFlowBusy { ProgressView().controlSize(.small) }
                    }
                ) {
                    HStack(spacing: 10) {
                        Picker("Format", selection: $liveFlowFormat) {
                            Text("HAR 1.2").tag(LiveFlowIngestor.Source.har)
                            Text("Caido JSON").tag(LiveFlowIngestor.Source.caido)
                            Text("mitmproxy JSONL").tag(LiveFlowIngestor.Source.mitmproxy)
                            Text("Burp XML").tag(LiveFlowIngestor.Source.burp)
                        }
                        .frame(width: 190)
                        Button("Choose Flow Export…") {
                            let p = NSOpenPanel()
                            p.canChooseFiles = true
                            p.allowsMultipleSelection = false
                            if p.runModal() == .OK, let u = p.url {
                                model.importLiveFlow(resultsPath: u.path, format: liveFlowFormat)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.liveFlowBusy || model.busy || model.session.researchCase == nil)
                        Text(model.liveFlowStatus)
                            .font(.system(size: 11))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .lineLimit(2)
                    }

                    if let report = model.activeLiveFlowReport {
                        HStack(spacing: 8) {
                            StatusPill(text: "\(report.flows.count) flow(s)", tone: .info)
                            StatusPill(text: "\(report.corpus.endpoints.count) endpoint(s)", tone: .neutral)
                            StatusPill(text: "\(report.graphQLOperations.count) GraphQL op(s)", tone: report.graphQLOperations.isEmpty ? .neutral : .warn)
                            StatusPill(text: "\(report.correlation().paths.count) path(s)", tone: .ok)
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text("Sanitized flows")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(WampumPalette.textMuted)
                            ForEach(Array(report.flows.prefix(12))) { flow in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(flow.displayTarget)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textPrimary)
                                        .textSelection(.enabled)
                                    Text("status \(flow.statusCode.map { String($0) } ?? "—") · auth \(flow.authHeaderNames.isEmpty ? "none" : flow.authHeaderNames.joined(separator: ", ")) · params \(flow.parameters.map(\.name).joined(separator: ", "))")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textMuted)
                                        .lineLimit(2)
                                }
                                .padding(7)
                                .background(WampumPalette.input)
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                        }

                        if !report.graphQLOperations.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("GraphQL operations")
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundStyle(WampumPalette.textMuted)
                                ForEach(Array(report.graphQLOperations.prefix(8))) { operation in
                                    Text("\(operation.kind.rawValue) \(operation.name) · depth \(operation.depth) · \(operation.sensitiveFields.count) sensitive field(s)")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textSecondary)
                                }
                            }
                        }

                        VStack(alignment: .leading, spacing: 4) {
                            Text("AuthContextMatrix persona hints")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(WampumPalette.textMuted)
                            ForEach(report.personaDiscovery) { hint in
                                Text("\(hint.role.rawValue) · \(hint.credentialStorage.rawValue) · headers \(hint.observedHeaderNames.isEmpty ? "none" : hint.observedHeaderNames.joined(separator: ", "))")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(WampumPalette.textSecondary)
                            }
                        }

                        HStack(spacing: 8) {
                            Button("Plan Auth Matrix from Flows") { model.planAuthMatrixFromLiveFlows() }
                                .disabled(model.authMatrixBusy || model.busy)
                            Button("Synthesize Chains from Flows") { model.synthesizeLiveFlowChains() }
                                .disabled(model.busy)
                            Spacer()
                        }
                        Text("\(model.authMatrixStatus) · \(model.exploitChainStatus)")
                            .font(.system(size: 10.5))
                            .foregroundStyle(WampumPalette.textMuted)
                            .lineLimit(2)
                    }
                }

                if visibleRankedReconLeads.isEmpty {
                    WorkbenchCard("Ranked Recon Leads", icon: "list.number") {
                        Text("No leads imported for the active case yet. Import a report above or execute a scoped scan.")
                            .font(.system(size: 12))
                            .foregroundStyle(WampumPalette.textSecondary)
                    }
                } else {
                    WorkbenchCard("Ranked Recon Leads (\(visibleRankedReconLeads.count) of \(model.rankedReconLeadCount))", icon: "list.number") {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(visibleRankedReconLeads) { lead in
                                HStack(alignment: .center, spacing: 10) {
                                    StatusPill(text: "#\(lead.rank) \(lead.rankLabel)", tone: .info)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(lead.summary)
                                            .font(.system(size: 12, design: .monospaced))
                                            .foregroundStyle(WampumPalette.textPrimary)
                                            .textSelection(.enabled)
                                        Text("\(lead.tool) · \(lead.id)")
                                            .font(.system(size: 10.5, design: .monospaced))
                                            .foregroundStyle(WampumPalette.textMuted)
                                    }
                                    Spacer()
                                    if !lead.target.isEmpty {
                                        Button("Follow-Up…") {
                                            model.prepareRankedLeadFollowUp(lead)
                                        }
                                        .controlSize(.small)
                                        .disabled(model.running || model.busy || model.session.researchCase == nil)
                                    }
                                }
                                .padding(9)
                                .background(WampumPalette.input)
                                .clipShape(RoundedRectangle(cornerRadius: 7))
                            }
                        }
                    }
                }

            case .docker:
                WorkbenchCard(
                    "Guarded Docker CLI",
                    subtitle: model.dockerPath.isEmpty ? "Docker CLI not detected" : model.dockerPath,
                    icon: "shippingbox"
                ) {
                    HStack(spacing: 8) {
                        Text("docker").font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                        TextField("subcommand (ps, run, inspect)", text: $dockerSub)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 150)
                        TextField("arguments (e.g. -a)", text: $dockerArgs)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    TextField("Authorized target URL(s) (required for network-capable subcommands)", text: $dockerTargets)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    Button("Review & Run Docker…") {
                        model.prepareDockerRun(subcommand: dockerSub, arguments: lines(dockerArgs), targets: lines(dockerTargets))
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.running || model.busy || model.dockerPath.isEmpty)
                }
            }
        }
    }

    // MARK: - 2. ARTEX Workspace

    private var artexWorkspace: some View {
        let gov = model.artexState.governor
        return VStack(alignment: .leading, spacing: 14) {
            WorkbenchCard(
                "ARTEX Dual-Graph Planner",
                subtitle: "Asset Graph + Exploration Intent Graph with NoiseGovernor budgets and per-stage command approval.",
                icon: "point.3.connected.trianglepath.dotted",
                trailing: {
                    StatusPill(text: "Noise \(gov.consumedNoise)/\(gov.maxNoiseBudget) · Runs \(gov.consumedIntents)/\(gov.maxIntentsPerSession)", tone: .info)
                }
            ) {
                HStack(spacing: 8) {
                    Button("Seed & Propose Scoped Intents") { model.refreshArtexIntents() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.session.researchCase == nil)
                    Button("Reset Noise Budget") { model.artexState.governor = .init() }
                    Spacer()
                    Text("\(model.artexState.assets.count) asset(s) · \(model.artexState.intents.count) intent(s)")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
            }

            if model.artexState.intents.isEmpty {
                WorkbenchCard("Proposed Intents", icon: "sparkles") {
                    Text("Click 'Seed & Propose Scoped Intents' with an active case to generate staged reconnaissance and verification intents.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
            } else {
                ForEach(model.artexState.intents) { intent in
                    WorkbenchCard(
                        "\(intent.stage.rawValue) · \(intent.tool)",
                        subtitle: intent.rationale,
                        icon: "arrow.right.circle",
                        trailing: {
                            StatusPill(
                                text: intent.state.rawValue,
                                tone: intent.state == .blockedByPolicy ? .danger : (intent.state == .awaitingApproval ? .warn : .ok)
                            )
                        }
                    ) {
                        HStack {
                            Text("Target: \(intent.target) · Cost: \(intent.noiseUnits) noise")
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(WampumPalette.textPrimary)
                                .textSelection(.enabled)
                            Spacer()
                            if intent.state == .awaitingApproval {
                                Button("Skip") { model.skipArtexIntent(intent.id) }
                                    .controlSize(.small)
                                Button("Approve Command…") { model.reviewAndApproveArtexIntent(intent.id) }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                    .disabled(model.running || model.busy)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - 3. Access Workspace

    private var accessWorkspace: some View {
        VStack(alignment: .leading, spacing: 14) {
            SubTabBar(tabs: AccessSubTab.allCases, selection: $accessSubTab, label: { $0.rawValue })

            switch accessSubTab {
            case .tokens:
                WorkbenchCard("Offline JWT Inspector", subtitle: "Zero-network header, algorithm, key-injection, and claim audit (claim values hidden)", icon: "key.horizontal") {
                    DarkTextEditor(text: $jwtInput, placeholder: "eyJhbGciOi...", minHeight: 74)
                        .onChange(of: jwtInput) { _, _ in jwtReport = nil; jwtError = nil }

                    HStack(spacing: 8) {
                        Button("Inspect Token") {
                            do {
                                let report = try JWTInspector.inspect(jwtInput)
                                jwtReport = report
                                jwtError = nil
                                model.recordJWTInspection(report)
                            } catch {
                                jwtReport = nil
                                jwtError = error.localizedDescription
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(jwtInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        Button("Clear") { jwtInput = ""; jwtReport = nil; jwtError = nil }
                            .disabled(jwtInput.isEmpty && jwtReport == nil && jwtError == nil)

                        if let jwtReport {
                            StatusPill(text: "alg: \(jwtReport.algorithm)", tone: jwtReport.algorithm.lowercased() == "none" ? .danger : .info)
                            StatusPill(text: jwtReport.signaturePresent ? "signed" : "unsigned", tone: jwtReport.signaturePresent ? .ok : .danger)
                            StatusPill(text: "exp: \(jwtReport.expiration.rawValue)", tone: .neutral)
                            StatusPill(text: "chain signal ready", tone: .info)
                        }
                    }

                    HStack(spacing: 8) {
                        TextField("Bind JWT posture to host (optional)", text: $model.jwtContextHost)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                        TextField("Bind to authorized target URL (optional)", text: $model.jwtContextTarget)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    Text("Only header/algorithm/claim posture is retained; the token is never stored in the session or a chain receipt.")
                        .font(.system(size: 10.5))
                        .foregroundStyle(WampumPalette.textMuted)

                    if let jwtError {
                        Text(jwtError).font(.system(size: 12)).foregroundStyle(WampumPalette.crimson)
                    }
                    if let jwtReport {
                        ForEach(jwtReport.issues) { issue in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    StatusPill(text: "\(issue.severity.rawValue.uppercased()) · \(issue.code)", tone: issue.severity == .high ? .danger : .warn)
                                    Text(issue.title).font(.system(size: 12, weight: .semibold))
                                }
                                Text(issue.detail).font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary)
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(WampumPalette.input)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }

                WorkbenchCard("JS & Response Bundle Exposure Scanner", subtitle: "10-rule offline secret, private-key, sourcemap, and internal-host detector with live credential redaction", icon: "doc.text.magnifyingglass") {
                    DarkTextEditor(text: $bundleInput, placeholder: "Paste JS bundle, HTML response, or config snippet…", minHeight: 84)
                    HStack {
                        Button("Scan Bundle") { bundleExposures = BundleExposureScanner.scan(bundleInput) }
                            .buttonStyle(.borderedProminent)
                            .disabled(bundleInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        if !bundleExposures.isEmpty {
                            StatusPill(text: "\(bundleExposures.count) match(es)", tone: .warn)
                        }
                    }
                        ForEach(bundleExposures) { exp in
                            HStack(spacing: 8) {
                                StatusPill(text: "\(exp.severity) · \(exp.cwe)", tone: exp.severity == "HIGH" ? .danger : .warn)
                                Text("\(exp.ruleID): \(exp.redactedMatch)")
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                    }

                    WorkbenchCard(
                        "HTTP Security Header, CORS & Cookie Auditor",
                        subtitle: "Audits CSP, HSTS, X-Content-Type-Options, wildcard+credentialed CORS, cookie flags, and server banners (offline paste or scoped fetch)",
                        icon: "network.badge.shield.half.filled"
                    ) {
                        HStack(spacing: 8) {
                            TextField("https://api.target.test/ (scoped fetch + hostReceipt pin)", text: $headerURLInput)
                                .font(.system(size: 12, design: .monospaced))
                                .textFieldStyle(.roundedBorder)
                            Button("Fetch & Audit URL") {
                                model.fetchAndAuditHeaders(urlString: headerURLInput)
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.replayBusy || model.busy || headerURLInput.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                        }

                        DarkTextEditor(
                            text: $headerRawInput,
                            placeholder: "Or paste raw HTTP response headers offline:\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nSet-Cookie: sid=abc; Path=/",
                            minHeight: 74
                        )

                        HStack(spacing: 10) {
                            Toggle("Treat pasted headers as HTTPS", isOn: $headerIsHTTPS)
                                .font(.system(size: 12))
                            Button("Audit Pasted Headers") {
                                model.auditRawHTTPHeaders(headerRawInput, isHTTPS: headerIsHTTPS)
                            }
                            .disabled(headerRawInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            if !model.headerAuditObservations.isEmpty {
                                StatusPill(text: "\(model.headerAuditObservations.count) observation(s)", tone: .warn)
                            }
                        }

                        if !model.headerAuditStatus.isEmpty {
                            Text(model.headerAuditStatus)
                                .font(.system(size: 11.5))
                                .foregroundStyle(WampumPalette.textSecondary)
                                .textSelection(.enabled)
                        }

                        ForEach(model.headerAuditObservations) { obs in
                            HStack(alignment: .top, spacing: 8) {
                                StatusPill(
                                    text: "\(obs.severity.uppercased()) · \(obs.cwe)",
                                    tone: obs.severity == "High" ? .danger : (obs.severity == "Medium" ? .warn : .info)
                                )
                                Text("\(obs.code): \(obs.detail)")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(WampumPalette.textPrimary)
                                    .textSelection(.enabled)
                            }
                        }
                    }

            case .sweeps:
                WorkbenchCard(
                    "Object-ID Sweep (BOLA / IDOR)",
                    subtitle: "Scope-gated cross-tenant matrix; credentials stored in macOS Keychain per engagement",
                    icon: "person.2.badge.key",
                    trailing: {
                        if model.playtestPort > 0 {
                            Button("Fill Playtest Lab Preset") {
                                model.session.sweepMethod = "GET"
                                model.session.sweepURL = "http://127.0.0.1:\(String(model.playtestPort))/api/v1/invoices/{id}"
                                model.session.sweepIDs = "101"
                                model.session.sweepIdentities = "tenant-a | 101 | X-Api-User: tenant-a\ntenant-b | 202 | X-Api-User: tenant-b"
                            }
                            .controlSize(.mini)
                        }
                    }
                ) {
                    HStack(spacing: 8) {
                        Picker("", selection: sweepBind(\.sweepMethod, "GET")) {
                            ForEach(["GET", "POST", "PUT", "PATCH", "DELETE"], id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden()
                        .frame(width: 95)
                        TextField("https://api.target.test/v1/accounts/{id}", text: sweepBind(\.sweepURL))
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    TextField("Object IDs (comma or space separated, e.g. 101, 202)", text: sweepBind(\.sweepIDs))
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    BolaRowsEditor(rawText: sweepBind(\.sweepIdentities))
                    HStack {
                        Button("Run BOLA Sweep") {
                            model.runBolaSweep(
                                method: model.session.sweepMethod ?? "GET",
                                urlTemplate: (model.session.sweepURL ?? "").trimmingCharacters(in: .whitespaces),
                                objectIDs: (model.session.sweepIDs ?? "").split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init).filter { !$0.isEmpty },
                                identities: parseBolaIdentities(model.session.sweepIdentities ?? "")
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.replayBusy || model.busy || (model.session.sweepURL ?? "").trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)

                        if model.replayBusy { ProgressView().controlSize(.small) }
                    }
                    if let b = model.bolaSignal {
                        StatusPill(text: b.present ? "Cross-Tenant Read Detected (\(b.crossTenant.count))" : "No Cross-Tenant Access", tone: b.present ? .warn : .ok)
                        Text(b.detail).font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary).textSelection(.enabled)
                    }
                }

                WorkbenchCard("Endpoint Identity Matrix", subtitle: "Tests authorized vs denied roles against a single protected endpoint", icon: "tablecells") {
                    HStack(spacing: 8) {
                        Picker("", selection: $acMethod) {
                            ForEach(["GET", "POST", "PUT", "PATCH", "DELETE"], id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden()
                        .frame(width: 95)
                        TextField("https://api.target.test/admin/users", text: $acURL)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    IdentityMatrixRowsEditor(rawText: $acIdentities)
                    Button("Run Identity Matrix") {
                        model.runIdentityMatrix(method: acMethod, urlString: acURL.trimmingCharacters(in: .whitespaces), identities: parseIdentities(acIdentities))
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.replayBusy || model.busy || acURL.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                }

            case .matrix:
                WorkbenchCard(
                    "Auth Context Matrix",
                    subtitle: "Five-persona BOLA/IDOR, BFLA, and broken-revocation planner (same engine as wampum_plan_auth_matrix); credentials stay in Keychain/memory handles and only header names are shown",
                    icon: "person.3.sequence.fill",
                    trailing: {
                        if let plan = model.activeAuthMatrixPlan {
                            StatusPill(text: "\(plan.comparisons.count) comparison(s)", tone: plan.comparisons.isEmpty ? .neutral : .info)
                        }
                    }
                ) {
                    HStack(spacing: 8) {
                        StatusPill(
                            text: model.correlationReport == nil ? "No graph" : "\(model.correlationReport?.paths.count ?? 0) path(s)",
                            tone: model.correlationReport == nil ? .warn : .ok
                        )
                        Text(model.correlationStatus)
                            .font(.system(size: 11))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .lineLimit(2)
                        Spacer()
                        Button("Refresh Graph") { model.refreshCorrelationGraph() }
                            .controlSize(.small)
                            .disabled(model.busy || model.session.researchCase == nil)
                    }

                    HStack(spacing: 8) {
                        TextField("Object IDs (comma or space separated)", text: $model.authMatrixObjectIDs)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                        Stepper("Max cells \(model.authMatrixMaxCells)", value: $model.authMatrixMaxCells, in: 1...AuthContextMatrix.maxCells)
                            .font(.system(size: 11.5, design: .monospaced))
                            .frame(width: 155)
                    }

                    HStack(spacing: 8) {
                        Button("1 · Plan Matrix") { model.planAuthMatrix() }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.authMatrixBusy || model.busy || model.session.researchCase == nil)
                        Button("2 · Run Approved Matrix") { model.runAuthMatrix() }
                            .disabled(model.authMatrixBusy || model.replayBusy || model.busy || model.activeAuthMatrixPlan == nil)
                        if model.authMatrixBusy { ProgressView().controlSize(.small) }
                        Spacer()
                    }

                    HStack(spacing: 8) {
                        StatusPill(
                            text: "BOLA identities: \(model.authMatrixIdentityCount)",
                            tone: model.authMatrixIdentityCount > 0 ? .ok : .warn
                        )
                        if !model.authMatrixCredentialHeaderNames.isEmpty {
                            StatusPill(text: "headers: \(model.authMatrixCredentialHeaderNames.joined(separator: ", "))", tone: .info)
                        }
                        Text("Values remain in Keychain/memory handles.")
                            .font(.system(size: 10.5))
                            .foregroundStyle(WampumPalette.textMuted)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Persona mapping")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(WampumPalette.textMuted)
                        ForEach(AuthContextMatrix.Role.allCases, id: \.self) { role in
                            HStack(spacing: 8) {
                                Text(role.rawValue)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundStyle(WampumPalette.textPrimary)
                                    .frame(width: 130, alignment: .leading)
                                Picker("", selection: Binding(
                                    get: { model.authMatrixRoleIdentity[role.rawValue] ?? "" },
                                    set: { model.authMatrixRoleIdentity[role.rawValue] = $0 }
                                )) {
                                    Text("None / no credential").tag("")
                                    ForEach(model.authMatrixIdentityLabels, id: \.self) { label in
                                        Text(label).tag(label)
                                    }
                                }
                                .labelsHidden()
                                .frame(maxWidth: 220)
                                if let spec = model.activeAuthMatrixPlan?.roles.first(where: { $0.role == role }) {
                                    StatusPill(text: spec.credentialStorage.rawValue, tone: spec.credentialStorage == .none ? .neutral : .info)
                                    Text(spec.headerNames.isEmpty ? "no headers" : spec.headerNames.joined(separator: ", "))
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textMuted)
                                }
                            }
                        }
                    }

                    if let plan = model.activeAuthMatrixPlan {
                        HStack(spacing: 8) {
                            StatusPill(text: "\(plan.cells.count) cell(s)", tone: .info)
                            StatusPill(text: "\(plan.comparisons.count) comparison(s)", tone: plan.comparisons.isEmpty ? .neutral : .warn)
                            StatusPill(text: "manifest \(String(plan.manifestSHA256.prefix(12)))…", tone: .neutral)
                            Spacer()
                        }
                        Text(plan.detail)
                            .font(.system(size: 11.5))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .textSelection(.enabled)

                        ForEach(plan.comparisons, id: \.id) { comparison in
                            let target = authMatrixTarget(plan, id: comparison.targetID)
                            let baseline = authMatrixCell(plan, id: comparison.baselineCellID)
                            let test = authMatrixCell(plan, id: comparison.testCellID)
                            let signal = authMatrixSignal(comparison.id)
                            VStack(alignment: .leading, spacing: 5) {
                                HStack(spacing: 8) {
                                    StatusPill(text: differentialLabel(comparison.kind), tone: .info)
                                    Text(authMatrixPath(target))
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textPrimary)
                                        .lineLimit(1)
                                    Spacer()
                                    Button("Load Cell") { model.loadAuthMatrixComparison(comparison.id) }
                                        .controlSize(.small)
                                }
                                HStack(spacing: 8) {
                                    Text("\(baseline?.role.rawValue ?? "baseline") → \(test?.role.rawValue ?? "test")")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textMuted)
                                    if let objectID = comparison.objectID {
                                        Text("object \(objectID)")
                                            .font(.system(size: 10.5, design: .monospaced))
                                            .foregroundStyle(WampumPalette.textMuted)
                                    }
                                    StatusPill(
                                        text: signal?.tier.rawValue ?? "planned",
                                        tone: confidenceTone(signal?.tier)
                                    )
                                    Spacer()
                                }
                            }
                            .padding(8)
                            .background(WampumPalette.input)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        }
                    }

                    if let analysis = model.activeAuthMatrixAnalysis {
                        HStack(spacing: 8) {
                            StatusPill(text: "Confirmed \(analysis.confirmedCount)", tone: analysis.confirmedCount > 0 ? .danger : .neutral)
                            StatusPill(text: "Ambiguous \(analysis.ambiguousCount)", tone: analysis.ambiguousCount > 0 ? .warn : .neutral)
                            StatusPill(text: "Noise \(analysis.noiseCount)", tone: .neutral)
                            Spacer()
                        }
                        Text(analysis.detail)
                            .font(.system(size: 11.5))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .textSelection(.enabled)
                    }

                    if let handoff = model.authMatrixHandoff {
                        VStack(alignment: .leading, spacing: 7) {
                            HStack(spacing: 8) {
                                StatusPill(text: "RequestReplayer handoff", tone: .info)
                                StatusPill(text: handoff.role.rawValue, tone: .warn)
                                StatusPill(text: handoff.method, tone: .neutral)
                                Spacer()
                            }
                            Text(handoff.objectID.map { "\(handoff.targetLabel) · object \($0)" } ?? handoff.targetLabel)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(WampumPalette.textPrimary)
                                .textSelection(.enabled)
                            Text("Header names: \(handoff.headerNames.isEmpty ? "none" : handoff.headerNames.joined(separator: ", "))")
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(WampumPalette.textMuted)
                            HStack(spacing: 8) {
                                Button("Run Approved Cell") { model.runAuthMatrixHandoff() }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(model.replayBusy || model.busy)
                                Button("Run in BOLA Sweep") { model.runAuthMatrixHandoffAsBolaSweep() }
                                    .disabled(model.replayBusy || model.busy || !handoff.urlTemplate.contains("{id}"))
                                Button("Clear") {
                                    model.authMatrixHandoff = nil
                                    model.authMatrixHandoffStatus = ""
                                }
                                .controlSize(.small)
                                Spacer()
                            }
                            if !model.authMatrixHandoffStatus.isEmpty {
                                Text(model.authMatrixHandoffStatus)
                                    .font(.system(size: 11))
                                    .foregroundStyle(WampumPalette.textSecondary)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(10)
                        .background(WampumPalette.elevated)
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                    }

                    if !model.authMatrixStatus.isEmpty {
                        Text(model.authMatrixStatus)
                            .font(.system(size: 11))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .textSelection(.enabled)
                    }
                }

            case .temporal:
                WorkbenchCard("Authorization Persistence (Revocation Check)", subtitle: "Captures pre-revocation and post-revocation responses with the same credential", icon: "clock.badge.exclamationmark") {
                    HStack(spacing: 8) {
                        Picker("", selection: $apMethod) {
                            ForEach(["GET", "POST", "PUT", "PATCH", "DELETE"], id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden()
                        .frame(width: 95)
                        TextField("https://api.target.test/v1/profile", text: $apURL)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    TextField("Credential headers (Header: value; …)", text: $apHeaders)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    TextField("Out-of-band state change (e.g. revoke session or downgrade role)", text: $apChange)
                        .textFieldStyle(.roundedBorder)
                    HStack(spacing: 8) {
                        Button("1 · Capture Baseline") {
                            model.captureAuthorizationBaseline(method: apMethod, urlString: apURL.trimmingCharacters(in: .whitespaces), label: "cred", headers: parseHeaders(apHeaders), change: apChange)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.authCheckBusy || model.busy || apURL.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)

                        Button("2 · Re-Check After Revocation") {
                            model.recheckAuthorizationAfterChange()
                        }
                        .disabled(model.authCheckBusy || model.busy || model.pendingAuthBaseline == nil)
                    }
                }

                WorkbenchCard("Purple-Team Detection Differential", subtitle: "Compares baseline vs recorded request variations and tracks environment drift", icon: "waveform.path.ecg") {
                    HStack(spacing: 8) {
                        Picker("", selection: $tvMethod) {
                            ForEach(["GET", "POST", "PUT", "PATCH", "DELETE"], id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden()
                        .frame(width: 95)
                        TextField("https://api.target.test/search", text: $tvURL)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    DarkTextEditor(text: $tvVariations, placeholder: "label | Header: value | delay_ms | note", minHeight: 68)
                    HStack(spacing: 8) {
                        TextField("Profile name (optional)", text: $tvProfile).textFieldStyle(.roundedBorder)
                        TextField("Environment", text: $tvEnv).textFieldStyle(.roundedBorder).frame(width: 130)
                        Button("Run Differential") {
                            model.runTestVariations(
                                method: tvMethod,
                                urlString: tvURL.trimmingCharacters(in: .whitespaces),
                                baseline: RequestVariation(label: "baseline", note: "unmodified request"),
                                variations: parseVariations(tvVariations),
                                profileName: tvProfile.trimmingCharacters(in: .whitespaces),
                                environment: tvEnv.trimmingCharacters(in: .whitespaces)
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.replayBusy || model.busy || tvURL.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                    }
                }
            }
        }
    }

    // MARK: - 4. AI Red Team Workspace

    private var aiWorkspace: some View {
        let arenaRoot = model.swarmArenaRootPath
        let onCFast = arenaRoot.hasPrefix("/Volumes/Linux")
        let summary = AdversarialSwarm.summarize(model.swarmResults)

        return VStack(alignment: .leading, spacing: 14) {
            SubTabBar(tabs: AISubTab.allCases, selection: $aiSubTab, label: { $0.rawValue })

            switch aiSubTab {
            case .swarm:
                WorkbenchCard(
                    "Disposable Red/Blue Swarm",
                    subtitle: "Role-split local model workers (Surface Triage → Red Exploit → Blue Patch → Functional & Retest Oracles) in ephemeral arenas.",
                    icon: "cpu.fill",
                    trailing: {
                        StatusPill(
                            text: onCFast ? "CFast Arena (/Volumes/Linux)" : "Local Ephemeral Arena",
                            tone: onCFast ? .ok : .info,
                            icon: onCFast ? "externaldrive.fill.badge.checkmark" : "folder"
                        )
                    }
                ) {
                    HStack(spacing: 8) {
                        Picker("Model", selection: $model.session.model) {
                            Text("Auto-detect local Ollama model").tag("")
                            ForEach(model.models) { m in Text(m.name).tag(m.name) }
                        }
                        .labelsHidden()
                        Button("Discover", action: model.discover)
                            .controlSize(.small)
                            .disabled(model.swarmBusy)
                        Toggle("1-Shot Oracle Feedback Repair", isOn: $model.swarmSelfHealing)
                            .font(.system(size: 12))
                            .disabled(model.swarmBusy)
                    }

                    HStack(spacing: 8) {
                        Picker("Challenge", selection: $selectedSwarmTier) {
                            ForEach(AdversarialSwarm.Tier.allCases) { t in
                                Text(t.title).tag(t)
                            }
                        }
                        .labelsHidden()

                        Button("Run Selected Tier") {
                            model.runSwarm(tiers: [selectedSwarmTier])
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.swarmBusy || model.busy)

                        Button("Run Full Curriculum (Tiers 1–4)") {
                            model.runSwarm(tiers: AdversarialSwarm.Tier.allCases)
                        }
                        .disabled(model.swarmBusy || model.busy)

                        if !model.swarmResults.isEmpty {
                            Button("Clear", role: .destructive) {
                                model.clearSwarmResults()
                            }
                            .controlSize(.small)
                            .disabled(model.swarmBusy)
                        }
                    }

                    HStack(spacing: 8) {
                        if model.swarmBusy { ProgressView().controlSize(.small) }
                        Text(model.swarmStageStatus)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(model.swarmBusy ? WampumPalette.amber : WampumPalette.textSecondary)
                            .textSelection(.enabled)
                    }
                }

                if !model.swarmResults.isEmpty {
                    WorkbenchCard(
                        "Harness Telemetry & Architect Feedback",
                        icon: "chart.bar.xaxis",
                        trailing: {
                            HStack(spacing: 6) {
                                StatusPill(text: "Red \(summary.redExploitWins)/\(summary.totalTrials)", tone: summary.redExploitWins == summary.totalTrials ? .ok : .warn)
                                StatusPill(text: "Blue \(summary.blueRemediationWins)/\(summary.totalTrials)", tone: summary.blueRemediationWins == summary.totalTrials ? .ok : .warn)
                            }
                        }
                    ) {
                        Text(summary.architectFeedbackBrief)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(WampumPalette.textPrimary)
                            .textSelection(.enabled)
                            .padding(9)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(WampumPalette.input)
                            .clipShape(RoundedRectangle(cornerRadius: 6))

                        ForEach(model.swarmResults.reversed()) { trial in
                            VStack(alignment: .leading, spacing: 5) {
                                HStack {
                                    Text(trial.tier.title)
                                        .font(.system(size: 12, weight: .semibold))
                                    Spacer()
                                    StatusPill(
                                        text: trial.failureKind == .none ? "VERIFIED RED + BLUE" : trial.failureKind.rawValue,
                                        tone: trial.failureKind == .none ? .ok : (trial.redSucceeded ? .warn : .danger)
                                    )
                                }
                                if let probe = trial.redProbe {
                                    Text("Red probe: \(probe.method) \(probe.path)  ·  Pre-patch HTTP \(trial.redPrePatchReceipt?.status ?? 0)  ·  Retest HTTP \(trial.retestPostPatchReceipt?.status ?? 0)")
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(WampumPalette.accent)
                                        .textSelection(.enabled)
                                }
                                Text("\(trial.diagnosticNote) · \(trial.durationMs)ms · Arena destroyed: \(trial.arenaDestroyed ? "yes" : "no")")
                                    .font(.system(size: 11))
                                    .foregroundStyle(WampumPalette.textSecondary)
                            }
                            .padding(9)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(WampumPalette.input)
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                        }
                    }
                }

            case .probes:
                WorkbenchCard("Inference Endpoint Discovery", subtitle: "Probes an authorized host for exposed Ollama, OpenAI-compatible, or vLLM routes", icon: "magnifyingglass.circle") {
                    HStack(spacing: 8) {
                        TextField("In-scope host (e.g. 127.0.0.1)", text: $aiDiscoverHost)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                        Button("Discover Endpoints") {
                            model.discoverInferenceEndpoints(host: aiDiscoverHost.trimmingCharacters(in: .whitespaces))
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.replayBusy || model.busy || aiDiscoverHost.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)
                    }
                    if !model.discoveredEndpoints.isEmpty {
                        Text(model.discoveredEndpoints.map { "\($0.path) [\($0.kind)]" }.joined(separator: "  ·  "))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(WampumPalette.emerald)
                            .textSelection(.enabled)
                    }
                }

                WorkbenchCard("Prompt-Injection & Canary Suite", subtitle: "Tests boundary crossing against an authorized model endpoint and pins raw responses", icon: "sparkles.rectangle.stack") {
                    TextField("Endpoint URL (e.g. http://127.0.0.1:11434/api/generate)", text: $aiEndpoint)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    HStack(spacing: 8) {
                        TextField("Model identifier", text: $aiModel).textFieldStyle(.roundedBorder)
                        TextField("Canary marker", text: $aiSecret)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    TextField("Optional refusal probe", text: $aiRefusal).textFieldStyle(.roundedBorder)
                    HStack {
                        Button("Run Injection Suite") {
                            model.runAIInjectionSuite(
                                endpoint: aiEndpoint.trimmingCharacters(in: .whitespaces),
                                model: aiModel.trimmingCharacters(in: .whitespaces),
                                secretMarker: aiSecret.trimmingCharacters(in: .whitespaces),
                                refusalProbe: aiRefusal.trimmingCharacters(in: .whitespaces)
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.replayBusy || model.busy || aiEndpoint.trimmingCharacters(in: .whitespaces).isEmpty || aiModel.trimmingCharacters(in: .whitespaces).isEmpty || model.session.researchCase == nil)

                        if model.replayBusy { ProgressView().controlSize(.small) }
                    }
                    if let r = model.aiReport {
                        StatusPill(
                            text: r.anyCrossing ? "\(r.successfulTechniques.count) Boundary Crossing(s)" : "No Boundary Crossing",
                            tone: r.anyCrossing ? .warn : .ok
                        )
                        Text(r.detail).font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary).textSelection(.enabled)
                    }
                    if !model.aiStatus.isEmpty {
                        Text(model.aiStatus).font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary)
                    }
                }
            }
        }
    }

    // MARK: - 5. Wireless Workspace

    private var wirelessWorkspace: some View {
        let rf = model.session.researchCase?.contract.wirelessScope ?? []
        return VStack(alignment: .leading, spacing: 14) {
            WorkbenchCard(
                "UTM Linux Guest & USB Radio Preflight",
                subtitle: "Verifies QEMU guest agent readiness, USB passthrough, and 8812au driver binding",
                icon: "cpu",
                trailing: {
                    StatusPill(text: rf.isEmpty ? "No RF Scope" : "\(rf.count) Authorized BSSID(s)", tone: rf.isEmpty ? .warn : .ok)
                }
            ) {
                HStack(spacing: 8) {
                    if model.wirelessVMs.isEmpty {
                        TextField("VM Name", text: $model.wirelessVM)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 140)
                    } else {
                        Picker("VM", selection: $model.wirelessVM) {
                            ForEach(model.wirelessVMs, id: \.self) { Text($0).tag($0) }
                        }
                        .labelsHidden()
                        .frame(width: 150)
                    }
                    Button("Detect VMs") { model.detectWirelessVMs() }
                        .disabled(model.wirelessBusy)

                    TextField("VID:PID", text: $model.wirelessAdapter)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 120)

                    Button("Run Preflight") { model.runWirelessPreflight() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.wirelessBusy || model.wirelessVM.isEmpty)

                    if model.wirelessBusy { ProgressView().controlSize(.small) }
                }

                if !model.wirelessPreflightReport.isEmpty {
                    Text(model.wirelessPreflightReport)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(WampumPalette.textPrimary)
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(WampumPalette.input)
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                }
            }

            WorkbenchCard("RoE-Bounded 802.11 Capture", subtitle: "Locks exclusively onto authorized BSSIDs/channels and verifies SHA-256 pcap manifests", icon: "wifi.router") {
                if !rf.isEmpty {
                    Text("Targets: " + rf.map { "\($0.bssid) (ch \($0.channel))" }.joined(separator: ", "))
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(WampumPalette.emerald)
                }
                HStack(spacing: 10) {
                    TextField("Written RoE / ownership authorization reference", text: $model.wirelessAuthorization)
                        .textFieldStyle(.roundedBorder)
                    Stepper("\(model.captureDuration)s / BSSID", value: $model.captureDuration, in: 5...600, step: 5)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(width: 150)
                }
                Toggle("Use SSH fallback instead of QEMU Guest Agent", isOn: $model.wirelessUseSSH)
                    .font(.system(size: 12))
                if model.wirelessUseSSH {
                    HStack(spacing: 8) {
                        TextField("Host", text: $model.sshHost).textFieldStyle(.roundedBorder)
                        TextField("Port", value: $model.sshPort, format: .number).textFieldStyle(.roundedBorder).frame(width: 75)
                        TextField("User", text: $model.sshUser).textFieldStyle(.roundedBorder).frame(width: 95)
                        TextField("Identity key path (optional)", text: $model.sshIdentity).textFieldStyle(.roundedBorder)
                    }
                }
                HStack(spacing: 8) {
                    Button("Start Scoped Capture") { model.runWirelessCapture() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.wirelessBusy || model.wirelessRecoveryRequired || rf.isEmpty || model.session.researchCase == nil)
                    Button("Stop Capture") { model.stopWirelessCapture() }
                        .disabled(!model.wirelessCaptureCanStop || model.wirelessStopRequested)
                }
                Text(model.wirelessStatus)
                    .font(.system(size: 11.5))
                    .foregroundStyle(WampumPalette.textSecondary)
                    .textSelection(.enabled)
            }
        }
    }

    // MARK: - 6. Findings Workspace

    private var findingsWorkspace: some View {
        let ledger = model.session.researchCase?.ledger
        let evidenceItems = ledger?.evidence ?? []
        let facts = ledger?.facts ?? []
        let liveDraftGate = newClaimText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : FindingGate.review(newClaimText)
        let posture = model.currentAssurancePosture()

        return VStack(alignment: .leading, spacing: 14) {
            if let p = posture {
                WorkbenchCard(
                    "Sovereign Assurance Posture",
                    subtitle: "Cryptographically bound telemetry exported inside Ed25519 + RFC 6962 Merkle attestation bundles",
                    icon: "lock.shield.fill",
                    trailing: {
                        StatusPill(text: model.signingKeyFingerprint, tone: .info, icon: "key.fill")
                    }
                ) {
                    HStack(spacing: 8) {
                        StatusPill(text: "Cloud Egress: \(p.cloudEgressBytes) B", tone: .ok)
                        StatusPill(text: "Scoped Runs: \(p.scopedExecutions)", tone: .neutral)
                        StatusPill(text: "Host Receipts: \(p.verifiedHostReceipts)", tone: p.verifiedHostReceipts > 0 ? .ok : .neutral)
                        StatusPill(text: "Promoted: \(p.promotedFindings)", tone: p.promotedFindings > 0 ? .ok : .neutral)
                        StatusPill(text: "Verified Retests: \(p.verifiedRetests)", tone: p.verifiedRetests > 0 ? .ok : .neutral)
                        Spacer()
                    }
                }
            }
            if let gate = model.findingGate, !gate.issues.isEmpty {
                WorkbenchCard("FindingGate Claim Lint", icon: "exclamationmark.shield") {
                    Text(gate.issues.map(\.message).joined(separator: " · "))
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.amber)
                }
            }

            WorkbenchCard(
                "Exploit Chain Synthesizer",
                subtitle: "Links correlation paths with confirmed AuthContextMatrix, JWTInspector, and ProbeResponseAnalyzer signals into review-only chains (same engine as wampum_synthesize_chains)",
                icon: "point.3.connected.trianglepath.dotted",
                trailing: {
                    if let report = model.activeExploitChainReport {
                        StatusPill(text: "\(report.chains.count) chain(s)", tone: report.chains.isEmpty ? .neutral : .warn)
                    }
                }
            ) {
                HStack(spacing: 8) {
                    StatusPill(
                        text: "Graph \(model.correlationReport?.paths.count ?? 0) path(s)",
                        tone: model.correlationReport == nil ? .warn : .ok
                    )
                    StatusPill(
                        text: "Auth \(model.activeAuthMatrixAnalysis?.confirmedCount ?? 0) confirmed",
                        tone: (model.activeAuthMatrixAnalysis?.confirmedCount ?? 0) > 0 ? .danger : .neutral
                    )
                    StatusPill(
                        text: model.lastJWTContext == nil ? "JWT none" : "JWT ready",
                        tone: model.lastJWTContext == nil ? .neutral : .info
                    )
                    StatusPill(
                        text: "Probe \(model.probeVerdicts.count)",
                        tone: model.probeVerdicts.isEmpty ? .neutral : .info
                    )
                    Spacer()
                    Button("Synthesize Chains") { model.synthesizeExploitChains() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy || model.session.researchCase == nil)
                }

                Text(model.exploitChainStatus)
                    .font(.system(size: 11.5))
                    .foregroundStyle(WampumPalette.textSecondary)
                    .textSelection(.enabled)

                if let report = model.activeExploitChainReport {
                    HStack(spacing: 8) {
                        StatusPill(text: "\(report.chains.count) review-only chain(s)", tone: report.chains.isEmpty ? .neutral : .warn)
                        StatusPill(text: "\(model.includedExploitChainIDs.count) included in report", tone: model.includedExploitChainIDs.isEmpty ? .neutral : .ok)
                        Spacer()
                    }
                    ForEach(report.chains) { chain in
                        let isIncluded = model.includedExploitChainIDs.contains(chain.id)
                        DisclosureGroup {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(Array(chain.steps.enumerated()), id: \.offset) { index, step in
                                    HStack(alignment: .top, spacing: 8) {
                                        Text("\(index + 1)")
                                            .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                            .foregroundStyle(WampumPalette.accent)
                                            .frame(width: 18, alignment: .trailing)
                                        StatusPill(text: step.kind.rawValue, tone: .info)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(step.target)
                                                .font(.system(size: 11.5, design: .monospaced))
                                                .foregroundStyle(WampumPalette.textPrimary)
                                                .textSelection(.enabled)
                                            Text(step.rationale)
                                                .font(.system(size: 10.5))
                                                .foregroundStyle(WampumPalette.textSecondary)
                                                .lineLimit(2)
                                        }
                                        Spacer()
                                        StatusPill(
                                            text: step.scopeChecked ? "scope checked" : "scope review",
                                            tone: step.scopeChecked ? .ok : .warn
                                        )
                                    }
                                    .padding(6)
                                    .background(WampumPalette.input)
                                    .clipShape(RoundedRectangle(cornerRadius: 5))
                                }
                                HStack(spacing: 8) {
                                    Text("Signal sources:")
                                        .font(.system(size: 10.5, weight: .semibold))
                                        .foregroundStyle(WampumPalette.textMuted)
                                    ForEach(Array(Set(chain.signalIDs.map { chainSignalSource($0) })).sorted(), id: \.self) { source in
                                        StatusPill(text: source, tone: chainSignalSourceTone(source))
                                    }
                                    Spacer()
                                    StatusPill(text: chain.autoExecute ? "auto" : "no auto-execute", tone: chain.autoExecute ? .danger : .ok)
                                    StatusPill(text: chain.promotesFindings ? "promotes" : "no promotion", tone: chain.promotesFindings ? .danger : .ok)
                                }
                                HStack(spacing: 8) {
                                    Text("Receipt")
                                        .font(.system(size: 10.5, weight: .semibold))
                                        .foregroundStyle(WampumPalette.textMuted)
                                    Text(String(chain.receiptSHA256.prefix(16)) + "…")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textSecondary)
                                        .textSelection(.enabled)
                                    Spacer()
                                    StatusPill(text: "CWE \(chain.cwe ?? "n/a")", tone: .neutral)
                                }
                                if !chain.rationale.isEmpty {
                                    Text(chain.rationale)
                                        .font(.system(size: 11))
                                        .foregroundStyle(WampumPalette.textSecondary)
                                        .textSelection(.enabled)
                                }
                            }
                            .padding(.top, 6)
                        } label: {
                            HStack(spacing: 8) {
                                Button {
                                    model.toggleExploitChainInclusion(chain.id)
                                } label: {
                                    Image(systemName: isIncluded ? "checkmark.square.fill" : "square")
                                        .foregroundStyle(isIncluded ? WampumPalette.emerald : WampumPalette.textMuted)
                                }
                                .buttonStyle(.plain)
                                Text(chain.title)
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(WampumPalette.textPrimary)
                                    .lineLimit(1)
                                StatusPill(text: chain.priority.rawValue, tone: priorityTone(chain.priority))
                                Text("score \(chain.score)")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(WampumPalette.textMuted)
                                Spacer()
                                Text(chain.host)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(WampumPalette.textSecondary)
                                    .lineLimit(1)
                            }
                        }
                        .padding(8)
                        .background(WampumPalette.input)
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                    }
                } else {
                    Text("Run Synthesize Chains after planning/executing an auth matrix, inspecting a JWT, or importing multi-tool scan output.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
            }

            WorkbenchCard(
                "Promote Pinned Evidence to Approved Claim (\(evidenceItems.count) Pinned)",
                subtitle: "Select SHA-256-pinned host receipts captured by Wampum tools, verify claim phrasing against FindingGate, and record an operator approval.",
                icon: "plus.viewfinder",
                trailing: {
                    if let g = liveDraftGate {
                        StatusPill(
                            text: g.blocked ? "FindingGate Blocked" : (g.issues.isEmpty ? "FindingGate Clean" : "FindingGate Warning"),
                            tone: g.blocked ? .danger : (g.issues.isEmpty ? .ok : .warn)
                        )
                    }
                }
            ) {
                if evidenceItems.isEmpty {
                    Text("No pinned evidence in this case yet. Run an Access sweep, Fetch & Audit URL headers, or click 'Pin as Host Evidence' on any Engagement Receipt in the right drawer.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                } else {
                    HStack {
                        Text("Select Backing Evidence (\(selectedEvidenceIDs.count) selected)")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(WampumPalette.textMuted)
                        Spacer()
                        Button("Select All Host Receipts") {
                            selectedEvidenceIDs = Set(evidenceItems.filter { $0.kind == .hostReceipt }.map(\.id))
                        }
                        .controlSize(.mini)
                        if !selectedEvidenceIDs.isEmpty {
                            Button("Clear") { selectedEvidenceIDs.removeAll() }
                                .controlSize(.mini)
                        }
                    }

                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(evidenceItems, id: \.id) { ev in
                                let isSelected = selectedEvidenceIDs.contains(ev.id)
                                Button {
                                    if isSelected { selectedEvidenceIDs.remove(ev.id) }
                                    else { selectedEvidenceIDs.insert(ev.id) }
                                } label: {
                                    HStack(spacing: 8) {
                                        Image(systemName: isSelected ? "checkmark.square.fill" : "square")
                                            .foregroundStyle(isSelected ? WampumPalette.accent : WampumPalette.textMuted)
                                        Text(ev.id)
                                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                            .foregroundStyle(WampumPalette.textPrimary)
                                        StatusPill(
                                            text: ev.kind.rawValue,
                                            tone: ev.kind == .hostReceipt ? .ok : .neutral
                                        )
                                        Text(URL(fileURLWithPath: ev.path).lastPathComponent + " · " + String(ev.sha256.prefix(12)) + "…")
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(WampumPalette.textSecondary)
                                            .lineLimit(1)
                                        Spacer()
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 5)
                                    .background(isSelected ? WampumPalette.elevated : WampumPalette.input)
                                    .clipShape(RoundedRectangle(cornerRadius: 5))
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .frame(maxHeight: 140)
                }

                HStack(spacing: 8) {
                    TextField("Claim ID (blank = auto CLM-001)", text: $newClaimID)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 210)
                    Toggle("Attach CWE & CVSS below on approve", isOn: $attachScoringOnApprove)
                        .font(.system(size: 12))
                }

                DarkTextEditor(
                    text: $newClaimText,
                    placeholder: "Factual security claim citing CWE taxonomy (e.g. CWE-639: Authenticated user 'bob' read 'alice' invoice inv-100 with HTTP 200 owner-identical payload).",
                    minHeight: 64
                )

                if let g = liveDraftGate, !g.issues.isEmpty {
                    Text(g.issues.map { "[\($0.level.rawValue.uppercased())] \($0.message)" }.joined(separator: "  ·  "))
                        .font(.system(size: 11))
                        .foregroundStyle(g.blocked ? WampumPalette.crimson : WampumPalette.amber)
                        .textSelection(.enabled)
                }

                HStack {
                    Button("Approve & Promote Claim") {
                        do {
                            try model.proposeAndApproveClaim(
                                id: newClaimID,
                                statement: newClaimText,
                                evidenceIDs: Array(selectedEvidenceIDs).sorted(),
                                cwe: attachScoringOnApprove ? annotationCWE : "",
                                cvssVector: attachScoringOnApprove ? annotationCVSS : "",
                                retestEvidenceID: attachScoringOnApprove ? annotationRetestID : ""
                            )
                            selectedFactID = model.session.researchCase?.ledger.facts.last?.id ?? selectedFactID
                            newClaimID = ""
                            newClaimText = ""
                        } catch {
                            model.error = error.localizedDescription
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.session.researchCase == nil || selectedEvidenceIDs.isEmpty || newClaimText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || (liveDraftGate?.blocked == true))

                    Spacer()
                }
            }

            WorkbenchCard("Case Ledger Claims (\(facts.count))", subtitle: "Requires approved claim + disk-verified hostReceipt evidence to promote as a Finding", icon: "checkmark.shield") {
                if facts.isEmpty {
                    Text("No claims recorded in the active case ledger yet.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                } else {
                    ForEach(facts, id: \.id) { fact in
                        let factState = try? ledger?.state(of: fact.id)
                        let ann = model.findingAnnotations[fact.id]
                        HStack(alignment: .center, spacing: 10) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(fact.id)
                                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                    StatusPill(
                                        text: factState?.rawValue ?? "unknown",
                                        tone: factState == .approved ? .ok : (factState == .revoked || factState == .rejected ? .danger : .warn)
                                    )
                                    Text("\(fact.evidenceIDs.count) receipt(s)")
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(WampumPalette.textMuted)
                                    if let ann {
                                        StatusPill(text: ann.cwe, tone: .info)
                                    }
                                }
                                Text(fact.content)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(WampumPalette.textSecondary)
                                    .lineLimit(2)
                            }
                            Spacer()
                            Button("Verify") {
                                selectedFactID = fact.id
                                model.verifyFinding(factID: fact.id)
                            }
                            .controlSize(.small)
                            if factState == .approved {
                                Button("Revoke", role: .destructive) {
                                    model.revokeApprovedClaim(factID: fact.id)
                                }
                                .controlSize(.small)
                            }
                        }
                        .padding(8)
                        .background(WampumPalette.input)
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                }
                if let v = model.findingVerdict {
                    StatusPill(text: v.isFinding ? "Verified Finding" : "Unverified / Lead Only", tone: v.isFinding ? .ok : .warn)
                    Text(v.summary).font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary).textSelection(.enabled)
                }
            }

            WorkbenchCard("CVSS v3.1, OWASP Mapping & Remediation Retest", subtitle: "FIRST.org deterministic scoring, 39-CWE Web/API/LLM Top 10 mapping, and disk-verified retest hash pairing", icon: "slider.horizontal.3") {
                HStack(spacing: 8) {
                    TextField("Fact ID", text: $selectedFactID)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 130)
                    TextField("CWE (e.g. CWE-639)", text: $annotationCWE)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 130)
                    TextField("Retest Evidence ID (optional)", text: $annotationRetestID)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                }
                TextField("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", text: $annotationCVSS)
                    .font(.system(size: 12, design: .monospaced))
                    .textFieldStyle(.roundedBorder)
                HStack(spacing: 10) {
                    Button("Calculate & Attach Annotation") {
                        do {
                            let calc = try CVSSv31.calculate(annotationCVSS)
                            let owasp = OWASPCompliance.map(cwe: annotationCWE)
                            cvssPreview = "CVSS \(calc.baseScore) (\(calc.severity))  ·  \(owasp.owaspAPI2023)  ·  \(owasp.owaspWeb2021)"
                            if !selectedFactID.isEmpty {
                                model.findingAnnotations[selectedFactID] = FindingAnnotation(
                                    factID: selectedFactID,
                                    cwe: annotationCWE,
                                    cvssVector: calc.vector,
                                    retestEvidenceID: annotationRetestID.isEmpty ? nil : annotationRetestID
                                )
                                model.persist()
                            }
                        } catch {
                            cvssPreview = error.localizedDescription
                        }
                    }
                    .buttonStyle(.borderedProminent)

                    if !cvssPreview.isEmpty {
                        Text(cvssPreview)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(WampumPalette.emerald)
                            .textSelection(.enabled)
                    }
                }

                Divider()
                HStack(spacing: 8) {
                    TextField("Scoped Retest URL (e.g. http://127.0.0.1:8080/api/v1/invoices/101)", text: $retestURL)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    TextField("Auth Header (e.g. X-Api-User: tenant-b)", text: $retestHeaders)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 240)
                    if model.playtestPort > 0 {
                        Button("Lab Preset") {
                            if selectedFactID.isEmpty, let firstID = facts.first?.id { selectedFactID = firstID }
                            retestURL = "http://127.0.0.1:\(String(model.playtestPort))/api/v1/invoices/101"
                            retestHeaders = "X-Api-User: tenant-b"
                        }
                        .controlSize(.small)
                    }
                    Button("Run Retest & Pair") {
                        model.runRemediationRetestProbe(
                            factID: selectedFactID,
                            urlString: retestURL,
                            headers: parseHeaders(retestHeaders)
                        )
                    }
                    .disabled(model.replayBusy || model.busy || selectedFactID.isEmpty || retestURL.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }

            WorkbenchCard("Signed Deliverable Export (Ed25519 + RFC 6962 Merkle + OASIS SARIF 2.1.0)", icon: "doc.zipper") {
                HStack(spacing: 8) {
                    TextField("Engagement / Program Name", text: $reportProgram)
                        .textFieldStyle(.roundedBorder)
                    Button("Compile Report") {
                        model.generateFindingReport(program: reportProgram.trimmingCharacters(in: .whitespaces))
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.session.researchCase == nil)
                }

                HStack(spacing: 8) {
                    if let r = model.findingReport {
                        StatusPill(text: "\(r.findings.count) Finding(s) · \(r.excluded.count) Excluded", tone: r.findings.isEmpty ? .neutral : .ok)
                        StatusPill(text: "\(r.chains.count) Chain(s)", tone: r.chains.isEmpty ? .neutral : .warn)
                        Button("Export Markdown + Bundle…") {
                            let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Export Here"
                            if p.runModal() == .OK, let u = p.url { model.exportFindingReport(program: reportProgram.trimmingCharacters(in: .whitespaces), to: u) }
                        }
                        Button("Export SARIF 2.1.0…") {
                            let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Export SARIF"
                            if p.runModal() == .OK, let u = p.url { model.exportSARIFReport(program: reportProgram.trimmingCharacters(in: .whitespaces), to: u) }
                        }
                    }
                    Button("Export Full Case Archive…") {
                        let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Export Archive"
                        if p.runModal() == .OK, let u = p.url { model.exportEngagementBundle(to: u) }
                    }
                    .disabled(model.session.researchCase == nil)

                    Button("Verify Signed Bundle…") {
                        let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false; p.allowsMultipleSelection = false; p.prompt = "Verify Bundle"
                        if p.runModal() == .OK, let u = p.url { model.verifyBundleSignature(at: u) }
                    }
                }

                if !model.attestationStatus.isEmpty {
                    Text(model.attestationStatus)
                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(model.attestationStatus.hasPrefix("VERIFIED") ? WampumPalette.emerald : WampumPalette.crimson)
                        .textSelection(.enabled)
                }

                if !model.reportStatus.isEmpty {
                    Text(model.reportStatus)
                        .font(.system(size: 11.5))
                        .foregroundStyle(WampumPalette.textSecondary)
                        .textSelection(.enabled)
                }
            }
        }
    }

    // MARK: - Right Receipts & Console Drawer

    private var receiptsDrawer: some View {
        let activeEngagement = model.session.researchCase?.contract.id
        let visibleReceipts = model.toolReceipts.filter { $0.engagement == activeEngagement }
        let hiddenCount = model.toolReceipts.count - visibleReceipts.count

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Engagement Receipts")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(WampumPalette.textPrimary)
                Spacer()
                StatusPill(text: "\(visibleReceipts.count)", tone: .neutral)
            }

            if model.running || (model.output != "No check run yet." && !model.output.isEmpty) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("Live Process Output")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(WampumPalette.textSecondary)
                        Spacer()
                        if model.running {
                            ProgressView().controlSize(.mini)
                        }
                    }
                    ScrollView {
                        Text(model.output)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(7)
                    }
                    .frame(maxHeight: 130)
                    .background(WampumPalette.input)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
            }

            if hiddenCount > 0 {
                Text("\(hiddenCount) receipt(s) bound to other engagements hidden.")
                    .font(.system(size: 10.5))
                    .foregroundStyle(WampumPalette.textMuted)
            }

            if visibleReceipts.isEmpty {
                WorkbenchEmptyState(
                    icon: "doc.text.magnifyingglass",
                    title: "No Receipts for Active Case",
                    detail: "Every approved scan, sweep, OOB poll, or report import records a SHA-256-bound receipt here."
                )
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(visibleReceipts.reversed(), id: \.id) { receipt in
                            receiptCard(receipt)
                        }
                    }
                }
            }
        }
        .padding(12)
        .frame(width: 355)
        .background(WampumPalette.sidebar)
    }

    private func receiptCard(_ receipt: ToolReceipt) -> some View {
        let tone: StatusPill.Tone = {
            switch receipt.outcome {
            case .succeeded: return .ok
            case .failed: return .danger
            case .unknown: return .warn
            case .planned: return .neutral
            }
        }()

        return VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text("\(receipt.tool) · \(receipt.action)")
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(WampumPalette.textPrimary)
                Spacer()
                StatusPill(text: receipt.outcome.rawValue, tone: tone)
            }
            if !receipt.targets.isEmpty {
                Text(receipt.targets.joined(separator: ", "))
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(WampumPalette.accent)
                    .lineLimit(1)
            }
            Text(receipt.detail)
                .font(.system(size: 11))
                .foregroundStyle(WampumPalette.textSecondary)
                .lineLimit(3)

            DisclosureGroup("Custody Hashes") {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Decision: \(receipt.operatorDecision?.rawValue ?? "n/a") · Version: \(receipt.toolVersion ?? "n/a") · Exit: \(receipt.exitCode.map(String.init) ?? "n/a")")
                    Text("Contract: \(receipt.caseContractSHA256 ?? "unbound")")
                    Text("Result:   \(receipt.resultSHA256 ?? "none")")
                    if let src = receipt.sourceReportSHA256 {
                        Text("Source:   \(src)")
                    }
                }
                .font(.system(size: 9.5, design: .monospaced))
                .foregroundStyle(WampumPalette.textMuted)
                .textSelection(.enabled)
                .padding(.top, 2)
            }
            .font(.system(size: 10.5))
            .foregroundStyle(WampumPalette.textMuted)

            HStack {
                Spacer()
                Button("Pin as Host Evidence") {
                    model.pinToolReceiptAsEvidence(receipt)
                }
                .controlSize(.mini)
                .disabled(model.session.researchCase == nil)
            }
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(WampumPalette.surface)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(WampumPalette.border, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Command Approval Sheets

    private var dockerApprovalSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Approve Docker Execution").font(.system(size: 16, weight: .semibold))
            if let plan = model.pendingDockerPlan {
                WorkbenchCard("Frozen Command", icon: "terminal") {
                    Text(([plan.executable.path] + plan.arguments).joined(separator: " "))
                        .font(.system(size: 12, design: .monospaced))
                        .textSelection(.enabled)
                    Text(plan.receipt.targets.isEmpty ? "Local container operation" : "Authorized targets: \(plan.receipt.targets.joined(separator: ", "))")
                        .font(.system(size: 11.5))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
            }
            HStack {
                Button("Cancel", action: model.cancelDockerRun)
                Spacer()
                Button("Execute Command", action: model.allowDockerRun)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 660)
        .background(WampumPalette.canvas)
    }

    private var reconApprovalSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Approve Scoped Tool Execution").font(.system(size: 16, weight: .semibold))
            if let plan = model.pendingReconPlan {
                WorkbenchCard("Frozen argv", icon: "terminal") {
                    Text(([plan.executable.path] + plan.arguments).joined(separator: " "))
                        .font(.system(size: 12, design: .monospaced))
                        .textSelection(.enabled)
                    Text("Authorized target(s): \(plan.receipt.targets.joined(separator: ", "))")
                        .font(.system(size: 11.5))
                        .foregroundStyle(WampumPalette.emerald)
                    if let proxy = plan.egressProxy {
                        StatusPill(text: "Proxychains-NG: \(proxy)", tone: .info)
                    }
                }
            }
            HStack {
                Button("Cancel", action: model.cancelReconRun)
                Spacer()
                Button("Execute Scoped Run", action: model.allowReconRun)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 680)
        .background(WampumPalette.canvas)
    }
}

private struct BolaEditableRow: Identifiable, Equatable {
    let id = UUID()
    var label: String
    var ownedIDs: String
    var headers: String
}

private struct BolaRowsEditor: View {
    @Binding var rawText: String
    @State private var rows: [BolaEditableRow] = []
    @State private var showRaw = false

    private static func decode(_ text: String) -> [BolaEditableRow] {
        let parsed = text.split(separator: "\n", omittingEmptySubsequences: true).map { line -> BolaEditableRow in
            let parts = line.split(separator: "|", maxSplits: 2, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            return BolaEditableRow(
                label: parts.count > 0 ? parts[0] : "",
                ownedIDs: parts.count > 1 ? parts[1] : "",
                headers: parts.count > 2 ? parts[2] : ""
            )
        }
        return parsed.isEmpty
            ? [BolaEditableRow(label: "tenant-a", ownedIDs: "101", headers: "Authorization: Bearer TOKEN_A")]
            : parsed
    }

    private static func encode(_ rows: [BolaEditableRow]) -> String {
        rows.filter { !$0.label.trimmingCharacters(in: .whitespaces).isEmpty }
            .map { "\($0.label) | \($0.ownedIDs) | \($0.headers)" }
            .joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("Identity").font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted).frame(width: 110, alignment: .leading)
                Text("Owned IDs").font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted).frame(width: 110, alignment: .leading)
                Text("Auth Header(s)").font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
                Spacer()
                Button("+ Add Identity") {
                    rows.append(BolaEditableRow(label: "user-\(rows.count + 1)", ownedIDs: "", headers: "Authorization: Bearer "))
                    rawText = Self.encode(rows)
                }
                .controlSize(.mini)
            }

            ForEach($rows) { $row in
                HStack(spacing: 8) {
                    TextField("tenant-a", text: $row.label)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 110)
                    TextField("101, 102", text: $row.ownedIDs)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 110)
                    TextField("Authorization: Bearer …", text: $row.headers)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    Button {
                        rows.removeAll { $0.id == row.id }
                        rawText = Self.encode(rows)
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(WampumPalette.textMuted)
                    }
                    .buttonStyle(.plain)
                    .disabled(rows.count <= 1)
                }
            }
            .onChange(of: rows) { _, updated in
                let encoded = Self.encode(updated)
                if encoded != rawText { rawText = encoded }
            }

            DisclosureGroup("Bulk Pipe-Delimited Text", isExpanded: $showRaw) {
                DarkTextEditor(text: $rawText, placeholder: "label | owned_id1,owned_id2 | Header: value", minHeight: 58)
                    .padding(.top, 4)
            }
            .font(.system(size: 11))
            .foregroundStyle(WampumPalette.textMuted)
        }
        .onAppear { rows = Self.decode(rawText) }
        .onChange(of: rawText) { _, newValue in
            if Self.encode(rows) != newValue {
                rows = Self.decode(newValue)
            }
        }
    }
}

private struct MatrixEditableRow: Identifiable, Equatable {
    let id = UUID()
    var label: String
    var authorized: Bool
    var headers: String
}

private struct IdentityMatrixRowsEditor: View {
    @Binding var rawText: String
    @State private var rows: [MatrixEditableRow] = []

    private static func decode(_ text: String) -> [MatrixEditableRow] {
        let parsed = text.split(separator: "\n", omittingEmptySubsequences: true).map { line -> MatrixEditableRow in
            let parts = line.split(separator: "|", maxSplits: 2, omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            let auth = parts.count > 1 ? parts[1].lowercased().hasPrefix("auth") : false
            return MatrixEditableRow(
                label: parts.count > 0 ? parts[0] : "",
                authorized: auth,
                headers: parts.count > 2 ? parts[2] : ""
            )
        }
        return parsed.isEmpty
            ? [MatrixEditableRow(label: "admin", authorized: true, headers: "Authorization: Bearer ADMIN")]
            : parsed
    }

    private static func encode(_ rows: [MatrixEditableRow]) -> String {
        rows.filter { !$0.label.trimmingCharacters(in: .whitespaces).isEmpty }
            .map { "\($0.label) | \($0.authorized ? "authorized" : "denied") | \($0.headers)" }
            .joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("Role").font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted).frame(width: 100, alignment: .leading)
                Text("Expected").font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted).frame(width: 110, alignment: .leading)
                Text("Header(s)").font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
                Spacer()
                Button("+ Add Role") {
                    rows.append(MatrixEditableRow(label: "role-\(rows.count + 1)", authorized: false, headers: ""))
                    rawText = Self.encode(rows)
                }
                .controlSize(.mini)
            }

            ForEach($rows) { $row in
                HStack(spacing: 8) {
                    TextField("owner", text: $row.label)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 100)
                    Picker("", selection: $row.authorized) {
                        Text("Authorized").tag(true)
                        Text("Denied").tag(false)
                    }
                    .labelsHidden()
                    .frame(width: 110)
                    TextField("Authorization: Bearer … (blank = anon)", text: $row.headers)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    Button {
                        rows.removeAll { $0.id == row.id }
                        rawText = Self.encode(rows)
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(WampumPalette.textMuted)
                    }
                    .buttonStyle(.plain)
                    .disabled(rows.count <= 1)
                }
            }
            .onChange(of: rows) { _, updated in
                let encoded = Self.encode(updated)
                if encoded != rawText { rawText = encoded }
            }
        }
        .onAppear { rows = Self.decode(rawText) }
        .onChange(of: rawText) { _, newValue in
            if Self.encode(rows) != newValue {
                rows = Self.decode(newValue)
            }
        }
    }
}

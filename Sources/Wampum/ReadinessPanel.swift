import SwiftUI
import WorkbenchCore

private let readinessCarbon = Color(red: 0.035, green: 0.043, blue: 0.051)
private let readinessPanel = Color(red: 0.082, green: 0.094, blue: 0.106)
private let readinessAccent = Color(red: 0.36, green: 0.98, blue: 0.62)

private struct ReadinessItem: Identifiable {
    let name: String
    let status: String
    let detail: String
    var id: String { name }
}

private struct ReadinessRow: View {
    let item: ReadinessItem

    private var statusColor: Color {
        switch item.status {
        case "Found", "Connected", "Bundled", "Built-in": readinessAccent
        case "Missing", "Unavailable": .orange
        default: .secondary
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(item.name).font(.system(.body, design: .monospaced))
                Spacer()
                Text(item.status).font(.caption.bold()).foregroundStyle(statusColor)
            }
            Text(item.detail).font(.caption2).foregroundStyle(.secondary).textSelection(.enabled)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(readinessPanel)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }
}

struct ReadinessPanel: View {
    @ObservedObject var model: WorkbenchModel
    @State private var ollamaStatus = "Not checked"
    @State private var checkingOllama = false

    private var customToolsDir: String? {
        let trimmed = model.customToolsDir.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private var reconTools: [ReadinessItem] {
        ReconControl.Tool.allCases.map { tool in
            let url = ReconControl.detect(tool, customToolsDirectory: customToolsDir)
            var detail = url?.path ?? "Not found in PATH or custom tools directory (offline import remains available)."
            if tool == .httpx, let url {
                let kind = ReconControl.classifyHTTPXBinary(url)
                detail = "\(url.path) (\(kind.rawValue))"
            }
            return ReadinessItem(
                name: tool.rawValue,
                status: url == nil ? "Missing" : "Found",
                detail: detail
            )
        }
    }

    private var proxyAndWorkflowTools: [ReadinessItem] {
        let caido = CaidoClient.detectCLI(customToolsDirectory: customToolsDir)
        let mitm = MitmproxyControl.detect(customToolsDirectory: customToolsDir)
        let proxychains = ProxychainsControl.detect(customToolsDirectory: customToolsDir)
        let interactsh = InteractshControl.detect(customToolsDirectory: customToolsDir)
        let semgrep = ReconControl.detectAnyBinary("semgrep", customToolsDirectory: customToolsDir)
        let wordlists = CorporaCatalog.availableWordlists(
            customSecListsDirectory: model.customSecListsDir.isEmpty ? nil : model.customSecListsDir
        )
        let starterTplDir = CorporaCatalog.defaultStarterRoot()?.appendingPathComponent("nuclei-templates-starter")
        let starterTpls = (starterTplDir.flatMap { try? CorporaCatalog.auditTemplateDirectory(at: $0) }) ?? []

        return [
            ReadinessItem(name: "caido / caido-cli", status: caido == nil ? "Loopback API" : "Found",
                          detail: caido?.path ?? "Connects to local Caido GraphQL (\(model.caidoBase)) or imports Caido HAR/JSON exports."),
            ReadinessItem(name: "mitmdump (mitmproxy)", status: mitm == nil ? "Missing" : "Found",
                          detail: mitm?.path ?? "Install mitmproxy for owned loopback capture, or import exported flows."),
            ReadinessItem(name: "proxychains4 (egress)", status: proxychains == nil ? "Missing" : "Found",
                          detail: proxychains?.path ?? "Install proxychains-ng to wrap approved recon tools in strict SOCKS5/HTTP egress."),
            ReadinessItem(name: "interactsh-client (OOB)", status: interactsh == nil ? "Missing" : "Found",
                          detail: interactsh?.path ?? "Install projectdiscovery/interactsh-client for approved OOB callback sessions."),
            ReadinessItem(name: "semgrep", status: semgrep == nil ? "Missing" : "Found",
                          detail: semgrep?.path ?? "Offline Semgrep JSON import is built in."),
            ReadinessItem(name: "JWT Inspector", status: "Built-in",
                          detail: "Built-in offline header, claim, key-header, and clock-skew analyzer in Access tab."),
            ReadinessItem(name: "ARTEX Dual-Graph Planner", status: "Built-in",
                          detail: "Native Asset + Exploration Intent graph with NoiseGovernor & operator approval gate."),
            ReadinessItem(name: "SecLists Wordlists", status: wordlists.isEmpty ? "Missing" : "Bundled",
                          detail: "\(wordlists.count) wordlist pack(s) indexed (starter + custom SecLists root)."),
            ReadinessItem(name: "Nuclei Templates (Provenance)", status: starterTpls.isEmpty ? "Configure Path" : "Bundled",
                          detail: "\(starterTpls.filter(\.safeForScopedRun).count) SHA-256-verified safe starter template(s) ready.")
        ]
    }

    private var browserTools: [ReadinessItem] {
        let nodeFound = FileManager.default.isExecutableFile(atPath: model.browser.nodePath)
        let serverFound = FileManager.default.fileExists(atPath: model.browser.serverPath)
        return [
            ReadinessItem(name: "Node.js", status: nodeFound ? "Found" : "Missing",
                          detail: nodeFound ? model.browser.nodePath : "Not found in the detected Node locations."),
            ReadinessItem(name: "Playwright MCP", status: serverFound ? "Found" : "Missing",
                          detail: serverFound ? model.browser.serverPath : "Not found in the detected npm cache.")
        ]
    }

    private var localTools: [ReadinessItem] {
        let docker = DockerControl.detect()
        let utm = UTMControl.detect()
        let sandboxFound = FileManager.default.isExecutableFile(atPath: "/usr/bin/sandbox-exec")
        return [
            ReadinessItem(name: "Docker CLI", status: docker == nil ? "Missing" : "Found",
                          detail: docker?.path ?? "Not found in /usr/local/bin, /opt/homebrew/bin, or /Applications/Docker.app."),
            ReadinessItem(name: "UTM guest control", status: utm == nil ? "Missing" : "Found",
                          detail: utm?.path ?? "UTM and utmctl were not found at the standard app location."),
            ReadinessItem(name: "Local command guard", status: sandboxFound ? "Found" : "Missing",
                          detail: sandboxFound ? "/usr/bin/sandbox-exec" : "The guarded check runner will not run without this system tool.")
        ]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("LOCAL SETUP & READINESS").font(.system(size: 13, weight: .bold, design: .monospaced)).foregroundStyle(readinessAccent)
                Spacer()
                Button("Done") { dismiss() }
            }
            Text("Checks are explicit, local, and presence-only. Configure optional binary, wordlist, or template directories below.")
                .font(.caption).foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("CUSTOM TOOLCHAIN & CORPORA PATHS").font(.headline).foregroundStyle(readinessAccent)
                        TextField("Custom compiled binaries folder (optional, e.g. ~/Tools/bin)", text: $model.customToolsDir).textFieldStyle(.roundedBorder)
                        TextField("Local SecLists checkout folder (optional)", text: $model.customSecListsDir).textFieldStyle(.roundedBorder)
                        TextField("Local nuclei-templates folder (optional; audited before run)", text: $model.customNucleiTemplatesDir).textFieldStyle(.roundedBorder)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("LOCAL MODEL").font(.headline).foregroundStyle(readinessAccent)
                        ReadinessRow(item: ReadinessItem(name: "Ollama", status: ollamaStatus,
                                                         detail: "Requests the model list from Wampum's configured loopback Ollama endpoint."))
                        HStack {
                            Button(checkingOllama ? "Checking…" : "Check local Ollama") { checkOllama() }
                                .disabled(checkingOllama)
                            if checkingOllama { ProgressView().controlSize(.small) }
                        }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("ACTIVE SCANNERS & CRAWLERS (SCOPE-GATED)").font(.headline).foregroundStyle(readinessAccent)
                        ForEach(reconTools) { ReadinessRow(item: $0) }
                        Text("Executable presence & binary-type preflight only; no target is contacted by these checks.")
                            .font(.caption2).foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("PROXY, EGRESS, OOB, ARTEX & CORPORA").font(.headline).foregroundStyle(readinessAccent)
                        ForEach(proxyAndWorkflowTools) { ReadinessRow(item: $0) }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("BROWSER").font(.headline).foregroundStyle(readinessAccent)
                            Spacer()
                            Button("Refresh detection") { model.browser.detect() }
                        }
                        ForEach(browserTools) { ReadinessRow(item: $0) }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("LOCAL INTEGRATIONS").font(.headline).foregroundStyle(readinessAccent)
                        ForEach(localTools) { ReadinessRow(item: $0) }
                        HStack {
                            Button("Detect UTM VMs (opens UTM)") { model.detectWirelessVMs() }
                                .disabled(model.wirelessBusy || UTMControl.detect() == nil)
                            Button("Run guest preflight (may start VM)") { model.runWirelessPreflight() }
                                .disabled(model.wirelessBusy || UTMControl.detect() == nil || model.wirelessVM.isEmpty)
                        }
                        Text(model.wirelessStatus).font(.caption).textSelection(.enabled)
                        if !model.wirelessPreflightReport.isEmpty {
                            Text(model.wirelessPreflightReport).font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled).foregroundStyle(.secondary)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(20)
        .frame(width: 760, height: 680)
        .background(readinessCarbon)
        .tint(readinessAccent)
    }

    @Environment(\.dismiss) private var dismiss

    private func checkOllama() {
        checkingOllama = true
        ollamaStatus = "Checking local service…"
        Task { @MainActor in
            defer { checkingOllama = false }
            do {
                let models = try await model.client.models()
                ollamaStatus = models.isEmpty
                    ? "Connected; no completion-capable models found."
                    : "Connected; \(models.count) model(s): \(models.map(\.name).joined(separator: ", "))"
            } catch {
                ollamaStatus = "Unavailable: \(error.localizedDescription)"
            }
        }
    }
}

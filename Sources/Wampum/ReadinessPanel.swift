import SwiftUI
import WorkbenchCore

private struct ReadinessItem: Identifiable {
    let name: String
    let status: String
    let detail: String
    var id: String { name }

    var tone: StatusPill.Tone {
        switch status {
        case "Found", "Connected", "Bundled", "Built-in": return .ok
        case "Loopback API": return .info
        case "Missing", "Unavailable", "Configure Path": return .warn
        default: return .neutral
        }
    }
}

private struct ReadinessRow: View {
    let item: ReadinessItem

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.name)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .foregroundStyle(WampumPalette.textPrimary)
                Text(item.detail)
                    .font(.system(size: 10.5))
                    .foregroundStyle(WampumPalette.textMuted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer()
            StatusPill(text: item.status, tone: item.tone)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(WampumPalette.input)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }
}

struct ReadinessPanel: View {
    @ObservedObject var model: WorkbenchModel
    @Environment(\.dismiss) private var dismiss
    @State private var ollamaStatus = "Not checked"
    @State private var checkingOllama = false

    private var customToolsDir: String? {
        let trimmed = model.customToolsDir.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private var reconTools: [ReadinessItem] {
        ReconControl.Tool.allCases.map { tool in
            let url = ReconControl.detect(tool, customToolsDirectory: customToolsDir)
            var detail = url?.path ?? "Not found in PATH (offline report import available)"
            if tool == .httpx, let url {
                let kind = ReconControl.classifyHTTPXBinary(url)
                detail = "\(url.path) (\(kind.rawValue))"
            }
            return ReadinessItem(name: tool.rawValue, status: url == nil ? "Missing" : "Found", detail: detail)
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
            ReadinessItem(name: "caido", status: caido == nil ? "Loopback API" : "Found",
                          detail: caido?.path ?? "GraphQL sync via \(model.caidoBase) + HAR/JSON import"),
            ReadinessItem(name: "mitmdump", status: mitm == nil ? "Missing" : "Found",
                          detail: mitm?.path ?? "mitmproxy CLI not detected"),
            ReadinessItem(name: "proxychains4", status: proxychains == nil ? "Missing" : "Found",
                          detail: proxychains?.path ?? "proxychains-ng not detected"),
            ReadinessItem(name: "interactsh-client", status: interactsh == nil ? "Missing" : "Found",
                          detail: interactsh?.path ?? "interactsh-client not detected"),
            ReadinessItem(name: "semgrep", status: semgrep == nil ? "Missing" : "Found",
                          detail: semgrep?.path ?? "semgrep CLI not detected"),
            ReadinessItem(name: "SecLists Corpora", status: wordlists.isEmpty ? "Missing" : "Bundled",
                          detail: "\(wordlists.count) indexed wordlist pack(s)"),
            ReadinessItem(name: "Nuclei Safe Templates", status: starterTpls.isEmpty ? "Configure Path" : "Bundled",
                          detail: "\(starterTpls.filter(\.safeForScopedRun).count) SHA-256-audited template(s)")
        ]
    }

    private var isolationTools: [ReadinessItem] {
        let nodeFound = FileManager.default.isExecutableFile(atPath: model.browser.nodePath)
        let serverFound = FileManager.default.fileExists(atPath: model.browser.serverPath)
        let docker = DockerControl.detect()
        let utm = UTMControl.detect()
        let sandboxFound = FileManager.default.isExecutableFile(atPath: "/usr/bin/sandbox-exec")
        return [
            ReadinessItem(name: "Node.js", status: nodeFound ? "Found" : "Missing",
                          detail: nodeFound ? model.browser.nodePath : "Not detected"),
            ReadinessItem(name: "@playwright/mcp", status: serverFound ? "Found" : "Missing",
                          detail: serverFound ? model.browser.serverPath : "Not detected"),
            ReadinessItem(name: "Docker CLI", status: docker == nil ? "Missing" : "Found",
                          detail: docker?.path ?? "Not detected"),
            ReadinessItem(name: "UTM (utmctl)", status: utm == nil ? "Missing" : "Found",
                          detail: utm?.path ?? "Not detected"),
            ReadinessItem(name: "sandbox-exec", status: sandboxFound ? "Found" : "Missing",
                          detail: sandboxFound ? "/usr/bin/sandbox-exec" : "Unavailable")
        ]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Toolchain & Environment Readiness")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(WampumPalette.textPrimary)
                    Text("Local filesystem and loopback presence checks — no external network traffic.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    WorkbenchCard("Local Inference & Isolation Bridges", icon: "cpu") {
                        HStack {
                            ReadinessRow(item: ReadinessItem(
                                name: "Ollama Loopback",
                                status: ollamaStatus,
                                detail: "http://127.0.0.1:11434"
                            ))
                            Button(checkingOllama ? "Checking…" : "Probe Ollama") { checkOllama() }
                                .controlSize(.small)
                                .disabled(checkingOllama)
                        }
                        ForEach(isolationTools) { ReadinessRow(item: $0) }
                    }

                    HStack(alignment: .top, spacing: 12) {
                        WorkbenchCard("Active Scanners (9)", icon: "antenna.radiowaves.left.and.right") {
                            ForEach(reconTools) { ReadinessRow(item: $0) }
                        }

                        WorkbenchCard("Proxies, OOB & Corpora", icon: "shield.lefthalf.filled") {
                            ForEach(proxyAndWorkflowTools) { ReadinessRow(item: $0) }
                        }
                    }

                    DisclosureGroup("Custom Binary & Corpora Directories") {
                        VStack(alignment: .leading, spacing: 6) {
                            TextField("Custom binaries directory (e.g. ~/Tools/bin)", text: $model.customToolsDir).textFieldStyle(.roundedBorder)
                            TextField("Custom SecLists directory", text: $model.customSecListsDir).textFieldStyle(.roundedBorder)
                            TextField("Custom nuclei-templates directory", text: $model.customNucleiTemplatesDir).textFieldStyle(.roundedBorder)
                        }
                        .padding(.top, 6)
                    }
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(WampumPalette.textSecondary)
                }
            }
        }
        .padding(20)
        .frame(minWidth: 820, idealWidth: 900, minHeight: 580, idealHeight: 680)
        .background(WampumPalette.canvas)
    }

    private func checkOllama() {
        checkingOllama = true
        Task { @MainActor in
            defer { checkingOllama = false }
            do {
                let found = try await model.client.models()
                ollamaStatus = "Connected"
                model.status = "Ollama reachable (\(found.count) local model(s))."
            } catch {
                ollamaStatus = "Unavailable"
            }
        }
    }
}

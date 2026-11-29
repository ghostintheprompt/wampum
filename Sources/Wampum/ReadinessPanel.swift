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
        case "Found", "Connected": readinessAccent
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

    private var reconTools: [ReadinessItem] {
        let tools: [(String, ReconControl.Tool)] = [
            ("nmap", .nmap),
            ("ffuf", .ffuf),
            ("subfinder", .subfinder)
        ]
        return tools.map { name, tool in
            let path = ReconControl.detect(tool)?.path
            return ReadinessItem(name: name, status: path == nil ? "Missing" : "Found",
                                 detail: path ?? "Not found in standard install locations.")
        }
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
                          detail: docker?.path ?? "Docker actions are unavailable until the CLI is installed."),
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
            Text("Checks are explicit and local. Wampum does not install packages, download models, start scans, or change global settings from this panel.")
                .font(.caption).foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("LOCAL MODEL").font(.headline).foregroundStyle(readinessAccent)
                        ReadinessRow(item: ReadinessItem(name: "Ollama", status: ollamaStatus,
                                                         detail: "The check requests the model list from Wampum's configured loopback Ollama endpoint."))
                        HStack {
                            Button(checkingOllama ? "Checking…" : "Check local Ollama") { checkOllama() }
                                .disabled(checkingOllama)
                            if checkingOllama { ProgressView().controlSize(.small) }
                        }
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("BROWSER").font(.headline).foregroundStyle(readinessAccent)
                            Spacer()
                            Button("Refresh detection") { model.browser.detect() }
                        }
                        ForEach(browserTools) { ReadinessRow(item: $0) }
                        Text("Presence only; connecting and opening an isolated browser remains an explicit action in Browser.")
                            .font(.caption2).foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("RECON TOOLS").font(.headline).foregroundStyle(readinessAccent)
                        ForEach(reconTools) { ReadinessRow(item: $0) }
                        Text("Executable presence only; no target is contacted by these checks.")
                            .font(.caption2).foregroundStyle(.secondary)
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
        .frame(width: 720, height: 640)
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

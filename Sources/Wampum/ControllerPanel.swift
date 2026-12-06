import SwiftUI
import WorkbenchCore

struct ControllerPanel: View {
    @ObservedObject var model: WorkbenchModel
    @ObservedObject var controller: ControllerModel
    var openBrowser: () -> Void

    init(model: WorkbenchModel, openBrowser: @escaping () -> Void) {
        self.model = model
        self.controller = model.controller
        self.openBrowser = openBrowser
    }

    private func quote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private var helper: String {
        if Bundle.main.bundleURL.pathExtension == "app" {
            return Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/WampumController").path
        }
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("build/Wampum.app/Contents/MacOS/WampumController").path
    }

    private var launch: String {
        quote(helper) + " --state-dir " + quote(model.store.directory.path)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "terminal")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(WampumPalette.accent)
                Text("External MCP Lease Controller")
                    .font(.system(size: 14, weight: .semibold))
                StatusPill(
                    text: controller.enabled ? "Lease Active" : "Disabled",
                    tone: controller.enabled ? .ok : .neutral
                )
                Text(controller.owner)
                    .font(.system(size: 11.5))
                    .foregroundStyle(WampumPalette.textMuted)
                Spacer()
                if controller.enabled {
                    Button("Revoke Lease & Disconnect") { controller.revoke(model: model) }
                        .foregroundStyle(WampumPalette.crimson)
                        .controlSize(.small)
                } else {
                    Button("1 · Prepare Handoff") { controller.prepare(model: model) }
                        .controlSize(.small)
                    Button("2 · Grant 15-Min Lease") { controller.enable(model: model) }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(!controller.prepared)
                }
                Button("Open Browser", action: openBrowser)
                    .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(WampumPalette.sidebar)

            Rectangle().fill(WampumPalette.border).frame(height: 1)

            HSplitView {
                VStack(alignment: .leading, spacing: 12) {
                    WorkbenchCard("Frozen Context Handoff", subtitle: controller.status, icon: "doc.plaintext") {
                        if controller.enabled {
                            Text(controller.remaining)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(WampumPalette.emerald)
                        }
                        DarkTextEditor(
                            text: $controller.handoff,
                            placeholder: "Click 'Prepare Handoff' to assemble scope and checkpoint notes for review…",
                            minHeight: 220
                        )
                        .disabled(controller.enabled)

                        DisclosureGroup("MCP Client Registration Command") {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("codex mcp add wampum -- " + launch)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(WampumPalette.textPrimary)
                                    .textSelection(.enabled)
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(WampumPalette.input)
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                            .padding(.top, 4)
                        }
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(WampumPalette.textSecondary)
                    }
                    Spacer()
                }
                .padding(16)
                .frame(minWidth: 380)

                VStack(alignment: .leading, spacing: 12) {
                    if controller.observationTicket != nil {
                        WorkbenchCard("Pending Page Observation Request", icon: "eye") {
                            DarkTextEditor(text: $controller.observationText, minHeight: 140)
                            HStack {
                                Button("Deny", action: controller.denyObservation)
                                Spacer()
                                Button("Share Reviewed Snapshot", action: controller.shareObservation)
                                    .buttonStyle(.borderedProminent)
                            }
                        }
                    }

                    if controller.checkpointTicket != nil {
                        WorkbenchCard("Pending Checkpoint Submission", icon: "square.and.pencil") {
                            DarkTextEditor(text: $controller.checkpointText, minHeight: 120)
                            HStack {
                                Button("Deny", action: controller.denyCheckpoint)
                                Spacer()
                                Button("Append to Case Notes") { controller.saveCheckpoint(model: model) }
                                    .buttonStyle(.borderedProminent)
                            }
                        }
                    }

                    if model.browser.proposedControllerID != nil {
                        WorkbenchCard("Browser Action Pending Approval", icon: "globe") {
                            Text("An MCP client proposed a browser interaction. Review and approve its arguments in the Browser workspace.")
                                .font(.system(size: 12))
                                .foregroundStyle(WampumPalette.textSecondary)
                            Button("Inspect in Browser", action: openBrowser)
                                .buttonStyle(.borderedProminent)
                        }
                    }

                    if controller.observationTicket == nil && controller.checkpointTicket == nil && model.browser.proposedControllerID == nil {
                        WorkbenchEmptyState(
                            icon: "checkmark.shield",
                            title: "No Pending Controller Requests",
                            detail: "15-minute lease cap · 20 action proposals · 120 RPC calls · 256 KB response ceiling. Every browser action, observation, and checkpoint pauses here for explicit approval."
                        )
                    }
                }
                .padding(16)
                .frame(minWidth: 360)
            }
        }
        .background(WampumPalette.canvas)
    }
}

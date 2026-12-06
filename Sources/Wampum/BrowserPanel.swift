import SwiftUI
import AppKit
import WorkbenchCore

private enum BrowserInspectorTab: String, CaseIterable, Identifiable {
    case actions = "Actions"
    case snapshot = "DOM Snapshot"
    case console = "Diagnostics"
    var id: String { rawValue }
}

struct BrowserPanel: View {
    @ObservedObject var model: WorkbenchModel
    @ObservedObject var browser: BrowserModel
    var showInspector: Bool = true
    var onOpenChat: (() -> Void)?

    @State private var inspector: BrowserInspectorTab = .actions
    @State private var showReset = false

    init(model: WorkbenchModel, showInspector: Bool = true, onOpenChat: (() -> Void)? = nil) {
        self.model = model
        self.browser = model.browser
        self.showInspector = showInspector
        self.onOpenChat = onOpenChat
    }

    var body: some View {
        VStack(spacing: 0) {
            browserAddressBar
            Rectangle().fill(WampumPalette.border).frame(height: 1)

            HStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 10) {
                    if !browser.connected {
                        connectionConfigBanner
                    }

                    ZStack {
                        RoundedRectangle(cornerRadius: 10)
                            .fill(WampumPalette.input)
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(WampumPalette.border, lineWidth: 1))

                        if let data = browser.screenshot, let image = NSImage(data: data) {
                            Image(nsImage: image)
                                .resizable()
                                .scaledToFit()
                                .padding(6)
                        } else {
                            WorkbenchEmptyState(
                                icon: "globe.desk",
                                title: browser.connected ? "Connected — Ready to Navigate" : "Isolated Chrome Bridge Disconnected",
                                detail: browser.connected
                                    ? "Enter an authorized URL above or run Self-Check to render the controlled tab."
                                    : "Connects to an ephemeral Chrome context via Playwright MCP without touching your personal browser profile.",
                                actionTitle: browser.connected ? "Run Self-Check" : "Connect Browser",
                                action: browser.connected
                                    ? browser.loadSelfCheck
                                    : {
                                        browser.requestConnect(
                                            scenario: model.session.lab?.id,
                                            authorizedScope: model.engagementScope,
                                            contractHash: try? model.session.researchCase?.contract.digest()
                                        )
                                    }
                            )
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                    HStack(spacing: 10) {
                        Text(browser.status)
                            .font(.system(size: 11.5))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .lineLimit(1)
                            .textSelection(.enabled)
                        Spacer()
                        if let time = browser.capturedAt {
                            Text("Captured " + time.formatted(date: .omitted, time: .standard))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(WampumPalette.textMuted)
                        }
                        Toggle("Auto-refresh", isOn: $browser.livePreview)
                            .toggleStyle(.checkbox)
                            .font(.system(size: 11.5))
                            .disabled(!browser.connected)
                        Button("Send Frame to Chat") {
                            if model.attachBrowserCapture() { onOpenChat?() }
                        }
                        .controlSize(.small)
                        .disabled(browser.screenshot == nil || browser.busy || browser.capturing)
                    }
                }
                .padding(14)
                .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)

                if showInspector {
                    Rectangle().fill(WampumPalette.border).frame(width: 1)
                    browserInspectorDrawer
                }
            }
        }
        .background(WampumPalette.canvas)
        .onAppear {
            browser.goal = model.session.browserGoal ?? ""
            if let url = model.session.browserURL { browser.address = url }
        }
        .onChange(of: browser.goal) { _, value in model.session.browserGoal = value; model.persist() }
        .onChange(of: browser.address) { _, value in model.session.browserURL = value; model.persist() }
        .task {
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 3_000_000_000) } catch { return }
                if browser.connected && browser.livePreview && !browser.busy && !browser.capturing && browser.capturedAt != nil {
                    await browser.capture()
                }
            }
        }
        .confirmationDialog("Allow external browser connections?", isPresented: $browser.showExternalWarning, titleVisibility: .visible) {
            Button("Allow External Session", action: browser.connect)
            Button("Cancel", role: .cancel) { browser.showExternalWarning = false }
        } message: {
            Text("Opens an isolated Chrome context with external network access. Disconnect closes the session.")
        }
        .confirmationDialog("Reset rejected browser calls?", isPresented: $showReset, titleVisibility: .visible) {
            Button("Reset Rejections", action: browser.resetRejections)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Clears prior rejection locks after scope or connection changes.")
        }
        .sheet(isPresented: $browser.showPlanReview) {
            VStack(alignment: .leading, spacing: 12) {
                Text("Review Browser Context for Local Model")
                    .font(.system(size: 16, weight: .semibold))
                Text("Proposes a single browser action for operator approval.")
                    .font(.system(size: 12))
                    .foregroundStyle(WampumPalette.textSecondary)
                ScrollView {
                    Text(browser.planPreview)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .background(WampumPalette.input)
                .clipShape(RoundedRectangle(cornerRadius: 8))
                HStack {
                    Button("Cancel", action: browser.cancelPlan)
                    Spacer()
                    Button("Request Proposal") { browser.sendPlan(model: model) }
                        .buttonStyle(.borderedProminent)
                }
            }
            .padding(20)
            .frame(minWidth: 760, idealWidth: 840, minHeight: 520, idealHeight: 620)
            .background(WampumPalette.canvas)
        }
    }

    private var browserAddressBar: some View {
        HStack(spacing: 8) {
            StatusPill(
                text: browser.connected ? "Connected" : "Offline",
                tone: browser.connected ? .ok : .neutral,
                icon: browser.connected ? "circle.fill" : "circle"
            )

            TextField("http://127.0.0.1:8080 or authorized URL…", text: $browser.address)
                .font(.system(size: 12.5, design: .monospaced))
                .textFieldStyle(.roundedBorder)
                .controlSize(.regular)
                .onSubmit { if browser.connected { browser.navigate() } }

            Button("Go", action: browser.navigate)
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(!browser.connected || browser.busy || browser.capturing)

            Button("Refresh", action: browser.refresh)
                .controlSize(.small)
                .disabled(!browser.connected || browser.busy || browser.capturing)

            Button("Self-Check", action: browser.loadSelfCheck)
                .controlSize(.small)
                .disabled(!browser.connected || browser.busy || browser.capturing)

            if browser.busy || browser.capturing {
                ProgressView().controlSize(.small)
                Button("Stop", action: browser.stop).controlSize(.small)
            }

            if browser.connected {
                Button("Disconnect", action: browser.disconnect).controlSize(.small)
            } else {
                Button("Connect") {
                    browser.requestConnect(
                        scenario: model.session.lab?.id,
                        authorizedScope: model.engagementScope,
                        contractHash: try? model.session.researchCase?.contract.digest()
                    )
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(browser.busy || browser.disconnecting)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(WampumPalette.sidebar)
    }

    private var connectionConfigBanner: some View {
        WorkbenchCard("Session Isolation", icon: "shield.checkered") {
            HStack(spacing: 18) {
                Toggle("Loopback URLs only", isOn: $browser.localOnly)
                    .disabled(browser.busy)
                Toggle("Show visible Chrome window", isOn: $browser.showChromeWindow)
                    .disabled(browser.busy)
                Spacer()
                DisclosureGroup("Bridge Paths") {
                    VStack(alignment: .leading, spacing: 6) {
                        TextField("Node binary", text: $browser.nodePath).textFieldStyle(.roundedBorder).controlSize(.small)
                        TextField("@playwright/mcp/cli.js", text: $browser.serverPath).textFieldStyle(.roundedBorder).controlSize(.small)
                        Button("Auto-Detect Paths", action: browser.detect).controlSize(.small)
                    }
                    .padding(.top, 6)
                }
                .frame(maxWidth: 320)
            }
            .font(.system(size: 12))
        }
    }

    private var browserInspectorDrawer: some View {
        VStack(alignment: .leading, spacing: 10) {
            SubTabBar(tabs: BrowserInspectorTab.allCases, selection: $inspector, label: { $0.rawValue })

            switch inspector {
            case .actions:
                WorkbenchCard("Model-Assisted Navigation", icon: "sparkles") {
                    HStack(spacing: 6) {
                        Picker("Model", selection: $model.session.model) {
                            Text("Select model").tag("")
                            ForEach(model.models) { m in Text(m.name).tag(m.name) }
                        }
                        .labelsHidden()
                        .controlSize(.small)
                        Button("Discover", action: model.discover).controlSize(.small).disabled(browser.busy)
                    }
                    TextField("Objective (e.g. submit login form and inspect account ID)", text: $browser.goal)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                    Button("Propose Next Action…") { browser.preparePlan(model: model) }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(!browser.connected || browser.busy || browser.capturing || browser.proposed != nil)
                }

                if let call = browser.proposed {
                    WorkbenchCard("Pending Action Approval", icon: "hand.raised") {
                        Text(call.name)
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .foregroundStyle(WampumPalette.amber)
                        ScrollView {
                            Text(call.arguments.pretty)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 130)
                        HStack {
                            Button("Deny") { browser.denyProposal(model: model) }.controlSize(.small)
                            Spacer()
                            Button("Allow Action") { browser.approveProposal(model: model) }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                                .disabled(browser.busy || browser.capturing)
                        }
                    }
                }

                if let receipt = browser.receipts.last {
                    Text("Last receipt: " + receipt.summary)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(WampumPalette.textMuted)
                        .textSelection(.enabled)
                }

                Text("Event Log")
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(WampumPalette.textSecondary)

                ScrollView {
                    Text(browser.events.isEmpty ? "No browser events yet." : browser.events.joined(separator: "\n"))
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .background(WampumPalette.input)
                .clipShape(RoundedRectangle(cornerRadius: 7))

            case .snapshot:
                ScrollView {
                    Text(browser.snapshot.isEmpty ? "Navigate to a page to inspect its accessibility snapshot." : browser.snapshot)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(WampumPalette.textPrimary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .background(WampumPalette.input)
                .clipShape(RoundedRectangle(cornerRadius: 7))

            case .console:
                HStack(spacing: 6) {
                    Button("Read Console", action: browser.inspectConsole)
                        .controlSize(.small)
                        .disabled(!browser.connected || browser.busy || browser.capturing)
                    Button("Reveal Logs", action: browser.revealLogs)
                        .controlSize(.small)
                    Button("Reset Locks…") { showReset = true }
                        .controlSize(.small)
                        .disabled(browser.busy || browser.capturing)
                }
                ScrollView {
                    Text(browser.diagnostics.isEmpty ? "No console or bridge diagnostics recorded." : browser.diagnostics)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .background(WampumPalette.input)
                .clipShape(RoundedRectangle(cornerRadius: 7))
            }
        }
        .padding(12)
        .frame(width: 350)
        .background(WampumPalette.sidebar)
    }
}

struct ImageAttachmentTray: View {
    @ObservedObject var model: WorkbenchModel
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Button("Attach Image…", action: model.addImages)
                    .controlSize(.mini)
                    .disabled(model.busy || model.showRequestReview)
                if !(model.session.images ?? []).isEmpty {
                    Button("OCR Text", action: model.extractImageText).controlSize(.mini)
                    Button("Clear") { model.session.images = []; model.persist() }.controlSize(.mini)
                }
            }
            if !(model.session.images ?? []).isEmpty {
                HStack(spacing: 6) {
                    ForEach(model.session.images ?? [], id: \.self) { path in
                        if let data = try? ImageAttachments.data(path, directory: model.imageDirectory),
                           let image = NSImage(data: data) {
                            Image(nsImage: image)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 84, height: 56)
                                .clipShape(RoundedRectangle(cornerRadius: 5))
                        }
                    }
                }
            }
        }
    }
}

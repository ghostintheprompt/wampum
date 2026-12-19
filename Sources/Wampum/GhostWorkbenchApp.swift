import SwiftUI
import AppKit
import WorkbenchCore

@main struct WampumApp: App {
    @StateObject private var model = WorkbenchModel(
        startCleanOnLaunch: ProcessInfo.processInfo.environment["WAMPUM_RESTORE_ON_LAUNCH"] != "1"
    )

    var body: some Scene {
        WindowGroup {
            WorkbenchView(model: model)
                .frame(minWidth: 1140, minHeight: 740)
                .preferredColorScheme(.dark)
        }
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open Folder…", action: model.chooseProject)
                    .keyboardShortcut("o")
                if !model.recentProjects.isEmpty {
                    Menu("Open Recent") {
                        ForEach(model.recentProjects, id: \.self) { path in
                            Button(URL(fileURLWithPath: path).lastPathComponent + " — " + path) {
                                model.openProject(at: URL(fileURLWithPath: path))
                            }
                        }
                        Divider()
                        Button("Clear Recent Folders", action: model.clearRecentProjects)
                    }
                }
                Button("Close Folder", action: model.closeProject)
                    .disabled(model.session.project.isEmpty)
                Button("New Note File…", action: model.newFile)
                    .keyboardShortcut("n")
                    .disabled(model.session.project.isEmpty)
                Divider()
                Button("Save File", action: model.saveFile)
                    .keyboardShortcut("s")
                    .disabled(model.session.file.isEmpty)
                Menu("Export Markdown") {
                    Button("Latest Reply…") {
                        if let reply = model.session.messages.last(where: { $0.role == "assistant" }) {
                            model.saveMarkdownResponse(reply.content)
                        }
                    }.disabled(model.busy || !model.session.messages.contains(where: { $0.role == "assistant" }))
                    Button("All Replies…") { model.saveConversation(assistantOnly: true) }
                        .disabled(model.busy || !model.session.messages.contains(where: { $0.role == "assistant" }))
                    Button("Entire Chat…") { model.saveConversation() }
                        .disabled(model.busy || model.session.messages.isEmpty)
                }
                Divider()
                Button("New Engagement…") { model.showNewEngagementSheet = true }
                    .keyboardShortcut("e", modifiers: [.command, .shift])
                    .disabled(model.busy || model.showRequestReview)
                Button("Import Saved Contract JSON…", action: model.importResearchContract)
                    .disabled(model.busy || model.showRequestReview)
                Button("Launch 1-Click Playtest Lab", action: model.launchPlaytestLabAndScope)
                    .disabled(model.busy)
                Button("Capture Case Source…", action: model.captureCaseSource)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Import Case Ledger…", action: model.importResearchLedger)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Inspect Source Coverage…", action: model.inspectResearchCase)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Sections & Substantive Review…", action: model.openResearchSections)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Whole-Document Quality Review…", action: model.openQualityReview)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Build Document from Sources…", action: model.prepareResearchDocument)
                    .disabled(model.busy || model.running || model.showRequestReview)
                Button("Review Document Check…", action: model.reviewDocumentCheck)
                    .disabled(model.busy || model.running || model.session.documentJob == nil)
                Divider()
                Button("Toolchain Readiness…") { model.showReadinessSheet = true }
                Button("Model SHA-256 Integrity…") { model.showIntegritySheet = true }
                Button("External MCP Controller…") { model.showControllerSheet = true }
                Divider()
                Button("Save Checkpoint", action: model.snapshot)
                    .keyboardShortcut("s", modifiers: [.command, .shift])
                Button("Restore Checkpoint…", action: model.restoreCheckpoint)
                Divider()
                Button("Clear Workspace History…", role: .destructive) {
                    model.showClearHistoryConfirmation = true
                }
            }
        }
    }
}

private enum CodeInspectorTab: String, CaseIterable, Identifiable {
    case assistant = "Assistant"
    case memory = "Case"
    case network = "Network"
    case privacy = "Privacy"
    var id: String { rawValue }
}

struct WorkbenchView: View {
    @ObservedObject var model: WorkbenchModel
    @State private var surface: WorkbenchSurface = WorkbenchSurface.fromStartEnvironment(
        ProcessInfo.processInfo.environment["WAMPUM_START_SURFACE"]
    )
    @State private var showLeftRail = true
    @State private var showRightDrawer = true
    @State private var showExplorer = true
    @State private var showCheckRunner = true
    @State private var showInFileFind = false
    @State private var query = ""
    @State private var projectSearchQuery = ""
    @State private var inFileSearch = ""
    @State private var inFileSearchSequence = 0
    @State private var inFileSearchDirection = 1
    @State private var inFileSearchStatus = ""
    @State private var detail: CodeInspectorTab = .assistant
    @State private var documentReviewTab = "Chapter"

    private func requestInFileSearch(_ direction: Int) {
        inFileSearchDirection = direction
        inFileSearchSequence += 1
    }

    private func fileIcon(for path: String) -> String {
        switch URL(fileURLWithPath: path).pathExtension.lowercased() {
        case "swift": return "swift"
        case "md", "markdown": return "doc.richtext"
        case "json", "jsonl", "sarif": return "curlybraces"
        case "sh", "bash", "zsh": return "terminal"
        case "py", "js", "ts", "cjs", "mjs": return "chevron.left.forwardslash.chevron.right"
        default: return "doc.text"
        }
    }

    var body: some View {
        withReviewSheets(withSystemSheets(withConfirmationDialogs(withLifecycle(mainShell))))
    }

    private var mainShell: some View {
        VStack(spacing: 0) {
            topHeaderBar
            Rectangle().fill(WampumPalette.border).frame(height: 1)

            HStack(spacing: 0) {
                if showLeftRail {
                    leftNavigationRail
                    Rectangle().fill(WampumPalette.border).frame(width: 1)
                }

                Group {
                    switch surface {
                    case .code:
                        codeWorkspace
                    case .browser:
                        BrowserPanel(model: model, showInspector: showRightDrawer, onOpenChat: { surface = .code; showRightDrawer = true })
                    case .recon, .access, .wireless, .findings, .swarm:
                        ToolsPanel(model: model, activeSurface: surface, showReceiptsDrawer: showRightDrawer)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Rectangle().fill(WampumPalette.border).frame(height: 1)
            bottomStatusBar
        }
        .background(WampumPalette.canvas)
        .tint(WampumPalette.accent)
    }

    private func withLifecycle<V: View>(_ content: V) -> some View {
        content
            .task {
                while !Task.isCancelled {
                    model.controller.poll(model: model)
                    do { try await Task.sleep(nanoseconds: 500_000_000) } catch { return }
                }
            }
            .onReceive(model.$session.debounce(for: .milliseconds(500), scheduler: RunLoop.main)) { _ in
                model.persist()
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                model.shutdown()
            }
            .onChange(of: detail) { _, value in
                if value == .network { model.refreshNetwork() }
            }
            .onChange(of: model.session.file) { _, _ in
                inFileSearchStatus = ""
            }
            .onChange(of: model.session.project) { _, _ in
                projectSearchQuery = ""
                model.projectSearchResults = []
                model.projectSearchStatus = "Search saved text files in the open folder."
            }
            .onChange(of: model.session.model) { _, _ in
                Task { await model.inspectModel() }
            }
            .onAppear {
                let startEnv = ProcessInfo.processInfo.environment["WAMPUM_START_SURFACE"]?.lowercased()
                if startEnv == "integrity" { model.showIntegritySheet = true }
                else if startEnv == "controller" { model.showControllerSheet = true }
            }
    }

    private func withConfirmationDialogs<V: View>(_ content: V) -> some View {
        content
            .confirmationDialog("Allow external network for this command?", isPresented: $model.showNetworkConfirmation, titleVisibility: .visible) {
                Button("Allow for This Run", action: model.allowExternalRun)
                Button("Cancel", role: .cancel, action: model.cancelExternalRun)
            } message: {
                Text("Grant applies to this single execution only.\n\n" + model.pendingNetworkCommand)
            }
            .confirmationDialog("Review Project Task", isPresented: $model.showCheckTaskReview, titleVisibility: .visible) {
                Button("Run Locally", action: model.runReviewedCheckTask)
                Button("Cancel", role: .cancel, action: model.cancelCheckTaskReview)
            } message: {
                Text("Task: \(model.pendingCheckTask?.name ?? "Unavailable")\nSource: \(model.pendingCheckTask?.source ?? "Unavailable")\nCommand: \(model.pendingCheckTask?.command ?? "Unavailable")\nDirectory: \(model.pendingCheckTaskDirectory)\nNetwork: loopback-restricted.")
            }
            .confirmationDialog("Close unsaved draft?", isPresented: Binding(get: { model.pendingCloseTab != nil }, set: { if !$0 { model.pendingCloseTab = nil } }), titleVisibility: .visible) {
                if let path = model.pendingCloseTab {
                    Button("Save and Close") { model.saveAndCloseTab(path) }
                    Button("Discard Draft", role: .destructive) { model.closeEditorTab(path, discardChanges: true) }
                }
                Button("Cancel", role: .cancel) { model.pendingCloseTab = nil }
            } message: {
                Text("Save or discard \(model.pendingCloseTab ?? "this file"). Discarded drafts are backed up in a local checkpoint.")
            }
            .confirmationDialog("Clear workspace history and sticky state?", isPresented: $model.showClearHistoryConfirmation, titleVisibility: .visible) {
                Button("Clear History & Reset Workspace", role: .destructive, action: model.clearWorkspaceHistory)
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Closes any open folder and clears recent folders, imported scenarios, checkpoints, saved check logs, and transient browser captures. Case evidence pins and Keychain items are preserved.")
            }
            .alert("Wampum", isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
                Button("OK") { model.error = nil }
            } message: {
                Text(model.error ?? "")
            }
    }

    private func withSystemSheets<V: View>(_ content: V) -> some View {
        content
            .sheet(isPresented: $model.showNewEngagementSheet) { NewEngagementSheet(model: model) }
            .sheet(isPresented: $model.showReadinessSheet) { ReadinessPanel(model: model) }
            .sheet(isPresented: $model.showIntegritySheet) {
                VStack(spacing: 0) {
                    HStack {
                        Spacer()
                        Button("Done") { model.showIntegritySheet = false }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .background(WampumPalette.sidebar)
                    IntegrityPanel(model: model.integrity)
                }
                .frame(minWidth: 860, idealWidth: 960, minHeight: 580, idealHeight: 680)
                .background(WampumPalette.canvas)
            }
            .sheet(isPresented: $model.showControllerSheet) {
                VStack(spacing: 0) {
                    HStack {
                        Spacer()
                        Button("Done") { model.showControllerSheet = false }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .background(WampumPalette.sidebar)
                    ControllerPanel(model: model, openBrowser: {
                        model.showControllerSheet = false
                        surface = .browser
                    })
                }
                .frame(minWidth: 840, idealWidth: 920, minHeight: 540, idealHeight: 640)
                .background(WampumPalette.canvas)
            }
            .sheet(isPresented: $model.showQualityReview) { ResearchQualityView(model: model) }
            .sheet(isPresented: $model.showResearchSections) { ResearchSectionsView(model: model) }
    }

    private func withReviewSheets<V: View>(_ content: V) -> some View {
        content
            .sheet(isPresented: $model.showSourceCoverage) {
                if let state = model.session.researchCase {
                    ResearchCoverageView(model: model, state: state)
                }
            }
            .sheet(isPresented: $model.showRequestReview, onDismiss: model.cancelRequestReview) { requestReviewSheet }
            .sheet(isPresented: $model.showProbeReview) { probeReviewSheet }
            .sheet(isPresented: $model.showDocumentReview) { documentReviewSheet }
            .sheet(isPresented: $model.showProposal) { proposalReviewSheet }
            .sheet(isPresented: $model.showPatchReview, onDismiss: model.cancelPatchReview) { patchReviewSheet }
    }

    // MARK: - Top Header Bar

    private var topHeaderBar: some View {
        HStack(spacing: 10) {
            Button {
                showLeftRail.toggle()
            } label: {
                Image(systemName: "sidebar.leading")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(showLeftRail ? WampumPalette.textPrimary : WampumPalette.textSecondary)
                    .frame(width: 28, height: 26)
            }
            .buttonStyle(.plain)
            .help("Toggle navigation sidebar")

            Text("Wampum")
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(WampumPalette.textPrimary)

            Rectangle().fill(WampumPalette.border).frame(width: 1, height: 16)

            projectMenuPill
            engagementMenuPill

            Spacer(minLength: 12)

            if model.playtestPort > 0 {
                HStack(spacing: 6) {
                    StatusPill(text: "Lab :\(String(model.playtestPort))", tone: .ok, icon: "bolt.horizontal.circle.fill")
                    Button(model.playtestPatched ? "Revert BOLA Fix" : "Patch BOLA") {
                        model.togglePlaytestPatch(!model.playtestPatched)
                    }
                    .controlSize(.small)
                }
            }

            Menu {
                Button("Toolchain Readiness…") { model.showReadinessSheet = true }
                Button("Model SHA-256 Integrity…") { model.showIntegritySheet = true }
                Button("External MCP Controller…" + (model.controller.enabled ? " (Active)" : "")) {
                    model.showControllerSheet = true
                }
                Divider()
                Button("Save Checkpoint", action: model.snapshot)
                Button("Restore Checkpoint…", action: model.restoreCheckpoint)
                if !model.labs.isEmpty {
                    Divider()
                    Button("Clear Imported Scenarios (\(model.labs.count))", role: .destructive, action: model.clearScenarios)
                }
                Divider()
                Button("Clear Workspace History…", role: .destructive) {
                    model.showClearHistoryConfirmation = true
                }
            } label: {
                Label("System", systemImage: "slider.horizontal.3")
                    .font(.system(size: 12, weight: .medium))
            }
            .menuStyle(.borderlessButton)
            .fixedSize()

            Button {
                showRightDrawer.toggle()
            } label: {
                Image(systemName: "sidebar.trailing")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(showRightDrawer ? WampumPalette.textPrimary : WampumPalette.textSecondary)
                    .frame(width: 28, height: 26)
            }
            .buttonStyle(.plain)
            .help("Toggle inspector / receipts drawer")
        }
        .padding(.horizontal, 12)
        .frame(height: 44)
        .background(WampumPalette.sidebar)
    }

    private var projectMenuPill: some View {
        Menu {
            Button("Open Folder…", action: model.chooseProject)
            if !model.recentProjects.isEmpty {
                Divider()
                ForEach(model.recentProjects, id: \.self) { path in
                    Button(URL(fileURLWithPath: path).lastPathComponent + "  —  " + (path as NSString).abbreviatingWithTildeInPath) {
                        model.openProject(at: URL(fileURLWithPath: path))
                    }
                }
                Divider()
                Button("Clear Recent Folders", action: model.clearRecentProjects)
            }
            if !model.session.project.isEmpty {
                Divider()
                Button("New Note File…", action: model.newFile)
                Button("Refresh File Tree", action: model.refreshFiles)
                Button("Close Folder", action: model.closeProject)
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: model.session.project.isEmpty ? "folder.badge.plus" : "folder.fill")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(model.session.project.isEmpty ? WampumPalette.textSecondary : WampumPalette.accent)
                Text(model.session.project.isEmpty ? "No Folder" : URL(fileURLWithPath: model.session.project).lastPathComponent)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(WampumPalette.textPrimary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(WampumPalette.surface)
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(WampumPalette.border, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
    }

    private var engagementMenuPill: some View {
        let contract = model.session.researchCase?.contract
        let scopeItems = (contract?.authorizedScope ?? []) + (contract?.allowedCIDRs ?? [])
        return Menu {
            Button("New Engagement…") { model.showNewEngagementSheet = true }
            Button(model.playtestPort > 0 ? "Reset 1-Click Playtest Lab (:\(String(model.playtestPort)))" : "Start 1-Click Playtest Lab (Loopback)") {
                model.launchPlaytestLabAndScope()
            }
            Button("Import Saved Contract JSON…", action: model.importResearchContract)
            if contract != nil {
                Divider()
                Button("Capture Case Source…", action: model.captureCaseSource)
                Button("Import Case Ledger…", action: model.importResearchLedger)
                Button("Source Coverage…", action: model.inspectResearchCase)
                Button("Sections & Reviews…", action: model.openResearchSections)
                Button("Quality Release Gate…", action: model.openQualityReview)
            }
        } label: {
            HStack(spacing: 6) {
                Circle()
                    .fill(contract == nil ? WampumPalette.textMuted : (scopeItems.isEmpty ? WampumPalette.amber : WampumPalette.emerald))
                    .frame(width: 7, height: 7)
                Text(contract.map { "Case: \($0.id)" } ?? "No Engagement")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(WampumPalette.textPrimary)
                    .lineLimit(1)
                if let firstScope = scopeItems.first {
                    Text("· \(firstScope)" + (scopeItems.count > 1 ? " +\(scopeItems.count - 1)" : ""))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(WampumPalette.surface)
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(WampumPalette.border, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
    }

    // MARK: - Left Navigation Rail

    private func navBadge(for item: WorkbenchSurface) -> String? {
        switch item {
        case .code:
            return model.files.isEmpty ? nil : "\(model.files.count)"
        case .browser:
            return model.browser.connected ? "Live" : nil
        case .recon:
            let pending = model.artexState.intents.filter { $0.state == .awaitingApproval }.count
            let total = model.rankedReconLeads.count + pending
            return total > 0 ? "\(total)" : nil
        case .findings:
            let count = model.session.researchCase?.ledger.facts.count ?? 0
            return count > 0 ? "\(count)" : nil
        case .swarm:
            return model.swarmResults.isEmpty ? nil : "\(model.swarmResults.count)"
        default:
            return nil
        }
    }

    private var leftNavigationRail: some View {
        VStack(alignment: .leading, spacing: 16) {
            ForEach(WorkbenchSurface.Section.allCases, id: \.rawValue) { section in
                VStack(alignment: .leading, spacing: 3) {
                    Text(section.rawValue)
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(WampumPalette.textMuted)
                        .padding(.horizontal, 10)
                        .padding(.bottom, 2)

                    ForEach(WorkbenchSurface.allCases.filter { $0.section == section }) { item in
                        let active = surface == item
                        Button {
                            surface = item
                        } label: {
                            HStack(spacing: 9) {
                                Image(systemName: item.icon)
                                    .font(.system(size: 12.5, weight: active ? .semibold : .regular))
                                    .foregroundStyle(active ? WampumPalette.accent : WampumPalette.textSecondary)
                                    .frame(width: 16)
                                Text(item.rawValue)
                                    .font(.system(size: 12.5, weight: active ? .semibold : .regular))
                                    .foregroundStyle(active ? WampumPalette.textPrimary : WampumPalette.textSecondary)
                                    .lineLimit(1)
                                Spacer(minLength: 4)
                                if let badge = navBadge(for: item) {
                                    Text(badge)
                                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                                        .foregroundStyle(badge == "Live" || badge == "On" ? WampumPalette.emerald : WampumPalette.textSecondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background((badge == "Live" || badge == "On" ? WampumPalette.emerald : Color.white).opacity(0.10))
                                        .clipShape(Capsule())
                                }
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6.5)
                            .background(active ? WampumPalette.elevated : Color.clear)
                            .overlay(
                                RoundedRectangle(cornerRadius: 7)
                                    .stroke(active ? WampumPalette.borderStrong : Color.clear, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            Spacer()
        }
        .padding(10)
        .frame(width: 192)
        .background(WampumPalette.sidebar)
    }

    // MARK: - Code Workspace

    private var codeWorkspace: some View {
        let projectCheckCatalog = model.projectCheckCatalog
        let projectCheckTasks = projectCheckCatalog.tasks
        let currentProjectRoot = model.workspace?.root.path
        let projectSearchResults = model.projectSearchResults.filter { $0.project == currentProjectRoot }

        return HStack(spacing: 0) {
            if showExplorer {
                explorerPane(projectSearchResults: projectSearchResults)
                Rectangle().fill(WampumPalette.border).frame(width: 1)
            }

            VStack(spacing: 0) {
                EditorTabStrip(model: model)
                editorToolbar
                if showInFileFind && !model.session.file.isEmpty {
                    inFileFindBar
                }
                Rectangle().fill(WampumPalette.border).frame(height: 1)

                if model.session.file.isEmpty {
                    editorEmptyState
                } else {
                    CodeEditor(
                        text: $model.session.draft,
                        filePath: model.session.file,
                        findText: inFileSearch,
                        findSequence: inFileSearchSequence,
                        findDirection: inFileSearchDirection,
                        findStatus: $inFileSearchStatus,
                        jumpLine: model.editorJumpLine,
                        jumpSequence: model.editorJumpSequence
                    )
                    .id(model.session.project + ":" + model.session.file)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }

                Rectangle().fill(WampumPalette.border).frame(height: 1)
                checkRunnerDrawer(tasks: projectCheckTasks, notices: projectCheckCatalog.notices)
            }
            .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)

            if showRightDrawer {
                Rectangle().fill(WampumPalette.border).frame(width: 1)
                codeInspectorDrawer
            }
        }
    }

    private func explorerPane(projectSearchResults: [ProjectSearchMatch]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Files")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(WampumPalette.textSecondary)
                Spacer()
                if !model.session.project.isEmpty {
                    Button(action: model.newFile) {
                        Image(systemName: "doc.badge.plus").font(.system(size: 12))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(WampumPalette.textSecondary)
                    .help("New file in folder")

                    Button(action: model.refreshFiles) {
                        Image(systemName: "arrow.clockwise").font(.system(size: 11.5))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(WampumPalette.textSecondary)
                    .help("Refresh file list")

                    Button(action: model.closeProject) {
                        Image(systemName: "xmark.circle").font(.system(size: 12))
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(WampumPalette.textSecondary)
                    .help("Close folder")
                }
            }

            if model.session.project.isEmpty {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Start with a clean workspace or open a local folder.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                    Button("Open Folder…", action: model.chooseProject)
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                    if !model.recentProjects.isEmpty {
                        Divider()
                        HStack {
                            Text("Recent")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(WampumPalette.textMuted)
                            Spacer()
                            Button("Clear") { model.clearRecentProjects() }
                                .font(.system(size: 10.5))
                                .buttonStyle(.plain)
                                .foregroundStyle(WampumPalette.textMuted)
                        }
                        ScrollView {
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(model.recentProjects, id: \.self) { path in
                                    Button {
                                        model.openProject(at: URL(fileURLWithPath: path))
                                    } label: {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Label(URL(fileURLWithPath: path).lastPathComponent, systemImage: "folder")
                                                .font(.system(size: 12, weight: .medium))
                                                .foregroundStyle(WampumPalette.textPrimary)
                                            Text((path as NSString).abbreviatingWithTildeInPath)
                                                .font(.system(size: 10.5, design: .monospaced))
                                                .foregroundStyle(WampumPalette.textMuted)
                                                .lineLimit(1)
                                        }
                                        .padding(7)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(WampumPalette.surface)
                                        .clipShape(RoundedRectangle(cornerRadius: 6))
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }
                    }
                    Spacer()
                }
                .padding(.top, 4)
            } else {
                TextField("Filter files…", text: $query)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)

                DisclosureGroup("Search in Files" + (projectSearchResults.isEmpty ? "" : " (\(projectSearchResults.count))")) {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 4) {
                            TextField("Find text…", text: $projectSearchQuery)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .onSubmit { model.searchProjectContents(projectSearchQuery) }
                            Button("Find") { model.searchProjectContents(projectSearchQuery) }
                                .controlSize(.small)
                                .disabled(projectSearchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                        Text(model.projectSearchStatus)
                            .font(.system(size: 10.5))
                            .foregroundStyle(WampumPalette.textMuted)
                            .lineLimit(2)
                        if !projectSearchResults.isEmpty {
                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 3) {
                                    ForEach(projectSearchResults) { result in
                                        Button {
                                            model.openProjectSearchResult(result)
                                        } label: {
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text("\(result.path):\(result.line)")
                                                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                                    .foregroundStyle(WampumPalette.accent)
                                                    .lineLimit(1)
                                                Text(result.excerpt)
                                                    .font(.system(size: 10.5))
                                                    .foregroundStyle(WampumPalette.textSecondary)
                                                    .lineLimit(1)
                                            }
                                            .padding(5)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                            .background(WampumPalette.surface)
                                            .clipShape(RoundedRectangle(cornerRadius: 5))
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                            .frame(maxHeight: 150)
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(WampumPalette.textSecondary)

                let filtered = model.files.filter { query.isEmpty || $0.localizedCaseInsensitiveContains(query) }
                if filtered.isEmpty {
                    Text(model.files.isEmpty ? "No readable text files in this folder." : "No files match '\(query)'.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(WampumPalette.textMuted)
                        .padding(.top, 8)
                    Spacer()
                } else {
                    List(filtered, id: \.self, selection: Binding<String?>(
                        get: { model.session.file.isEmpty ? nil : model.session.file },
                        set: { if let path = $0 { model.openFile(path) } }
                    )) { file in
                        HStack(spacing: 6) {
                            Image(systemName: fileIcon(for: file))
                                .font(.system(size: 11))
                                .foregroundStyle(WampumPalette.textMuted)
                                .frame(width: 14)
                            Text(file)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(WampumPalette.textPrimary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .tag(file)
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                }
            }
        }
        .padding(12)
        .frame(width: 230)
        .background(WampumPalette.sidebar)
    }

    private var editorToolbar: some View {
        HStack(spacing: 8) {
            Button {
                showExplorer.toggle()
            } label: {
                Image(systemName: "sidebar.squares.left")
                    .font(.system(size: 12))
                    .foregroundStyle(showExplorer ? WampumPalette.textPrimary : WampumPalette.textMuted)
            }
            .buttonStyle(.plain)
            .help("Toggle file explorer")

            Text(model.session.file.isEmpty ? "No file open" : model.session.file)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(model.session.file.isEmpty ? WampumPalette.textMuted : WampumPalette.textPrimary)
                .lineLimit(1)

            if model.dirty {
                StatusPill(text: "Modified", tone: .warn)
            }

            Spacer()

            if !model.session.file.isEmpty {
                Button {
                    showInFileFind.toggle()
                } label: {
                    Label("Find", systemImage: "magnifyingglass")
                        .font(.system(size: 11.5))
                }
                .controlSize(.small)

                if model.session.file.lowercased().hasSuffix(".md") {
                    Button("Build from Brief", action: model.buildFromMarkdownBrief)
                        .controlSize(.small)
                        .disabled(model.busy || model.running || model.showRequestReview || model.showPatchReview || model.dirty || model.session.project.isEmpty)
                }

                Button("Save", action: model.saveFile)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!model.dirty)
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 36)
        .background(WampumPalette.sidebar)
    }

    private var inFileFindBar: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 11))
                .foregroundStyle(WampumPalette.textMuted)
            TextField("Find in file…", text: $inFileSearch)
                .textFieldStyle(.roundedBorder)
                .controlSize(.small)
                .frame(maxWidth: 260)
                .onSubmit { requestInFileSearch(1) }
            Button("Prev") { requestInFileSearch(-1) }
                .controlSize(.small)
                .disabled(inFileSearch.isEmpty)
            Button("Next") { requestInFileSearch(1) }
                .controlSize(.small)
                .disabled(inFileSearch.isEmpty)
            Text(inFileSearchStatus)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(WampumPalette.textSecondary)
            Spacer()
            Button {
                showInFileFind = false
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(WampumPalette.textSecondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(WampumPalette.surface)
    }

    private var editorEmptyState: some View {
        WorkbenchEmptyState(
            icon: model.session.project.isEmpty ? "folder.badge.gearshape" : "doc.text",
            title: model.session.project.isEmpty ? "Clean Workspace Ready" : "Select a File to Edit",
            detail: model.session.project.isEmpty
                ? "Open a project folder to inspect source files, or switch to Recon, Access, Wireless, or Browser in the left rail."
                : "Choose a file from the left tree or create a new Markdown case brief.",
            actionTitle: model.session.project.isEmpty ? "Open Folder…" : "New Note File…",
            action: model.session.project.isEmpty ? model.chooseProject : model.newFile
        )
    }

    private func checkRunnerDrawer(tasks: [ProjectCheckTask], notices: [String]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Button {
                    showCheckRunner.toggle()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: showCheckRunner ? "chevron.down" : "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                        Text("Check Runner")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .foregroundStyle(WampumPalette.textPrimary)
                }
                .buttonStyle(.plain)

                StatusPill(text: "Loopback Guard", tone: .ok, icon: "lock.shield")

                if !tasks.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 5) {
                            ForEach(tasks) { task in
                                Button(task.name) { model.reviewProjectCheckTask(task) }
                                    .controlSize(.mini)
                                    .disabled(model.running || model.checkRecordBlocked)
                            }
                        }
                    }
                }

                Spacer()

                if model.running {
                    ProgressView().controlSize(.small)
                    Button("Stop", action: model.stopCheck).controlSize(.small)
                }
                Button("Attach Output", action: model.attachOutput)
                    .controlSize(.small)
            }

            if showCheckRunner {
                HStack(spacing: 6) {
                    TextField("Shell command in project directory…", text: $model.command)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .onSubmit { model.runCheck() }
                    Button("Run Local") { model.runCheck() }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(model.running || model.session.project.isEmpty || model.command.trimmingCharacters(in: .whitespaces).isEmpty)
                    Button("External Network…", action: model.requestExternalRun)
                        .controlSize(.small)
                        .disabled(model.running || model.session.project.isEmpty || model.command.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                if !notices.isEmpty {
                    Text(notices.joined(separator: " "))
                        .font(.system(size: 11))
                        .foregroundStyle(WampumPalette.amber)
                }

                ScrollView {
                    Text(model.output)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .frame(height: 120)
                .background(WampumPalette.input)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(WampumPalette.border, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(WampumPalette.sidebar)
    }

    // MARK: - Right Inspector / Assistant Drawer (Code Workspace)

    private var codeInspectorDrawer: some View {
        VStack(alignment: .leading, spacing: 10) {
            SubTabBar(tabs: CodeInspectorTab.allCases, selection: $detail, label: { $0.rawValue })

            switch detail {
            case .assistant:
                assistantInspector
            case .memory:
                caseMemoryInspector
            case .network:
                networkInspector
            case .privacy:
                privacyInspector
            }
        }
        .padding(12)
        .frame(width: 370)
        .background(WampumPalette.sidebar)
    }

    private var assistantInspector: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 6) {
                Picker("Model", selection: $model.session.model) {
                    Text("Select local Ollama model").tag("")
                    ForEach(model.models) { m in Text(m.name).tag(m.name) }
                }
                .labelsHidden()
                .controlSize(.small)
                Button("Discover", action: model.discover)
                    .controlSize(.small)
                    .disabled(model.busy)
            }

            HStack(spacing: 8) {
                Picker("Context", selection: $model.session.context) {
                    ForEach([4096, 8192, 16384, 32768], id: \.self) {
                        Text("\($0 / 1024)K ctx").tag($0)
                    }
                }
                .labelsHidden()
                .frame(width: 90)
                .controlSize(.small)

                Toggle("Think", isOn: $model.thinking)
                    .controlSize(.small)
                    .disabled(!model.capabilities.contains("thinking"))

                Spacer()

                if !model.capabilities.isEmpty {
                    Text(model.capabilities.joined(separator: " · "))
                        .font(.system(size: 10.5))
                        .foregroundStyle(WampumPalette.textMuted)
                        .lineLimit(1)
                }
            }

            ScrollViewReader { proxy in
                ScrollView {
                    if model.session.messages.isEmpty {
                        VStack(spacing: 6) {
                            Image(systemName: "bubble.left.and.bubble.right")
                                .font(.system(size: 20))
                                .foregroundStyle(WampumPalette.textMuted)
                            Text("Local Loopback Inference")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(WampumPalette.textPrimary)
                            Text("Every prompt opens an exact context manifest before reaching your local Ollama instance.")
                                .font(.system(size: 11.5))
                                .foregroundStyle(WampumPalette.textSecondary)
                                .multilineTextAlignment(.center)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 36)
                    } else {
                        LazyVStack(alignment: .leading, spacing: 10) {
                            ForEach(model.session.messages) { message in
                                chatMessageCard(message)
                                    .id(message.id)
                            }
                        }
                    }
                }
                .onChange(of: model.session.messages.count) { _, _ in
                    if let id = model.session.messages.last?.id {
                        proxy.scrollTo(id, anchor: .bottom)
                    }
                }
            }

            DisclosureGroup("Context Attachments") {
                VStack(alignment: .leading, spacing: 5) {
                    Toggle("Attach active editor file", isOn: $model.includeEditor)
                    Toggle("Attach all open tabs (32 KB cap)", isOn: $model.includeOpenFiles)
                        .disabled(!model.includeEditor || model.session.file.isEmpty)
                    Toggle("Isolate source review (omit chat history)", isOn: $model.evidenceReviewMode)
                        .disabled(!model.includeEditor || model.session.file.isEmpty)
                }
                .font(.system(size: 11.5))
                .padding(.top, 4)
            }
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(WampumPalette.textSecondary)

            ImageAttachmentTray(model: model)

            DarkTextEditor(
                text: $model.session.prompt,
                placeholder: "Ask local model or request a unified diff (⌘↩ to review)…",
                minHeight: 82,
                maxHeight: 110,
                monospaced: false
            )

            HStack {
                Text(model.contextStatus)
                    .font(.system(size: 10.5))
                    .foregroundStyle(WampumPalette.textMuted)
                    .lineLimit(1)
                Spacer()
                if model.busy {
                    ProgressView().controlSize(.small)
                    Button("Stop", action: model.stopGeneration).controlSize(.small)
                } else {
                    Button("Review & Send", action: model.send)
                        .buttonStyle(.borderedProminent)
                        .controlSize(.regular)
                        .keyboardShortcut(.return, modifiers: .command)
                }
            }
        }
    }

    private func chatMessageCard(_ message: ChatMessage) -> some View {
        let isUser = message.role == "user"
        return VStack(alignment: .leading, spacing: 7) {
            HStack {
                StatusPill(text: isUser ? "Operator" : "Model", tone: isUser ? .info : .neutral)
                Spacer()
                if let tokens = message.outputTokens {
                    Text("\(tokens) tok")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(WampumPalette.textMuted)
                }
            }
            Text(message.content)
                .font(.system(size: 12.5))
                .foregroundStyle(WampumPalette.textPrimary)
                .textSelection(.enabled)

            if let review = message.sourceQuoteReview {
                SourceQuoteReviewPanel(review: review)
            }
            if let paths = message.imagePaths, !paths.isEmpty {
                Text("\(paths.count) local image(s) attached")
                    .font(.system(size: 10.5))
                    .foregroundStyle(WampumPalette.textMuted)
            }
            if message.role == "assistant" {
                if message.stopReason == "length" {
                    StatusPill(text: "Truncated at token limit", tone: .warn)
                }
                HStack(spacing: 6) {
                    Button("Save…") { model.saveMarkdownResponse(message.content) }
                        .controlSize(.mini)
                    if message.content.contains("diff --git ") || message.content.contains("WAMPUM DELETE FILE: ") {
                        Button("Review Patch") { model.stagePatch(message.content) }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.mini)
                    }
                    if message.content.contains("```") {
                        Button("Stage File") { model.stageProposal(message.content) }
                            .controlSize(.mini)
                    }
                    if model.session.messages.last?.id == message.id {
                        Button("Continue") { model.prepareContinuation(message) }
                            .controlSize(.mini)
                            .disabled(model.busy || model.showRequestReview)
                    }
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(isUser ? WampumPalette.elevated.opacity(0.6) : WampumPalette.surface)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(WampumPalette.border, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var caseMemoryInspector: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                WorkbenchCard("Scenarios", icon: "square.stack.3d.up") {
                    HStack {
                        Picker("Scenario", selection: Binding(
                            get: { model.session.lab?.id ?? "" },
                            set: { model.switchScenario($0.isEmpty ? nil : $0) }
                        )) {
                            Text("General workspace").tag("")
                            ForEach(model.labs) { lab in Text(lab.title).tag(lab.id) }
                        }
                        .labelsHidden()
                        .controlSize(.small)
                        .disabled(model.busy || model.running || model.showRequestReview)

                        Button("Import…", action: model.importScenarios)
                            .controlSize(.small)
                        if !model.labs.isEmpty {
                            Button("Clear", role: .destructive, action: model.clearScenarios)
                                .controlSize(.small)
                        }
                    }
                    if model.session.lab != nil {
                        ScenarioMemoryView(model: model)
                    }
                }

                if let contract = model.session.researchCase?.contract {
                    let allScope = contract.authorizedScope + contract.allowedCIDRs
                    WorkbenchCard(
                        "Active Engagement RoE (\(contract.id))",
                        subtitle: "Automatically bound to all security tools and model prompts",
                        icon: "checkmark.shield",
                        trailing: {
                            Button("New…") { model.showNewEngagementSheet = true }
                                .controlSize(.mini)
                        }
                    ) {
                        Text(allScope.isEmpty ? "No outbound targets authorized." : allScope.joined(separator: "\n"))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(WampumPalette.emerald)
                            .textSelection(.enabled)
                        if !contract.excludedPaths.isEmpty {
                            Text("Excluded paths: " + contract.excludedPaths.joined(separator: ", "))
                                .font(.system(size: 11))
                                .foregroundStyle(WampumPalette.textMuted)
                        }
                    }
                } else {
                    WorkbenchCard(
                        "Engagement Scope",
                        subtitle: "Create a structured RoE contract or add scratch notes for chat",
                        icon: "target",
                        trailing: {
                            Button("New Engagement…") { model.showNewEngagementSheet = true }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.mini)
                        }
                    ) {
                        DarkTextEditor(text: $model.session.scope, placeholder: "Scratch scope notes (create an Engagement above to unlock active security tools)…", minHeight: 72)
                    }
                }

                WorkbenchCard("Session Notes & Handoff", icon: "note.text") {
                    DarkTextEditor(text: $model.session.notes, placeholder: "Objective, confirmed facts, open hypotheses, next action…", minHeight: 140)
                }
            }
        }
    }

    private var networkInspector: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkbenchCard("Approved Proxy HEAD Probe", subtitle: "Single-request HTTPS inspection with redirect refusal", icon: "network") {
                TextField("https://target.test/health", text: $model.externalURL)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                TextField("socks5://127.0.0.1:1080 or http://127.0.0.1:8080", text: $model.privacy.proxyURL)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                Button("Review HEAD Request…", action: model.prepareProxyProbe)
                    .controlSize(.small)
                    .disabled(model.probing || model.externalURL.trimmingCharacters(in: .whitespaces).isEmpty)
                if model.probeOutput != "No external request made." {
                    Text(model.probeOutput)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                        .textSelection(.enabled)
                }
            }

            HStack {
                Text("Socket Ledger")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(WampumPalette.textPrimary)
                Spacer()
                Button("Refresh", action: model.refreshNetwork).controlSize(.mini)
            }

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 6) {
                    ForEach(model.networkEvents) { event in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                StatusPill(text: event.decision, tone: event.decision.lowercased().contains("block") || event.decision.lowercased().contains("deny") ? .danger : .ok)
                                Spacer()
                                Text(event.at, style: .time)
                                    .font(.system(size: 10))
                                    .foregroundStyle(WampumPalette.textMuted)
                            }
                            Text(event.destination)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(WampumPalette.textPrimary)
                            Text("\(event.component) · \(event.detail)")
                                .font(.system(size: 10.5))
                                .foregroundStyle(WampumPalette.textSecondary)
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(WampumPalette.surface)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(WampumPalette.border, lineWidth: 1))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                }
            }
        }
    }

    private var privacyInspector: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                WorkbenchCard("Outbound Prompt Redaction", subtitle: "Applied locally before prompt review", icon: "eye.slash") {
                    Toggle("Mask model requests", isOn: $model.privacy.maskModelRequests)
                    Toggle("Mask proxy probe URLs", isOn: $model.privacy.maskExternalURLs)
                    Toggle("Redact common secret tokens", isOn: $model.privacy.detectSecrets)
                }
                .font(.system(size: 12))

                WorkbenchCard("Alias Mappings", subtitle: "One mapping per line: real_value => alias", icon: "arrow.left.arrow.right") {
                    DarkTextEditor(text: $model.privacy.aliasRules, placeholder: "corp-prod.internal => target.test", minHeight: 140)
                    Button("Save Redaction Rules", action: model.savePrivacy)
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                }
            }
        }
    }

    // MARK: - Bottom Status Bar

    private var bottomStatusBar: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(model.busy || model.running || model.wirelessBusy || model.replayBusy ? WampumPalette.amber : WampumPalette.emerald)
                .frame(width: 6, height: 6)
            Text(surface.isSecurityTool && model.toolStatus != "No external tool invoked." ? model.toolStatus : model.status)
                .font(.system(size: 11))
                .foregroundStyle(WampumPalette.textSecondary)
                .lineLimit(1)
            Spacer()
            if !model.session.model.isEmpty {
                Text(model.session.model)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(WampumPalette.textMuted)
            }
            Text("Local-First · Scope-Gated")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(WampumPalette.textMuted)
        }
        .padding(.horizontal, 12)
        .frame(height: 26)
        .background(WampumPalette.sidebar)
    }

    // MARK: - Review Sheets

    private var requestReviewSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Review Outbound Model Request")
                    .font(.system(size: 16, weight: .semibold))
                Spacer()
                StatusPill(text: "Loopback Ollama", tone: .ok)
            }
            Text("Model: \(model.pendingModel) · Context: \(model.pendingContext) tokens · Ceiling: \(OllamaClient.responseTokenLimit(context: model.pendingContext, inputEstimate: model.pendingPacket?.estimatedTokens ?? 0)) tokens · Redactions: \(model.maskingCount)")
                .font(.system(size: 12))
                .foregroundStyle(WampumPalette.textSecondary)

            Picker("View", selection: $model.requestReviewSection) {
                Text("Context Manifest").tag("context")
                Text("Exact Frozen Payload").tag("request")
            }
            .pickerStyle(.segmented)

            if model.requestReviewSection == "context", let report = model.requestContextReport {
                RequestContextReviewPanel(report: report)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    if !model.pendingImages.isEmpty {
                        HStack {
                            ForEach(model.pendingImages, id: \.self) { encoded in
                                if let data = Data(base64Encoded: encoded), let image = NSImage(data: data) {
                                    Image(nsImage: image).resizable().scaledToFit().frame(width: 180, height: 110)
                                }
                            }
                        }
                    }
                    ScrollView {
                        Text(model.requestPreview)
                            .font(.system(size: 12, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                    }
                    .background(WampumPalette.input)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }

            HStack {
                Button("Cancel", action: model.cancelRequestReview)
                Spacer()
                Button("Send Reviewed Request", action: model.sendReviewedRequest)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(minWidth: 760, idealWidth: 840, minHeight: 540, idealHeight: 620)
        .background(WampumPalette.canvas)
    }

    private var probeReviewSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Approve Proxy HEAD Request").font(.system(size: 16, weight: .semibold))
            if let request = model.pendingProbe {
                WorkbenchCard("Outbound Target", icon: "network") {
                    Text("HEAD \(request.url.absoluteString)")
                        .font(.system(size: 12, design: .monospaced))
                        .textSelection(.enabled)
                    Text("Proxy: \(request.proxy.description) · Redactions: \(model.probeMaskCount) · Redirects refused · No direct fallback")
                        .font(.system(size: 11.5))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
            }
            HStack {
                Button("Cancel", action: model.cancelProxyProbe)
                Spacer()
                Button("Send HEAD Request", action: model.approveProxyProbe)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 640)
        .background(WampumPalette.canvas)
    }

    private var documentReviewSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Review Isolated Document Check").font(.system(size: 16, weight: .semibold))
            if let candidate = model.pendingDocumentCandidate {
                Text("\(candidate.title) · SHA-256: \(candidate.codeHash.prefix(16))…")
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(WampumPalette.textSecondary)
            }
            Picker("Section", selection: $documentReviewTab) {
                Text("Chapter").tag("Chapter")
                Text("Code").tag("Code")
            }
            .pickerStyle(.segmented)
            ScrollView {
                Text(documentReviewTab == "Code" ? model.documentCodePreview : model.documentChapterPreview)
                    .font(.system(size: 12, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .background(WampumPalette.input)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Cancel") { model.showDocumentReview = false; model.pendingDocumentCandidate = nil }
                Spacer()
                Button("Run Sandboxed Check", action: model.approveDocumentCheck)
                    .buttonStyle(.borderedProminent)
            }
        }
        .onAppear { documentReviewTab = "Chapter" }
        .padding(20)
        .frame(minWidth: 780, idealWidth: 880, minHeight: 540, idealHeight: 640)
        .background(WampumPalette.canvas)
    }

    private var proposalReviewSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Stage Replacement for \(model.session.file)").font(.system(size: 16, weight: .semibold))
            Text("Stages into the editor buffer; nothing writes to disk until Save.")
                .font(.system(size: 12))
                .foregroundStyle(WampumPalette.textSecondary)
            HSplitView {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Current Draft").font(.system(size: 11.5, weight: .semibold)).foregroundStyle(WampumPalette.textSecondary)
                    ScrollView {
                        Text(model.session.draft)
                            .font(.system(size: 11.5, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .background(WampumPalette.input)
                    .clipShape(RoundedRectangle(cornerRadius: 7))
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("Proposed").font(.system(size: 11.5, weight: .semibold)).foregroundStyle(WampumPalette.accent)
                    DarkTextEditor(text: $model.proposal, minHeight: 300)
                }
            }
            HStack {
                Button("Cancel") { model.showProposal = false }
                Spacer()
                Button("Stage in Editor", action: model.applyProposal)
                    .buttonStyle(.borderedProminent)
                    .disabled(model.session.file.isEmpty)
            }
        }
        .padding(20)
        .frame(minWidth: 820, idealWidth: 940, minHeight: 520, idealHeight: 620)
        .background(WampumPalette.canvas)
    }

    private var patchReviewSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Review Unified Patch").font(.system(size: 16, weight: .semibold))
            Picker("View", selection: $model.patchReviewSection) {
                Text("Proposed Diff").tag("proposed")
                Text("Git Working Tree").tag("git")
            }
            .pickerStyle(.segmented)

            if model.patchReviewSection == "proposed" {
                Text(model.patchPaths.joined(separator: " · "))
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(WampumPalette.accent)
                ScrollView {
                    Text(model.patchPreview)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .background(WampumPalette.input)
                .clipShape(RoundedRectangle(cornerRadius: 8))
            } else {
                HStack {
                    Text("Read-Only Git Snapshot").font(.system(size: 12, weight: .semibold))
                    Spacer()
                    Button("Refresh Git", action: model.refreshGitReview)
                        .controlSize(.small)
                        .disabled(model.gitReviewBusy)
                }
                if model.gitReviewBusy {
                    ProgressView(model.gitReviewNotice)
                } else if let snapshot = model.gitReviewSnapshot {
                    ScrollView {
                        Text(snapshot.status + (snapshot.statusTruncated ? "\n[Status truncated at 256 KiB]" : ""))
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .frame(height: 110)
                    .background(WampumPalette.input)
                    .clipShape(RoundedRectangle(cornerRadius: 7))

                    Picker("Diff", selection: $model.gitReviewDiffKind) {
                        Text("Unstaged").tag("unstaged")
                        Text("Staged").tag("staged")
                    }
                    .pickerStyle(.segmented)

                    let diff = model.gitReviewDiffKind == "staged" ? snapshot.stagedDiff : snapshot.unstagedDiff
                    let truncated = model.gitReviewDiffKind == "staged" ? snapshot.stagedDiffTruncated : snapshot.unstagedDiffTruncated
                    ScrollView {
                        Text(diff.isEmpty ? "No \(model.gitReviewDiffKind) changes." : diff + (truncated ? "\n[Diff truncated at 512 KiB]" : ""))
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .background(WampumPalette.input)
                    .clipShape(RoundedRectangle(cornerRadius: 7))
                } else {
                    Text(model.gitReviewNotice).font(.system(size: 12)).foregroundStyle(WampumPalette.textSecondary)
                }
            }

            WorkbenchCard("Ephemeral Functional Pre-Test", subtitle: "Clones project to an isolated 0700 arena and runs tests before touching your working tree", icon: "checkmark.seal") {
                HStack(spacing: 8) {
                    TextField("python3 -m unittest  or  swift test", text: $model.ephemeralCheckCommand)
                        .font(.system(size: 12, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                    Button("Verify in Ephemeral Copy", action: model.verifyPendingPatchInEphemeralCopy)
                        .disabled(model.ephemeralCheckCommand.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    if let passed = model.ephemeralPatchPassed {
                        StatusPill(text: passed ? "Oracle Passed" : "Oracle Failed", tone: passed ? .ok : .danger)
                    }
                }
                if !model.ephemeralPatchStatus.isEmpty {
                    Text(model.ephemeralPatchStatus)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(model.ephemeralPatchPassed == true ? WampumPalette.emerald : WampumPalette.textSecondary)
                        .textSelection(.enabled)
                }
            }

            HStack {
                Button("Cancel", action: model.cancelPatchReview)
                Spacer()
                Button("Apply Patch to Disk", action: model.applyReviewedPatch)
                    .buttonStyle(.borderedProminent)
                    .disabled(model.gitReviewBusy)
            }
        }
        .padding(20)
        .frame(minWidth: 820, idealWidth: 940, minHeight: 560, idealHeight: 660)
        .background(WampumPalette.canvas)
    }
}

struct RequestContextReviewPanel: View {
    let report: RequestContextReport
    private let displayedFileLimit = 100

    private func fileList(_ files: [RequestContextFile]) -> String {
        let entries = files.prefix(displayedFileLimit).map { file in
            let path = file.path.replacingOccurrences(of: "\n", with: "\\n").replacingOccurrences(of: "\r", with: "\\r")
            let size = file.byteCount.map { "\($0) B" } ?? "n/a"
            return "\(path)  (\(size)) — \(file.reason)"
        }
        let remainder = files.count - displayedFileLimit
        return entries.isEmpty ? "None" : entries.joined(separator: "\n") + (remainder > 0 ? "\n…and \(remainder) more." : "")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                WorkbenchCard("Token & Byte Allocation", icon: "gauge.with.dots.needle.bottom.50percent") {
                    Text("Estimated input: \(report.estimatedInputTokens) / \(report.contextTokens) tokens · Output reserve: \(report.outputReserveTokens) · Image reserve: \(report.imageReserveTokens)")
                        .font(.system(size: 12))
                    Text("Editor payload: \(report.editorBytes) / \(report.editorByteLimit) bytes · Omitted older messages: \(report.omittedHistoryMessages) · Redactions: \(report.maskingReplacements)")
                        .font(.system(size: 11.5))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
                WorkbenchCard("Included Sources & Files (\(report.includedFiles.count))", icon: "checkmark.circle") {
                    Text(report.includedSources.joined(separator: "\n"))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                    if !report.includedFiles.isEmpty {
                        Divider()
                        Text(fileList(report.includedFiles))
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                if !report.omittedFiles.isEmpty {
                    WorkbenchCard("Omitted Project Files (\(report.omittedFiles.count))", icon: "minus.circle") {
                        Text(fileList(report.omittedFiles))
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(WampumPalette.textSecondary)
                            .textSelection(.enabled)
                    }
                }
            }
            .padding(2)
        }
    }
}

struct EditorTabStrip: View {
    @ObservedObject var model: WorkbenchModel
    var body: some View {
        if !model.editorDocuments.isEmpty {
            ScrollViewReader { proxy in
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 1) {
                        ForEach(model.editorDocuments) { document in
                            let active = model.session.file == document.path
                            HStack(spacing: 7) {
                                Button {
                                    model.openFile(document.path)
                                } label: {
                                    HStack(spacing: 6) {
                                        if document.dirty {
                                            Circle().fill(WampumPalette.amber).frame(width: 6, height: 6)
                                        }
                                        Text(URL(fileURLWithPath: document.path).lastPathComponent)
                                            .lineLimit(1)
                                    }
                                }
                                .buttonStyle(.plain)

                                Button {
                                    model.requestCloseTab(document.path)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 8.5, weight: .semibold))
                                        .foregroundStyle(WampumPalette.textMuted)
                                }
                                .buttonStyle(.plain)
                            }
                            .font(.system(size: 11.5, weight: active ? .medium : .regular, design: .monospaced))
                            .foregroundStyle(active ? WampumPalette.textPrimary : WampumPalette.textSecondary)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(active ? WampumPalette.canvas : WampumPalette.sidebar)
                            .overlay(alignment: .top) {
                                if active { Rectangle().fill(WampumPalette.accent).frame(height: 2) }
                            }
                            .help(document.path)
                            .id(document.path)
                        }
                    }
                }
                .onChange(of: model.session.file) { _, path in
                    proxy.scrollTo(path, anchor: .center)
                }
            }
            .frame(height: 33)
            .background(WampumPalette.sidebar)
        }
    }
}

struct CodeEditor: NSViewRepresentable {
    @Binding var text: String
    let filePath: String
    let findText: String
    let findSequence: Int
    let findDirection: Int
    @Binding var findStatus: String
    let jumpLine: Int
    let jumpSequence: Int

    func makeCoordinator() -> Coordinator {
        let coordinator = Coordinator(self)
        coordinator.lastFindSequence = findSequence
        return coordinator
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.hasVerticalRuler = true
        scroll.rulersVisible = true
        scroll.drawsBackground = true
        scroll.backgroundColor = NSColor(srgbRed: 0.055, green: 0.063, blue: 0.078, alpha: 1)

        let editor = NSTextView()
        editor.isRichText = false
        editor.isAutomaticQuoteSubstitutionEnabled = false
        editor.isAutomaticDashSubstitutionEnabled = false
        editor.isAutomaticSpellingCorrectionEnabled = false
        editor.isContinuousSpellCheckingEnabled = false
        editor.font = NSFont.monospacedSystemFont(ofSize: 13, weight: .regular)
        editor.backgroundColor = NSColor(srgbRed: 0.055, green: 0.063, blue: 0.078, alpha: 1)
        editor.textColor = NSColor(calibratedWhite: 0.92, alpha: 1)
        editor.insertionPointColor = NSColor(srgbRed: 0.31, green: 0.56, blue: 0.97, alpha: 1)
        editor.textContainerInset = NSSize(width: 14, height: 14)
        editor.isHorizontallyResizable = true
        editor.isVerticallyResizable = true
        editor.autoresizingMask = [.width]
        editor.textContainer?.widthTracksTextView = false
        editor.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        editor.delegate = context.coordinator
        editor.allowsUndo = true
        scroll.documentView = editor
        scroll.verticalRulerView = LineNumberRulerView(scrollView: scroll, textView: editor)
        editor.string = text
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.parent = self
        if let editor = scroll.documentView as? NSTextView {
            if editor.string != text {
                editor.string = text
                context.coordinator.lastHighlightedText = nil
            }
            context.coordinator.update(editor)
        }
        scroll.verticalRulerView?.needsDisplay = true
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: CodeEditor
        var lastHighlightedText: String?
        var lastHighlightExtension = ""
        var lastFindSequence = 0
        var lastJumpSequence = 0

        init(_ parent: CodeEditor) { self.parent = parent }

        func update(_ editor: NSTextView) {
            let fileExtension = URL(fileURLWithPath: parent.filePath).pathExtension.lowercased()
            if lastHighlightedText != editor.string || lastHighlightExtension != fileExtension {
                CodeSyntaxHighlighter.apply(to: editor, fileExtension: fileExtension)
                lastHighlightedText = editor.string
                lastHighlightExtension = fileExtension
            }
            if lastFindSequence != parent.findSequence {
                lastFindSequence = parent.findSequence
                find(parent.findText, direction: parent.findDirection, in: editor)
            }
            if lastJumpSequence != parent.jumpSequence {
                lastJumpSequence = parent.jumpSequence
                if parent.jumpLine > 0 { jump(to: parent.jumpLine, in: editor) }
            }
        }

        func textDidChange(_ notification: Notification) {
            guard let editor = notification.object as? NSTextView else { return }
            parent.text = editor.string
            CodeSyntaxHighlighter.apply(to: editor, fileExtension: URL(fileURLWithPath: parent.filePath).pathExtension.lowercased())
            lastHighlightedText = editor.string
            lastHighlightExtension = URL(fileURLWithPath: parent.filePath).pathExtension.lowercased()
            editor.enclosingScrollView?.verticalRulerView?.needsDisplay = true
        }

        private func find(_ query: String, direction: Int, in editor: NSTextView) {
            guard !query.isEmpty else { parent.findStatus = ""; return }
            let source = editor.string as NSString
            guard source.length > 0 else { parent.findStatus = "No match"; return }
            let selection = editor.selectedRange()
            let start = min(selection.location, source.length)
            var match = NSRange(location: NSNotFound, length: 0)
            if direction >= 0 {
                let offset = min(selection.length > 0 ? NSMaxRange(selection) : start, source.length)
                match = source.range(of: query, options: .caseInsensitive, range: NSRange(location: offset, length: source.length - offset))
                if match.location == NSNotFound, offset > 0 {
                    match = source.range(of: query, options: .caseInsensitive, range: NSRange(location: 0, length: offset))
                }
            } else {
                match = source.range(of: query, options: [.caseInsensitive, .backwards], range: NSRange(location: 0, length: start))
                if match.location == NSNotFound, start < source.length {
                    match = source.range(of: query, options: [.caseInsensitive, .backwards], range: NSRange(location: start, length: source.length - start))
                }
            }
            guard match.location != NSNotFound else { parent.findStatus = "No match"; return }
            editor.setSelectedRange(match)
            editor.scrollRangeToVisible(match)
            let line = source.substring(to: match.location).filter { $0 == "\n" }.count + 1
            parent.findStatus = "Line \(line)"
        }

        private func jump(to requestedLine: Int, in editor: NSTextView) {
            let source = editor.string as NSString
            var lineStart = 0
            let lastLine = max(1, source.components(separatedBy: "\n").count)
            let line = min(max(1, requestedLine), lastLine)
            if line > 1 {
                for _ in 1..<line {
                    guard lineStart < source.length else { break }
                    lineStart = NSMaxRange(source.lineRange(for: NSRange(location: lineStart, length: 0)))
                }
            }
            let location = min(lineStart, source.length)
            let range = NSRange(location: location, length: 0)
            editor.setSelectedRange(range)
            editor.scrollRangeToVisible(range)
        }
    }
}

private final class LineNumberRulerView: NSRulerView {
    private weak var textView: NSTextView?

    init(scrollView: NSScrollView, textView: NSTextView) {
        self.textView = textView
        super.init(scrollView: scrollView, orientation: .verticalRuler)
        clientView = textView
        ruleThickness = 44
    }

    required init(coder: NSCoder) { super.init(coder: coder) }

    override func drawHashMarksAndLabels(in rect: NSRect) {
        NSColor(srgbRed: 0.075, green: 0.086, blue: 0.106, alpha: 1).setFill()
        rect.fill()
        guard let textView, let layoutManager = textView.layoutManager, let textContainer = textView.textContainer else { return }
        let visibleRect = textView.visibleRect
        let glyphRange = layoutManager.glyphRange(forBoundingRect: visibleRect, in: textContainer)
        let attributes: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedSystemFont(ofSize: 10.5, weight: .regular),
            .foregroundColor: NSColor(calibratedWhite: 0.42, alpha: 1)
        ]
        guard glyphRange.length > 0 else {
            ("1" as NSString).draw(at: NSPoint(x: ruleThickness - 14, y: textView.textContainerOrigin.y + 2), withAttributes: attributes)
            return
        }
        let source = textView.string as NSString
        let firstCharacter = layoutManager.characterRange(forGlyphRange: NSRange(location: glyphRange.location, length: 0), actualGlyphRange: nil)
        let firstLine = source.lineRange(for: NSRange(location: min(firstCharacter.location, source.length), length: 0)).location
        var number = source.substring(to: firstLine).filter { $0 == "\n" }.count + 1
        layoutManager.enumerateLineFragments(forGlyphRange: glyphRange) { _, usedRect, _, _, _ in
            let label = "\(number)" as NSString
            let size = label.size(withAttributes: attributes)
            label.draw(at: NSPoint(x: self.ruleThickness - size.width - 8, y: usedRect.minY + textView.textContainerOrigin.y + 1), withAttributes: attributes)
            number += 1
        }
    }
}

private enum CodeSyntaxHighlighter {
    private struct Rule {
        let pattern: String
        let color: NSColor
    }

    static func apply(to editor: NSTextView, fileExtension: String) {
        guard let storage = editor.textStorage, storage.length > 0 else { return }
        let source = storage.string
        let range = NSRange(location: 0, length: storage.length)
        let undoManager = editor.undoManager
        undoManager?.disableUndoRegistration()
        storage.beginEditing()
        defer { storage.endEditing(); undoManager?.enableUndoRegistration() }
        editor.toolTip = nil
        storage.addAttribute(.foregroundColor, value: editor.textColor ?? NSColor.textColor, range: range)
        for rule in rules(for: fileExtension) {
            do {
                let regex = try NSRegularExpression(pattern: rule.pattern)
                for match in regex.matches(in: source, range: range) {
                    storage.addAttribute(.foregroundColor, value: rule.color, range: match.range)
                }
            } catch {
                editor.toolTip = "Syntax highlighting failed: \(error.localizedDescription)"
                break
            }
        }
    }

    private static func rules(for fileExtension: String) -> [Rule] {
        let language: String
        switch fileExtension {
        case "swift": language = "swift"
        case "py": language = "python"
        case "js", "jsx", "ts", "tsx", "cjs", "mjs": language = "javascript"
        case "sh", "bash", "zsh": language = "shell"
        case "json": language = "json"
        case "md", "markdown": language = "markdown"
        default: return []
        }
        var rules: [Rule] = []
        let keywords: [String: String] = [
            "swift": "actor any async await associatedtype break case catch class convenience continue defer deinit didSet do else enum extension fallthrough false for func get guard if import in init inout internal let nil nonisolated open operator private protocol public repeat rethrows return self Self set some static struct subscript super switch throw throws true try typealias var where willSet while",
            "python": "and as assert async await break class continue def del elif else except False finally for from global if import in is lambda nonlocal not or pass raise return True try while with yield",
            "javascript": "as async await break case catch class const continue debugger default delete do else export extends false finally for from function get if import in instanceof let new null of return set static super switch this throw true try typeof var void while with yield",
            "shell": "case do done elif else esac fi for function if in select then time until while",
            "json": "false null true",
            "markdown": ""
        ]
        let keywordColor = NSColor(srgbRed: 0.96, green: 0.48, blue: 0.65, alpha: 1)
        let numberColor  = NSColor(srgbRed: 0.45, green: 0.75, blue: 0.98, alpha: 1)
        let commentColor = NSColor(srgbRed: 0.45, green: 0.54, blue: 0.64, alpha: 1)
        let stringColor  = NSColor(srgbRed: 0.95, green: 0.72, blue: 0.42, alpha: 1)

        if let words = keywords[language], !words.isEmpty {
            rules.append(Rule(pattern: "\\b(?:" + words.split(separator: " ").joined(separator: "|") + ")\\b", color: keywordColor))
        }
        if ["swift", "python", "javascript"].contains(language) {
            rules.append(Rule(pattern: "\\b\\d+(?:\\.\\d+)?\\b", color: numberColor))
        }
        if ["swift", "javascript"].contains(language) {
            rules.append(Rule(pattern: "//.*|/\\*[\\s\\S]*?\\*/", color: commentColor))
        } else if ["python", "shell"].contains(language) {
            rules.append(Rule(pattern: "#.*", color: commentColor))
        }
        if language != "json" {
            rules.append(Rule(pattern: "\"\"\"[\\s\\S]*?\"\"\"|'''[\\s\\S]*?'''|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`[^`\\n]*`", color: stringColor))
        } else {
            rules.append(Rule(pattern: "\"(?:\\\\.|[^\"\\\\])*\"", color: stringColor))
        }
        if language == "markdown" {
            rules.append(Rule(pattern: "(?m)^#{1,6}\\s.*$", color: numberColor))
            rules.append(Rule(pattern: "\\*\\*[^*\\n]+\\*\\*|__[^_\\n]+__", color: stringColor))
        }
        return rules
    }
}

struct ScenarioMemoryView: View {
    @ObservedObject var model: WorkbenchModel
    private func field(_ key: WritableKeyPath<LabMemory, String>) -> Binding<String> {
        Binding(get: { model.session.lab?[keyPath: key] ?? "" }, set: { model.session.lab?[keyPath: key] = $0 })
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            TextField("Objective", text: field(\.objective)).textFieldStyle(.roundedBorder).controlSize(.small)
            TextField("Environment / URL", text: field(\.environment)).textFieldStyle(.roundedBorder).controlSize(.small)
            TextField("Markers", text: field(\.markers)).textFieldStyle(.roundedBorder).controlSize(.small)
            DarkTextEditor(text: field(\.attempts), placeholder: "Attempts and observed results…", minHeight: 64)
            TextField("Evidence paths", text: field(\.evidence)).textFieldStyle(.roundedBorder).controlSize(.small)
            TextField("Next step", text: field(\.nextStep)).textFieldStyle(.roundedBorder).controlSize(.small)
            HStack {
                Button("Load BRIEF + STATE", action: model.loadScenarioNotes).controlSize(.small)
                Button("Save Checkpoint", action: model.snapshot).controlSize(.small)
            }
        }
        .padding(.top, 4)
    }
}

struct NewEngagementSheet: View {
    @ObservedObject var model: WorkbenchModel
    @Environment(\.dismiss) private var dismiss

    @State private var engagementID = "ENG-" + {
        let df = DateFormatter(); df.dateFormat = "yyyyMMdd"
        return df.string(from: Date())
    }()
    @State private var objective = ""
    @State private var scopeLines = ""
    @State private var portsText = ""
    @State private var excludedPaths = "/admin/delete, /logout"
    @State private var wirelessLines = ""
    @State private var validationError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("New Engagement Contract")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(WampumPalette.textPrimary)
                    Text("Generates a SHA-256-bound RoE contract locally and unlocks scoped tools.")
                        .font(.system(size: 12))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
                Spacer()
                Button("Import JSON Instead…") {
                    dismiss()
                    model.importResearchContract()
                }
                .controlSize(.small)
            }

            WorkbenchCard("Identity & Scope", icon: "checkmark.shield") {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Engagement ID").font(.system(size: 11, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
                        TextField("ENG-ACME-2026", text: $engagementID)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    .frame(width: 210)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("Objective").font(.system(size: 11, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
                        TextField("Authorized web/API assessment", text: $objective)
                            .textFieldStyle(.roundedBorder)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Authorized Hosts, URLs, Wildcards, or CIDRs (one per line or comma-separated)")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(WampumPalette.textMuted)
                    DarkTextEditor(
                        text: $scopeLines,
                        placeholder: "*.staging.client.test\nhttps://api.client.test:8443\n10.20.0.0/24",
                        minHeight: 86
                    )
                }

                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Allowed Ports (blank = all)").font(.system(size: 11, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
                        TextField("80, 443, 8443", text: $portsText)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                    .frame(width: 210)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("Excluded Paths (optional)").font(.system(size: 11, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
                        TextField("/admin/delete, /billing/charge", text: $excludedPaths)
                            .font(.system(size: 12, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                    }
                }

                DisclosureGroup("Optional 802.11 Wireless Scope (BSSID + Channel)") {
                    DarkTextEditor(
                        text: $wirelessLines,
                        placeholder: "AA:BB:CC:DD:EE:FF 36 CorpGuest",
                        minHeight: 58
                    )
                    .padding(.top, 4)
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(WampumPalette.textSecondary)
            }

            if let validationError {
                Text(validationError)
                    .font(.system(size: 12))
                    .foregroundStyle(WampumPalette.crimson)
                    .textSelection(.enabled)
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Create Engagement") {
                    Task { @MainActor in
                        do {
                            if model.browser.connected || model.browser.disconnecting {
                                await model.browser.disconnectAndWait()
                            }
                            try model.createEngagementContract(
                                id: engagementID,
                                objective: objective,
                                scopeLines: scopeLines,
                                portsText: portsText,
                                excludedPathsText: excludedPaths,
                                wirelessLines: wirelessLines
                            )
                            validationError = nil
                            dismiss()
                        } catch {
                            validationError = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 640)
        .background(WampumPalette.canvas)
    }
}

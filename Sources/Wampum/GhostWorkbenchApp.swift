import SwiftUI
import AppKit
import WorkbenchCore

@main struct WampumApp: App {
    @StateObject private var model=WorkbenchModel()
    var body: some Scene {
        WindowGroup { WorkbenchView(model:model).frame(minWidth:1100,minHeight:720).preferredColorScheme(.dark) }
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open Project…", action: model.chooseProject).keyboardShortcut("o")
                Button("Close Project", action: model.closeProject).disabled(model.session.project.isEmpty)
                Button("New File…", action: model.newFile).keyboardShortcut("n")
                Divider()
                Button("Save File", action: model.saveFile).keyboardShortcut("s")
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
                Button("Import Research Case Contract…", action: model.importResearchContract)
                    .disabled(model.busy || model.showRequestReview)
                Button("Capture Case Source…", action: model.captureCaseSource)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Review Case Memory…", action: model.importResearchLedger)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Final Quality Review…", action: model.openQualityReview)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Sections and Reviews…", action: model.openResearchSections)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Inspect Case Coverage", action: model.inspectResearchCase)
                    .disabled(model.busy || model.evaluatingQuality || model.researchReviewOpen || model.showRequestReview || model.session.researchCase == nil)
                Button("Build Document from Sources…", action: model.prepareResearchDocument)
                    .disabled(model.busy || model.running || model.showRequestReview)
                Button("Review Document…", action: model.reviewDocumentCheck)
                    .disabled(model.busy || model.running || model.session.documentJob == nil)
                Divider()
                Button("Save Checkpoint", action: model.snapshot).keyboardShortcut("s", modifiers: [.command, .shift])
                Button("Restore Checkpoint…", action: model.restoreCheckpoint)
            }
        }
    }
}
private let carbon=Color(red:0.035,green:0.043,blue:0.051)
private let panel=Color(red:0.082,green:0.094,blue:0.106)
private let acid=Color(red:0.36,green:0.98,blue:0.62)
struct WorkbenchView: View {
    @ObservedObject var model: WorkbenchModel
    @State private var query=""
    @State private var projectSearchQuery=""
    @State private var inFileSearch=""
    @State private var inFileSearchSequence=0
    @State private var inFileSearchDirection=1
    @State private var inFileSearchStatus=""
    @State private var detail="Qwen"
    @State private var documentReviewTab="Chapter"
    @State private var surface=ProcessInfo.processInfo.environment["WAMPUM_START_SURFACE"] == "Integrity" ? "Integrity":"Editor"
    private func requestInFileSearch(_ direction:Int) {
        inFileSearchDirection=direction
        inFileSearchSequence+=1
    }
    var body: some View {
        let projectCheckCatalog=model.projectCheckCatalog
        let projectCheckTasks=projectCheckCatalog.tasks
        let currentProjectRoot=model.workspace?.root.path
        let projectSearchResults=model.projectSearchResults.filter{$0.project==currentProjectRoot}
        VStack(spacing:0){
            HStack(spacing:14){Text("WAMPUM").font(.system(size:25,weight:.black,design:.rounded));Text("GHOST / RESEARCH").font(.system(size:12,weight:.medium,design:.monospaced)).foregroundStyle(acid);Spacer();Picker("Workspace",selection:$surface){Text("Editor").tag("Editor");Text("Browser").tag("Browser");Text("Tools").tag("Tools")}.pickerStyle(.segmented).labelsHidden().frame(width:260);Menu((surface=="Controller" || surface=="Integrity") ? surface : "System"){Button("Controller"){surface="Controller"};Button("Integrity"){surface="Integrity"}}.frame(width:120);Button("Open Project",action:model.chooseProject);Button("Close Project",action:model.closeProject).disabled(model.session.project.isEmpty);Button("Checkpoint",action:model.snapshot);Button("Restore",action:model.restoreCheckpoint)}.padding(14).background(panel)
            if surface=="Integrity" {IntegrityPanel(model:model.integrity).frame(maxWidth:.infinity,maxHeight:.infinity)} else if surface=="Tools" {ToolsPanel(model:model).frame(maxWidth:.infinity,maxHeight:.infinity)} else if surface=="Controller" {ControllerPanel(model:model,openBrowser:{surface="Browser"}).frame(maxWidth:.infinity,maxHeight:.infinity)} else if surface=="Browser" {BrowserPanel(model:model,onOpenChat:{surface="Editor"}).frame(maxWidth:.infinity,maxHeight:.infinity)} else {
            HSplitView {
                VStack(alignment:.leading,spacing:10){
                    Text("EXPLORER").font(.system(size:11,weight:.bold,design:.monospaced)).foregroundStyle(acid)
                    Text(model.session.project.isEmpty ? "No project selected" : URL(fileURLWithPath:model.session.project).lastPathComponent).font(.headline)
                    TextField("Filter files",text:$query).textFieldStyle(.roundedBorder)
                    DisclosureGroup("Search Contents (\(projectSearchResults.count))") {
                        VStack(alignment:.leading,spacing:6) {
                            HStack {
                                TextField("Search saved project text",text:$projectSearchQuery).textFieldStyle(.roundedBorder)
                                    .onSubmit{model.searchProjectContents(projectSearchQuery)}
                                Button("Search"){model.searchProjectContents(projectSearchQuery)}
                                    .disabled(projectSearchQuery.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty)
                            }
                            Text("Local search; unsaved drafts are excluded.")
                                .font(.caption2).foregroundStyle(.secondary)
                            Text(model.projectSearchStatus).font(.caption2).foregroundStyle(.secondary).textSelection(.enabled)
                            ScrollView {
                                LazyVStack(alignment:.leading,spacing:4) {
                                    ForEach(projectSearchResults) { result in
                                        Button {model.openProjectSearchResult(result)} label: {
                                            VStack(alignment:.leading,spacing:2) {
                                                Text("\(result.path):\(result.line)").font(.system(size:10,design:.monospaced)).lineLimit(1)
                                                Text(result.excerpt).font(.caption2).lineLimit(2).foregroundStyle(.secondary)
                                            }.frame(maxWidth:.infinity,alignment:.leading).padding(4)
                                        }.buttonStyle(.plain)
                                    }
                                }
                            }.frame(maxHeight:150)
                        }
                    }.disabled(model.session.project.isEmpty)
                    if model.files.isEmpty {
                        Text(model.session.project.isEmpty ? "Open a project folder to list its files." : "No project files are readable. Choose Open Project and select this folder again.")
                            .font(.caption).foregroundStyle(.secondary).frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,8)
                    } else if !query.isEmpty && !model.files.contains(where:{$0.localizedCaseInsensitiveContains(query)}) {
                        Text("No files match this filter.").font(.caption).foregroundStyle(.secondary).frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,8)
                    } else {
                        List(model.files.filter{query.isEmpty || $0.localizedCaseInsensitiveContains(query)},id:\.self,selection:Binding<String?>(get:{model.session.file.isEmpty ? nil:model.session.file},set:{if let path=$0{model.openFile(path)}})){file in Text(file).font(.system(size:11,design:.monospaced)).lineLimit(2).tag(file)}.listStyle(.plain)
                    }
                    HStack{Button("New Case",action:model.newFile);Button("Refresh",action:model.refreshFiles)}
                    Text("First 2,000 nonhidden files. Binary files stay out of the editor.").font(.caption2).foregroundStyle(.secondary)
                }.padding(12).frame(minWidth:190,idealWidth:230,maxWidth:320).background(panel)
                VSplitView {
                    Group { if surface=="Browser" {BrowserPanel(model:model)} else {VStack(spacing:0){
                        EditorTabStrip(model:model)
                        HStack{Text(model.session.file.isEmpty ? "EDITOR" : model.session.file).font(.system(size:12,design:.monospaced));if model.dirty {Text("DRAFT").font(.caption2).foregroundStyle(acid)};Spacer();if model.session.file.lowercased().hasSuffix(".md"){Button("Build from MD",action:model.buildFromMarkdownBrief).disabled(model.busy || model.running || model.showRequestReview || model.showPatchReview || model.dirty || model.session.project.isEmpty)};Button("Save",action:model.saveFile).disabled(model.session.file.isEmpty)}.padding(10).background(panel)
                        HStack(spacing:6) {
                            TextField("Find in current file",text:$inFileSearch).textFieldStyle(.roundedBorder).disabled(model.session.file.isEmpty)
                                .onSubmit{requestInFileSearch(1)}
                            Button("Previous"){requestInFileSearch(-1)}.disabled(inFileSearch.isEmpty || model.session.file.isEmpty)
                            Button("Next"){requestInFileSearch(1)}.disabled(inFileSearch.isEmpty || model.session.file.isEmpty)
                            Text(inFileSearchStatus).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                        }.padding(.horizontal,10).padding(.vertical,6).background(panel)
                        if model.session.file.isEmpty {VStack(alignment:.leading,spacing:18){Text("Open a project, choose a file, and review changes here.").foregroundStyle(.secondary);Button("Open a project…",action:model.chooseProject)}.frame(maxWidth:.infinity,maxHeight:.infinity).padding(36)}
                        else {CodeEditor(text:$model.session.draft,filePath:model.session.file,findText:inFileSearch,findSequence:inFileSearchSequence,findDirection:inFileSearchDirection,findStatus:$inFileSearchStatus,jumpLine:model.editorJumpLine,jumpSequence:model.editorJumpSequence).id(model.session.project+":"+model.session.file)}
                    }}}.frame(minHeight:270)
                    VStack(alignment:.leading,spacing:8){
                        HStack{Text("CHECK RUNNER / GUARDED").font(.system(size:11,weight:.bold,design:.monospaced)).foregroundStyle(acid);Spacer();if model.running{Button("Stop",action:model.stopCheck)};Button("Attach Output to Prompt",action:model.attachOutput)}
                        HStack{TextField("Command in the selected project",text:$model.command).textFieldStyle(.roundedBorder).onSubmit{model.runCheck()};Button("Run Local"){model.runCheck()}.disabled(model.running || model.session.project.isEmpty)}
                        if !projectCheckTasks.isEmpty {
                            ScrollView(.horizontal,showsIndicators:false) {
                                HStack {
                                    ForEach(projectCheckTasks) { task in
                                        Button("Review \(task.name)…"){model.reviewProjectCheckTask(task)}
                                    }
                                }
                            }.disabled(model.running || model.checkRecordBlocked)
                            Text("Tasks are discovered from Swift Package, package.json scripts, and root Makefile targets. Reviewed task code executes as the current user.")
                                .font(.caption2).foregroundStyle(.secondary)
                        } else if !model.session.project.isEmpty {
                            Text("No named Build/Test/Lint tasks were discovered in the supported project declarations.")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                        if !projectCheckCatalog.notices.isEmpty {
                            Text("Task discovery: " + projectCheckCatalog.notices.joined(separator: " "))
                                .font(.caption2).foregroundStyle(.orange).textSelection(.enabled)
                        }
                        ScrollView{Text(model.output).font(.system(size:11,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)}
                        HStack{Button("Run with External Network…",action:model.requestExternalRun).disabled(model.running || model.session.project.isEmpty);Text("Local by default").foregroundStyle(acid)}
                        Text("Local mode restricts direct outgoing sockets. Local services may relay traffic. External access requires approval for each run.").font(.caption2).foregroundStyle(.secondary)
                    }.padding(12).frame(minHeight:150,idealHeight:210).background(panel)
                }.frame(minWidth:400)
                VStack(alignment:.leading,spacing:10){
                    Picker("Panel",selection:$detail){Text("Qwen").tag("Qwen");Text("Case Memory").tag("Case Memory");Text("Network").tag("Network");Text("Privacy").tag("Privacy")}.pickerStyle(.segmented)
                    if detail=="Privacy" {
                        Text("CONTENT MASKING").font(.headline).foregroundStyle(acid)
                        Toggle("Mask model requests",isOn:$model.privacy.maskModelRequests)
                        Toggle("Mask approved URL text",isOn:$model.privacy.maskExternalURLs)
                        Toggle("Detect common secret patterns",isOn:$model.privacy.detectSecrets)
                        Text("Exact aliases, one per line: real value => replacement. Rules and original transcripts stay on this Mac.").font(.caption)
                        TextEditor(text:$model.privacy.aliasRules).font(.system(size:12,design:.monospaced)).frame(minHeight:160)
                        Button("Save Privacy Settings",action:model.savePrivacy)
                        Text("Every model request gets a preview of the exact contents, including notes, history, and attached editor. Confirm before sending. Masked code can change behavior; review proposals before use.").font(.caption)
                        Text("Pattern detection is incomplete. This is masking, not encryption or a guarantee of anonymity. Network proxy settings live in Network and are independent.").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                    }else if detail=="Network" {
                        Text("NETWORK GUARD").font(.headline).foregroundStyle(acid)
                        Text("No sign-in. No analytics SDK. No telemetry uploader. This ledger is stored locally.").font(.caption)
                        Text("Model requests: loopback only. Redirects refused. Commands: direct outgoing sockets restricted until a one-run grant.").font(.caption)
                        Text("This ledger is not a system firewall. Local services, DNS/system brokers, external apps, and allowed commands can relay traffic. Browser and command controls are separate; review their approvals and receipts individually.").font(.caption).foregroundStyle(.secondary)
                        Text("APPROVED PROXY TOOL").font(.caption).foregroundStyle(acid)
                        TextField("HTTPS URL to inspect",text:$model.externalURL).textFieldStyle(.roundedBorder)
                        TextField("socks5://127.0.0.1:1080 or http://host:port",text:$model.privacy.proxyURL).textFieldStyle(.roundedBorder)
                        Button("Review HTTPS HEAD Request",action:model.prepareProxyProbe).disabled(model.probing)
                        Text(model.probeOutput).font(.caption2).textSelection(.enabled)
                        Text("Only this tool uses the configured proxy. No direct fallback. Shell commands, Ollama, browsers and MCP do not inherit it.").font(.caption2).foregroundStyle(.secondary)
                        Button("Refresh local activity",action:model.refreshNetwork)
                        ScrollView{LazyVStack(alignment:.leading,spacing:12){ForEach(model.networkEvents){event in VStack(alignment:.leading){Text(event.decision).font(.system(size:11,weight:.bold,design:.monospaced)).foregroundStyle(acid);Text(event.destination).font(.system(size:11,design:.monospaced));Text(event.component+" / "+event.detail).font(.caption2);Text(event.at,style:.time).font(.caption2).foregroundStyle(.secondary)}.textSelection(.enabled).padding(8).frame(maxWidth:.infinity,alignment:.leading).background(panel)}}}
                        Spacer()
                    }else if detail=="Case Memory"{
                        HStack { Text("LAB SCENARIOS").font(.caption).foregroundStyle(acid);Spacer();Button("Import Index…") {model.importScenarios()} }
                        Picker("Active",selection:Binding(get:{model.session.lab?.id ?? ""},set:{model.switchScenario($0.isEmpty ? nil:$0)})) {
                            Text("General workspace").tag("")
                            ForEach(model.labs) {lab in Text(lab.title).tag(lab.id)}
                        }.disabled(model.busy || model.running || model.showRequestReview)
                        if model.session.lab != nil {ScenarioMemoryView(model:model)}
                        Text("AUTHORIZED SCOPE").font(.caption).foregroundStyle(acid)
                        TextEditor(text:$model.session.scope).font(.system(size:12,design:.monospaced)).frame(minHeight:100)
                        Text("CHECKPOINT / HANDOFF").font(.caption).foregroundStyle(acid)
                        TextEditor(text:$model.session.notes).font(.system(size:12,design:.monospaced))
                        Text("Scope and notes are included with every request. Preserve objective, evidence, decisions, and next action here.").font(.caption).foregroundStyle(.secondary)
                    }else{
                        HStack{Picker("Model",selection:$model.session.model){Text("Choose installed model").tag("");ForEach(model.models){m in Text(m.name).tag(m.name)}}.labelsHidden();Button("Discover",action:model.discover).disabled(model.busy)}
                        Text(model.capabilities.isEmpty ? "Capabilities not loaded" : model.capabilities.joined(separator:" / ")).font(.caption2).foregroundStyle(.secondary)
                        HStack{Picker("Context",selection:$model.session.context){ForEach([4096,8192,16384,32768],id:\.self){Text("\($0/1024)K").tag($0)}};Toggle("Think",isOn:$model.thinking).disabled(!model.capabilities.contains("thinking"))}.font(.caption)
                        Text("Larger contexts need more memory. No downloads or global Ollama changes.").font(.caption2).foregroundStyle(.secondary)
                        ScrollViewReader{proxy in ScrollView{LazyVStack(alignment:.leading,spacing:16){ForEach(model.session.messages){message in VStack(alignment:.leading,spacing:7){Text(message.role.uppercased()).font(.system(size:10,weight:.bold,design:.monospaced)).foregroundStyle(acid);Text(message.content).font(.system(size:13)).textSelection(.enabled);if let review=message.sourceQuoteReview{SourceQuoteReviewPanel(review:review)};if let paths=message.imagePaths,!paths.isEmpty {Text("\(paths.count) image attachment(s) saved locally. Not resent automatically.").font(.caption2).foregroundStyle(.secondary)};if message.role=="assistant" {VStack(alignment:.leading,spacing:6){if message.stopReason == "length" {Text("INCOMPLETE — output limit reached").font(.caption.bold()).foregroundStyle(.orange)};if let tokens=message.outputTokens {Text("Output: \(tokens) tokens / stop: \(message.stopReason ?? "unknown")").font(.caption2).foregroundStyle(.secondary)};HStack{Button("Save Reply…"){model.saveMarkdownResponse(message.content)};if message.content.contains("diff --git ") || message.content.contains("WAMPUM DELETE FILE: "){Button("Review Patch"){model.stagePatch(message.content)}};if model.session.messages.last?.id == message.id {Button("Continue Reply"){model.prepareContinuation(message)}.disabled(model.busy || model.showRequestReview)}}}};if message.role=="assistant" && message.content.contains("```"){Button("Review File Proposal"){model.stageProposal(message.content)}}}.padding(12).frame(maxWidth:.infinity,alignment:.leading).background(panel).clipShape(RoundedRectangle(cornerRadius:8)).id(message.id)}}}.onChange(of:model.session.messages.count){_,_ in if let id=model.session.messages.last?.id{proxy.scrollTo(id,anchor:.bottom)}}}
                        Text(model.contextStatus).font(.caption2).foregroundStyle(.secondary)
                        DisclosureGroup("Context options") {
                            Toggle("Include active editor file",isOn:$model.includeEditor).font(.caption)
                            Toggle("Include all open editor tabs",isOn:$model.includeOpenFiles).font(.caption).disabled(!model.includeEditor || model.session.file.isEmpty)
                            if model.includeOpenFiles && model.includeEditor && !model.session.file.isEmpty {
                                Text("Attaches all \(model.editorDocuments.count) open drafts, up to 32 KB total.").font(.caption2).foregroundStyle(.secondary)
                            }
                            Toggle("Isolate source review",isOn:$model.evidenceReviewMode).font(.caption).disabled(!model.includeEditor || model.session.file.isEmpty)
                            if model.evidenceReviewMode && model.includeEditor && !model.session.file.isEmpty {
                                Text("Excludes chat history. Uses attached editor drafts and check output as evidence.").font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                        .font(.caption)
                        ImageAttachmentTray(model:model)
                        TextEditor(text:$model.session.prompt).font(.system(size:13)).frame(height:100).overlay(RoundedRectangle(cornerRadius:5).stroke(.gray.opacity(0.4)))
                        HStack{Text("Saved locally. No sign-in.").font(.caption2).foregroundStyle(.secondary);Spacer();if model.busy{ProgressView().controlSize(.small);Button("Stop",action:model.stopGeneration)}else{Button("Review & Send",action:model.send).buttonStyle(.borderedProminent).tint(acid).foregroundStyle(.black).keyboardShortcut(.return,modifiers:.command)}}
                    }
                }.padding(12).frame(minWidth:330,idealWidth:400,maxWidth:600)
            }
            }
            HStack{Text(model.status).lineLimit(1);Spacer();Text("LOCAL INFERENCE").font(.system(size:9,design:.monospaced)).foregroundStyle(.secondary)}.font(.caption).padding(8).background(panel)
        }.background(carbon).tint(acid)
        .task {while !Task.isCancelled {model.controller.poll(model:model);do{try await Task.sleep(nanoseconds:500_000_000)}catch{return}}}
        .onReceive(model.$session.debounce(for:.milliseconds(500),scheduler:RunLoop.main)){_ in model.persist()}
        .onReceive(NotificationCenter.default.publisher(for:NSApplication.willTerminateNotification)){_ in model.shutdown()}
        .onChange(of:detail){_,value in if value=="Network"{model.refreshNetwork()}}
        .onChange(of:model.session.file){_,_ in inFileSearchStatus=""}
        .onChange(of:model.session.project){_,_ in projectSearchQuery="";model.projectSearchResults=[];model.projectSearchStatus="Search saved text files in the selected project."}
        .confirmationDialog("Allow external network for this command?",isPresented:$model.showNetworkConfirmation,titleVisibility:.visible){Button("Allow for This Run",action:model.allowExternalRun);Button("Cancel",role:.cancel,action:model.cancelExternalRun)}message:{Text("This command and its children may contact any destination and transmit data accessible to your macOS account. The grant applies only to this run. Wampum cannot inspect every connection.\n\n"+model.pendingNetworkCommand)}
        .confirmationDialog("Review Project Task",isPresented:$model.showCheckTaskReview,titleVisibility:.visible){Button("Run Locally",action:model.runReviewedCheckTask);Button("Cancel",role:.cancel,action:model.cancelCheckTaskReview)}message:{Text("Task: \(model.pendingCheckTask?.name ?? "Unavailable")\nSource: \(model.pendingCheckTask?.source ?? "Unavailable")\nExact command: \(model.pendingCheckTask?.command ?? "Unavailable")\nWorking directory: \(model.pendingCheckTaskDirectory)\nNetwork mode: direct outgoing sockets restricted to loopback. Local services may relay traffic. Task and child code execute as the current user.")}
        .onChange(of:model.session.model){_,_ in Task{await model.inspectModel()}}
        .confirmationDialog("Close unsaved draft?",isPresented:Binding(get:{model.pendingCloseTab != nil},set:{if !$0{model.pendingCloseTab=nil}}),titleVisibility:.visible){
            if let path=model.pendingCloseTab {
                Button("Save and Close"){model.saveAndCloseTab(path)}
                Button("Discard Draft",role:.destructive){model.closeEditorTab(path,discardChanges:true)}
            }
            Button("Cancel",role:.cancel){model.pendingCloseTab=nil}
        }message:{Text("Save or discard \(model.pendingCloseTab ?? "this file"). Discard keeps a recovery checkpoint and does not change the project file.")}
        .alert("Workbench",isPresented:Binding(get:{model.error != nil},set:{if !$0{model.error=nil}})){Button("OK"){model.error=nil}}message:{Text(model.error ?? "")}
        .sheet(isPresented:$model.showQualityReview) { ResearchQualityView(model: model) }
        .sheet(isPresented:$model.showResearchSections) { ResearchSectionsView(model: model) }
        .sheet(isPresented:$model.showSourceCoverage) { if let state = model.session.researchCase { ResearchCoverageView(model: model, state: state) } }
        .sheet(isPresented:$model.showRequestReview,onDismiss:model.cancelRequestReview){
            VStack(alignment:.leading,spacing:12){
                Text("Review the exact model request").font(.title2)
                Text("Destination: local Ollama / Model: \(model.pendingModel) / \(model.maskingCount) masking replacements").font(.caption)
                Text("Context: \(model.pendingContext) tokens / answer ceiling: \(OllamaClient.responseTokenLimit(context:model.pendingContext,inputEstimate:model.pendingPacket?.estimatedTokens ?? 0)) tokens").font(.caption)
                Text("Original transcript remains local. Pattern matching cannot find every sensitive value; image pixels are not redacted by text masking.").font(.caption)
                Picker("Request review",selection:$model.requestReviewSection){
                    Text("Context Manifest").tag("context")
                    Text("Exact Request").tag("request")
                }.pickerStyle(.segmented)
                if model.requestReviewSection == "context", let report=model.requestContextReport {
                    RequestContextReviewPanel(report:report)
                } else {
                    VStack(alignment:.leading,spacing:8){
                        HStack{ForEach(model.pendingImages,id:\.self){encoded in if let data=Data(base64Encoded:encoded),let image=NSImage(data:data){Image(nsImage:image).resizable().scaledToFit().frame(width:200,height:120)}}}
                        ScrollView{Text(model.requestPreview).font(.system(size:12,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)}
                    }
                }
                HStack{Button("Cancel",action:model.cancelRequestReview);Spacer();Button("Send Reviewed Request",action:model.sendReviewedRequest).buttonStyle(.borderedProminent)}
            }.padding(22).frame(width:850,height:650)
        }
        .sheet(isPresented:$model.showProbeReview){VStack(alignment:.leading,spacing:14){Text("Approve one external request").font(.title2);if let request=model.pendingProbe{Text("HEAD \(request.url.absoluteString)").textSelection(.enabled);Text("Via \(request.proxy.description)");Text("\(model.probeMaskCount) masking replacements. This URL, including its query, is the exact transmitted value. The proxy can observe the destination; this is not an anonymity guarantee.");Text("No project files, cookies, authentication headers, or response body. Redirects refused. Failure ends the request; no direct fallback.")};HStack{Button("Cancel",action:model.cancelProxyProbe);Spacer();Button("Allow This Proxy Request",action:model.approveProxyProbe).buttonStyle(.borderedProminent)}}.padding(24).frame(width:700)}
        .sheet(isPresented:$model.showDocumentReview){
            VStack(alignment:.leading,spacing:12){
                Text("Review Document").font(.title2)
                if let candidate=model.pendingDocumentCandidate {Text(candidate.title).font(.headline)}
                Picker("Review",selection:$documentReviewTab){Text("Chapter").tag("Chapter");Text("Code").tag("Code")}.pickerStyle(.segmented)
                ScrollView{Text(documentReviewTab == "Code" ? model.documentCodePreview:model.documentChapterPreview).font(.system(size:12,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)}
                Text("Runs one check in a temporary folder. Network is blocked.").font(.caption)
                DisclosureGroup("Execution details"){
                    Text("Hidden controls are shown as escapes. Project and sibling temporary folders are unreadable; writes stay in scratch. Approval is consumed before execution. A changed chapter or code needs a fresh review. These process restrictions are not a virtual machine.").font(.caption)
                    if let candidate=model.pendingDocumentCandidate {Text("Code SHA-256: "+candidate.codeHash).font(.caption2).textSelection(.enabled)}
                }
                HStack{Button("Cancel"){model.showDocumentReview=false;model.pendingDocumentCandidate=nil};Spacer();Button("Run This Check",action:model.approveDocumentCheck).buttonStyle(.borderedProminent)}
            }.onAppear{documentReviewTab="Chapter"}.padding(22).frame(width:950,height:700)
        }
        .sheet(isPresented:$model.showProposal){VStack(alignment:.leading,spacing:12){Text("Review replacement for \(model.session.file)").font(.headline);Text("This stages the proposed contents. It does not write to disk until you Save. Existing draft is checkpointed.").font(.caption);HSplitView{VStack{Text("CURRENT DRAFT");ScrollView{Text(model.session.draft).font(.system(size:11,design:.monospaced)).textSelection(.enabled)}};VStack{Text("PROPOSED");TextEditor(text:$model.proposal).font(.system(size:11,design:.monospaced))}};HStack{Button("Cancel"){model.showProposal=false};Spacer();Button("Stage in Editor",action:model.applyProposal).disabled(model.session.file.isEmpty)}}.padding(20).frame(width:1000,height:650)}
        .sheet(isPresented:$model.showPatchReview,onDismiss:model.cancelPatchReview){
            VStack(alignment:.leading,spacing:12){
                Text("Review multi-file patch").font(.title2)
                Picker("Review",selection:$model.patchReviewSection){
                    Text("Proposed Patch").tag("proposed")
                    Text("Existing Git Work").tag("git")
                }.pickerStyle(.segmented)
                if model.patchReviewSection == "proposed" {
                    Text("PROPOSED CHANGES — NOT YET APPLIED").font(.caption.bold())
                    Text(model.patchPaths.joined(separator:"\n")).font(.system(size:12,design:.monospaced)).textSelection(.enabled)
                    Text("The patch was checked against the current project. Applying writes these changes to disk and backs up existing files locally.").font(.caption)
                    ScrollView{Text(model.patchPreview).font(.system(size:11,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)}.border(.secondary)
                } else {
                    HStack{
                        Text("CURRENT PROJECT STATE — READ ONLY, SEPARATE FROM THE PROPOSED PATCH").font(.caption.bold())
                        Spacer()
                        Button("Refresh Git",action:model.refreshGitReview).disabled(model.gitReviewBusy)
                    }
                    if model.gitReviewBusy {ProgressView(model.gitReviewNotice)}
                    else if let snapshot=model.gitReviewSnapshot {
                        Text("Repository: \(snapshot.repositoryRoot ?? "not detected") · Captured \(snapshot.capturedAt.formatted(date:.omitted,time:.standard))").font(.caption2).textSelection(.enabled)
                        Text("STATUS (includes untracked and ignored paths)").font(.caption.bold())
                        ScrollView{Text(snapshot.status + (snapshot.statusTruncated ? "\n[Status truncated at 256 KiB]" : "")).font(.system(size:11,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)}.frame(height:120).border(.secondary)
                        Picker("Diff",selection:$model.gitReviewDiffKind){
                            Text("Unstaged").tag("unstaged")
                            Text("Staged").tag("staged")
                        }.pickerStyle(.segmented)
                        let diff=model.gitReviewDiffKind == "staged" ? snapshot.stagedDiff : snapshot.unstagedDiff
                        let truncated=model.gitReviewDiffKind == "staged" ? snapshot.stagedDiffTruncated : snapshot.unstagedDiffTruncated
                        ScrollView{Text(diff.isEmpty ? "No \(model.gitReviewDiffKind) Git diff." : diff + (truncated ? "\n[Diff truncated at 512 KiB]" : "")).font(.system(size:11,design:.monospaced)).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)}.border(.secondary)
                        Text("Untracked and ignored file contents are not part of Git diff. Status markers: ?? untracked; !! ignored.").font(.caption2).foregroundStyle(.secondary)
                    } else {
                        Text(model.gitReviewNotice).font(.caption).textSelection(.enabled)
                    }
                }
                HStack{Button("Cancel",action:model.cancelPatchReview);Spacer();Button("Apply Reviewed Patch",action:model.applyReviewedPatch).buttonStyle(.borderedProminent).disabled(model.gitReviewBusy)}
            }.padding(20).frame(width:1000,height:720)
        }
    }
}
struct RequestContextReviewPanel: View {
    let report:RequestContextReport
    private let displayedFileLimit=100

    private func fileList(_ files:[RequestContextFile])->String {
        let entries=files.prefix(displayedFileLimit).map { file in
            let path=file.path.replacingOccurrences(of:"\n",with:"\\n").replacingOccurrences(of:"\r",with:"\\r")
            let size=file.byteCount.map{"\($0) bytes"} ?? "size not read"
            return "\(path) — \(size) — \(file.reason)"
        }
        let remainder=files.count-displayedFileLimit
        return entries.isEmpty ? "None." : entries.joined(separator:"\n")+(remainder>0 ? "\n…and \(remainder) more path(s)." : "")
    }

    var body:some View {
        ScrollView{
            VStack(alignment:.leading,spacing:10){
                Text("CONTEXT MANIFEST — FROZEN BEFORE SEND").font(.caption.bold())
                Text("Approximate text input: \(report.estimatedInputTokens) / \(report.contextTokens) tokens. This byte-based estimate is not Ollama's tokenizer count. Output reserve: \(report.outputReserveTokens) tokens. Image reserve: \(report.imageReserveTokens) tokens.").font(.caption)
                Text("Editor drafts before masking: \(report.editorBytes) / \(report.editorByteLimit) UTF-8 bytes.\(report.buildSourceByteLimit.map{" Build from MD also uses a \($0)-byte combined brief/source budget."} ?? "")").font(.caption)
                Text("Older conversation messages omitted: \(report.omittedHistoryMessages). Text masking replacements: \(report.maskingReplacements).").font(.caption)
                Text("INCLUDED CONTEXT").font(.caption.bold())
                Text(report.includedSources.joined(separator:"\n")).font(.system(size:11,design:.monospaced)).textSelection(.enabled)
                Text("INCLUDED FILES (\(report.includedFiles.count))").font(.caption.bold())
                Text(fileList(report.includedFiles)).font(.system(size:11,design:.monospaced)).textSelection(.enabled)
                Text("OMITTED FILES (\(report.omittedFiles.count))").font(.caption.bold())
                Text(fileList(report.omittedFiles)).font(.system(size:11,design:.monospaced)).textSelection(.enabled)
                if !report.imageFiles.isEmpty {
                    Text("IMAGE ATTACHMENTS (\(report.imageFiles.count))").font(.caption.bold())
                    Text(fileList(report.imageFiles)).font(.system(size:11,design:.monospaced)).textSelection(.enabled)
                }
                if !report.omittedSources.isEmpty {
                    Text("NOT INCLUDED / LIMITATIONS").font(.caption.bold())
                    Text(report.omittedSources.joined(separator:"\n")).font(.system(size:11,design:.monospaced)).textSelection(.enabled)
                }
            }.frame(maxWidth:.infinity,alignment:.leading).padding(8)
        }
    }
}
struct EditorTabStrip: View {
    @ObservedObject var model: WorkbenchModel
    var body: some View {
        if !model.editorDocuments.isEmpty {
            ScrollViewReader { proxy in
                ScrollView(.horizontal) {
                    HStack(spacing: 3) {
                        ForEach(model.editorDocuments) { document in
                            HStack(spacing: 8) {
                                Button { model.openFile(document.path) } label: {
                                    HStack(spacing: 6) {
                                        if document.dirty { Circle().fill(acid).frame(width: 6, height: 6).accessibilityLabel("Unsaved changes") }
                                        Text(URL(fileURLWithPath: document.path).lastPathComponent).lineLimit(1)
                                    }
                                }.buttonStyle(.plain).accessibilityLabel("Open " + document.path)
                                Button { model.requestCloseTab(document.path) } label: { Image(systemName: "xmark").font(.system(size: 9)) }
                                    .buttonStyle(.plain).accessibilityLabel("Close " + document.path)
                            }.font(.system(size: 11, design: .monospaced)).padding(.horizontal, 10).padding(.vertical, 9)
                                .background(model.session.file == document.path ? carbon : panel)
                                .overlay(alignment: .bottom) { if model.session.file == document.path { Rectangle().fill(acid).frame(height: 2) } }
                                .help(document.path).id(document.path)
                        }
                    }
                }.onChange(of: model.session.file) { _, path in proxy.scrollTo(path, anchor: .center) }
            }.frame(height: 36).background(panel)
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
        let coordinator=Coordinator(self)
        coordinator.lastFindSequence=findSequence
        return coordinator
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll=NSScrollView()
        scroll.hasVerticalScroller=true
        scroll.hasHorizontalScroller=true
        scroll.hasVerticalRuler=true
        scroll.rulersVisible=true

        let editor=NSTextView()
        editor.isRichText=false
        editor.isAutomaticQuoteSubstitutionEnabled=false
        editor.isAutomaticDashSubstitutionEnabled=false
        editor.isAutomaticSpellingCorrectionEnabled=false
        editor.isContinuousSpellCheckingEnabled=false
        editor.font=NSFont.monospacedSystemFont(ofSize:14,weight:.regular)
        editor.backgroundColor=NSColor(calibratedWhite:0.035,alpha:1)
        editor.textColor=NSColor(calibratedWhite:0.95,alpha:1)
        editor.insertionPointColor = .white
        editor.textContainerInset=NSSize(width:18,height:18)
        editor.isHorizontallyResizable=true
        editor.isVerticallyResizable=true
        editor.autoresizingMask=[.width]
        editor.textContainer?.widthTracksTextView=false
        editor.textContainer?.containerSize=NSSize(width:CGFloat.greatestFiniteMagnitude,height:CGFloat.greatestFiniteMagnitude)
        editor.delegate=context.coordinator
        editor.allowsUndo=true
        scroll.documentView=editor
        scroll.verticalRulerView=LineNumberRulerView(scrollView:scroll,textView:editor)
        editor.string=text
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.parent=self
        if let editor=scroll.documentView as? NSTextView {
            if editor.string != text {
                editor.string=text
                context.coordinator.lastHighlightedText=nil
            }
            context.coordinator.update(editor)
        }
        scroll.verticalRulerView?.needsDisplay=true
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: CodeEditor
        var lastHighlightedText: String?
        var lastHighlightExtension=""
        var lastFindSequence=0
        var lastJumpSequence=0

        init(_ parent: CodeEditor) { self.parent=parent }

        func update(_ editor: NSTextView) {
            let fileExtension=URL(fileURLWithPath:parent.filePath).pathExtension.lowercased()
            if lastHighlightedText != editor.string || lastHighlightExtension != fileExtension {
                CodeSyntaxHighlighter.apply(to:editor,fileExtension:fileExtension)
                lastHighlightedText=editor.string
                lastHighlightExtension=fileExtension
            }
            if lastFindSequence != parent.findSequence {
                lastFindSequence=parent.findSequence
                find(parent.findText,direction:parent.findDirection,in:editor)
            }
            if lastJumpSequence != parent.jumpSequence {
                lastJumpSequence=parent.jumpSequence
                if parent.jumpLine>0 { jump(to:parent.jumpLine,in:editor) }
            }
        }

        func textDidChange(_ notification: Notification) {
            guard let editor=notification.object as? NSTextView else { return }
            parent.text=editor.string
            CodeSyntaxHighlighter.apply(to:editor,fileExtension:URL(fileURLWithPath:parent.filePath).pathExtension.lowercased())
            lastHighlightedText=editor.string
            lastHighlightExtension=URL(fileURLWithPath:parent.filePath).pathExtension.lowercased()
            editor.enclosingScrollView?.verticalRulerView?.needsDisplay=true
        }

        private func find(_ query: String, direction: Int, in editor: NSTextView) {
            guard !query.isEmpty else { parent.findStatus="";return }
            let source=editor.string as NSString
            guard source.length>0 else { parent.findStatus="No match";return }
            let selection=editor.selectedRange()
            let start=min(selection.location,source.length)
            var match=NSRange(location:NSNotFound,length:0)
            if direction>=0 {
                let offset=min(selection.length>0 ? NSMaxRange(selection) : start,source.length)
                match=source.range(of:query,options:.caseInsensitive,range:NSRange(location:offset,length:source.length-offset))
                if match.location==NSNotFound,offset>0 {
                    match=source.range(of:query,options:.caseInsensitive,range:NSRange(location:0,length:offset))
                }
            } else {
                match=source.range(of:query,options:[.caseInsensitive,.backwards],range:NSRange(location:0,length:start))
                if match.location==NSNotFound,start<source.length {
                    match=source.range(of:query,options:[.caseInsensitive,.backwards],range:NSRange(location:start,length:source.length-start))
                }
            }
            guard match.location != NSNotFound else { parent.findStatus="No match";return }
            editor.setSelectedRange(match)
            editor.scrollRangeToVisible(match)
            let line=source.substring(to:match.location).filter{$0=="\n"}.count+1
            parent.findStatus="Line \(line)"
        }

        private func jump(to requestedLine: Int, in editor: NSTextView) {
            let source=editor.string as NSString
            var lineStart=0
            let lastLine=max(1,source.components(separatedBy:"\n").count)
            let line=min(max(1,requestedLine),lastLine)
            if line>1 {
                for _ in 1..<line {
                    guard lineStart<source.length else { break }
                    lineStart=NSMaxRange(source.lineRange(for:NSRange(location:lineStart,length:0)))
                }
            }
            let location=min(lineStart,source.length)
            let range=NSRange(location:location,length:0)
            editor.setSelectedRange(range)
            editor.scrollRangeToVisible(range)
        }
    }
}

private final class LineNumberRulerView: NSRulerView {
    private weak var textView: NSTextView?

    init(scrollView: NSScrollView, textView: NSTextView) {
        self.textView=textView
        super.init(scrollView:scrollView,orientation:.verticalRuler)
        clientView=textView
        ruleThickness=44
    }

    required init(coder: NSCoder) { super.init(coder:coder) }

    override func drawHashMarksAndLabels(in rect: NSRect) {
        NSColor(calibratedWhite:0.065,alpha:1).setFill()
        rect.fill()
        guard let textView,let layoutManager=textView.layoutManager,let textContainer=textView.textContainer else { return }
        let visibleRect=textView.visibleRect
        let glyphRange=layoutManager.glyphRange(forBoundingRect:visibleRect,in:textContainer)
        let attributes:[NSAttributedString.Key:Any]=[
            .font:NSFont.monospacedSystemFont(ofSize:10,weight:.regular),
            .foregroundColor:NSColor(calibratedWhite:0.48,alpha:1)
        ]
        guard glyphRange.length>0 else {
            ("1" as NSString).draw(at:NSPoint(x:ruleThickness-14,y:textView.textContainerOrigin.y+2),withAttributes:attributes)
            return
        }
        let source=textView.string as NSString
        let firstCharacter=layoutManager.characterRange(forGlyphRange:NSRange(location:glyphRange.location,length:0),actualGlyphRange:nil)
        let firstLine=source.lineRange(for:NSRange(location:min(firstCharacter.location,source.length),length:0)).location
        var number=source.substring(to:firstLine).filter{$0=="\n"}.count+1
        layoutManager.enumerateLineFragments(forGlyphRange:glyphRange) { _, usedRect, _, _, _ in
            let label="\(number)" as NSString
            let size=label.size(withAttributes:attributes)
            label.draw(at:NSPoint(x:self.ruleThickness-size.width-7,
                                  y:usedRect.minY+textView.textContainerOrigin.y+2),
                       withAttributes:attributes)
            number+=1
        }
    }
}

private enum CodeSyntaxHighlighter {
    private struct Rule {
        let pattern: String
        let color: NSColor
    }

    static func apply(to editor: NSTextView, fileExtension: String) {
        guard let storage=editor.textStorage,storage.length>0 else { return }
        let source=storage.string
        let range=NSRange(location:0,length:storage.length)
        let undoManager=editor.undoManager
        undoManager?.disableUndoRegistration()
        storage.beginEditing()
        defer {storage.endEditing();undoManager?.enableUndoRegistration()}
        editor.toolTip=nil
        storage.addAttribute(.foregroundColor,value:editor.textColor ?? NSColor.textColor,range:range)
        let rules=rules(for:fileExtension)
        for rule in rules {
            do {
                let regex=try NSRegularExpression(pattern:rule.pattern)
                for match in regex.matches(in:source,range:range) {
                    storage.addAttribute(.foregroundColor,value:rule.color,range:match.range)
                }
            } catch {
                editor.toolTip="Syntax highlighting failed: \(error.localizedDescription)"
                break
            }
        }
        storage.endEditing()
    }

    private static func rules(for fileExtension: String) -> [Rule] {
        let language: String
        switch fileExtension {
        case "swift": language="swift"
        case "py": language="python"
        case "js","jsx","ts","tsx","cjs","mjs": language="javascript"
        case "sh","bash","zsh": language="shell"
        case "json": language="json"
        case "md","markdown": language="markdown"
        default: return []
        }
        var rules:[Rule]=[]
        let keywords:[String:String]=[
            "swift":"actor any async await associatedtype break case catch class convenience continue defer deinit didSet do else enum extension fallthrough false for func get guard if import in init inout internal let nil nonisolated open operator private protocol public repeat rethrows return self Self set some static struct subscript super switch throw throws true try typealias var where willSet while",
            "python":"and as assert async await break class continue def del elif else except False finally for from global if import in is lambda nonlocal not or pass raise return True try while with yield",
            "javascript":"as async await break case catch class const continue debugger default delete do else export extends false finally for from function get if import in instanceof let new null of return set static super switch this throw true try typeof var void while with yield",
            "shell":"case do done elif else esac fi for function if in select then time until while",
            "json":"false null true",
            "markdown":""
        ]
        if let words=keywords[language],!words.isEmpty {
            rules.append(Rule(pattern:"\\b(?:"+words.split(separator:" ").joined(separator:"|")+")\\b",
                              color:NSColor.systemPurple))
        }
        if ["swift","python","javascript"].contains(language) {
            rules.append(Rule(pattern:"\\b\\d+(?:\\.\\d+)?\\b",color:NSColor.systemTeal))
        }
        if ["swift","javascript"].contains(language) {
            rules.append(Rule(pattern:"//.*|/\\*[\\s\\S]*?\\*/",color:NSColor.systemGreen))
        } else if ["python","shell"].contains(language) {
            rules.append(Rule(pattern:"#.*",color:NSColor.systemGreen))
        }
        if language != "json" {
            rules.append(Rule(pattern:"\"\"\"[\\s\\S]*?\"\"\"|'''[\\s\\S]*?'''|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`[^`\\n]*`",
                              color:NSColor.systemOrange))
        } else {
            rules.append(Rule(pattern:"\"(?:\\\\.|[^\"\\\\])*\"",color:NSColor.systemOrange))
        }
        if language=="markdown" {
            rules.append(Rule(pattern:"(?m)^#{1,6}\\s.*$",color:NSColor.systemPurple))
            rules.append(Rule(pattern:"\\*\\*[^*\\n]+\\*\\*|__[^_\\n]+__",color:NSColor.systemOrange))
        }
        return rules
    }
}

struct ScenarioMemoryView: View {
    @ObservedObject var model:WorkbenchModel
    func field(_ key:WritableKeyPath<LabMemory,String>)->Binding<String> {
        Binding(get:{model.session.lab?[keyPath:key] ?? ""},set:{model.session.lab?[keyPath:key]=$0})
    }
    var body:some View {
        ScrollView {
            VStack(alignment:.leading,spacing:8) {
                Text("Only this scenario's memory accompanies requests. Save concise facts here; keep detailed artifacts in its folder.").font(.caption2).foregroundStyle(.secondary)
                TextField("Objective",text:field(\.objective))
                TextField("Observed environment / URL / state",text:field(\.environment))
                TextField("Observed markers",text:field(\.markers))
                Text("ATTEMPTS / OBSERVED RESULTS").font(.caption2)
                TextEditor(text:field(\.attempts)).frame(height:80)
                TextField("Evidence paths / timestamps",text:field(\.evidence))
                TextField("Result status / evidence level",text:field(\.result))
                Text("REJECTED TOOLS / REASONS / RETRY CONDITIONS").font(.caption2)
                TextEditor(text:Binding(get:{model.session.lab?.rejectedTools ?? ""},set:{model.session.lab?.rejectedTools=$0})).frame(height:70)
                TextField("Next step",text:field(\.nextStep))
                Button("Load BRIEF + STATE",action:model.loadScenarioNotes)
                Button("Save Scenario Checkpoint",action:model.snapshot)
            }.textFieldStyle(.roundedBorder)
        }.frame(minHeight:240,maxHeight:340)
    }
}

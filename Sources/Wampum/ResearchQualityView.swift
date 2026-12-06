import SwiftUI
import AppKit
import WorkbenchCore

struct ResearchQualityView: View {
    @ObservedObject var model: WorkbenchModel
    @State private var rubric = ""
    @State private var assessment = ""
    @State private var trial = ""
    @State private var reviewer = ""
    @State private var findings = ""
    @State private var gapPath = ""
    @State private var evidenceID = ""
    @State private var gapFindings = ""
    @State private var gapReviews: [ResearchRelease.GapReview] = []

    private var currentApproval: Bool {
        guard let evaluation = model.qualityEvaluation, let approval = model.session.researchCase?.releaseApproval,
              let hash = try? evaluation.digest() else { return false }
        return hash == approval.evaluationHash && model.qualityWorkflowHash == approval.workflowHash
    }

    private var gaps: [ResearchSourceCapture] {
        model.session.researchCase?.sources.filter { !$0.fullDocumentTextCoverage || $0.extractedText.isEmpty || !$0.warnings.isEmpty } ?? []
    }

    private func input(_ title: String, path: Binding<String>) -> some View {
        HStack(spacing: 8) {
            TextField(title + " JSON path", text: path)
                .font(.system(size: 12, design: .monospaced))
                .textFieldStyle(.roundedBorder)
            Button("Choose…") {
                let panel = NSOpenPanel(); panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
                if panel.runModal() == .OK, let url = panel.url { path.wrappedValue = url.path }
            }
            .controlSize(.small)
        }.disabled(model.evaluatingQuality)
    }

    private func clearEvaluation() {
        model.qualityEvaluation = nil; model.qualityWorkflowHash = nil; model.qualityDocumentPreview = ""; gapReviews = []
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Quality Release Gate").font(.system(size: 16, weight: .semibold))

            WorkbenchCard("Evaluation Inputs", icon: "doc.badge.gearshape") {
                input("Rubric", path: $rubric)
                input("Assessment", path: $assessment)
                input("Trial", path: $trial)
                HStack {
                    Button("Evaluate Release Records") {
                        gapReviews = []
                        Task {
                            do {
                                let fresh = try await model.evaluateQualityRelease(.init(rubric: rubric, assessment: assessment, trial: trial))
                                if let approval = model.session.researchCase?.releaseApproval, try fresh.digest() == approval.evaluationHash {
                                    gapReviews = approval.gapReviews
                                    if reviewer.isEmpty { reviewer = approval.reviewer }
                                    if findings.isEmpty { findings = approval.findings }
                                }
                            } catch { model.qualityIssue = error.localizedDescription }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.evaluatingQuality || rubric.isEmpty || assessment.isEmpty || trial.isEmpty)

                    if model.evaluatingQuality {
                        ProgressView().controlSize(.small)
                        Text("Verifying hashes and accepted sections…").font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary)
                    }
                }
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if let evaluation = model.qualityEvaluation {
                        let report = evaluation.report
                        WorkbenchCard(
                            evaluation.fixtureOnly ? "Fixture Trial" : "Trial: \(report.trialID)",
                            icon: "checkmark.seal",
                            trailing: {
                                StatusPill(
                                    text: currentApproval ? "Signed Off" : (report.reviewRecordMeetsPolicy ? "Meets Policy" : "Policy Unmet"),
                                    tone: currentApproval ? .ok : (report.reviewRecordMeetsPolicy ? .info : .warn)
                                )
                            }
                        ) {
                            Text("Score: \(report.score.map { String(format: "%.2f", $0) } ?? "ungraded") · Weight: \(Int(report.assessedWeight))% · Unallocated windows: \(evaluation.coverage.reduce(0) { $0 + $1.omittedWindowIndices.count })")
                                .font(.system(size: 12))
                            Text("Artifact SHA-256: " + report.artifactHash)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(WampumPalette.textSecondary)
                                .textSelection(.enabled)
                            if !report.failedGates.isEmpty {
                                Text("Failed gates: " + report.failedGates.joined(separator: ", ")).font(.system(size: 11.5)).foregroundStyle(WampumPalette.crimson)
                            }
                            if !report.unmetUnits.isEmpty {
                                Text("Unmet units: " + report.unmetUnits.joined(separator: ", ")).font(.system(size: 11.5)).foregroundStyle(WampumPalette.amber)
                            }
                            DisclosureGroup("Assembled Markdown Preview") {
                                ScrollView {
                                    Text(model.qualityDocumentPreview)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(8)
                                }
                                .frame(height: 180)
                                .background(WampumPalette.input)
                                .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                            DisclosureGroup("Pinned Evidence (\(evaluation.assessment.evidenceIndex.count))") {
                                ForEach(evaluation.assessment.evidenceIndex, id: \.id) { evidence in
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text("\(evidence.id) (\(evidence.kind))").font(.system(size: 11.5, weight: .medium))
                                            Text(evidence.sha256).font(.system(size: 10, design: .monospaced)).foregroundStyle(WampumPalette.textMuted)
                                        }
                                        Spacer()
                                        Button("Reveal") {
                                            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: evidence.path)])
                                        }.controlSize(.mini)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        if !gaps.isEmpty {
                            WorkbenchCard("Source Extraction Gap Signoff (\(gapReviews.count)/\(gaps.count))", icon: "doc.viewfinder") {
                                Picker("Source", selection: $gapPath) {
                                    Text("Select source").tag("")
                                    ForEach(gaps, id: \.original.canonicalPath) { Text($0.original.canonicalPath).tag($0.original.canonicalPath) }
                                }
                                Picker("Evidence ID", selection: $evidenceID) {
                                    Text("Select source-review evidence").tag("")
                                    ForEach(evaluation.assessment.evidenceIndex.filter { $0.kind == "source-review" }, id: \.id) { Text($0.id).tag($0.id) }
                                }
                                TextField("Inspection notes (min 32 chars)", text: $gapFindings).textFieldStyle(.roundedBorder)
                                Button("Record Source Signoff") {
                                    guard let source = gaps.first(where: { $0.original.canonicalPath == gapPath }) else { return }
                                    gapReviews.removeAll { $0.sourcePath == gapPath }
                                    gapReviews.append(.init(source: source, evidenceID: evidenceID, findings: gapFindings))
                                    gapFindings = ""
                                }
                                .disabled(gapPath.isEmpty || evidenceID.isEmpty || gapFindings.trimmingCharacters(in: .whitespacesAndNewlines).count < 32)
                            }
                        }

                        WorkbenchCard("Operator Signoff", icon: "signature") {
                            TextField("Reviewer attribution", text: $reviewer).textFieldStyle(.roundedBorder)
                            DarkTextEditor(text: $findings, placeholder: "Substantive review findings (min 32 chars)…", minHeight: 80)
                            Button("Sign Off Evaluated Snapshot") {
                                do {
                                    let digest = try evaluation.digest(); let workflow = model.qualityWorkflowHash ?? ""
                                    Task {
                                        do { try await model.approveQualityRelease(expectedEvaluationHash: digest, expectedWorkflowHash: workflow, reviewer: reviewer, findings: findings, gapReviews: gapReviews) }
                                        catch { model.qualityIssue = error.localizedDescription }
                                    }
                                } catch { model.qualityIssue = error.localizedDescription }
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(model.evaluatingQuality || !report.reviewRecordMeetsPolicy || evaluation.coverage.contains(where: { !$0.omittedWindowIndices.isEmpty }) || gapReviews.count != gaps.count || reviewer.trimmingCharacters(in: .whitespacesAndNewlines).count < 2 || findings.trimmingCharacters(in: .whitespacesAndNewlines).count < 32)
                        }
                    }
                    if let issue = model.qualityIssue {
                        Text(issue).font(.system(size: 12)).foregroundStyle(WampumPalette.crimson).textSelection(.enabled)
                    }
                }
            }
            .disabled(model.evaluatingQuality)

            HStack {
                Button("Close") { model.showQualityReview = false }.disabled(model.evaluatingQuality)
                Spacer()
                Button("Export Signed Release…", action: model.saveQualityRelease)
                    .buttonStyle(.borderedProminent)
                    .disabled(model.evaluatingQuality || !currentApproval)
            }
        }
        .padding(20)
        .frame(minWidth: 780, idealWidth: 880, minHeight: 560, idealHeight: 680)
        .background(WampumPalette.canvas)
        .onAppear {
            if let paths = model.session.researchCase?.releaseApproval?.evaluation.paths {
                rubric = paths.rubric; assessment = paths.assessment; trial = paths.trial
            }
        }
        .onChange(of: rubric) { _, _ in clearEvaluation() }
        .onChange(of: assessment) { _, _ in clearEvaluation() }
        .onChange(of: trial) { _, _ in clearEvaluation() }
    }
}

import SwiftUI
import AppKit
import WorkbenchCore

struct ResearchSectionsView: View {
    @ObservedObject var model: WorkbenchModel
    @State private var unit = ""
    @State private var instructions = ""
    @State private var selectedAttempt = ""
    @State private var reviewer = ""
    @State private var explanation = ""
    @State private var evidenceURL: URL?
    @State private var issue: String?

    private var attempts: [SectionGenerationAttempt] {
        model.session.researchCase?.sectionWorkflow?.attempts.filter { $0.sectionID == unit } ?? []
    }

    private var attempt: SectionGenerationAttempt? {
        attempts.first { $0.id == selectedAttempt } ?? attempts.last
    }

    private func loadUnit() {
        instructions = model.session.researchCase?.sectionDrafts?[unit] ?? model.session.researchCase?.sectionInstructions?[unit] ?? ""
        selectedAttempt = attempts.last?.id ?? ""
        evidenceURL = nil; explanation = ""; issue = nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Section Generation & Review").font(.system(size: 16, weight: .semibold))
                Spacer()
                if let state = try? model.currentResearchSections().state(for: unit) {
                    StatusPill(text: state.rawValue, tone: .info)
                }
            }

            Picker("Section", selection: $unit) {
                ForEach(model.session.researchCase?.contract.requiredUnits ?? [], id: \.self) { Text($0).tag($0) }
            }
            .onChange(of: unit) { _, _ in loadUnit() }

            WorkbenchCard("Section Requirements", icon: "list.clipboard") {
                DarkTextEditor(text: $instructions, placeholder: "Requirements and repair notes for this section…", minHeight: 74)
                    .onChange(of: instructions) { _, text in
                        do { try model.saveSectionRequirementsDraft(unitID: unit, text: text) }
                        catch { issue = error.localizedDescription }
                    }
                    .disabled(model.busy)

                Button("Prepare Reviewed Generation…") {
                    do { try model.prepareResearchSection(unitID: unit, instructions: instructions) }
                    catch { issue = error.localizedDescription }
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.busy || model.showRequestReview)
            }

            if let attempt {
                WorkbenchCard("Attempt Inspection & Signoff", subtitle: "Model: \(attempt.provenance.model) · Request: \(attempt.provenance.requestID)", icon: "doc.text.magnifyingglass") {
                    Picker("Attempt", selection: $selectedAttempt) {
                        ForEach(attempts, id: \.id) { item in
                            Text(item.id + " (" + (item.stopReason ?? "stop") + ")").tag(item.id)
                        }
                    }
                    .onChange(of: selectedAttempt) { _, _ in evidenceURL = nil; explanation = "" }

                    ScrollView {
                        Text(attempt.body)
                            .font(.system(size: 11.5, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .frame(minHeight: 130, maxHeight: 200)
                    .background(WampumPalette.input)
                    .clipShape(RoundedRectangle(cornerRadius: 6))

                    HStack(spacing: 8) {
                        TextField("Reviewer attribution", text: $reviewer).textFieldStyle(.roundedBorder)
                        Button("Pin Evidence File…") {
                            let panel = NSOpenPanel(); panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
                            if panel.runModal() == .OK { evidenceURL = panel.url }
                        }
                        Text(evidenceURL?.lastPathComponent ?? "No file selected")
                            .font(.system(size: 11.5))
                            .foregroundStyle(WampumPalette.textSecondary)
                    }
                    TextField("Verification notes", text: $explanation).textFieldStyle(.roundedBorder)
                    HStack {
                        Button("Reject Attempt") { review(attempt, decision: .reject) }
                        Spacer()
                        Button("Accept Section") { review(attempt, decision: .approve) }
                            .buttonStyle(.borderedProminent)
                            .disabled(!attempt.structurallyComplete)
                    }
                    .disabled(model.busy || evidenceURL == nil)
                }
            } else {
                WorkbenchEmptyState(icon: "text.page", title: "No Attempts Recorded", detail: "Prepare a reviewed generation above after saving source window coverage.")
            }

            if let issue {
                Text(issue).foregroundStyle(WampumPalette.crimson).font(.system(size: 12))
            }

            HStack {
                Button("Close") { model.showResearchSections = false }
                Spacer()
                Button("Export Assembled Draft…", action: model.saveResearchSectionsDraft)
                    .buttonStyle(.borderedProminent)
                    .disabled(model.busy || model.session.researchCase?.sectionWorkflow?.attempts.isEmpty != false)
            }
        }
        .padding(20)
        .frame(minWidth: 780, idealWidth: 880, minHeight: 560, idealHeight: 680)
        .background(WampumPalette.canvas)
        .onAppear {
            unit = model.session.researchCase?.activeSourceUnit ?? model.session.researchCase?.contract.requiredUnits.first ?? ""
            loadUnit()
        }
    }

    private func review(_ attempt: SectionGenerationAttempt, decision: SectionReviewDecision) {
        do {
            guard let evidenceURL else { return }
            try model.reviewResearchSection(
                attemptID: attempt.id,
                expectedBinding: attempt.bindingHash,
                reviewer: reviewer,
                explanation: explanation,
                evidenceURL: evidenceURL,
                decision: decision
            )
            issue = nil; explanation = ""; self.evidenceURL = nil
        } catch { issue = error.localizedDescription }
    }
}

import SwiftUI
import WorkbenchCore

struct ResearchCoverageView: View {
    @ObservedObject var model: WorkbenchModel
    @State private var state: ResearchCaseState
    @State private var revision: String
    @State private var available: [String: [ResearchSourceWindow]]
    @State private var plan: ResearchSourcePlan?
    @State private var unit: String
    @State private var sourcePath: String
    @State private var failure: String?

    init(model: WorkbenchModel, state: ResearchCaseState) {
        self.model = model; _state = State(initialValue: state)
        _revision = State(initialValue: (try? state.sourceSelectionRevision()) ?? "")
        var windows: [String: [ResearchSourceWindow]] = [:]
        var issue: String?
        do {
            for source in state.sources {
                windows[source.original.canonicalPath] = try source.windows(maxUTF8Bytes: ResearchSourcePlan.windowBytes)
            }
            let initialPlan = try state.sourcePlan ?? ResearchSourcePlan(contract: state.contract)
            _plan = State(initialValue: initialPlan)
            do { try initialPlan.validate(contract: state.contract, captures: state.sources) }
            catch { issue = error.localizedDescription }
        } catch { _plan = State(initialValue: nil); issue = error.localizedDescription }
        _available = State(initialValue: windows); _failure = State(initialValue: issue)
        _unit = State(initialValue: state.activeSourceUnit ?? state.contract.requiredUnits.first ?? "")
        _sourcePath = State(initialValue: state.sources.first?.original.canonicalPath ?? "")
    }

    private var coverage: [ResearchSourceCoverage] {
        (try? plan?.coverage(contract: state.contract, captures: state.sources, unitID: unit)) ?? []
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Source Window Allocation").font(.system(size: 16, weight: .semibold))

            HStack(spacing: 12) {
                Picker("Unit", selection: $unit) {
                    ForEach(state.contract.requiredUnits, id: \.self) { Text($0).tag($0) }
                }
                Picker("Source", selection: $sourcePath) {
                    ForEach(state.sources, id: \.original.canonicalPath) { source in
                        Text(source.original.canonicalPath).tag(source.original.canonicalPath)
                    }
                }
            }

            if let capture = state.sources.first(where: { $0.original.canonicalPath == sourcePath }) {
                if let report = coverage.first(where: { $0.sourcePath == sourcePath }) {
                    Text("Selected \(report.selectedWindowIndices.count) window(s) (\(report.selectedUTF8Bytes) / \(report.totalExtractedUTF8Bytes) UTF-8 bytes) · SHA-256: \(capture.original.sha256.prefix(16))…")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(WampumPalette.textSecondary)
                }
                ForEach(capture.warnings, id: \.self) {
                    Text($0).font(.system(size: 11.5)).foregroundStyle(WampumPalette.amber)
                }
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(available[sourcePath] ?? [], id: \.index) { window in
                            VStack(alignment: .leading, spacing: 6) {
                                Toggle("Window \(window.index + 1) — bytes [\(window.startUTF8), \(window.endUTF8))", isOn: Binding(
                                    get: { plan?.windows.contains { $0.unitID == unit && $0.sourcePath == sourcePath && $0.windowIndex == window.index } ?? false },
                                    set: { value in plan?.setSelected(value, unitID: unit, capture: capture, window: window) }
                                ))
                                .font(.system(size: 12, weight: .medium))

                                DisclosureGroup("Preview Text") {
                                    Text(window.text)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .padding(.top, 4)
                                }
                                .font(.system(size: 11.5))
                                .foregroundStyle(WampumPalette.textSecondary)
                            }
                            .padding(10)
                            .background(WampumPalette.surface)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(WampumPalette.border, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }
            } else {
                WorkbenchEmptyState(icon: "doc.badge.plus", title: "No Captured Sources", detail: "Capture a source file from the Case menu in the header bar first.")
            }

            if let failure {
                Text(failure).foregroundStyle(WampumPalette.crimson).font(.system(size: 12))
            }

            HStack {
                Button("Cancel") { model.showSourceCoverage = false }
                Spacer()
                Button("Save Allocation") {
                    do {
                        guard let plan else { return }
                        try model.applySourcePlan(plan, unitID: unit, expectedRevision: revision)
                        model.showSourceCoverage = false
                    } catch { failure = error.localizedDescription }
                }
                .buttonStyle(.borderedProminent)
                .disabled(plan == nil || revision.isEmpty || model.busy || model.showRequestReview)
            }
        }
        .padding(20)
        .frame(minWidth: 760, idealWidth: 860, minHeight: 520, idealHeight: 640)
        .background(WampumPalette.canvas)
    }
}

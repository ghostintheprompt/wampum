import SwiftUI
import WorkbenchCore

struct IntegrityPanel: View {
    @ObservedObject var model: IntegrityModel

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "checkmark.seal")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(WampumPalette.accent)
                Text("Model & Context SHA-256 Integrity")
                    .font(.system(size: 14, weight: .semibold))
                if let report = model.report {
                    StatusPill(
                        text: report.status.uppercased(),
                        tone: report.status == "unchanged" ? .ok : .warn
                    )
                }
                Spacer()
                if !model.availableBaselines.isEmpty {
                    Menu("Saved Baselines") {
                        ForEach(model.availableBaselines, id: \.path) { url in
                            Button(url.lastPathComponent) { model.load(url) }
                        }
                    }
                    .controlSize(.small)
                    .disabled(model.busy)
                }
                Button("Open Baseline…", action: model.chooseBaseline)
                    .controlSize(.small)
                    .disabled(model.busy)
                Button("New Baseline…") { model.showingCreation = true }
                    .controlSize(.small)
                    .disabled(model.busy)
                Button("Verify Baseline", action: model.check)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.busy || model.baseline == nil)
                if model.busy {
                    ProgressView().controlSize(.small)
                    Button("Cancel", action: model.cancel).controlSize(.small)
                }
                if model.report != nil {
                    Button("Export JSON…", action: model.saveReport)
                        .controlSize(.small)
                        .disabled(model.busy)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(WampumPalette.sidebar)

            Rectangle().fill(WampumPalette.border).frame(height: 1)

            if let error = model.error {
                HStack {
                    Image(systemName: "exclamationmark.octagon.fill").foregroundStyle(WampumPalette.crimson)
                    Text(error).font(.system(size: 12)).foregroundStyle(WampumPalette.crimson).textSelection(.enabled)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(WampumPalette.crimson.opacity(0.08))
            }

            HSplitView {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        WorkbenchCard("Baseline Coverage", subtitle: model.baselinePath.isEmpty ? "No baseline loaded" : model.baselinePath, icon: "tray.full") {
                            if let baseline = model.baseline {
                                Text("\(baseline.entries.count) tracked file(s) · Recorded \(baseline.created.formatted())")
                                    .font(.system(size: 12))
                                    .foregroundStyle(WampumPalette.textSecondary)
                                pathRow("Model Root", baseline.recipe.modelRoot)
                                pathRow("Manifest", baseline.recipe.manifest)
                                ForEach(baseline.recipe.contextRoots, id: \.self) { pathRow("Context Root", $0) }
                                DisclosureGroup("Tracked Digest Entries (\(baseline.entries.count))") {
                                    VStack(alignment: .leading, spacing: 6) {
                                        ForEach(baseline.entries, id: \.path) { entry in
                                            VStack(alignment: .leading, spacing: 2) {
                                                StatusPill(text: entry.kind, tone: .info)
                                                Text(entry.path).font(.system(size: 11, design: .monospaced))
                                                Text(entry.sha256).font(.system(size: 10, design: .monospaced)).foregroundStyle(WampumPalette.textMuted)
                                            }
                                            .padding(.vertical, 3)
                                            .textSelection(.enabled)
                                        }
                                    }
                                    .padding(.top, 6)
                                }
                                .font(.system(size: 12))
                            } else {
                                Text("Load an existing SHA-256 baseline or record a new snapshot of your local Ollama manifest and context directories.")
                                    .font(.system(size: 12))
                                    .foregroundStyle(WampumPalette.textSecondary)
                            }
                        }
                    }
                    .padding(16)
                }
                .frame(minWidth: 340, idealWidth: 420)

                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        WorkbenchCard("Verification Result", subtitle: model.message, icon: "shield.lefthalf.filled") {
                            if let report = model.report {
                                Text("\(report.inspectedFiles) file(s) hashed · \(report.changes.count) modified/added · \(report.issues.count) issue(s)")
                                    .font(.system(size: 12.5, weight: .medium))
                                Text("Checked \(report.checked.formatted()) · Baseline SHA-256: \(report.baselineSHA256.prefix(20))…")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(WampumPalette.textMuted)
                                    .textSelection(.enabled)

                                if report.changes.isEmpty && report.complete {
                                    StatusPill(text: "Byte-Identical to Baseline", tone: .ok, icon: "checkmark.circle.fill")
                                }
                                ForEach(report.changes, id: \.path) { change in
                                    VStack(alignment: .leading, spacing: 3) {
                                        StatusPill(text: change.change, tone: .warn)
                                        Text(change.path).font(.system(size: 11, design: .monospaced))
                                        Text("Before: \(change.previousSHA256 ?? "none")")
                                            .font(.system(size: 10, design: .monospaced)).foregroundStyle(WampumPalette.textMuted)
                                        Text("After:  \(change.currentSHA256 ?? "unavailable")")
                                            .font(.system(size: 10, design: .monospaced)).foregroundStyle(WampumPalette.textMuted)
                                    }
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(WampumPalette.input)
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                                    .textSelection(.enabled)
                                }
                                ForEach(Array(report.issues.enumerated()), id: \.offset) { _, issue in
                                    Text(issue)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(WampumPalette.amber)
                                        .textSelection(.enabled)
                                }
                            } else {
                                Text("Select a baseline and click Verify Baseline to hash tracked model weights, manifests, and context files.")
                                    .font(.system(size: 12))
                                    .foregroundStyle(WampumPalette.textSecondary)
                            }
                        }
                    }
                    .padding(16)
                }
                .frame(minWidth: 380)
            }
        }
        .background(WampumPalette.canvas)
        .sheet(isPresented: $model.showingCreation) { creationSheet }
    }

    private func pathRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.system(size: 10.5, weight: .semibold)).foregroundStyle(WampumPalette.textMuted)
            Text(value).font(.system(size: 11, design: .monospaced)).foregroundStyle(WampumPalette.textPrimary).textSelection(.enabled)
        }
    }

    private var creationSheet: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Record New SHA-256 Baseline").font(.system(size: 16, weight: .semibold))
            WorkbenchCard("Model Weights & Manifest", icon: "cube.box") {
                HStack {
                    pathRow("Ollama Model Store", model.modelRoot)
                    Spacer()
                    Button("Choose…", action: model.chooseModelStore).controlSize(.small)
                }
                HStack {
                    pathRow("Model Manifest", model.manifestPath.isEmpty ? "Select manifest file" : model.manifestPath)
                    Spacer()
                    Button("Choose…", action: model.chooseManifest).controlSize(.small)
                }
            }
            WorkbenchCard("Tracked Context Directories", icon: "folder") {
                HStack {
                    Text("Scans non-hidden md, json, jsonl, txt, toml, yaml files").font(.system(size: 11.5)).foregroundStyle(WampumPalette.textSecondary)
                    Spacer()
                    Button("Add Path…", action: model.addContext).controlSize(.small)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(model.contextRoots, id: \.self) { root in
                            HStack {
                                Text(root).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                                Spacer()
                                Button("Remove") { model.contextRoots.removeAll { $0 == root } }.controlSize(.mini)
                            }
                            .padding(6)
                            .background(WampumPalette.input)
                            .clipShape(RoundedRectangle(cornerRadius: 5))
                        }
                    }
                }
                .frame(minHeight: 80, maxHeight: 140)
            }
            HStack {
                Button("Cancel") { model.showingCreation = false }
                Spacer()
                Button("Record Baseline", action: model.createBaseline)
                    .buttonStyle(.borderedProminent)
                    .disabled(model.manifestPath.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 720)
        .background(WampumPalette.canvas)
    }
}

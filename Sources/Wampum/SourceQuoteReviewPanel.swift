import SwiftUI
import WorkbenchCore

struct SourceQuoteReviewPanel: View {
    let review: SourceQuoteReview

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                StatusPill(text: "Quote Span Audit", tone: .warn, icon: "quote.opening")
                Text(review.summary)
                    .font(.system(size: 11.5))
                    .foregroundStyle(WampumPalette.textSecondary)
            }
            if !review.findings.isEmpty {
                DisclosureGroup("Inspect Quoted Spans (\(review.findings.count))") {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(review.findings) { finding in
                            VStack(alignment: .leading, spacing: 2) {
                                StatusPill(
                                    text: statusLabel(finding.status),
                                    tone: finding.status == .exactMatch ? .ok : .warn
                                )
                                Text(finding.text)
                                    .font(.system(size: 11.5))
                                    .textSelection(.enabled)
                                if let citation = finding.citedSource {
                                    Text("Cited: \(citation)")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(WampumPalette.textMuted)
                                }
                                if !finding.matchedSources.isEmpty {
                                    Text("Matched: \(finding.matchedSources.joined(separator: ", "))")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(WampumPalette.textMuted)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.system(size: 11.5))
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(WampumPalette.input)
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func statusLabel(_ status: SourceQuoteStatus) -> String {
        switch status {
        case .exactMatch: return "Exact Match"
        case .notFound: return "Not Found in Attached Drafts"
        case .citationMissing: return "Source Uncited"
        case .citationNotAttached: return "Cited Source Not Attached"
        case .sourceMismatch: return "Source Mismatch"
        }
    }
}

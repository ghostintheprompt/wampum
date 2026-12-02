import Foundation

/// Engagement report generator built strictly from promoted Findings and disk-verified host receipts.
///
/// Every candidate claim is re-evaluated through `FindingVerification` at generation time. Claims
/// that do not promote are listed separately under Excluded Hypotheses with their blockers.
/// When operator-entered `FindingAnnotation` records are supplied, deterministic FIRST.org CVSS v3.1
/// scores, CWE/OWASP Web/API/LLM mappings, and disk-verified remediation retest receipts are
/// rendered directly into both the JSON model and Markdown deliverable.
public enum FindingReport {
    public struct ReceiptRef: Codable, Sendable, Equatable {
        public let id: String
        public let kind: ResearchEvidence.Kind
        public let sha256: String
        public let bytes: Int64
        public let file: String
    }

    public struct Entry: Codable, Sendable, Equatable {
        public let factID: String
        public let title: String
        public let claim: String
        public let meaning: String
        public let receipts: [ReceiptRef]
        public let cwe: String?
        public let cvssVector: String?
        public let cvssScore: Double?
        public let cvssSeverity: String?
        public let owaspWeb2021: String?
        public let owaspAPI2023: String?
        public let owaspLLM2025: String?
        public let remediationStatus: String
        public let retestReceiptID: String?
        public let retestReceiptSHA256: String?

        public init(
            factID: String,
            title: String,
            claim: String,
            meaning: String,
            receipts: [ReceiptRef],
            cwe: String? = nil,
            cvssVector: String? = nil,
            cvssScore: Double? = nil,
            cvssSeverity: String? = nil,
            owaspWeb2021: String? = nil,
            owaspAPI2023: String? = nil,
            owaspLLM2025: String? = nil,
            remediationStatus: String = "PROMOTED",
            retestReceiptID: String? = nil,
            retestReceiptSHA256: String? = nil
        ) {
            self.factID = factID
            self.title = title
            self.claim = claim
            self.meaning = meaning
            self.receipts = receipts
            self.cwe = cwe
            self.cvssVector = cvssVector
            self.cvssScore = cvssScore
            self.cvssSeverity = cvssSeverity
            self.owaspWeb2021 = owaspWeb2021
            self.owaspAPI2023 = owaspAPI2023
            self.owaspLLM2025 = owaspLLM2025
            self.remediationStatus = remediationStatus
            self.retestReceiptID = retestReceiptID
            self.retestReceiptSHA256 = retestReceiptSHA256
        }
    }

    public struct Excluded: Codable, Sendable, Equatable {
        public let factID: String
        public let title: String
        public let meaning: String?
        public let blockers: [String]
        public let evidenceKinds: [ResearchEvidence.Kind]
    }

    public struct Report: Codable, Sendable, Equatable {
        public let caseID: String
        public let program: String?
        public let generated: Date
        public let findings: [Entry]
        public let excluded: [Excluded]
        public let markdown: String
    }

    private static func title(_ claim: String) -> String {
        let firstLine = claim.split(whereSeparator: { $0 == "\n" }).first.map(String.init) ?? claim
        let trimmed = firstLine.trimmingCharacters(in: .whitespaces)
        return trimmed.count > 100 ? String(trimmed.prefix(99)) + "…" : trimmed
    }

    private static func evidenceLabel(_ kind: ResearchEvidence.Kind) -> String {
        switch kind {
        case .hostReceipt: "hostReceipt (disk-verified capture)"
        case .sourceReport: "sourceReport (imported tool or scanner lead)"
        case .operatorNote: "operatorNote (operator-supplied)"
        case .modelProposal: "modelProposal (model-generated)"
        }
    }

    private static func uniqueKinds(_ evidence: [ResearchEvidence.Evidence]) -> [ResearchEvidence.Kind] {
        var seen = Set<ResearchEvidence.Kind>()
        return evidence.map(\.kind).filter { seen.insert($0).inserted }
    }

    public static func generate(
        ledger: ResearchEvidence.Ledger,
        caseID: String,
        contractHash: String,
        program: String? = nil,
        annotations: [String: FindingAnnotation] = [:],
        now: Date = Date()
    ) throws -> Report {
        let evidenceIndex = Dictionary(ledger.evidence.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var findings: [Entry] = []
        var excluded: [Excluded] = []

        for fact in ledger.facts {
            let verdict = try FindingVerification.verify(factID: fact.id, ledger: ledger, caseID: caseID, contractHash: contractHash)
            if verdict.isFinding {
                let receipts = verdict.backingEvidenceIDs.compactMap { id -> ReceiptRef? in
                    guard let ev = evidenceIndex[id] else { return nil }
                    return ReceiptRef(id: ev.id, kind: ev.kind, sha256: ev.sha256, bytes: ev.bytes,
                                      file: URL(fileURLWithPath: ev.path).lastPathComponent)
                }
                let ann = annotations[fact.id]
                let cleanCWE = ann?.cwe.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
                let cwe = (cleanCWE?.isEmpty == false) ? cleanCWE : nil
                let owasp = cwe.map { OWASPCompliance.map(cwe: $0) }
                let cvss: CVSSv31.Score?
                if let rawVec = ann?.cvssVector?.trimmingCharacters(in: .whitespacesAndNewlines), !rawVec.isEmpty {
                    cvss = try CVSSv31.calculate(rawVec)
                } else {
                    cvss = nil
                }

                var remStatus = "PROMOTED"
                var verifiedRetestID: String?
                var verifiedRetestSHA: String?
                if let retestID = ann?.retestEvidenceID?.trimmingCharacters(in: .whitespacesAndNewlines), !retestID.isEmpty,
                   let retestEv = evidenceIndex[retestID],
                   retestEv.caseID == caseID,
                   retestEv.contractHash == contractHash,
                   let (actualHash, actualBytes) = try? IntegrityCheck.hashFile(retestEv.path, limit: retestEv.bytes),
                   actualHash == retestEv.sha256, actualBytes == retestEv.bytes {
                    remStatus = "REMEDIATED_VERIFIED"
                    verifiedRetestID = retestID
                    verifiedRetestSHA = retestEv.sha256
                }

                findings.append(Entry(
                    factID: fact.id,
                    title: title(fact.content),
                    claim: fact.content,
                    meaning: fact.meaning.rawValue,
                    receipts: receipts,
                    cwe: cwe,
                    cvssVector: cvss?.vector,
                    cvssScore: cvss?.baseScore,
                    cvssSeverity: cvss?.severity,
                    owaspWeb2021: owasp?.owaspWeb2021,
                    owaspAPI2023: owasp?.owaspAPI2023,
                    owaspLLM2025: owasp?.owaspLLM2025,
                    remediationStatus: remStatus,
                    retestReceiptID: verifiedRetestID,
                    retestReceiptSHA256: verifiedRetestSHA
                ))
            } else {
                let cited = fact.evidenceIDs.compactMap { evidenceIndex[$0] }
                excluded.append(Excluded(factID: fact.id, title: title(fact.content), meaning: fact.meaning.rawValue,
                                         blockers: verdict.blockers, evidenceKinds: uniqueKinds(cited)))
            }
        }

        let markdown = renderMarkdown(caseID: caseID, program: program, now: now, findings: findings, excluded: excluded)
        return Report(caseID: caseID, program: program, generated: now, findings: findings, excluded: excluded, markdown: markdown)
    }

    private static func renderMarkdown(caseID: String, program: String?, now: Date,
                                       findings: [Entry], excluded: [Excluded]) -> String {
        let iso = ISO8601DateFormatter()
        var out = "# Security findings — \(caseID)\n\n"
        if let program, !program.isEmpty { out += "Program: \(program)\n\n" }
        out += "Generated: \(iso.string(from: now))\n\n"
        out += "All findings below are operator-approved, passed FindingGate validation, and cite host-captured evidence whose SHA-256 digests verified on disk at report generation.\n\n"

        if findings.isEmpty {
            out += "## No promoted findings\n\n"
            out += "No claim in this case met the Finding bar (operator-approved + verified host receipt + clean gate).\n\n"
        } else {
            for (i, f) in findings.enumerated() {
                out += "## \(i + 1). \(f.title)\n\n"
                out += "- Status: \(f.remediationStatus) (operator-approved, \(f.receipts.count) verified host receipt(s))\n"
                out += "- Fact ID: `\(f.factID)` · claim meaning: \(f.meaning)\n"
                if f.cwe != nil || f.cvssScore != nil {
                    var meta: [String] = []
                    if let cwe = f.cwe { meta.append(cwe) }
                    if let score = f.cvssScore, let sev = f.cvssSeverity, let vec = f.cvssVector {
                        meta.append(String(format: "CVSS %.1f (%@) `%@`", score, sev, vec))
                    }
                    if let api = f.owaspAPI2023, api != "N/A" { meta.append(api) }
                    if let web = f.owaspWeb2021, web != "N/A" { meta.append(web) }
                    out += "- Classification & CVSS: \(meta.joined(separator: " · "))\n"
                } else {
                    out += "- Severity / weakness (CWE) / CVSS: _operator to assess_\n"
                }
                if let retestID = f.retestReceiptID, let retestSHA = f.retestReceiptSHA256 {
                    out += "- Remediation retest: verified (`\(retestID)` · sha256 `\(retestSHA)`)\n"
                }
                out += "\n"
                let quoted = f.claim.split(separator: "\n", omittingEmptySubsequences: false).map { "> " + $0 }.joined(separator: "\n")
                out += "### Approved claim\n\n\(quoted)\n\n"
                out += "### Evidence\n\n"
                for r in f.receipts {
                    out += "- `\(r.id)` — \(evidenceLabel(r.kind)) — `\(r.file)` — sha256 `\(r.sha256)` (\(r.bytes) bytes)\n"
                }
                out += "\n### Reproduction\n\n_operator to document from the evidence above._\n\n"
                out += "### Impact\n\n_operator to state._\n\n---\n\n"
            }
        }

        if !excluded.isEmpty {
            out += "## Excluded (did not meet the Finding bar)\n\n"
            out += "Retained in ledger for auditability; excluded from program submission.\n\n"
            for e in excluded {
                let sources = e.evidenceKinds.isEmpty ? "none" : e.evidenceKinds.map(evidenceLabel).joined(separator: "; ")
                out += "- `\(e.factID)` — \(e.title)\n"
                out += "    - Claim meaning: \(e.meaning ?? "unknown/unrecorded")\n"
                out += "    - Evidence types cited: \(sources)\n"
                for b in e.blockers { out += "    - \(b)\n" }
            }
            out += "\n"
        }
        return out
    }
}

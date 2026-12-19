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

    public struct Reproduction: Codable, Sendable, Equatable {
        public let method: String
        public let url: String
        public let headerNames: [String]
        public let body: String?
        public let note: String?

        public init(method: String = "GET", url: String, headerNames: [String] = [], body: String? = nil, note: String? = nil) {
            self.method = method
            self.url = url
            self.headerNames = headerNames
            self.body = body
            self.note = note
        }

        public var curlCommand: String {
            var parts = ["curl", "-sS", "--path-as-is", "--max-time", "20", "-X", FindingReport.shellQuote(method.uppercased()), FindingReport.shellQuote(url)]
            for name in headerNames {
                parts.append("-H")
                parts.append(FindingReport.shellQuote("\(name): <redacted>"))
            }
            if let body, !body.isEmpty {
                parts.append("--data-raw")
                parts.append(FindingReport.shellQuote(body))
            }
            return parts.joined(separator: " ")
        }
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
        public let reproductions: [Reproduction]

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
            retestReceiptSHA256: String? = nil,
            reproductions: [Reproduction] = []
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
            self.reproductions = reproductions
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
        public let chains: [ExploitChainSynthesizer.Chain]
        public let markdown: String
        public let html: String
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
        reproductions: [String: [Reproduction]] = [:],
        chains: [ExploitChainSynthesizer.Chain] = [],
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

                let sanitizedReproductions = try (reproductions[fact.id] ?? []).map(sanitizeReproduction)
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
                    retestReceiptSHA256: verifiedRetestSHA,
                    reproductions: sanitizedReproductions
                ))
            } else {
                let cited = fact.evidenceIDs.compactMap { evidenceIndex[$0] }
                excluded.append(Excluded(factID: fact.id, title: title(fact.content), meaning: fact.meaning.rawValue,
                                         blockers: verdict.blockers, evidenceKinds: uniqueKinds(cited)))
            }
        }

        let markdown = renderMarkdown(caseID: caseID, program: program, now: now, findings: findings, excluded: excluded, chains: chains)
        let html = renderHTML(caseID: caseID, program: program, now: now, findings: findings, excluded: excluded, chains: chains)
        return Report(caseID: caseID, program: program, generated: now, findings: findings, excluded: excluded, chains: chains, markdown: markdown, html: html)
    }

    private static func renderMarkdown(caseID: String, program: String?, now: Date,
                                       findings: [Entry], excluded: [Excluded],
                                       chains: [ExploitChainSynthesizer.Chain]) -> String {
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
                out += "\n### Reproduction\n\n"
                if f.reproductions.isEmpty {
                    out += "_No sanitized curl reproduction was supplied._\n\n"
                } else {
                    out += "```sh\n"
                    for reproduction in f.reproductions {
                        out += reproduction.curlCommand + "\n"
                        if let note = reproduction.note, !note.isEmpty { out += "_Note: \(note)_\n" }
                    }
                    out += "```\n\n"
                }
                out += "### Impact\n\n_operator to state._\n\n---\n\n"
            }
        }

        if !chains.isEmpty {
            out += "## Exploit chain proposals (LEADS)\n\n"
            out += "These multi-step proposals link already-observed signals. They are not executed, do not create evidence, and do not promote findings. Every step was checked against AuthorizedScope at synthesis time.\n\n"
            for (i, chain) in chains.enumerated() {
                out += "### \(i + 1). \(chain.title)\n\n"
                out += "- Chain ID: `\(chain.id)` · kind: \(chain.kind.rawValue) · priority: \(chain.priority.rawValue) (score \(chain.score))\n"
                if let cwe = chain.cwe { out += "- Weakness: \(cwe)\n" }
                out += "- Assurance: autoExecute=false · requiresOperatorApproval=true · createsEvidence=false · promotesFindings=false\n"
                out += "- Receipt: `\(chain.receiptSHA256)`\n\n"
                out += "\(chain.rationale)\n\n"
                for (stepIndex, step) in chain.steps.enumerated() {
                    out += "\(stepIndex + 1). `\(step.kind.rawValue)` — `\(step.target)` — \(step.rationale) (scope checked: \(step.scopeChecked))\n"
                }
                out += "\n"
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
    // MARK: - Sanitized reproduction and HTML narrative

    private static let reproductionMethods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    private static let secretQueryPattern = #"(?i)([?&](?:token|access_token|refresh_token|csrf[_-]?token|xsrf[_-]?token|authenticity_token|nonce|api[_-]?key|apikey|secret|password|passwd|pwd|session|sessionid|jwt|authorization|cookie)=)[^&#]*"#
    private static let secretTextPattern = #"(?i)((?:password|passwd|pwd|token|secret|api[_-]?key|apikey|authorization|cookie|session|jwt)\s*[:=]\s*)([^&\s"']+)"#
    private static let bearerPattern = #"(?i)\bBearer\s+[A-Za-z0-9._~+/\-=]+"#

    private static func sanitizeReproduction(_ raw: Reproduction) throws -> Reproduction {
        let method = raw.method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard reproductionMethods.contains(method) else {
            throw WorkbenchError.invalid("Unsupported reproduction HTTP method: \(raw.method)")
        }
        let url = raw.url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: url),
              let scheme = components.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil else {
            throw WorkbenchError.invalid("Reproduction URL must be an HTTP(S) URL without embedded credentials.")
        }
        let headerNames = try normalizeReproductionHeaderNames(raw.headerNames)
        let body = raw.body.map(sanitizeReproductionBody)
        let note = raw.note.map(redactSecretsInText)
        return Reproduction(
            method: method,
            url: redactURLSecrets(url),
            headerNames: headerNames,
            body: body,
            note: note
        )
    }

    private static func normalizeReproductionHeaderNames(_ names: [String]) throws -> [String] {
        guard names.count <= 32 else {
            throw WorkbenchError.invalid("At most 32 reproduction header names are allowed.")
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "!#$%&'*+-.^_`|~"))
        var seen = Set<String>()
        var result: [String] = []
        for raw in names {
            let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name.utf8.count <= 128 else {
                throw WorkbenchError.invalid("Reproduction header names must be non-empty and at most 128 UTF-8 bytes.")
            }
            guard name.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else {
                throw WorkbenchError.invalid("Reproduction header name contains invalid characters: \(name)")
            }
            guard seen.insert(name.lowercased()).inserted else { continue }
            result.append(name)
        }
        return result.sorted { $0.lowercased() < $1.lowercased() }
    }

    private static func sanitizeReproductionBody(_ raw: String) -> String {
        guard let data = raw.data(using: .utf8),
              let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]),
              value is [String: Any] || value is [Any],
              let sanitized = try? JSONSerialization.data(withJSONObject: sanitizeJSONValue(value), options: [.sortedKeys]) else {
            return redactSecretsInText(raw)
        }
        return String(decoding: sanitized, as: UTF8.self)
    }

    private static func sanitizeJSONValue(_ value: Any) -> Any {
        if let dictionary = value as? [String: Any] {
            var result: [String: Any] = [:]
            for key in dictionary.keys.sorted() {
                if isSensitiveKey(key) {
                    result[key] = "{redacted}"
                } else {
                    result[key] = sanitizeJSONValue(dictionary[key] as Any)
                }
            }
            return result
        }
        if let array = value as? [Any] {
            return array.map(sanitizeJSONValue)
        }
        return value
    }

    private static func isSensitiveKey(_ key: String) -> Bool {
        let normalized = key.lowercased().replacingOccurrences(of: "_", with: "").replacingOccurrences(of: "-", with: "")
        let exact: Set<String> = [
            "authorization", "cookie", "setcookie", "password", "passwd", "pwd", "secret",
            "token", "accesstoken", "refreshtoken", "apikey", "session", "sessionid",
            "jwt", "creditcard", "cardnumber", "ssn", "privatekey"
        ]
        return exact.contains(normalized)
            || normalized.contains("password")
            || normalized.contains("secret")
            || normalized.contains("token")
            || normalized.contains("apikey")
            || normalized.contains("authorization")
            || normalized.contains("cookie")
            || normalized.contains("session")
    }

    private static func redactURLSecrets(_ raw: String) -> String {
        raw.replacingOccurrences(of: secretQueryPattern, with: "$1{redacted}", options: [.regularExpression, .caseInsensitive])
    }

    private static func redactSecretsInText(_ raw: String) -> String {
        var value = raw.replacingOccurrences(of: secretTextPattern, with: "$1{redacted}", options: [.regularExpression, .caseInsensitive])
        value = value.replacingOccurrences(of: bearerPattern, with: "Bearer {redacted}", options: [.regularExpression, .caseInsensitive])
        return value
    }

    static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func escapeHTML(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }

    private static func renderHTML(caseID: String, program: String?, now: Date,
                                   findings: [Entry], excluded: [Excluded],
                                   chains: [ExploitChainSynthesizer.Chain]) -> String {
        let iso = ISO8601DateFormatter()
        var out = """
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8">
        <title>Security findings — \(escapeHTML(caseID))</title>
        <style>body{font:16px/1.55 system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1f2328}h1,h2,h3{line-height:1.25}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}pre{background:#f6f8fa;padding:1rem;overflow:auto;border-radius:6px}.meta{color:#57606a}.excluded{background:#fff8c5;padding:1rem;border-radius:6px}hr{border:0;border-top:1px solid #d0d7de;margin:2rem 0}</style>
        </head><body>
        <h1>Security findings — \(escapeHTML(caseID))</h1>
        """
        if let program, !program.isEmpty { out += "<p><strong>Program:</strong> \(escapeHTML(program))</p>\n" }
        out += "<p class=\"meta\">Generated: \(escapeHTML(iso.string(from: now)))</p>\n"
        out += "<p>All findings below are operator-approved, passed FindingGate validation, and cite host-captured evidence whose SHA-256 digests verified on disk at report generation.</p>\n"

        if findings.isEmpty {
            out += "<h2>No promoted findings</h2><p>No claim in this case met the Finding bar (operator-approved + verified host receipt + clean gate).</p>\n"
        } else {
            for (i, f) in findings.enumerated() {
                out += "<h2>\(i + 1). \(escapeHTML(f.title))</h2>\n"
                out += "<p><strong>Status:</strong> \(escapeHTML(f.remediationStatus)) (operator-approved, \(f.receipts.count) verified host receipt(s))</p>\n"
                out += "<p class=\"meta\">Fact ID: <code>\(escapeHTML(f.factID))</code> · claim meaning: \(escapeHTML(f.meaning))</p>\n"
                if f.cwe != nil || f.cvssScore != nil {
                    var meta: [String] = []
                    if let cwe = f.cwe { meta.append(cwe) }
                    if let score = f.cvssScore, let sev = f.cvssSeverity, let vec = f.cvssVector {
                        meta.append(String(format: "CVSS %.1f (%@) %@", score, sev, vec))
                    }
                    if let api = f.owaspAPI2023, api != "N/A" { meta.append(api) }
                    if let web = f.owaspWeb2021, web != "N/A" { meta.append(web) }
                    out += "<p><strong>Classification &amp; CVSS:</strong> \(escapeHTML(meta.joined(separator: " · ")))</p>\n"
                } else {
                    out += "<p><strong>Severity / weakness (CWE) / CVSS:</strong> <em>operator to assess</em></p>\n"
                }
                if let retestID = f.retestReceiptID, let retestSHA = f.retestReceiptSHA256 {
                    out += "<p><strong>Remediation retest:</strong> verified (<code>\(escapeHTML(retestID))</code> · sha256 <code>\(escapeHTML(retestSHA))</code>)</p>\n"
                }
                out += "<h3>Approved claim</h3><p>\(escapeHTML(f.claim).replacingOccurrences(of: "\n", with: "<br>"))</p>\n"
                out += "<h3>Evidence</h3><ul>\n"
                for r in f.receipts {
                    out += "<li><code>\(escapeHTML(r.id))</code> — \(escapeHTML(evidenceLabel(r.kind))) — <code>\(escapeHTML(r.file))</code> — sha256 <code>\(escapeHTML(r.sha256))</code> (\(r.bytes) bytes)</li>\n"
                }
                out += "</ul>\n<h3>Reproduction</h3>\n"
                if f.reproductions.isEmpty {
                    out += "<p><em>No sanitized curl reproduction was supplied.</em></p>\n"
                } else {
                    out += "<pre><code class=\"language-sh\">"
                    out += f.reproductions.map { escapeHTML($0.curlCommand) }.joined(separator: "\n")
                    out += "</code></pre>\n"
                    for reproduction in f.reproductions {
                        if let note = reproduction.note, !note.isEmpty { out += "<p><em>Note: \(escapeHTML(note))</em></p>\n" }
                    }
                }
                out += "<h3>Impact</h3><p><em>operator to state.</em></p>\n<hr>\n"
            }
        }

        if !chains.isEmpty {
            out += "<section class=\"chains\"><h2>Exploit chain proposals (LEADS)</h2>\n"
            out += "<p>These multi-step proposals link already-observed signals. They are not executed, do not create evidence, and do not promote findings. Every step was checked against AuthorizedScope at synthesis time.</p>\n"
            for (i, chain) in chains.enumerated() {
                out += "<h3>\(i + 1). \(escapeHTML(chain.title))</h3>\n"
                out += "<p class=\"meta\">Chain ID: <code>\(escapeHTML(chain.id))</code> · kind: \(escapeHTML(chain.kind.rawValue)) · priority: \(escapeHTML(chain.priority.rawValue)) (score \(chain.score))</p>\n"
                if let cwe = chain.cwe { out += "<p><strong>Weakness:</strong> \(escapeHTML(cwe))</p>\n" }
                out += "<p><strong>Assurance:</strong> autoExecute=false · requiresOperatorApproval=true · createsEvidence=false · promotesFindings=false</p>\n"
                out += "<p><strong>Receipt:</strong> <code>\(escapeHTML(chain.receiptSHA256))</code></p>\n"
                out += "<p>\(escapeHTML(chain.rationale))</p>\n<ol>\n"
                for step in chain.steps {
                    out += "<li><code>\(escapeHTML(step.kind.rawValue))</code> — <code>\(escapeHTML(step.target))</code> — \(escapeHTML(step.rationale)) (scope checked: \(step.scopeChecked))</li>\n"
                }
                out += "</ol>\n"
            }
            out += "</section>\n"
        }

        if !excluded.isEmpty {
            out += "<section class=\"excluded\"><h2>Excluded (did not meet the Finding bar)</h2>\n"
            out += "<p>Retained in ledger for auditability; excluded from program submission.</p><ul>\n"
            for e in excluded {
                let sources = e.evidenceKinds.isEmpty ? "none" : e.evidenceKinds.map(evidenceLabel).joined(separator: "; ")
                out += "<li><code>\(escapeHTML(e.factID))</code> — \(escapeHTML(e.title))<ul>"
                out += "<li>Claim meaning: \(escapeHTML(e.meaning ?? "unknown/unrecorded"))</li>"
                out += "<li>Evidence types cited: \(escapeHTML(sources))</li>"
                for b in e.blockers { out += "<li>\(escapeHTML(b))</li>" }
                out += "</ul></li>\n"
            }
            out += "</ul></section>\n"
        }
        out += "</body></html>\n"
        return out
    }

}

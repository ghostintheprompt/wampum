import Foundation

/// Minimal metadata from Nuclei JSONL. Matched URLs, requests, responses, and extracted
/// values are discarded; scanner-declared severity remains an unverified triage label.
public struct NucleiResult: Codable, Equatable, Sendable {
    public enum Severity: String, Codable, Sendable {
        case critical, high, medium, low, info, unknown
    }

    public let host: String
    public let templateID: String
    public let name: String?
    public let severity: Severity
}

/// Parses saved Nuclei JSONL only; it never invokes a scanner or makes network requests.
/// Every reported host must be covered by the active case scope.
public enum NucleiImport {
    public static let maxInputBytes = 33_554_432
    public static let maxResults = 5_000

    public static func results(from data: Data, scope: AuthorizedScope) throws -> [NucleiResult] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("Nuclei output exceeds 32 MB; narrow the report before importing.")
        }
        try scope.validate()
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("Nuclei output is not UTF-8.")
        }

        var results: [NucleiResult] = []
        for (index, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let lineNumber = index + 1
            guard results.count < maxResults else {
                throw WorkbenchError.invalid("Nuclei output exceeds \(maxResults) records; narrow the report before importing.")
            }
            guard let lineData = line.data(using: .utf8) else {
                throw WorkbenchError.invalid("Nuclei JSONL line \(lineNumber) is not valid UTF-8.")
            }

            let value: Any
            do {
                value = try JSONSerialization.jsonObject(with: lineData)
            } catch {
                throw WorkbenchError.invalid("Invalid Nuclei JSONL at line \(lineNumber): \(error.localizedDescription)")
            }
            guard let item = value as? [String: Any] else {
                throw WorkbenchError.invalid("Nuclei JSONL line \(lineNumber) must contain a JSON object.")
            }

            let rawTarget = ["matched-at", "host", "url"]
                .compactMap { item[$0] as? String }
                .first { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            guard let rawTarget else {
                throw WorkbenchError.invalid("Nuclei JSONL line \(lineNumber) has no matched-at URL or host.")
            }
            let host = try authorizedHost(rawTarget, scope: scope, line: lineNumber)

            let rawTemplateID = (item["template-id"] as? String) ?? (item["template_id"] as? String) ?? ""
            let templateID = sanitized(rawTemplateID, limit: 200)
            guard !templateID.isEmpty else {
                throw WorkbenchError.invalid("Nuclei JSONL line \(lineNumber) has no template ID.")
            }

            let info = item["info"] as? [String: Any]
            let rawSeverity = (info?["severity"] as? String)?.lowercased() ?? "unknown"
            let severity = NucleiResult.Severity(rawValue: rawSeverity) ?? .unknown
            let name = (info?["name"] as? String).map { sanitized($0, limit: 160) }.flatMap { $0.isEmpty ? nil : $0 }
            results.append(NucleiResult(host: host, templateID: templateID, name: name, severity: severity))
        }
        return results
    }

    private static func authorizedHost(_ rawTarget: String, scope: AuthorizedScope, line: Int) throws -> String {
        let target = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let components = target.contains("://")
            ? URLComponents(string: target)
            : URLComponents(string: "https://\(target)")
        guard let host = components?.host, !host.isEmpty else {
            throw WorkbenchError.invalid("Nuclei JSONL line \(line) has a malformed target.")
        }
        var authority = URLComponents()
        authority.scheme = "https"
        authority.host = host
        guard let authorizationURL = authority.url else {
            throw WorkbenchError.invalid("Nuclei JSONL line \(line) has a malformed target.")
        }
        return try scope.authorize(authorizationURL).lowercased()
    }

    private static func sanitized(_ value: String, limit: Int) -> String {
        let scalars = value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        let cleaned = String(String.UnicodeScalarView(scalars))
        return cleaned.split(whereSeparator: \.isWhitespace).joined(separator: " ").prefix(limit).description
    }
}

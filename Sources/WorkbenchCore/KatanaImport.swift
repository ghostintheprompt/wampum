import Foundation

/// Minimal metadata from Katana JSONL. Request and response contents are discarded.
public struct KatanaResult: Codable, Equatable, Sendable {
    public let host: String
    public let scheme: String
    public let port: Int
    public let pathShape: String
    public let method: String
    public let statusCode: Int?

    public var displayTarget: String {
        let target = ScopedReportTarget(host: host, scheme: scheme, port: port, pathShape: pathShape)
        return target.displayTarget
    }
}

/// Parses saved Katana JSONL only; it never invokes a crawler or makes network requests.
/// Every reported endpoint host must match the active case scope.
public enum KatanaImport {
    public static let maxInputBytes = 33_554_432
    public static let maxResults = 5_000

    public static func results(from data: Data, scope: AuthorizedScope) throws -> [KatanaResult] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("Katana output exceeds 32 MB; narrow the report before importing.")
        }
        try scope.validate()
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("Katana output is not UTF-8.")
        }

        var results: [KatanaResult] = []
        for (index, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let lineNumber = index + 1
            guard results.count < maxResults else {
                throw WorkbenchError.invalid("Katana output exceeds \(maxResults) records; narrow the report before importing.")
            }
            guard let lineData = line.data(using: .utf8) else {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) is not valid UTF-8.")
            }

            let value: Any
            do {
                value = try JSONSerialization.jsonObject(with: lineData)
            } catch {
                throw WorkbenchError.invalid("Invalid Katana JSONL at line \(lineNumber): \(error.localizedDescription)")
            }
            guard let item = value as? [String: Any] else {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) must contain a JSON object.")
            }
            guard let request = item["request"] as? [String: Any] else {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) has no request metadata.")
            }
            guard let rawEndpoint = request["endpoint"] as? String else {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) has no request endpoint.")
            }
            let target = try OfflineReportImportSupport.scopedTarget(
                rawEndpoint, source: "Katana JSONL", line: lineNumber, scope: scope
            )

            let rawMethod: String
            if let value = request["method"] {
                guard let method = value as? String else {
                    throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) has an invalid method.")
                }
                rawMethod = method
            } else {
                rawMethod = ""
            }
            let candidateMethod = rawMethod.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let method = !candidateMethod.isEmpty && candidateMethod.count <= 20 &&
                candidateMethod.allSatisfy { $0.isASCII && $0.isLetter } ? candidateMethod : "UNKNOWN"

            let responseValue = item["response"]
            if let responseValue, !(responseValue is NSNull), !(responseValue is [String: Any]) {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) has malformed response metadata.")
            }
            let response = responseValue as? [String: Any]
            let statusCode = try OfflineReportImportSupport.statusCode(
                response?["status_code"], source: "Katana JSONL", line: lineNumber
            )

            results.append(KatanaResult(
                host: target.host,
                scheme: target.scheme,
                port: target.port,
                pathShape: target.pathShape,
                method: method,
                statusCode: statusCode
            ))
        }
        return results
    }
}

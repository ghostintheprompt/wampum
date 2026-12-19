import Foundation

/// Strict, offline structural verification for OASIS SARIF 2.1.0 reports.
///
/// This validates the report envelope and result shape Wampum emits. It does not replace a
/// full JSON Schema validator; it fails closed on the fields operators rely on for triage.
public enum SARIFVerifier {
    public static let maxInputBytes = 33_554_432

    public struct Report: Codable, Equatable, Sendable {
        public let valid: Bool
        public let version: String
        public let runCount: Int
        public let resultCount: Int
        public let driverNames: [String]
        public let detail: String
    }

    public static func verify(_ data: Data) throws -> Report {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("SARIF report exceeds 32 MB.")
        }
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let root = object as? [String: Any] else {
            throw WorkbenchError.invalid("SARIF report must be a JSON object.")
        }
        guard let schema = root["$schema"] as? String,
              schema.lowercased().contains("sarif"),
              schema.contains("2.1.0") else {
            throw WorkbenchError.invalid("SARIF report is missing the OASIS SARIF 2.1.0 $schema.")
        }
        guard let version = root["version"] as? String, version == "2.1.0" else {
            throw WorkbenchError.invalid("SARIF report version must be 2.1.0.")
        }
        guard let runs = root["runs"] as? [[String: Any]], !runs.isEmpty else {
            throw WorkbenchError.invalid("SARIF report must contain at least one run.")
        }

        var resultCount = 0
        var drivers: [String] = []
        for (index, run) in runs.enumerated() {
            guard let tool = run["tool"] as? [String: Any],
                  let driver = tool["driver"] as? [String: Any],
                  let name = driver["name"] as? String,
                  !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw WorkbenchError.invalid("SARIF run \(index + 1) is missing tool.driver.name.")
            }
            drivers.append(name)
            guard let results = run["results"] as? [[String: Any]] else {
                throw WorkbenchError.invalid("SARIF run \(index + 1) is missing a results array.")
            }
            for (resultIndex, result) in results.enumerated() {
                guard let ruleID = result["ruleId"] as? String,
                      !ruleID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw WorkbenchError.invalid("SARIF run \(index + 1) result \(resultIndex + 1) is missing ruleId.")
                }
                guard let message = result["message"] as? [String: Any],
                      let text = message["text"] as? String,
                      !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw WorkbenchError.invalid("SARIF run \(index + 1) result \(resultIndex + 1) is missing message.text.")
                }
            }
            resultCount += results.count
        }

        return Report(
            valid: true,
            version: version,
            runCount: runs.count,
            resultCount: resultCount,
            driverNames: drivers,
            detail: "Valid SARIF 2.1.0 envelope with \(runs.count) run(s), \(resultCount) result(s), and \(drivers.joined(separator: ", ")) driver(s)."
        )
    }
}

import Foundation

/// Minimal metadata from a saved gau URL list. Queries and fragments are not retained.
public struct GauResult: Codable, Equatable, Sendable {
    public let host: String
    public let scheme: String
    public let port: Int
    public let pathShape: String

    public var displayTarget: String {
        let target = ScopedReportTarget(host: host, scheme: scheme, port: port, pathShape: pathShape)
        return target.displayTarget
    }
}

/// Parses saved gau URL-list output only; it never queries archive services or targets.
/// Every reported URL host must match the active case scope.
public enum GauImport {
    public static let maxInputBytes = 33_554_432
    public static let maxResults = 5_000

    public static func results(from data: Data, scope: AuthorizedScope) throws -> [GauResult] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("gau URL list exceeds 32 MB; narrow the report before importing.")
        }
        try scope.validate()
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("gau URL list must be UTF-8.")
        }

        var results: [GauResult] = []
        var seenTargets = Set<ScopedReportTarget>()
        var recordCount = 0
        for (index, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            recordCount += 1
            let lineNumber = index + 1
            guard recordCount <= maxResults else {
                throw WorkbenchError.invalid("gau URL list exceeds \(maxResults) records; narrow the report before importing.")
            }
            let target = try OfflineReportImportSupport.scopedTarget(
                line, source: "gau URL", line: lineNumber, scope: scope
            )
            guard seenTargets.insert(target).inserted else { continue }
            results.append(GauResult(
                host: target.host,
                scheme: target.scheme,
                port: target.port,
                pathShape: target.pathShape
            ))
        }
        return results
    }
}

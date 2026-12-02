import Foundation

/// Allowlisted Dalfox finding metadata. PoCs, payloads, evidence, and exchanges are discarded.
public struct DalfoxResult: Codable, Equatable, Sendable {
    public let host: String
    public let scheme: String
    public let port: Int
    public let pathShape: String
    public let findingType: String
    public let cwe: String
    public let reportedSeverity: String
    public let confidence: String
    public let injectType: String

    public var displayTarget: String {
        let target = ScopedReportTarget(host: host, scheme: scheme, port: port, pathShape: pathShape)
        return target.displayTarget
    }
}

/// Parses saved Dalfox JSON/JSONL only; it never invokes a scanner or makes network requests.
/// Every report target and finding URL must match the active case scope.
public enum DalfoxImport {
    public static let maxInputBytes = 33_554_432
    public static let maxResults = 5_000

    public static func results(from data: Data, scope: AuthorizedScope) throws -> [DalfoxResult] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("Dalfox report exceeds 32 MB; narrow the report before importing.")
        }
        try scope.validate()
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("Dalfox report is not UTF-8.")
        }

        var metadata: [String: Any] = [:]
        let findings: [[String: Any]]
        if let document = try? JSONSerialization.jsonObject(with: data),
           let object = document as? [String: Any], object["findings"] != nil {
            guard let rawFindings = object["findings"] as? [Any] else {
                throw WorkbenchError.invalid("Dalfox JSON findings must be an array.")
            }
            guard rawFindings.count <= maxResults else {
                throw WorkbenchError.invalid("Dalfox report exceeds \(maxResults) findings; narrow the report before importing.")
            }
            if let rawMetadata = object["meta"] {
                guard let parsedMetadata = rawMetadata as? [String: Any] else {
                    throw WorkbenchError.invalid("Dalfox JSON metadata must be an object.")
                }
                metadata = parsedMetadata
            }
            findings = try rawFindings.enumerated().map { index, value in
                guard let finding = value as? [String: Any] else {
                    throw WorkbenchError.invalid("Dalfox finding \(index + 1) must be an object.")
                }
                return finding
            }
        } else {
            var parsedFindings: [[String: Any]] = []
            var sawMetadata = false
            for (index, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !line.isEmpty else { continue }
                let lineNumber = index + 1
                guard let lineData = line.data(using: .utf8) else {
                    throw WorkbenchError.invalid("Dalfox JSONL line \(lineNumber) is not valid UTF-8.")
                }
                let value: Any
                do {
                    value = try JSONSerialization.jsonObject(with: lineData)
                } catch {
                    throw WorkbenchError.invalid("Invalid Dalfox JSONL at line \(lineNumber): \(error.localizedDescription)")
                }
                guard let item = value as? [String: Any] else {
                    throw WorkbenchError.invalid("Dalfox JSONL line \(lineNumber) must contain a JSON object.")
                }
                if item.count == 1, let rawMetadata = item["meta"] {
                    guard !sawMetadata, let parsedMetadata = rawMetadata as? [String: Any] else {
                        throw WorkbenchError.invalid("Dalfox JSONL line \(lineNumber) has invalid metadata.")
                    }
                    metadata = parsedMetadata
                    sawMetadata = true
                } else {
                    guard parsedFindings.count < maxResults else {
                        throw WorkbenchError.invalid("Dalfox report exceeds \(maxResults) findings; narrow the report before importing.")
                    }
                    parsedFindings.append(item)
                }
            }
            findings = parsedFindings
        }
        guard findings.count <= maxResults else {
            throw WorkbenchError.invalid("Dalfox report exceeds \(maxResults) findings; narrow the report before importing.")
        }

        let rawTargets = try stringArray(metadata["targets"], field: "targets")
        let rawSummaries = try objectArray(metadata["target_summary"], field: "target_summary")
        guard rawTargets.count <= maxResults, rawSummaries.count <= maxResults else {
            throw WorkbenchError.invalid("Dalfox report exceeds \(maxResults) targets; narrow the report before importing.")
        }

        var targets: [ScopedReportTarget] = []
        var seenTargets = Set<ScopedReportTarget>()
        func addTarget(_ rawTarget: String, line: Int, source: String) throws -> ScopedReportTarget {
            let target = try OfflineReportImportSupport.scopedTarget(
                rawTarget, source: source, line: line, scope: scope
            )
            if seenTargets.insert(target).inserted {
                targets.append(target)
            }
            return target
        }

        if !rawSummaries.isEmpty {
            for (index, summary) in rawSummaries.enumerated() {
                guard let rawTarget = summary["target"] as? String else {
                    throw WorkbenchError.invalid("Dalfox target summary \(index + 1) has no URL.")
                }
                _ = try addTarget(rawTarget, line: index + 1, source: "Dalfox target summary")
            }
            for (index, target) in rawTargets.enumerated() {
                if target.lowercased().hasPrefix("http://") || target.lowercased().hasPrefix("https://") {
                    _ = try addTarget(target, line: index + 1, source: "Dalfox target")
                }
            }
        } else {
            for (index, target) in rawTargets.enumerated() {
                _ = try addTarget(target, line: index + 1, source: "Dalfox target")
            }
        }

        var results: [DalfoxResult] = []
        for (index, finding) in findings.enumerated() {
            let lineNumber = index + 1
            let target: ScopedReportTarget
            if let rawTarget = finding["data"], !(rawTarget is NSNull),
               let targetString = rawTarget as? String, !targetString.isEmpty {
                target = try addTarget(targetString, line: lineNumber, source: "Dalfox finding")
            } else if finding["data"] == nil || finding["data"] is NSNull ||
                        (finding["data"] as? String)?.isEmpty == true {
                guard targets.count == 1, let onlyTarget = targets.first else {
                    throw WorkbenchError.invalid("Dalfox finding \(lineNumber) has no PoC URL to scope-check.")
                }
                target = onlyTarget
            } else {
                throw WorkbenchError.invalid("Dalfox finding \(lineNumber) has an invalid PoC URL.")
            }

            let rawType = finding["type"] as? String ?? "unknown"
            let findingType = ["V", "A", "R", "I"].contains(rawType) ? rawType : "unknown"
            let rawCWE = finding["cwe"] as? String ?? ""
            let cwe = isCWE(rawCWE) ? rawCWE.uppercased() : "unknown"
            let severity = (finding["severity"] as? String ?? "unknown").lowercased()
            let allowedSeverities: Set<String> = ["critical", "high", "medium", "low", "info"]
            let reportedSeverity = allowedSeverities.contains(severity) ? severity : "unknown"
            let confidence = (finding["confidence"] as? String ?? "unknown").lowercased()
            let normalizedConfidence = ["high", "low"].contains(confidence) ? confidence : "unknown"
            let rawInjectType = finding["inject_type"] as? String ?? ""
            let injectType = String(rawInjectType.unicodeScalars.prefix(100).filter {
                $0.value < 128 && (CharacterSet.alphanumerics.contains($0) || "._/-".unicodeScalars.contains($0))
            })

            results.append(DalfoxResult(
                host: target.host,
                scheme: target.scheme,
                port: target.port,
                pathShape: target.pathShape,
                findingType: findingType,
                cwe: cwe,
                reportedSeverity: reportedSeverity,
                confidence: normalizedConfidence,
                injectType: injectType.isEmpty ? "unknown" : injectType
            ))
        }

        guard !targets.isEmpty else {
            throw WorkbenchError.invalid("Dalfox report contains no scope-checkable target URLs.")
        }
        return results
    }

    private static func stringArray(_ value: Any?, field: String) throws -> [String] {
        guard let value else { return [] }
        guard let items = value as? [Any] else {
            throw WorkbenchError.invalid("Dalfox report \(field) must be an array.")
        }
        guard items.count <= maxResults else {
            throw WorkbenchError.invalid("Dalfox report exceeds \(maxResults) targets; narrow the report before importing.")
        }
        return try items.enumerated().map { index, item in
            guard let string = item as? String else {
                throw WorkbenchError.invalid("Dalfox \(field) \(index + 1) must be a string.")
            }
            return string
        }
    }

    private static func objectArray(_ value: Any?, field: String) throws -> [[String: Any]] {
        guard let value else { return [] }
        guard let items = value as? [Any] else {
            throw WorkbenchError.invalid("Dalfox report \(field) must be an array.")
        }
        guard items.count <= maxResults else {
            throw WorkbenchError.invalid("Dalfox report exceeds \(maxResults) targets; narrow the report before importing.")
        }
        return try items.enumerated().map { index, item in
            guard let object = item as? [String: Any] else {
                throw WorkbenchError.invalid("Dalfox \(field) \(index + 1) must be an object.")
            }
            return object
        }
    }

    private static func isCWE(_ value: String) -> Bool {
        let parts = value.split(separator: "-", omittingEmptySubsequences: false)
        return parts.count == 2 && parts[0].lowercased() == "cwe" &&
            (1...5).contains(parts[1].count) &&
            parts[1].unicodeScalars.allSatisfy { $0.value >= 48 && $0.value <= 57 }
    }
}

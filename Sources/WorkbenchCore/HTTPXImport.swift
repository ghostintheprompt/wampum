import Foundation

/// Minimal metadata from ProjectDiscovery httpx JSONL. URL paths, queries, headers, bodies,
/// titles, and other scanner fields are deliberately discarded during import.
public struct HTTPXResult: Codable, Equatable, Sendable {
    public let host: String
    public let scheme: String
    public let port: Int
    public let statusCode: Int?
    public let contentLength: Int?
}

/// Parses saved ProjectDiscovery httpx JSONL output only; it never invokes a scanner or makes
/// network requests. Every reported host must be covered by the active case scope.
public enum HTTPXImport {
    public static let maxInputBytes = 33_554_432
    public static let maxResults = 5_000

    public static func results(from data: Data, scope: AuthorizedScope) throws -> [HTTPXResult] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("httpx output exceeds 32 MB; narrow the report before importing.")
        }
        try scope.validate()
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("httpx output is not UTF-8.")
        }

        var results: [HTTPXResult] = []
        for (index, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let lineNumber = index + 1
            guard results.count < maxResults else {
                throw WorkbenchError.invalid("httpx output exceeds \(maxResults) records; narrow the report before importing.")
            }
            guard let lineData = line.data(using: .utf8) else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) is not valid UTF-8.")
            }

            let value: Any
            do {
                value = try JSONSerialization.jsonObject(with: lineData)
            } catch {
                throw WorkbenchError.invalid("Invalid httpx JSONL at line \(lineNumber): \(error.localizedDescription)")
            }
            guard let item = value as? [String: Any] else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) must contain a JSON object.")
            }

            let rawTarget = ["url", "input", "host"]
                .compactMap { item[$0] as? String }
                .first { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            guard let rawTarget else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has no URL, input, or host.")
            }

            let components = try targetComponents(rawTarget, schemeHint: item["scheme"] as? String, line: lineNumber)
            guard let scheme = components.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let targetHost = components.host, !targetHost.isEmpty else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has no valid HTTP(S) host.")
            }

            var authority = URLComponents()
            authority.scheme = scheme
            authority.host = targetHost
            authority.port = components.port
            guard let authorizationURL = authority.url else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has a malformed host.")
            }
            let authorizedHost = try scope.authorize(authorizationURL).lowercased()

            let reportedPort = try integer(item["port"], field: "port", line: lineNumber)
            let port = components.port ?? reportedPort ?? (scheme == "https" ? 443 : 80)
            guard (1...65_535).contains(port) else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has an invalid port.")
            }

            let statusCode = try integer(item["status_code"], field: "status_code", line: lineNumber)
            if let statusCode, !(100...599).contains(statusCode) {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has an invalid status_code.")
            }
            let contentLength = try integer(item["content_length"], field: "content_length", line: lineNumber)
            if let contentLength, contentLength < 0 {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has a negative content_length.")
            }

            results.append(HTTPXResult(host: authorizedHost, scheme: scheme, port: port,
                                       statusCode: statusCode, contentLength: contentLength))
        }
        return results
    }

    private static func targetComponents(_ rawTarget: String, schemeHint: String?, line: Int) throws -> URLComponents {
        let target = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let components: URLComponents?
        if target.contains("://") {
            components = URLComponents(string: target)
        } else {
            let scheme = schemeHint?.lowercased() ?? "https"
            guard scheme == "http" || scheme == "https" else {
                throw WorkbenchError.invalid("httpx JSONL line \(line) has an unsupported scheme.")
            }
            components = URLComponents(string: "\(scheme)://\(target)")
        }
        guard let components, let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https", components.host != nil else {
            throw WorkbenchError.invalid("httpx JSONL line \(line) has a malformed URL.")
        }
        return components
    }

    private static func integer(_ value: Any?, field: String, line: Int) throws -> Int? {
        guard let value, !(value is NSNull) else { return nil }
        if let integer = value as? Int { return integer }
        if let string = value as? String, let integer = Int(string) { return integer }
        throw WorkbenchError.invalid("httpx JSONL line \(line) has an invalid \(field).")
    }
}

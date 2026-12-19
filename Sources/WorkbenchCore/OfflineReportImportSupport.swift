import Foundation

struct ScopedReportTarget: Hashable, Sendable {
    let host: String
    let scheme: String
    let port: Int
    let pathShape: String

    var displayTarget: String {
        let displayHost = host.contains(":") ? "[\(host)]" : host
        let defaultPort = scheme == "https" ? 443 : 80
        let portSuffix = port == defaultPort ? "" : ":\(port)"
        return "\(scheme)://\(displayHost)\(portSuffix)\(pathShape)"
    }
}

enum OfflineReportImportSupport {
    static func scopedTarget(
        _ rawTarget: String,
        source: String,
        line: Int,
        scope: AuthorizedScope,
        now: Date = Date()
    ) throws -> ScopedReportTarget {
        let target = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty, !target.contains(where: \.isWhitespace),
              let components = URLComponents(string: target),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let rawHost = components.host, !rawHost.isEmpty else {
            throw WorkbenchError.invalid("\(source) line \(line) must contain a valid HTTP(S) URL.")
        }

        let port = components.port ?? (scheme == "https" ? 443 : 80)
        guard (1...65_535).contains(port) else {
            throw WorkbenchError.invalid("\(source) line \(line) has an invalid port.")
        }

        let canonicalPath = try canonicalizePathForScope(components.percentEncodedPath, source: source, line: line)
        var authority = URLComponents()
        authority.scheme = scheme
        authority.host = rawHost
        authority.port = components.port
        guard let authorizationURL = authority.url else {
            throw WorkbenchError.invalid("\(source) line \(line) has a malformed host.")
        }
        let host = try scope.authorize(authorizationURL, explicitPort: port, explicitPath: canonicalPath, now: now).lowercased()
        let pathShape = try sanitizedPathShape(components.percentEncodedPath, source: source, line: line)
        return ScopedReportTarget(host: host, scheme: scheme, port: port, pathShape: pathShape)
    }

    private static func canonicalizePathForScope(_ encodedPath: String, source: String, line: Int) throws -> String {
        if encodedPath.isEmpty { return "/" }
        let lowered = encodedPath.lowercased()
        if lowered.contains("%2f") || lowered.contains("%5c") || lowered.contains("%00") {
            throw WorkbenchError.invalid("\(source) line \(line) contains ambiguous encoded path separators.")
        }
        guard let decoded = encodedPath.removingPercentEncoding else {
            throw WorkbenchError.invalid("\(source) line \(line) has an invalid encoded path.")
        }
        var stack: [String] = []
        for seg in decoded.split(separator: "/", omittingEmptySubsequences: true) {
            if seg == "." { continue }
            if seg == ".." { _ = stack.popLast(); continue }
            stack.append(String(seg))
        }
        return "/" + stack.joined(separator: "/")
    }

    static func statusCode(_ value: Any?, source: String, line: Int) throws -> Int? {
        guard let value, !(value is NSNull) else { return nil }
        let status: Int
        if let string = value as? String, let parsed = Int(string) {
            status = parsed
        } else if let number = value as? NSNumber {
            let type = String(cString: number.objCType)
            guard type != "f", type != "d", let parsed = Int(number.stringValue) else {
                throw WorkbenchError.invalid("\(source) line \(line) has an invalid status code.")
            }
            status = parsed
        } else {
            throw WorkbenchError.invalid("\(source) line \(line) has an invalid status code.")
        }
        guard (100...599).contains(status) else {
            throw WorkbenchError.invalid("\(source) line \(line) has an invalid status code.")
        }
        return status
    }

    static func sanitizedPathShape(_ encodedPath: String, source: String, line: Int) throws -> String {
        guard encodedPath.utf8.count <= 4_096 else { return "/{redacted}" }
        let sensitiveLabels: Set<String> = [
            "auth", "authorization", "code", "credential", "credentials", "jwt",
            "key", "password", "secret", "session", "signature", "token"
        ]
        let rawSegments = encodedPath.split(separator: "/", omittingEmptySubsequences: false)
        var segments: [String] = []
        var redactNext = false

        for rawSegment in rawSegments {
            guard let segment = String(rawSegment).removingPercentEncoding else {
                throw WorkbenchError.invalid("\(source) line \(line) has an invalid encoded path.")
            }
            guard !segment.isEmpty else {
                segments.append("")
                continue
            }

            let normalizedLabel = segment.lowercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
            let isUUID = segment.count == 36 &&
                segment.split(separator: "-").count == 5 &&
                segment.replacingOccurrences(of: "-", with: "").allSatisfy(\.isHexDigit)
            let safeCharacters = segment.unicodeScalars.allSatisfy { scalar in
                scalar.value < 128 &&
                    (CharacterSet.alphanumerics.contains(scalar) || "-._~".unicodeScalars.contains(scalar))
            }
            let isLongToken = segment.count >= 32 && segment.allSatisfy {
                $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_")
            }
            let mustRedact = redactNext || segment == "." || segment == ".." ||
                segment.allSatisfy(\.isNumber) || isUUID || isLongToken || segment.count > 80 ||
                segment.contains(where: { $0 == "@" || $0 == "\\" || $0 == "/" || $0 == "?" || $0 == "#" }) ||
                !safeCharacters
            if mustRedact {
                segments.append("{redacted}")
                redactNext = false
            } else {
                segments.append(segment)
                redactNext = sensitiveLabels.contains(normalizedLabel)
            }
        }

        let path = segments.joined(separator: "/")
        return path.isEmpty ? "/" : path
    }
}

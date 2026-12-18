import Foundation

/// Deterministic, context-aware mutation planning for `RequestReplayer` templates.
///
/// The mutator is pure and offline. It never sends a request, never creates evidence, and never
/// promotes a finding. Every generated URL is re-checked against `AuthorizedScope`; mutations
/// that would leave the scope (for example through an excluded path) are dropped.
///
/// Header values are intentionally not accepted. The planner works from header *names* only, so
/// an `Authorization`, `Cookie`, or API-key value cannot be copied into a mutation. JSON values
/// under sensitive keys are replaced with `{redacted}` before any body mutation is generated.
public enum PayloadMutator {
    public enum MutationKind: String, Codable, CaseIterable, Sendable {
        case urlEncoding
        case doubleURLEncoding
        case unicodeNormalization
        case headerCasing
        case hopByHopHeaders
        case jsonTypeConfusion
        case pathTraversal
    }

    public struct Template: Codable, Equatable, Sendable {
        public let method: String
        public let urlTemplate: String
        public let headerNames: [String]
        public let jsonBody: String?

        public init(
            method: String = "GET",
            urlTemplate: String,
            headerNames: [String] = [],
            jsonBody: String? = nil
        ) {
            self.method = method
            self.urlTemplate = urlTemplate
            self.headerNames = headerNames
            self.jsonBody = jsonBody
        }
    }

    public struct Mutation: Codable, Equatable, Sendable {
        public let id: String
        public let kind: MutationKind
        public let description: String
        public let method: String
        public let urlTemplate: String
        public let headerNames: [String]
        public let addedHeaders: [String: String]
        public let jsonBody: String?
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
    }

    public struct Plan: Codable, Equatable, Sendable {
        public let mutations: [Mutation]
        public let skippedOutOfScope: Int
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool
        public let secretValuesIncluded: Bool
    }

    public static let maxMutationsPerPlan = 64
    public static let maxHeaderNames = 32
    public static let maxJSONBodyBytes = 65_536
    public static let maxJSONMutations = 24
    public static let maxPathTraversalMutations = 8

    private static let allowedMethods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    private struct URLParts {
        let scheme: String
        let host: String
        let port: Int?
        let path: String
        let query: String?
    }

    private struct Candidate {
        let kind: MutationKind
        let description: String
        let urlTemplate: String
        let headerNames: [String]
        let addedHeaders: [String: String]
        let jsonBody: String?
    }

    // MARK: - Planning

    public static func plan(
        template: Template,
        scope: AuthorizedScope,
        maxMutations: Int = 32
    ) throws -> Plan {
        try scope.validate()
        let cap = max(0, min(maxMutations, maxMutationsPerPlan))
        let method = template.method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard allowedMethods.contains(method) else {
            throw WorkbenchError.invalid("Unsupported HTTP method: \(template.method)")
        }

        let rawURL = template.urlTemplate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawURL.isEmpty else {
            throw WorkbenchError.invalid("A probe URL template is required.")
        }
        guard let parts = parseURL(rawURL) else {
            throw WorkbenchError.invalid("Probe URL must be an HTTP(S) URL without embedded credentials.")
        }
        let concrete = concreteURL(rawURL)
        guard let baseURL = URL(string: concrete) else {
            throw WorkbenchError.invalid("Probe URL could not be parsed.")
        }
        _ = try scope.authorize(baseURL, explicitPort: baseURL.port, explicitPath: baseURL.path)

        let sanitizedURL = redactURLSecrets(rawURL)
        let sanitizedBody = try template.jsonBody.map(sanitizeJSONBody)
        let headerNames = try normalizeHeaderNames(template.headerNames)

        var candidates: [Candidate] = []

        // URL and double-URL encoding.
        if let encoded = encodeURL(sanitizedURL, double: false), encoded != sanitizedURL {
            candidates.append(Candidate(
                kind: .urlEncoding,
                description: "Percent-encode one character per path segment and query value.",
                urlTemplate: encoded,
                headerNames: headerNames,
                addedHeaders: [:],
                jsonBody: sanitizedBody
            ))
        }
        if let encoded = encodeURL(sanitizedURL, double: true), encoded != sanitizedURL {
            candidates.append(Candidate(
                kind: .doubleURLEncoding,
                description: "Double-percent-encode one character per path segment and query value.",
                urlTemplate: encoded,
                headerNames: headerNames,
                addedHeaders: [:],
                jsonBody: sanitizedBody
            ))
        }

        // Unicode normalization variants.
        for form in unicodeForms {
            let normalizedURL = form.apply(sanitizedURL)
            let normalizedBody = sanitizedBody.map(form.apply)
            let urlChanged = differsByScalars(normalizedURL, sanitizedURL)
            let bodyChanged = normalizedBody.map { differsByScalars($0, sanitizedBody ?? "") } ?? false
            guard urlChanged || bodyChanged else { continue }
            candidates.append(Candidate(
                kind: .unicodeNormalization,
                description: "Apply Unicode \(form.name) normalization.",
                urlTemplate: normalizedURL,
                headerNames: headerNames,
                addedHeaders: [:],
                jsonBody: normalizedBody
            ))
        }

        // Header casing variants, names only.
        if !headerNames.isEmpty {
            for variant in headerCasingVariants(headerNames) where variant != headerNames {
                candidates.append(Candidate(
                    kind: .headerCasing,
                    description: "Vary HTTP header-name casing without copying header values.",
                    urlTemplate: sanitizedURL,
                    headerNames: variant,
                    addedHeaders: [:],
                    jsonBody: sanitizedBody
                ))
            }
        }

        // Hop-by-hop header variations. Values are static and contain no operator data.
        for added in hopByHopHeaderSets {
            candidates.append(Candidate(
                kind: .hopByHopHeaders,
                description: "Add static hop-by-hop header names and values.",
                urlTemplate: sanitizedURL,
                headerNames: headerNames,
                addedHeaders: added,
                jsonBody: sanitizedBody
            ))
        }

        // JSON type-confusion payloads, only when a JSON object/array was supplied.
        if let body = sanitizedBody {
            candidates.append(contentsOf: jsonTypeConfusionCandidates(
                body: body,
                urlTemplate: sanitizedURL,
                headerNames: headerNames
            ))
        }

        // Path traversal normalization variants, only for multi-segment paths.
        let sanitizedParts = parseURL(sanitizedURL) ?? parts
        candidates.append(contentsOf: pathTraversalCandidates(
            url: sanitizedURL,
            parts: sanitizedParts,
            method: method,
            headerNames: headerNames,
            jsonBody: sanitizedBody
        ))

        var seen = Set<String>()
        var kept: [Candidate] = []
        var skippedOutOfScope = 0
        for candidate in candidates {
            let key = candidateKey(candidate)
            guard seen.insert(key).inserted else { continue }
            guard isInScope(candidate.urlTemplate, scope: scope) else {
                skippedOutOfScope += 1
                continue
            }
            if kept.count >= cap { break }
            kept.append(candidate)
        }

        let mutations = kept.enumerated().map { index, candidate in
            Mutation(
                id: String(format: "mut-%03d", index + 1),
                kind: candidate.kind,
                description: candidate.description,
                method: method,
                urlTemplate: candidate.urlTemplate,
                headerNames: candidate.headerNames,
                addedHeaders: candidate.addedHeaders,
                jsonBody: candidate.jsonBody,
                autoExecute: false,
                requiresOperatorApproval: true
            )
        }

        let detail: String
        if mutations.isEmpty {
            detail = "No scope-preserving mutations were generated. No request was sent."
        } else {
            detail = "Generated \(mutations.count) deterministic mutation(s); \(skippedOutOfScope) candidate(s) were dropped because they left the authorized scope. No request was sent, no evidence was created, and no finding was promoted."
        }

        return Plan(
            mutations: mutations,
            skippedOutOfScope: skippedOutOfScope,
            detail: detail,
            autoExecute: false,
            requiresOperatorApproval: true,
            createsEvidence: false,
            promotesFindings: false,
            secretValuesIncluded: false
        )
    }

    // MARK: - URL helpers

    private static func concreteURL(_ template: String) -> String {
        template
            .replacingOccurrences(of: "{id}", with: "1")
            .replacingOccurrences(of: "{redacted}", with: "1")
    }

    private static func parseURL(_ raw: String) -> URLParts? {
        guard let components = URLComponents(string: raw),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil else {
            return nil
        }
        let path = restorePlaceholders(components.percentEncodedPath)
        return URLParts(
            scheme: scheme,
            host: host,
            port: components.port,
            path: path.isEmpty ? "/" : path,
            query: components.query
        )
    }

    private static func differsByScalars(_ lhs: String, _ rhs: String) -> Bool {
        !lhs.unicodeScalars.elementsEqual(rhs.unicodeScalars)
    }

    private static func restorePlaceholders(_ value: String) -> String {
        value
            .replacingOccurrences(of: "%7B", with: "{", options: .caseInsensitive)
            .replacingOccurrences(of: "%7D", with: "}", options: .caseInsensitive)
    }

    private static func urlString(parts: URLParts, path: String, query: String?) -> String {
        let displayHost = parts.host.contains(":") && !parts.host.hasPrefix("[") ? "[\(parts.host)]" : parts.host
        let port = parts.port.map { ":\($0)" } ?? ""
        let suffix = query.map { "?\($0)" } ?? ""
        return "\(parts.scheme)://\(displayHost)\(port)\(path)\(suffix)"
    }

    private static func encodeURL(_ raw: String, double: Bool) -> String? {
        guard let parts = parseURL(raw) else { return nil }
        let path = encodePath(parts.path, double: double)
        let query = parts.query.map { encodeQuery($0, double: double) }
        return urlString(parts: parts, path: path, query: query)
    }

    private static func encodePath(_ path: String, double: Bool) -> String {
        let segments = path.split(separator: "/", omittingEmptySubsequences: false)
        let encoded = segments.map { segment -> String in
            let value = String(segment)
            guard !value.isEmpty, !value.hasPrefix("{") else { return value }
            return encodeFirstCharacter(value, double: double)
        }
        return encoded.joined(separator: "/")
    }

    private static func encodeQuery(_ query: String, double: Bool) -> String {
        query.split(separator: "&", omittingEmptySubsequences: false).map { item -> String in
            let value = String(item)
            guard let equals = value.firstIndex(of: "=") else { return value }
            let name = String(value[..<equals])
            let rawValue = String(value[value.index(after: equals)...])
            guard !rawValue.isEmpty, !rawValue.hasPrefix("{") else { return value }
            return "\(name)=\(encodeFirstCharacter(rawValue, double: double))"
        }.joined(separator: "&")
    }

    private static func encodeFirstCharacter(_ value: String, double: Bool) -> String {
        guard let first = value.unicodeScalars.first else { return value }
        let encoded = String(first).utf8.map { String(format: "%%%02X", $0) }.joined()
        let suffix = String(value.dropFirst())
        let once = encoded + suffix
        return double ? once.replacingOccurrences(of: "%", with: "%25") : once
    }

    // MARK: - Unicode

    private struct UnicodeForm {
        let name: String
        let apply: (String) -> String
    }

    private static let unicodeForms: [UnicodeForm] = [
        UnicodeForm(name: "NFC", apply: { $0.precomposedStringWithCanonicalMapping }),
        UnicodeForm(name: "NFD", apply: { $0.decomposedStringWithCanonicalMapping }),
        UnicodeForm(name: "NFKC", apply: { $0.precomposedStringWithCompatibilityMapping }),
        UnicodeForm(name: "NFKD", apply: { $0.decomposedStringWithCompatibilityMapping })
    ]

    // MARK: - Headers

    private static func normalizeHeaderNames(_ names: [String]) throws -> [String] {
        guard names.count <= maxHeaderNames else {
            throw WorkbenchError.invalid("At most \(maxHeaderNames) header names can be mutated.")
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "!#$%&'*+-.^_`|~"))
        var seen = Set<String>()
        var result: [String] = []
        for raw in names {
            let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, name.utf8.count <= 128 else {
                throw WorkbenchError.invalid("Header names must be non-empty and at most 128 UTF-8 bytes.")
            }
            guard name.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else {
                throw WorkbenchError.invalid("Header name contains invalid characters: \(name)")
            }
            guard seen.insert(name.lowercased()).inserted else { continue }
            result.append(name)
        }
        return result.sorted { $0.lowercased() < $1.lowercased() }
    }

    private static func headerCasingVariants(_ names: [String]) -> [[String]] {
        let lower = names.map { $0.lowercased() }
        let upper = names.map { $0.uppercased() }
        let title = names.map { name in
            name.split(separator: "-", omittingEmptySubsequences: false).map { part -> String in
                guard let first = part.first else { return "" }
                return String(first).uppercased() + part.dropFirst().lowercased()
            }.joined(separator: "-")
        }
        return [lower, upper, title]
    }

    private static let hopByHopHeaderSets: [[String: String]] = [
        ["Connection": "close"],
        ["Connection": "keep-alive", "Proxy-Connection": "keep-alive"],
        ["TE": "trailers", "Connection": "TE"],
        ["Transfer-Encoding": "chunked"],
        ["Upgrade": "websocket", "Connection": "Upgrade"],
        ["Trailer": "X-Wampum-Test"]
    ]

    // MARK: - JSON

    private static func sanitizeJSONBody(_ raw: String) throws -> String {
        guard raw.utf8.count <= maxJSONBodyBytes else {
            throw WorkbenchError.invalid("JSON body exceeds the \(maxJSONBodyBytes)-byte mutation limit.")
        }
        guard let data = raw.data(using: .utf8),
              let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]),
              value is [String: Any] || value is [Any] else {
            throw WorkbenchError.invalid("json_body must be a JSON object or array.")
        }
        let sanitized = sanitizeJSONValue(value)
        let encoded = try JSONSerialization.data(withJSONObject: sanitized, options: [.sortedKeys])
        return String(decoding: encoded, as: UTF8.self)
    }

    private static func sanitizeJSONValue(_ value: Any) -> Any {
        if let dictionary = value as? [String: Any] {
            var result: [String: Any] = [:]
            for key in dictionary.keys.sorted() {
                if isSensitiveJSONKey(key) {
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

    private static func isSensitiveJSONKey(_ key: String) -> Bool {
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

    private static func jsonTypeConfusionCandidates(
        body: String,
        urlTemplate: String,
        headerNames: [String]
    ) -> [Candidate] {
        guard let data = body.data(using: .utf8),
              let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else {
            return []
        }
        let replacements: [(String, Any)] = [
            ("null", NSNull()),
            ("array", [Any]()),
            ("object", [String: Any]()),
            ("boolean", true),
            ("number", 0),
            ("string", "1")
        ]
        var candidates: [Candidate] = []
        if let dictionary = value as? [String: Any] {
            for key in dictionary.keys.sorted() {
                for (label, replacement) in replacements {
                    var mutated = dictionary
                    mutated[key] = replacement
                    guard let encoded = try? JSONSerialization.data(withJSONObject: mutated, options: [.sortedKeys]) else { continue }
                    candidates.append(Candidate(
                        kind: .jsonTypeConfusion,
                        description: "JSON type confusion: replace \(key) with \(label).",
                        urlTemplate: urlTemplate,
                        headerNames: headerNames,
                        addedHeaders: [:],
                        jsonBody: String(decoding: encoded, as: UTF8.self)
                    ))
                    if candidates.count >= maxJSONMutations { return candidates }
                }
            }
        } else if let array = value as? [Any], !array.isEmpty {
            for (label, replacement) in replacements {
                var mutated = array
                mutated[0] = replacement
                guard let encoded = try? JSONSerialization.data(withJSONObject: mutated, options: [.sortedKeys]) else { continue }
                candidates.append(Candidate(
                    kind: .jsonTypeConfusion,
                    description: "JSON type confusion: replace first array element with \(label).",
                    urlTemplate: urlTemplate,
                    headerNames: headerNames,
                    addedHeaders: [:],
                    jsonBody: String(decoding: encoded, as: UTF8.self)
                ))
            }
        }
        return candidates
    }

    // MARK: - Path traversal

    private static func pathTraversalCandidates(
        url: String,
        parts: URLParts,
        method: String,
        headerNames: [String],
        jsonBody: String?
    ) -> [Candidate] {
        let segments = parts.path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard segments.count >= 2 else { return [] }
        let prefix = segments.dropLast().joined(separator: "/")
        let last = segments.last ?? ""
        let variants = ["..", "%2e%2e", "%252e%252e", "..%2f", "%2e%2e%2f", "....//", "..%5c", "%2e%2e%5c"]
        var candidates: [Candidate] = []
        for variant in variants.prefix(maxPathTraversalMutations) {
            let joiner = variant.hasSuffix("/") ? "" : "/"
            let path = "/" + prefix + "/" + variant + joiner + last
            let mutated = urlString(parts: parts, path: path, query: parts.query)
            guard mutated != url else { continue }
            candidates.append(Candidate(
                kind: .pathTraversal,
                description: "Path-traversal normalization variant using \(variant).",
                urlTemplate: mutated,
                headerNames: headerNames,
                addedHeaders: [:],
                jsonBody: jsonBody
            ))
        }
        return candidates
    }

    // MARK: - Scope and deduplication

    private static func candidateKey(_ candidate: Candidate) -> String {
        let headers = candidate.addedHeaders.keys.sorted().map { "\($0)=\(candidate.addedHeaders[$0] ?? "")" }.joined(separator: "&")
        return [
            candidate.kind.rawValue,
            candidate.urlTemplate,
            candidate.headerNames.joined(separator: ","),
            headers,
            candidate.jsonBody ?? ""
        ].joined(separator: "\u{1}")
    }

    private static func isInScope(_ template: String, scope: AuthorizedScope) -> Bool {
        let concrete = concreteURL(template)
        guard let url = URL(string: concrete),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              url.host != nil, url.user == nil, url.password == nil else {
            return false
        }
        return (try? scope.authorize(url, explicitPort: url.port, explicitPath: url.path)) != nil
    }

    // MARK: - Secret redaction

    private static let secretQueryPattern = #"(?i)([?&](?:token|access_token|refresh_token|csrf[_-]?token|xsrf[_-]?token|authenticity_token|nonce|api[_-]?key|apikey|secret|password|passwd|pwd|session|sessionid|jwt|authorization|cookie)=)[^&#]*"#

    private static func redactURLSecrets(_ raw: String) -> String {
        raw.replacingOccurrences(
            of: secretQueryPattern,
            with: "$1{redacted}",
            options: [.regularExpression, .caseInsensitive]
        )
    }
}

import Foundation

/// Deterministic, offline comparison of a baseline HTTP response and a mutated one.
///
/// The analyzer is deliberately pure: it makes no network calls, writes nothing, and never
/// creates or promotes `ResearchEvidence.Ledger` entries. It only derives structural metrics
/// and a confidence tier so an operator can decide whether a probe result deserves review.
///
/// The primary use is a matched access-control test:
/// - baseline: the identity that is supposed to have access,
/// - mutated: the identity or request that should be denied or otherwise constrained.
///
/// It also works for reflection and blind-timing probes by accepting operator-supplied canary
/// tokens and elapsed times. Raw bodies are inspected in memory but are never returned in the
/// verdict.
public enum ProbeResponseAnalyzer {
    public enum ConfidenceTier: String, Codable, CaseIterable, Sendable {
        case confirmedSignal
        case ambiguous
        case noise
    }

    /// One response under analysis. `body` is optional so a `BolaCell` (which only carries a
    /// hash and byte count) can still be analyzed structurally. When a body is supplied, the
    /// analyzer normalizes dynamic tokens before comparing it.
    public struct Observation: Codable, Equatable, Sendable {
        public let label: String
        public let authorized: Bool
        public let status: Int
        public let headers: [String: String]
        public let body: Data?
        public let bodyBytes: Int
        public let bodySHA256: String
        public let elapsedMilliseconds: Double?

        public init(
            label: String,
            authorized: Bool,
            status: Int,
            headers: [String: String] = [:],
            body: Data? = nil,
            bodyBytes: Int? = nil,
            bodySHA256: String? = nil,
            elapsedMilliseconds: Double? = nil
        ) {
            self.label = label
            self.authorized = authorized
            self.status = status
            self.headers = headers
            self.body = body
            self.bodyBytes = max(0, bodyBytes ?? body?.count ?? 0)
            self.bodySHA256 = bodySHA256 ?? body.map { ToolReceipt.hash($0) } ?? ""
            self.elapsedMilliseconds = elapsedMilliseconds
        }

        /// Adapts a `RequestReplayer` result, which carries the full body and headers.
        public init(_ result: ReplayResult, elapsedMilliseconds: Double? = nil) {
            self.init(
                label: result.identity,
                authorized: result.authorized,
                status: result.status,
                headers: result.headers,
                body: result.body,
                bodyBytes: result.body.count,
                bodySHA256: result.bodySHA256,
                elapsedMilliseconds: elapsedMilliseconds
            )
        }

        /// Adapts a `BolaSweep` cell. Headers, body, and elapsed time are optional because the
        /// core sweep intentionally retains only status, hash, and byte count.
        public init(
            _ cell: BolaCell,
            headers: [String: String] = [:],
            body: Data? = nil,
            elapsedMilliseconds: Double? = nil
        ) {
            self.init(
                label: cell.identity,
                authorized: cell.authorized,
                status: cell.status,
                headers: headers,
                body: body,
                bodyBytes: cell.bodyBytes,
                bodySHA256: cell.bodySHA256,
                elapsedMilliseconds: elapsedMilliseconds
            )
        }
    }

    public struct HeaderDiff: Codable, Equatable, Sendable {
        public enum Change: String, Codable, CaseIterable, Sendable {
            case added
            case removed
            case changed
        }

        public let name: String
        public let baseline: String?
        public let mutated: String?
        public let change: Change

        public init(name: String, baseline: String?, mutated: String?, change: Change) {
            self.name = name
            self.baseline = baseline
            self.mutated = mutated
            self.change = change
        }
    }

    public struct Metrics: Codable, Equatable, Sendable {
        public let baselineStatus: Int
        public let mutatedStatus: Int
        public let statusDelta: Int
        public let baselineBodyBytes: Int
        public let mutatedBodyBytes: Int
        public let baselineNormalizedBodyBytes: Int
        public let mutatedNormalizedBodyBytes: Int
        public let bodyLengthRatio: Double
        public let headerDiffs: [HeaderDiff]
        public let reflectedCanaries: [String]
        public let canaryHeaderNames: [String]
        public let canaryBodyReflected: Bool
        public let responseTimeDeltaMilliseconds: Double?
        public let responseTimeRatio: Double?
        public let rawBodyEqual: Bool
        public let normalizedBodyEqual: Bool
        public let structuralSimilarity: Double

        public var headerDiffCount: Int { headerDiffs.count }
        public var statusChanged: Bool { statusDelta != 0 }
        public var hasTimingData: Bool { responseTimeDeltaMilliseconds != nil }

        public init(
            baselineStatus: Int,
            mutatedStatus: Int,
            statusDelta: Int,
            baselineBodyBytes: Int,
            mutatedBodyBytes: Int,
            baselineNormalizedBodyBytes: Int,
            mutatedNormalizedBodyBytes: Int,
            bodyLengthRatio: Double,
            headerDiffs: [HeaderDiff],
            reflectedCanaries: [String],
            canaryHeaderNames: [String],
            canaryBodyReflected: Bool,
            responseTimeDeltaMilliseconds: Double?,
            responseTimeRatio: Double?,
            rawBodyEqual: Bool,
            normalizedBodyEqual: Bool,
            structuralSimilarity: Double
        ) {
            self.baselineStatus = baselineStatus
            self.mutatedStatus = mutatedStatus
            self.statusDelta = statusDelta
            self.baselineBodyBytes = baselineBodyBytes
            self.mutatedBodyBytes = mutatedBodyBytes
            self.baselineNormalizedBodyBytes = baselineNormalizedBodyBytes
            self.mutatedNormalizedBodyBytes = mutatedNormalizedBodyBytes
            self.bodyLengthRatio = bodyLengthRatio
            self.headerDiffs = headerDiffs
            self.reflectedCanaries = reflectedCanaries
            self.canaryHeaderNames = canaryHeaderNames
            self.canaryBodyReflected = canaryBodyReflected
            self.responseTimeDeltaMilliseconds = responseTimeDeltaMilliseconds
            self.responseTimeRatio = responseTimeRatio
            self.rawBodyEqual = rawBodyEqual
            self.normalizedBodyEqual = normalizedBodyEqual
            self.structuralSimilarity = structuralSimilarity
        }
    }

    public struct Verdict: Codable, Equatable, Sendable {
        public let tier: ConfidenceTier
        public let metrics: Metrics
        public let reasons: [String]
        public let detail: String

        public var isConfirmedSignal: Bool { tier == .confirmedSignal }

        public init(tier: ConfidenceTier, metrics: Metrics, reasons: [String]) {
            self.tier = tier
            self.metrics = metrics
            self.reasons = reasons
            self.detail = reasons.isEmpty ? "No material difference." : reasons.joined(separator: "; ")
        }
    }

    // MARK: - Public entry points

    public static func analyze(
        baseline: Observation,
        mutated: Observation,
        canaryTokens: [String] = []
    ) throws -> Verdict {
        try validate(baseline, role: "Baseline")
        try validate(mutated, role: "Mutated")
        let canaries = try normalizedCanaries(canaryTokens)

        let baselineNormalized = normalizedBody(baseline)
        let mutatedNormalized = normalizedBody(mutated)
        let baselineNormalizedBytes = baselineNormalized?.count ?? baseline.bodyBytes
        let mutatedNormalizedBytes = mutatedNormalized?.count ?? mutated.bodyBytes
        let bodyLengthRatio = lengthRatio(baseline: baselineNormalizedBytes, mutated: mutatedNormalizedBytes)

        let headerDiffs = diffHeaders(baseline.headers, mutated.headers)
        let rawBodyEqual = !baseline.bodySHA256.isEmpty && baseline.bodySHA256 == mutated.bodySHA256
        let normalizedBodyEqual = bodiesEqual(
            baselineNormalized: baselineNormalized,
            mutatedNormalized: mutatedNormalized,
            baseline: baseline,
            mutated: mutated
        )

        let reflection = findReflections(canaries: canaries, baseline: baseline, mutated: mutated)
        let timing = timingMetrics(baseline: baseline, mutated: mutated)
        let structuralSimilarity = similarity(
            baselineStatus: baseline.status,
            mutatedStatus: mutated.status,
            bodyLengthRatio: bodyLengthRatio,
            normalizedBodyEqual: normalizedBodyEqual,
            headerDiffCount: headerDiffs.count
        )

        let metrics = Metrics(
            baselineStatus: baseline.status,
            mutatedStatus: mutated.status,
            statusDelta: mutated.status - baseline.status,
            baselineBodyBytes: baseline.bodyBytes,
            mutatedBodyBytes: mutated.bodyBytes,
            baselineNormalizedBodyBytes: baselineNormalizedBytes,
            mutatedNormalizedBodyBytes: mutatedNormalizedBytes,
            bodyLengthRatio: bodyLengthRatio,
            headerDiffs: headerDiffs,
            reflectedCanaries: reflection.reflected,
            canaryHeaderNames: reflection.headerNames,
            canaryBodyReflected: reflection.bodyReflected,
            responseTimeDeltaMilliseconds: timing.delta,
            responseTimeRatio: timing.ratio,
            rawBodyEqual: rawBodyEqual,
            normalizedBodyEqual: normalizedBodyEqual,
            structuralSimilarity: structuralSimilarity
        )

        let baselineSuccess = isSuccess(baseline.status)
        let mutatedSuccess = isSuccess(mutated.status)
        let mutatedDenied = isDenial(mutated.status)
        let differentialAccessControl = baseline.authorized && !mutated.authorized
        let timingStrong = timing.delta.map { $0 >= 1_000 } == true && timing.ratio.map { $0 >= 2.0 } == true
        let timingWeak = timing.delta.map { $0 >= 400 } == true && timing.ratio.map { $0 >= 1.5 } == true

        var reasons: [String] = []
        if differentialAccessControl {
            reasons.append("mutated identity is unauthorized relative to the baseline")
        }
        if metrics.statusChanged {
            reasons.append("status delta \(metrics.statusDelta)")
        }
        if !headerDiffs.isEmpty {
            reasons.append("\(headerDiffs.count) material header difference(s)")
        }
        if !reflection.reflected.isEmpty {
            reasons.append("canary reflected in mutated response: \(reflection.reflected.joined(separator: ", "))")
        }
        if timingStrong {
            let delta = timing.delta ?? 0
            let ratio = timing.ratio ?? 0
            reasons.append(String(format: "mutated response was %.0f ms slower (%.2fx)", delta, ratio))
        }
        if normalizedBodyEqual && !rawBodyEqual {
            reasons.append("body differences normalize to dynamic tokens (CSRF, timestamp, UUID, or nonce)")
        }

        // A denial is the correct outcome for a differential access-control probe.
        if baselineSuccess && mutatedDenied {
            reasons.append("mutated identity was denied with HTTP \(mutated.status)")
            return Verdict(tier: .noise, metrics: metrics, reasons: reasons)
        }

        // A reflected canary is direct, non-timing evidence that input reached the response.
        if !reflection.reflected.isEmpty {
            return Verdict(tier: .confirmedSignal, metrics: metrics, reasons: reasons)
        }

        // Blind timing: a stable status/body with a large, repeatable-looking delay.
        if timingStrong && metrics.statusDelta == 0 && structuralSimilarity >= 0.80 {
            return Verdict(tier: .confirmedSignal, metrics: metrics, reasons: reasons)
        }

        // Differential access control: an unauthorized identity received a success response.
        if differentialAccessControl && baselineSuccess && mutatedSuccess {
            if mutated.bodyBytes == 0 {
                reasons.append("unauthorized identity received an empty success response")
                return Verdict(tier: .ambiguous, metrics: metrics, reasons: reasons)
            }
            if normalizedBodyEqual || structuralSimilarity >= 0.80 {
                reasons.append("unauthorized identity received a structurally similar success response")
                return Verdict(tier: .confirmedSignal, metrics: metrics, reasons: reasons)
            }
            reasons.append("unauthorized identity was not denied, but the response differs structurally")
            return Verdict(tier: .ambiguous, metrics: metrics, reasons: reasons)
        }

        if timingWeak {
            reasons.append("timing difference is suggestive but below the confirmed threshold")
            return Verdict(tier: .ambiguous, metrics: metrics, reasons: reasons)
        }

        // Same identity (or a non-differential pair) with only volatile differences.
        if metrics.statusDelta == 0 && headerDiffs.isEmpty && normalizedBodyEqual {
            reasons.append("no material structural difference after dynamic-token normalization")
            return Verdict(tier: .noise, metrics: metrics, reasons: reasons)
        }

        if metrics.statusDelta == 0 && rawBodyEqual && headerDiffs.isEmpty {
            reasons.append("responses are byte-identical")
            return Verdict(tier: .noise, metrics: metrics, reasons: reasons)
        }

        reasons.append("mixed structural evidence requires operator review")
        return Verdict(tier: .ambiguous, metrics: metrics, reasons: reasons)
    }

    public static func analyze(
        baseline: ReplayResult,
        mutated: ReplayResult,
        canaryTokens: [String] = [],
        baselineElapsedMilliseconds: Double? = nil,
        mutatedElapsedMilliseconds: Double? = nil
    ) throws -> Verdict {
        try analyze(
            baseline: Observation(baseline, elapsedMilliseconds: baselineElapsedMilliseconds),
            mutated: Observation(mutated, elapsedMilliseconds: mutatedElapsedMilliseconds),
            canaryTokens: canaryTokens
        )
    }

    public static func analyze(
        baseline: BolaCell,
        mutated: BolaCell,
        baselineHeaders: [String: String] = [:],
        mutatedHeaders: [String: String] = [:],
        baselineBody: Data? = nil,
        mutatedBody: Data? = nil,
        baselineElapsedMilliseconds: Double? = nil,
        mutatedElapsedMilliseconds: Double? = nil,
        canaryTokens: [String] = []
    ) throws -> Verdict {
        try analyze(
            baseline: Observation(
                baseline,
                headers: baselineHeaders,
                body: baselineBody,
                elapsedMilliseconds: baselineElapsedMilliseconds
            ),
            mutated: Observation(
                mutated,
                headers: mutatedHeaders,
                body: mutatedBody,
                elapsedMilliseconds: mutatedElapsedMilliseconds
            ),
            canaryTokens: canaryTokens
        )
    }

    // MARK: - Validation

    private static func validate(_ observation: Observation, role: String) throws {
        guard !observation.label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw WorkbenchError.invalid("\(role) observation needs a non-empty label.")
        }
        guard (100...599).contains(observation.status) else {
            throw WorkbenchError.invalid("\(role) status must be a valid HTTP status code.")
        }
        guard observation.bodyBytes >= 0 else {
            throw WorkbenchError.invalid("\(role) body byte count cannot be negative.")
        }
        if let elapsed = observation.elapsedMilliseconds, elapsed < 0 {
            throw WorkbenchError.invalid("\(role) elapsed time cannot be negative.")
        }
    }

    private static func normalizedCanaries(_ tokens: [String]) throws -> [String] {
        let canaries = Array(Set(tokens.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })).sorted()
        guard canaries.count <= 32 else {
            throw WorkbenchError.invalid("At most 32 canary tokens can be checked.")
        }
        guard canaries.allSatisfy({ $0.utf8.count <= 128 }) else {
            throw WorkbenchError.invalid("Canary tokens must be at most 128 UTF-8 bytes.")
        }
        return canaries
    }

    // MARK: - Structural metrics

    private static func isSuccess(_ status: Int) -> Bool { (200..<300).contains(status) }
    private static func isDenial(_ status: Int) -> Bool { [401, 403, 404].contains(status) }

    private static func lengthRatio(baseline: Int, mutated: Int) -> Double {
        if baseline == 0 && mutated == 0 { return 1 }
        if baseline == 0 { return 10 }
        return min(10, max(0, Double(mutated) / Double(baseline)))
    }

    private static func similarity(
        baselineStatus: Int,
        mutatedStatus: Int,
        bodyLengthRatio: Double,
        normalizedBodyEqual: Bool,
        headerDiffCount: Int
    ) -> Double {
        let statusScore: Double
        if baselineStatus == mutatedStatus {
            statusScore = 1
        } else if isSuccess(baselineStatus) == isSuccess(mutatedStatus) {
            statusScore = 0.5
        } else {
            statusScore = 0
        }
        let lengthScore = bodyLengthRatio <= 1 ? bodyLengthRatio : (1 / max(bodyLengthRatio, 0.0001))
        let bodyScore = normalizedBodyEqual ? 1 : lengthScore
        let headerScore = max(0, 1 - Double(headerDiffCount) / 8)
        return min(1, max(0, 0.45 * statusScore + 0.35 * bodyScore + 0.20 * headerScore))
    }

    private static func bodiesEqual(
        baselineNormalized: Data?,
        mutatedNormalized: Data?,
        baseline: Observation,
        mutated: Observation
    ) -> Bool {
        if let baselineNormalized, let mutatedNormalized {
            return baselineNormalized == mutatedNormalized
        }
        if baselineNormalized == nil && mutatedNormalized == nil {
            return !baseline.bodySHA256.isEmpty && baseline.bodySHA256 == mutated.bodySHA256
        }
        return false
    }

    private static func timingMetrics(
        baseline: Observation,
        mutated: Observation
    ) -> (delta: Double?, ratio: Double?) {
        guard let baselineTime = baseline.elapsedMilliseconds,
              let mutatedTime = mutated.elapsedMilliseconds else {
            return (nil, nil)
        }
        let delta = mutatedTime - baselineTime
        let ratio: Double
        if baselineTime <= 0 {
            ratio = mutatedTime > 0 ? 10 : 1
        } else {
            ratio = min(10, max(0, mutatedTime / baselineTime))
        }
        return (delta, ratio)
    }

    // MARK: - Headers

    private static let volatileHeaders: Set<String> = [
        "age", "cache-control", "connection", "content-length", "date", "etag",
        "expires", "keep-alive", "last-modified", "server-timing", "transfer-encoding",
        "x-correlation-id", "x-request-id"
    ]

    private static func diffHeaders(_ baseline: [String: String], _ mutated: [String: String]) -> [HeaderDiff] {
        let baselineNormalized = normalizedHeaders(baseline)
        let mutatedNormalized = normalizedHeaders(mutated)
        let names = Set(baselineNormalized.keys).union(mutatedNormalized.keys).sorted()
        return names.compactMap { name in
            let left = baselineNormalized[name]
            let right = mutatedNormalized[name]
            switch (left, right) {
            case let (l?, r?) where l == r:
                return nil
            case let (l?, r?):
                return HeaderDiff(name: name, baseline: l, mutated: r, change: .changed)
            case let (l?, nil):
                return HeaderDiff(name: name, baseline: l, mutated: nil, change: .removed)
            case let (nil, r?):
                return HeaderDiff(name: name, baseline: nil, mutated: r, change: .added)
            case (nil, nil):
                return nil
            }
        }
    }

    private static func normalizedHeaders(_ headers: [String: String]) -> [String: String] {
        var result: [String: String] = [:]
        for key in headers.keys.sorted() {
            let name = key.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !name.isEmpty, !volatileHeaders.contains(name) else { continue }
            let value = headers[key]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            result[name] = redactDynamicTokens(value)
        }
        return result
    }

    // MARK: - Reflection

    private static func findReflections(
        canaries: [String],
        baseline: Observation,
        mutated: Observation
    ) -> (reflected: [String], headerNames: [String], bodyReflected: Bool) {
        guard !canaries.isEmpty else { return ([], [], false) }
        var reflected: [String] = []
        var headerNames = Set<String>()
        var bodyReflected = false

        for canary in canaries {
            let baselineBody = contains(canary, in: baseline.body)
            let mutatedBody = contains(canary, in: mutated.body)
            let baselineHeaders = headerNamesContaining(canary, in: baseline.headers)
            let mutatedHeaders = headerNamesContaining(canary, in: mutated.headers)

            let bodyHit = mutatedBody && !baselineBody
            let headerHit = !mutatedHeaders.isEmpty && Set(mutatedHeaders).subtracting(baselineHeaders).count > 0
            guard bodyHit || headerHit else { continue }

            reflected.append(canary)
            if bodyHit { bodyReflected = true }
            for name in mutatedHeaders where !baselineHeaders.contains(name) {
                headerNames.insert(name.lowercased())
            }
        }

        return (reflected.sorted(), headerNames.sorted(), bodyReflected)
    }

    private static func contains(_ token: String, in body: Data?) -> Bool {
        guard let body, !body.isEmpty else { return false }
        return body.range(of: Data(token.utf8)) != nil
    }

    private static func headerNamesContaining(_ token: String, in headers: [String: String]) -> Set<String> {
        var names = Set<String>()
        for key in headers.keys.sorted() {
            if headers[key]?.contains(token) == true {
                names.insert(key.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
            }
        }
        return names
    }

    // MARK: - Dynamic-token normalization

    private static let redactionRules: [(pattern: String, replacement: String)] = [
        (#"(?i)("(?:csrf|xsrf|authenticity|nonce|token)[^"]*"\s*:\s*")[^"]*(")"#, #"$1{redacted}$2"#),
        (#"(?i)\b((?:csrf|xsrf)(?:[_-]?token)?|authenticity_token|__requestverificationtoken)=([^&;\s]+)"#, #"$1={redacted}"#),
        (#"(?i)\b((?:csrf|xsrf)(?:[_-]?token)?|authenticity_token|__requestverificationtoken)\s*:\s*([^\s,;]+)"#, #"$1:{redacted}"#),
        (#"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"#, "{timestamp}"),
        (#"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"#, "{uuid}"),
        (#"\b\d{10,13}\b"#, "{timestamp}"),
        (#"\b\d{4}/\d{2}/\d{2}\b"#, "{date}"),
        (#"\b\d{1,2}:\d{2}:\d{2}\b"#, "{time}"),
        (#"\b(?=[A-Za-z0-9+/]{20,}={0,2}\b)(?=[A-Za-z0-9+/]*\d)(?=[A-Za-z0-9+/]*[A-Za-z])[A-Za-z0-9+/]{20,}={0,2}\b"#, "{token}")
    ]

    private static func normalizedBody(_ observation: Observation) -> Data? {
        guard let body = observation.body else { return nil }
        let text = String(data: body, encoding: .utf8) ?? body.base64EncodedString()
        return Data(redactDynamicTokens(text).utf8)
    }

    private static func redactDynamicTokens(_ text: String) -> String {
        var value = text
        for rule in redactionRules {
            value = value.replacingOccurrences(
                of: rule.pattern,
                with: rule.replacement,
                options: [.regularExpression, .caseInsensitive]
            )
        }
        return value
    }
}

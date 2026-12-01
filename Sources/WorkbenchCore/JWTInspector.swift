import Foundation
import CoreFoundation

/// Read-only inspection of a compact JWT. The signature is never verified and the token is
/// never sent or persisted; output intentionally excludes claim values.
public enum JWTInspector {
    public enum Severity: String, Equatable, Sendable {
        case high, medium, low, info
    }

    public struct Issue: Identifiable, Equatable, Sendable {
        public let code: String
        public let severity: Severity
        public let title: String
        public let detail: String
        public var id: String { code }
    }

    public enum Expiration: String, Equatable, Sendable {
        case valid, expired, missing, invalid
    }

    public struct Report: Equatable, Sendable {
        public let algorithm: String
        public let signaturePresent: Bool
        public let issuerPresent: Bool
        public let audiencePresent: Bool
        public let expiration: Expiration
        public let issues: [Issue]
    }

    private static let maximumTokenBytes = 65_536
    private static let sensitiveClaimNames: Set<String> = [
        "password", "secret", "ssn", "pin", "api_key", "private_key",
        "credit_card", "access_token", "refresh_token"
    ]

    public static func inspect(_ input: String, now: Date = Date()) throws -> Report {
        guard input.utf8.count <= maximumTokenBytes else {
            throw WorkbenchError.invalid("JWT input exceeds 64 KB.")
        }

        var token = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if token.lowercased().hasPrefix("bearer ") {
            token = String(token.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            throw WorkbenchError.invalid("Expected a compact JWT with three segments.")
        }

        let header = try jsonObject(fromBase64URL: String(parts[0]), segmentName: "header")
        let payload = try jsonObject(fromBase64URL: String(parts[1]), segmentName: "payload")
        let signature = String(parts[2])
        guard base64URLBytes(signature) != nil else {
            throw WorkbenchError.invalid("JWT signature segment contains invalid characters.")
        }

        let algorithm = (header["alg"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let signaturePresent = !signature.isEmpty
        let issuerPresent = nonEmptyString(payload["iss"])
        let audiencePresent = hasAudience(payload["aud"])
        var issues: [Issue] = []

        if algorithm.isEmpty {
            issues.append(Issue(code: "JWT-MISSING-ALG", severity: .info, title: "Algorithm is missing",
                                detail: "The token header has no signing algorithm declaration; this does not establish server behavior."))
        } else if algorithm.caseInsensitiveCompare("none") == .orderedSame || !signaturePresent {
            issues.append(Issue(code: "JWT-UNSIGNED", severity: .info, title: "Token is unsigned",
                                detail: "This token has no usable signature. This alone does not show whether a server accepts it."))
        } else if algorithm.uppercased().hasPrefix("HS"), header["kid"] == nil {
            issues.append(Issue(code: "JWT-SYMMETRIC-NO-KID", severity: .info, title: "Symmetric algorithm without key ID",
                                detail: "Review key selection, entropy, and rotation in the issuing service."))
        }

        let expiration = inspectExpiration(payload: payload, now: now, issues: &issues)
        if !issuerPresent || !audiencePresent {
            issues.append(Issue(code: "JWT-MISSING-ISSUER-AUDIENCE", severity: .low, title: "Issuer or audience is missing",
                                detail: "Review whether the service validates issuer and audience for this token."))
        }
        if containsSensitiveClaim(in: payload) {
            issues.append(Issue(code: "JWT-SENSITIVE-CLAIM", severity: .medium, title: "Sensitive claim name detected",
                                detail: "A sensitive claim name is present. Claim values are deliberately not displayed. JWT payloads are encoded, not encrypted."))
        }

        return Report(algorithm: algorithm.isEmpty ? "unspecified" : algorithm,
                      signaturePresent: signaturePresent,
                      issuerPresent: issuerPresent,
                      audiencePresent: audiencePresent,
                      expiration: expiration,
                      issues: issues)
    }

    private static func inspectExpiration(payload: [String: Any], now: Date, issues: inout [Issue]) -> Expiration {
        guard let rawExpiration = payload["exp"] else {
            issues.append(Issue(code: "JWT-NO-EXP", severity: .medium, title: "Expiration is missing",
                                detail: "The token has no exp claim."))
            return .missing
        }
        guard let expiration = numericDate(rawExpiration) else {
            issues.append(Issue(code: "JWT-BAD-EXP", severity: .low, title: "Expiration is not a NumericDate",
                                detail: "The exp claim is not a finite JSON number."))
            return .invalid
        }

        if expiration <= now.timeIntervalSince1970 {
            issues.append(Issue(code: "JWT-EXPIRED", severity: .info, title: "Token is expired",
                                detail: "The exp timestamp is in the past."))
            return .expired
        }
        if let issuedAt = payload["iat"].flatMap(numericDate),
           expiration - issuedAt > 30 * 24 * 60 * 60 {
            issues.append(Issue(code: "JWT-LONG-TTL", severity: .low, title: "Token lifetime exceeds 30 days",
                                detail: "Review whether this token lifetime is intended."))
        }
        return .valid
    }

    private static func numericDate(_ value: Any) -> Double? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue.isFinite else { return nil }
        return number.doubleValue
    }

    private static func nonEmptyString(_ value: Any?) -> Bool {
        guard let value = value as? String else { return false }
        return !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private static func hasAudience(_ value: Any?) -> Bool {
        if nonEmptyString(value) { return true }
        guard let values = value as? [Any] else { return false }
        return values.contains(where: nonEmptyString)
    }

    private static func containsSensitiveClaim(in value: Any) -> Bool {
        if let object = value as? [String: Any] {
            for (key, nestedValue) in object {
                if sensitiveClaimNames.contains(key.lowercased()) || containsSensitiveClaim(in: nestedValue) {
                    return true
                }
            }
        } else if let values = value as? [Any] {
            return values.contains(where: containsSensitiveClaim)
        }
        return false
    }

    private static func jsonObject(fromBase64URL segment: String, segmentName: String) throws -> [String: Any] {
        guard !segment.isEmpty, let data = base64URLBytes(segment) else {
            throw WorkbenchError.invalid("JWT \(segmentName) segment is not valid base64url.")
        }
        guard let value = try? JSONSerialization.jsonObject(with: data),
              let object = value as? [String: Any] else {
            throw WorkbenchError.invalid("JWT \(segmentName) is not a JSON object.")
        }
        return object
    }

    private static func base64URLBytes(_ segment: String) -> Data? {
        if segment.isEmpty { return Data() }
        var sawPadding = false
        var paddingCount = 0
        for scalar in segment.unicodeScalars {
            if scalar == "=" {
                sawPadding = true
                paddingCount += 1
                if paddingCount > 2 { return nil }
            } else {
                guard !sawPadding,
                      (65...90).contains(scalar.value) ||
                      (97...122).contains(scalar.value) ||
                      (48...57).contains(scalar.value) ||
                      scalar == "-" || scalar == "_" else { return nil }
            }
        }
        let unpadded = String(segment.dropLast(paddingCount))
        guard unpadded.count % 4 != 1 else { return nil }
        let expectedPadding = (4 - unpadded.count % 4) % 4
        guard paddingCount == 0 || paddingCount == expectedPadding else { return nil }
        let normalized = unpadded
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padding = String(repeating: "=", count: expectedPadding)
        return Data(base64Encoded: normalized + padding)
    }
}

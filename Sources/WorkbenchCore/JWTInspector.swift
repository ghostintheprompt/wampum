import Foundation
import CoreFoundation

/// Read-only offline inspection of compact JWT headers, claims, and key-injection indicators.
/// The signature is never verified and the token is never sent or persisted;
/// output intentionally excludes claim values.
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
        /// Non-mutating verification playbook for authorized manual testing.
        public let testPlaybook: [String]

        public init(
            algorithm: String,
            signaturePresent: Bool,
            issuerPresent: Bool,
            audiencePresent: Bool,
            expiration: Expiration,
            issues: [Issue],
            testPlaybook: [String] = []
        ) {
            self.algorithm = algorithm
            self.signaturePresent = signaturePresent
            self.issuerPresent = issuerPresent
            self.audiencePresent = audiencePresent
            self.expiration = expiration
            self.issues = issues
            self.testPlaybook = testPlaybook
        }
    }

    private static let maximumTokenBytes = 65_536
    private static let sensitiveClaimNames: Set<String> = [
        "password", "secret", "ssn", "pin", "api_key", "private_key",
        "credit_card", "access_token", "refresh_token", "client_secret", "totp"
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
        let upperAlg = algorithm.uppercased()
        let signaturePresent = !signature.isEmpty
        let issuerPresent = nonEmptyString(payload["iss"])
        let audiencePresent = hasAudience(payload["aud"])
        var issues: [Issue] = []
        var playbook: [String] = []

        if algorithm.isEmpty {
            issues.append(Issue(code: "JWT-MISSING-ALG", severity: .info, title: "Algorithm is missing",
                                detail: "Header omits the signing algorithm ('alg') field."))
        } else if algorithm.caseInsensitiveCompare("none") == .orderedSame || !signaturePresent {
            issues.append(Issue(code: "JWT-UNSIGNED", severity: .high, title: "Token is unsigned",
                                detail: "This token has alg=none or an empty signature segment. Verify in scope whether the server rejects unsigned tokens."))
            playbook.append("Verify against an in-scope endpoint that the server rejects alg=none and stripped signatures.")
        } else if upperAlg.hasPrefix("HS"), header["kid"] == nil {
            issues.append(Issue(code: "JWT-SYMMETRIC-NO-KID", severity: .info, title: "Symmetric algorithm without key ID",
                                detail: "Review key selection, entropy, and rotation in the issuing service."))
            playbook.append("Verify HMAC signing secret entropy (>= 256 bits) and key-rotation policy.")
        } else if upperAlg.hasPrefix("RS") || upperAlg.hasPrefix("ES") || upperAlg.hasPrefix("PS") {
            playbook.append("Verify the server enforces an asymmetric algorithm allowlist to prevent RS/ES-to-HS256 key confusion.")
        }

        // Header injection & key-spoofing checks
        if header["jku"] != nil {
            issues.append(Issue(code: "JWT-JKU-HEADER", severity: .high, title: "External JWK Set URL (jku) in header",
                                detail: "Header specifies a jku URL. Verify the verifier pins trusted JWK origins and blocks SSRF / attacker-hosted JWKS."))
            playbook.append("Confirm jku is ignored or restricted to pinned issuer origins (CVE-2018-0114 pattern).")
        }
        if header["x5u"] != nil {
            issues.append(Issue(code: "JWT-X5U-HEADER", severity: .high, title: "External X.509 URL (x5u) in header",
                                detail: "Header specifies an x5u certificate URL. Verify the server rejects untrusted certificate URLs."))
        }
        if header["jwk"] != nil {
            issues.append(Issue(code: "JWT-EMBEDDED-JWK", severity: .high, title: "Embedded JWK key in header (CVE-2018-0114 pattern)",
                                detail: "Header embeds a raw jwk key object. Verify the server does not trust self-supplied signing keys."))
        }
        if header["x5c"] != nil {
            issues.append(Issue(code: "JWT-EMBEDDED-X5C", severity: .medium, title: "Embedded X.509 certificate chain (x5c) in header",
                                detail: "Header carries an x5c chain; confirm trust-anchor pinning on the verifier."))
        }
        if let kid = header["kid"] as? String {
            if kid.contains("..") || kid.contains("/") || kid.contains("\\") {
                issues.append(Issue(code: "JWT-KID-TRAVERSAL", severity: .high, title: "Suspicious path characters in kid header",
                                    detail: "The kid header contains path separator or traversal sequences (e.g. ../ or /dev/null risk)."))
            } else if kid.contains(where: { "'\"`;|$".contains($0) }) {
                issues.append(Issue(code: "JWT-KID-INJECTION", severity: .high, title: "Metacharacters in kid header",
                                    detail: "The kid header contains quote or shell/SQL metacharacters; verify parameterized key lookup."))
            }
        }
        if let cty = header["cty"] as? String, !cty.isEmpty {
            issues.append(Issue(code: "JWT-CTY-HEADER", severity: .low, title: "Content-Type (cty) header present",
                                detail: "Review nested token or parser content-type handling on the verifier."))
        }
        if header["crit"] != nil {
            issues.append(Issue(code: "JWT-CRIT-EXTENSION", severity: .low, title: "Critical (crit) header extension present",
                                detail: "RFC 7515 requires verifiers to reject unrecognized critical extensions."))
        }

        let expiration = inspectExpiration(payload: payload, now: now, issues: &issues)
        if let rawNbf = payload["nbf"] {
            if let nbf = numericDate(rawNbf) {
                if nbf > now.timeIntervalSince1970 + 60 {
                    issues.append(Issue(code: "JWT-NBF-FUTURE", severity: .info, title: "Token not yet valid (nbf in future)",
                                        detail: "The nbf timestamp is ahead of the inspection clock."))
                }
            } else {
                issues.append(Issue(code: "JWT-BAD-NBF", severity: .low, title: "Invalid nbf claim type",
                                    detail: "The nbf claim is not a finite NumericDate."))
            }
        }
        if let rawIat = payload["iat"], let iat = numericDate(rawIat), iat > now.timeIntervalSince1970 + 300 {
            issues.append(Issue(code: "JWT-IAT-FUTURE", severity: .low, title: "Issued-at (iat) timestamp is in the future",
                                detail: "Token iat exceeds clock-skew tolerance; review issuer clock or forged claim handling."))
        }

        if !issuerPresent || !audiencePresent {
            issues.append(Issue(code: "JWT-MISSING-ISSUER-AUDIENCE", severity: .low, title: "Issuer or audience is missing",
                                detail: "Review whether the service validates issuer and audience for this token."))
        }
        if containsSensitiveClaim(in: payload) {
            issues.append(Issue(code: "JWT-SENSITIVE-CLAIM", severity: .medium, title: "Sensitive claim name detected",
                                detail: "A sensitive claim name is present. Claim values are deliberately not displayed. JWT payloads are encoded, not encrypted."))
        }

        return Report(
            algorithm: algorithm.isEmpty ? "unspecified" : algorithm,
            signaturePresent: signaturePresent,
            issuerPresent: issuerPresent,
            audiencePresent: audiencePresent,
            expiration: expiration,
            issues: issues,
            testPlaybook: playbook
        )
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

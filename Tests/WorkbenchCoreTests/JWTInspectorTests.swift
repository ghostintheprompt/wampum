import XCTest
@testable import WorkbenchCore

final class JWTInspectorTests: XCTestCase {
    private func token(header: [String: Any], payload: [String: Any], signature: String = "c2ln") throws -> String {
        func encode(_ object: [String: Any]) throws -> String {
            let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
            return data.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        let encodedHeader = try encode(header)
        let encodedPayload = try encode(payload)
        return "\(encodedHeader).\(encodedPayload).\(signature)"
    }

    func testCleanTokenReportsOnlyMetadata() throws {
        let value = try token(
            header: ["alg": "RS256", "kid": "fixture-key"],
            payload: ["iss": "https://issuer.example.test", "aud": "api", "iat": 1_000, "exp": 2_000]
        )
        let report = try JWTInspector.inspect("Bearer \(value)", now: Date(timeIntervalSince1970: 1_500))

        XCTAssertEqual(report.algorithm, "RS256")
        XCTAssertTrue(report.signaturePresent)
        XCTAssertTrue(report.issuerPresent)
        XCTAssertTrue(report.audiencePresent)
        XCTAssertEqual(report.expiration, .valid)
        XCTAssertTrue(report.issues.isEmpty)
    }

    func testUnsignedTokenAndMissingClaimsAreReportedWithoutClaimValues() throws {
        let value = try token(
            header: ["alg": "none"],
            payload: ["api_key": "synthetic-secret-value", "nested": ["password": "also-secret"]],
            signature: ""
        )
        let report = try JWTInspector.inspect(value, now: Date(timeIntervalSince1970: 1_500))
        let codes = Set(report.issues.map(\.code))
        let details = report.issues.map(\.detail).joined(separator: " ")

        XCTAssertTrue(codes.contains("JWT-UNSIGNED"))
        XCTAssertTrue(codes.contains("JWT-NO-EXP"))
        XCTAssertTrue(codes.contains("JWT-MISSING-ISSUER-AUDIENCE"))
        XCTAssertTrue(codes.contains("JWT-SENSITIVE-CLAIM"))
        XCTAssertFalse(details.contains("synthetic-secret-value"))
        XCTAssertFalse(details.contains("also-secret"))
    }

    func testExpirationAndLongLifetimeFindings() throws {
        let expired = try token(header: ["alg": "RS256"], payload: ["exp": 900, "iss": "issuer", "aud": "api"])
        XCTAssertEqual(try JWTInspector.inspect(expired, now: Date(timeIntervalSince1970: 1_000)).expiration, .expired)

        let longLived = try token(header: ["alg": "RS256"], payload: [
            "exp": 3_000_000, "iat": 1_000, "iss": "issuer", "aud": "api"
        ])
        let report = try JWTInspector.inspect(longLived, now: Date(timeIntervalSince1970: 1_500))
        XCTAssertTrue(report.issues.contains { $0.code == "JWT-LONG-TTL" })
    }

    func testRejectsMalformedAndOversizedInput() {
        XCTAssertThrowsError(try JWTInspector.inspect("not.a.jwt.extra"))
        XCTAssertThrowsError(try JWTInspector.inspect("a.!.c"))
        XCTAssertThrowsError(try JWTInspector.inspect(String(repeating: "a", count: 65_537)))
    }
}

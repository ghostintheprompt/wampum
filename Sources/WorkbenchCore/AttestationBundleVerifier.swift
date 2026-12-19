import Foundation

/// Loads and verifies a local `wampum-attestation/v1` bundle without touching the network.
public enum AttestationBundleVerifier {
    public static let envelopeName = "attestation.sig.json"

    public struct Report: Codable, Equatable, Sendable {
        public let valid: Bool
        public let keyFingerprint: String
        public let evidenceVerifiedOnDisk: Int
        public let detail: String
        public let bundlePath: String
    }

    public static func verify(bundleDirectory: URL) throws -> Report {
        let envelopeURL = bundleDirectory.appendingPathComponent(envelopeName)
        guard FileManager.default.fileExists(atPath: envelopeURL.path) else {
            throw WorkbenchError.invalid("Bundle is missing \(envelopeName).")
        }
        let envelope = try JSONDecoder().decode(
            EngagementAttestation.SignedEnvelope.self,
            from: Data(contentsOf: envelopeURL)
        )
        let verification = try EngagementAttestation.verify(envelope, bundleDirectory: bundleDirectory)
        return Report(
            valid: verification.valid,
            keyFingerprint: verification.keyFingerprint,
            evidenceVerifiedOnDisk: verification.evidenceVerifiedOnDisk,
            detail: verification.detail,
            bundlePath: bundleDirectory.path
        )
    }
}

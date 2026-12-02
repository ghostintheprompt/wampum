import Foundation
import CryptoKit

/// Shared foundation for driving external pen-test tools (Docker, Burp, and later nmap,
/// ffuf, …) from Wampum. Every tool path goes through the same two controls so a new tool
/// is a thin addition, not a new trust path:
///
///   1. `ToolScopeGate` — the operator declares the explicit target(s) of an invocation and
///      each is authorized against the active case's Phase 1 `AuthorizedScope`, fail-closed.
///      Wampum does not guess targets out of a freeform command; it gates what the operator
///      declares and refuses a network-capable action with no declared, in-scope target.
///   2. `ToolReceipt` — a hashed record of exactly what was invoked and what came back, so a
///      Phase 2 claim can cite tool evidence the same way it cites a browser capture.
public enum ToolScopeGate {
    ///Normalize a declared target (a URL or a bare host) to the host the scope matches on.
    public static func host(of target: String) throws -> String {
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw WorkbenchError.invalid("Empty target declared.") }
        if let url = URL(string: trimmed), let host = url.host, !host.isEmpty { return host }
        let host = AuthorizedScope.normalize(trimmed)
        guard !host.isEmpty else { throw WorkbenchError.invalid("Target has no host to authorize: \(target)") }
        return host
    }

    /// Authorize every declared target against the scope. Full URLs enforce scheme-default/explicit
    /// ports and excluded RoE paths; bare hosts/IPs (including IPv6) enforce host/CIDR/TLD/window rules.
    @discardableResult
    public static func authorize(targets: [String], scope: AuthorizedScope) throws -> [String] {
        var hosts: [String] = []
        for target in targets {
            let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { throw WorkbenchError.invalid("Empty target declared.") }
            if trimmed.contains("://") {
                guard let url = URL(string: trimmed), let rawHost = url.host, !rawHost.isEmpty else {
                    throw WorkbenchError.invalid("Target URL is malformed: \(target)")
                }
                let scheme = url.scheme?.lowercased()
                let effectivePort = url.port ?? (scheme == "https" ? 443 : (scheme == "http" ? 80 : nil))
                let authorized = try scope.authorize(url, explicitPort: effectivePort)
                hosts.append(authorized)
            } else {
                let normalized = try host(of: trimmed)
                let bracketed = (normalized.contains(":") && !normalized.hasPrefix("[")) ? "[\(normalized)]" : normalized
                guard let url = URL(string: "https://\(bracketed)") else {
                    throw WorkbenchError.invalid("Target host is malformed: \(normalized)")
                }
                _ = try scope.authorize(url)
                hosts.append(normalized)
            }
        }
        return hosts
    }
}

public struct ToolReceipt: Codable, Identifiable, Sendable {
    public static let wampumEngineVersion = "wampum-2.2.0"
    public enum Outcome: String, Codable, Sendable { case planned, succeeded, failed, unknown }
    public enum OperatorDecision: String, Codable, Sendable { case operatorInitiated, exactActionApproved, reportImported }
    public let id: UUID
    public let at: Date
    public let tool: String          // "docker", "burp", …
    public let action: String        // the subcommand / endpoint
    public let targets: [String]     // normalized, authorized hosts (never a path or query)
    public let argumentSHA256: String
    public var outcome: Outcome
    public var detail: String
    /// Hash of raw output bytes or a canonical manifest of pinned evidence, as described in `detail`.
    public var resultSHA256: String?
    /// Hash of an imported report's original bytes; the source bytes are not retained.
    public var sourceReportSHA256: String?
    public var exitCode: Int32?
    public var toolVersion: String?
    public var operatorDecision: OperatorDecision?
    /// The engagement (case id) this receipt belongs to, stamped when recorded. Legacy receipts
    /// written before per-engagement binding decode as nil ("unscoped") and stay visible as such;
    /// the operator view scopes receipts to the active engagement so client data does not mix.
    public var engagement: String?
    public var caseContractSHA256: String?
    public init(tool: String, action: String, targets: [String], argument: String, outcome: Outcome = .planned, detail: String = "", operatorDecision: OperatorDecision? = nil, toolVersion: String? = nil) {
        id = UUID(); at = Date(); self.tool = tool; self.action = action; self.targets = targets
        argumentSHA256 = ToolReceipt.hash(argument); self.outcome = outcome; self.detail = detail
        self.operatorDecision = operatorDecision; self.toolVersion = toolVersion
    }
    public static func hash(_ text: String) -> String { hash(Data(text.utf8)) }
    public static func hash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    public static func evidenceManifestSHA256(_ evidence: [ResearchEvidence.Evidence]) throws -> String {
        guard !evidence.isEmpty, Set(evidence.map(\.id)).count == evidence.count else {
            throw WorkbenchError.invalid("An evidence manifest needs unique pinned evidence.")
        }
        struct Entry: Encodable {
            let id: String
            let caseID: String
            let contractHash: String
            let kind: ResearchEvidence.Kind
            let sha256: String
            let bytes: Int64
        }
        let entries = evidence.map {
            Entry(id: $0.id, caseID: $0.caseID, contractHash: $0.contractHash, kind: $0.kind, sha256: $0.sha256, bytes: $0.bytes)
        }.sorted { $0.id < $1.id }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return hash(try encoder.encode(entries))
    }
}

/// Durable, bounded local store of tool receipts, and the bridge that turns one into
/// evidence: a receipt written to disk and pinned into the case ledger as a `hostReceipt`,
/// so a Burp or Docker result can back a Phase 2 Finding exactly like a browser capture.
public struct ToolReceiptStore {
    public let directory: URL
    public init(root: URL) throws {
        directory = root.appendingPathComponent("tool-receipts")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }
    private var file: URL { directory.appendingPathComponent("recent.json") }
    public func load() throws -> [ToolReceipt] {
        guard FileManager.default.fileExists(atPath: file.path) else { return [] }
        let data = try Data(contentsOf: file)
        guard data.count <= 2_097_152 else { throw WorkbenchError.invalid("Tool receipt history is too large; inspect it before continuing.") }
        return try JSONDecoder().decode([ToolReceipt].self, from: data)
    }
    public func save(_ receipts: [ToolReceipt]) throws {
        try JSONEncoder().encode(Array(receipts.suffix(200))).write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
    /// Write one receipt to its own immutable evidence file and return its absolute path.
    /// The file is what gets pinned/hashed into the ledger; the receipt is never mutated after.
    public func writeEvidenceFile(_ receipt: ToolReceipt) throws -> URL {
        let url = directory.appendingPathComponent("evidence-" + receipt.id.uuidString + ".json")
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        try encoder.encode(receipt).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        return url
    }
}

import Foundation
import CryptoKit

/// Manages curated starter wordlists (`SecLists` subset) and provenance-verified `nuclei-templates`,
/// plus optional user-configured paths to full local `SecLists` or `nuclei-templates` checkouts.
///
/// Enforces template-by-template review and provenance: templates containing active code execution,
/// headless browser scripting, or destructive HTTP methods are flagged and excluded from safe runs.
public enum CorporaCatalog {
    public struct WordlistPack: Codable, Equatable, Identifiable, Sendable {
        public let name: String
        public let path: String
        public let entryCount: Int
        public let sha256: String
        public let isStarterBundle: Bool
        public var id: String { path }
    }

    public struct NucleiTemplateRecord: Codable, Equatable, Identifiable, Sendable {
        public let templateID: String
        public let name: String
        public let severity: String
        public let path: String
        public let sha256: String
        public let safeForScopedRun: Bool
        public let reviewBlocker: String?
        public var id: String { "\(templateID):\(sha256.prefix(12))" }
    }

    /// Locate bundled `Resources/Corpora` inside `Wampum.app` or the repository root.
    public static func defaultStarterRoot() -> URL? {
        if let bundleRes = Bundle.main.resourceURL?.appendingPathComponent("Corpora"),
           FileManager.default.fileExists(atPath: bundleRes.path) {
            return bundleRes
        }
        let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("Resources")
            .appendingPathComponent("Corpora")
        if FileManager.default.fileExists(atPath: cwd.path) {
            return cwd
        }
        return nil
    }

    /// Discover available SecLists wordlists from the starter bundle and optional local `SecLists` root.
    public static func availableWordlists(customSecListsDirectory: String? = nil, starterRoot: URL? = defaultStarterRoot()) -> [WordlistPack] {
        var packs: [WordlistPack] = []

        func scanFile(_ url: URL, starter: Bool) {
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  attrs[.type] as? FileAttributeType == .typeRegular,
                  let size = (attrs[.size] as? NSNumber)?.intValue, size > 0, size <= 16_777_216,
                  let data = try? Data(contentsOf: url, options: .mappedIfSafe),
                  let text = String(data: data, encoding: .utf8) else { return }
            let lines = text.split(separator: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("#") && !$0.isEmpty }
            let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            packs.append(WordlistPack(
                name: url.lastPathComponent,
                path: url.path,
                entryCount: lines.count,
                sha256: hash,
                isStarterBundle: starter
            ))
        }

        if let starter = starterRoot?.appendingPathComponent("seclists-starter"),
           let items = try? FileManager.default.contentsOfDirectory(at: starter, includingPropertiesForKeys: nil) {
            for item in items.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) where item.pathExtension == "txt" {
                scanFile(item, starter: true)
            }
        }

        let extDir = customSecListsDirectory?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? ProcessInfo.processInfo.environment["WAMPUM_SECLISTS_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let extDir, !extDir.isEmpty {
            let root = URL(fileURLWithPath: extDir)
            let commonRelPaths = [
                "Discovery/Web-Content/common.txt",
                "Discovery/Web-Content/api/api-endpoints.txt",
                "Discovery/Web-Content/raft-small-words.txt",
                "Discovery/DNS/subdomains-top1million-5000.txt"
            ]
            for rel in commonRelPaths {
                let candidate = root.appendingPathComponent(rel)
                if FileManager.default.fileExists(atPath: candidate.path) {
                    scanFile(candidate, starter: false)
                }
            }
            if let direct = try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) {
                for item in direct.prefix(20) where item.pathExtension == "txt" {
                    scanFile(item, starter: false)
                }
            }
        }
        return packs
    }

    /// Audit a single Nuclei YAML template for provenance (SHA-256) and safety invariants.
    /// Blocks `code:`, `headless:`, `javascript:`, `self-contained:`, and destructive HTTP methods (`DELETE`, `PUT`).
    public static func auditNucleiTemplate(at url: URL) throws -> NucleiTemplateRecord {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular,
              let size = (attrs[.size] as? NSNumber)?.intValue, size > 0, size <= 524_288 else {
            throw WorkbenchError.invalid("Nuclei template must be a regular YAML file under 512 KB: \(url.lastPathComponent)")
        }
        let data = try Data(contentsOf: url)
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("Nuclei template is not valid UTF-8: \(url.lastPathComponent)")
        }
        let sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()

        var templateID = ""
        var name = ""
        var severity = "info"
        var blocker: String?

        let dangerousKeys = ["code:", "headless:", "javascript:", "self-contained: true", "self-contained:true", "fuzzing:"]
        for rawLine in text.split(separator: "\n") {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let lower = trimmed.lowercased()
            if templateID.isEmpty, lower.hasPrefix("id:") {
                templateID = trimmed.dropFirst(3).trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
            } else if name.isEmpty, lower.hasPrefix("name:") {
                name = trimmed.dropFirst(5).trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
            } else if lower.hasPrefix("severity:") {
                severity = trimmed.dropFirst(9).trimmingCharacters(in: CharacterSet(charactersIn: " \"'")).lowercased()
            }
            for bad in dangerousKeys where lower.hasPrefix(bad) {
                blocker = "Blocked active/unsafe primitive '\(bad)' requires separate manual review."
            }
            if lower.hasPrefix("method:") && (lower.contains("delete") || lower.contains("put") || lower.contains("patch")) {
                blocker = "Mutating HTTP method in template requires separate manual review."
            }
            if lower.contains("interactsh-url") {
                blocker = "Template uses external OOB Interactsh payloads; review callback scope first."
            }
        }

        guard !templateID.isEmpty else {
            throw WorkbenchError.invalid("Nuclei template has no id field: \(url.lastPathComponent)")
        }
        return NucleiTemplateRecord(
            templateID: templateID,
            name: name.isEmpty ? templateID : name,
            severity: severity,
            path: url.path,
            sha256: sha,
            safeForScopedRun: blocker == nil,
            reviewBlocker: blocker
        )
    }

    /// Audit a directory of Nuclei YAML templates (bounded to 500 templates per scan).
    public static func auditTemplateDirectory(at directory: URL) throws -> [NucleiTemplateRecord] {
        guard let enumerator = FileManager.default.enumerator(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles]
        ) else {
            throw WorkbenchError.invalid("Cannot read Nuclei template directory: \(directory.path)")
        }
        var records: [NucleiTemplateRecord] = []
        for case let fileURL as URL in enumerator {
            let ext = fileURL.pathExtension.lowercased()
            guard ext == "yaml" || ext == "yml" else { continue }
            let vals = try fileURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard vals.isRegularFile == true, vals.isSymbolicLink != true else { continue }
            records.append(try auditNucleiTemplate(at: fileURL))
            if records.count >= 500 { break }
        }
        return records.sorted { $0.templateID < $1.templateID }
    }
}

import Foundation

/// Scope-gated invocation of external recon, crawling, and verification CLI tools:
/// `nmap`, `ffuf`, `subfinder`, `gau`, `httpx`, `katana`, `nuclei`, `dalfox`, and `sqlmap`.
///
/// Security invariants:
/// 1. Fail-closed RoE validation (`AuthorizedScope` including protected US/EU TLDs, CIDRs, ports, excluded paths).
/// 2. Per-tool flag validation blocking multi-target lists, out-of-scope redirects, unapproved callbacks, or OS-level exploitation flags.
/// 3. Exact command frozen into `Plan` for explicit operator approval, re-authorized against the active contract immediately before `OwnedCommand` spawn.
/// 4. Structured output captured into case-scoped files and ingested through Wampum's privacy-minimizing importers as review-only `sourceReport` leads.
public enum ReconControl {
    public enum Tool: String, CaseIterable, Sendable {
        case nmap
        case ffuf
        case subfinder
        case gau
        case httpx
        case katana
        case nuclei
        case dalfox
        case sqlmap
    }

    public enum HTTPXBinaryKind: String, Sendable {
        case projectDiscovery = "projectdiscovery/httpx"
        case pythonEncodeClient = "encode/httpx"
        case unknown = "httpx"
    }

    private static let nmapValueOptions: Set<String> = [
        "-p", "--ports", "-PS", "-PA", "-PU", "-PY", "-PO", "-g", "--source-port",
        "-S", "--source-ip", "-e", "--interface", "-sI", "-b", "--data", "--data-string",
        "--data-length", "--ip-options", "--ttl", "--spoof-mac", "--script", "--script-args",
        "--script-args-file", "--script-help", "--datadir", "--servicedb", "--versiondb",
        "--version-intensity", "--max-os-tries", "--top-ports", "--port-ratio", "--exclude-ports",
        "--min-hostgroup", "--max-hostgroup", "--min-parallelism", "--max-parallelism",
        "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout", "--max-retries",
        "--host-timeout", "--scan-delay", "--max-scan-delay", "--min-rate", "--max-rate",
        "-oN", "-oX", "-oG", "-oS", "-oA", "--stylesheet", "-T"
    ]

    public struct Plan: Sendable {
        public let tool: Tool
        public let executable: URL
        public let arguments: [String]
        public let receipt: ToolReceipt
        public let outputFile: URL?
        public let egressProxy: String?

        public init(
            tool: Tool = .nmap,
            executable: URL,
            arguments: [String],
            receipt: ToolReceipt,
            outputFile: URL? = nil,
            egressProxy: String? = nil
        ) {
            self.tool = tool
            self.executable = executable
            self.arguments = arguments
            self.receipt = receipt
            self.outputFile = outputFile
            self.egressProxy = egressProxy
        }
    }

    public static func searchDirectories(customToolsDirectory: String? = nil) -> [String] {
        var dirs: [String] = []
        if let custom = customToolsDirectory?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            dirs.append(custom.hasSuffix("/") ? custom : custom + "/")
        }
        if let envDir = ProcessInfo.processInfo.environment["WAMPUM_TOOLS_DIR"]?.trimmingCharacters(in: .whitespacesAndNewlines), !envDir.isEmpty {
            dirs.append(envDir.hasSuffix("/") ? envDir : envDir + "/")
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        dirs.append(contentsOf: [
            "/opt/homebrew/bin/",
            "/usr/local/bin/",
            "\(home)/go/bin/",
            "\(home)/.local/bin/",
            "\(home)/.cargo/bin/",
            "/usr/bin/"
        ])
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for part in pathEnv.split(separator: ":") {
                let p = String(part)
                let normalized = p.hasSuffix("/") ? p : p + "/"
                if !dirs.contains(normalized) { dirs.append(normalized) }
            }
        }
        return dirs
    }

    public static func detectAnyBinary(_ name: String, customToolsDirectory: String? = nil) -> URL? {
        for base in searchDirectories(customToolsDirectory: customToolsDirectory) {
            let candidate = base + name
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return URL(fileURLWithPath: candidate)
            }
        }
        return nil
    }

    public static func detect(_ tool: Tool, customToolsDirectory: String? = nil) -> URL? {
        detectAnyBinary(tool.rawValue, customToolsDirectory: customToolsDirectory)
    }

    /// Passively extract a local package or app-bundle version (e.g. Homebrew Cellar symlink or `.app` Info.plist)
    /// without executing the binary. Returns `nil` when provenance cannot be determined passively.
    public static func passiveVersion(for executable: URL) -> String? {
        let resolved = executable.resolvingSymlinksInPath().path
        let parts = resolved.split(separator: "/").map(String.init)
        if let cellarIdx = parts.firstIndex(of: "Cellar"), cellarIdx + 2 < parts.count {
            let ver = parts[cellarIdx + 2]
            if !ver.isEmpty, ver.first?.isNumber == true {
                return ver
            }
        }
        var dir = executable.resolvingSymlinksInPath().deletingLastPathComponent()
        for _ in 0..<4 {
            if dir.pathExtension == "app" {
                let plistURL = dir.appendingPathComponent("Contents/Info.plist")
                if let dict = NSDictionary(contentsOf: plistURL),
                   let ver = (dict["CFBundleShortVersionString"] as? String) ?? (dict["CFBundleVersion"] as? String),
                   !ver.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    return ver.trimmingCharacters(in: .whitespacesAndNewlines)
                }
                break
            }
            let parent = dir.deletingLastPathComponent()
            if parent.path == dir.path { break }
            dir = parent
        }
        return nil
    }

    /// Distinguishes ProjectDiscovery's Go `httpx` scanner from Python's `encode/httpx` CLI script without network calls.
    public static func classifyHTTPXBinary(_ executable: URL) -> HTTPXBinaryKind {
        guard let handle = try? FileHandle(forReadingFrom: executable) else { return .unknown }
        defer { try? handle.close() }
        guard let prefix = try? handle.read(upToCount: 256), !prefix.isEmpty else { return .unknown }
        if prefix.starts(with: [0xCF, 0xFA, 0xED, 0xFE]) || prefix.starts(with: [0xCA, 0xFE, 0xBA, 0xBE]) {
            return .projectDiscovery
        }
        let text = String(decoding: prefix, as: UTF8.self).lowercased()
        if text.hasPrefix("#!") && text.contains("python") {
            return .pythonEncodeClient
        }
        return .unknown
    }

    public static func plan(
        tool: Tool,
        executable: URL,
        target: String,
        extraArgs: [String],
        scope: AuthorizedScope,
        outputFile: URL? = nil,
        wordlistPath: String? = nil,
        templatePath: String? = nil,
        httpxKind: HTTPXBinaryKind = .projectDiscovery
    ) throws -> Plan {
        try scope.validate()
        for a in extraArgs where a.contains("\0") || a.contains("\n") || a.contains("\r") {
            throw WorkbenchError.invalid("Recon argument contains a control character.")
        }
        try validateTargetArguments(tool: tool, extraArgs: extraArgs)

        let host: String
        let action: String
        var argv: [String]
        var detailSuffix = ""

        switch tool {
        case .nmap:
            guard let authorized = try ToolScopeGate.authorize(targets: [target], scope: scope).first else {
                throw WorkbenchError.invalid("No target authorized.")
            }
            host = authorized
            action = "scan"
            var outArgs: [String] = []
            if let outputFile, !extraArgs.contains(where: { ["-oX", "-oG", "-oA", "-oN"].contains($0) }) {
                outArgs = ["-oX", outputFile.path]
            }
            argv = outArgs + extraArgs + [host]

        case .ffuf:
            let (url, h) = try authorizeHTTPTarget(target, toolName: "ffuf", scope: scope)
            guard target.contains("FUZZ") else {
                throw WorkbenchError.invalid("ffuf target must contain the FUZZ keyword.")
            }
            _ = url
            host = h
            action = "fuzz"
            var prefixArgs = ["-u", target]
            if let wl = wordlistPath?.trimmingCharacters(in: .whitespacesAndNewlines), !wl.isEmpty,
               !extraArgs.contains(where: { $0 == "-w" || $0.hasPrefix("-w=") }) {
                prefixArgs += ["-w", wl]
            }
            var outArgs: [String] = []
            if let outputFile, !extraArgs.contains(where: { $0 == "-o" || $0 == "-of" }) {
                outArgs = ["-of", "json", "-o", outputFile.path, "-s"]
            }
            argv = prefixArgs + extraArgs + outArgs

        case .subfinder:
            guard let authorized = try ToolScopeGate.authorize(targets: [target], scope: scope).first else {
                throw WorkbenchError.invalid("No target authorized.")
            }
            host = authorized
            action = "enum"
            var outArgs: [String] = []
            if let outputFile, !extraArgs.contains(where: { $0 == "-o" }) {
                outArgs = ["-o", outputFile.path]
            }
            argv = ["-d", host, "-silent", "-oJ"] + extraArgs + outArgs

        case .gau:
            guard let authorized = try ToolScopeGate.authorize(targets: [target], scope: scope).first else {
                throw WorkbenchError.invalid("No target authorized.")
            }
            host = authorized
            action = "archive-urls"
            var outArgs: [String] = []
            if let outputFile {
                outArgs = ["--o", outputFile.path]
            }
            argv = ["--threads", "2", "--timeout", "15"] + extraArgs + outArgs + [host]
            detailSuffix = " Queries external public archive providers (Wayback/CommonCrawl/OTX/URLScan) for \(host); URLs sanitized before pinning."

        case .httpx:
            let normalizedTarget = target.contains("://") ? target : "https://\(target)"
            let (url, h) = try authorizeHTTPTarget(normalizedTarget, toolName: "httpx", scope: scope)
            host = h
            action = "probe"
            if httpxKind == .pythonEncodeClient {
                // encode/httpx Python CLI probe (no redirects followed by default unless -L, which validateTargetArguments blocks)
                argv = [url.absoluteString, "-m", "GET"] + extraArgs
                detailSuffix = " Using Python encode/httpx client (redirects refused)."
            } else {
                var outArgs: [String] = []
                if let outputFile {
                    outArgs = ["-o", outputFile.path]
                }
                argv = ["-u", url.absoluteString, "-jsonl", "-silent", "-nc", "-rl", "15"] + extraArgs + outArgs
                detailSuffix = " ProjectDiscovery httpx probe (redirects disabled, JSONL sanitized)."
            }

        case .katana:
            let (url, h) = try authorizeHTTPTarget(target, toolName: "katana", scope: scope)
            host = h
            action = "crawl"
            var outArgs: [String] = []
            if let outputFile {
                outArgs = ["-o", outputFile.path]
            }
            // -fs fqdn locks crawling strictly to the authorized target hostname.
            argv = ["-u", url.absoluteString, "-jsonl", "-silent", "-nc", "-fs", "fqdn", "-d", "2", "-rl", "10"] + extraArgs + outArgs
            detailSuffix = " Active crawl locked to FQDN \(host); request/response bodies discarded on ingest."

        case .nuclei:
            let (url, h) = try authorizeHTTPTarget(target, toolName: "nuclei", scope: scope)
            host = h
            action = "template-scan"
            var templateArgs: [String] = []
            if let tpl = templatePath?.trimmingCharacters(in: .whitespacesAndNewlines), !tpl.isEmpty,
               !extraArgs.contains(where: { $0 == "-t" || $0 == "-templates" }) {
                templateArgs = ["-t", tpl]
            }
            guard !templateArgs.isEmpty || extraArgs.contains(where: { $0 == "-t" || $0 == "-templates" }) else {
                throw WorkbenchError.invalid("Nuclei requires an explicit reviewed template path (-t) or starter pack selection so unreviewed templates do not fire blindly.")
            }
            var outArgs: [String] = []
            if let outputFile {
                outArgs = ["-o", outputFile.path]
            }
            // -ni disables default public Interactsh callbacks unless separately run via InteractshControl.
            argv = ["-u", url.absoluteString, "-jsonl", "-silent", "-nc", "-ni", "-rl", "10"] + templateArgs + extraArgs + outArgs
            detailSuffix = " Template-bounded scan (public OOB callbacks disabled; raw req/resp discarded)."

        case .dalfox:
            let (url, h) = try authorizeHTTPTarget(target, toolName: "dalfox", scope: scope)
            host = h
            action = "xss-scan"
            var outArgs: [String] = []
            if let outputFile {
                outArgs = ["-o", outputFile.path]
            }
            argv = ["url", url.absoluteString, "--format", "json", "--silence", "--no-color", "--worker", "4", "--delay", "100"] + extraArgs + outArgs
            detailSuffix = " XSS verification runner; PoCs/payloads discarded and leads stay review-only."

        case .sqlmap:
            let (url, h) = try authorizeHTTPTarget(target, toolName: "sqlmap", scope: scope)
            host = h
            action = "db-verify"
            var outArgs: [String] = []
            if let outputFile {
                outArgs = ["--output-dir=\(outputFile.deletingLastPathComponent().path)"]
            }
            argv = ["-u", url.absoluteString, "--batch", "--level=1", "--risk=1", "--timeout=10", "--retries=1"] + extraArgs + outArgs
            detailSuffix = " Non-destructive risk=1/level=1 parameter check; OS/file/shell flags blocked."
        }

        let cmdPlan = try CommandPlan.ownedTool(executable: executable, arguments: argv)
        let redactedArgSummary = redactSensitiveArgv(([executable.path] + argv).joined(separator: " "))
        let receipt = ToolReceipt(
            tool: tool.rawValue,
            action: action,
            targets: [host],
            argument: redactedArgSummary,
            detail: "Scope-gated \(tool.rawValue) against \(host). Open within RoE; operator-reviewed.\(detailSuffix)",
            toolVersion: passiveVersion(for: executable)
        )
        return Plan(tool: tool, executable: cmdPlan.executable, arguments: cmdPlan.arguments, receipt: receipt, outputFile: outputFile)
    }

    private static func authorizeHTTPTarget(_ target: String, toolName: String, scope: AuthorizedScope) throws -> (URL, String) {
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(), (scheme == "http" || scheme == "https"),
              let host = url.host, !host.isEmpty else {
            throw WorkbenchError.invalid("\(toolName) target must be a valid HTTP(S) URL.")
        }
        let port = url.port ?? (scheme == "https" ? 443 : 80)
        let path = url.path.isEmpty ? "/" : url.path
        _ = try scope.authorize(url, explicitPort: port, explicitPath: path)
        return (url, host.lowercased())
    }

    private static func redactSensitiveArgv(_ raw: String) -> String {
        // Scrub inline Authorization/Cookie/Bearer values from receipt argument hash inputs
        let patterns = [
            #"((?:Authorization|Cookie|X-Api-Key|Bearer)\s*[:=]\s*)([^\s"']+)"#,
            #"(--cookie[=\s]+)([^\s]+)"#
        ]
        var result = raw
        for pat in patterns {
            if let regex = try? NSRegularExpression(pattern: pat, options: [.caseInsensitive]) {
                let range = NSRange(result.startIndex..<result.endIndex, in: result)
                result = regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: "$1[REDACTED]")
            }
        }
        return result
    }

    private static func validateTargetArguments(tool: Tool, extraArgs: [String]) throws {
        func optionName(_ argument: String) -> String {
            String(argument.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).first ?? Substring(argument))
        }
        switch tool {
        case .nmap:
            let targetOptions: Set<String> = [
                "-iL", "--inputfile", "-iR", "--exclude", "--excludefile", "--exclude-file",
                "--resume", "--resume-file", "-D", "--decoy", "-sI", "-b", "--proxies", "--dns-servers",
                "-oN", "-oX", "-oG", "-oS", "-oA", "--stylesheet", "--datadir", "--servicedb", "--versiondb",
                "--script", "-sC", "--script-args", "--script-args-file"
            ]
            var expectsValue = false
            for argument in extraArgs {
                if expectsValue { expectsValue = false; continue }
                let option = optionName(argument)
                let attachedTargetOption = ["-iL", "-iR", "-D", "-sI", "-b", "-oN", "-oX", "-oG", "-oS", "-oA"].contains { argument.hasPrefix($0) && argument != $0 }
                guard !targetOptions.contains(option), !attachedTargetOption else {
                    throw WorkbenchError.invalid("Nmap target-list, output-file override, NSE script execution, decoy, relay, and resume options are blocked. Declare one target in the target field.")
                }
                guard argument.hasPrefix("-") else {
                    throw WorkbenchError.invalid("Nmap extra arguments cannot add positional targets. Declare one target in the target field.")
                }
                if nmapValueOptions.contains(option) && !argument.contains("=") { expectsValue = true }
            }
            guard !expectsValue else { throw WorkbenchError.invalid("Nmap option is missing its value.") }

        case .ffuf:
            let blocked: Set<String> = ["-u", "--url", "-request", "--request", "-o", "-of"]
            guard !extraArgs.contains(where: { blocked.contains(optionName($0)) }) else {
                throw WorkbenchError.invalid("FFUF URL, raw request-file, and output-path overrides are blocked.")
            }

        case .subfinder:
            let blocked: Set<String> = ["-d", "-dL", "--domain", "--domain-list", "-o", "-oD"]
            guard !extraArgs.contains(where: { blocked.contains(optionName($0)) }) else {
                throw WorkbenchError.invalid("Subfinder domain overrides, input lists, and output overrides are blocked.")
            }

        case .gau:
            let blocked: Set<String> = ["-o", "--o", "--config"]
            for arg in extraArgs {
                guard arg.hasPrefix("-") else {
                    throw WorkbenchError.invalid("gau extra arguments cannot add positional domains.")
                }
                guard !blocked.contains(optionName(arg)) else {
                    throw WorkbenchError.invalid("gau output and config overrides are blocked.")
                }
            }

        case .httpx:
            let blocked: Set<String> = [
                "-u", "-target", "-l", "-list", "-request", "-request-raw",
                "-fr", "-fhr", "-follow-redirects", "-follow-host-redirects", "-l", "-L", "--follow-redirects",
                "-http-proxy", "-socks-proxy", "-r", "-resolvers", "-x", "-o"
            ]
            for arg in extraArgs {
                guard arg.hasPrefix("-") else {
                    throw WorkbenchError.invalid("httpx extra arguments cannot add positional targets.")
                }
                let opt = optionName(arg)
                guard !blocked.contains(opt), !blocked.contains(opt.lowercased()) else {
                    throw WorkbenchError.invalid("httpx target-list, redirect-following, proxy/resolver, method, and output overrides are blocked.")
                }
            }

        case .katana:
            let blocked: Set<String> = [
                "-u", "-list", "-l", "-resume", "-fs", "-field-scope", "-cs", "-crawl-scope",
                "-o", "-headless", "-hl", "-system-chrome", "-sc", "-proxy", "-r", "-resolvers"
            ]
            for arg in extraArgs {
                guard arg.hasPrefix("-") else {
                    throw WorkbenchError.invalid("Katana extra arguments cannot add positional URLs.")
                }
                let opt = optionName(arg).lowercased()
                guard !blocked.contains(opt) else {
                    throw WorkbenchError.invalid("Katana list, crawl-scope override, headless/browser, proxy/resolver, and output flags are blocked.")
                }
            }

        case .nuclei:
            let blocked: Set<String> = [
                "-u", "-target", "-l", "-list", "-code", "-headless", "-dast", "-fuzz",
                "-interactsh-url", "-iserver", "-proxy", "-p", "-r", "-resolvers",
                "-ev", "-env-vars", "-o", "-me", "-markdown-export"
            ]
            for arg in extraArgs {
                guard arg.hasPrefix("-") else {
                    throw WorkbenchError.invalid("Nuclei extra arguments cannot add positional targets.")
                }
                let opt = optionName(arg).lowercased()
                guard !blocked.contains(opt) else {
                    throw WorkbenchError.invalid("Nuclei target-list, code/headless execution, env-vars, proxy/resolver, unapproved interactsh, and output overrides are blocked.")
                }
            }

        case .dalfox:
            let blocked: Set<String> = ["file", "pipe", "sxss", "server", "-b", "--blind", "--proxy", "-o", "--output", "--found-action"]
            for arg in extraArgs {
                let opt = optionName(arg).lowercased()
                guard !blocked.contains(opt) else {
                    throw WorkbenchError.invalid("Dalfox bulk-file, blind-callback, proxy, found-action shell execution, and output overrides are blocked.")
                }
            }

        case .sqlmap:
            let blocked: Set<String> = [
                "-u", "--url", "-m", "-l", "-r", "-g", "-c",
                "--os-shell", "--os-pwn", "--os-cmd", "--os-bof", "--os-smbrelay",
                "--priv-esc", "--sql-shell", "--sql-query", "--sql-file",
                "--file-write", "--file-dest", "--file-read", "--udf-inject",
                "--reg-add", "--reg-del", "--reg-read", "--crawl", "--dump-all",
                "--proxy", "--tor", "--dns-domain", "--second-url", "--output-dir"
            ]
            for arg in extraArgs {
                let opt = optionName(arg).lowercased()
                guard arg.hasPrefix("-") else {
                    throw WorkbenchError.invalid("sqlmap extra arguments cannot add positional targets.")
                }
                if blocked.contains(opt) {
                    throw WorkbenchError.invalid("sqlmap target override, bulk-dump, proxy/OOB, file-system, and OS/SQL shell flags are blocked by Wampum policy.")
                }
                if opt == "--risk", arg != "--risk=1" {
                    throw WorkbenchError.invalid("sqlmap risk > 1 is blocked; Wampum permits non-destructive risk=1 verification only.")
                }
                if opt == "--level", arg != "--level=1" && arg != "--level=2" {
                    throw WorkbenchError.invalid("sqlmap level > 2 is blocked by Wampum noise/safety policy.")
                }
            }
        }
    }

    /// Recheck the frozen plan's declared target immediately before execution.
    public static func reauthorize(_ plan: Plan, scope: AuthorizedScope) throws {
        try scope.validate()
        guard !plan.receipt.targets.isEmpty else { throw WorkbenchError.invalid("Recon plan has no declared target.") }
        _ = try ToolScopeGate.authorize(targets: plan.receipt.targets, scope: scope)
    }
}

/// One path ffuf discovered: a lead (a reachable path), verified for impact before promotion.
public struct FfufResult: Codable, Equatable, Sendable {
    public let url: String
    public let status: Int
    public let length: Int
    public let input: String
}

/// Parses `ffuf -o out.json` output into discovered-path leads.
public enum FfufImport {
    public static func results(from data: Data) throws -> [FfufResult] {
        guard data.count <= 33_554_432 else { throw WorkbenchError.invalid("ffuf output exceeds 32 MB.") }
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw WorkbenchError.invalid("Not valid JSON. Use: ffuf -o out.json")
        }
        guard let results = root["results"] as? [[String: Any]] else {
            throw WorkbenchError.invalid("No results array (is this ffuf -o JSON output?).")
        }
        return results.compactMap { r in
            guard let url = r["url"] as? String else { return nil }
            let status = (r["status"] as? Int) ?? 0
            let length = (r["length"] as? Int) ?? 0
            var input = ""
            if let inputObj = r["input"] as? [String: Any] { input = (inputObj["FUZZ"] as? String) ?? (inputObj.values.first as? String) ?? "" }
            return FfufResult(url: url, status: status, length: length, input: input)
        }
    }

    public enum LeadConfidence: String, Codable, Sendable { case strong, moderate, weak }
    public struct Lead: Codable, Equatable, Sendable { public let result: FfufResult; public let confidence: LeadConfidence }

    public static func score(_ results: [FfufResult]) -> [Lead] {
        let total = results.count
        guard total > 0 else { return [] }
        var freq: [String: Int] = [:]
        for r in results { freq["\(r.status)\u{1}\(r.length)", default: 0] += 1 }
        return results.map { r in
            let f = freq["\(r.status)\u{1}\(r.length)"] ?? 1
            let dominant = f >= 5 && Double(f) / Double(total) >= 0.3
            let conf: LeadConfidence
            if dominant { conf = .weak }
            else if r.status == 401 || r.status == 403 { conf = .strong }
            else if (200..<300).contains(r.status) && f == 1 { conf = .strong }
            else { conf = .moderate }
            return Lead(result: r, confidence: conf)
        }
    }
}

/// One service nmap observed on a host.
public struct NmapResult: Codable, Equatable, Sendable {
    public let host: String
    public let address: String
    public let port: Int
    public let proto: String
    public let state: String
    public let service: String
    public let product: String
    public let osGuess: String
    public let scriptOutput: String
    public init(host: String, address: String, port: Int, proto: String, state: String, service: String, product: String, osGuess: String = "", scriptOutput: String = "") {
        self.host = host; self.address = address; self.port = port; self.proto = proto
        self.state = state; self.service = service; self.product = product
        self.osGuess = osGuess; self.scriptOutput = scriptOutput
    }
}

public enum NmapImport {
    public static func results(from data: Data) throws -> [NmapResult] {
        guard data.count <= 33_554_432 else { throw WorkbenchError.invalid("nmap output exceeds 32 MB.") }
        let firstByte = data.first(where: { $0 != 0x20 && $0 != 0x09 && $0 != 0x0a && $0 != 0x0d })
        if firstByte == UInt8(ascii: "<") { return try parseXML(data) }
        return try parseGreppable(data)
    }

    private static func parseXML(_ data: Data) throws -> [NmapResult] {
        let parser = XMLParser(data: data)
        parser.shouldResolveExternalEntities = false
        parser.externalEntityResolvingPolicy = .never
        let delegate = NmapXMLDelegate()
        parser.delegate = delegate
        guard parser.parse() else {
            throw WorkbenchError.invalid("Not valid nmap XML (-oX). " + (parser.parserError?.localizedDescription ?? ""))
        }
        guard delegate.sawHost else { throw WorkbenchError.invalid("No hosts found (is this nmap -oX XML output?).") }
        return delegate.results
    }

    private static func parseGreppable(_ data: Data) throws -> [NmapResult] {
        guard let text = String(data: data, encoding: .utf8) else { throw WorkbenchError.invalid("nmap greppable output is not UTF-8.") }
        var out: [NmapResult] = []
        var sawHost = false
        for rawLine in text.split(separator: "\n") {
            let line = String(rawLine)
            guard line.hasPrefix("Host:") else { continue }
            sawHost = true
            let fields = line.split(separator: "\t").map { $0.trimmingCharacters(in: .whitespaces) }
            var address = "", hostname = ""
            if let hostField = fields.first(where: { $0.hasPrefix("Host:") }) {
                let rest = hostField.dropFirst("Host:".count).trimmingCharacters(in: .whitespaces)
                if let paren = rest.firstIndex(of: "(") {
                    address = rest[..<paren].trimmingCharacters(in: .whitespaces)
                    hostname = String(rest[rest.index(after: paren)...].prefix(while: { $0 != ")" }))
                } else { address = rest }
            }
            guard let portsField = fields.first(where: { $0.hasPrefix("Ports:") }) else { continue }
            let portsStr = portsField.dropFirst("Ports:".count).trimmingCharacters(in: .whitespaces)
            for token in portsStr.split(separator: ",") {
                let parts = token.trimmingCharacters(in: .whitespaces).split(separator: "/", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 3, let port = Int(parts[0]) else { continue }
                let host = hostname.isEmpty ? address : hostname
                out.append(NmapResult(host: host, address: address, port: port, proto: parts[2],
                                      state: parts[1], service: parts.count > 4 ? parts[4] : "",
                                      product: parts.count > 6 ? parts[6] : ""))
            }
        }
        guard sawHost else { throw WorkbenchError.invalid("No 'Host:' lines (is this nmap -oG greppable output?).") }
        return out
    }
}

private final class NmapXMLDelegate: NSObject, XMLParserDelegate {
    var results: [NmapResult] = []
    var sawHost = false
    private var address = "", hostname = "", osGuess = ""
    private var port = 0, proto = "", state = "", service = "", product = "", scriptOutput = ""
    private var inPort = false
    private struct PendingPort { let port: Int, proto: String, state: String, service: String, product: String, scriptOutput: String }
    private var pending: [PendingPort] = []

    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?, qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
        switch elementName {
        case "host": sawHost = true; address = ""; hostname = ""; osGuess = ""; pending = []
        case "address":
            if (attributeDict["addrtype"] ?? "").hasPrefix("ipv"), let a = attributeDict["addr"] { address = a }
        case "hostname":
            if hostname.isEmpty, let n = attributeDict["name"] { hostname = n }
        case "port":
            inPort = true
            port = Int(attributeDict["portid"] ?? "") ?? 0; proto = attributeDict["protocol"] ?? ""
            state = ""; service = ""; product = ""; scriptOutput = ""
        case "state": state = attributeDict["state"] ?? ""
        case "service": service = attributeDict["name"] ?? ""; product = attributeDict["product"] ?? ""
        case "script":
            if inPort, let id = attributeDict["id"] {
                let out = (attributeDict["output"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let line = out.isEmpty ? id : "\(id): \(out)"
                scriptOutput += (scriptOutput.isEmpty ? "" : " | ") + line
            }
        case "osmatch":
            if osGuess.isEmpty, let n = attributeDict["name"] {
                let acc = attributeDict["accuracy"].map { " (\($0)%)" } ?? ""
                osGuess = n + acc
            }
        default: break
        }
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        switch elementName {
        case "port":
            inPort = false
            if port > 0 { pending.append(PendingPort(port: port, proto: proto, state: state, service: service, product: product, scriptOutput: scriptOutput)) }
        case "host":
            let h = hostname.isEmpty ? address : hostname
            for p in pending {
                results.append(NmapResult(host: h, address: address, port: p.port, proto: p.proto, state: p.state,
                                          service: p.service, product: p.product, osGuess: osGuess, scriptOutput: p.scriptOutput))
            }
            pending = []
        default: break
        }
    }
}

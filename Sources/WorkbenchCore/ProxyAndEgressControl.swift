import Foundation

// MARK: - 1. Proxychains-NG Egress Redirection

/// Integrates `proxychains-ng` (`proxychains4`) egress routing around operator-approved `ReconControl.Plan`s.
/// Generates a strict, no-fallback `proxychains.conf` (`strict_chain` + `proxy_dns`) inside the case directory.
public enum ProxychainsControl {
    public static func detect(customToolsDirectory: String? = nil) -> URL? {
        ReconControl.detectAnyBinary("proxychains4", customToolsDirectory: customToolsDirectory)
            ?? ReconControl.detectAnyBinary("proxychains", customToolsDirectory: customToolsDirectory)
    }

    public static func renderConfig(proxy: ProxySpec) throws -> String {
        let chainType: String
        switch proxy.scheme {
        case "socks5": chainType = "socks5"
        case "http": chainType = "http"
        default:
            throw WorkbenchError.invalid("Proxychains-NG supports socks5:// or http:// upstream proxies (got \(proxy.scheme)://).")
        }
        // proxychains-ng expects IP literals in [ProxyList]; resolve loopback aliases deterministically.
        let hostIP: String
        if proxy.host == "localhost" {
            hostIP = "127.0.0.1"
        } else {
            // Require numeric IPv4/IPv6 literal so proxychains config cannot trigger unproxied DNS resolution.
            let allowedChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF.:")
            guard proxy.host.unicodeScalars.allSatisfy({ allowedChars.contains($0) }) else {
                throw WorkbenchError.invalid("Proxychains upstream host must be an IP literal or localhost (e.g. socks5://127.0.0.1:9050).")
            }
            hostIP = proxy.host
        }

        return """
        strict_chain
        proxy_dns
        remote_dns_subnet 224
        tcp_read_time_out 15000
        tcp_connect_time_out 8000
        [ProxyList]
        \(chainType) \(hostIP) \(proxy.port)
        """
    }

    public static func wrap(
        plan: ReconControl.Plan,
        proxychainsExecutable: URL,
        proxyString: String,
        directory: URL
    ) throws -> ReconControl.Plan {
        let spec = try ProxySpec(proxyString)
        let confText = try renderConfig(proxy: spec)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let confURL = directory.appendingPathComponent("proxychains-\(plan.receipt.id.uuidString).conf")
        try Data(confText.utf8).write(to: confURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: confURL.path)

        let wrappedArgs = ["-q", "-f", confURL.path, plan.executable.path] + plan.arguments
        let cmd = try CommandPlan.ownedTool(executable: proxychainsExecutable, arguments: wrappedArgs)
        var updatedReceipt = ToolReceipt(
            tool: plan.receipt.tool,
            action: plan.receipt.action,
            targets: plan.receipt.targets,
            argument: ([proxychainsExecutable.path] + wrappedArgs).joined(separator: " "),
            detail: plan.receipt.detail + " Routed via Proxychains-NG (\(spec.description), strict_chain + proxy_dns)."
        )
        updatedReceipt.toolVersion = plan.receipt.toolVersion ?? ReconControl.passiveVersion(for: proxychainsExecutable)
        return ReconControl.Plan(
            tool: plan.tool,
            executable: cmd.executable,
            arguments: cmd.arguments,
            receipt: updatedReceipt,
            outputFile: plan.outputFile,
            egressProxy: spec.description
        )
    }
}

// MARK: - 2. Caido & mitmproxy Workflows

private final class LoopbackNoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

///Sanitized HTTP proxy capture entry shared by Caido and mitmproxy imports.
public struct ProxyTrafficLead: Codable, Equatable, Sendable {
    public let source: String     // "caido" or "mitmproxy"
    public let host: String
    public let scheme: String
    public let port: Int
    public let method: String
    public let pathShape: String
    public let statusCode: Int?

    public var displayTarget: String {
        let defaultPort = scheme == "https" ? 443 : 80
        let portSuffix = port == defaultPort ? "" : ":\(port)"
        return "\(method) \(scheme)://\(host)\(portSuffix)\(pathShape)"
    }
}

/// Drives a local Caido instance (loopback GraphQL API on `127.0.0.1:8080`) and imports saved Caido
/// JSON/JSONL/HAR exports into scope-checked, query/body-redacted `ProxyTrafficLead` records.
public actor CaidoClient {
    public struct SyncFailure: LocalizedError, Sendable {
        public let receipt: ToolReceipt
        public let reason: String
        public var errorDescription: String? { reason }
    }

    public let base: URL
    private let bearerToken: String?
    private let guardrail: NetworkGuard

    public static func loopbackSessionConfiguration() -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.urlCredentialStorage = nil
        cfg.connectionProxyDictionary = [:]
        cfg.proxyConfigurations = []
        return cfg
    }

    public init(base: URL = URL(string: "http://127.0.0.1:8080")!, bearerToken: String? = nil, guardrail: NetworkGuard = NetworkGuard()) throws {
        guard NetworkGuard.isLoopback(base) else {
            throw WorkbenchError.invalid("Caido GraphQL endpoint must be a loopback address (http://127.0.0.1:PORT).")
        }
        self.base = base
        self.bearerToken = bearerToken?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.guardrail = guardrail
    }

    public static func detectCLI(customToolsDirectory: String? = nil) -> URL? {
        ReconControl.detectAnyBinary("caido-cli", customToolsDirectory: customToolsDirectory)
            ?? ReconControl.detectAnyBinary("caido", customToolsDirectory: customToolsDirectory)
    }

    /// Push the active case's authorized hosts into Caido as a read/capture scope preset over loopback GraphQL.
    public func syncScope(name: String, scope: AuthorizedScope) async throws -> ToolReceipt {
        try scope.validate()
        guard !scope.entries.isEmpty else {
            throw WorkbenchError.invalid("Define at least one authorized host in the case contract before syncing Caido scope.")
        }
        let endpoint = base.appendingPathComponent("graphql")
        var receipt = ToolReceipt(
            tool: "caido",
            action: "sync-scope",
            targets: scope.entries + scope.allowedCIDRs,
            argument: "Caido createScope(\(name)) allowlist=\(scope.entries.count) host(s) [token redacted]",
            operatorDecision: .operatorInitiated,
            toolVersion: Self.detectCLI().flatMap(ReconControl.passiveVersion)
        )
        try await guardrail.authorize(endpoint, component: "Caido GraphQL", operation: "sync scope \(name)")

        let query = """
        mutation CreateWampumScope($input: CreateScopeInput!) {
          createScope(input: $input) { scope { id name allowlist } }
        }
        """
        let payloadObj: [String: Any] = [
            "query": query,
            "variables": [
                "input": [
                    "name": String(name.prefix(64)),
                    "allowlist": scope.entries + scope.allowedCIDRs,
                    "denylist": AuthorizedScope.protectedTLDSuffixes.map { "*\($0)" }
                ]
            ]
        ]
        let payload = try JSONSerialization.data(withJSONObject: payloadObj)
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.httpBody = payload
        req.timeoutInterval = 15
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let token = bearerToken, !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        let cfg = Self.loopbackSessionConfiguration()
        let session = URLSession(configuration: cfg, delegate: LoopbackNoRedirects(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        let data: Data
        let resp: URLResponse
        do {
            (data, resp) = try await session.data(for: req)
        } catch {
            receipt.outcome = .unknown
            receipt.detail = "Caido loopback transport failed after sending scope mutation; Caido state is unknown (\(error.localizedDescription))."
            throw SyncFailure(receipt: receipt, reason: receipt.detail)
        }
        guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
            receipt.outcome = .failed
            receipt.resultSHA256 = ToolReceipt.hash(data)
            receipt.detail = "Caido loopback GraphQL returned HTTP \(code)."
            throw SyncFailure(receipt: receipt, reason: receipt.detail)
        }
        receipt.outcome = .succeeded
        receipt.resultSHA256 = ToolReceipt.hash(data)
        receipt.detail = "Synced \(scope.entries.count + scope.allowedCIDRs.count) authorized target(s) + protected-TLD denylist to local Caido."
        return receipt
    }
}

public enum ProxyExportImport {
    public static let maxInputBytes = 33_554_432
    public static let maxResults = 5_000

    /// Parse Caido JSON/HAR or mitmproxy JSONL exported flows, rejecting out-of-scope hosts
    /// and discarding headers, cookies, queries, and request/response bodies.
    public static func results(from data: Data, source: String, scope: AuthorizedScope) throws -> [ProxyTrafficLead] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("\(source) export exceeds 32 MB; narrow the export before importing.")
        }
        try scope.validate()
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("\(source) export must be UTF-8.")
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        var rawItems: [[String: Any]] = []
        if let parsed = try? JSONSerialization.jsonObject(with: Data(trimmed.utf8)) {
            if let array = parsed as? [[String: Any]] {
                rawItems = array
            } else if let dict = parsed as? [String: Any] {
                if let log = dict["log"] as? [String: Any], let entries = log["entries"] as? [[String: Any]] {
                    // HAR 1.2 format (Caido / mitmproxy HAR export)
                    rawItems = entries
                } else if let flows = dict["flows"] as? [[String: Any]] {
                    rawItems = flows
                } else if let requests = dict["requests"] as? [[String: Any]] {
                    rawItems = requests
                } else {
                    rawItems = [dict]
                }
            } else {
                throw WorkbenchError.invalid("Unsupported \(source) JSON structure.")
            }
        } else {
            // JSONL (one JSON flow object per line)
            for (idx, lineSub) in trimmed.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                let line = lineSub.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !line.isEmpty else { continue }
                guard let obj = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
                    throw WorkbenchError.invalid("Invalid \(source) JSONL at line \(idx + 1).")
                }
                rawItems.append(obj)
            }
        }

        guard rawItems.count <= maxResults else {
            throw WorkbenchError.invalid("\(source) export exceeds \(maxResults) records.")
        }

        let allowedMethods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
        var leads: [ProxyTrafficLead] = []
        var seen = Set<String>()

        for (index, item) in rawItems.enumerated() {
            let lineNum = index + 1
            let reqDict = item["request"] as? [String: Any]
            let respDict = item["response"] as? [String: Any]

            let rawURL: String? = (reqDict?["url"] as? String)
                ?? (item["url"] as? String)
                ?? {
                    guard let host = (reqDict?["host"] as? String) ?? (item["host"] as? String) else { return nil }
                    let scheme = ((reqDict?["scheme"] as? String) ?? (item["isTls"] as? Bool == true ? "https" : "https")).lowercased()
                    let path = (reqDict?["path"] as? String) ?? (item["path"] as? String) ?? "/"
                    if let port = (reqDict?["port"] as? Int) ?? (item["port"] as? Int) {
                        return "\(scheme)://\(host):\(port)\(path.hasPrefix("/") ? path : "/" + path)"
                    }
                    return "\(scheme)://\(host)\(path.hasPrefix("/") ? path : "/" + path)"
                }()

            guard let targetURL = rawURL else {
                throw WorkbenchError.invalid("\(source) record \(lineNum) is missing a URL or host.")
            }
            let scoped = try OfflineReportImportSupport.scopedTarget(targetURL, source: source, line: lineNum, scope: scope)
            let rawMethod = ((reqDict?["method"] as? String) ?? (item["method"] as? String) ?? "GET").uppercased()
            let method = allowedMethods.contains(rawMethod) ? rawMethod : "GET"
            let rawStatus = respDict?["status"] ?? respDict?["status_code"] ?? item["status_code"] ?? item["statusCode"]
            let status = try OfflineReportImportSupport.statusCode(rawStatus, source: source, line: lineNum)

            let dedupKey = "\(method)|\(scoped.scheme)|\(scoped.host)|\(scoped.port)|\(scoped.pathShape)|\(status ?? 0)"
            if seen.insert(dedupKey).inserted {
                leads.append(ProxyTrafficLead(
                    source: source,
                    host: scoped.host,
                    scheme: scoped.scheme,
                    port: scoped.port,
                    method: method,
                    pathShape: scoped.pathShape,
                    statusCode: status
                ))
            }
        }
        return leads
    }
}

/// Scope-gated `mitmdump` owned-process controller for loopback HTTP capture.
public enum MitmproxyControl {
    public struct Plan: Sendable {
        public let executable: URL
        public let arguments: [String]
        public let listenPort: Int
        public let flowFile: URL
        public let receipt: ToolReceipt
    }

    public static func detect(customToolsDirectory: String? = nil) -> URL? {
        ReconControl.detectAnyBinary("mitmdump", customToolsDirectory: customToolsDirectory)
    }

    public static func plan(
        executable: URL,
        listenPort: Int = 8082,
        scope: AuthorizedScope,
        flowFile: URL
    ) throws -> Plan {
        try scope.validate()
        guard !scope.entries.isEmpty else {
            throw WorkbenchError.invalid("Define in-scope hosts before launching mitmdump capture.")
        }
        guard (1024...65_535).contains(listenPort) else {
            throw WorkbenchError.invalid("mitmdump loopback port must be between 1024 and 65535.")
        }

        // Build mitmproxy domain filter so only in-scope hosts are recorded to disk.
        let regexParts = scope.entries.map { entry -> String in
            let clean = entry.hasPrefix("*.") ? String(entry.dropFirst(2)) : (entry.hasPrefix(".") ? String(entry.dropFirst()) : entry)
            return NSRegularExpression.escapedPattern(for: clean)
        }
        let filterExpr = "~d (" + regexParts.joined(separator: "|") + ")"
        let argv = [
            "--listen-host", "127.0.0.1",
            "--listen-port", String(listenPort),
            "--set", "block_global=true",
            "--set", "flow_detail=1",
            "-w", flowFile.path,
            filterExpr
        ]
        let cmd = try CommandPlan.ownedTool(executable: executable, arguments: argv)
        let receipt = ToolReceipt(
            tool: "mitmdump",
            action: "capture",
            targets: scope.entries,
            argument: ([executable.path] + argv).joined(separator: " "),
            detail: "Loopback mitmdump listener on 127.0.0.1:\(listenPort) filtered to in-scope RoE hosts.",
            toolVersion: ReconControl.passiveVersion(for: executable)
        )
        return Plan(executable: cmd.executable, arguments: cmd.arguments, listenPort: listenPort, flowFile: flowFile, receipt: receipt)
    }
}

// MARK: - 3. Interactsh Out-of-Band (OOB) Callback Workflow

public struct InteractshInteraction: Codable, Equatable, Sendable {
    public let proto: String
    public let uniqueID: String
    public let remoteAddress: String
    public let timestamp: String
}

/// Manages operator-approved `interactsh-client` sessions for blind SSRF/OOB verification.
/// Explicitly warns and gates external callback server usage via `AuthorizedScope` + operator review.
public enum InteractshControl {
    public struct Plan: Sendable {
        public let executable: URL
        public let arguments: [String]
        public let outputFile: URL
        public let callbackServer: String
        public let receipt: ToolReceipt
    }

    public static func detect(customToolsDirectory: String? = nil) -> URL? {
        ReconControl.detectAnyBinary("interactsh-client", customToolsDirectory: customToolsDirectory)
    }

    public static func plan(
        executable: URL,
        inScopeTarget: String,
        callbackServer: String,
        pollSeconds: Int = 5,
        outputFile: URL,
        scope: AuthorizedScope
    ) throws -> Plan {
        try scope.validate()
        let authorizedHosts = try ToolScopeGate.authorize(targets: [inScopeTarget], scope: scope)
        guard let targetHost = authorizedHosts.first else {
            throw WorkbenchError.invalid("Declare the in-scope target that will trigger OOB callbacks.")
        }

        let cleanServer = AuthorizedScope.normalize(callbackServer)
        guard !cleanServer.isEmpty, cleanServer.contains("."), !AuthorizedScope.isProtectedGovernmentTLD(cleanServer),
              cleanServer.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }) else {
            throw WorkbenchError.invalid("Specify a valid self-hosted or approved Interactsh server hostname (e.g. oob.internal.test).")
        }
        let clampedPoll = max(5, min(pollSeconds, 60))
        let argv = [
            "-server", cleanServer,
            "-json",
            "-pi", String(clampedPoll),
            "-n", "1",
            "-o", outputFile.path
        ]
        let cmd = try CommandPlan.ownedTool(executable: executable, arguments: argv)
        let receipt = ToolReceipt(
            tool: "interactsh-client",
            action: "oob-listen",
            targets: [targetHost],
            argument: ([executable.path] + argv).joined(separator: " "),
            detail: "External OOB callback client polling \(cleanServer) for authorized target \(targetHost); raw request payloads stripped on import.",
            toolVersion: ReconControl.passiveVersion(for: executable)
        )
        return Plan(executable: cmd.executable, arguments: cmd.arguments, outputFile: outputFile, callbackServer: cleanServer, receipt: receipt)
    }

    /// Sanitize `interactsh-client -json` JSONL output, retaining only protocol, correlation ID prefix,
    /// remote IP, and timestamp — discarding raw HTTP/SMTP/DNS payloads.
    public static func parseInteractions(from data: Data) throws -> [InteractshInteraction] {
        guard data.count <= 16_777_216 else {
            throw WorkbenchError.invalid("Interactsh output exceeds 16 MB.")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("Interactsh output must be UTF-8.")
        }
        var results: [InteractshInteraction] = []
        for (idx, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            guard results.count < 5_000 else {
                throw WorkbenchError.invalid("Interactsh output exceeds 5,000 interactions.")
            }
            guard let obj = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
                throw WorkbenchError.invalid("Invalid Interactsh JSONL at line \(idx + 1).")
            }
            let proto = ((obj["protocol"] as? String) ?? "unknown").lowercased()
            let allowedProtos: Set<String> = ["dns", "http", "https", "smtp", "smtps", "ldap", "ftp", "smb", "responder"]
            let safeProto = allowedProtos.contains(proto) ? proto : "unknown"
            let rawID = (obj["unique-id"] as? String) ?? (obj["full-id"] as? String) ?? "unknown"
            let safeID = String(rawID.prefix(48).filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") })
            let rawRemote = (obj["remote-address"] as? String) ?? "unknown"
            let safeRemote = String(rawRemote.prefix(64).filter { $0.isASCII && ($0.isNumber || $0 == "." || $0 == ":" || ("a"..."f").contains($0) || ("A"..."F").contains($0)) })
            let rawTS = (obj["timestamp"] as? String) ?? ""
            let safeTS = String(rawTS.prefix(40).filter { $0.isASCII && !$0.isNewline })
            results.append(InteractshInteraction(
                proto: safeProto,
                uniqueID: safeID.isEmpty ? "unknown" : safeID,
                remoteAddress: safeRemote.isEmpty ? "unknown" : safeRemote,
                timestamp: safeTS
            ))
        }
        return results
    }
}

// MARK: - 4. Sanitized sqlmap Lead Parser

public struct SqlmapLead: Codable, Equatable, Sendable {
    public let host: String
    public let parameter: String
    public let technique: String
    public let dbms: String
}

public enum SqlmapImport {
    /// Extracts only parameter name, injection technique category, and DBMS family from bounded sqlmap stdout,
    /// discarding payloads, queries, banners, and any data excerpts. All leads remain review-only (`sourceReport`).
    public static func parseLeads(from logData: Data, targetHost: String, scope: AuthorizedScope) throws -> [SqlmapLead] {
        guard logData.count <= 16_777_216 else { throw WorkbenchError.invalid("sqlmap log exceeds 16 MB.") }
        _ = try ToolScopeGate.authorize(targets: [targetHost], scope: scope)
        guard let text = String(data: logData, encoding: .utf8) else {
            throw WorkbenchError.invalid("sqlmap output is not UTF-8.")
        }
        var currentParam = ""
        var currentTypes: [String] = []
        var dbms = "unknown"
        var leads: [SqlmapLead] = []

        for rawLine in text.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("Parameter:") {
                let rest = line.dropFirst("Parameter:".count).trimmingCharacters(in: .whitespaces)
                let token = rest.split(separator: " ").first.map(String.init) ?? "unknown"
                currentParam = String(token.prefix(64).filter { $0.isASCII && ($0.isLetter || $0.isNumber || "_-[]".contains($0)) })
                currentTypes = []
            } else if line.hasPrefix("Type:"), !currentParam.isEmpty {
                let kind = line.dropFirst("Type:".count).trimmingCharacters(in: .whitespaces)
                let cleanKind = String(kind.prefix(48).filter { $0.isASCII && ($0.isLetter || $0.isNumber || " -".contains($0)) })
                if !cleanKind.isEmpty { currentTypes.append(cleanKind) }
            } else if line.lowercased().hasPrefix("back-end dbms:") {
                let rawDBMS = line.dropFirst("back-end dbms:".count).trimmingCharacters(in: .whitespaces)
                dbms = String(rawDBMS.prefix(40).filter { $0.isASCII && ($0.isLetter || $0.isNumber || " ._+-".contains($0)) })
            }
            if !currentParam.isEmpty && !currentTypes.isEmpty && line.hasPrefix("---") {
                for t in currentTypes {
                    leads.append(SqlmapLead(host: targetHost.lowercased(), parameter: currentParam, technique: t, dbms: dbms))
                }
                currentParam = ""
                currentTypes = []
            }
        }
        if !currentParam.isEmpty && !currentTypes.isEmpty {
            for t in currentTypes {
                leads.append(SqlmapLead(host: targetHost.lowercased(), parameter: currentParam, technique: t, dbms: dbms))
            }
        }
        return leads
    }
}

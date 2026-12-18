import Foundation

/// One scanner whose saved output can be normalized into a `ScanCorpus`.
public enum ScanSourceTool: String, Codable, CaseIterable, Hashable, Sendable {
    case nuclei
    case nmap
    case ffuf
    case katana
    case httpx
}

/// A saved scanner output. Ingestion is strictly offline: no scanner is executed and no
/// network request is made.
public struct ScanSource: Sendable {
    public let tool: ScanSourceTool
    public let data: Data
    public let label: String

    public init(tool: ScanSourceTool, data: Data, label: String = "") {
        self.tool = tool
        self.data = data
        self.label = label
    }
}

/// A normalized HTTP origin: scheme + host + port, with no path, query, or credentials.
public struct ScanOrigin: Codable, Equatable, Hashable, Sendable {
    public let scheme: String
    public let host: String
    public let port: Int

    public init(scheme: String, host: String, port: Int) {
        self.scheme = scheme
        self.host = host
        self.port = port
    }

    public var display: String {
        let displayHost = host.contains(":") ? "[\(host)]" : host
        let defaultPort = scheme == "https" ? 443 : 80
        return port == defaultPort ? "\(scheme)://\(displayHost)" : "\(scheme)://\(displayHost):\(port)"
    }
}

/// A host observed by at least one tool. Sources are sorted for deterministic output.
public struct ScanAsset: Codable, Equatable, Hashable, Sendable {
    public let host: String
    public let sources: [ScanSourceTool]

    public init(host: String, sources: [ScanSourceTool]) {
        self.host = host
        self.sources = sources
    }
}

/// One TCP/UDP service observed by nmap. `address` keeps the observed IP so CIDR-authorized
/// hostnames remain attributable without creating a second graph host.
public struct ScanService: Codable, Equatable, Hashable, Sendable {
    public let host: String
    public let address: String
    public let port: Int
    public let proto: String
    public let state: String
    public let service: String
    public let product: String
    public let sources: [ScanSourceTool]

    public init(
        host: String,
        address: String,
        port: Int,
        proto: String,
        state: String,
        service: String,
        product: String,
        sources: [ScanSourceTool]
    ) {
        self.host = host
        self.address = address
        self.port = port
        self.proto = proto
        self.state = state
        self.service = service
        self.product = product
        self.sources = sources
    }

    public var isOpen: Bool { state.lowercased() == "open" }

    public var isNonStandardPort: Bool { port != 80 && port != 443 }

    public var isHTTPService: Bool {
        let haystack = "\(service) \(product)".lowercased()
        return ["http", "www", "web", "proxy", "nginx", "apache", "iis", "tomcat", "jetty", "caddy"]
            .contains { haystack.contains($0) }
    }
}

/// A sanitized endpoint shape. Query strings, credential values, and raw responses never
/// survive ingestion; `pathShape` uses `{redacted}` for numeric/UUID/token segments.
public struct ScanEndpoint: Codable, Equatable, Hashable, Sendable {
    public let host: String
    public let scheme: String
    public let port: Int
    public let pathShape: String
    public let methods: [String]
    public let statusCodes: [Int]
    public let sources: [ScanSourceTool]

    public init(
        host: String,
        scheme: String,
        port: Int,
        pathShape: String,
        methods: [String],
        statusCodes: [Int],
        sources: [ScanSourceTool]
    ) {
        self.host = host
        self.scheme = scheme
        self.port = port
        self.pathShape = pathShape
        self.methods = methods
        self.statusCodes = statusCodes
        self.sources = sources
    }

    public var origin: ScanOrigin {
        ScanOrigin(scheme: scheme, host: host, port: port)
    }

    public var display: String {
        "\(origin.display)\(pathShape)"
    }

    public var isGated: Bool {
        statusCodes.contains(401) || statusCodes.contains(403)
    }

    /// `{redacted}` is emitted for numeric, UUID, long-token, and sensitive-label path segments,
    /// so it marks a path-parameterized endpoint without retaining the original value.
    public var isPathParameterized: Bool {
        pathShape.contains("{redacted}")
    }
}

/// A query or path parameter name. Values are never retained.
public struct ScanParameter: Codable, Equatable, Hashable, Sendable {
    public enum Location: String, Codable, Equatable, Hashable, Sendable {
        case query
        case path
    }

    public let host: String
    public let scheme: String
    public let port: Int
    public let pathShape: String
    public let name: String
    public let location: Location
    public let sources: [ScanSourceTool]

    public init(
        host: String,
        scheme: String,
        port: Int,
        pathShape: String,
        name: String,
        location: Location,
        sources: [ScanSourceTool]
    ) {
        self.host = host
        self.scheme = scheme
        self.port = port
        self.pathShape = pathShape
        self.name = name
        self.location = location
        self.sources = sources
    }
}

/// A Nuclei template match. Severity remains an unverified scanner triage label.
public struct ScanFinding: Codable, Equatable, Sendable {
    public let host: String
    public let scheme: String
    public let port: Int
    public let pathShape: String
    public let templateID: String
    public let name: String?
    public let severity: NucleiResult.Severity
    public let source: ScanSourceTool

    public init(
        host: String,
        scheme: String,
        port: Int,
        pathShape: String,
        templateID: String,
        name: String?,
        severity: NucleiResult.Severity,
        source: ScanSourceTool
    ) {
        self.host = host
        self.scheme = scheme
        self.port = port
        self.pathShape = pathShape
        self.templateID = templateID
        self.name = name
        self.severity = severity
        self.source = source
    }

    public var endpoint: ScanEndpoint {
        ScanEndpoint(
            host: host,
            scheme: scheme,
            port: port,
            pathShape: pathShape,
            methods: [],
            statusCodes: [],
            sources: [source]
        )
    }
}

/// Normalized, deduplicated observations from one or more saved scanner outputs.
public struct ScanCorpus: Codable, Equatable, Sendable {
    public let assets: [ScanAsset]
    public let services: [ScanService]
    public let endpoints: [ScanEndpoint]
    public let parameters: [ScanParameter]
    public let findings: [ScanFinding]

    public init(
        assets: [ScanAsset],
        services: [ScanService],
        endpoints: [ScanEndpoint],
        parameters: [ScanParameter],
        findings: [ScanFinding]
    ) {
        self.assets = assets
        self.services = services
        self.endpoints = endpoints
        self.parameters = parameters
        self.findings = findings
    }

    public var hosts: [String] { assets.map(\.host) }

    /// Every host mentioned by any observation, sorted. Used by correlation so a manually
    /// assembled corpus without an explicit asset list still evaluates.
    public var allHosts: [String] {
        Set(
            assets.map(\.host) +
                services.map(\.host) +
                endpoints.map(\.host) +
                parameters.map(\.host) +
                findings.map(\.host)
        ).sorted()
    }

    public var observationCount: Int {
        services.count + endpoints.count + parameters.count + findings.count
    }

    public func services(for host: String) -> [ScanService] {
        services.filter { $0.host == host }
    }

    public func endpoints(for host: String) -> [ScanEndpoint] {
        endpoints.filter { $0.host == host }
    }

    public func parameters(for host: String) -> [ScanParameter] {
        parameters.filter { $0.host == host }
    }

    public func findings(for host: String) -> [ScanFinding] {
        findings.filter { $0.host == host }
    }

    public func parameters(for endpoint: ScanEndpoint) -> [ScanParameter] {
        parameters.filter {
            $0.host == endpoint.host && $0.scheme == endpoint.scheme &&
                $0.port == endpoint.port && $0.pathShape == endpoint.pathShape
        }
    }
}

/// Offline, scope-gated, bounded ingestion for Nuclei, Nmap, ffuf, Katana, and HTTPX.
///
/// This is the correlation-oriented layer: it retains sanitized ports, path shapes, and
/// parameter names, but never raw requests, responses, headers, query values, or bodies.
/// The per-tool `*Import` types remain the app's minimal privacy-first importers.
///
/// Parsing is line-oriented for JSONL and streaming for Nmap XML. Each source is capped at
/// 32 MB / 5,000 raw records and the combined corpus at 20,000 raw records. Every observed
/// host is authorized through `AuthorizedScope`; an out-of-scope record fails the whole
/// ingestion rather than partially importing.
public enum ScanIngest {
    public static let maxInputBytes = 33_554_432
    public static let maxRecordsPerSource = 5_000
    public static let maxTotalRecords = 20_000

    public static func corpus(from sources: [ScanSource], scope: AuthorizedScope) throws -> ScanCorpus {
        guard !sources.isEmpty else {
            throw WorkbenchError.invalid("No scanner outputs were provided for ingestion.")
        }
        try scope.validate()

        let builder = Builder()
        for source in sources {
            guard source.data.count <= maxInputBytes else {
                throw WorkbenchError.invalid("\(source.tool.rawValue) output exceeds 32 MB; narrow the report before importing.")
            }
            let remaining = maxTotalRecords - builder.rawRecordCount
            guard remaining > 0 else {
                throw WorkbenchError.invalid("Combined scan corpus exceeds \(maxTotalRecords) records; narrow the reports before importing.")
            }
            let limit = min(maxRecordsPerSource, remaining)
            switch source.tool {
            case .nuclei:
                try parseNuclei(source, scope: scope, limit: limit, builder: builder)
            case .nmap:
                try parseNmap(source, scope: scope, limit: limit, builder: builder)
            case .ffuf:
                try parseFfuf(source, scope: scope, limit: limit, builder: builder)
            case .katana:
                try parseKatana(source, scope: scope, limit: limit, builder: builder)
            case .httpx:
                try parseHTTPX(source, scope: scope, limit: limit, builder: builder)
            }
        }
        return builder.build()
    }

    // MARK: - Tool parsers

    private static func parseNuclei(_ source: ScanSource, scope: AuthorizedScope, limit: Int, builder: Builder) throws {
        try forEachLine(in: source.data) { lineNumber, lineData in
            guard let item = try jsonObject(lineData, tool: source.tool, lineNumber: lineNumber) else { return }
            try builder.consumeRecord(tool: .nuclei, limit: limit)

            let rawTarget = firstString(item, keys: ["matched-at", "host", "url"])
            guard let rawTarget else {
                throw WorkbenchError.invalid("Nuclei JSONL line \(lineNumber) has no matched-at URL or host.")
            }
            let schemeHint = (item["scheme"] as? String)?.lowercased()
            let target = try scopedTarget(rawTarget, schemeHint: schemeHint, source: "Nuclei JSONL", line: lineNumber, scope: scope)

            let templateID = sanitized(firstString(item, keys: ["template-id", "template_id"]) ?? "", limit: 200)
            guard !templateID.isEmpty else {
                throw WorkbenchError.invalid("Nuclei JSONL line \(lineNumber) has no template ID.")
            }
            let info = item["info"] as? [String: Any]
            let rawSeverity = (info?["severity"] as? String)?.lowercased() ?? "unknown"
            let severity = NucleiResult.Severity(rawValue: rawSeverity) ?? .unknown
            let name = (info?["name"] as? String).map { sanitized($0, limit: 160) }.flatMap { $0.isEmpty ? nil : $0 }

            builder.addAsset(target.host, source: .nuclei)
            builder.addEndpoint(target: target, method: nil, statusCode: nil, source: .nuclei)
            builder.addQueryParameters(from: rawTarget, target: target, schemeHint: schemeHint, source: .nuclei)
            builder.addFinding(
                target: target,
                templateID: templateID,
                name: name,
                severity: severity,
                source: .nuclei
            )
        }
    }

    private static func parseHTTPX(_ source: ScanSource, scope: AuthorizedScope, limit: Int, builder: Builder) throws {
        try forEachLine(in: source.data) { lineNumber, lineData in
            guard let item = try jsonObject(lineData, tool: source.tool, lineNumber: lineNumber) else { return }
            try builder.consumeRecord(tool: .httpx, limit: limit)

            let rawTarget = firstString(item, keys: ["url", "input", "host"])
            guard let rawTarget else {
                throw WorkbenchError.invalid("httpx JSONL line \(lineNumber) has no URL, input, or host.")
            }
            let schemeHint = (item["scheme"] as? String)?.lowercased()
            let target = try scopedTarget(rawTarget, schemeHint: schemeHint, source: "httpx JSONL", line: lineNumber, scope: scope)
            let statusCode = try OfflineReportImportSupport.statusCode(
                item["status_code"], source: "httpx JSONL", line: lineNumber
            )

            builder.addAsset(target.host, source: .httpx)
            builder.addEndpoint(target: target, method: nil, statusCode: statusCode, source: .httpx)
            builder.addQueryParameters(from: rawTarget, target: target, schemeHint: schemeHint, source: .httpx)
        }
    }

    private static func parseKatana(_ source: ScanSource, scope: AuthorizedScope, limit: Int, builder: Builder) throws {
        try forEachLine(in: source.data) { lineNumber, lineData in
            guard let item = try jsonObject(lineData, tool: source.tool, lineNumber: lineNumber) else { return }
            try builder.consumeRecord(tool: .katana, limit: limit)

            guard let request = item["request"] as? [String: Any] else {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) has no request metadata.")
            }
            guard let rawEndpoint = request["endpoint"] as? String else {
                throw WorkbenchError.invalid("Katana JSONL line \(lineNumber) has no request endpoint.")
            }
            let target = try scopedTarget(rawEndpoint, schemeHint: nil, source: "Katana JSONL", line: lineNumber, scope: scope)

            let method = sanitizedMethod(request["method"])
            let response = item["response"] as? [String: Any]
            let statusCode = try OfflineReportImportSupport.statusCode(
                response?["status_code"], source: "Katana JSONL", line: lineNumber
            )

            builder.addAsset(target.host, source: .katana)
            builder.addEndpoint(target: target, method: method, statusCode: statusCode, source: .katana)
            builder.addQueryParameters(from: rawEndpoint, target: target, schemeHint: nil, source: .katana)
        }
    }

    private static func parseFfuf(_ source: ScanSource, scope: AuthorizedScope, limit: Int, builder: Builder) throws {
        guard let root = (try? JSONSerialization.jsonObject(with: source.data)) as? [String: Any] else {
            throw WorkbenchError.invalid("Not valid ffuf JSON. Use: ffuf -o out.json")
        }
        guard let results = root["results"] as? [[String: Any]] else {
            throw WorkbenchError.invalid("No results array (is this ffuf -o JSON output?).")
        }

        var parsed: [(result: FfufResult, target: ScopedReportTarget, statusCode: Int?)] = []
        parsed.reserveCapacity(results.count)
        for (index, result) in results.enumerated() {
            let lineNumber = index + 1
            try builder.consumeRecord(tool: .ffuf, limit: limit)
            guard let rawURL = result["url"] as? String, !rawURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw WorkbenchError.invalid("ffuf JSON result \(lineNumber) has no URL.")
            }
            let target = try scopedTarget(rawURL, schemeHint: nil, source: "ffuf JSON", line: lineNumber, scope: scope)
            let statusCode = try OfflineReportImportSupport.statusCode(
                result["status"], source: "ffuf JSON", line: lineNumber
            )
            let length = (result["length"] as? Int) ?? 0
            var input = ""
            if let inputObject = result["input"] as? [String: Any] {
                input = (inputObject["FUZZ"] as? String) ?? (inputObject.values.first as? String) ?? ""
            }
            parsed.append((
                FfufResult(url: rawURL, status: statusCode ?? 0, length: length, input: input),
                target,
                statusCode
            ))
        }

        // Dominant catch-all buckets are noise. Keep them out of the correlation corpus so
        // they cannot manufacture a discovered path; the app's ffuf importer still ranks them
        // as weak leads for operator review.
        let leads = FfufImport.score(parsed.map { $0.result })
        for (index, entry) in parsed.enumerated() where leads[index].confidence != .weak {
            builder.addAsset(entry.target.host, source: .ffuf)
            builder.addEndpoint(
                target: entry.target,
                method: nil,
                statusCode: entry.statusCode,
                source: .ffuf
            )
            builder.addQueryParameters(
                from: entry.result.url,
                target: entry.target,
                schemeHint: nil,
                source: .ffuf
            )
        }
    }

    private static func parseNmap(_ source: ScanSource, scope: AuthorizedScope, limit: Int, builder: Builder) throws {
        let results = try NmapImport.results(from: source.data)
        for result in results {
            try builder.consumeRecord(tool: .nmap, limit: limit)
            let host = try authorizedNmapHost(result, scope: scope)
            builder.addAsset(host, source: .nmap)
            builder.addService(
                host: host,
                address: result.address,
                port: result.port,
                proto: result.proto,
                state: result.state,
                service: result.service,
                product: result.product,
                source: .nmap
            )
        }
    }

    // MARK: - Scope and sanitization helpers

    private static func scopedTarget(
        _ rawTarget: String,
        schemeHint: String?,
        source: String,
        line: Int,
        scope: AuthorizedScope
    ) throws -> ScopedReportTarget {
        let normalized = normalizedURLString(rawTarget, schemeHint: schemeHint)
        guard let normalized else {
            throw WorkbenchError.invalid("\(source) line \(line) must contain a valid HTTP(S) URL.")
        }
        return try OfflineReportImportSupport.scopedTarget(normalized, source: source, line: line, scope: scope)
    }

    private static func normalizedURLString(_ rawTarget: String, schemeHint: String?) -> String? {
        let target = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty, !target.contains(where: \.isWhitespace) else { return nil }
        if target.contains("://") { return target }
        let scheme = (schemeHint?.lowercased() == "http") ? "http" : "https"
        return "\(scheme)://\(target)"
    }

    private static func authorizedNmapHost(_ result: NmapResult, scope: AuthorizedScope) throws -> String {
        let candidates = [result.host, result.address]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !candidates.isEmpty else {
            throw WorkbenchError.invalid("nmap record has no host or address.")
        }
        for candidate in candidates where AuthorizedScope.isProtectedGovernmentTLD(candidate) {
            throw WorkbenchError.invalid("nmap host \(candidate) is blocked by Wampum's non-disableable protected government TLD guardrail.")
        }
        var lastError: Error?
        for candidate in candidates {
            do {
                try authorizeHost(candidate, port: result.port, scope: scope)
                return candidates[0].lowercased()
            } catch {
                lastError = error
            }
        }
        if scope.isEmpty {
            throw WorkbenchError.invalid("No authorized scope is defined for this case. Add the program's in-scope hosts before importing scanner output.")
        }
        if let lastError {
            let message = lastError.localizedDescription
            if message.contains("Port ") || message.contains("expired") ||
                message.contains("has not started") || message.contains("protected government TLD") {
                throw lastError
            }
        }
        throw WorkbenchError.invalid("nmap host \(candidates[0]) is outside the case's authorized scope. Only operator-authorized in-scope targets may be imported.")
    }

    private static func authorizeHost(_ host: String, port: Int, scope: AuthorizedScope) throws {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        guard let url = components.url else {
            throw WorkbenchError.invalid("nmap host \(host) is malformed.")
        }
        _ = try scope.authorize(url, explicitPort: port)
    }

    private static func sanitizedMethod(_ value: Any?) -> String? {
        guard let raw = value as? String else { return nil }
        let candidate = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !candidate.isEmpty, candidate.count <= 20,
              candidate.allSatisfy({ $0.isASCII && $0.isLetter }) else {
            return "UNKNOWN"
        }
        return candidate
    }

    private static func sanitizedParameterName(_ raw: String) -> String? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 64 else { return nil }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-[]"))
        guard name.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else { return nil }
        return name
    }

    private static func sanitized(_ value: String, limit: Int) -> String {
        let scalars = value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        let cleaned = String(String.UnicodeScalarView(scalars))
        return cleaned.split(whereSeparator: \.isWhitespace).joined(separator: " ").prefix(limit).description
    }

    private static func firstString(_ item: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let value = item[key] as? String,
               !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return value
            }
        }
        return nil
    }

    // MARK: - Line and JSON helpers

    private static func forEachLine(in data: Data, _ body: (Int, Data) throws -> Void) rethrows {
        var lineNumber = 0
        var start = data.startIndex
        var index = data.startIndex
        while index < data.endIndex {
            if data[index] == 0x0a {
                lineNumber += 1
                try body(lineNumber, data[start..<index])
                start = data.index(after: index)
            }
            index = data.index(after: index)
        }
        if start < data.endIndex {
            lineNumber += 1
            try body(lineNumber, data[start..<data.endIndex])
        }
    }

    private static func jsonObject(_ lineData: Data, tool: ScanSourceTool, lineNumber: Int) throws -> [String: Any]? {
        let trimmed = trimASCIIWhitespace(lineData)
        guard !trimmed.isEmpty else { return nil }
        guard String(data: trimmed, encoding: .utf8) != nil else {
            throw WorkbenchError.invalid("\(tool.rawValue) JSONL line \(lineNumber) is not valid UTF-8.")
        }

        let value: Any
        do {
            value = try JSONSerialization.jsonObject(with: trimmed)
        } catch {
            throw WorkbenchError.invalid("Invalid \(tool.rawValue) JSONL at line \(lineNumber): \(error.localizedDescription)")
        }
        guard let item = value as? [String: Any] else {
            throw WorkbenchError.invalid("\(tool.rawValue) JSONL line \(lineNumber) must contain a JSON object.")
        }
        return item
    }

    private static func trimASCIIWhitespace(_ data: Data) -> Data {
        var start = data.startIndex
        var end = data.endIndex
        while start < end, isASCIIWhitespace(data[start]) {
            start = data.index(after: start)
        }
        while end > start {
            let previous = data.index(before: end)
            guard isASCIIWhitespace(data[previous]) else { break }
            end = previous
        }
        return data[start..<end]
    }

    private static func isASCIIWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0a || byte == 0x0d
    }

    // MARK: - Builder

    private final class Builder {
        private(set) var rawRecordCount = 0
        private var assetSources: [String: Set<ScanSourceTool>] = [:]
        private var services: [String: ScanService] = [:]
        private var endpoints: [String: ScanEndpoint] = [:]
        private var parameters: [String: ScanParameter] = [:]
        private var findings: [String: ScanFinding] = [:]

        func consumeRecord(tool: ScanSourceTool, limit: Int) throws {
            guard rawRecordCount < limit else {
                throw WorkbenchError.invalid("\(tool.rawValue) output exceeds \(ScanIngest.maxRecordsPerSource) records; narrow the report before importing.")
            }
            rawRecordCount += 1
        }

        func addAsset(_ host: String, source: ScanSourceTool) {
            assetSources[host, default: []].insert(source)
        }

        func addService(
            host: String,
            address: String,
            port: Int,
            proto: String,
            state: String,
            service: String,
            product: String,
            source: ScanSourceTool
        ) {
            let key = "\(host)|\(port)|\(proto.lowercased())"
            let sources = mergedSources(services[key]?.sources ?? [], [source])
            let existing = services[key]
            services[key] = ScanService(
                host: host,
                address: address.isEmpty ? (existing?.address ?? "") : address,
                port: port,
                proto: proto.lowercased(),
                state: state.isEmpty ? (existing?.state ?? "") : state,
                service: service.isEmpty ? (existing?.service ?? "") : service,
                product: product.isEmpty ? (existing?.product ?? "") : product,
                sources: sources
            )
        }

        func addEndpoint(target: ScopedReportTarget, method: String?, statusCode: Int?, source: ScanSourceTool) {
            let key = "\(target.host)|\(target.scheme)|\(target.port)|\(target.pathShape)"
            let existing = endpoints[key]
            var methods = Set(existing?.methods ?? [])
            if let method, !method.isEmpty { methods.insert(method) }
            var statusCodes = Set(existing?.statusCodes ?? [])
            if let statusCode { statusCodes.insert(statusCode) }
            endpoints[key] = ScanEndpoint(
                host: target.host,
                scheme: target.scheme,
                port: target.port,
                pathShape: target.pathShape,
                methods: methods.sorted(),
                statusCodes: statusCodes.sorted(),
                sources: mergedSources(existing?.sources ?? [], [source])
            )

            if target.pathShape.contains("{redacted}") {
                addParameter(
                    host: target.host,
                    scheme: target.scheme,
                    port: target.port,
                    pathShape: target.pathShape,
                    name: "{path}",
                    location: .path,
                    source: source
                )
            }
        }

        func addQueryParameters(
            from rawTarget: String,
            target: ScopedReportTarget,
            schemeHint: String?,
            source: ScanSourceTool
        ) {
            guard let normalized = ScanIngest.normalizedURLString(rawTarget, schemeHint: schemeHint),
                  let components = URLComponents(string: normalized),
                  let queryItems = components.queryItems else { return }
            // Bound per-record fan-out so one pathological URL cannot exhaust memory.
            for item in queryItems.prefix(32) {
                guard let name = ScanIngest.sanitizedParameterName(item.name) else { continue }
                addParameter(
                    host: target.host,
                    scheme: target.scheme,
                    port: target.port,
                    pathShape: target.pathShape,
                    name: name,
                    location: .query,
                    source: source
                )
            }
        }

        func addParameter(
            host: String,
            scheme: String,
            port: Int,
            pathShape: String,
            name: String,
            location: ScanParameter.Location,
            source: ScanSourceTool
        ) {
            let key = "\(host)|\(scheme)|\(port)|\(pathShape)|\(location.rawValue)|\(name)"
            let existing = parameters[key]
            parameters[key] = ScanParameter(
                host: host,
                scheme: scheme,
                port: port,
                pathShape: pathShape,
                name: name,
                location: location,
                sources: mergedSources(existing?.sources ?? [], [source])
            )
        }

        func addFinding(
            target: ScopedReportTarget,
            templateID: String,
            name: String?,
            severity: NucleiResult.Severity,
            source: ScanSourceTool
        ) {
            let key = "\(source.rawValue)|\(target.host)|\(target.scheme)|\(target.port)|\(target.pathShape)|\(templateID)|\(severity.rawValue)"
            guard findings[key] == nil else { return }
            findings[key] = ScanFinding(
                host: target.host,
                scheme: target.scheme,
                port: target.port,
                pathShape: target.pathShape,
                templateID: templateID,
                name: name,
                severity: severity,
                source: source
            )
        }

        func build() -> ScanCorpus {
            let assetList = assetSources.keys.sorted().map {
                ScanAsset(host: $0, sources: mergedSources(Array(assetSources[$0] ?? []), []))
            }
            let serviceList = services.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                if $0.port != $1.port { return $0.port < $1.port }
                if $0.proto != $1.proto { return $0.proto < $1.proto }
                return $0.state < $1.state
            }
            let endpointList = endpoints.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                if $0.port != $1.port { return $0.port < $1.port }
                if $0.scheme != $1.scheme { return $0.scheme < $1.scheme }
                return $0.pathShape < $1.pathShape
            }
            let parameterList = parameters.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                if $0.port != $1.port { return $0.port < $1.port }
                if $0.scheme != $1.scheme { return $0.scheme < $1.scheme }
                if $0.pathShape != $1.pathShape { return $0.pathShape < $1.pathShape }
                if $0.location != $1.location { return $0.location.rawValue < $1.location.rawValue }
                return $0.name < $1.name
            }
            let findingList = findings.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                let left = severityRank($0.severity)
                let right = severityRank($1.severity)
                if left != right { return left < right }
                if $0.templateID != $1.templateID { return $0.templateID < $1.templateID }
                return $0.pathShape < $1.pathShape
            }
            return ScanCorpus(
                assets: assetList,
                services: serviceList,
                endpoints: endpointList,
                parameters: parameterList,
                findings: findingList
            )
        }

        private func mergedSources(_ existing: [ScanSourceTool], _ new: [ScanSourceTool]) -> [ScanSourceTool] {
            Set(existing).union(new).sorted { $0.rawValue < $1.rawValue }
        }

        private func severityRank(_ severity: NucleiResult.Severity) -> Int {
            switch severity {
            case .critical: return 0
            case .high: return 1
            case .medium: return 2
            case .low: return 3
            case .info: return 4
            case .unknown: return 5
            }
        }
    }
}

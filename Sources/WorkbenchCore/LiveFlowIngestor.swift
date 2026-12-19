import Foundation
#if canImport(FoundationXML)
import FoundationXML
#endif

/// Bounded, offline ingestion of HAR 1.2 archives and sanitized loopback proxy exports.
///
/// The ingestor never stores raw `Authorization`, `Cookie`, API-key, query, or response-body
/// values. It extracts endpoint shapes, parameter names, authentication header names, and
/// GraphQL operations, then hands the result to `AttackPathCorrelation`,
/// `GraphQLAuditor`, and `AuthContextMatrix` planning.
public enum LiveFlowIngestor {
    public static let maxInputBytes = 33_554_432
    public static let maxRecords = 5_000
    public static let maxParametersPerFlow = 64
    public static let maxGraphQLOperationsPerFlow = 32
    public static let assurance = "LEADS only. LiveFlowIngestor strips credential values, cookies, API keys, query values, and response bodies. It creates no evidence, promotes no findings, and executes no request."

    public enum Source: String, Codable, CaseIterable, Hashable, Sendable {
        case har
        case caido
        case mitmproxy
        case burp
    }

    public enum ParameterLocation: String, Codable, CaseIterable, Hashable, Sendable {
        case path
        case query
    }

    public struct ParameterShape: Codable, Equatable, Hashable, Sendable {
        public let name: String
        public let location: ParameterLocation
        public let sensitive: Bool

        public init(name: String, location: ParameterLocation, sensitive: Bool) {
            self.name = name
            self.location = location
            self.sensitive = sensitive
        }
    }

    public struct Flow: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let source: Source
        public let method: String
        public let scheme: String
        public let host: String
        public let port: Int
        public let pathShape: String
        public let statusCode: Int?
        public let timestamp: String?
        public let authHeaderNames: [String]
        public let parameters: [ParameterShape]
        public let graphQLOperations: [GraphQLAuditor.Operation]

        public var displayTarget: String {
            let displayHost = host.contains(":") ? "[\(host)]" : host
            let defaultPort = scheme == "https" ? 443 : 80
            let suffix = port == defaultPort ? "" : ":\(port)"
            return "\(method) \(scheme)://\(displayHost)\(suffix)\(pathShape)"
        }
    }

    public struct PersonaHint: Codable, Equatable, Sendable, Identifiable {
        public var id: String { role.rawValue }
        public let role: AuthContextMatrix.Role
        public let label: String
        public let credentialStorage: AuthContextMatrix.CredentialStorage
        public let observedHeaderNames: [String]
        public let rationale: String

        public init(role: AuthContextMatrix.Role, observedHeaderNames: [String]) {
            self.role = role
            self.label = role.rawValue
            self.credentialStorage = .none
            self.observedHeaderNames = role == .unauthenticated ? [] : observedHeaderNames
            self.rationale = role == .unauthenticated
                ? "Baseline persona with no credential headers. Compare against authenticated flows."
                : "Observed authentication header names: \(observedHeaderNames.isEmpty ? "none" : observedHeaderNames.joined(separator: ", ")). Bind a memory-only or Keychain credential at execution time."
        }
    }

    public struct Report: Codable, Equatable, Sendable {
        public let flows: [Flow]
        public let corpus: ScanCorpus
        public let graphQLOperations: [GraphQLAuditor.Operation]
        public let authHeaderNames: [String]
        public let personaDiscovery: [PersonaHint]
        public let ignoredRecordCount: Int
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool
        public let rawPayloadsRetained: Bool

        public init(
            flows: [Flow],
            corpus: ScanCorpus,
            graphQLOperations: [GraphQLAuditor.Operation],
            authHeaderNames: [String],
            ignoredRecordCount: Int,
            source: Source
        ) {
            self.flows = flows
            self.corpus = corpus
            self.graphQLOperations = graphQLOperations
            self.authHeaderNames = authHeaderNames
            self.personaDiscovery = AuthContextMatrix.Role.allCases.map { role in
                PersonaHint(role: role, observedHeaderNames: authHeaderNames)
            }
            self.ignoredRecordCount = ignoredRecordCount
            self.detail = flows.isEmpty
                ? "No in-window \(source.rawValue) flow passed scope and format validation."
                : "Ingested \(flows.count) in-window \(source.rawValue) flow(s) across \(corpus.hosts.count) host(s); \(ignoredRecordCount) record(s) were outside the engagement window. Raw header values, query values, cookies, API keys, and response bodies were discarded."
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.createsEvidence = false
            self.promotesFindings = false
            self.rawPayloadsRetained = false
        }

        public func correlation() -> AttackPathCorrelation.Report {
            AttackPathCorrelation.correlate(corpus)
        }

        public func auditGraphQL(
            endpoint: GraphQLAuditor.Endpoint,
            introspection: Data?,
            scope: AuthorizedScope,
            objectIDs: [String] = ["1", "2"],
            maxOperations: Int = 40
        ) throws -> GraphQLAuditor.Audit {
            try GraphQLAuditor.audit(
                endpoint: endpoint,
                introspection: introspection,
                parsedOperations: graphQLOperations,
                scope: scope,
                objectIDs: objectIDs,
                maxOperations: maxOperations
            )
        }

        public func authMatrixPlan(
            scope: AuthorizedScope,
            personas: [AuthContextMatrix.RolePersona]? = nil,
            objectIDs: [String] = ["1", "2"],
            maxCells: Int = 256
        ) throws -> AuthContextMatrix.Plan {
            let roles: [AuthContextMatrix.RolePersona]
            if let personas {
                roles = personas
            } else {
                roles = try AuthContextMatrix.RolePersona.standard()
            }
            return try AuthContextMatrix.plan(
                graph: AttackPathCorrelation.CorrelationGraph.build(from: corpus),
                roles: roles,
                scope: scope,
                objectIDs: objectIDs,
                maxCells: maxCells
            )
        }
    }

    public static func ingest(
        data: Data,
        format: Source,
        scope: AuthorizedScope,
        window: DateInterval? = nil,
        now: Date = Date()
    ) throws -> Report {
        try scope.validate()
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("\(format.rawValue) flow export exceeds 32 MB; narrow the export before importing.")
        }

        let records: [RawRecord]
        switch format {
        case .har:
            records = try harRecords(data)
        case .caido, .mitmproxy:
            records = try jsonRecords(data, source: format)
        case .burp:
            records = try burpRecords(data)
        }
        guard records.count <= maxRecords else {
            throw WorkbenchError.invalid("\(format.rawValue) export exceeds \(maxRecords) records.")
        }

        let effectiveWindow = window ?? scopeWindow(scope)
        var ignored = 0
        var flowByKey: [String: Flow] = [:]

        for (index, record) in records.enumerated() {
            let observed = record.timestamp ?? now
            guard let rawURL = normalizedURL(record: record) else {
                throw WorkbenchError.invalid("\(format.rawValue) record \(index + 1) is missing an HTTP(S) URL.")
            }
            // Authorize host/port/path at an in-window instant even for records that will be
            // discarded, so an out-of-scope host cannot hide outside the time window.
            let authorizationNow: Date
            if let effectiveWindow, !effectiveWindow.contains(observed) {
                authorizationNow = scope.validFrom.flatMap(parseDate)
                    ?? scope.validUntil.flatMap(parseDate).map { $0.addingTimeInterval(-1) }
                    ?? now
            } else {
                authorizationNow = observed
            }
            let target = try OfflineReportImportSupport.scopedTarget(
                rawURL,
                source: format.rawValue,
                line: index + 1,
                scope: scope,
                now: authorizationNow
            )
            if let effectiveWindow, !effectiveWindow.contains(observed) {
                ignored += 1
                continue
            }
            let status = try OfflineReportImportSupport.statusCode(record.status, source: format.rawValue, line: index + 1)
            let method = normalizedMethod(record.method)
            let authHeaders = record.headerNames
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { authHeaderNames.contains($0) }
            let parameters = parameterShapes(rawURL: rawURL, pathShape: target.pathShape)
            let operations = graphQLOperations(body: record.body, pathShape: target.pathShape)

            let flow = Flow(
                id: flowID(source: format, method: method, target: target, status: status),
                source: format,
                method: method,
                scheme: target.scheme,
                host: target.host,
                port: target.port,
                pathShape: target.pathShape,
                statusCode: status,
                timestamp: record.timestamp.map(iso8601),
                authHeaderNames: Array(Set(authHeaders)).sorted(),
                parameters: parameters,
                graphQLOperations: operations
            )
            let key = "\(flow.method)|\(flow.scheme)|\(flow.host)|\(flow.port)|\(flow.pathShape)|\(flow.statusCode ?? 0)"
            if let existing = flowByKey[key] {
                flowByKey[key] = merge(existing, flow)
            } else {
                flowByKey[key] = flow
            }
        }

        let flows = flowByKey.values.sorted { $0.id < $1.id }
        let corpus = makeCorpus(flows: flows)
        let operations = deduplicatedOperations(flows.flatMap(\.graphQLOperations))
        let authNames = Array(Set(flows.flatMap(\.authHeaderNames))).sorted()
        return Report(
            flows: flows,
            corpus: corpus,
            graphQLOperations: operations,
            authHeaderNames: authNames,
            ignoredRecordCount: ignored,
            source: format
        )
    }

    // MARK: - Record extraction

    private struct RawRecord {
        let url: String?
        let host: String?
        let scheme: String?
        let port: Int?
        let path: String?
        let method: String?
        let status: Any?
        let timestamp: Date?
        let headerNames: [String]
        let body: String?
    }

    private static func harRecords(_ data: Data) throws -> [RawRecord] {
        let object = try JSONSerialization.jsonObject(with: data)
        guard let root = object as? [String: Any] else {
            throw WorkbenchError.invalid("HAR export must be a JSON object.")
        }
        let entries: [[String: Any]]
        if let log = root["log"] as? [String: Any], let values = log["entries"] as? [[String: Any]] {
            entries = values
        } else if let values = root["entries"] as? [[String: Any]] {
            entries = values
        } else {
            throw WorkbenchError.invalid("HAR export must contain log.entries.")
        }
        guard entries.count <= maxRecords else {
            throw WorkbenchError.invalid("HAR export exceeds \(maxRecords) records.")
        }
        return entries.map { entry in
            let request = entry["request"] as? [String: Any] ?? [:]
            let response = entry["response"] as? [String: Any] ?? [:]
            let postData = request["postData"] as? [String: Any]
            let body = (postData?["text"] as? String)
                ?? queryBody(from: postData?["params"])
                ?? (request["body"] as? String)
                ?? (request["content"] as? String)
            return RawRecord(
                url: request["url"] as? String,
                host: nil,
                scheme: nil,
                port: nil,
                path: nil,
                method: request["method"] as? String,
                status: response["status"],
                timestamp: parseDate(entry["startedDateTime"]),
                headerNames: headerNames(from: request["headers"]) + headerNames(from: response["headers"]),
                body: body
            )
        }
    }

    private static func jsonRecords(_ data: Data, source: Source) throws -> [RawRecord] {
        let items: [[String: Any]]
        if let object = try? JSONSerialization.jsonObject(with: data) {
            if let array = object as? [[String: Any]] {
                items = array
            } else if let dict = object as? [String: Any] {
                if let log = dict["log"] as? [String: Any], let entries = log["entries"] as? [[String: Any]] {
                    items = entries
                } else if let flows = dict["flows"] as? [[String: Any]] {
                    items = flows
                } else if let requests = dict["requests"] as? [[String: Any]] {
                    items = requests
                } else {
                    items = [dict]
                }
            } else {
                throw WorkbenchError.invalid("Unsupported \(source.rawValue) JSON structure.")
            }
        } else {
            let text = String(decoding: data, as: UTF8.self)
            var parsed: [[String: Any]] = []
            for (index, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                guard let object = try? JSONSerialization.jsonObject(with: Data(trimmed.utf8)) as? [String: Any] else {
                    throw WorkbenchError.invalid("Invalid \(source.rawValue) JSONL at line \(index + 1).")
                }
                parsed.append(object)
            }
            items = parsed
        }
        guard items.count <= maxRecords else {
            throw WorkbenchError.invalid("\(source.rawValue) export exceeds \(maxRecords) records.")
        }
        return items.map { item in
            let request = item["request"] as? [String: Any] ?? item
            let response = item["response"] as? [String: Any] ?? [:]
            let body = (request["body"] as? String)
                ?? (request["content"] as? String)
                ?? (request["text"] as? String)
                ?? queryBody(from: request["postData"] as? [String: Any])
            let url = (request["url"] as? String) ?? (item["url"] as? String)
            let host = (request["host"] as? String) ?? (item["host"] as? String)
            let scheme = (request["scheme"] as? String) ?? (item["scheme"] as? String)
                ?? ((request["isTls"] as? Bool == true || item["isTls"] as? Bool == true) ? "https" : nil)
            let port = (request["port"] as? Int) ?? (item["port"] as? Int)
            let path = (request["path"] as? String) ?? (item["path"] as? String)
            return RawRecord(
                url: url,
                host: host,
                scheme: scheme,
                port: port,
                path: path,
                method: (request["method"] as? String) ?? (item["method"] as? String),
                status: response["status"] ?? response["status_code"] ?? item["status_code"] ?? item["statusCode"],
                timestamp: parseDate(item["startedDateTime"] ?? item["timestamp"] ?? item["time"] ?? item["createdAt"] ?? request["timestamp"]),
                headerNames: headerNames(from: request["headers"] ?? item["headers"]) + headerNames(from: response["headers"]),
                body: body
            )
        }
    }

    private static func burpRecords(_ data: Data) throws -> [RawRecord] {
        let delegate = BurpXMLDelegate()
        let parser = XMLParser(data: data)
        parser.delegate = delegate
        parser.shouldProcessNamespaces = false
        guard parser.parse() else {
            throw WorkbenchError.invalid("Burp XML export could not be parsed.")
        }
        guard delegate.records.count <= maxRecords else {
            throw WorkbenchError.invalid("Burp export exceeds \(maxRecords) records.")
        }
        return delegate.records.map { item in
            let raw = item.request.flatMap { rawRequest in
                item.requestIsBase64
                    ? Data(base64Encoded: rawRequest).flatMap { String(data: $0, encoding: .utf8) }
                    : rawRequest
            }
            let parsed = raw.map(parseRawRequest)
            let method = item.fields["method"] ?? parsed?.method
            let path = item.fields["path"] ?? parsed?.path
            let url = item.fields["url"] ?? normalizedURL(
                raw: nil,
                host: item.fields["host"],
                scheme: item.fields["protocol"],
                port: Int(item.fields["port"] ?? ""),
                path: path
            )
            let status = item.fields["status"].flatMap { Int($0) }
            return RawRecord(
                url: url,
                host: nil,
                scheme: nil,
                port: nil,
                path: nil,
                method: method,
                status: status,
                timestamp: parseDate(item.fields["time"]),
                headerNames: parsed?.headerNames ?? [],
                body: parsed?.body
            )
        }
    }

    private static func parseRawRequest(_ raw: String) -> (method: String?, path: String?, headerNames: [String], body: String?) {
        let normalized = raw.replacingOccurrences(of: "\r\n", with: "\n")
        let parts = normalized.components(separatedBy: "\n\n")
        let head = parts.first ?? ""
        let lines = head.split(separator: "\n", omittingEmptySubsequences: false)
        let requestLine = lines.first.map(String.init) ?? ""
        let tokens = requestLine.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        let names = lines.dropFirst().compactMap { line -> String? in
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces)
            return name.isEmpty ? nil : name
        }
        return (
            tokens.count > 0 ? tokens[0].uppercased() : nil,
            tokens.count > 1 ? tokens[1] : nil,
            names,
            parts.count > 1 ? parts[1] : nil
        )
    }

    private static func queryBody(from value: Any?) -> String? {
        guard let params = value as? [[String: Any]] else { return nil }
        return params.first { item in
            let name = (item["name"] as? String)?.lowercased()
            return name == "query" || name == "raw"
        }.flatMap { $0["value"] as? String }
    }

    private static func headerNames(from value: Any?) -> [String] {
        if let array = value as? [[String: Any]] {
            return array.compactMap { $0["name"] as? String }
        }
        if let array = value as? [String] {
            return array.compactMap { line in
                guard let colon = line.firstIndex(of: ":") else { return nil }
                return String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            }
        }
        if let dict = value as? [String: Any] {
            return dict.keys.sorted()
        }
        if let dict = value as? [String: String] {
            return dict.keys.sorted()
        }
        return []
    }

    private static func normalizedURL(record: RawRecord) -> String? {
        normalizedURL(raw: record.url, host: record.host, scheme: record.scheme, port: record.port, path: record.path)
    }

    private static func normalizedURL(raw: String?, host: String?, scheme: String?, port: Int?, path: String?) -> String? {
        if let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
            if raw.hasPrefix("http://") || raw.hasPrefix("https://") { return raw }
            if !raw.contains("://") { return "https://" + raw }
        }
        guard let host, !host.isEmpty else { return nil }
        let scheme = (scheme ?? "https").lowercased()
        let path = path ?? "/"
        let portSuffix = port.map { ":\($0)" } ?? ""
        return "\(scheme)://\(host)\(portSuffix)\(path.hasPrefix("/") ? path : "/" + path)"
    }

    // MARK: - Normalization

    private static let authHeaderNames: Set<String> = [
        "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key",
        "x-auth-token", "x-access-token", "x-session-token", "x-csrf-token", "x-xsrf-token",
        "x-amz-security-token", "x-goog-api-key", "x-api-token"
    ]

    private static let sensitiveParameterNames: Set<String> = [
        "token", "access_token", "refresh_token", "id_token", "api_key", "apikey", "key", "secret",
        "client_secret", "password", "passwd", "sig", "signature", "auth", "authorization",
        "session", "sessionid", "jwt", "code", "credential"
    ]

    private static let allowedMethods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

    private static func normalizedMethod(_ raw: String?) -> String {
        let method = (raw ?? "GET").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return allowedMethods.contains(method) ? method : "GET"
    }

    private static func parameterShapes(rawURL: String, pathShape: String) -> [ParameterShape] {
        var shapes: [String: ParameterShape] = [:]
        if let components = URLComponents(string: rawURL), let items = components.queryItems {
            for item in items.prefix(maxParametersPerFlow) {
                guard let name = ScanIngest.sanitizedParameterName(item.name) else { continue }
                let key = "query|\(name)"
                shapes[key] = ParameterShape(
                    name: name,
                    location: .query,
                    sensitive: sensitiveParameterNames.contains(name.lowercased())
                )
            }
        }
        if pathShape.contains("{redacted}") {
            shapes["path|{path}"] = ParameterShape(name: "{path}", location: .path, sensitive: false)
        }
        return shapes.values.sorted {
            if $0.location != $1.location { return $0.location.rawValue < $1.location.rawValue }
            return $0.name < $1.name
        }
    }

    private static func graphQLOperations(body: String?, pathShape: String) -> [GraphQLAuditor.Operation] {
        guard let body, !body.isEmpty, pathShape.lowercased().contains("/graphql") else { return [] }
        if let object = try? JSONSerialization.jsonObject(with: Data(body.utf8)) {
            if let dict = object as? [String: Any], let query = dict["query"] as? String {
                return Array(((try? GraphQLAuditor.parseOperations(Data(query.utf8))) ?? []).prefix(maxGraphQLOperationsPerFlow))
            }
            if let array = object as? [[String: Any]] {
                return Array(array.compactMap { item in
                    (item["query"] as? String).flatMap { try? GraphQLAuditor.parseOperations(Data($0.utf8)) }
                }.flatMap { $0 }.prefix(maxGraphQLOperationsPerFlow))
            }
        }
        return Array(((try? GraphQLAuditor.parseOperations(Data(body.utf8))) ?? []).prefix(maxGraphQLOperationsPerFlow))
    }

    private static func deduplicatedOperations(_ operations: [GraphQLAuditor.Operation]) -> [GraphQLAuditor.Operation] {
        var byID: [String: GraphQLAuditor.Operation] = [:]
        for operation in operations {
            byID[operation.id] = operation
        }
        return byID.values.sorted { $0.id < $1.id }
    }

    private static func flowID(
        source: Source,
        method: String,
        target: ScopedReportTarget,
        status: Int?
    ) -> String {
        "flow-" + ToolReceipt.hash(Data("\(source.rawValue)\n\(method)\n\(target.displayTarget)\n\(status ?? 0)".utf8)).prefix(16)
    }

    private static func merge(_ lhs: Flow, _ rhs: Flow) -> Flow {
        let parameters = Dictionary(
            (lhs.parameters + rhs.parameters).map { ("\($0.location.rawValue)|\($0.name)", $0) },
            uniquingKeysWith: { first, _ in first }
        ).values.sorted {
            if $0.location != $1.location { return $0.location.rawValue < $1.location.rawValue }
            return $0.name < $1.name
        }
        let operations = deduplicatedOperations(lhs.graphQLOperations + rhs.graphQLOperations)
        return Flow(
            id: lhs.id,
            source: lhs.source,
            method: lhs.method,
            scheme: lhs.scheme,
            host: lhs.host,
            port: lhs.port,
            pathShape: lhs.pathShape,
            statusCode: lhs.statusCode,
            timestamp: lhs.timestamp ?? rhs.timestamp,
            authHeaderNames: Array(Set(lhs.authHeaderNames + rhs.authHeaderNames)).sorted(),
            parameters: Array(parameters.prefix(maxParametersPerFlow)),
            graphQLOperations: operations
        )
    }

    private static func makeCorpus(flows: [Flow]) -> ScanCorpus {
        var assets: [String: Set<ScanSourceTool>] = [:]
        var services: [String: ScanService] = [:]
        var endpoints: [String: ScanEndpoint] = [:]
        var parameters: [String: ScanParameter] = [:]

        for flow in flows {
            assets[flow.host, default: []].insert(.httpx)
            let serviceKey = "\(flow.host)|\(flow.port)"
            services[serviceKey] = ScanService(
                host: flow.host,
                address: "",
                port: flow.port,
                proto: "tcp",
                state: "open",
                service: flow.scheme == "https" ? "https" : "http",
                product: "live-flow",
                sources: [.httpx]
            )
            let endpointKey = "\(flow.host)|\(flow.scheme)|\(flow.port)|\(flow.pathShape)"
            let existing = endpoints[endpointKey]
            endpoints[endpointKey] = ScanEndpoint(
                host: flow.host,
                scheme: flow.scheme,
                port: flow.port,
                pathShape: flow.pathShape,
                methods: Array(Set((existing?.methods ?? []) + [flow.method])).sorted(),
                statusCodes: Array(Set((existing?.statusCodes ?? []) + [flow.statusCode].compactMap { $0 })).sorted(),
                sources: [.httpx]
            )
            for shape in flow.parameters {
                let key = "\(flow.host)|\(flow.scheme)|\(flow.port)|\(flow.pathShape)|\(shape.location.rawValue)|\(shape.name)"
                parameters[key] = ScanParameter(
                    host: flow.host,
                    scheme: flow.scheme,
                    port: flow.port,
                    pathShape: flow.pathShape,
                    name: shape.name,
                    location: shape.location == .path ? .path : .query,
                    sources: [.httpx]
                )
            }
        }

        return ScanCorpus(
            assets: assets.keys.sorted().map { ScanAsset(host: $0, sources: assets[$0]!.sorted { $0.rawValue < $1.rawValue }) },
            services: services.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                return $0.port < $1.port
            },
            endpoints: endpoints.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                if $0.port != $1.port { return $0.port < $1.port }
                return $0.pathShape < $1.pathShape
            },
            parameters: parameters.values.sorted {
                if $0.host != $1.host { return $0.host < $1.host }
                if $0.port != $1.port { return $0.port < $1.port }
                if $0.pathShape != $1.pathShape { return $0.pathShape < $1.pathShape }
                return $0.name < $1.name
            },
            findings: []
        )
    }

    // MARK: - Dates

    private static func scopeWindow(_ scope: AuthorizedScope) -> DateInterval? {
        let start = scope.validFrom.flatMap(parseDate)
        let end = scope.validUntil.flatMap(parseDate)
        guard start != nil || end != nil else { return nil }
        return DateInterval(start: start ?? .distantPast, end: end ?? .distantFuture)
    }

    private static func parseDate(_ value: Any?) -> Date? {
        if let string = value as? String {
            let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
            if let date = isoFractional.date(from: trimmed) ?? isoStandard.date(from: trimmed) { return date }
            if let seconds = Double(trimmed) { return Date(timeIntervalSince1970: seconds > 10_000_000_000 ? seconds / 1_000 : seconds) }
        }
        if let number = value as? NSNumber {
            let seconds = number.doubleValue
            return Date(timeIntervalSince1970: seconds > 10_000_000_000 ? seconds / 1_000 : seconds)
        }
        return nil
    }

    private static func iso8601(_ date: Date) -> String {
        isoFractional.string(from: date)
    }

    private static let isoFractional: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    private static let isoStandard: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }()
}

private final class BurpXMLDelegate: NSObject, XMLParserDelegate {
    struct Item {
        var fields: [String: String] = [:]
        var request: String?
        var requestIsBase64 = false
    }

    var records: [Item] = []
    private var current: Item?
    private var text = ""

    func parser(
        _ parser: XMLParser,
        didStartElement elementName: String,
        namespaceURI: String?,
        qualifiedName qName: String?,
        attributes attributeDict: [String: String] = [:]
    ) {
        let name = elementName.lowercased()
        text = ""
        if name == "item" {
            current = Item()
        }
        if name == "request" {
            current?.requestIsBase64 = attributeDict["base64"]?.lowercased() == "true"
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
    }

    func parser(_ parser: XMLParser, foundCDATA CDATABlock: Data) {
        text += String(decoding: CDATABlock, as: UTF8.self)
    }

    func parser(
        _ parser: XMLParser,
        didEndElement elementName: String,
        namespaceURI: String?,
        qualifiedName qName: String?
    ) {
        let name = elementName.lowercased()
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if name == "request" {
            current?.request = text
        } else if ["url", "host", "port", "protocol", "method", "path", "status", "time"].contains(name) {
            current?.fields[name] = value
        }
        if name == "item", let current {
            records.append(current)
            self.current = nil
        }
        text = ""
    }
}

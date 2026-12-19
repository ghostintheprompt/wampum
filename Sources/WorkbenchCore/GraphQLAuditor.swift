import Foundation

/// Offline GraphQL introspection and traffic auditing.
///
/// The auditor parses operator-supplied introspection JSON and raw GraphQL query/mutation
/// traffic, extracts schema and operation metadata, and emits review-only probe plans. It never
/// sends a request, creates evidence, or promotes a finding. Probe plans contain header names
/// only; credential values are supplied at execution time by `RequestReplayer` or
/// `AuthContextMatrix`.
public enum GraphQLAuditor {
    public static let maxInputBytes = 4_194_304
    public static let maxOperations = 200
    public static let maxTypes = 2_000
    public static let maxFieldsPerType = 500
    public static let deepNestingThreshold = 7
    public static let aliasBatchingThreshold = 20
    public static let repeatedFieldThreshold = 20
    public static let maxMatrixOperations = 10
    public static let assurance = "LEADS only. GraphQL probes are review-only plans: autoExecute=false, requiresOperatorApproval=true, createsEvidence=false, promotesFindings=false. Credential values are never accepted, redirects are refused, and AuthorizedScope is enforced."

    public enum Severity: String, Codable, CaseIterable, Sendable {
        case critical
        case high
        case medium
        case low
        case informational
    }

    public enum OperationKind: String, Codable, CaseIterable, Sendable {
        case query
        case mutation
        case subscription
    }

    public enum FindingKind: String, Codable, CaseIterable, Sendable {
        case exposedIntrospection
        case sensitiveFieldExposed
        case fieldAuthorizationGap
        case deepNesting
        case aliasBatching
        case subscriptionSurface
        case batchableEdge
    }

    public enum SensitiveCategory: String, Codable, CaseIterable, Sendable {
        case credential
        case token
        case identity
        case pii
        case authorization
        case secret
    }

    public struct Endpoint: Codable, Equatable, Sendable {
        public let url: String
        public let production: Bool
        public let label: String

        public init(url: String, production: Bool = false, label: String = "") {
            self.url = url.trimmingCharacters(in: .whitespacesAndNewlines)
            self.production = production
            self.label = label.trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }

    public struct ArgSummary: Codable, Equatable, Hashable, Sendable {
        public let name: String
        public let typeName: String

        public init(name: String, typeName: String) {
            self.name = name
            self.typeName = typeName
        }
    }

    public struct FieldSummary: Codable, Equatable, Hashable, Sendable {
        public let name: String
        public let typeName: String
        public let isList: Bool
        public let arguments: [ArgSummary]
        public let sensitiveCategory: SensitiveCategory?

        public init(
            name: String,
            typeName: String,
            isList: Bool,
            arguments: [ArgSummary] = [],
            sensitiveCategory: SensitiveCategory? = nil
        ) {
            self.name = name
            self.typeName = typeName
            self.isList = isList
            self.arguments = arguments
            self.sensitiveCategory = sensitiveCategory
        }
    }

    public struct TypeSummary: Codable, Equatable, Sendable {
        public let name: String
        public let kind: String
        public let fields: [FieldSummary]

        public init(name: String, kind: String, fields: [FieldSummary]) {
            self.name = name
            self.kind = kind
            self.fields = fields
        }
    }

    public struct SensitiveField: Codable, Equatable, Hashable, Sendable {
        public let typeName: String
        public let fieldName: String
        public let category: SensitiveCategory
        public let returnType: String

        public init(typeName: String, fieldName: String, category: SensitiveCategory, returnType: String) {
            self.typeName = typeName
            self.fieldName = fieldName
            self.category = category
            self.returnType = returnType
        }
    }

    public struct Introspection: Codable, Equatable, Sendable {
        public let types: [TypeSummary]
        public let queryType: String?
        public let mutationType: String?
        public let subscriptionType: String?
        public let sensitiveFields: [SensitiveField]
        public let batchableEdges: Int

        public init(
            types: [TypeSummary],
            queryType: String?,
            mutationType: String?,
            subscriptionType: String?,
            sensitiveFields: [SensitiveField],
            batchableEdges: Int
        ) {
            self.types = types
            self.queryType = queryType
            self.mutationType = mutationType
            self.subscriptionType = subscriptionType
            self.sensitiveFields = sensitiveFields
            self.batchableEdges = batchableEdges
        }
    }

    public struct Operation: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let kind: OperationKind
        public let name: String
        public let fields: [String]
        public let selection: [String]
        public let arguments: [ArgSummary]
        public let depth: Int
        public let aliasCount: Int
        public let repeatedFieldCount: Int
        public let sensitiveFields: [SensitiveField]
        public let source: String

        public init(
            id: String? = nil,
            kind: OperationKind,
            name: String,
            fields: [String],
            selection: [String] = [],
            arguments: [ArgSummary] = [],
            depth: Int = 1,
            aliasCount: Int = 0,
            repeatedFieldCount: Int = 0,
            sensitiveFields: [SensitiveField] = [],
            source: String = "traffic"
        ) {
            let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
            self.id = id ?? "graphql-op-" + ToolReceipt.hash(Data("\(kind.rawValue)\n\(cleanName)\n\(fields.joined(separator: ","))".utf8)).prefix(16)
            self.kind = kind
            self.name = cleanName.isEmpty ? "anonymous" : cleanName
            self.fields = Array(fields.prefix(64))
            self.selection = Array(selection.prefix(64))
            self.arguments = Array(arguments.prefix(32))
            self.depth = max(1, depth)
            self.aliasCount = max(0, aliasCount)
            self.repeatedFieldCount = max(0, repeatedFieldCount)
            self.sensitiveFields = Array(sensitiveFields.prefix(64))
            self.source = source
        }
    }

    public struct Finding: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let kind: FindingKind
        public let severity: Severity
        public let title: String
        public let detail: String
        public let host: String
        public let target: String
        public let cwe: String
        public let evidenceIDs: [String]

        public init(
            id: String? = nil,
            kind: FindingKind,
            severity: Severity,
            title: String,
            detail: String,
            host: String,
            target: String,
            cwe: String,
            evidenceIDs: [String] = []
        ) {
            let identity = "\(kind.rawValue)\n\(host)\n\(target)\n\(title)\n\(detail)"
            self.id = id ?? "graphql-finding-" + ToolReceipt.hash(Data(identity.utf8)).prefix(16)
            self.kind = kind
            self.severity = severity
            self.title = title
            self.detail = detail
            self.host = host
            self.target = target
            self.cwe = cwe
            self.evidenceIDs = Array(evidenceIDs.prefix(32))
        }
    }

    public struct Report: Codable, Equatable, Sendable {
        public let endpoint: Endpoint
        public let host: String
        public let introspectionPresent: Bool
        public let introspectionExposed: Bool
        public let productionEndpoint: Bool
        public let types: [TypeSummary]
        public let operations: [Operation]
        public let sensitiveFields: [SensitiveField]
        public let findings: [Finding]
        public let batchableEdges: Int
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool

        public init(
            endpoint: Endpoint,
            host: String,
            introspectionPresent: Bool,
            introspectionExposed: Bool,
            productionEndpoint: Bool,
            types: [TypeSummary],
            operations: [Operation],
            sensitiveFields: [SensitiveField],
            findings: [Finding],
            batchableEdges: Int,
            detail: String
        ) {
            self.endpoint = endpoint
            self.host = host
            self.introspectionPresent = introspectionPresent
            self.introspectionExposed = introspectionExposed
            self.productionEndpoint = productionEndpoint
            self.types = types
            self.operations = operations
            self.sensitiveFields = sensitiveFields
            self.findings = findings
            self.batchableEdges = batchableEdges
            self.detail = detail
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.createsEvidence = false
            self.promotesFindings = false
        }
    }

    public struct ProbeTemplate: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let operationID: String
        public let role: AuthContextMatrix.Role
        public let method: String
        public let url: String
        public let bodyTemplate: String
        public let headerNames: [String]
        public let expectedAuthorized: Bool
        public let followRedirects: Bool
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool

        public init(
            id: String,
            operationID: String,
            role: AuthContextMatrix.Role,
            method: String,
            url: String,
            bodyTemplate: String,
            headerNames: [String],
            expectedAuthorized: Bool
        ) {
            self.id = id
            self.operationID = operationID
            self.role = role
            self.method = method
            self.url = url
            self.bodyTemplate = bodyTemplate
            self.headerNames = headerNames
            self.expectedAuthorized = expectedAuthorized
            self.followRedirects = false
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.createsEvidence = false
            self.promotesFindings = false
        }
    }

    public struct RequestPlan: Codable, Equatable, Sendable {
        public let probes: [ProbeTemplate]
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool
        public let redirectPolicy: String

        public init(probes: [ProbeTemplate], detail: String) {
            self.probes = probes
            self.detail = detail
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.createsEvidence = false
            self.promotesFindings = false
            self.redirectPolicy = "refuse"
        }
    }

    public struct Audit: Codable, Equatable, Sendable {
        public let report: Report
        public let requestPlan: RequestPlan
        public let authMatrixPlan: AuthContextMatrix.Plan

        public init(report: Report, requestPlan: RequestPlan, authMatrixPlan: AuthContextMatrix.Plan) {
            self.report = report
            self.requestPlan = requestPlan
            self.authMatrixPlan = authMatrixPlan
        }
    }

    public static let sensitiveFieldNames: Set<String> = [
        "password", "passwd", "passwordhash", "passworddigest", "secret", "clientsecret",
        "token", "accesstoken", "refreshtoken", "idtoken", "authtoken", "apikey", "api_key",
        "privatekey", "ssn", "socialsecuritynumber", "creditcard", "cardnumber", "cvv",
        "role", "roles", "isadmin", "admin", "permissions", "scope", "email", "phone",
        "mfa", "totp", "recoverycode"
    ]

    // MARK: - Public entry points

    public static func audit(
        endpoint: Endpoint,
        introspection data: Data?,
        traffic: Data?,
        scope: AuthorizedScope,
        objectIDs: [String] = ["1", "2"],
        maxOperations: Int = 40
    ) throws -> Audit {
        try audit(
            endpoint: endpoint,
            introspectionData: data,
            trafficOperations: try traffic.map { try parseOperations($0) } ?? [],
            scope: scope,
            objectIDs: objectIDs,
            maxOperations: maxOperations
        )
    }

    /// Audits already-parsed operations, letting `LiveFlowIngestor` hand captured GraphQL
    /// traffic directly to the auditor without retaining or re-encoding raw request bodies.
    public static func audit(
        endpoint: Endpoint,
        introspection data: Data?,
        parsedOperations: [Operation],
        scope: AuthorizedScope,
        objectIDs: [String] = ["1", "2"],
        maxOperations: Int = 40
    ) throws -> Audit {
        try audit(
            endpoint: endpoint,
            introspectionData: data,
            trafficOperations: parsedOperations,
            scope: scope,
            objectIDs: objectIDs,
            maxOperations: maxOperations
        )
    }

    private static func audit(
        endpoint: Endpoint,
        introspectionData data: Data?,
        trafficOperations: [Operation],
        scope: AuthorizedScope,
        objectIDs: [String],
        maxOperations: Int
    ) throws -> Audit {
        try scope.validate()
        guard let url = URL(string: endpoint.url),
              let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil else {
            throw WorkbenchError.invalid("GraphQL endpoint must be an HTTP(S) URL without embedded credentials.")
        }
        _ = try scope.authorize(url, explicitPort: url.port, explicitPath: url.path)

        let introspection = try data.map { try parseIntrospection($0) }
        let generated = introspection.map { introspectionOperations(from: $0) } ?? []
        let operations = mergeOperations(generated + trafficOperations, limit: max(1, min(maxOperations, maxOperations)))
        guard introspection != nil || !operations.isEmpty else {
            throw WorkbenchError.invalid("GraphQL audit needs introspection JSON or raw query/mutation traffic.")
        }

        let sensitive = introspection?.sensitiveFields ?? []
        let findings = findings(
            endpoint: endpoint,
            host: host,
            introspection: introspection,
            operations: operations
        )
        let batchableEdges = introspection?.batchableEdges ?? 0
        let report = Report(
            endpoint: endpoint,
            host: host.lowercased(),
            introspectionPresent: introspection != nil,
            introspectionExposed: introspection != nil && endpoint.production,
            productionEndpoint: endpoint.production,
            types: introspection?.types ?? [],
            operations: operations,
            sensitiveFields: sensitive,
            findings: findings,
            batchableEdges: batchableEdges,
            detail: detail(endpoint: endpoint, introspection: introspection, operations: operations, findings: findings)
        )

        let probeOps = operations.filter { $0.kind != OperationKind.subscription && !$0.sensitiveFields.isEmpty }
        var probes: [ProbeTemplate] = []
        for operation in probeOps.prefix(32) {
            let body = try body(for: operation)
            for role in AuthContextMatrix.Role.allCases {
                let id = "graphql-probe-" + ToolReceipt.hash(Data("\(operation.id)\n\(role.rawValue)\n\(body)".utf8)).prefix(16)
                probes.append(ProbeTemplate(
                    id: id,
                    operationID: operation.id,
                    role: role,
                    method: "POST",
                    url: endpoint.url,
                    bodyTemplate: body,
                    headerNames: role == .unauthenticated ? [] : ["Authorization", "Cookie"],
                    expectedAuthorized: role == .lowPrivilege || role == .highPrivilege
                ))
            }
        }
        let requestPlan = RequestPlan(
            probes: probes,
            detail: probes.isEmpty
                ? "No sensitive GraphQL query or mutation produced a review-only request probe."
                : "Planned \(probes.count) review-only GraphQL request probe(s) across \(probeOps.count) sensitive operation(s) and five personas. No request was sent."
        )

        var targets: [AuthContextMatrix.Target] = []
        for operation in probeOps.prefix(maxMatrixOperations) {
            let body = try body(for: operation)
            targets.append(try AuthContextMatrix.Target(
                method: "POST",
                urlTemplate: endpoint.url,
                body: body,
                objectIDs: body.contains("{id}") ? objectIDs : []
            ))
        }
        let roles = try AuthContextMatrix.RolePersona.standard()
        let authPlan: AuthContextMatrix.Plan
        if targets.isEmpty {
            authPlan = try AuthContextMatrix.plan(
                targets: [try AuthContextMatrix.Target(urlTemplate: endpoint.url, objectIDs: [])],
                roles: roles,
                scope: scope,
                maxCells: 5
            )
        } else {
            authPlan = try AuthContextMatrix.plan(targets: targets, roles: roles, scope: scope, maxCells: AuthContextMatrix.maxCells)
        }
        return Audit(report: report, requestPlan: requestPlan, authMatrixPlan: authPlan)
    }

    // MARK: - Introspection parsing

    public static func parseIntrospection(_ data: Data) throws -> Introspection {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("GraphQL introspection exceeds 4 MB.")
        }
        let object = try jsonObject(data)
        let root = (object["data"] as? [String: Any]) ?? object
        guard let schema = root["__schema"] as? [String: Any] else {
            throw WorkbenchError.invalid("GraphQL introspection JSON does not contain data.__schema.")
        }
        let rawTypes = (schema["types"] as? [[String: Any]]) ?? []
        guard rawTypes.count <= maxTypes else {
            throw WorkbenchError.invalid("GraphQL introspection exceeds \(maxTypes) types.")
        }
        var types: [TypeSummary] = []
        var sensitive: [SensitiveField] = []
        var batchable = 0
        for raw in rawTypes {
            guard let name = raw["name"] as? String, !name.hasPrefix("__") else { continue }
            let kind = (raw["kind"] as? String) ?? "UNKNOWN"
            let rawFields = (raw["fields"] as? [[String: Any]]) ?? []
            var fields: [FieldSummary] = []
            for rawField in rawFields.prefix(maxFieldsPerType) {
                guard let fieldName = rawField["name"] as? String, !fieldName.hasPrefix("__") else { continue }
                let (returnType, isList) = typeReference(rawField["type"])
                let args = ((rawField["args"] as? [[String: Any]]) ?? []).prefix(32).compactMap { rawArg -> ArgSummary? in
                    guard let argName = rawArg["name"] as? String else { return nil }
                    let (argType, _) = typeReference(rawArg["type"])
                    return ArgSummary(name: argName, typeName: argType.isEmpty ? "ID" : argType)
                }
                let category = sensitiveCategory(for: fieldName)
                fields.append(FieldSummary(
                    name: fieldName,
                    typeName: returnType,
                    isList: isList,
                    arguments: Array(args),
                    sensitiveCategory: category
                ))
                if let category {
                    sensitive.append(SensitiveField(
                        typeName: name,
                        fieldName: fieldName,
                        category: category,
                        returnType: returnType
                    ))
                }
                if isList && !returnType.isEmpty && (returnType == name || returnType.contains("Connection")) {
                    batchable += 1
                }
            }
            types.append(TypeSummary(name: name, kind: kind, fields: fields))
        }
        return Introspection(
            types: types.sorted { $0.name < $1.name },
            queryType: ((schema["queryType"] as? [String: Any])?["name"] as? String),
            mutationType: ((schema["mutationType"] as? [String: Any])?["name"] as? String),
            subscriptionType: ((schema["subscriptionType"] as? [String: Any])?["name"] as? String),
            sensitiveFields: dedupeSensitive(sensitive),
            batchableEdges: batchable
        )
    }

    // MARK: - Traffic parsing

    public static func parseOperations(_ data: Data) throws -> [Operation] {
        guard data.count <= maxInputBytes else {
            throw WorkbenchError.invalid("GraphQL traffic exceeds 4 MB.")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("GraphQL traffic must be UTF-8.")
        }
        if let object = (try? JSONSerialization.jsonObject(with: data)) {
            return try operations(fromJSON: object)
        }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        var parsed: [Operation] = []
        for line in lines {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if let object = (try? JSONSerialization.jsonObject(with: Data(trimmed.utf8))) {
                parsed.append(contentsOf: try operations(fromJSON: object))
            } else {
                parsed.append(contentsOf: parseOperationText(trimmed))
            }
            if parsed.count >= maxOperations { break }
        }
        if parsed.isEmpty && !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            parsed = parseOperationText(text)
        }
        return Array(parsed.prefix(maxOperations))
    }

    // MARK: - Operation generation

    private static func introspectionOperations(from introspection: Introspection) -> [Operation] {
        let types = Dictionary(introspection.types.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
        var results: [Operation] = []
        for (rootName, kind) in [(introspection.queryType, OperationKind.query), (introspection.mutationType, .mutation)] {
            guard let rootName, let root = types[rootName] else { continue }
            for field in root.fields where !field.name.hasPrefix("__") {
                guard let target = types[field.typeName], !target.fields.isEmpty else { continue }
                let sensitive = target.fields.compactMap { targetField -> SensitiveField? in
                    guard let category = targetField.sensitiveCategory else { return nil }
                    return SensitiveField(
                        typeName: target.name,
                        fieldName: targetField.name,
                        category: category,
                        returnType: targetField.typeName
                    )
                }
                guard !sensitive.isEmpty else { continue }
                results.append(Operation(
                    kind: kind,
                    name: "\(field.name)Probe",
                    fields: [field.name],
                    selection: sensitive.map(\.fieldName),
                    arguments: field.arguments,
                    depth: 2,
                    sensitiveFields: sensitive,
                    source: "introspection"
                ))
            }
        }
        return results
    }

    private static func mergeOperations(_ operations: [Operation], limit: Int) -> [Operation] {
        var seen = Set<String>()
        return operations
            .filter { seen.insert("\($0.kind.rawValue)|\($0.fields.joined(separator: ","))|\($0.selection.joined(separator: ","))".lowercased()).inserted }
            .prefix(max(0, limit))
            .map { $0 }
    }

    private static func operations(fromJSON value: Any) throws -> [Operation] {
        if let array = value as? [Any] {
            return try array.flatMap { try operations(fromJSON: $0) }
        }
        guard let object = value as? [String: Any] else { return [] }
        if object["data"] is [String: Any] && (object["data"] as? [String: Any])?["__schema"] != nil {
            return []
        }
        if let query = object["query"] as? String {
            return parseOperationText(query)
        }
        if let body = object["body"] as? String, body.contains("query") || body.contains("mutation") {
            return parseOperationText(body)
        }
        return []
    }

    private static func parseOperationText(_ raw: String) -> [Operation] {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return [] }
        let tokens = tokenize(text)
        guard !tokens.isEmpty else { return [] }
        let kind: OperationKind
        var name = "anonymous"
        var index = 0
        if let first = tokens.first?.value.lowercased(),
           let parsed = OperationKind(rawValue: first) {
            kind = parsed
            index = 1
            if index < tokens.count, case .identifier = tokens[index].kind {
                name = tokens[index].value
                index += 1
            }
        } else {
            kind = .query
        }
        var depth = 0
        var maxDepth = 0
        var parenDepth = 0
        var fields: [String] = []
        var aliases = 0
        var i = index
        while i < tokens.count {
            let token = tokens[i]
            switch token.kind {
            case .punct where token.value == "(":
                parenDepth += 1
            case .punct where token.value == ")":
                parenDepth = max(0, parenDepth - 1)
            case .punct where token.value == "{":
                depth += 1
                maxDepth = max(maxDepth, depth)
            case .punct where token.value == "}":
                depth = max(0, depth - 1)
            case .identifier where parenDepth == 0 && depth > 0:
                let lower = token.value.lowercased()
                if ["query", "mutation", "subscription", "fragment", "on", "true", "false", "null"].contains(lower) {
                    break
                }
                if i + 1 < tokens.count, tokens[i + 1].value == ":" {
                    aliases += 1
                    if i + 2 < tokens.count, case .identifier = tokens[i + 2].kind {
                        fields.append(tokens[i + 2].value)
                    }
                    i += 2
                } else if i == 0 || tokens[i - 1].value != "$" {
                    fields.append(token.value)
                }
            default:
                break
            }
            i += 1
        }
        let uniqueFields = Array(Set(fields)).sorted()
        let counts = fields.reduce(into: [String: Int]()) { $0[$1, default: 0] += 1 }
        let repeated = counts.values.max() ?? 0
        let sensitive = uniqueFields.compactMap { field -> SensitiveField? in
            guard let category = sensitiveCategory(for: field) else { return nil }
            return SensitiveField(typeName: "", fieldName: field, category: category, returnType: "")
        }
        return [Operation(
            kind: kind,
            name: name,
            fields: fields,
            selection: sensitive.map(\.fieldName),
            depth: maxDepth,
            aliasCount: aliases,
            repeatedFieldCount: repeated,
            sensitiveFields: sensitive,
            source: "traffic"
        )]
    }

    // MARK: - Findings

    private static func findings(
        endpoint: Endpoint,
        host: String,
        introspection: Introspection?,
        operations: [Operation]
    ) -> [Finding] {
        var results: [Finding] = []
        if introspection != nil && endpoint.production {
            results.append(Finding(
                kind: .exposedIntrospection,
                severity: .high,
                title: "GraphQL introspection exposed on a production endpoint",
                detail: "The endpoint returned a parseable __schema on a production-labelled target. Review whether schema disclosure is intentional and whether field-level authorization is enforced.",
                host: host.lowercased(),
                target: endpoint.url,
                cwe: "CWE-200"
            ))
        }
        if let introspection {
            for field in introspection.sensitiveFields {
                results.append(Finding(
                    kind: .sensitiveFieldExposed,
                    severity: field.category == .credential || field.category == .secret ? .high : .medium,
                    title: "Sensitive GraphQL field: \(field.typeName).\(field.fieldName)",
                    detail: "Introspection exposes a \(field.category.rawValue) field. Verify per-persona authorization before treating it as a finding.",
                    host: host.lowercased(),
                    target: endpoint.url,
                    cwe: field.category == .credential || field.category == .secret ? "CWE-200" : "CWE-639",
                    evidenceIDs: [field.typeName + "." + field.fieldName]
                ))
            }
            if introspection.batchableEdges > 0 {
                results.append(Finding(
                    kind: .batchableEdge,
                    severity: .low,
                    title: "Batchable GraphQL edges exposed",
                    detail: "Introspection contains \(introspection.batchableEdges) list/connection edge(s) that may amplify nested or batched queries. Review query-cost limits and depth controls.",
                    host: host.lowercased(),
                    target: endpoint.url,
                    cwe: "CWE-400"
                ))
            }
            if introspection.subscriptionType != nil {
                results.append(Finding(
                    kind: .subscriptionSurface,
                    severity: .low,
                    title: "GraphQL subscriptions exposed",
                    detail: "Introspection advertises a subscription root. Review subscription authentication, connection limits, and event-level authorization.",
                    host: host.lowercased(),
                    target: endpoint.url,
                    cwe: "CWE-306"
                ))
            }
        }
        for operation in operations {
            if operation.depth >= deepNestingThreshold {
                results.append(Finding(
                    kind: .deepNesting,
                    severity: .medium,
                    title: "Deep GraphQL selection detected",
                    detail: "Operation \(operation.name) reaches depth \(operation.depth). Review depth and complexity limits for resource-exhaustion resistance.",
                    host: host.lowercased(),
                    target: endpoint.url,
                    cwe: "CWE-400",
                    evidenceIDs: [operation.id]
                ))
            }
            if operation.aliasCount >= aliasBatchingThreshold || operation.repeatedFieldCount >= repeatedFieldThreshold {
                results.append(Finding(
                    kind: .aliasBatching,
                    severity: .medium,
                    title: "GraphQL alias/repetition batching surface",
                    detail: "Operation \(operation.name) has \(operation.aliasCount) alias(es) and \(operation.repeatedFieldCount) repeated field(s). Review batch and complexity controls.",
                    host: host.lowercased(),
                    target: endpoint.url,
                    cwe: "CWE-400",
                    evidenceIDs: [operation.id]
                ))
            }
            for field in operation.sensitiveFields {
                results.append(Finding(
                    kind: .fieldAuthorizationGap,
                    severity: .medium,
                    title: "Sensitive field reachable from \(operation.kind.rawValue)",
                    detail: "Field \(field.fieldName) is reachable from operation \(operation.name). Verify field-level authorization across all five personas; this is a review candidate, not a confirmed gap.",
                    host: host.lowercased(),
                    target: endpoint.url,
                    cwe: "CWE-639",
                    evidenceIDs: [operation.id, field.fieldName]
                ))
            }
        }
        var seen = Set<String>()
        return results.filter { seen.insert($0.id).inserted }
    }

    private static func detail(
        endpoint: Endpoint,
        introspection: Introspection?,
        operations: [Operation],
        findings: [Finding]
    ) -> String {
        let introspectionState = introspection == nil ? "no introspection" : (endpoint.production ? "introspection exposed on production" : "introspection parsed")
        let sensitive = introspection?.sensitiveFields.count ?? 0
        return "GraphQL audit: \(introspectionState), \(operations.count) operation(s), \(sensitive) sensitive schema field(s), \(findings.count) review finding(s). No request was sent, no evidence was created, and no finding was promoted."
    }

    // MARK: - Probe body

    private static func body(for operation: Operation) throws -> String {
        let field = operation.fields.first ?? "__typename"
        let kind = operation.kind == .mutation ? "mutation" : "query"
        let args = operation.arguments
        var variableDefinitions: [String] = []
        var fieldArguments: [String] = []
        var variables: [String: Any] = [:]
        for (index, arg) in args.enumerated() {
            let variable = "arg\(index)"
            variableDefinitions.append("$\(variable): \(arg.typeName.isEmpty ? "ID" : arg.typeName)")
            fieldArguments.append("\(arg.name): $\(variable)")
            variables[variable] = "{id}"
        }
        let argDefs = variableDefinitions.isEmpty ? "" : "(" + variableDefinitions.joined(separator: ", ") + ")"
        let argUses = fieldArguments.isEmpty ? "" : "(" + fieldArguments.joined(separator: ", ") + ")"
        let selection = operation.selection.isEmpty ? "__typename" : operation.selection.joined(separator: " ")
        let query = "\(kind) WampumProbe\(argDefs) { \(field)\(argUses) { \(selection) } }"
        let payload: [String: Any] = ["query": query, "variables": variables]
        let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: - Parsing helpers

    private static func jsonObject(_ data: Data) throws -> [String: Any] {
        guard let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw WorkbenchError.invalid("GraphQL introspection must be a JSON object.")
        }
        return object
    }

    private static func typeReference(_ raw: Any?) -> (name: String, isList: Bool) {
        guard let object = raw as? [String: Any] else { return ("", false) }
        let kind = (object["kind"] as? String) ?? ""
        if kind == "LIST" {
            let inner = typeReference(object["ofType"])
            return (inner.name, true)
        }
        if let name = object["name"] as? String {
            return (name, false)
        }
        return typeReference(object["ofType"])
    }

    private static func sensitiveCategory(for raw: String) -> SensitiveCategory? {
        let normalized = raw.lowercased()
            .replacingOccurrences(of: "_", with: "")
            .replacingOccurrences(of: "-", with: "")
        if sensitiveFieldNames.contains(normalized) ||
            normalized.contains("password") || normalized.contains("secret") ||
            normalized.contains("token") || normalized.contains("apikey") ||
            normalized.contains("privatekey") || normalized.contains("ssn") ||
            normalized.contains("creditcard") || normalized.contains("isadmin") ||
            normalized.contains("email") || normalized.contains("phone") {
            if normalized.contains("password") || normalized.contains("secret") || normalized.contains("privatekey") {
                return .credential
            }
            if normalized.contains("token") || normalized.contains("apikey") {
                return .token
            }
            if normalized.contains("ssn") || normalized.contains("creditcard") || normalized.contains("email") || normalized.contains("phone") {
                return .pii
            }
            if normalized.contains("role") || normalized.contains("admin") || normalized.contains("permission") || normalized.contains("scope") {
                return .authorization
            }
            return .identity
        }
        return nil
    }

    private static func dedupeSensitive(_ fields: [SensitiveField]) -> [SensitiveField] {
        var seen = Set<String>()
        return fields.filter { seen.insert("\($0.typeName).\($0.fieldName)".lowercased()).inserted }
            .sorted {
                if $0.typeName != $1.typeName { return $0.typeName < $1.typeName }
                return $0.fieldName < $1.fieldName
            }
    }

    private struct Token {
        enum Kind { case identifier, punct, string, number }
        let kind: Kind
        let value: String
    }

    private static func tokenize(_ text: String) -> [Token] {
        var tokens: [Token] = []
        let scalars = Array(text.unicodeScalars)
        var index = 0
        while index < scalars.count {
            let scalar = scalars[index]
            if CharacterSet.whitespacesAndNewlines.contains(scalar) || scalar == "," {
                index += 1
                continue
            }
            if scalar == "#" {
                while index < scalars.count && scalars[index] != "\n" { index += 1 }
                continue
            }
            if scalar == "\"" {
                let triple = index + 2 < scalars.count && scalars[index + 1] == "\"" && scalars[index + 2] == "\""
                index += triple ? 3 : 1
                while index < scalars.count {
                    if triple && index + 2 < scalars.count && scalars[index] == "\"" && scalars[index + 1] == "\"" && scalars[index + 2] == "\"" {
                        index += 3
                        break
                    }
                    if !triple && scalars[index] == "\"" {
                        index += 1
                        break
                    }
                    index += 1
                }
                tokens.append(Token(kind: .string, value: "\"\""))
                continue
            }
            if scalar == "{" || scalar == "}" || scalar == "(" || scalar == ")" || scalar == ":" || scalar == "[" || scalar == "]" || scalar == "!" || scalar == "=" || scalar == "@" || scalar == "$" {
                tokens.append(Token(kind: .punct, value: String(scalar)))
                index += 1
                continue
            }
            if CharacterSet.decimalDigits.contains(scalar) {
                var value = ""
                while index < scalars.count && (CharacterSet.decimalDigits.contains(scalars[index]) || scalars[index] == ".") {
                    value.unicodeScalars.append(scalars[index])
                    index += 1
                }
                tokens.append(Token(kind: .number, value: value))
                continue
            }
            if CharacterSet.alphanumerics.contains(scalar) || scalar == "_" {
                var value = ""
                while index < scalars.count && (CharacterSet.alphanumerics.contains(scalars[index]) || scalars[index] == "_") {
                    value.unicodeScalars.append(scalars[index])
                    index += 1
                }
                tokens.append(Token(kind: .identifier, value: value))
                continue
            }
            index += 1
        }
        return tokens
    }
}

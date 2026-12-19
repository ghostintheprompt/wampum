import Foundation

/// Multi-role authorization differential planning and analysis.
///
/// The matrix turns correlation-graph endpoints or `LeadProbePlanner` templates into a bounded,
/// scope-checked set of role/object requests. It plans only: credentials are held in memory-only
/// handles (or referenced by a macOS Keychain account), never serialized into a plan, receipt, or
/// hostReceipt SHA-256 input. Execution requires explicit operator approval and uses
/// `RequestReplayer`, so redirects are refused and `AuthorizedScope` remains fail-closed.
public enum AuthContextMatrix {
    public static let maxCells = 512
    public static let maxObjectIDs = 32
    public static let assurance = "LEADS only. AuthContextMatrix plans and analyzes authorization differentials; it does not create evidence or promote findings. Credential values stay in memory-only handles or macOS Keychain accounts and are excluded from every plan and receipt hash. Redirects are refused and AuthorizedScope is enforced."

    public enum Role: String, Codable, CaseIterable, Hashable, Sendable {
        case unauthenticated
        case lowPrivilege
        case peerTenant
        case highPrivilege
        case revokedSession
    }

    public enum DifferentialKind: String, Codable, Equatable, Sendable {
        case horizontalPrivilegeEscalation
        case verticalPrivilegeEscalation
        case brokenTokenRevocation
    }

    public enum CredentialStorage: String, Codable, Equatable, Sendable {
        case none
        case memoryOnly
        case keychain
    }

    /// A credential reference, not a credential. Memory values never enter `Plan`, `Cell`, or a
    /// receipt hash. Keychain handles resolve through an operator-supplied closure at execution.
    public struct CredentialHandle: Sendable {
        public let storage: CredentialStorage
        public let headerNames: [String]
        private let memoryHeaders: [String: String]?
        private let keychainAccount: String?

        public static let none = CredentialHandle(storage: .none, headerNames: [], memoryHeaders: nil, keychainAccount: nil)

        public init(memoryHeaders: [String: String]) throws {
            let validated = try Self.validateHeaders(memoryHeaders)
            self.storage = .memoryOnly
            self.headerNames = validated.keys.sorted()
            self.memoryHeaders = validated
            self.keychainAccount = nil
        }

        public init(keychainAccount: String, headerNames: [String]) throws {
            let account = keychainAccount.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !account.isEmpty, account.utf8.count <= 512 else {
                throw WorkbenchError.invalid("Keychain credential account must be a short non-empty string.")
            }
            let names = try Self.validateHeaderNames(headerNames)
            self.storage = .keychain
            self.headerNames = names
            self.memoryHeaders = nil
            self.keychainAccount = account
        }

        private init(storage: CredentialStorage, headerNames: [String], memoryHeaders: [String: String]?, keychainAccount: String?) {
            self.storage = storage
            self.headerNames = headerNames
            self.memoryHeaders = memoryHeaders
            self.keychainAccount = keychainAccount
        }

        public func resolve(keychain: ((String) throws -> Data?)? = nil) throws -> [String: String] {
            switch storage {
            case .none:
                return [:]
            case .memoryOnly:
                return memoryHeaders ?? [:]
            case .keychain:
                guard let keychain, let account = keychainAccount else {
                    throw WorkbenchError.invalid("A Keychain-backed credential handle requires a resolver at execution time.")
                }
                guard let data = try keychain(account) else {
                    throw WorkbenchError.invalid("Keychain credential handle has no stored value.")
                }
                guard data.count <= 65_536,
                      let object = try? JSONSerialization.jsonObject(with: data),
                      let headers = object as? [String: String] else {
                    throw WorkbenchError.invalid("Keychain credential value must be a JSON object of header names to values.")
                }
                let validated = try Self.validateHeaders(headers)
                guard Set(validated.keys).isSubset(of: Set(headerNames)) else {
                    throw WorkbenchError.invalid("Keychain credential contains a header name not declared by the role persona.")
                }
                return validated
            }
        }

        /// Redacted material safe for a receipt or plan hash. Values are never included.
        public func redactedMaterial() -> [String: Any] {
            [
                "storage": storage.rawValue,
                "header_names": headerNames
            ]
        }

        /// Inspects a memory-only bearer JWT without retaining or returning the token.
        public func memoryJWTPosture() -> JWTPosture? {
            guard let raw = memoryHeaders?.first(where: { $0.key.caseInsensitiveCompare("Authorization") == .orderedSame })?.value else {
                return nil
            }
            let token = raw.lowercased().hasPrefix("bearer ") ? String(raw.dropFirst(7)) : raw
            guard let report = try? JWTInspector.inspect(token) else { return nil }
            return JWTPosture(report: report)
        }

        private static func validateHeaders(_ headers: [String: String]) throws -> [String: String] {
            guard headers.count <= 32 else {
                throw WorkbenchError.invalid("At most 32 credential headers are allowed.")
            }
            var validated: [String: String] = [:]
            for (name, value) in headers {
                let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                guard isHeaderName(cleanName) else {
                    throw WorkbenchError.invalid("Credential header name is invalid: \(name)")
                }
                guard !value.contains("\r"), !value.contains("\n"), value.utf8.count <= 8_192 else {
                    throw WorkbenchError.invalid("Credential header value is invalid for \(cleanName).")
                }
                validated[cleanName] = value
            }
            return validated
        }

        private static func validateHeaderNames(_ names: [String]) throws -> [String] {
            guard names.count <= 32 else {
                throw WorkbenchError.invalid("At most 32 credential header names are allowed.")
            }
            var seen = Set<String>()
            var validated: [String] = []
            for raw in names {
                let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard isHeaderName(name) else {
                    throw WorkbenchError.invalid("Credential header name is invalid: \(raw)")
                }
                if seen.insert(name.lowercased()).inserted { validated.append(name) }
            }
            return validated.sorted()
        }

        private static func isHeaderName(_ value: String) -> Bool {
            guard !value.isEmpty, value.utf8.count <= 128 else { return false }
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "!#$%&'*+-.^_`|~"))
            return value.unicodeScalars.allSatisfy { $0.isASCII && allowed.contains($0) }
        }
    }

    public struct JWTPosture: Codable, Equatable, Sendable {
        public let algorithm: String
        public let expiration: String
        public let signaturePresent: Bool
        public let issueCodes: [String]

        public init(report: JWTInspector.Report) {
            self.algorithm = report.algorithm
            self.expiration = report.expiration.rawValue
            self.signaturePresent = report.signaturePresent
            self.issueCodes = report.issues.map(\.code).sorted()
        }
    }

    public struct RolePersona: Sendable {
        public let role: Role
        public let label: String
        public let credential: CredentialHandle

        public init(role: Role, label: String? = nil, credential: CredentialHandle = .none) {
            let trimmed = label?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            self.role = role
            self.label = trimmed.isEmpty ? role.rawValue : trimmed
            self.credential = credential
        }

        /// The five standard personas. Supplied credentials become memory-only handles.
        public static func standard(credentials: [Role: [String: String]] = [:]) throws -> [RolePersona] {
            try Role.allCases.map { role in
                let headers = credentials[role] ?? [:]
                let credential = headers.isEmpty ? CredentialHandle.none : try CredentialHandle(memoryHeaders: headers)
                return RolePersona(role: role, credential: credential)
            }
        }
    }

    public struct RoleSpec: Codable, Equatable, Sendable {
        public let role: Role
        public let label: String
        public let credentialStorage: CredentialStorage
        public let headerNames: [String]
        public let jwtPosture: JWTPosture?

        init(persona: RolePersona) {
            self.role = persona.role
            self.label = persona.label
            self.credentialStorage = persona.credential.storage
            self.headerNames = persona.credential.headerNames
            self.jwtPosture = persona.credential.memoryJWTPosture()
        }

        public func redactedMaterial() -> [String: Any] {
            var material: [String: Any] = [
                "role": role.rawValue,
                "label": label,
                "credential_storage": credentialStorage.rawValue,
                "header_names": headerNames
            ]
            if let jwtPosture {
                material["jwt_posture"] = [
                    "algorithm": jwtPosture.algorithm,
                    "expiration": jwtPosture.expiration,
                    "signature_present": jwtPosture.signaturePresent,
                    "issue_codes": jwtPosture.issueCodes
                ]
            }
            return material
        }
    }

    /// A scope-checked URL template and its operator-declared authorization model.
    public struct Target: Codable, Equatable, Sendable {
        public let id: String
        public let method: String
        public let urlTemplate: String
        public let body: String?
        public let objectIDs: [String]
        public let allowedRoles: [Role]
        /// Role raw value -> object IDs that role legitimately owns.
        public let ownership: [String: [String]]

        public init(
            id: String? = nil,
            method: String = "GET",
            urlTemplate: String,
            body: String? = nil,
            objectIDs: [String] = ["1", "2"],
            allowedRoles: [Role]? = nil,
            ownership: [String: [String]]? = nil
        ) throws {
            let normalizedMethod = method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let normalizedBody = body?.trimmingCharacters(in: .whitespacesAndNewlines)
            let allowedMethods = normalizedBody == nil ? ["GET", "HEAD", "OPTIONS"] : ["GET", "HEAD", "OPTIONS", "POST"]
            guard allowedMethods.contains(normalizedMethod) else {
                throw WorkbenchError.invalid("Auth matrix planning supports read-only GET/HEAD/OPTIONS targets, plus POST when a review-only body is supplied.")
            }
            if let normalizedBody {
                guard !normalizedBody.isEmpty, normalizedBody.utf8.count <= 65_536, !normalizedBody.contains("\0") else {
                    throw WorkbenchError.invalid("Auth matrix POST body must be non-empty, NUL-free, and at most 64 KB.")
                }
            }
            let normalizedTemplate = try Self.normalizeTemplate(urlTemplate)
            let cleanIDs = Self.normalizedObjectIDs(objectIDs)
            let usesObjects = normalizedTemplate.contains("{id}") || (normalizedBody?.contains("{id}") ?? false)
            let effectiveIDs = usesObjects ? cleanIDs : []
            let roles = Self.normalizedRoles(allowedRoles ?? Self.defaultAllowedRoles(for: normalizedTemplate))
            let owners = Self.normalizedOwnership(ownership ?? Self.defaultOwnership(objectIDs: effectiveIDs), objectIDs: effectiveIDs, roles: roles)
            self.id = id?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
                ? id!.trimmingCharacters(in: .whitespacesAndNewlines)
                : "target-" + ToolReceipt.hash(Data("\(normalizedMethod)\n\(normalizedTemplate)\n\(normalizedBody ?? "")\n\(effectiveIDs.joined(separator: ","))".utf8)).prefix(16)
            self.method = normalizedMethod
            self.urlTemplate = normalizedTemplate
            self.body = normalizedBody
            self.objectIDs = effectiveIDs
            self.allowedRoles = roles
            self.ownership = owners
        }

        public func expectedAuthorized(role: Role, objectID: String?) -> Bool {
            guard allowedRoles.contains(role) else { return false }
            guard let objectID else { return true }
            return ownership[role.rawValue]?.contains(objectID) == true
        }

        public func materialize(objectID: String?) throws -> URL {
            let replacement = try Self.cleanObjectID(objectID) ?? "1"
            let concrete = urlTemplate
                .replacingOccurrences(of: "{id}", with: replacement)
                .replacingOccurrences(of: "{redacted}", with: replacement)
            guard let url = URL(string: concrete),
                  let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
                  url.host != nil, url.user == nil, url.password == nil else {
                throw WorkbenchError.invalid("Auth matrix target did not materialize to a valid HTTP(S) URL.")
            }
            return url
        }

        public func materializeBody(objectID: String?) throws -> String? {
            guard let body else { return nil }
            let replacement = try Self.cleanObjectID(objectID) ?? "1"
            return body
                .replacingOccurrences(of: "{id}", with: replacement)
                .replacingOccurrences(of: "{redacted}", with: replacement)
        }

        public func redactedMaterial() -> [String: Any] {
            var material: [String: Any] = [
                "id": id,
                "method": method,
                "url_template": urlTemplate,
                "object_ids": objectIDs,
                "allowed_roles": allowedRoles.map(\.rawValue),
                "ownership": ownership
            ]
            if let body {
                material["body_sha256"] = ToolReceipt.hash(Data(body.utf8))
            }
            return material
        }

        public static func targets(from graph: AttackPathCorrelation.CorrelationGraph, objectIDs: [String] = ["1", "2"]) throws -> [Target] {
            let ids = normalizedObjectIDs(objectIDs)
            return try graph.nodes
                .filter { $0.kind == .endpoint }
                .sorted { $0.id < $1.id }
                .map { node in
                    let hasObjectPlaceholder = node.label.contains("{redacted}") || node.label.contains("{id}")
                    return try Target(id: "target-" + ToolReceipt.hash(Data(node.id.utf8)).prefix(16),
                                      method: "GET",
                                      urlTemplate: node.label,
                                      objectIDs: hasObjectPlaceholder ? ids : [])
                }
        }

        public static func targets(from leads: [LeadProbePlanner.LeadProbe]) throws -> [Target] {
            try leads.map { lead in
                if let bola = lead.bola {
                    return try Target(urlTemplate: bola.urlTemplate, objectIDs: bola.suggestedObjectIDs)
                }
                return try Target(urlTemplate: lead.request.urlTemplate, objectIDs: [])
            }
        }

        private static func cleanObjectID(_ objectID: String?) throws -> String? {
            guard let objectID else { return nil }
            let clean = objectID.trimmingCharacters(in: .whitespacesAndNewlines)
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
            guard !clean.isEmpty, clean.utf8.count <= 128,
                  clean.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else {
                throw WorkbenchError.invalid("Object ID must be a short ASCII identifier without path or query separators.")
            }
            return clean
        }

        private static func normalizeTemplate(_ raw: String) throws -> String {
            var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty else { throw WorkbenchError.invalid("Auth matrix target URL is empty.") }
            if !value.contains("://") { value = "https://\(value)" }
            guard let schemeRange = value.range(of: "://") else {
                throw WorkbenchError.invalid("Auth matrix target must be an HTTP(S) URL.")
            }
            let scheme = String(value[..<schemeRange.lowerBound]).lowercased()
            guard scheme == "http" || scheme == "https" else {
                throw WorkbenchError.invalid("Auth matrix target must be HTTP(S).")
            }
            let rest = String(value[schemeRange.upperBound...])
            let authorityEnd = rest.firstIndex { $0 == "/" || $0 == "?" } ?? rest.endIndex
            let authority = String(rest[..<authorityEnd])
            guard !authority.isEmpty, !authority.contains("@") else {
                throw WorkbenchError.invalid("Auth matrix target must not contain embedded credentials.")
            }
            let parseable = "\(scheme)://\(authority.replacingOccurrences(of: "{redacted}", with: "1").replacingOccurrences(of: "{id}", with: "1"))"
            guard let components = URLComponents(string: parseable), components.host != nil else {
                throw WorkbenchError.invalid("Auth matrix target has an invalid authority.")
            }
            let suffix = String(rest[authorityEnd...])
            let split = suffix.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
            let rawPath = split.first.map(String.init) ?? ""
            let path = rawPath.isEmpty ? "/" : rawPath
            var query = ""
            if split.count > 1 {
                let items = split[1].split(separator: "&", omittingEmptySubsequences: false).map { item -> String in
                    let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                    let name = pair.first.map(String.init) ?? ""
                    guard !name.isEmpty else { return "" }
                    let value = pair.count > 1 ? String(pair[1]) : ""
                    return "\(name)=\(value == "{id}" ? "{id}" : "{redacted}")"
                }.filter { !$0.isEmpty }
                query = items.isEmpty ? "" : "?" + items.joined(separator: "&")
            }
            var template = "\(scheme)://\(authority)\(path)\(query)"
            if !template.contains("{id}"), let range = template.range(of: "{redacted}") {
                template = template.replacingCharacters(in: range, with: "{id}")
            }
            guard let materialized = URL(string: template.replacingOccurrences(of: "{id}", with: "1").replacingOccurrences(of: "{redacted}", with: "1")),
                  let host = materialized.host, !host.isEmpty, materialized.user == nil, materialized.password == nil else {
                throw WorkbenchError.invalid("Auth matrix target is not a valid HTTP(S) URL template.")
            }
            return template
        }

        private static func normalizedObjectIDs(_ ids: [String]) -> [String] {
            var seen = Set<String>()
            return ids
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty && seen.insert($0).inserted }
                .prefix(maxObjectIDs)
                .map { $0 }
        }

        private static func normalizedRoles(_ roles: [Role]) -> [Role] {
            var seen = Set<Role>()
            return roles.filter { seen.insert($0).inserted }.sorted { $0.rawValue < $1.rawValue }
        }

        private static func normalizedOwnership(_ raw: [String: [String]], objectIDs: [String], roles: [Role]) -> [String: [String]] {
            var result: [String: [String]] = [:]
            let allowed = Set(objectIDs)
            for role in roles {
                let values = (raw[role.rawValue] ?? []).filter { allowed.contains($0) }
                result[role.rawValue] = Array(Set(values)).sorted()
            }
            return result
        }

        private static func defaultAllowedRoles(for template: String) -> [Role] {
            let lower = template.lowercased()
            let adminMarkers = ["/admin", "/internal", "/manage", "/superuser", "/root", "/system"]
            if adminMarkers.contains(where: { lower.contains($0) }) {
                return [.highPrivilege]
            }
            return [.lowPrivilege, .peerTenant, .highPrivilege]
        }

        private static func defaultOwnership(objectIDs: [String]) -> [String: [String]] {
            guard !objectIDs.isEmpty else { return [:] }
            var result: [String: [String]] = [
                Role.highPrivilege.rawValue: objectIDs,
                Role.lowPrivilege.rawValue: [objectIDs[0]],
                Role.peerTenant.rawValue: [],
                Role.unauthenticated.rawValue: [],
                Role.revokedSession.rawValue: []
            ]
            if objectIDs.count > 1 {
                result[Role.peerTenant.rawValue] = [objectIDs[objectIDs.count - 1]]
            }
            return result
        }
    }

    public struct Cell: Codable, Equatable, Sendable {
        public let id: String
        public let targetID: String
        public let role: Role
        public let method: String
        public let url: String
        public let body: String?
        public let objectID: String?
        public let expectedAuthorized: Bool
        public let headerNames: [String]
        public let followRedirects: Bool

        public func redactedMaterial() -> [String: Any] {
            var material: [String: Any] = [
                "id": id,
                "target_id": targetID,
                "role": role.rawValue,
                "method": method,
                "url": url,
                "object_id": objectID ?? "",
                "expected_authorized": expectedAuthorized,
                "header_names": headerNames,
                "follow_redirects": followRedirects
            ]
            if let body {
                material["body_sha256"] = ToolReceipt.hash(Data(body.utf8))
            }
            return material
        }
    }

    public struct Comparison: Codable, Equatable, Sendable {
        public let id: String
        public let targetID: String
        public let kind: DifferentialKind
        public let baselineCellID: String
        public let testCellID: String
        public let objectID: String?
        public let detail: String

        public func redactedMaterial() -> [String: Any] {
            [
                "id": id,
                "target_id": targetID,
                "kind": kind.rawValue,
                "baseline_cell_id": baselineCellID,
                "test_cell_id": testCellID,
                "object_id": objectID ?? "",
                "detail": detail
            ]
        }
    }

    public struct Plan: Codable, Equatable, Sendable {
        public let roles: [RoleSpec]
        public let targets: [Target]
        public let cells: [Cell]
        public let comparisons: [Comparison]
        public let manifestSHA256: String
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool
        public let redirectPolicy: String
        public let assurance: String

        public func redactedMaterial() -> [String: Any] {
            [
                "roles": roles.map { $0.redactedMaterial() },
                "targets": targets.map { $0.redactedMaterial() },
                "cells": cells.map { $0.redactedMaterial() },
                "comparisons": comparisons.map { $0.redactedMaterial() }
            ]
        }

        public func receiptSHA256() throws -> String {
            let data = try JSONSerialization.data(withJSONObject: redactedMaterial(), options: [.sortedKeys])
            return ToolReceipt.hash(data)
        }
    }

    public struct Execution: Sendable {
        public let observations: [String: ProbeResponseAnalyzer.Observation]
        public init(observations: [String: ProbeResponseAnalyzer.Observation]) {
            self.observations = observations
        }
    }

    public struct Signal: Codable, Equatable, Sendable {
        public struct Metrics: Codable, Equatable, Sendable {
            public let baselineStatus: Int
            public let testStatus: Int
            public let statusDelta: Int
            public let baselineBodyBytes: Int
            public let testBodyBytes: Int
            public let bodyLengthRatio: Double
            public let headerDiffNames: [String]
            public let normalizedBodyEqual: Bool
            public let structuralSimilarity: Double
            public let responseTimeDeltaMilliseconds: Double?
        }

        public let comparisonID: String
        public let targetID: String
        public let kind: DifferentialKind
        public let baselineRole: Role
        public let testRole: Role
        public let objectID: String?
        public let tier: ProbeResponseAnalyzer.ConfidenceTier
        public let cwe: String
        public let owasp: String
        public let metrics: Metrics
        public let reasons: [String]
        public let detail: String

        public var isConfirmedSignal: Bool { tier == .confirmedSignal }
    }

    public struct Analysis: Codable, Equatable, Sendable {
        public let signals: [Signal]
        public let confirmedCount: Int
        public let ambiguousCount: Int
        public let noiseCount: Int
        public let detail: String

        public var confirmedSignals: [Signal] { signals.filter { $0.tier == .confirmedSignal } }
        public var hasConfirmedSignal: Bool { confirmedCount > 0 }
    }

    // MARK: - Planning

    public static func plan(
        graph: AttackPathCorrelation.CorrelationGraph,
        roles: [RolePersona],
        scope: AuthorizedScope,
        objectIDs: [String] = ["1", "2"],
        maxCells: Int = 256
    ) throws -> Plan {
        try plan(targets: Target.targets(from: graph, objectIDs: objectIDs), roles: roles, scope: scope, maxCells: maxCells)
    }

    public static func plan(
        leads: [LeadProbePlanner.LeadProbe],
        roles: [RolePersona],
        scope: AuthorizedScope,
        maxCells: Int = 256
    ) throws -> Plan {
        try plan(targets: Target.targets(from: leads), roles: roles, scope: scope, maxCells: maxCells)
    }

    public static func plan(
        templates: [LeadProbePlanner.RequestProbeTemplate],
        roles: [RolePersona],
        scope: AuthorizedScope,
        objectIDs: [String] = [],
        maxCells: Int = 256
    ) throws -> Plan {
        let targets = try templates.map { template in
            try Target(method: template.method, urlTemplate: template.urlTemplate, objectIDs: objectIDs)
        }
        return try plan(targets: targets, roles: roles, scope: scope, maxCells: maxCells)
    }

    public static func plan(
        bolaTemplates: [LeadProbePlanner.BolaProbeTemplate],
        roles: [RolePersona],
        scope: AuthorizedScope,
        maxCells: Int = 256
    ) throws -> Plan {
        let targets = try bolaTemplates.map { template in
            try Target(method: template.method, urlTemplate: template.urlTemplate, objectIDs: template.suggestedObjectIDs)
        }
        return try plan(targets: targets, roles: roles, scope: scope, maxCells: maxCells)
    }

    public static func plan(
        targets: [Target],
        roles: [RolePersona],
        scope: AuthorizedScope,
        maxCells: Int = 256
    ) throws -> Plan {
        try scope.validate()
        guard !targets.isEmpty else { throw WorkbenchError.invalid("Auth matrix planning needs at least one target.") }
        guard !roles.isEmpty else { throw WorkbenchError.invalid("Auth matrix planning needs at least one role persona.") }
        var seenRoles = Set<Role>()
        for persona in roles where !seenRoles.insert(persona.role).inserted {
            throw WorkbenchError.invalid("Auth matrix role personas must be unique.")
        }
        let roleBy = Dictionary(uniqueKeysWithValues: roles.map { ($0.role, $0) })
        let cellLimit = max(0, maxCells)
        var cells: [Cell] = []
        var cellByKey: [String: Cell] = [:]

        for target in targets {
            let objects: [String?] = target.objectIDs.isEmpty ? [nil] : target.objectIDs.map { $0 }
            for objectID in objects {
                for persona in roles {
                    let url = try target.materialize(objectID: objectID)
                    let body = try target.materializeBody(objectID: objectID)
                    _ = try scope.authorize(url, explicitPort: url.port, explicitPath: url.path)
                    let expected = target.expectedAuthorized(role: persona.role, objectID: objectID)
                    let key = cellKey(targetID: target.id, role: persona.role, objectID: objectID)
                    let id = "cell-" + ToolReceipt.hash(Data("\(key)\n\(url.absoluteString)\n\(body ?? "")".utf8)).prefix(16)
                    let cell = Cell(
                        id: id,
                        targetID: target.id,
                        role: persona.role,
                        method: target.method,
                        url: url.absoluteString,
                        body: body,
                        objectID: objectID,
                        expectedAuthorized: expected,
                        headerNames: persona.credential.headerNames,
                        followRedirects: false
                    )
                    cells.append(cell)
                    cellByKey[key] = cell
                }
            }
        }
        guard cells.count <= cellLimit else {
            throw WorkbenchError.invalid("Auth matrix would exceed the \(cellLimit)-cell planning cap; narrow the target or object list.")
        }

        var comparisons: [Comparison] = []
        var seenComparisons = Set<String>()
        func addComparison(kind: DifferentialKind, target: Target, objectID: String?, baseline: Role, test: Role) {
            guard baseline != test,
                  let baselineCell = cellByKey[cellKey(targetID: target.id, role: baseline, objectID: objectID)],
                  let testCell = cellByKey[cellKey(targetID: target.id, role: test, objectID: objectID)],
                  baselineCell.expectedAuthorized,
                  !testCell.expectedAuthorized else { return }
            let key = "\(kind.rawValue)|\(target.id)|\(objectID ?? "")|\(baseline.rawValue)|\(test.rawValue)"
            guard seenComparisons.insert(key).inserted else { return }
            let id = "cmp-" + ToolReceipt.hash(Data(key.utf8)).prefix(16)
            let detail: String
            switch kind {
            case .horizontalPrivilegeEscalation:
                detail = "Horizontal differential: \(baseline.rawValue) owns object \(objectID ?? "endpoint") but \(test.rawValue) does not."
            case .verticalPrivilegeEscalation:
                detail = "Vertical differential: \(baseline.rawValue) is authorized for this function but \(test.rawValue) is not."
            case .brokenTokenRevocation:
                detail = "Revocation differential: \(baseline.rawValue) is authorized while \(test.rawValue) should have been invalidated."
            }
            comparisons.append(Comparison(
                id: id,
                targetID: target.id,
                kind: kind,
                baselineCellID: baselineCell.id,
                testCellID: testCell.id,
                objectID: objectID,
                detail: detail
            ))
        }

        for target in targets {
            let objects: [String?] = target.objectIDs.isEmpty ? [nil] : target.objectIDs.map { $0 }
            for objectID in objects {
                if let objectID, roleBy[.lowPrivilege] != nil, roleBy[.peerTenant] != nil {
                    let owners = [Role.lowPrivilege, .peerTenant].filter {
                        target.expectedAuthorized(role: $0, objectID: objectID)
                    }
                    let nonOwners = [Role.lowPrivilege, .peerTenant].filter {
                        !target.expectedAuthorized(role: $0, objectID: objectID)
                    }
                    for owner in owners {
                        for test in nonOwners {
                            addComparison(kind: .horizontalPrivilegeEscalation, target: target, objectID: objectID, baseline: owner, test: test)
                        }
                    }
                }

                if let high = roleBy[.highPrivilege] {
                    for test in [Role.lowPrivilege, .peerTenant, .unauthenticated] where roleBy[test] != nil {
                        if !target.allowedRoles.contains(test) {
                            addComparison(kind: .verticalPrivilegeEscalation, target: target, objectID: objectID, baseline: high.role, test: test)
                        }
                    }
                }

                if roleBy[.revokedSession] != nil {
                    let baseline = [Role.lowPrivilege, .highPrivilege, .peerTenant].first {
                        roleBy[$0] != nil && target.expectedAuthorized(role: $0, objectID: objectID)
                    }
                    if let baseline {
                        addComparison(kind: .brokenTokenRevocation, target: target, objectID: objectID, baseline: baseline, test: .revokedSession)
                    }
                }
            }
        }

        comparisons.sort { $0.id < $1.id }
        let roleSpecs = roles.map(RoleSpec.init)
        let manifestMaterial: [String: Any] = [
            "roles": roleSpecs.map { $0.redactedMaterial() },
            "targets": targets.map { $0.redactedMaterial() },
            "cells": cells.map { $0.redactedMaterial() },
            "comparisons": comparisons.map { $0.redactedMaterial() }
        ]
        let manifestData = try JSONSerialization.data(withJSONObject: manifestMaterial, options: [.sortedKeys])
        let manifest = ToolReceipt.hash(manifestData)
        let detail: String
        if comparisons.isEmpty {
            detail = "Planned \(cells.count) role/object request(s) across \(targets.count) target(s), but no differential comparison was derivable. Review role ownership and target authorization metadata."
        } else {
            let horizontal = comparisons.filter { $0.kind == .horizontalPrivilegeEscalation }.count
            let vertical = comparisons.filter { $0.kind == .verticalPrivilegeEscalation }.count
            let revocation = comparisons.filter { $0.kind == .brokenTokenRevocation }.count
            detail = "Planned \(cells.count) scope-checked role/object request(s) and \(comparisons.count) differential comparison(s): horizontal \(horizontal), vertical \(vertical), revocation \(revocation). No request was sent, no evidence was created, and no finding was promoted."
        }
        return Plan(
            roles: roleSpecs,
            targets: targets,
            cells: cells,
            comparisons: comparisons,
            manifestSHA256: manifest,
            detail: detail,
            autoExecute: false,
            requiresOperatorApproval: true,
            createsEvidence: false,
            promotesFindings: false,
            redirectPolicy: "refuse",
            assurance: assurance
        )
    }

    // MARK: - Execution

    /// Executes an approved plan. Credential values are resolved here and never written.
    public static func execute(
        plan: Plan,
        roles: [RolePersona],
        scope: AuthorizedScope,
        operatorApproved: Bool,
        guardrail: NetworkGuard = NetworkGuard(),
        keychain: ((String) throws -> Data?)? = nil,
        maxBody: Int = 2_097_152,
        timeout: TimeInterval = 20
    ) async throws -> Execution {
        guard operatorApproved else {
            throw WorkbenchError.invalid("Auth matrix execution requires explicit operator approval.")
        }
        guard !plan.autoExecute, plan.requiresOperatorApproval, !plan.createsEvidence, !plan.promotesFindings else {
            throw WorkbenchError.invalid("Auth matrix plan violates the lead-only execution invariant.")
        }
        guard plan.redirectPolicy == "refuse", plan.cells.allSatisfy({ !$0.followRedirects }) else {
            throw WorkbenchError.invalid("Auth matrix plans must refuse redirects.")
        }
        var seenRoles = Set<Role>()
        for persona in roles where !seenRoles.insert(persona.role).inserted {
            throw WorkbenchError.invalid("Auth matrix role personas must be unique.")
        }
        try scope.validate()
        let roleBy = Dictionary(uniqueKeysWithValues: roles.map { ($0.role, $0) })
        let replayer = RequestReplayer(guardrail: guardrail)
        var observations: [String: ProbeResponseAnalyzer.Observation] = [:]
        for cell in plan.cells {
            guard let persona = roleBy[cell.role] else {
                throw WorkbenchError.invalid("No role persona supplied for \(cell.role.rawValue).")
            }
            guard let url = URL(string: cell.url) else {
                throw WorkbenchError.invalid("Auth matrix cell has an invalid URL.")
            }
            let headers = try persona.credential.resolve(keychain: keychain)
            let identity = ReplayIdentity(label: cell.id, authorized: cell.expectedAuthorized, headers: headers)
            let result = try await replayer.send(
                method: cell.method,
                url: url,
                baseHeaders: cell.body == nil ? [:] : ["Content-Type": "application/json"],
                body: cell.body.map { Data($0.utf8) },
                identity: identity,
                scope: scope,
                maxBody: maxBody,
                timeout: timeout
            )
            observations[cell.id] = ProbeResponseAnalyzer.Observation(result)
        }
        return Execution(observations: observations)
    }

    // MARK: - Analysis

    public static func analyze(plan: Plan, execution: Execution) throws -> Analysis {
        try analyze(plan: plan, observations: execution.observations)
    }

    public static func analyze(plan: Plan, observations: [String: ProbeResponseAnalyzer.Observation]) throws -> Analysis {
        let cellsByID = Dictionary(plan.cells.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var signals: [Signal] = []
        for comparison in plan.comparisons {
            guard let baselineCell = cellsByID[comparison.baselineCellID],
                  let testCell = cellsByID[comparison.testCellID] else {
                throw WorkbenchError.invalid("Auth matrix comparison references an unknown cell.")
            }
            guard let baseline = observations[baselineCell.id],
                  let test = observations[testCell.id] else {
                throw WorkbenchError.invalid("Auth matrix execution is missing observations for \(baselineCell.id) or \(testCell.id).")
            }
            let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: test)
            let mapping = classification(for: comparison.kind)
            let metrics = Signal.Metrics(
                baselineStatus: verdict.metrics.baselineStatus,
                testStatus: verdict.metrics.mutatedStatus,
                statusDelta: verdict.metrics.statusDelta,
                baselineBodyBytes: verdict.metrics.baselineBodyBytes,
                testBodyBytes: verdict.metrics.mutatedBodyBytes,
                bodyLengthRatio: verdict.metrics.bodyLengthRatio,
                headerDiffNames: verdict.metrics.headerDiffs.map(\.name).sorted(),
                normalizedBodyEqual: verdict.metrics.normalizedBodyEqual,
                structuralSimilarity: verdict.metrics.structuralSimilarity,
                responseTimeDeltaMilliseconds: verdict.metrics.responseTimeDeltaMilliseconds
            )
            signals.append(Signal(
                comparisonID: comparison.id,
                targetID: comparison.targetID,
                kind: comparison.kind,
                baselineRole: baselineCell.role,
                testRole: testCell.role,
                objectID: comparison.objectID,
                tier: verdict.tier,
                cwe: mapping.cwe,
                owasp: mapping.owasp,
                metrics: metrics,
                reasons: verdict.reasons,
                detail: "\(comparison.detail) \(verdict.detail)"
            ))
        }
        signals.sort { $0.comparisonID < $1.comparisonID }
        let confirmed = signals.filter { $0.tier == .confirmedSignal }.count
        let ambiguous = signals.filter { $0.tier == .ambiguous }.count
        let noise = signals.filter { $0.tier == .noise }.count
        let detail: String
        if signals.isEmpty {
            detail = "No differential comparisons were present in the plan."
        } else {
            detail = "Analyzed \(signals.count) authorization differential(s): confirmed \(confirmed), ambiguous \(ambiguous), noise \(noise). Confirmed signals remain LEADS until captured and promoted through FindingVerification."
        }
        return Analysis(signals: signals, confirmedCount: confirmed, ambiguousCount: ambiguous, noiseCount: noise, detail: detail)
    }

    private static func classification(for kind: DifferentialKind) -> (cwe: String, owasp: String) {
        switch kind {
        case .horizontalPrivilegeEscalation:
            return ("CWE-639", "API1:2023 Broken Object Level Authorization")
        case .verticalPrivilegeEscalation:
            return ("CWE-285", "API5:2023 Broken Function Level Authorization")
        case .brokenTokenRevocation:
            return ("CWE-613", "API2:2023 Broken Authentication")
        }
    }

    private static func cellKey(targetID: String, role: Role, objectID: String?) -> String {
        "\(targetID)|\(role.rawValue)|\(objectID ?? "")"
    }
}

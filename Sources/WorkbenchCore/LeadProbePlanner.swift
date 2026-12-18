import Foundation

/// Bridges correlation LEADS into operator-reviewable probe templates.
///
/// The planner is pure and offline. It never sends a request, never creates evidence, and
/// never promotes a Finding. It turns high-priority correlation paths into:
///   - a `RequestProbeTemplate` for `RequestReplayer` (redirects are always refused), and
///   - a `BolaProbeTemplate` for `BolaSweep` when an object-shaped parameter exists.
///
/// Every template is `AuthorizedScope`-checked before it is emitted. Credentials are supplied
/// only at execution time and are never stored in the template; receipt hashing includes header
/// *names* only, so a token value cannot enter the SHA-256 material.
public enum LeadProbePlanner {
    public static let supportedRules: Set<String> = [
        AttackPathCorrelation.Rule.chainedExposure.rawValue,
        AttackPathCorrelation.Rule.chainedAccessControl.rawValue,
        AttackPathCorrelation.Rule.parameterizedLiveSurface.rawValue
    ]

    public static let maxLeadsPerPlan = 50
    public static let maxParameterNames = 32
    public static let assurance = "LEADS only. Probe templates are planning artifacts: operator approval is required, AuthorizedScope is enforced, redirects are refused, and credential values are excluded before SHA-256 hashing."

    public struct IdentityTemplate: Codable, Equatable, Hashable, Sendable {
        public let label: String
        public let authorized: Bool
        public let requiredHeaderNames: [String]

        private enum CodingKeys: String, CodingKey {
            case label, authorized
            case requiredHeaderNames = "required_header_names"
        }

        public init(label: String, authorized: Bool, requiredHeaderNames: [String] = []) {
            self.label = label
            self.authorized = authorized
            self.requiredHeaderNames = requiredHeaderNames
        }
    }

    public static let standardAccessControlIdentities: [IdentityTemplate] = [
        IdentityTemplate(label: "owner", authorized: true, requiredHeaderNames: ["Authorization"]),
        IdentityTemplate(label: "attacker", authorized: false, requiredHeaderNames: ["Authorization"]),
        IdentityTemplate(label: "anonymous", authorized: false)
    ]

    public struct RequestProbeTemplate: Codable, Equatable, Sendable {
        public let method: String
        public let urlTemplate: String
        public let identities: [IdentityTemplate]
        public let followRedirects: Bool
        public let maxBodyBytes: Int
        public let timeoutSeconds: Int

        private enum CodingKeys: String, CodingKey {
            case method
            case urlTemplate = "url_template"
            case identities
            case followRedirects = "follow_redirects"
            case maxBodyBytes = "max_body_bytes"
            case timeoutSeconds = "timeout_seconds"
        }

        public init(
            method: String = "GET",
            urlTemplate: String,
            identities: [IdentityTemplate] = LeadProbePlanner.standardAccessControlIdentities,
            followRedirects: Bool = false,
            maxBodyBytes: Int = 2_097_152,
            timeoutSeconds: Int = 20
        ) throws {
            guard followRedirects == false else {
                throw WorkbenchError.invalid("Lead probes must not follow redirects.")
            }
            guard let sanitized = LeadProbePlanner.sanitizedURLTemplate(urlTemplate) else {
                throw WorkbenchError.invalid("Lead probe URL must be a valid HTTP(S) URL.")
            }
            self.method = method.uppercased()
            self.urlTemplate = sanitized
            self.identities = identities
            self.followRedirects = false
            self.maxBodyBytes = max(1, maxBodyBytes)
            self.timeoutSeconds = max(1, timeoutSeconds)
        }

        public func materializedURL(objectID: String = "1") throws -> URL {
            let concrete = try LeadProbePlanner.materializedURLString(urlTemplate, objectID: objectID)
            guard let url = URL(string: concrete),
                  let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
                  url.host != nil, url.user == nil, url.password == nil else {
                throw WorkbenchError.invalid("Lead probe URL is not a valid HTTP(S) URL.")
            }
            return url
        }

        public func replayIdentities(headersByLabel: [String: [String: String]] = [:]) -> [ReplayIdentity] {
            identities.map { identity in
                ReplayIdentity(
                    label: identity.label,
                    authorized: identity.authorized,
                    headers: headersByLabel[identity.label] ?? [:]
                )
            }
        }

        /// Canonical receipt material. Header values are deliberately excluded; only names are
        /// included, so a credential cannot enter the hostReceipt SHA-256 input.
        public func redactedReceiptMaterial(headersByLabel: [String: [String: String]] = [:]) -> [String: Any] {
            let identityMaterial: [[String: Any]] = identities.map { identity in
                let supplied = headersByLabel[identity.label] ?? [:]
                let names = Set(identity.requiredHeaderNames).union(supplied.keys).sorted()
                return [
                    "label": identity.label,
                    "authorized": identity.authorized,
                    "header_names": names
                ]
            }
            return [
                "method": method,
                "url_template": LeadProbePlanner.sanitizedURLTemplate(urlTemplate) ?? "https://invalid.local/{redacted}",
                "follow_redirects": false,
                "max_body_bytes": maxBodyBytes,
                "timeout_seconds": timeoutSeconds,
                "identities": identityMaterial
            ]
        }

        public func redactedReceiptSHA256(headersByLabel: [String: [String: String]] = [:]) throws -> String {
            let data = try JSONSerialization.data(
                withJSONObject: redactedReceiptMaterial(headersByLabel: headersByLabel),
                options: [.sortedKeys]
            )
            return ToolReceipt.hash(data)
        }
    }

    public struct BolaProbeTemplate: Codable, Equatable, Sendable {
        public let method: String
        public let urlTemplate: String
        public let identities: [IdentityTemplate]
        public let suggestedObjectIDs: [String]
        public let ownershipInstruction: String

        private enum CodingKeys: String, CodingKey {
            case method
            case urlTemplate = "url_template"
            case identities
            case suggestedObjectIDs = "suggested_object_ids"
            case ownershipInstruction = "ownership_instruction"
        }

        public init(
            method: String = "GET",
            urlTemplate: String,
            identities: [IdentityTemplate] = LeadProbePlanner.standardAccessControlIdentities,
            suggestedObjectIDs: [String] = ["1", "2"]
        ) throws {
            guard let sanitized = LeadProbePlanner.sanitizedURLTemplate(urlTemplate),
                  let bola = LeadProbePlanner.bolaURLTemplate(from: sanitized) else {
                throw WorkbenchError.invalid("BOLA probe URL must contain a path or query parameter placeholder.")
            }
            self.method = method.uppercased()
            self.urlTemplate = bola
            self.identities = identities
            self.suggestedObjectIDs = suggestedObjectIDs
            self.ownershipInstruction = "Declare which object IDs each identity legitimately owns before running the sweep; ownership is operator-supplied, never inferred from a response."
        }

        public func url(objectID: String) throws -> URL {
            let concrete = try LeadProbePlanner.materializedURLString(urlTemplate, objectID: objectID)
            guard let url = URL(string: concrete),
                  let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
                  url.host != nil, url.user == nil, url.password == nil else {
                throw WorkbenchError.invalid("BOLA probe URL is not a valid HTTP(S) URL.")
            }
            return url
        }

        public func bolaIdentities(
            ownedObjectIDsByLabel: [String: [String]],
            headersByLabel: [String: [String: String]] = [:]
        ) -> [BolaIdentity] {
            identities.map { identity in
                BolaIdentity(
                    label: identity.label,
                    ownedObjectIDs: ownedObjectIDsByLabel[identity.label] ?? [],
                    headers: headersByLabel[identity.label] ?? [:]
                )
            }
        }

        public func redactedReceiptMaterial(headersByLabel: [String: [String: String]] = [:]) -> [String: Any] {
            let identityMaterial: [[String: Any]] = identities.map { identity in
                let supplied = headersByLabel[identity.label] ?? [:]
                let names = Set(identity.requiredHeaderNames).union(supplied.keys).sorted()
                return [
                    "label": identity.label,
                    "authorized": identity.authorized,
                    "header_names": names
                ]
            }
            return [
                "method": method,
                "url_template": urlTemplate,
                "suggested_object_ids": suggestedObjectIDs,
                "identities": identityMaterial
            ]
        }

        public func redactedReceiptSHA256(headersByLabel: [String: [String: String]] = [:]) throws -> String {
            let data = try JSONSerialization.data(
                withJSONObject: redactedReceiptMaterial(headersByLabel: headersByLabel),
                options: [.sortedKeys]
            )
            return ToolReceipt.hash(data)
        }
    }

    public struct LeadProbe: Codable, Equatable, Identifiable, Sendable {
        public let id: String
        public let pathID: String
        public let ruleID: String
        public let priority: AttackPathCorrelation.Priority
        public let score: Int
        public let host: String
        public let title: String
        public let rationale: String
        public let origin: String
        public let endpointShape: String
        public let parameterNames: [String]
        public let request: RequestProbeTemplate
        public let bola: BolaProbeTemplate?
        public let templateSHA256: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool

        private enum CodingKeys: String, CodingKey {
            case id
            case pathID = "path_id"
            case ruleID = "rule_id"
            case priority, score, host, title, rationale, origin
            case endpointShape = "endpoint_shape"
            case parameterNames = "parameter_names"
            case request, bola
            case templateSHA256 = "template_sha256"
            case autoExecute = "auto_execute"
            case requiresOperatorApproval = "requires_operator_approval"
            case createsEvidence = "creates_evidence"
            case promotesFindings = "promotes_findings"
        }

        public init(
            pathID: String,
            ruleID: String,
            priority: AttackPathCorrelation.Priority,
            score: Int,
            host: String,
            title: String,
            rationale: String,
            origin: String,
            endpointShape: String,
            parameterNames: [String],
            request: RequestProbeTemplate,
            bola: BolaProbeTemplate?
        ) {
            self.id = "probe-" + ToolReceipt.hash(Data(pathID.utf8)).prefix(16)
            self.pathID = pathID
            self.ruleID = ruleID
            self.priority = priority
            self.score = score
            self.host = host
            self.title = title
            self.rationale = rationale
            self.origin = origin
            self.endpointShape = endpointShape
            self.parameterNames = parameterNames
            self.request = request
            self.bola = bola
            self.templateSHA256 = LeadProbePlanner.templateHash(request: request, bola: bola)
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.createsEvidence = false
            self.promotesFindings = false
        }
    }

    public struct Skipped: Codable, Equatable, Sendable {
        public let pathID: String
        public let ruleID: String
        public let reason: String

        private enum CodingKeys: String, CodingKey {
            case pathID = "path_id"
            case ruleID = "rule_id"
            case reason
        }

        public init(pathID: String, ruleID: String, reason: String) {
            self.pathID = pathID
            self.ruleID = ruleID
            self.reason = reason
        }
    }

    public struct Plan: Codable, Equatable, Sendable {
        public let leads: [LeadProbe]
        public let skipped: [Skipped]
        public let manifestSHA256: String
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let redirectPolicy: String
        public let assurance: String

        private enum CodingKeys: String, CodingKey {
            case leads, skipped
            case manifestSHA256 = "manifest_sha256"
            case detail
            case autoExecute = "auto_execute"
            case requiresOperatorApproval = "requires_operator_approval"
            case redirectPolicy = "redirect_policy"
            case assurance
        }

        public init(
            leads: [LeadProbe],
            skipped: [Skipped],
            manifestSHA256: String,
            detail: String
        ) {
            self.leads = leads
            self.skipped = skipped
            self.manifestSHA256 = manifestSHA256
            self.detail = detail
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.redirectPolicy = "refuse"
            self.assurance = LeadProbePlanner.assurance
        }
    }

    public static func plan(
        corpus: ScanCorpus,
        scope: AuthorizedScope,
        maxLeads: Int = 20
    ) throws -> Plan {
        try plan(
            report: AttackPathCorrelation.correlate(corpus),
            corpus: corpus,
            scope: scope,
            maxLeads: maxLeads
        )
    }

    public static func plan(
        report: AttackPathCorrelation.Report,
        corpus: ScanCorpus,
        scope: AuthorizedScope,
        maxLeads: Int = 20
    ) throws -> Plan {
        try scope.validate()
        let cap = max(0, min(maxLeads, maxLeadsPerPlan))
        let candidates = report.paths.filter { supportedRules.contains($0.ruleID) }
        var leads: [LeadProbe] = []
        var skipped: [Skipped] = []

        for path in candidates.prefix(cap) {
            guard let endpoint = endpoint(for: path, in: corpus) else {
                skipped.append(Skipped(pathID: path.id, ruleID: path.ruleID, reason: "No normalized endpoint in the corpus matched this lead."))
                continue
            }
            let parameters = uniqueParameters(corpus.parameters(for: endpoint))
            guard !parameters.isEmpty else {
                skipped.append(Skipped(pathID: path.id, ruleID: path.ruleID, reason: "The lead endpoint has no normalized query or path parameter to probe."))
                continue
            }
            let names = Array(Set(parameters.map(\.name))).sorted().prefix(maxParameterNames)
            let template = urlTemplate(for: endpoint, parameters: parameters)
            let concrete = template
                .replacingOccurrences(of: "{id}", with: "1")
                .replacingOccurrences(of: "{redacted}", with: "1")
            guard let concreteURL = URL(string: concrete) else {
                skipped.append(Skipped(pathID: path.id, ruleID: path.ruleID, reason: "The sanitized endpoint did not form a valid URL."))
                continue
            }
            do {
                _ = try scope.authorize(
                    concreteURL,
                    explicitPort: endpoint.port,
                    explicitPath: concreteURL.path
                )
            } catch {
                throw WorkbenchError.invalid("Lead \(path.id) target is not authorized: \(error.localizedDescription)")
            }

            let request = try RequestProbeTemplate(method: "GET", urlTemplate: template)
            let bola = try? bolaTemplate(for: endpoint, parameters: parameters)
            leads.append(LeadProbe(
                pathID: path.id,
                ruleID: path.ruleID,
                priority: path.priority,
                score: path.score,
                host: path.host,
                title: path.title,
                rationale: path.rationale,
                origin: endpoint.origin.display,
                endpointShape: template,
                parameterNames: Array(names),
                request: request,
                bola: bola
            ))
        }

        let detail: String
        if leads.isEmpty {
            if candidates.isEmpty {
                detail = "No high-priority correlation path (chainedExposure, chainedAccessControl, parameterizedLiveSurface) was present. No probes were planned."
            } else {
                detail = "High-priority leads were present but none produced an in-scope parameterized probe. No probes were planned; see skipped."
            }
        } else {
            detail = "Planned \(leads.count) operator-reviewable probe template(s) from \(candidates.count) high-priority lead(s). No probe was executed, no evidence was created, and no finding was promoted. Redirects are refused."
        }
        return Plan(
            leads: leads,
            skipped: skipped,
            manifestSHA256: try manifestHash(leads),
            detail: detail
        )
    }

    // MARK: - Derivation

    private static func endpoint(for path: AttackPathCorrelation.Path, in corpus: ScanCorpus) -> ScanEndpoint? {
        let matches = path.steps
            .filter { $0.kind == .endpoint }
            .compactMap { step in
                corpus.endpoints.first { $0.host == path.host && $0.display == step.label }
            }
        return matches.first(where: { !corpus.parameters(for: $0).isEmpty }) ?? matches.first
    }

    private static func uniqueParameters(_ parameters: [ScanParameter]) -> [ScanParameter] {
        var seen = Set<String>()
        return parameters
            .filter { seen.insert("\($0.location.rawValue)|\($0.name)").inserted }
            .sorted {
                if $0.location.rawValue != $1.location.rawValue { return $0.location.rawValue < $1.location.rawValue }
                return $0.name < $1.name
            }
    }

    private static func urlTemplate(for endpoint: ScanEndpoint, parameters: [ScanParameter]) -> String {
        let query = Array(Set(parameters.filter { $0.location == .query }.map { "\($0.name)={redacted}" })).sorted()
        let suffix = query.isEmpty ? "" : "?" + query.joined(separator: "&")
        return endpoint.origin.display + endpoint.pathShape + suffix
    }

    private static func bolaTemplate(for endpoint: ScanEndpoint, parameters: [ScanParameter]) throws -> BolaProbeTemplate? {
        let pathParameters = parameters.filter { $0.location == .path }
        let queryParameters = parameters.filter { $0.location == .query }
        let base = endpoint.origin.display + endpoint.pathShape

        if !pathParameters.isEmpty, base.contains("{redacted}") {
            let template = replacingFirst(base, target: "{redacted}", with: "{id}")
            return try BolaProbeTemplate(urlTemplate: template)
        }
        if let first = queryParameters.first {
            var parts = queryParameters.map { "\($0.name)={redacted}" }
            parts[0] = "\(first.name)={id}"
            return try BolaProbeTemplate(urlTemplate: base + "?" + parts.joined(separator: "&"))
        }
        return nil
    }

    private static func replacingFirst(_ value: String, target: String, with replacement: String) -> String {
        guard let range = value.range(of: target) else { return value }
        return value.replacingCharacters(in: range, with: replacement)
    }

    // MARK: - URL redaction

    /// Rebuilds a sanitized HTTP(S) template with query values replaced by `{redacted}`.
    /// Path segments are passed through the same sanitizer used by offline report import.
    static func sanitizedURLTemplate(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let normalized = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        let parseable = normalized
            .replacingOccurrences(of: "{redacted}", with: "1")
            .replacingOccurrences(of: "{id}", with: "1")
        guard let components = URLComponents(string: parseable),
              let scheme = components.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil else {
            return nil
        }
        let path = (try? OfflineReportImportSupport.sanitizedPathShape(
            components.percentEncodedPath,
            source: "lead probe",
            line: 0
        )) ?? "/{redacted}"
        let queryNames = Array(Set((components.queryItems ?? []).compactMap {
            ScanIngest.sanitizedParameterName($0.name)
        })).sorted().prefix(maxParameterNames)
        let query = queryNames.isEmpty ? "" : "?" + queryNames.map { "\($0)={redacted}" }.joined(separator: "&")
        let displayHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        let defaultPort = scheme == "https" ? 443 : 80
        let port = components.port.map { $0 == defaultPort ? "" : ":\($0)" } ?? ""
        return "\(scheme)://\(displayHost)\(port)\(path)\(query)"
    }

    private static func bolaURLTemplate(from sanitized: String) -> String? {
        guard sanitized.contains("{redacted}") else { return nil }
        return replacingFirst(sanitized, target: "{redacted}", with: "{id}")
    }

    private static func materializedURLString(_ template: String, objectID: String) throws -> String {
        let id = objectID.trimmingCharacters(in: .whitespacesAndNewlines)
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        guard !id.isEmpty, id.count <= 128,
              id.unicodeScalars.allSatisfy({ $0.isASCII && allowed.contains($0) }) else {
            throw WorkbenchError.invalid("Object ID must be a short ASCII identifier without path or query separators.")
        }
        return template
            .replacingOccurrences(of: "{id}", with: id)
            .replacingOccurrences(of: "{redacted}", with: id)
    }

    // MARK: - Receipt hashing

    private static func templateHash(request: RequestProbeTemplate, bola: BolaProbeTemplate?) -> String {
        var material: [String: Any] = ["request": request.redactedReceiptMaterial()]
        if let bola {
            material["bola"] = bola.redactedReceiptMaterial()
        }
        let data = (try? JSONSerialization.data(withJSONObject: material, options: [.sortedKeys])) ?? Data()
        return ToolReceipt.hash(data)
    }

    private static func manifestHash(_ leads: [LeadProbe]) throws -> String {
        let material = leads.map { lead in
            ["id": lead.id, "template_sha256": lead.templateSHA256]
        }
        let data = try JSONSerialization.data(withJSONObject: material, options: [.sortedKeys])
        return ToolReceipt.hash(data)
    }
}

public struct BolaProbeCell: Codable, Equatable, Sendable {
    public let identity: BolaIdentity
    public let objectID: String
    public let url: String

    private enum CodingKeys: String, CodingKey {
        case identity
        case objectID = "object_id"
        case url
    }

    public init(identity: BolaIdentity, objectID: String, url: String) {
        self.identity = identity
        self.objectID = objectID
        self.url = url
    }
}

public extension BolaSweep {
    /// Materializes a BOLA/IDOR probe matrix without sending anything. Ownership and credentials
    /// remain operator-supplied, and every URL is re-checked against the active scope.
    static func plan(
        template: LeadProbePlanner.BolaProbeTemplate,
        objectIDs: [String],
        ownedObjectIDsByLabel: [String: [String]],
        headersByLabel: [String: [String: String]] = [:],
        scope: AuthorizedScope
    ) throws -> [BolaProbeCell] {
        let ids = objectIDs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        guard !ids.isEmpty, Set(ids).count == ids.count else {
            throw WorkbenchError.invalid("BOLA probe needs unique non-empty object IDs.")
        }
        let identities = template.bolaIdentities(
            ownedObjectIDsByLabel: ownedObjectIDsByLabel,
            headersByLabel: headersByLabel
        )
        guard !identities.isEmpty else {
            throw WorkbenchError.invalid("BOLA probe has no identities.")
        }
        var cells: [BolaProbeCell] = []
        for identity in identities {
            for objectID in ids {
                let url = try template.url(objectID: objectID)
                _ = try scope.authorize(url, explicitPort: url.port, explicitPath: url.path)
                cells.append(BolaProbeCell(identity: identity, objectID: objectID, url: url.absoluteString))
            }
        }
        return cells
    }
}

public extension RequestReplayer {
    /// Executes a reviewed request probe under every template identity. The caller must have
    /// obtained operator approval; this method does not create evidence or promote a Finding.
    /// Redirects are refused by the underlying replayer.
    func send(
        template: LeadProbePlanner.RequestProbeTemplate,
        objectID: String = "1",
        headersByLabel: [String: [String: String]] = [:],
        scope: AuthorizedScope,
        maxBody: Int = 2_097_152,
        timeout: TimeInterval = 20
    ) async throws -> [ReplayResult] {
        guard template.followRedirects == false else {
            throw WorkbenchError.invalid("Lead probes must not follow redirects.")
        }
        let url = try template.materializedURL(objectID: objectID)
        let identities = template.replayIdentities(headersByLabel: headersByLabel)
        guard !identities.isEmpty else {
            throw WorkbenchError.invalid("Lead probe has no identities.")
        }
        var results: [ReplayResult] = []
        results.reserveCapacity(identities.count)
        for identity in identities {
            results.append(try await send(
                method: template.method,
                url: url,
                identity: identity,
                scope: scope,
                maxBody: maxBody,
                timeout: timeout
            ))
        }
        return results
    }
}

public extension ArtexWorkflow.DualGraphState {
    /// Adds correlation lead endpoint shapes to the asset graph and proposes one stage-5
    /// Dalfox review intent per lead. Intents remain `.awaitingApproval` (or `.blockedByPolicy`)
    /// and are never executed by this method.
    @discardableResult
    mutating func ingestLeadProbes(
        _ plan: LeadProbePlanner.Plan,
        scope: AuthorizedScope,
        maxLeads: Int = 20
    ) -> [ArtexWorkflow.ExplorationIntent] {
        let cap = max(0, min(maxLeads, LeadProbePlanner.maxLeadsPerPlan))
        var existingIDs = Set(intents.map(\.id))
        var added: [ArtexWorkflow.ExplorationIntent] = []
        for lead in plan.leads.prefix(cap) {
            let asset = ArtexWorkflow.AssetNode(kind: .endpointShape, host: lead.host, value: lead.endpointShape)
            _ = upsertAsset(asset, scope: scope)
            guard let url = try? lead.request.materializedURL(objectID: "1") else { continue }
            let candidate = ArtexWorkflow.ExplorationIntent(
                stage: .parameterAndAccessReview,
                anchorAssetID: asset.id,
                tool: ReconControl.Tool.dalfox.rawValue,
                target: url.absoluteString,
                rationale: "LEAD \(lead.id) [\(lead.ruleID)]: operator-review-only probe template. Verify parameter handling with scoped, non-destructive requests. \(lead.rationale)",
                noiseUnits: 2
            )
            guard existingIDs.insert(candidate.id).inserted else { continue }
            var checked = candidate
            if (try? scope.authorize(url, explicitPort: url.port, explicitPath: url.path)) != nil,
               governor.canSchedule(cost: candidate.noiseUnits) {
                checked.state = .awaitingApproval
            } else {
                checked.state = .blockedByPolicy
            }
            intents.append(checked)
            added.append(checked)
        }
        return added
    }
}

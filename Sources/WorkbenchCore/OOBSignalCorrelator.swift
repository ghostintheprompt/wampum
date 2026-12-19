import Foundation

/// Correlates payload-stripped Interactsh callbacks with review-only probe plans.
///
/// The correlator is offline. It consumes sanitized `Interaction` records, verifies
/// every probe target against `AuthorizedScope`, enforces the engagement time window, and matches
/// unique canary IDs back to `LeadProbePlanner` or `PayloadMutator` artifacts. A callback confirms
/// only that the canary was triggered; it does not create evidence or promote a Finding.
public enum OOBSignalCorrelator {
    public static let maxInteractions = 5_000
    public static let maxProbes = 500
    public static let assurance = "LEADS only. OOB correlation confirms that a canary was observed; it does not create evidence or promote a finding. Payloads and raw request/response bodies are stripped, AuthorizedScope is enforced, and the engagement window is mandatory."

    public enum Source: String, Codable, CaseIterable, Sendable {
        case leadProbe
        case payloadMutation
    }

    public enum BlindKind: String, Codable, CaseIterable, Sendable {
        case blindSSRF
        case blindXXE
        case blindCommandInjection
        case blindTemplateInjection

        public var cwe: String {
            switch self {
            case .blindSSRF: return "CWE-918"
            case .blindXXE: return "CWE-611"
            case .blindCommandInjection: return "CWE-78"
            case .blindTemplateInjection: return "CWE-1336"
            }
        }
    }

    public struct Interaction: Codable, Equatable, Sendable {
        public let proto: String
        public let uniqueID: String
        public let remoteAddress: String
        public let timestamp: String

        public init(proto: String, uniqueID: String, remoteAddress: String, timestamp: String) {
            self.proto = proto
            self.uniqueID = uniqueID
            self.remoteAddress = remoteAddress
            self.timestamp = timestamp
        }
    }

    public struct ProbeReference: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let probeID: String
        public let source: Source
        public let kind: BlindKind
        public let canaryID: String
        public let host: String
        public let target: String
        public let method: String
        public let cwe: String
        public let evidenceIDs: [String]

        public init(
            id: String? = nil,
            probeID: String,
            source: Source,
            kind: BlindKind,
            canaryID: String,
            host: String,
            target: String,
            method: String = "GET",
            cwe: String? = nil,
            evidenceIDs: [String] = []
        ) throws {
            let cleanProbe = probeID.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanCanary = canaryID.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let cleanTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanProbe.isEmpty, cleanProbe.utf8.count <= 160 else {
                throw WorkbenchError.invalid("OOB probe reference needs a short non-empty probe ID.")
            }
            guard Self.validCanary(cleanCanary) else {
                throw WorkbenchError.invalid("OOB canary must be 8-128 ASCII letters, digits, dots, or hyphens.")
            }
            guard !cleanHost.isEmpty, !cleanTarget.isEmpty else {
                throw WorkbenchError.invalid("OOB probe reference needs a host and target.")
            }
            let normalizedMethod = method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            guard ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(normalizedMethod) else {
                throw WorkbenchError.invalid("Unsupported OOB probe method: \(method)")
            }
            self.id = id?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
                ? id!.trimmingCharacters(in: .whitespacesAndNewlines)
                : "oob-probe-" + ToolReceipt.hash(Data("\(cleanProbe)\n\(cleanCanary)\n\(cleanHost)\n\(cleanTarget)".utf8)).prefix(16)
            self.probeID = cleanProbe
            self.source = source
            self.kind = kind
            self.canaryID = cleanCanary
            self.host = cleanHost
            self.target = cleanTarget
            self.method = normalizedMethod
            self.cwe = (cwe ?? kind.cwe).uppercased()
            self.evidenceIDs = Array(evidenceIDs.prefix(32))
        }

        public static func references(
            from plan: LeadProbePlanner.Plan,
            canaryByProbeID: [String: String],
            kind: BlindKind = .blindSSRF
        ) throws -> [ProbeReference] {
            try plan.leads.compactMap { lead in
                guard let canary = canaryByProbeID[lead.id] else { return nil }
                return try ProbeReference(
                    probeID: lead.id,
                    source: .leadProbe,
                    kind: kind,
                    canaryID: canary,
                    host: lead.host,
                    target: lead.request.urlTemplate,
                    method: lead.request.method,
                    cwe: kind.cwe
                )
            }
        }

        public static func references(
            from plan: PayloadMutator.Plan,
            canaryByMutationID: [String: String],
            kind: BlindKind = .blindCommandInjection
        ) throws -> [ProbeReference] {
            try plan.mutations.compactMap { mutation in
                guard let canary = canaryByMutationID[mutation.id],
                      let host = URL(string: mutation.urlTemplate
                        .replacingOccurrences(of: "{id}", with: "1")
                        .replacingOccurrences(of: "{redacted}", with: "1"))?.host else { return nil }
                return try ProbeReference(
                    probeID: mutation.id,
                    source: .payloadMutation,
                    kind: kind,
                    canaryID: canary,
                    host: host,
                    target: mutation.urlTemplate,
                    method: mutation.method,
                    cwe: kind.cwe
                )
            }
        }

        private static func validCanary(_ value: String) -> Bool {
            guard (8...128).contains(value.utf8.count) else { return false }
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-"))
            return value.unicodeScalars.allSatisfy { $0.isASCII && allowed.contains($0) }
        }
    }

    public struct Match: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let probe: ProbeReference
        public let interactions: [Interaction]
        public let verdict: ProbeResponseAnalyzer.Verdict
        public let protocols: [String]

        public var confirmed: Bool { verdict.tier == .confirmedSignal }

        public init(probe: ProbeReference, interactions: [Interaction]) {
            self.id = "oob-match-" + ToolReceipt.hash(Data("\(probe.id)\n\(interactions.map(\.uniqueID).joined(separator: ","))".utf8)).prefix(16)
            self.probe = probe
            self.interactions = interactions
            self.protocols = Array(Set(interactions.map(\.proto))).sorted()
            let reasons = ["OOB \(self.protocols.joined(separator: "/")) callback observed for canary \(probe.canaryID)"]
            let metrics = ProbeResponseAnalyzer.Metrics(
                baselineStatus: 0,
                mutatedStatus: 0,
                statusDelta: 0,
                baselineBodyBytes: 0,
                mutatedBodyBytes: 0,
                baselineNormalizedBodyBytes: 0,
                mutatedNormalizedBodyBytes: 0,
                bodyLengthRatio: 0,
                headerDiffs: [],
                reflectedCanaries: [],
                canaryHeaderNames: [],
                canaryBodyReflected: false,
                responseTimeDeltaMilliseconds: nil,
                responseTimeRatio: nil,
                rawBodyEqual: false,
                normalizedBodyEqual: false,
                structuralSimilarity: 0
            )
            self.verdict = ProbeResponseAnalyzer.Verdict(
                tier: .confirmedSignal,
                metrics: metrics,
                reasons: reasons
            )
        }
    }

    public struct Report: Codable, Equatable, Sendable {
        public let matches: [Match]
        public let unmatchedProbeIDs: [String]
        public let ignoredInteractionCount: Int
        public let windowStart: String
        public let windowEnd: String
        public let detail: String
        public let autoExecute: Bool
        public let requiresOperatorApproval: Bool
        public let createsEvidence: Bool
        public let promotesFindings: Bool
        public let payloadsRetained: Bool

        public init(
            matches: [Match],
            unmatchedProbeIDs: [String],
            ignoredInteractionCount: Int,
            window: DateInterval
        ) {
            self.matches = matches
            self.unmatchedProbeIDs = unmatchedProbeIDs
            self.ignoredInteractionCount = ignoredInteractionCount
            self.windowStart = ISO8601DateFormatter().string(from: window.start)
            self.windowEnd = ISO8601DateFormatter().string(from: window.end)
            self.detail = matches.isEmpty
                ? "No in-window OOB callback matched a registered canary."
                : "Matched \(matches.count) OOB callback set(s) to registered probes; \(ignoredInteractionCount) interaction(s) were outside the protocol/window filter. No payload, raw request, or response body was retained."
            self.autoExecute = false
            self.requiresOperatorApproval = true
            self.createsEvidence = false
            self.promotesFindings = false
            self.payloadsRetained = false
        }

        /// Feeds confirmed OOB matches into the review-only chain synthesizer.
        public func chainSignals() -> [ExploitChainSynthesizer.Signal] {
            matches.filter(\.confirmed).map { match in
                let kind: ExploitChainSynthesizer.SignalKind
                switch match.probe.kind {
                case .blindSSRF: kind = .oobBlindSSRF
                case .blindXXE: kind = .oobBlindXXE
                case .blindCommandInjection: kind = .oobCommandInjection
                case .blindTemplateInjection: kind = .oobTemplateInjection
                }
                return ExploitChainSynthesizer.Signal(
                    id: "oob:\(match.id)",
                    source: .oobCorrelator,
                    kind: kind,
                    host: match.probe.host,
                    target: match.probe.target,
                    title: "Confirmed \(match.probe.kind.rawValue) OOB callback",
                    detail: "Interactsh observed \(match.protocols.joined(separator: "/")) callback(s) for \(match.probe.canaryID). Payloads were stripped.",
                    tier: .confirmedSignal,
                    cwe: match.probe.cwe,
                    evidenceIDs: [match.probe.id] + match.probe.evidenceIDs
                )
            }
        }
    }

    public static func correlate(
        interactions: [Interaction],
        probes: [ProbeReference],
        scope: AuthorizedScope,
        window: DateInterval,
        now: Date = Date()
    ) throws -> Report {
        try scope.validate()
        guard window.start <= window.end else {
            throw WorkbenchError.invalid("OOB correlation window start must not be after its end.")
        }
        guard !probes.isEmpty else {
            throw WorkbenchError.invalid("OOB correlation needs at least one registered probe canary.")
        }
        guard probes.count <= maxProbes else {
            throw WorkbenchError.invalid("OOB correlation accepts at most \(maxProbes) probe references.")
        }
        var seenCanaries = Set<String>()
        for probe in probes {
            guard seenCanaries.insert(probe.canaryID.lowercased()).inserted else {
                throw WorkbenchError.invalid("OOB canaries must be unique per probe.")
            }
            let concrete = probe.target
                .replacingOccurrences(of: "{id}", with: "1")
                .replacingOccurrences(of: "{redacted}", with: "1")
            guard let url = URL(string: concrete),
                  let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
                  url.host != nil, url.user == nil, url.password == nil else {
                throw WorkbenchError.invalid("OOB probe target is not a valid HTTP(S) URL.")
            }
            _ = try scope.authorize(url, explicitPort: url.port, explicitPath: url.path, now: now)
        }

        var grouped: [String: [Interaction]] = [:]
        var ignored = 0
        let allowedProtocols: Set<String> = ["dns", "http", "https", "smtp", "smtps"]
        for interaction in interactions.prefix(maxInteractions) {
            guard allowedProtocols.contains(interaction.proto.lowercased()),
                  let observed = timestamp(interaction.timestamp),
                  window.contains(observed) else {
                ignored += 1
                continue
            }
            let id = interaction.uniqueID.lowercased()
            if let probe = probes.first(where: { probe in
                let canary = probe.canaryID.lowercased()
                return id == canary || id.hasPrefix(canary + ".")
            }) {
                grouped[probe.id, default: []].append(interaction)
            } else {
                ignored += 1
            }
        }

        let matches = probes.compactMap { probe -> Match? in
            guard let found = grouped[probe.id], !found.isEmpty else { return nil }
            return Match(probe: probe, interactions: found.sorted { $0.timestamp < $1.timestamp })
        }.sorted { $0.probe.id < $1.probe.id }
        let matchedIDs = Set(matches.map(\.probe.id))
        let unmatched = probes.filter { !matchedIDs.contains($0.id) }.map(\.probeID).sorted()
        return Report(matches: matches, unmatchedProbeIDs: unmatched, ignoredInteractionCount: ignored, window: window)
    }

    public static func correlate(
        interactionData: Data,
        probes: [ProbeReference],
        scope: AuthorizedScope,
        window: DateInterval,
        now: Date = Date()
    ) throws -> Report {
        let interactions = try parseInteractions(from: interactionData)
        return try correlate(interactions: interactions, probes: probes, scope: scope, window: window, now: now)
    }

    /// Parses bounded `interactsh-client -json` JSONL. Only protocol, unique ID, remote address,
    /// and timestamp survive; raw DNS/HTTP/SMTP payloads and request/response bodies are dropped.
    public static func parseInteractions(from data: Data) throws -> [Interaction] {
        guard data.count <= 16_777_216 else {
            throw WorkbenchError.invalid("Interactsh output exceeds 16 MB.")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkbenchError.invalid("Interactsh output must be UTF-8.")
        }
        var results: [Interaction] = []
        for (index, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            guard results.count < maxInteractions else {
                throw WorkbenchError.invalid("Interactsh output exceeds \(maxInteractions) interactions.")
            }
            guard let object = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
                throw WorkbenchError.invalid("Invalid Interactsh JSONL at line \(index + 1).")
            }
            let rawProtocol = ((object["protocol"] as? String) ?? "unknown").lowercased()
            let allowedProtocols: Set<String> = ["dns", "http", "https", "smtp", "smtps"]
            let proto = allowedProtocols.contains(rawProtocol) ? rawProtocol : "unknown"
            let rawID = (object["unique-id"] as? String) ?? (object["full-id"] as? String) ?? "unknown"
            let uniqueID = String(rawID.prefix(128).filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") })
            let rawRemote = (object["remote-address"] as? String) ?? "unknown"
            let remote = String(rawRemote.prefix(64).filter { $0.isASCII && ($0.isNumber || $0 == "." || $0 == ":" || ("a"..."f").contains($0) || ("A"..."F").contains($0)) })
            let rawTimestamp = (object["timestamp"] as? String) ?? ""
            let timestamp = String(rawTimestamp.prefix(40).filter { $0.isASCII && !$0.isNewline })
            results.append(Interaction(
                proto: proto,
                uniqueID: uniqueID.isEmpty ? "unknown" : uniqueID,
                remoteAddress: remote.isEmpty ? "unknown" : remote,
                timestamp: timestamp
            ))
        }
        return results
    }

    private static func timestamp(_ raw: String) -> Date? {
        let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return nil }
        if let epoch = Double(clean), epoch > 0 {
            return Date(timeIntervalSince1970: epoch > 10_000_000_000 ? epoch / 1_000 : epoch)
        }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: clean) { return date }
        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        return standard.date(from: clean)
    }
}

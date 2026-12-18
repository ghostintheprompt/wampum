import Foundation

/// Pure, offline correlation over an already-ingested, scope-gated `ScanCorpus`.
///
/// The engine builds one asset graph per corpus and applies deterministic graph-chaining
/// rules. A resulting `Path` is a LEAD: it explains why individually weak observations
/// (an open non-standard port, a parameterized endpoint, a low/info scanner match) deserve
/// review together. It never promotes a Finding, assigns exploitability, or claims impact.
public enum AttackPathCorrelation {
    public enum Priority: String, Codable, CaseIterable, Comparable, Sendable {
        case critical
        case high
        case medium
        case low
        case informational

        public init(score: Int) {
            switch score {
            case 85...: self = .critical
            case 70..<85: self = .high
            case 50..<70: self = .medium
            case 30..<50: self = .low
            default: self = .informational
            }
        }

        private var rank: Int {
            switch self {
            case .critical: return 0
            case .high: return 1
            case .medium: return 2
            case .low: return 3
            case .informational: return 4
            }
        }

        public static func < (lhs: Priority, rhs: Priority) -> Bool {
            lhs.rank < rhs.rank
        }
    }

    public enum Signal: String, Codable, CaseIterable, Hashable, Sendable {
        case openPort
        case nonStandardOpenPort
        case httpServiceBanner
        case liveOrigin
        case discoveredPath
        case gatedPath
        case parameterizedEndpoint
        case queryParameter
        case lowSeverityFinding
    }

    public enum Rule: String, Codable, CaseIterable, Identifiable, Sendable {
        case chainedExposure
        case chainedAccessControl
        case shadowPortHTTPSurface
        case parameterizedLiveSurface
        case lowSeverityOnDiscoveredPath
        case unconfirmedHTTPService

        public var id: String { rawValue }

        public var title: String {
            switch self {
            case .chainedExposure:
                return "Exposed service to parameterized endpoint to low finding"
            case .chainedAccessControl:
                return "Gated path plus parameterized surface plus low finding"
            case .shadowPortHTTPSurface:
                return "Non-standard port confirmed as a live HTTP origin"
            case .parameterizedLiveSurface:
                return "Parameterized endpoint on a live origin"
            case .lowSeverityOnDiscoveredPath:
                return "Low/info finding on an independently discovered path"
            case .unconfirmedHTTPService:
                return "HTTP-banner service without a confirmed live origin"
            }
        }

        public var rationale: String {
            switch self {
            case .chainedExposure:
                return "LEAD — a non-standard open port is confirmed live, exposes a parameterized endpoint, and carries a low/info scanner match. Each signal alone is weak; together they form a high-priority review path. Verify with scoped replay and capture evidence before promotion."
            case .chainedAccessControl:
                return "LEAD — an access-gated path was independently discovered alongside a parameterized endpoint and a low/info scanner match. This is an access-control review candidate, not a confirmed authorization bypass. Verify with scoped, non-destructive requests."
            case .shadowPortHTTPSurface:
                return "LEAD — nmap found a non-standard open port and httpx confirmed an HTTP(S) origin on it. Non-default web ports are often management or shadow surfaces. Verify the service and its exposure before testing."
            case .parameterizedLiveSurface:
                return "LEAD — a live origin exposes an endpoint with query or path parameters. Parameterized surfaces are injection and object-reference review candidates. Verify parameter handling with scoped, non-destructive requests."
            case .lowSeverityOnDiscoveredPath:
                return "LEAD — a low/info scanner match lands on a path that ffuf independently discovered as reachable. Low severity becomes actionable when corroborated by reachability. Verify with scoped replay and capture evidence before promotion."
            case .unconfirmedHTTPService:
                return "LEAD — nmap reports an HTTP-banner service but no live HTTP origin has been confirmed on that port. Confirm the service with a scoped httpx probe before treating it as a web surface."
            }
        }

        public var baseScore: Int {
            switch self {
            case .chainedExposure: return 88
            case .chainedAccessControl: return 80
            case .shadowPortHTTPSurface: return 68
            case .parameterizedLiveSurface: return 52
            case .lowSeverityOnDiscoveredPath: return 62
            case .unconfirmedHTTPService: return 38
            }
        }

        public var requiredSignals: [Signal] {
            switch self {
            case .chainedExposure:
                return [.nonStandardOpenPort, .liveOrigin, .parameterizedEndpoint, .lowSeverityFinding]
            case .chainedAccessControl:
                return [.gatedPath, .parameterizedEndpoint, .lowSeverityFinding]
            case .shadowPortHTTPSurface:
                return [.nonStandardOpenPort, .liveOrigin]
            case .parameterizedLiveSurface:
                return [.liveOrigin, .parameterizedEndpoint]
            case .lowSeverityOnDiscoveredPath:
                return [.discoveredPath, .lowSeverityFinding]
            case .unconfirmedHTTPService:
                return [.openPort, .httpServiceBanner]
            }
        }
    }

    /// The normalized asset graph. Nodes are sorted by ID and edges by `(from, to, kind)` so
    /// serialization and binary-search lookup are deterministic.
    public struct CorrelationGraph: Codable, Equatable, Sendable {
        public enum NodeKind: String, Codable, CaseIterable, Hashable, Sendable {
            case host
            case service
            case origin
            case endpoint
            case parameter
            case finding

            public var sortOrder: Int {
                switch self {
                case .host: return 0
                case .service: return 1
                case .origin: return 2
                case .endpoint: return 3
                case .parameter: return 4
                case .finding: return 5
                }
            }
        }

        public struct Node: Codable, Equatable, Identifiable, Sendable {
            public let id: String
            public let kind: NodeKind
            public let host: String
            public let label: String
            public let sources: [ScanSourceTool]

            public init(id: String, kind: NodeKind, host: String, label: String, sources: [ScanSourceTool]) {
                self.id = id
                self.kind = kind
                self.host = host
                self.label = label
                self.sources = sources
            }
        }

        public enum EdgeKind: String, Codable, CaseIterable, Hashable, Sendable {
            case exposesService
            case servesOrigin
            case serviceMatchesOrigin
            case exposesEndpoint
            case hasParameter
            case observedFinding
        }

        public struct Edge: Codable, Equatable, Hashable, Sendable {
            public let from: String
            public let to: String
            public let kind: EdgeKind

            public init(from: String, to: String, kind: EdgeKind) {
                self.from = from
                self.to = to
                self.kind = kind
            }
        }

        public let nodes: [Node]
        public let edges: [Edge]

        public init(nodes: [Node], edges: [Edge]) {
            self.nodes = nodes.sorted { $0.id < $1.id }
            self.edges = edges.sorted {
                if $0.from != $1.from { return $0.from < $1.from }
                if $0.to != $1.to { return $0.to < $1.to }
                return $0.kind.rawValue < $1.kind.rawValue
            }
        }

        public func node(_ id: String) -> Node? {
            var low = 0
            var high = nodes.count
            while low < high {
                let mid = (low + high) / 2
                if nodes[mid].id < id {
                    low = mid + 1
                } else {
                    high = mid
                }
            }
            guard low < nodes.count, nodes[low].id == id else { return nil }
            return nodes[low]
        }

        public func edges(from id: String) -> [Edge] {
            edges.filter { $0.from == id }
        }

        public func edges(to id: String) -> [Edge] {
            edges.filter { $0.to == id }
        }

        public static func hostID(_ host: String) -> String {
            "host:\(host)"
        }

        public static func serviceID(host: String, port: Int, proto: String) -> String {
            "service:\(host):\(port)/\(proto.lowercased())"
        }

        public static func originID(_ origin: ScanOrigin) -> String {
            "origin:\(origin.display)"
        }

        public static func endpointID(_ endpoint: ScanEndpoint) -> String {
            "endpoint:\(endpoint.display)"
        }

        public static func parameterID(endpoint: ScanEndpoint, name: String) -> String {
            "parameter:\(endpoint.display)#\(name)"
        }

        public static func findingID(_ finding: ScanFinding) -> String {
            "finding:\(finding.source.rawValue):\(finding.host):\(finding.templateID):\(finding.pathShape):\(finding.severity.rawValue)"
        }

        public static func build(from corpus: ScanCorpus) -> CorrelationGraph {
            var nodes: [String: Node] = [:]
            var edges: Set<Edge> = []

            func addNode(_ node: Node) {
                if let existing = nodes[node.id] {
                    nodes[node.id] = Node(
                        id: existing.id,
                        kind: existing.kind,
                        host: existing.host,
                        label: existing.label,
                        sources: mergedSources(existing.sources, node.sources)
                    )
                } else {
                    nodes[node.id] = node
                }
            }

            func addEdge(_ from: String, _ to: String, _ kind: EdgeKind) {
                guard from != to, nodes[from] != nil, nodes[to] != nil else { return }
                edges.insert(Edge(from: from, to: to, kind: kind))
            }

            for asset in corpus.assets {
                addNode(Node(
                    id: hostID(asset.host),
                    kind: .host,
                    host: asset.host,
                    label: asset.host,
                    sources: asset.sources
                ))
            }

            for service in corpus.services {
                let hostNodeID = hostID(service.host)
                addNode(Node(
                    id: hostNodeID,
                    kind: .host,
                    host: service.host,
                    label: service.host,
                    sources: service.sources
                ))
                let serviceNodeID = serviceID(host: service.host, port: service.port, proto: service.proto)
                let label = ["\(service.port)/\(service.proto)", service.state, service.service, service.product]
                    .filter { !$0.isEmpty }
                    .joined(separator: " ")
                addNode(Node(
                    id: serviceNodeID,
                    kind: .service,
                    host: service.host,
                    label: label,
                    sources: service.sources
                ))
                addEdge(hostNodeID, serviceNodeID, .exposesService)
            }

            for endpoint in corpus.endpoints {
                let hostNodeID = hostID(endpoint.host)
                addNode(Node(
                    id: hostNodeID,
                    kind: .host,
                    host: endpoint.host,
                    label: endpoint.host,
                    sources: endpoint.sources
                ))
                let originNodeID = originID(endpoint.origin)
                addNode(Node(
                    id: originNodeID,
                    kind: .origin,
                    host: endpoint.host,
                    label: endpoint.origin.display,
                    sources: endpoint.sources
                ))
                let endpointNodeID = endpointID(endpoint)
                addNode(Node(
                    id: endpointNodeID,
                    kind: .endpoint,
                    host: endpoint.host,
                    label: endpoint.display,
                    sources: endpoint.sources
                ))
                addEdge(hostNodeID, originNodeID, .servesOrigin)
                addEdge(originNodeID, endpointNodeID, .exposesEndpoint)

                for service in corpus.services where service.host == endpoint.host && service.port == endpoint.port {
                    let serviceNodeID = serviceID(host: service.host, port: service.port, proto: service.proto)
                    addEdge(serviceNodeID, originNodeID, .serviceMatchesOrigin)
                }
            }

            for parameter in corpus.parameters {
                let endpoint = ScanEndpoint(
                    host: parameter.host,
                    scheme: parameter.scheme,
                    port: parameter.port,
                    pathShape: parameter.pathShape,
                    methods: [],
                    statusCodes: [],
                    sources: parameter.sources
                )
                let hostNodeID = hostID(parameter.host)
                addNode(Node(
                    id: hostNodeID,
                    kind: .host,
                    host: parameter.host,
                    label: parameter.host,
                    sources: parameter.sources
                ))
                let originNodeID = originID(endpoint.origin)
                addNode(Node(
                    id: originNodeID,
                    kind: .origin,
                    host: parameter.host,
                    label: endpoint.origin.display,
                    sources: parameter.sources
                ))
                let endpointNodeID = endpointID(endpoint)
                addNode(Node(
                    id: endpointNodeID,
                    kind: .endpoint,
                    host: parameter.host,
                    label: endpoint.display,
                    sources: parameter.sources
                ))
                addEdge(hostNodeID, originNodeID, .servesOrigin)
                addEdge(originNodeID, endpointNodeID, .exposesEndpoint)

                let parameterNodeID = parameterID(endpoint: endpoint, name: parameter.name)
                addNode(Node(
                    id: parameterNodeID,
                    kind: .parameter,
                    host: parameter.host,
                    label: "\(parameter.location.rawValue) \(parameter.name)",
                    sources: parameter.sources
                ))
                addEdge(endpointNodeID, parameterNodeID, .hasParameter)
            }

            for finding in corpus.findings {
                let hostNodeID = hostID(finding.host)
                addNode(Node(
                    id: hostNodeID,
                    kind: .host,
                    host: finding.host,
                    label: finding.host,
                    sources: [finding.source]
                ))
                let endpoint = finding.endpoint
                let originNodeID = originID(endpoint.origin)
                addNode(Node(
                    id: originNodeID,
                    kind: .origin,
                    host: finding.host,
                    label: endpoint.origin.display,
                    sources: [finding.source]
                ))
                let endpointNodeID = endpointID(endpoint)
                addNode(Node(
                    id: endpointNodeID,
                    kind: .endpoint,
                    host: finding.host,
                    label: endpoint.display,
                    sources: [finding.source]
                ))
                addEdge(hostNodeID, originNodeID, .servesOrigin)
                addEdge(originNodeID, endpointNodeID, .exposesEndpoint)

                let findingNodeID = findingID(finding)
                addNode(Node(
                    id: findingNodeID,
                    kind: .finding,
                    host: finding.host,
                    label: "\(finding.severity.rawValue.uppercased()) \(finding.templateID)",
                    sources: [finding.source]
                ))
                addEdge(hostNodeID, findingNodeID, .observedFinding)
                addEdge(endpointNodeID, findingNodeID, .observedFinding)
            }

            return CorrelationGraph(nodes: Array(nodes.values), edges: Array(edges))
        }

        private static func mergedSources(_ existing: [ScanSourceTool], _ new: [ScanSourceTool]) -> [ScanSourceTool] {
            Set(existing).union(new).sorted { $0.rawValue < $1.rawValue }
        }
    }

    public struct Step: Codable, Equatable, Sendable {
        public let nodeID: String
        public let kind: CorrelationGraph.NodeKind
        public let label: String

        public init(nodeID: String, kind: CorrelationGraph.NodeKind, label: String) {
            self.nodeID = nodeID
            self.kind = kind
            self.label = label
        }
    }

    public struct Path: Codable, Equatable, Identifiable, Sendable {
        public let id: String
        public let ruleID: String
        public let title: String
        public let rationale: String
        public let host: String
        public let score: Int
        public let priority: Priority
        public let steps: [Step]
        public let edges: [CorrelationGraph.Edge]
        public let sources: [ScanSourceTool]

        public init(
            id: String,
            ruleID: String,
            title: String,
            rationale: String,
            host: String,
            score: Int,
            priority: Priority,
            steps: [Step],
            edges: [CorrelationGraph.Edge],
            sources: [ScanSourceTool]
        ) {
            self.id = id
            self.ruleID = ruleID
            self.title = title
            self.rationale = rationale
            self.host = host
            self.score = score
            self.priority = priority
            self.steps = steps
            self.edges = edges
            self.sources = sources
        }

        public var nodeIDs: [String] { steps.map(\.nodeID) }

        public var kinds: [CorrelationGraph.NodeKind] { steps.map(\.kind) }
    }

    public struct Report: Codable, Equatable, Sendable {
        public let graph: CorrelationGraph
        public let paths: [Path]
        public let rulesEvaluated: [String]
        public let hostsEvaluated: Int
        public let detail: String

        public init(
            graph: CorrelationGraph,
            paths: [Path],
            rulesEvaluated: [String],
            hostsEvaluated: Int,
            detail: String
        ) {
            self.graph = graph
            self.paths = paths
            self.rulesEvaluated = rulesEvaluated
            self.hostsEvaluated = hostsEvaluated
            self.detail = detail
        }
    }

    public static let maxPaths = 500

    public static func correlate(_ corpus: ScanCorpus) -> Report {
        let graph = CorrelationGraph.build(from: corpus)
        let views = HostView.index(corpus)

        var paths: [Path] = []
        for host in corpus.allHosts {
            guard let view = views[host] else { continue }
            for rule in Rule.allCases {
                paths.append(contentsOf: evaluate(rule, view: view, graph: graph))
            }
        }

        let ranked = deduplicate(paths).sorted(by: pathOrder)
        let limited = Array(ranked.prefix(maxPaths))
        let critical = limited.filter { $0.priority == .critical }.count
        let high = limited.filter { $0.priority == .high }.count
        let detail: String
        if limited.isEmpty {
            detail = "No correlated attack path crossed a rule threshold across \(corpus.allHosts.count) host(s). Low-signal observations remain separate leads."
        } else if ranked.count > maxPaths {
            detail = "Correlated \(ranked.count) attack path(s) across \(corpus.allHosts.count) host(s); showing the top \(maxPaths): \(critical) critical, \(high) high. Paths are LEADS; verify with scoped replay and capture evidence before promotion."
        } else {
            detail = "Correlated \(limited.count) attack path(s) across \(corpus.allHosts.count) host(s): \(critical) critical, \(high) high. Paths are LEADS; verify with scoped replay and capture evidence before promotion."
        }
        return Report(
            graph: graph,
            paths: limited,
            rulesEvaluated: Rule.allCases.map(\.rawValue),
            hostsEvaluated: corpus.allHosts.count,
            detail: detail
        )
    }

    // MARK: - Rule evaluation

    private static func evaluate(_ rule: Rule, view: HostView, graph: CorrelationGraph) -> [Path] {
        guard Set(rule.requiredSignals).isSubset(of: view.signals) else { return [] }
        switch rule {
        case .chainedExposure:
            return chainedExposure(view, graph)
        case .chainedAccessControl:
            return chainedAccessControl(view, graph)
        case .shadowPortHTTPSurface:
            return shadowPortHTTPSurface(view, graph)
        case .parameterizedLiveSurface:
            return parameterizedLiveSurface(view, graph)
        case .lowSeverityOnDiscoveredPath:
            return lowSeverityOnDiscoveredPath(view, graph)
        case .unconfirmedHTTPService:
            return unconfirmedHTTPService(view, graph)
        }
    }

    private static func chainedExposure(_ view: HostView, _ graph: CorrelationGraph) -> [Path] {
        var results: [Path] = []
        for service in view.openServices where service.isNonStandardPort {
            guard let origin = view.liveOrigins.first(where: { $0.port == service.port }),
                  let endpoint = view.parameterizedEndpoints(on: origin).first,
                  let finding = view.lowFinding(relatedTo: endpoint) else { continue }

            var ids = [
                CorrelationGraph.hostID(view.host),
                CorrelationGraph.serviceID(host: service.host, port: service.port, proto: service.proto),
                CorrelationGraph.originID(origin),
                CorrelationGraph.endpointID(endpoint)
            ]
            ids.append(contentsOf: view.parameters(for: endpoint).map {
                CorrelationGraph.parameterID(endpoint: endpoint, name: $0.name)
            })
            ids.append(CorrelationGraph.findingID(finding))

            if let path = makePath(rule: .chainedExposure, host: view.host, nodeIDs: ids, graph: graph, bonus: 0) {
                results.append(path)
            }
        }
        return results
    }

    private static func chainedAccessControl(_ view: HostView, _ graph: CorrelationGraph) -> [Path] {
        var results: [Path] = []
        for gated in view.gatedEndpoints {
            let candidate = view.parameterizedEndpoints(on: gated.origin)
                .first(where: { $0.pathShape != gated.pathShape })
                ?? (view.isParameterized(gated) ? gated : nil)
            guard let endpoint = candidate,
                  let finding = view.lowFinding(relatedTo: endpoint) ?? view.lowFinding(relatedTo: gated) else {
                continue
            }

            var ids = [
                CorrelationGraph.hostID(view.host),
                CorrelationGraph.originID(gated.origin),
                CorrelationGraph.endpointID(gated),
                CorrelationGraph.endpointID(endpoint)
            ]
            ids.append(contentsOf: view.parameters(for: endpoint).map {
                CorrelationGraph.parameterID(endpoint: endpoint, name: $0.name)
            })
            ids.append(CorrelationGraph.findingID(finding))

            if let path = makePath(rule: .chainedAccessControl, host: view.host, nodeIDs: ids, graph: graph, bonus: 5) {
                results.append(path)
            }
        }
        return results
    }

    private static func shadowPortHTTPSurface(_ view: HostView, _ graph: CorrelationGraph) -> [Path] {
        var results: [Path] = []
        for service in view.openServices where service.isNonStandardPort {
            guard let origin = view.liveOrigins.first(where: { $0.port == service.port }) else { continue }
            var ids = [
                CorrelationGraph.hostID(view.host),
                CorrelationGraph.serviceID(host: service.host, port: service.port, proto: service.proto),
                CorrelationGraph.originID(origin)
            ]
            if let endpoint = view.parameterizedEndpoints(on: origin).first ?? view.endpoints(on: origin).first {
                ids.append(CorrelationGraph.endpointID(endpoint))
            }
            if let path = makePath(rule: .shadowPortHTTPSurface, host: view.host, nodeIDs: ids, graph: graph, bonus: 0) {
                results.append(path)
            }
        }
        return results
    }

    private static func parameterizedLiveSurface(_ view: HostView, _ graph: CorrelationGraph) -> [Path] {
        var results: [Path] = []
        for origin in view.liveOrigins {
            guard let endpoint = view.parameterizedEndpoints(on: origin).first else { continue }
            var ids = [
                CorrelationGraph.hostID(view.host),
                CorrelationGraph.originID(origin),
                CorrelationGraph.endpointID(endpoint)
            ]
            ids.append(contentsOf: view.parameters(for: endpoint).map {
                CorrelationGraph.parameterID(endpoint: endpoint, name: $0.name)
            })
            let bonus = endpoint.isGated ? 5 : 0
            if let path = makePath(rule: .parameterizedLiveSurface, host: view.host, nodeIDs: ids, graph: graph, bonus: bonus) {
                results.append(path)
            }
        }
        return results
    }

    private static func lowSeverityOnDiscoveredPath(_ view: HostView, _ graph: CorrelationGraph) -> [Path] {
        var results: [Path] = []
        for endpoint in view.discoveredEndpoints {
            guard let finding = view.lowFinding(relatedTo: endpoint) else { continue }
            let ids = [
                CorrelationGraph.hostID(view.host),
                CorrelationGraph.originID(endpoint.origin),
                CorrelationGraph.endpointID(endpoint),
                CorrelationGraph.findingID(finding)
            ]
            let bonus = isAdminShaped(endpoint.pathShape) ? 10 : 0
            if let path = makePath(rule: .lowSeverityOnDiscoveredPath, host: view.host, nodeIDs: ids, graph: graph, bonus: bonus) {
                results.append(path)
            }
        }
        return results
    }

    private static func unconfirmedHTTPService(_ view: HostView, _ graph: CorrelationGraph) -> [Path] {
        var results: [Path] = []
        for service in view.openServices where service.isHTTPService {
            let confirmed = view.liveOrigins.contains { $0.port == service.port }
            guard !confirmed else { continue }
            let ids = [
                CorrelationGraph.hostID(view.host),
                CorrelationGraph.serviceID(host: service.host, port: service.port, proto: service.proto)
            ]
            if let path = makePath(rule: .unconfirmedHTTPService, host: view.host, nodeIDs: ids, graph: graph, bonus: 0) {
                results.append(path)
            }
        }
        return results
    }

    // MARK: - Path assembly and ordering

    private static func makePath(
        rule: Rule,
        host: String,
        nodeIDs: [String],
        graph: CorrelationGraph,
        bonus: Int
    ) -> Path? {
        var seen = Set<String>()
        let uniqueIDs = nodeIDs.filter { seen.insert($0).inserted }
        let unorderedSteps = uniqueIDs.compactMap { id -> Step? in
            guard let node = graph.node(id) else { return nil }
            return Step(nodeID: node.id, kind: node.kind, label: node.label)
        }
        let steps = unorderedSteps.enumerated().sorted {
            if $0.element.kind.sortOrder != $1.element.kind.sortOrder {
                return $0.element.kind.sortOrder < $1.element.kind.sortOrder
            }
            return $0.offset < $1.offset
        }.map { $0.element }
        guard !steps.isEmpty else { return nil }

        let selected = Set(steps.map(\.nodeID))
        let pathEdges = graph.edges.filter { selected.contains($0.from) && selected.contains($0.to) }
        let sources = Set(steps.filter { $0.kind != .host && $0.kind != .origin }.compactMap { graph.node($0.nodeID)?.sources }.flatMap { $0 })
            .sorted { $0.rawValue < $1.rawValue }
        let sourceBonus = max(0, sources.count - 2) * 2
        let score = min(99, rule.baseScore + bonus + sourceBonus)
        let id = "\(rule.rawValue):\(host):\(steps.map(\.nodeID).joined(separator: "|"))"

        return Path(
            id: id,
            ruleID: rule.rawValue,
            title: rule.title,
            rationale: rule.rationale,
            host: host,
            score: score,
            priority: Priority(score: score),
            steps: steps,
            edges: pathEdges,
            sources: sources
        )
    }

    private static func deduplicate(_ paths: [Path]) -> [Path] {
        var byID: [String: Path] = [:]
        for path in paths {
            byID[path.id] = path
        }

        var grouped: [String: [Path]] = [:]
        for path in byID.values {
            grouped[path.host, default: []].append(path)
        }

        var kept: [Path] = []
        for host in grouped.keys.sorted() {
            let hostPaths = grouped[host]!.sorted(by: pathOrder)
            for path in hostPaths {
                let nodeSet = Set(path.nodeIDs)
                let suppressed = hostPaths.contains { other in
                    guard other.id != path.id, other.score >= path.score,
                          nodeSet.isSubset(of: Set(other.nodeIDs)) else { return false }
                    if other.score > path.score { return true }
                    if other.nodeIDs.count > path.nodeIDs.count { return true }
                    if other.nodeIDs.count == path.nodeIDs.count { return other.id < path.id }
                    return false
                }
                if !suppressed {
                    kept.append(path)
                }
            }
        }
        return kept
    }

    private static func pathOrder(_ lhs: Path, _ rhs: Path) -> Bool {
        if lhs.score != rhs.score { return lhs.score > rhs.score }
        if lhs.priority != rhs.priority { return lhs.priority < rhs.priority }
        if lhs.host != rhs.host { return lhs.host < rhs.host }
        if lhs.ruleID != rhs.ruleID { return lhs.ruleID < rhs.ruleID }
        return lhs.id < rhs.id
    }

    private static func isAdminShaped(_ pathShape: String) -> Bool {
        let markers: Set<String> = [
            "admin", "administrator", "manage", "management", "manager", "internal", "private",
            "debug", "console", "dashboard", "backup", "backups", "config", "configuration",
            "actuator", "swagger", "openapi", "graphql", "metrics", "status", "health", "env",
            "setup", "install"
        ]
        let segments = pathShape.lowercased().split(separator: "/").map(String.init)
        return segments.contains { segment in
            if markers.contains(segment) { return true }
            return markers.contains { marker in
                segment.hasPrefix(marker + "-") || segment.hasPrefix(marker + "_") || segment.hasPrefix(marker + ".")
            }
        }
    }

    private static func severityRank(_ severity: NucleiResult.Severity) -> Int {
        switch severity {
        case .critical: return 0
        case .high: return 1
        case .medium: return 2
        case .low: return 3
        case .info: return 4
        case .unknown: return 5
        }
    }

    // MARK: - Per-host graph view

    private struct HostView {
        let host: String
        let services: [ScanService]
        let endpoints: [ScanEndpoint]
        let parameters: [ScanParameter]
        let findings: [ScanFinding]

        static func index(_ corpus: ScanCorpus) -> [String: HostView] {
            var servicesByHost: [String: [ScanService]] = [:]
            var endpointsByHost: [String: [ScanEndpoint]] = [:]
            var parametersByHost: [String: [ScanParameter]] = [:]
            var findingsByHost: [String: [ScanFinding]] = [:]
            for service in corpus.services {
                servicesByHost[service.host, default: []].append(service)
            }
            for endpoint in corpus.endpoints {
                endpointsByHost[endpoint.host, default: []].append(endpoint)
            }
            for parameter in corpus.parameters {
                parametersByHost[parameter.host, default: []].append(parameter)
            }
            for finding in corpus.findings {
                findingsByHost[finding.host, default: []].append(finding)
            }

            var views: [String: HostView] = [:]
            for host in corpus.allHosts {
                views[host] = HostView(
                    host: host,
                    services: servicesByHost[host] ?? [],
                    endpoints: endpointsByHost[host] ?? [],
                    parameters: parametersByHost[host] ?? [],
                    findings: findingsByHost[host] ?? []
                )
            }
            return views
        }

        var openServices: [ScanService] {
            services.filter(\.isOpen).sorted {
                if $0.port != $1.port { return $0.port < $1.port }
                return $0.proto < $1.proto
            }
        }

        var liveEndpoints: [ScanEndpoint] {
            endpoints.filter { $0.sources.contains(.httpx) }
        }

        var liveOrigins: [ScanOrigin] {
            var seen = Set<ScanOrigin>()
            var origins: [ScanOrigin] = []
            for origin in liveEndpoints.map(\.origin) where seen.insert(origin).inserted {
                origins.append(origin)
            }
            return origins.sorted {
                if $0.port != $1.port { return $0.port < $1.port }
                if $0.scheme != $1.scheme { return $0.scheme < $1.scheme }
                return $0.host < $1.host
            }
        }

        var discoveredEndpoints: [ScanEndpoint] {
            endpoints.filter { $0.sources.contains(.ffuf) }.sorted(by: endpointOrder)
        }

        var gatedEndpoints: [ScanEndpoint] {
            discoveredEndpoints.filter(\.isGated)
        }

        var parameterizedEndpoints: [ScanEndpoint] {
            endpoints.filter { isParameterized($0) }.sorted(by: endpointOrder)
        }

        var lowFindings: [ScanFinding] {
            findings.filter { $0.severity == .low || $0.severity == .info }
        }

        var signals: Set<Signal> {
            var result = Set<Signal>()
            if !openServices.isEmpty { result.insert(.openPort) }
            if openServices.contains(where: \.isNonStandardPort) { result.insert(.nonStandardOpenPort) }
            if openServices.contains(where: \.isHTTPService) { result.insert(.httpServiceBanner) }
            if !liveEndpoints.isEmpty { result.insert(.liveOrigin) }
            if !discoveredEndpoints.isEmpty { result.insert(.discoveredPath) }
            if !gatedEndpoints.isEmpty { result.insert(.gatedPath) }
            if !parameterizedEndpoints.isEmpty { result.insert(.parameterizedEndpoint) }
            if parameters.contains(where: { $0.location == .query }) { result.insert(.queryParameter) }
            if !lowFindings.isEmpty { result.insert(.lowSeverityFinding) }
            return result
        }

        func endpoints(on origin: ScanOrigin) -> [ScanEndpoint] {
            endpoints.filter { $0.origin == origin }.sorted(by: endpointOrder)
        }

        func parameterizedEndpoints(on origin: ScanOrigin) -> [ScanEndpoint] {
            parameterizedEndpoints.filter { $0.origin == origin }
        }

        func parameters(for endpoint: ScanEndpoint) -> [ScanParameter] {
            parameters.filter {
                $0.host == endpoint.host && $0.scheme == endpoint.scheme &&
                    $0.port == endpoint.port && $0.pathShape == endpoint.pathShape
            }.sorted {
                if $0.location.rawValue != $1.location.rawValue {
                    return $0.location.rawValue < $1.location.rawValue
                }
                return $0.name < $1.name
            }
        }

        func isParameterized(_ endpoint: ScanEndpoint) -> Bool {
            endpoint.isPathParameterized || parameters.contains {
                $0.host == endpoint.host && $0.scheme == endpoint.scheme &&
                    $0.port == endpoint.port && $0.pathShape == endpoint.pathShape
            }
        }

        func lowFinding(relatedTo endpoint: ScanEndpoint) -> ScanFinding? {
            let related = lowFindings.filter {
                $0.pathShape == endpoint.pathShape || $0.pathShape == "/" || endpoint.pathShape == "/"
            }
            guard !related.isEmpty else { return nil }
            let samePath = related.filter { $0.pathShape == endpoint.pathShape }
            let pool = samePath.isEmpty ? related : samePath
            return pool.sorted {
                let left = severityRank($0.severity)
                let right = severityRank($1.severity)
                if left != right { return left < right }
                if $0.templateID != $1.templateID { return $0.templateID < $1.templateID }
                return $0.pathShape < $1.pathShape
            }.first
        }

        private func endpointOrder(_ lhs: ScanEndpoint, _ rhs: ScanEndpoint) -> Bool {
            if lhs.pathShape != rhs.pathShape { return lhs.pathShape < rhs.pathShape }
            if lhs.port != rhs.port { return lhs.port < rhs.port }
            return lhs.scheme < rhs.scheme
        }
    }
}

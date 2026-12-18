import Foundation
import XCTest
@testable import WorkbenchCore

final class AttackPathCorrelationTests: XCTestCase {
    private typealias Graph = AttackPathCorrelation.CorrelationGraph
    private typealias Rule = AttackPathCorrelation.Rule

    func testBuildsGraphLinkingHostServiceOriginEndpointParameterAndFinding() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let graph = Graph.build(from: corpus)

        let hostID = Graph.hostID("api.client.test")
        let serviceID = Graph.serviceID(host: "api.client.test", port: 8443, proto: "tcp")
        let originID = Graph.originID(ScanOrigin(scheme: "https", host: "api.client.test", port: 8443))
        let endpointID = ScanCorrelationFixtures.endpointID(
            host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}"
        )
        let parameterID = ScanCorrelationFixtures.parameterID(
            host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}", name: "orderId"
        )
        let findingID = ScanCorrelationFixtures.findingID(
            host: "api.client.test",
            port: 8443,
            pathShape: "/api/v2/orders/{redacted}",
            templateID: "wampum-missing-security-headers"
        )

        XCTAssertNotNil(graph.node(hostID))
        XCTAssertNotNil(graph.node(serviceID))
        XCTAssertNotNil(graph.node(originID))
        XCTAssertNotNil(graph.node(endpointID))
        XCTAssertNotNil(graph.node(parameterID))
        XCTAssertNotNil(graph.node(findingID))

        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: hostID, to: serviceID, kind: .exposesService)))
        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: serviceID, to: originID, kind: .serviceMatchesOrigin)))
        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: hostID, to: originID, kind: .servesOrigin)))
        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: originID, to: endpointID, kind: .exposesEndpoint)))
        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: endpointID, to: parameterID, kind: .hasParameter)))
        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: endpointID, to: findingID, kind: .observedFinding)))
        XCTAssertTrue(graph.edges.contains(Graph.Edge(from: hostID, to: findingID, kind: .observedFinding)))
    }

    func testChainedExposureLinksNonStandardPortParameterizedEndpointAndLowFinding() throws {
        let report = AttackPathCorrelation.correlate(try ScanCorrelationFixtures.corpus())
        let path = try XCTUnwrap(report.paths.first { $0.ruleID == Rule.chainedExposure.rawValue })

        XCTAssertEqual(path.host, "api.client.test")
        XCTAssertEqual(path.priority, .critical)
        XCTAssertEqual(path.score, 92)
        XCTAssertEqual(path.kinds.first, .host)
        XCTAssertEqual(path.kinds.last, .finding)
        XCTAssertTrue(path.kinds.contains(.service))
        XCTAssertTrue(path.kinds.contains(.origin))
        XCTAssertTrue(path.kinds.contains(.endpoint))
        XCTAssertEqual(path.kinds.filter { $0 == .parameter }.count, 4)
        XCTAssertTrue(path.sources.contains(.nmap))
        XCTAssertTrue(path.sources.contains(.httpx))
        XCTAssertTrue(path.sources.contains(.katana))
        XCTAssertTrue(path.sources.contains(.nuclei))

        let endpointID = ScanCorrelationFixtures.endpointID(
            host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}"
        )
        let findingID = ScanCorrelationFixtures.findingID(
            host: "api.client.test",
            port: 8443,
            pathShape: "/api/v2/orders/{redacted}",
            templateID: "wampum-missing-security-headers"
        )
        XCTAssertTrue(path.nodeIDs.contains(endpointID))
        XCTAssertTrue(path.nodeIDs.contains(findingID))
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.parameterID(
            host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}", name: "orderId"
        )))
        XCTAssertTrue(path.edges.contains { $0.kind == .hasParameter })
        XCTAssertTrue(path.edges.contains { $0.kind == .observedFinding })
        XCTAssertTrue(path.rationale.hasPrefix("LEAD"))
    }

    func testGatedPathAndParameterizedEndpointProduceAccessControlChain() throws {
        let report = AttackPathCorrelation.correlate(try ScanCorrelationFixtures.corpus())
        let path = try XCTUnwrap(report.paths.first { $0.ruleID == Rule.chainedAccessControl.rawValue })

        XCTAssertEqual(path.host, "api.client.test")
        XCTAssertEqual(path.priority, .critical)
        XCTAssertEqual(path.score, 89)
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.endpointID(
            host: "api.client.test", port: 8443, pathShape: "/admin"
        )))
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.endpointID(
            host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}"
        )))
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.parameterID(
            host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}", name: "orderId"
        )))
        XCTAssertTrue(path.sources.contains(.ffuf))
        XCTAssertTrue(path.rationale.contains("access-control"))
    }

    func testParameterizedLiveSurfaceKeepsTheUnrelated443Endpoint() throws {
        let report = AttackPathCorrelation.correlate(try ScanCorrelationFixtures.corpus())
        let path = try XCTUnwrap(report.paths.first {
            $0.ruleID == Rule.parameterizedLiveSurface.rawValue &&
                $0.nodeIDs.contains(ScanCorrelationFixtures.endpointID(
                    host: "api.client.test", port: 443, pathShape: "/login"
                ))
        })

        XCTAssertEqual(path.priority, .medium)
        XCTAssertEqual(path.score, 52)
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.parameterID(
            host: "api.client.test", port: 443, pathShape: "/login", name: "next"
        )))
    }

    func testRicherChainsSuppressSubsetPaths() throws {
        let report = AttackPathCorrelation.correlate(try ScanCorrelationFixtures.corpus())

        XCTAssertNil(report.paths.first { $0.ruleID == Rule.shadowPortHTTPSurface.rawValue })
        XCTAssertFalse(report.paths.contains {
            $0.ruleID == Rule.parameterizedLiveSurface.rawValue &&
                $0.nodeIDs.contains(ScanCorrelationFixtures.endpointID(
                    host: "api.client.test", port: 8443, pathShape: "/api/v2/orders/{redacted}"
                ))
        })
    }

    func testLowSeverityAloneDoesNotProduceAPath() throws {
        let corpus = try ScanIngest.corpus(
            from: [ScanCorrelationFixtures.source(.nuclei)],
            scope: AuthorizedScope(["*.client.test"])
        )
        let report = AttackPathCorrelation.correlate(corpus)

        XCTAssertTrue(report.paths.isEmpty)
        XCTAssertEqual(report.graph.nodes.filter { $0.kind == .finding }.count, 2)
        XCTAssertTrue(report.detail.contains("remain separate leads"))
    }

    func testLowSeverityOnDiscoveredAdminPathEscalatesToHigh() throws {
        let nuclei = #"{"template-id":"wampum-missing-security-headers","matched-at":"https://admin.client.test/admin","info":{"name":"Missing security headers","severity":"low"}}"#
        let ffuf = #"{"results":[{"url":"https://admin.client.test/admin","status":200,"length":64,"input":{"FUZZ":"admin"}}]}"#
        let corpus = try ScanIngest.corpus(
            from: [
                ScanSource(tool: .nuclei, data: Data(nuclei.utf8)),
                ScanSource(tool: .ffuf, data: Data(ffuf.utf8))
            ],
            scope: AuthorizedScope(["*.client.test"])
        )
        let report = AttackPathCorrelation.correlate(corpus)
        let path = try XCTUnwrap(report.paths.first { $0.ruleID == Rule.lowSeverityOnDiscoveredPath.rawValue })

        XCTAssertEqual(path.priority, .high)
        XCTAssertEqual(path.score, 72)
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.endpointID(
            host: "admin.client.test", port: 443, pathShape: "/admin"
        )))
        XCTAssertTrue(path.nodeIDs.contains(ScanCorrelationFixtures.findingID(
            host: "admin.client.test", port: 443, pathShape: "/admin",
            templateID: "wampum-missing-security-headers"
        )))
    }

    func testUnconfirmedHTTPServiceFlagsBannerOnlyPort() throws {
        let corpus = try ScanIngest.corpus(
            from: [ScanCorrelationFixtures.source(.nmap)],
            scope: ScanCorrelationFixtures.scope
        )
        let report = AttackPathCorrelation.correlate(corpus)
        let serviceID = Graph.serviceID(host: "api.client.test", port: 8080, proto: "tcp")
        let path = try XCTUnwrap(report.paths.first {
            $0.ruleID == Rule.unconfirmedHTTPService.rawValue && $0.nodeIDs.contains(serviceID)
        })

        XCTAssertEqual(path.priority, .low)
        XCTAssertEqual(path.score, 38)
        XCTAssertEqual(path.kinds, [.host, .service])
    }

    func testRulesAreDeclarativeAndLeadOnly() {
        for rule in Rule.allCases {
            XCTAssertFalse(rule.requiredSignals.isEmpty, "\(rule.rawValue) has no declared signals")
            XCTAssertTrue(rule.rationale.hasPrefix("LEAD"), "\(rule.rawValue) is not framed as a lead")
            XCTAssertGreaterThan(rule.baseScore, 0)
        }
        XCTAssertEqual(
            Rule.chainedExposure.requiredSignals,
            [.nonStandardOpenPort, .liveOrigin, .parameterizedEndpoint, .lowSeverityFinding]
        )
    }

    func testCorrelationIsDeterministic() throws {
        let first = AttackPathCorrelation.correlate(try ScanCorrelationFixtures.corpus())
        let second = AttackPathCorrelation.correlate(try ScanCorrelationFixtures.corpus())

        XCTAssertEqual(first, second)
        XCTAssertEqual(first.paths.map(\.id), second.paths.map(\.id))
        XCTAssertTrue(first.detail.contains("LEADS"))
        XCTAssertTrue(first.paths.allSatisfy { $0.rationale.hasPrefix("LEAD") })
    }

    func testCorrelatedPathOutputIsBounded() {
        let hostCount = AttackPathCorrelation.maxPaths + 100
        let assets = (0..<hostCount).map {
            ScanAsset(host: "host\($0).client.test", sources: [.nmap])
        }
        let services = (0..<hostCount).map {
            ScanService(
                host: "host\($0).client.test",
                address: "",
                port: 8080,
                proto: "tcp",
                state: "open",
                service: "http",
                product: "",
                sources: [.nmap]
            )
        }
        let corpus = ScanCorpus(assets: assets, services: services, endpoints: [], parameters: [], findings: [])
        let report = AttackPathCorrelation.correlate(corpus)

        XCTAssertEqual(report.paths.count, AttackPathCorrelation.maxPaths)
        XCTAssertTrue(report.detail.contains("showing the top \(AttackPathCorrelation.maxPaths)"))
    }
}

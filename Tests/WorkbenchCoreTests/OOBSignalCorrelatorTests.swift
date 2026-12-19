import Foundation
import XCTest
@testable import WorkbenchCore

final class OOBSignalCorrelatorTests: XCTestCase {
    private let canary = "wampum-canary-001"
    private let start = ISO8601DateFormatter().date(from: "2026-12-18T00:00:00Z")!
    private let end = ISO8601DateFormatter().date(from: "2026-12-18T23:59:59Z")!

    private func probe(kind: OOBSignalCorrelator.BlindKind = .blindSSRF) throws -> OOBSignalCorrelator.ProbeReference {
        try OOBSignalCorrelator.ProbeReference(
            probeID: "probe-1",
            source: .leadProbe,
            kind: kind,
            canaryID: canary,
            host: "api.client.test",
            target: "https://api.client.test/fetch?url=https://oob.client.test/{id}"
        )
    }

    private var interactions: String {
        #"""
        {"protocol":"dns","unique-id":"wampum-canary-001","remote-address":"203.0.113.9","timestamp":"2026-12-18T12:00:00Z","raw-request":"GET /?token=SECRET-PAYLOAD HTTP/1.1","raw-response":"SECRET-RESPONSE"}
        {"protocol":"http","unique-id":"wampum-canary-001","remote-address":"203.0.113.9","timestamp":"2026-12-18T12:01:00Z","raw-request":"POST /blind HTTP/1.1\r\nAuthorization: Bearer SECRET","raw-response":"SECRET"}
        """#
    }

    func testCorrelatesCanaryAndPromotesConfirmedSignal() throws {
        let report = try OOBSignalCorrelator.correlate(
            interactionData: Data(interactions.utf8),
            probes: [try probe()],
            scope: AuthorizedScope(["api.client.test"], allowedPorts: [443]),
            window: DateInterval(start: start, end: end),
            now: start.addingTimeInterval(3_600)
        )
        XCTAssertEqual(report.matches.count, 1)
        let match = try XCTUnwrap(report.matches.first)
        XCTAssertTrue(match.confirmed)
        XCTAssertEqual(match.verdict.tier, .confirmedSignal)
        XCTAssertEqual(match.protocols, ["dns", "http"])
        XCTAssertEqual(match.interactions.count, 2)
        XCTAssertTrue(report.unmatchedProbeIDs.isEmpty)
        XCTAssertFalse(report.autoExecute)
        XCTAssertTrue(report.requiresOperatorApproval)
        XCTAssertFalse(report.createsEvidence)
        XCTAssertFalse(report.promotesFindings)
        XCTAssertFalse(report.payloadsRetained)

        let encoded = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        XCTAssertFalse(encoded.contains("SECRET-PAYLOAD"))
        XCTAssertFalse(encoded.contains("SECRET-RESPONSE"))
        XCTAssertFalse(encoded.contains("Bearer SECRET"))

        let signals = report.chainSignals()
        XCTAssertEqual(signals.count, 1)
        let signal = try XCTUnwrap(signals.first)
        XCTAssertEqual(signal.source, .oobCorrelator)
        XCTAssertEqual(signal.kind, .oobBlindSSRF)
        XCTAssertEqual(signal.cwe, "CWE-918")
        XCTAssertEqual(signal.tier, .confirmedSignal)
    }

    func testTimeWindowAndProtocolFiltering() throws {
        let outside = #"{"protocol":"dns","unique-id":"wampum-canary-001","timestamp":"2026-12-17T12:00:00Z","raw-request":"SECRET"}"#
        let unknown = #"{"protocol":"ftp","unique-id":"wampum-canary-001","timestamp":"2026-12-18T12:00:00Z","raw-request":"SECRET"}"#
        let report = try OOBSignalCorrelator.correlate(
            interactionData: Data((outside + "\n" + unknown).utf8),
            probes: [try probe()],
            scope: AuthorizedScope(["api.client.test"], allowedPorts: [443]),
            window: DateInterval(start: start, end: end),
            now: start.addingTimeInterval(3_600)
        )
        XCTAssertTrue(report.matches.isEmpty)
        XCTAssertEqual(report.ignoredInteractionCount, 2)
        XCTAssertEqual(report.unmatchedProbeIDs, ["probe-1"])
    }

    func testOOBFailsClosedOutsideScope() throws {
        XCTAssertThrowsError(try OOBSignalCorrelator.correlate(
            interactionData: Data(interactions.utf8),
            probes: [
                try OOBSignalCorrelator.ProbeReference(
                    probeID: "probe-1",
                    source: .leadProbe,
                    kind: .blindSSRF,
                    canaryID: canary,
                    host: "other.test",
                    target: "https://other.test/fetch"
                )
            ],
            scope: AuthorizedScope(["api.client.test"]),
            window: DateInterval(start: start, end: end)
        )) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"), error.localizedDescription)
        }
    }

    func testBuildsReferencesFromLeadProbeAndPayloadMutatorPlans() throws {
        let request = try LeadProbePlanner.RequestProbeTemplate(
            urlTemplate: "https://api.client.test/fetch?url={redacted}"
        )
        let lead = LeadProbePlanner.LeadProbe(
            pathID: "path-1",
            ruleID: AttackPathCorrelation.Rule.parameterizedLiveSurface.rawValue,
            priority: .high,
            score: 80,
            host: "api.client.test",
            title: "Parameterized fetch",
            rationale: "LEAD",
            origin: "https://api.client.test",
            endpointShape: "https://api.client.test/fetch?url={redacted}",
            parameterNames: ["url"],
            request: request,
            bola: nil
        )
        let leadPlan = LeadProbePlanner.Plan(
            leads: [lead],
            skipped: [],
            manifestSHA256: String(repeating: "a", count: 64),
            detail: "planned"
        )
        let leadRefs = try OOBSignalCorrelator.ProbeReference.references(
            from: leadPlan,
            canaryByProbeID: [lead.id: canary]
        )
        XCTAssertEqual(leadRefs.count, 1)
        XCTAssertEqual(leadRefs.first?.source, .leadProbe)
        XCTAssertEqual(leadRefs.first?.kind, .blindSSRF)

        let mutationPlan = try PayloadMutator.plan(
            template: PayloadMutator.Template(
                method: "GET",
                urlTemplate: "https://api.client.test/fetch?url=https://oob.client.test/{redacted}"
            ),
            scope: AuthorizedScope(["api.client.test"], allowedPorts: [443]),
            maxMutations: 1
        )
        let mutation = try XCTUnwrap(mutationPlan.mutations.first)
        let mutationRefs = try OOBSignalCorrelator.ProbeReference.references(
            from: mutationPlan,
            canaryByMutationID: [mutation.id: "wampum-canary-mutation"]
        )
        XCTAssertEqual(mutationRefs.count, 1)
        XCTAssertEqual(mutationRefs.first?.source, .payloadMutation)
        XCTAssertEqual(mutationRefs.first?.kind, .blindCommandInjection)
    }

    func testConfirmedOOBSignalFeedsExploitChainSynthesizer() throws {
        let report = try OOBSignalCorrelator.correlate(
            interactionData: Data(interactions.utf8),
            probes: [try probe()],
            scope: AuthorizedScope(["*.client.test"], allowedPorts: [443, 8443]),
            window: DateInterval(start: start, end: end),
            now: start.addingTimeInterval(3_600)
        )
        let corpus = try ScanCorrelationFixtures.corpus()
        let correlation = AttackPathCorrelation.correlate(corpus)
        let synthesis = try ExploitChainSynthesizer.synthesize(
            graph: correlation.graph,
            paths: correlation.paths,
            signals: report.chainSignals(),
            scope: ScanCorrelationFixtures.scope
        )
        XCTAssertFalse(synthesis.chains.isEmpty)
        XCTAssertTrue(synthesis.signals.contains { $0.source == .oobCorrelator && $0.isConfirmed })
        let chain = try XCTUnwrap(synthesis.chains.first { $0.signalIDs.contains { $0.hasPrefix("oob:") } })
        XCTAssertTrue(chain.steps.contains { $0.kind == .oobConfirmation })
        XCTAssertEqual(chain.cwe, "CWE-918")
        XCTAssertEqual(chain.autoExecute, false)
        XCTAssertEqual(chain.requiresOperatorApproval, true)
        XCTAssertEqual(chain.createsEvidence, false)
        XCTAssertEqual(chain.promotesFindings, false)
    }

    func testDuplicateCanariesAreRejected() throws {
        let first = try probe()
        let second = try OOBSignalCorrelator.ProbeReference(
            probeID: "probe-2",
            source: .payloadMutation,
            kind: .blindXXE,
            canaryID: canary,
            host: "api.client.test",
            target: "https://api.client.test/upload"
        )
        XCTAssertThrowsError(try OOBSignalCorrelator.correlate(
            interactionData: Data(interactions.utf8),
            probes: [first, second],
            scope: AuthorizedScope(["api.client.test"], allowedPorts: [443]),
            window: DateInterval(start: start, end: end)
        ))
    }
}

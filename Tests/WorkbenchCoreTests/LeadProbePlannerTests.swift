import XCTest
@testable import WorkbenchCore

final class LeadProbePlannerTests: XCTestCase {
    func testPlanEmitsHighPriorityLeadOnlyTemplates() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let plan = try LeadProbePlanner.plan(corpus: corpus, scope: ScanCorrelationFixtures.scope)

        XCTAssertFalse(plan.leads.isEmpty)
        let rules = Set(plan.leads.map(\.ruleID))
        XCTAssertTrue(rules.contains("chainedExposure"))
        XCTAssertTrue(rules.contains("chainedAccessControl"))
        XCTAssertTrue(rules.contains("parameterizedLiveSurface"))
        XCTAssertTrue(plan.leads.allSatisfy {
            !$0.autoExecute && $0.requiresOperatorApproval && !$0.createsEvidence && !$0.promotesFindings
        })
        XCTAssertFalse(plan.autoExecute)
        XCTAssertTrue(plan.requiresOperatorApproval)
        XCTAssertEqual(plan.redirectPolicy, "refuse")
        XCTAssertTrue(plan.leads.allSatisfy { $0.request.followRedirects == false })
        XCTAssertTrue(plan.leads.allSatisfy { $0.templateSHA256.count == 64 })
        XCTAssertEqual(plan.manifestSHA256.count, 64)

        let encoded = try JSONEncoder().encode(plan)
        let text = String(decoding: encoded, as: UTF8.self)
        for secret in ["SECRET-TOKEN", "SECRET-SESSION", "SECRET-BODY", "SECRET-RESPONSE", "evil.example"] {
            XCTAssertFalse(text.contains(secret), "plan leaked \(secret)")
        }
    }

    func testCredentialValuesAreExcludedFromReceiptHash() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let plan = try LeadProbePlanner.plan(corpus: corpus, scope: ScanCorrelationFixtures.scope)
        let lead = try XCTUnwrap(plan.leads.first)

        let first = lead.request.redactedReceiptMaterial(headersByLabel: [
            "owner": ["Authorization": "Bearer TOPSECRET-ONE", "Cookie": "session=TOPSECRET-ONE"]
        ])
        let second = lead.request.redactedReceiptMaterial(headersByLabel: [
            "owner": ["Authorization": "Bearer TOPSECRET-TWO", "Cookie": "session=TOPSECRET-TWO"]
        ])
        let firstData = try JSONSerialization.data(withJSONObject: first, options: [.sortedKeys])
        let secondData = try JSONSerialization.data(withJSONObject: second, options: [.sortedKeys])
        XCTAssertEqual(firstData, secondData)

        let text = String(decoding: firstData, as: UTF8.self)
        XCTAssertFalse(text.contains("TOPSECRET"))
        XCTAssertTrue(text.contains("Authorization"))
        XCTAssertTrue(text.contains("Cookie"))
        XCTAssertEqual(
            try lead.request.redactedReceiptSHA256(headersByLabel: ["owner": ["Authorization": "Bearer TOPSECRET-ONE"]]),
            try lead.request.redactedReceiptSHA256(headersByLabel: ["owner": ["Authorization": "Bearer TOPSECRET-TWO"]])
        )

        let withExtraHeader = lead.request.redactedReceiptMaterial(headersByLabel: ["owner": ["X-Extra": "value"]])
        let extraData = try JSONSerialization.data(withJSONObject: withExtraHeader, options: [.sortedKeys])
        XCTAssertNotEqual(firstData, extraData, "header names are part of the redacted receipt material")
    }

    func testOutOfScopeLeadFailsClosed() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        XCTAssertThrowsError(
            try LeadProbePlanner.plan(
                corpus: corpus,
                scope: AuthorizedScope(["other.test"], allowedPorts: [8443])
            )
        ) { error in
            XCTAssertTrue(error.localizedDescription.contains("not authorized"), error.localizedDescription)
        }
    }

    func testArtexBridgeOnlyProposesReviewIntents() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let plan = try LeadProbePlanner.plan(corpus: corpus, scope: ScanCorrelationFixtures.scope)
        var state = ArtexWorkflow.DualGraphState()
        let intents = state.ingestLeadProbes(plan, scope: ScanCorrelationFixtures.scope)

        XCTAssertFalse(intents.isEmpty)
        XCTAssertTrue(intents.allSatisfy { $0.tool == ReconControl.Tool.dalfox.rawValue })
        XCTAssertTrue(intents.allSatisfy { $0.state == .awaitingApproval || $0.state == .blockedByPolicy })
        XCTAssertFalse(intents.contains { $0.state == .approvedForExecution || $0.state == .completed })
        XCTAssertFalse(state.assets.isEmpty)
        XCTAssertTrue(state.assets.allSatisfy { $0.kind == .endpointShape })
    }

    func testBolaBridgeMaterializesScopedMatrix() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let plan = try LeadProbePlanner.plan(corpus: corpus, scope: ScanCorrelationFixtures.scope)
        let lead = try XCTUnwrap(plan.leads.first { $0.bola != nil })
        let bola = try XCTUnwrap(lead.bola)
        XCTAssertTrue(bola.urlTemplate.contains("{id}"))

        let cells = try BolaSweep.plan(
            template: bola,
            objectIDs: ["1", "2"],
            ownedObjectIDsByLabel: ["owner": ["1"]],
            headersByLabel: [
                "owner": ["Authorization": "Bearer OWNER"],
                "attacker": ["Authorization": "Bearer ATTACKER"]
            ],
            scope: ScanCorrelationFixtures.scope
        )
        XCTAssertEqual(cells.count, 6)
        XCTAssertTrue(cells.allSatisfy { $0.url.contains("client.test") })
        XCTAssertEqual(
            cells.first { $0.identity.label == "owner" }?.identity.headers["Authorization"],
            "Bearer OWNER"
        )
        XCTAssertTrue(cells.filter { $0.identity.label == "attacker" }.allSatisfy { $0.identity.ownedObjectIDs.isEmpty })
    }

    func testRequestReplayerBridgeExecutesReviewedTemplate() async throws {
        let (server, port) = try startFixture()
        defer { if server.isRunning { server.terminate() } }
        let scope = AuthorizedScope(["127.0.0.1"], allowedPorts: [port])
        let endpoint = ScanEndpoint(
            host: "127.0.0.1",
            scheme: "http",
            port: port,
            pathShape: "/accounts/{redacted}",
            methods: ["GET"],
            statusCodes: [200],
            sources: [.httpx, .katana, .nuclei]
        )
        let parameter = ScanParameter(
            host: "127.0.0.1",
            scheme: "http",
            port: port,
            pathShape: endpoint.pathShape,
            name: "id",
            location: .path,
            sources: [.katana]
        )
        let finding = ScanFinding(
            host: "127.0.0.1",
            scheme: "http",
            port: port,
            pathShape: endpoint.pathShape,
            templateID: "weak-auth",
            name: "Weak auth",
            severity: .low,
            source: .nuclei
        )
        let service = ScanService(
            host: "127.0.0.1",
            address: "127.0.0.1",
            port: port,
            proto: "tcp",
            state: "open",
            service: "http",
            product: "fixture",
            sources: [.nmap]
        )
        let corpus = ScanCorpus(
            assets: [ScanAsset(host: "127.0.0.1", sources: [.nmap, .httpx, .katana, .nuclei])],
            services: [service],
            endpoints: [endpoint],
            parameters: [parameter],
            findings: [finding]
        )
        let plan = try LeadProbePlanner.plan(corpus: corpus, scope: scope)
        let lead = try XCTUnwrap(plan.leads.first { $0.ruleID == "chainedExposure" })
        XCTAssertFalse(lead.request.followRedirects)

        let replayer = RequestReplayer(guardrail: NetworkGuard())
        let results = try await replayer.send(
            template: lead.request,
            headersByLabel: [
                "owner": ["Authorization": "Bearer owner-token"],
                "attacker": ["Authorization": "Bearer attacker-token"]
            ],
            scope: scope
        )
        XCTAssertEqual(results.map(\.status), [200, 200, 401])
        XCTAssertEqual(results.map(\.identity), ["owner", "attacker", "anonymous"])
    }

    private func startFixture() throws -> (Process, Int) {
        let server = Process()
        server.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        server.arguments = ["-u", "-c", """
import http.server
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  auth=self.headers.get('Authorization','')
  if auth.startswith('Bearer '):
   b=b'{"account":"0001","balance":9999}'; self.send_response(200)
  else:
   b=b'denied'; self.send_response(401)
  self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
 def log_message(self,*a): pass
s=http.server.HTTPServer(('127.0.0.1',0),H); print(s.server_port,flush=True)
for _ in range(3): s.handle_request()
s.server_close()
"""]
        let pipe = Pipe()
        server.standardOutput = pipe
        server.standardError = FileHandle.nullDevice
        try server.run()
        var bytes = Data()
        while !bytes.contains(10) {
            guard let chunk = try pipe.fileHandleForReading.read(upToCount: 1), !chunk.isEmpty else {
                throw WorkbenchError.invalid("fixture failed")
            }
            bytes.append(chunk)
        }
        let port = try XCTUnwrap(Int(String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)))
        return (server, port)
    }
}

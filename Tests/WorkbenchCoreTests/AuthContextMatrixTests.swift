import XCTest
@testable import WorkbenchCore

final class AuthContextMatrixTests: XCTestCase {
    func testPlanCoversRolesObjectsAndDifferentialKinds() throws {
        let scope = AuthorizedScope(["127.0.0.1"], allowedPorts: [8443])
        let account = try AuthContextMatrix.Target(
            urlTemplate: "http://127.0.0.1:8443/accounts/{id}",
            objectIDs: ["1", "2"]
        )
        let admin = try AuthContextMatrix.Target(
            urlTemplate: "http://127.0.0.1:8443/admin",
            objectIDs: []
        )
        let roles = try AuthContextMatrix.RolePersona.standard(credentials: [
            .lowPrivilege: ["Authorization": "Bearer low"],
            .peerTenant: ["Authorization": "Bearer peer"],
            .highPrivilege: ["Authorization": "Bearer high"],
            .revokedSession: ["Authorization": "Bearer revoked"]
        ])
        let plan = try AuthContextMatrix.plan(targets: [account, admin], roles: roles, scope: scope)

        XCTAssertEqual(plan.roles.count, 5)
        XCTAssertFalse(plan.autoExecute)
        XCTAssertTrue(plan.requiresOperatorApproval)
        XCTAssertFalse(plan.createsEvidence)
        XCTAssertFalse(plan.promotesFindings)
        XCTAssertEqual(plan.redirectPolicy, "refuse")
        XCTAssertEqual(plan.cells.count, 15)
        XCTAssertTrue(plan.cells.allSatisfy { !$0.followRedirects })
        XCTAssertTrue(plan.cells.allSatisfy { $0.headerNames.contains("Authorization") || $0.role == .unauthenticated })

        let kinds = Set(plan.comparisons.map(\.kind))
        XCTAssertTrue(kinds.contains(.horizontalPrivilegeEscalation))
        XCTAssertTrue(kinds.contains(.verticalPrivilegeEscalation))
        XCTAssertTrue(kinds.contains(.brokenTokenRevocation))
        XCTAssertEqual(plan.manifestSHA256.count, 64)

        let horizontal = plan.comparisons.filter { $0.kind == .horizontalPrivilegeEscalation }
        XCTAssertEqual(horizontal.count, 2)
        XCTAssertTrue(horizontal.allSatisfy { $0.baselineCellID != $0.testCellID })
    }

    func testCredentialValuesNeverEnterPlanOrReceiptHash() throws {
        let scope = AuthorizedScope(["api.client.test"], allowedPorts: [8443])
        let target = try AuthContextMatrix.Target(
            urlTemplate: "https://api.client.test:8443/orders/{id}",
            objectIDs: ["1", "2"]
        )
        let firstRoles = try AuthContextMatrix.RolePersona.standard(credentials: [
            .lowPrivilege: ["Authorization": "Bearer TOPSECRET-ONE", "Cookie": "sid=TOPSECRET-ONE"],
            .peerTenant: ["Authorization": "Bearer PEER-ONE"],
            .highPrivilege: ["Authorization": "Bearer HIGH-ONE"],
            .revokedSession: ["Authorization": "Bearer REVOKED-ONE"]
        ])
        let secondRoles = try AuthContextMatrix.RolePersona.standard(credentials: [
            .lowPrivilege: ["Authorization": "Bearer TOPSECRET-TWO", "Cookie": "sid=TOPSECRET-TWO"],
            .peerTenant: ["Authorization": "Bearer PEER-TWO"],
            .highPrivilege: ["Authorization": "Bearer HIGH-TWO"],
            .revokedSession: ["Authorization": "Bearer REVOKED-TWO"]
        ])
        let first = try AuthContextMatrix.plan(targets: [target], roles: firstRoles, scope: scope)
        let second = try AuthContextMatrix.plan(targets: [target], roles: secondRoles, scope: scope)

        XCTAssertEqual(first.manifestSHA256, second.manifestSHA256)
        XCTAssertEqual(try first.receiptSHA256(), try second.receiptSHA256())
        let text = String(decoding: try JSONEncoder().encode(first), as: UTF8.self)
        for secret in ["TOPSECRET", "PEER-ONE", "HIGH-ONE", "REVOKED-ONE"] {
            XCTAssertFalse(text.contains(secret), "plan leaked \(secret)")
        }
        XCTAssertTrue(text.contains("Authorization"))
        XCTAssertTrue(text.contains("memoryOnly"))
    }

    func testKeychainHandleResolvesOnlyDeclaredHeaderNames() throws {
        let handle = try AuthContextMatrix.CredentialHandle(
            keychainAccount: "sweep-auth-matrix-role",
            headerNames: ["Authorization"]
        )
        let headers = try handle.resolve(keychain: { account in
            XCTAssertEqual(account, "sweep-auth-matrix-role")
            return Data(#"{"Authorization":"Bearer keychain-secret"}"#.utf8)
        })
        XCTAssertEqual(headers["Authorization"], "Bearer keychain-secret")
        XCTAssertThrowsError(try handle.resolve(keychain: { _ in
            Data(#"{"Authorization":"Bearer secret","X-Unexpected":"leak"}"#.utf8)
        }))
        XCTAssertThrowsError(try handle.resolve(keychain: nil))
    }

    func testJWTPostureIsRedactedIntoRoleSpec() throws {
        let token = jwt(header: #"{"alg":"HS256","typ":"JWT"}"#, payload: #"{"sub":"high","exp":4102444800}"#)
        let roles = try AuthContextMatrix.RolePersona.standard(credentials: [
            .highPrivilege: ["Authorization": "Bearer \(token)"]
        ])
        let target = try AuthContextMatrix.Target(urlTemplate: "https://api.client.test/orders/{id}", objectIDs: ["1"])
        let plan = try AuthContextMatrix.plan(targets: [target], roles: roles, scope: AuthorizedScope(["api.client.test"]))
        let high = try XCTUnwrap(plan.roles.first { $0.role == .highPrivilege })
        XCTAssertEqual(high.jwtPosture?.algorithm, "HS256")
        XCTAssertEqual(high.jwtPosture?.expiration, "valid")
        let text = String(decoding: try JSONEncoder().encode(plan), as: UTF8.self)
        XCTAssertFalse(text.contains(token))
        XCTAssertTrue(text.contains("HS256"))
    }

    func testOutOfScopeTargetFailsClosed() throws {
        let target = try AuthContextMatrix.Target(urlTemplate: "https://other.test/orders/{id}", objectIDs: ["1"])
        let roles = try AuthContextMatrix.RolePersona.standard()
        XCTAssertThrowsError(try AuthContextMatrix.plan(
            targets: [target],
            roles: roles,
            scope: AuthorizedScope(["api.client.test"])
        )) { error in
            XCTAssertTrue(error.localizedDescription.contains("outside the case's authorized scope"), error.localizedDescription)
        }
    }

    func testExecutionRequiresOperatorApproval() async throws {
        let target = try AuthContextMatrix.Target(urlTemplate: "https://api.client.test/orders/{id}", objectIDs: ["1"])
        let roles = try AuthContextMatrix.RolePersona.standard()
        let plan = try AuthContextMatrix.plan(targets: [target], roles: roles, scope: AuthorizedScope(["api.client.test"]))
        do {
            _ = try await AuthContextMatrix.execute(
                plan: plan,
                roles: roles,
                scope: AuthorizedScope(["api.client.test"]),
                operatorApproved: false
            )
            XCTFail("execution must require operator approval")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("explicit operator approval"), error.localizedDescription)
        }
    }

    func testGraphAndLeadTemplatePlanning() throws {
        let corpus = try ScanCorrelationFixtures.corpus()
        let graph = AttackPathCorrelation.correlate(corpus).graph
        let roles = try AuthContextMatrix.RolePersona.standard()
        let graphPlan = try AuthContextMatrix.plan(
            graph: graph,
            roles: roles,
            scope: ScanCorrelationFixtures.scope,
            objectIDs: ["1", "2"]
        )
        XCTAssertFalse(graphPlan.targets.isEmpty)
        XCTAssertFalse(graphPlan.cells.isEmpty)

        let leadPlan = try LeadProbePlanner.plan(corpus: corpus, scope: ScanCorrelationFixtures.scope)
        let templatePlan = try AuthContextMatrix.plan(
            leads: leadPlan.leads,
            roles: roles,
            scope: ScanCorrelationFixtures.scope
        )
        XCTAssertFalse(templatePlan.targets.isEmpty)
        XCTAssertFalse(templatePlan.cells.isEmpty)
    }

    func testLiveLoopbackMultiRoleDifferentials() async throws {
        let (server, port) = try startFixture()
        defer { if server.isRunning { server.terminate() } }
        let scope = AuthorizedScope(["127.0.0.1"], allowedCIDRs: ["127.0.0.1/32"], allowedPorts: [port])
        let accounts = try AuthContextMatrix.Target(
            urlTemplate: "http://127.0.0.1:\(port)/accounts/{id}",
            objectIDs: ["1", "2"]
        )
        let admin = try AuthContextMatrix.Target(
            urlTemplate: "http://127.0.0.1:\(port)/admin",
            objectIDs: []
        )
        let revocationSafe = try AuthContextMatrix.Target(
            urlTemplate: "http://127.0.0.1:\(port)/revoked-safe",
            objectIDs: []
        )
        let revocationAmbiguous = try AuthContextMatrix.Target(
            urlTemplate: "http://127.0.0.1:\(port)/revoked-ambiguous",
            objectIDs: []
        )
        let roles = try AuthContextMatrix.RolePersona.standard(credentials: [
            .lowPrivilege: ["Authorization": "Bearer low-token"],
            .peerTenant: ["Authorization": "Bearer peer-token"],
            .highPrivilege: ["Authorization": "Bearer high-token"],
            .revokedSession: ["Authorization": "Bearer revoked-token"]
        ])
        let plan = try AuthContextMatrix.plan(
            targets: [accounts, admin, revocationSafe, revocationAmbiguous],
            roles: roles,
            scope: scope
        )
        let execution = try await AuthContextMatrix.execute(
            plan: plan,
            roles: roles,
            scope: scope,
            operatorApproved: true,
            guardrail: NetworkGuard()
        )
        let analysis = try AuthContextMatrix.analyze(plan: plan, execution: execution)

        XCTAssertTrue(analysis.confirmedSignals.contains {
            $0.kind == .horizontalPrivilegeEscalation && $0.targetID == accounts.id && $0.objectID == "1"
        })
        XCTAssertTrue(analysis.confirmedSignals.contains {
            $0.kind == .horizontalPrivilegeEscalation && $0.targetID == accounts.id && $0.objectID == "2"
        })
        XCTAssertTrue(analysis.confirmedSignals.contains {
            $0.kind == .verticalPrivilegeEscalation && $0.targetID == admin.id && $0.testRole == .lowPrivilege
        })
        XCTAssertTrue(analysis.confirmedSignals.contains {
            $0.kind == .brokenTokenRevocation && $0.targetID == accounts.id && $0.objectID == "1"
        })
        XCTAssertTrue(analysis.signals.contains {
            $0.kind == .brokenTokenRevocation && $0.targetID == revocationSafe.id && $0.tier == .noise
        })
        XCTAssertTrue(analysis.signals.contains {
            $0.kind == .brokenTokenRevocation && $0.targetID == revocationAmbiguous.id && $0.tier == .ambiguous
        })
        XCTAssertGreaterThan(analysis.confirmedCount, 0)
        XCTAssertGreaterThan(analysis.ambiguousCount, 0)
        XCTAssertGreaterThan(analysis.noiseCount, 0)
        XCTAssertTrue(analysis.detail.contains("LEADS"))
    }

    private func jwt(header: String, payload: String) -> String {
        func encode(_ value: String) -> String {
            Data(value.utf8).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        return "\(encode(header)).\(encode(payload)).c2ln"
    }

    private func pythonExecutable() -> URL {
        for path in ["/usr/bin/python3", "/usr/local/bin/python3"] where FileManager.default.isExecutableFile(atPath: path) {
            return URL(fileURLWithPath: path)
        }
        return URL(fileURLWithPath: "/usr/bin/python3")
    }

    private func startFixture() throws -> (Process, Int) {
        let server = Process()
        server.executableURL = pythonExecutable()
        server.arguments = ["-u", "-c", """
import http.server
ACCOUNT_ONE=b'{"id":1,"owner":"low","balance":100}'
ACCOUNT_TWO=b'{"id":2,"owner":"peer","balance":200}'
ADMIN=b'{"admin":true,"tenant":"global"}'
class H(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  auth=self.headers.get('Authorization','')
  code=404; body=b'not found'
  if self.path == '/accounts/1':
   if auth in ('Bearer low-token','Bearer peer-token','Bearer high-token','Bearer revoked-token'):
    code=200; body=ACCOUNT_ONE
   else:
    code=401; body=b'auth required'
  elif self.path == '/accounts/2':
   if auth in ('Bearer low-token','Bearer peer-token','Bearer high-token'):
    code=200; body=ACCOUNT_TWO
   elif auth == 'Bearer revoked-token':
    code=403; body=b'revoked'
   else:
    code=401; body=b'auth required'
  elif self.path == '/admin':
   if auth in ('Bearer high-token','Bearer low-token'):
    code=200; body=ADMIN
   elif auth in ('Bearer peer-token','Bearer revoked-token'):
    code=403; body=b'forbidden'
   else:
    code=401; body=b'auth required'
  elif self.path == '/revoked-safe':
   if auth in ('Bearer low-token','Bearer high-token'):
    code=200; body=ACCOUNT_ONE
   elif auth == 'Bearer revoked-token':
    code=403; body=b'revoked'
   else:
    code=401; body=b'auth required'
  elif self.path == '/revoked-ambiguous':
   if auth in ('Bearer low-token','Bearer high-token'):
    code=200; body=b'A'*1000
   elif auth == 'Bearer revoked-token':
    code=200; body=b'{"ok":true}'
   else:
    code=401; body=b'auth required'
  self.send_response(code)
  self.send_header('Content-Type','application/json')
  self.send_header('Content-Length',str(len(body)))
  self.end_headers()
  self.wfile.write(body)
 def log_message(self,*a): pass
s=http.server.HTTPServer(('127.0.0.1',0),H)
print(s.server_port,flush=True)
s.serve_forever()
"""]
        let pipe = Pipe()
        server.standardOutput = pipe
        server.standardError = FileHandle.nullDevice
        try server.run()
        var bytes = Data()
        while !bytes.contains(10) {
            guard let chunk = try pipe.fileHandleForReading.read(upToCount: 1), !chunk.isEmpty else {
                throw WorkbenchError.invalid("auth matrix fixture failed")
            }
            bytes.append(chunk)
        }
        let port = try XCTUnwrap(Int(String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)))
        return (server, port)
    }
}

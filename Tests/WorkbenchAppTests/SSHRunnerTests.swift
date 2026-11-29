import XCTest
@testable import Wampum
@testable import WorkbenchCore

final class SSHRunnerTests: XCTestCase {
    func testPathQuotingEscapesSingleQuotes() {
        XCTAssertEqual(SSHRunner.quote("/tmp/x.json"), "'/tmp/x.json'")
        // A single quote in the path is escaped safely.
        XCTAssertEqual(SSHRunner.quote("/tmp/a'b"), "'/tmp/a'\\''b'")
    }

    func testPushPullRejectUnsafeGuestPaths() async {
        let r = SSHRunner(host: "127.0.0.1", port: 22, user: "kali", identity: nil)
        do { try await r.push(Data("x".utf8), to: "relative/path"); XCTFail("should reject") } catch {}
        do { _ = try await r.pull("/tmp/../etc/shadow"); XCTFail("should reject") } catch {}
    }

    func testProcessTimeoutIsReported() async {
        let runner = UTMRunner(utmctl: URL(fileURLWithPath: "/bin/sleep"), vm: "unused")
        do {
            _ = try await runner.run(["2"], timeout: 0.05)
            XCTFail("expected the bounded process to time out")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("timed out after"), error.localizedDescription)
        }
    }

    func testGuestReadinessRetriesAndReportsAttemptCount() async throws {
        var probes = 0
        let readyAfter = try await GuestReadiness.wait(
            maxSeconds: 1, channel: "test", retryInterval: 0.01, probeTimeout: 0.1
        ) { _ in
            probes += 1
            if probes == 1 { throw NSError(domain: "probe", code: 1, userInfo: [NSLocalizedDescriptionKey: "temporarily unavailable"]) }
            return "WAMPUM_READY"
        }
        XCTAssertEqual(readyAfter, 2)
    }

    func testGuestReadinessTimeoutIncludesLastProbeFailure() async {
        do {
            _ = try await GuestReadiness.wait(
                maxSeconds: 1, channel: "test", retryInterval: 0.1, probeTimeout: 0.1
            ) { _ in
                throw NSError(domain: "probe", code: 1, userInfo: [NSLocalizedDescriptionKey: "agent socket refused"])
            }
            XCTFail("expected readiness to time out")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("readiness timed out"), error.localizedDescription)
            XCTAssertTrue(error.localizedDescription.contains("agent socket refused"), error.localizedDescription)
        }
    }

    func testUTMRunnerAndSSHRunnerBothConformToTransport() {
        // Compile-time: both can be used polymorphically as the capture transport.
        let utm: GuestTransport = UTMRunner(utmctl: URL(fileURLWithPath: "/bin/echo"), vm: "Kali")
        let ssh: GuestTransport = SSHRunner(host: "h", port: 2222, user: "u", identity: nil)
        XCTAssertNotNil(utm); XCTAssertNotNil(ssh)
    }
}

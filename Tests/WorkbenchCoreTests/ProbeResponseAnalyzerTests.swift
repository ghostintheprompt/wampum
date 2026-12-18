import XCTest
@testable import WorkbenchCore

final class ProbeResponseAnalyzerTests: XCTestCase {
    private let jsonHeaders = ["Content-Type": "application/json"]

    func testBOLAOwnerVersusAttackerIsConfirmedSignal() throws {
        let body = Data(#"{"id":1,"owner":"alice","balance":100}"#.utf8)
        let baseline = observation("owner", authorized: true, status: 200, body: body)
        let mutated = observation("attacker", authorized: false, status: 200, body: body)

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .confirmedSignal)
        XCTAssertTrue(verdict.isConfirmedSignal)
        XCTAssertEqual(verdict.metrics.statusDelta, 0)
        XCTAssertEqual(verdict.metrics.bodyLengthRatio, 1, accuracy: 0.0001)
        XCTAssertTrue(verdict.metrics.headerDiffs.isEmpty)
        XCTAssertTrue(verdict.metrics.normalizedBodyEqual)
        XCTAssertGreaterThanOrEqual(verdict.metrics.structuralSimilarity, 0.95)
        XCTAssertTrue(verdict.reasons.contains { $0.contains("unauthorized identity") })
    }

    func testBOLADenialIsNoise() throws {
        let baseline = observation(
            "owner", authorized: true, status: 200,
            body: Data(#"{"id":1,"owner":"alice"}"#.utf8)
        )
        let mutated = observation(
            "attacker", authorized: false, status: 403,
            body: Data(#"{"error":"forbidden"}"#.utf8)
        )

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .noise)
        XCTAssertEqual(verdict.metrics.statusDelta, 203)
        XCTAssertTrue(verdict.reasons.contains { $0.contains("denied") })
    }

    func testBOLADifferentStructureIsAmbiguous() throws {
        let baselineBody = Data(repeating: 0x41, count: 1_000)
        let mutatedBody = Data(#"{"error":"not found"}"#.utf8)
        let baseline = observation("owner", authorized: true, status: 200, body: baselineBody)
        let mutated = observation("attacker", authorized: false, status: 200, body: mutatedBody)

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .ambiguous)
        XCTAssertLessThan(verdict.metrics.structuralSimilarity, 0.80)
        XCTAssertFalse(verdict.metrics.normalizedBodyEqual)
    }

    func testBlindTimingSignalIsConfirmed() throws {
        let body = Data(#"{"ok":true}"#.utf8)
        let baseline = observation("same-identity", authorized: true, status: 200, body: body, elapsed: 100)
        let mutated = observation("same-identity", authorized: true, status: 200, body: body, elapsed: 1_500)

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .confirmedSignal)
        XCTAssertEqual(verdict.metrics.responseTimeDeltaMilliseconds ?? 0, 1_400, accuracy: 0.001)
        XCTAssertEqual(verdict.metrics.responseTimeRatio ?? 0, 10, accuracy: 0.001)
        XCTAssertTrue(verdict.reasons.contains { $0.contains("slower") })
    }

    func testWeakTimingSignalIsAmbiguous() throws {
        let body = Data(#"{"ok":true}"#.utf8)
        let baseline = observation("same-identity", authorized: true, status: 200, body: body, elapsed: 100)
        let mutated = observation("same-identity", authorized: true, status: 200, body: body, elapsed: 600)

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .ambiguous)
        XCTAssertTrue(verdict.reasons.contains { $0.contains("below the confirmed threshold") })
    }

    func testReflectionInBodyIsConfirmed() throws {
        let canary = "WAMPUM_CANARY_9F3A"
        let baseline = observation(
            "reflection-control", authorized: true, status: 200,
            body: Data(#"{"q":"safe"}"#.utf8)
        )
        let mutated = observation(
            "reflection-test", authorized: true, status: 200,
            body: Data(#"{"q":"safe","echo":"WAMPUM_CANARY_9F3A"}"#.utf8)
        )

        let verdict = try ProbeResponseAnalyzer.analyze(
            baseline: baseline, mutated: mutated, canaryTokens: [canary]
        )

        XCTAssertEqual(verdict.tier, .confirmedSignal)
        XCTAssertEqual(verdict.metrics.reflectedCanaries, [canary])
        XCTAssertTrue(verdict.metrics.canaryBodyReflected)
    }

    func testReflectionInHeaderIsConfirmed() throws {
        let canary = "WAMPUM-CANARY-HDR"
        let baseline = observation(
            "header-control", authorized: true, status: 200,
            headers: ["Content-Type": "text/html"],
            body: Data("<html>safe</html>".utf8)
        )
        let mutated = observation(
            "header-test", authorized: true, status: 200,
            headers: ["Content-Type": "text/html", "X-Echo": "WAMPUM-CANARY-HDR"],
            body: Data("<html>safe</html>".utf8)
        )

        let verdict = try ProbeResponseAnalyzer.analyze(
            baseline: baseline, mutated: mutated, canaryTokens: [canary]
        )

        XCTAssertEqual(verdict.tier, .confirmedSignal)
        XCTAssertEqual(verdict.metrics.reflectedCanaries, [canary])
        XCTAssertEqual(verdict.metrics.canaryHeaderNames, ["x-echo"])
        XCTAssertFalse(verdict.metrics.canaryBodyReflected)
    }

    func testCanaryPresentInBothResponsesIsNotReflection() throws {
        let canary = "WAMPUM-CANARY-BOTH"
        let body = Data("safe WAMPUM-CANARY-BOTH safe".utf8)
        let baseline = observation("control", authorized: true, status: 200, body: body)
        let mutated = observation("test", authorized: true, status: 200, body: body)

        let verdict = try ProbeResponseAnalyzer.analyze(
            baseline: baseline, mutated: mutated, canaryTokens: [canary]
        )

        XCTAssertTrue(verdict.metrics.reflectedCanaries.isEmpty)
        XCTAssertEqual(verdict.tier, .noise)
    }

    func testCSRFAndTimestampDifferencesAreNoise() throws {
        let baseline = observation(
            "same-identity", authorized: true, status: 200,
            headers: [
                "Content-Type": "application/json",
                "Date": "Thu, 18 Dec 2026 22:00:00 GMT",
                "Set-Cookie": "csrftoken=AAAA1111BBBB2222; Path=/; HttpOnly",
                "X-Request-Id": "req-1111"
            ],
            body: Data(#"{"csrf_token":"AAAA1111BBBB2222","timestamp":"2026-12-18T22:00:00Z","message":"ok"}"#.utf8)
        )
        let mutated = observation(
            "same-identity", authorized: true, status: 200,
            headers: [
                "Content-Type": "application/json",
                "Date": "Thu, 18 Dec 2026 22:05:00 GMT",
                "Set-Cookie": "csrftoken=CCCC3333DDDD4444; Path=/; HttpOnly",
                "X-Request-Id": "req-2222"
            ],
            body: Data(#"{"csrf_token":"CCCC3333DDDD4444","timestamp":"2026-12-18T22:05:00Z","message":"ok"}"#.utf8)
        )

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .noise)
        XCTAssertTrue(verdict.metrics.normalizedBodyEqual)
        XCTAssertFalse(verdict.metrics.rawBodyEqual)
        XCTAssertTrue(verdict.metrics.headerDiffs.isEmpty)
        XCTAssertTrue(verdict.reasons.contains { $0.contains("dynamic tokens") })
    }

    func testStatusAndHeaderMetricsAreReported() throws {
        let baseline = observation(
            "control", authorized: true, status: 200,
            headers: ["Content-Type": "application/json", "X-A": "1"],
            body: Data(#"{"ok":true}"#.utf8)
        )
        let mutated = observation(
            "test", authorized: true, status: 500,
            headers: ["Content-Type": "text/plain", "X-B": "2"],
            body: Data(#"{"error":"x"}"#.utf8)
        )

        let verdict = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(verdict.tier, .ambiguous)
        XCTAssertEqual(verdict.metrics.statusDelta, 300)
        XCTAssertEqual(verdict.metrics.headerDiffs.map(\.name), ["content-type", "x-a", "x-b"])
        XCTAssertEqual(verdict.metrics.headerDiffs.map(\.change), [.changed, .removed, .added])
        XCTAssertLessThan(verdict.metrics.structuralSimilarity, 0.80)
    }

    func testBolaCellAndReplayResultAdapters() throws {
        let body = Data(#"{"id":7,"owner":"alice"}"#.utf8)
        let cell = BolaCell(
            identity: "owner",
            objectID: "7",
            authorized: true,
            status: 200,
            bodySHA256: ToolReceipt.hash(body),
            bodyBytes: body.count
        )
        let fromCell = ProbeResponseAnalyzer.Observation(cell, headers: ["Content-Type": "application/json"], body: body)
        XCTAssertEqual(fromCell.label, "owner")
        XCTAssertTrue(fromCell.authorized)
        XCTAssertEqual(fromCell.status, 200)
        XCTAssertEqual(fromCell.bodyBytes, body.count)
        XCTAssertEqual(fromCell.bodySHA256, ToolReceipt.hash(body))

        let replay = ReplayResult(
            identity: "attacker",
            authorized: false,
            status: 403,
            headers: ["Content-Type": "text/plain"],
            body: Data("forbidden".utf8),
            bodySHA256: ToolReceipt.hash(Data("forbidden".utf8))
        )
        let fromReplay = ProbeResponseAnalyzer.Observation(replay, elapsedMilliseconds: 42)
        XCTAssertEqual(fromReplay.label, "attacker")
        XCTAssertFalse(fromReplay.authorized)
        XCTAssertEqual(fromReplay.status, 403)
        XCTAssertEqual(fromReplay.elapsedMilliseconds, 42)
    }

    func testAnalysisIsDeterministic() throws {
        let baseline = observation(
            "control", authorized: true, status: 200,
            headers: ["X-A": "1", "X-B": "2"],
            body: Data(#"{"csrf":"AAAA1111","ts":"2026-12-18T22:00:00Z"}"#.utf8)
        )
        let mutated = observation(
            "test", authorized: true, status: 200,
            headers: ["X-B": "3", "X-C": "4"],
            body: Data(#"{"csrf":"BBBB2222","ts":"2026-12-18T22:01:00Z"}"#.utf8)
        )

        let first = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)
        let second = try ProbeResponseAnalyzer.analyze(baseline: baseline, mutated: mutated)

        XCTAssertEqual(first, second)
        XCTAssertEqual(first.metrics.headerDiffs.map(\.name), first.metrics.headerDiffs.map(\.name).sorted())
    }

    func testInvalidObservationsFailClosed() throws {
        XCTAssertThrowsError(
            try ProbeResponseAnalyzer.analyze(
                baseline: observation("control", authorized: true, status: 99),
                mutated: observation("test", authorized: false, status: 200)
            )
        )
        XCTAssertThrowsError(
            try ProbeResponseAnalyzer.analyze(
                baseline: observation("control", authorized: true, status: 200, elapsed: -1),
                mutated: observation("test", authorized: false, status: 200)
            )
        )
        XCTAssertThrowsError(
            try ProbeResponseAnalyzer.analyze(
                baseline: observation("control", authorized: true, status: 200),
                mutated: observation("test", authorized: false, status: 200),
                canaryTokens: (0..<33).map { "canary-\($0)" }
            )
        )
    }

    private func observation(
        _ label: String,
        authorized: Bool,
        status: Int,
        headers: [String: String] = [:],
        body: Data? = nil,
        elapsed: Double? = nil
    ) -> ProbeResponseAnalyzer.Observation {
        ProbeResponseAnalyzer.Observation(
            label: label,
            authorized: authorized,
            status: status,
            headers: headers.isEmpty ? jsonHeaders : headers,
            body: body,
            elapsedMilliseconds: elapsed
        )
    }
}

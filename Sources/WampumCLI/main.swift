import Foundation
import WorkbenchCore

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("WampumCLI: \(message)\n".utf8))
    exit(1)
}

private func readData(_ path: String, limit: Int = 33_554_432) throws -> Data {
    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    guard data.count <= limit else {
        throw WorkbenchError.invalid("Input file exceeds \(limit) bytes: \(path)")
    }
    return data
}

private func jsonObject(_ path: String) throws -> Any {
    try JSONSerialization.jsonObject(with: readData(path))
}

private func stringArray(_ value: Any?) -> [String] {
    (value as? [String]) ?? []
}

private func intArray(_ value: Any?) -> [Int] {
    if let values = value as? [Int] { return values }
    if let values = value as? [NSNumber] { return values.map(\.intValue) }
    if let values = value as? [String] { return values.compactMap(Int.init) }
    return []
}

private func scope(from path: String) throws -> AuthorizedScope {
    let object = try jsonObject(path)
    guard var dict = object as? [String: Any] else {
        throw WorkbenchError.invalid("Scope file must be a JSON object.")
    }
    if let nested = dict["scope"] as? [String: Any] { dict = nested }
    let entries = stringArray(dict["allowed_domains"] ?? dict["entries"] ?? dict["hosts"])
    let cidrs = stringArray(dict["allowed_cidrs"] ?? dict["allowedCIDRs"])
    let ports = intArray(dict["allowed_ports"] ?? dict["allowedPorts"])
    let excluded = stringArray(dict["excluded_paths"] ?? dict["excludedPaths"])
    let validFrom = (dict["valid_from"] ?? dict["validFrom"]) as? String
    let validUntil = (dict["valid_until"] ?? dict["validUntil"]) as? String
    let scope = AuthorizedScope(
        entries,
        allowedCIDRs: cidrs,
        allowedPorts: ports,
        excludedPaths: excluded,
        validFrom: validFrom,
        validUntil: validUntil
    )
    try scope.validate()
    return scope
}

private func sources(from path: String) throws -> [ScanSource] {
    let object = try jsonObject(path)
    let raw: [[String: Any]]
    if let array = object as? [[String: Any]] {
        raw = array
    } else if let dict = object as? [String: Any], let array = dict["sources"] as? [[String: Any]] {
        raw = array
    } else {
        throw WorkbenchError.invalid("Sources file must be a JSON array or {\"sources\": [...]}.")
    }
    return try raw.map { item in
        guard let toolName = (item["tool"] as? String)?.lowercased(),
              let tool = ScanSourceTool(rawValue: toolName) else {
            throw WorkbenchError.invalid("Each source needs tool=nuclei, nmap, ffuf, katana, or httpx.")
        }
        guard let content = item["content"] as? String else {
            throw WorkbenchError.invalid("Each source needs content.")
        }
        return ScanSource(tool: tool, data: Data(content.utf8), label: (item["label"] as? String) ?? "")
    }
}

private func signals(from path: String?) throws -> [ExploitChainSynthesizer.Signal] {
    guard let path else { return [] }
    let object = try jsonObject(path)
    let raw: [[String: Any]]
    if let array = object as? [[String: Any]] {
        raw = array
    } else if let dict = object as? [String: Any], let array = dict["signals"] as? [[String: Any]] {
        raw = array
    } else {
        throw WorkbenchError.invalid("Signals file must be a JSON array or {\"signals\": [...]}.")
    }
    return try raw.map { item in
        guard let sourceRaw = item["source"] as? String,
              let source = ExploitChainSynthesizer.SignalSource(rawValue: sourceRaw) else {
            throw WorkbenchError.invalid("Each signal needs source=correlation, authMatrix, jwtInspector, probeAnalyzer, or oobCorrelator.")
        }
        guard let kindRaw = item["kind"] as? String,
              let kind = ExploitChainSynthesizer.SignalKind(rawValue: kindRaw) else {
            throw WorkbenchError.invalid("Each signal needs a valid kind.")
        }
        guard let host = item["host"] as? String, !host.isEmpty,
              let target = item["target"] as? String, !target.isEmpty else {
            throw WorkbenchError.invalid("Each signal needs host and target.")
        }
        let title = (item["title"] as? String) ?? "\(kind.rawValue) signal"
        let id = (item["id"] as? String) ?? "signal-" + ToolReceipt.hash(
            Data("\(source.rawValue)\n\(kind.rawValue)\n\(host)\n\(target)\n\(title)".utf8)
        ).prefix(16)
        return ExploitChainSynthesizer.Signal(
            id: id,
            source: source,
            kind: kind,
            host: host,
            target: target,
            title: title,
            detail: (item["detail"] as? String) ?? "",
            tier: (item["tier"] as? String).flatMap { ProbeResponseAnalyzer.ConfidenceTier(rawValue: $0) },
            cwe: item["cwe"] as? String,
            evidenceIDs: (item["evidence_ids"] as? [String]) ?? []
        )
    }
}

private func oobProbes(from path: String) throws -> [OOBSignalCorrelator.ProbeReference] {
    let object = try jsonObject(path)
    let raw: [[String: Any]]
    if let array = object as? [[String: Any]] {
        raw = array
    } else if let dict = object as? [String: Any], let array = dict["probes"] as? [[String: Any]] {
        raw = array
    } else {
        throw WorkbenchError.invalid("Probes file must be a JSON array or {\"probes\": [...]}.")
    }
    return try raw.map { item in
        guard let probeID = item["probe_id"] as? String,
              let sourceRaw = item["source"] as? String,
              let source = OOBSignalCorrelator.Source(rawValue: sourceRaw),
              let kindRaw = item["kind"] as? String,
              let kind = OOBSignalCorrelator.BlindKind(rawValue: kindRaw),
              let canary = item["canary_id"] as? String,
              let host = item["host"] as? String,
              let target = item["target"] as? String else {
            throw WorkbenchError.invalid("Each OOB probe needs probe_id, source, kind, canary_id, host, and target.")
        }
        return try OOBSignalCorrelator.ProbeReference(
            id: item["id"] as? String,
            probeID: probeID,
            source: source,
            kind: kind,
            canaryID: canary,
            host: host,
            target: target,
            method: (item["method"] as? String) ?? "GET",
            cwe: item["cwe"] as? String,
            evidenceIDs: (item["evidence_ids"] as? [String]) ?? []
        )
    }
}

private func isoDate(_ raw: String?) -> Date? {
    guard let raw, !raw.isEmpty else { return nil }
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = fractional.date(from: raw) { return date }
    let standard = ISO8601DateFormatter()
    standard.formatOptions = [.withInternetDateTime]
    return standard.date(from: raw)
}

private func emit<T: Encodable>(_ value: T, to output: String?) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(value)
    if let output {
        let url = URL(fileURLWithPath: output)
        try data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    } else {
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data("\n".utf8))
    }
}

private func emitObject(_ value: [String: Any], to output: String?) throws {
    let data = try JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    if let output {
        let url = URL(fileURLWithPath: output)
        try data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    } else {
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data("\n".utf8))
    }
}

private func object<T: Encodable>(_ value: T) throws -> Any {
    try JSONSerialization.jsonObject(with: JSONEncoder().encode(value))
}

do {
    let command = try WampumCLICommand.parse(Array(CommandLine.arguments.dropFirst()))
    switch command {
    case .help:
        print(WampumCLICommand.usage)

    case let .correlate(sourcesPath, scopePath, output):
        let corpus = try ScanIngest.corpus(from: sources(from: sourcesPath), scope: scope(from: scopePath))
        try emit(AttackPathCorrelation.correlate(corpus), to: output)

    case let .graphQLAudit(endpoint, introspectionPath, trafficPath, production, scopePath, objectIDs, maxOperations, output):
        let audit = try GraphQLAuditor.audit(
            endpoint: GraphQLAuditor.Endpoint(url: endpoint, production: production),
            introspection: try introspectionPath.map { try readData($0) },
            traffic: try trafficPath.map { try readData($0) },
            scope: scope(from: scopePath),
            objectIDs: objectIDs.isEmpty ? ["1", "2"] : objectIDs,
            maxOperations: maxOperations ?? 40
        )
        try emit(audit, to: output)

    case let .oobCorrelate(interactionsPath, probesPath, scopePath, windowStart, windowEnd, output):
        let scoped = try scope(from: scopePath)
        let now = Date()
        let start = isoDate(windowStart) ?? isoDate(scoped.validFrom) ?? now.addingTimeInterval(-86_400)
        let end = isoDate(windowEnd) ?? isoDate(scoped.validUntil) ?? now
        guard start <= end else {
            throw WorkbenchError.invalid("OOB window start must not be after its end.")
        }
        let report = try OOBSignalCorrelator.correlate(
            interactionData: try readData(interactionsPath),
            probes: try oobProbes(from: probesPath),
            scope: scoped,
            window: DateInterval(start: start, end: end),
            now: now
        )
        try emitObject([
            "report": try object(report),
            "chain_signals": try object(report.chainSignals())
        ], to: output)

    case let .authMatrix(sourcesPath, scopePath, objectIDs, maxCells, output):
        let scoped = try scope(from: scopePath)
        let corpus = try ScanIngest.corpus(from: sources(from: sourcesPath), scope: scoped)
        let plan = try AuthContextMatrix.plan(
            graph: AttackPathCorrelation.CorrelationGraph.build(from: corpus),
            roles: try AuthContextMatrix.RolePersona.standard(),
            scope: scoped,
            objectIDs: objectIDs.isEmpty ? ["1", "2"] : objectIDs,
            maxCells: maxCells ?? 256
        )
        try emit(plan, to: output)

    case let .synthesizeChains(sourcesPath, signalsPath, scopePath, maxChains, output):
        let scoped = try scope(from: scopePath)
        let corpus = try ScanIngest.corpus(from: sources(from: sourcesPath), scope: scoped)
        let correlation = AttackPathCorrelation.correlate(corpus)
        let report = try ExploitChainSynthesizer.synthesize(
            graph: correlation.graph,
            paths: correlation.paths,
            signals: try signals(from: signalsPath),
            scope: scoped,
            maxChains: maxChains ?? 20
        )
        try emit(report, to: output)

    case let .ingestFlows(format, inputPath, scopePath, output):
        let report = try LiveFlowIngestor.ingest(
            data: try readData(inputPath),
            format: format,
            scope: try scope(from: scopePath)
        )
        try emitObject([
            "report": try object(report),
            "correlation": try object(report.correlation())
        ], to: output)

    case let .verifyBundle(bundlePath, output):
        let bundle = URL(fileURLWithPath: bundlePath, isDirectory: true)
        try emit(AttestationBundleVerifier.verify(bundleDirectory: bundle), to: output)

    case let .verifySARIF(file, output):
        try emit(SARIFVerifier.verify(try readData(file)), to: output)
    }
} catch {
    fail(error.localizedDescription)
}

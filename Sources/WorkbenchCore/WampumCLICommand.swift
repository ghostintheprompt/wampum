import Foundation

/// Parsed `WampumCLI` subcommand. Kept in WorkbenchCore so argument handling is unit-tested
/// without launching the executable or touching the network.
public enum WampumCLICommand: Equatable, Sendable {
    case correlate(sources: String, scope: String, output: String?)
    case graphQLAudit(
        endpoint: String,
        introspection: String?,
        traffic: String?,
        production: Bool,
        scope: String,
        objectIDs: [String],
        maxOperations: Int?,
        output: String?
    )
    case oobCorrelate(
        interactions: String,
        probes: String,
        scope: String,
        windowStart: String?,
        windowEnd: String?,
        output: String?
    )
    case authMatrix(
        sources: String,
        scope: String,
        objectIDs: [String],
        maxCells: Int?,
        output: String?
    )
    case synthesizeChains(
        sources: String,
        signals: String?,
        scope: String,
        maxChains: Int?,
        output: String?
    )
    case ingestFlows(
        format: LiveFlowIngestor.Source,
        input: String,
        scope: String,
        output: String?
    )
    case verifyBundle(bundle: String, output: String?)
    case verifySARIF(file: String, output: String?)
    case help

    public static let usage = """
    WampumCLI — headless, scope-gated Wampum workflows

    USAGE
      WampumCLI <command> [options]

    COMMANDS
      correlate          Correlate saved Nuclei/Nmap/ffuf/Katana/HTTPX output
      graphql-audit      Audit introspection JSON and raw GraphQL traffic
      oob-correlate      Correlate payload-stripped Interactsh callbacks
      auth-matrix        Plan the five-persona authorization matrix
      synthesize-chains  Synthesize review-only exploit chains
      ingest-flows       Ingest HAR/Caido/mitmproxy/Burp flows
      verify-bundle      Verify a wampum-attestation/v1 bundle
      verify-sarif       Validate a SARIF 2.1.0 report

    COMMON OPTIONS
      --scope <file>     AuthorizedScope JSON
      --output <file>    Write JSON output instead of stdout

    RUN `WampumCLI <command> --help` FOR COMMAND OPTIONS.
    """

    public static func parse(_ arguments: [String]) throws -> WampumCLICommand {
        guard let rawCommand = arguments.first else { return .help }
        let command = rawCommand.lowercased()
        if command == "help" || command == "--help" || command == "-h" {
            return .help
        }
        let reader = try FlagReader(Array(arguments.dropFirst()))
        switch command {
        case "correlate":
            try reader.allow(["--sources", "--scope", "--output", "--help"])
            return .correlate(
                sources: try reader.required("--sources"),
                scope: try reader.required("--scope"),
                output: reader.value("--output")
            )
        case "graphql-audit":
            try reader.allow([
                "--endpoint", "--introspection", "--traffic", "--production",
                "--scope", "--object-ids", "--max-operations", "--output", "--help"
            ])
            return .graphQLAudit(
                endpoint: try reader.required("--endpoint"),
                introspection: reader.value("--introspection"),
                traffic: reader.value("--traffic"),
                production: reader.boolean("--production"),
                scope: try reader.required("--scope"),
                objectIDs: reader.list("--object-ids"),
                maxOperations: reader.integer("--max-operations"),
                output: reader.value("--output")
            )
        case "oob-correlate":
            try reader.allow([
                "--interactions", "--probes", "--scope", "--window-start",
                "--window-end", "--output", "--help"
            ])
            return .oobCorrelate(
                interactions: try reader.required("--interactions"),
                probes: try reader.required("--probes"),
                scope: try reader.required("--scope"),
                windowStart: reader.value("--window-start"),
                windowEnd: reader.value("--window-end"),
                output: reader.value("--output")
            )
        case "auth-matrix":
            try reader.allow(["--sources", "--scope", "--object-ids", "--max-cells", "--output", "--help"])
            return .authMatrix(
                sources: try reader.required("--sources"),
                scope: try reader.required("--scope"),
                objectIDs: reader.list("--object-ids"),
                maxCells: reader.integer("--max-cells"),
                output: reader.value("--output")
            )
        case "synthesize-chains":
            try reader.allow(["--sources", "--signals", "--scope", "--max-chains", "--output", "--help"])
            return .synthesizeChains(
                sources: try reader.required("--sources"),
                signals: reader.value("--signals"),
                scope: try reader.required("--scope"),
                maxChains: reader.integer("--max-chains"),
                output: reader.value("--output")
            )
        case "ingest-flows":
            try reader.allow(["--format", "--input", "--file", "--scope", "--output", "--help"])
            let rawFormat = try reader.required("--format")
            guard let format = LiveFlowIngestor.Source(rawValue: rawFormat.lowercased()) else {
                throw WorkbenchError.invalid("--format must be har, caido, mitmproxy, or burp.")
            }
            return .ingestFlows(
                format: format,
                input: try reader.required("--input", aliases: ["--file"]),
                scope: try reader.required("--scope"),
                output: reader.value("--output")
            )
        case "verify-bundle":
            try reader.allow(["--bundle", "--output", "--help"])
            return .verifyBundle(
                bundle: try reader.required("--bundle", positional: 0),
                output: reader.value("--output")
            )
        case "verify-sarif":
            try reader.allow(["--file", "--input", "--output", "--help"])
            return .verifySARIF(
                file: try reader.required("--file", aliases: ["--input"], positional: 0),
                output: reader.value("--output")
            )
        default:
            throw WorkbenchError.invalid("Unknown WampumCLI command: \(rawCommand). Run WampumCLI help.")
        }
    }
}

private struct FlagReader {
    private var values: [String: String] = [:]
    private var flags: Set<String> = []
    private var positionals: [String] = []

    init(_ arguments: [String]) throws {
        var index = 0
        while index < arguments.count {
            let token = arguments[index]
            if token.hasPrefix("--") {
                let name: String
                let value: String?
                if let equals = token.firstIndex(of: "=") {
                    name = String(token[..<equals])
                    value = String(token[token.index(after: equals)...])
                } else {
                    name = token
                    if index + 1 < arguments.count, !arguments[index + 1].hasPrefix("-") {
                        value = arguments[index + 1]
                        index += 1
                    } else {
                        value = nil
                    }
                }
                if let value {
                    values[name] = value
                } else {
                    flags.insert(name)
                }
            } else if token.hasPrefix("-") {
                throw WorkbenchError.invalid("Unsupported short option: \(token). Use --name value.")
            } else {
                positionals.append(token)
            }
            index += 1
        }
    }

    func allow(_ names: [String]) throws {
        let allowed = Set(names)
        for key in values.keys where !allowed.contains(key) {
            throw WorkbenchError.invalid("Unknown option: \(key).")
        }
        for key in flags where !allowed.contains(key) {
            throw WorkbenchError.invalid("Unknown option: \(key).")
        }
    }

    func value(_ name: String) -> String? {
        values[name] ?? (flags.contains(name) ? "true" : nil)
    }

    func required(_ name: String, aliases: [String] = [], positional: Int? = nil) throws -> String {
        if let value = value(name) ?? aliases.compactMap({ value($0) }).first {
            return value
        }
        if let positional, positionals.indices.contains(positional) {
            return positionals[positional]
        }
        throw WorkbenchError.invalid("Missing required option \(name).")
    }

    func list(_ name: String) -> [String] {
        guard let raw = value(name) else { return [] }
        return raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    func integer(_ name: String) -> Int? {
        guard let raw = value(name) else { return nil }
        return Int(raw)
    }

    func boolean(_ name: String) -> Bool {
        guard let raw = value(name)?.lowercased() else { return false }
        return raw == "true" || raw == "1" || raw == "yes"
    }
}

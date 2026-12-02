import Foundation
import Darwin

/// Operator-authored authorization boundary for outward browser, probe, and scanner actions.
///
/// Enforces:
/// - Non-disableable block on US/EU government & intergovernmental TLDs (`.gov`, `.mil`, `.gouv.fr`, `.europa.eu`, `.int`)
/// - Host / subdomain wildcard (`*.example.com`, `.example.com`) and optional IPv4/IPv6 CIDR matching
/// - Optional port allowlist, excluded destructive path prefixes, and engagement validity window
/// - Fail-closed behavior when both host entries and CIDR entries are empty
public struct AuthorizedScope: Codable, Sendable, Equatable {
    public static let protectedTLDSuffixes: [String] = [
        ".gov", ".mil", ".gouv.fr", ".europa.eu", ".int"
    ]

    /// Normalized, lowercased host entries.
    public let entries: [String]
    /// Normalized IPv4 / IPv6 CIDR ranges (e.g. `10.20.0.0/24`, `127.0.0.1/32`, `2001:db8::/32`).
    public let allowedCIDRs: [String]
    /// Optional permitted TCP/UDP ports. Empty means unrestricted by port (host-level scope).
    public let allowedPorts: [Int]
    /// Optional destructive route prefixes blocked even on in-scope hosts (e.g. `/admin/delete`).
    public let excludedPaths: [String]
    /// Optional ISO-8601 engagement start/end timestamps.
    public let validFrom: String?
    public let validUntil: String?

    public init(
        _ raw: [String],
        allowedCIDRs: [String] = [],
        allowedPorts: [Int] = [],
        excludedPaths: [String] = [],
        validFrom: String? = nil,
        validUntil: String? = nil
    ) {
        var seen = Set<String>()
        var kept: [String] = []
        for value in raw.map(Self.normalize) where !value.isEmpty && seen.insert(value).inserted {
            kept.append(value)
        }
        entries = kept

        var seenCIDRs = Set<String>()
        self.allowedCIDRs = allowedCIDRs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty && seenCIDRs.insert($0).inserted }

        var seenPorts = Set<Int>()
        self.allowedPorts = allowedPorts.filter { seenPorts.insert($0).inserted }.sorted()

        var seenPaths = Set<String>()
        self.excludedPaths = excludedPaths
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && seenPaths.insert($0).inserted }

        self.validFrom = validFrom?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.validUntil = validUntil?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var isEmpty: Bool { entries.isEmpty && allowedCIDRs.isEmpty }

    /// Non-disableable guardrail blocking US/EU government and intergovernmental TLDs.
    public static func isProtectedGovernmentTLD(_ rawHost: String) -> Bool {
        let clean = normalize(rawHost).trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !clean.isEmpty else { return false }
        for suffix in protectedTLDSuffixes {
            let bare = String(suffix.dropFirst())
            if clean == bare || clean.hasSuffix(suffix) {
                return true
            }
        }
        return false
    }

    /// Reduce a raw operator entry to a bare host pattern. Tolerates a pasted scheme,
    /// path or port so an operator can paste a URL, but only the host authority is kept.
    public static func normalize(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let scheme = value.range(of: "://") { value = String(value[scheme.upperBound...]) }
        value = value.split(separator: "/", maxSplits: 1).first.map(String.init) ?? value
        if value.hasPrefix("[") {
            if let close = value.firstIndex(of: "]") { value = String(value[...close]) }
        } else if value.filter({ $0 == ":" }).count == 1, let colon = value.lastIndex(of: ":"),
                  !value[value.index(after: colon)...].isEmpty,
                  value[value.index(after: colon)...].allSatisfy(\.isNumber) {
            value = String(value[..<colon])
        }
        return value
    }

    public static func isValidEntry(_ entry: String) -> Bool {
        let host: String
        if entry.hasPrefix("*.") { host = String(entry.dropFirst(2)) }
        else if entry.hasPrefix(".") { host = String(entry.dropFirst()) }
        else { host = entry }
        if host.hasPrefix("[") && host.hasSuffix("]") {
            let inner = String(host.dropFirst().dropLast())
            return parseIP(inner) != nil
        }
        if parseIP(host) != nil { return true }
        guard !host.isEmpty, host.count <= 253, host.contains(".") else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        return labels.allSatisfy { label in
            !label.isEmpty && label.count <= 63 &&
            label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") } &&
            !label.hasPrefix("-") && !label.hasSuffix("-")
        }
    }

    public static func isValidCIDR(_ cidr: String) -> Bool {
        parseCIDR(cidr) != nil
    }

    public func validate() throws {
        guard entries.count <= 200 else { throw WorkbenchError.invalid("Authorized scope has too many entries (max 200).") }
        guard allowedCIDRs.count <= 200 else { throw WorkbenchError.invalid("Authorized scope has too many CIDRs (max 200).") }
        for entry in entries where !Self.isValidEntry(entry) {
            throw WorkbenchError.invalid("Authorized scope entry is not a valid in-scope host or wildcard: \(entry)")
        }
        for cidr in allowedCIDRs where !Self.isValidCIDR(cidr) {
            throw WorkbenchError.invalid("Authorized scope CIDR is invalid: \(cidr)")
        }
        for port in allowedPorts where !(1...65_535).contains(port) {
            throw WorkbenchError.invalid("Authorized scope port is invalid: \(port)")
        }
        for path in excludedPaths where !path.hasPrefix("/") {
            throw WorkbenchError.invalid("Excluded RoE path must start with '/': \(path)")
        }
        if let validFrom, !validFrom.isEmpty, Self.parseISO8601(validFrom) == nil {
            throw WorkbenchError.invalid("Authorized scope validFrom must be ISO-8601.")
        }
        if let validUntil, !validUntil.isEmpty, Self.parseISO8601(validUntil) == nil {
            throw WorkbenchError.invalid("Authorized scope validUntil must be ISO-8601.")
        }
    }

    public func matches(host: String) -> Bool {
        let target = Self.normalize(host)
        guard !target.isEmpty, !target.hasPrefix(".") else { return false }
        if Self.isProtectedGovernmentTLD(target) { return false }

        let unbracketed = (target.hasPrefix("[") && target.hasSuffix("]"))
            ? String(target.dropFirst().dropLast())
            : target
        if let ip = Self.parseIP(unbracketed) {
            for cidr in allowedCIDRs {
                if let parsed = Self.parseCIDR(cidr), Self.cidrContains(parsed, ip: ip) {
                    return true
                }
            }
        }

        for entry in entries {
            if entry.hasPrefix("*.") {
                let base = String(entry.dropFirst(2))
                if target.hasSuffix("." + base) { return true }
            } else if entry.hasPrefix(".") {
                let base = String(entry.dropFirst())
                if target == base || target.hasSuffix("." + base) { return true }
            } else if target == entry || unbracketed == entry {
                return true
            }
        }
        return false
    }

    /// Returns the authorized host, or throws a fail-closed authorization error.
    @discardableResult
    public func authorize(_ url: URL, explicitPort: Int? = nil, explicitPath: String? = nil, now: Date = Date()) throws -> String {
        guard let rawHost = url.host, !rawHost.isEmpty else {
            throw WorkbenchError.invalid("Destination has no host to authorize.")
        }
        if Self.isProtectedGovernmentTLD(rawHost) {
            throw WorkbenchError.invalid("Destination host \(rawHost) is blocked by Wampum's non-disableable protected government TLD guardrail.")
        }
        guard !isEmpty else {
            throw WorkbenchError.invalid("No authorized scope is defined for this case. Add the program's in-scope hosts to the case contract before any outward action.")
        }
        if let validFrom, !validFrom.isEmpty, let start = Self.parseISO8601(validFrom), now < start {
            throw WorkbenchError.invalid("Engagement window has not started yet (validFrom \(validFrom)).")
        }
        if let validUntil, !validUntil.isEmpty, let end = Self.parseISO8601(validUntil), now > end {
            throw WorkbenchError.invalid("Engagement window has expired (validUntil \(validUntil)).")
        }

        let effectivePort = explicitPort ?? url.port
        if !allowedPorts.isEmpty, let port = effectivePort, !allowedPorts.contains(port) {
            throw WorkbenchError.invalid("Port \(port) on \(rawHost) is outside the engagement's authorized ports.")
        }

        let rawPath = explicitPath ?? (url.path.isEmpty ? "/" : url.path)
        for excluded in excludedPaths where !excluded.isEmpty && rawPath.hasPrefix(excluded) {
            throw WorkbenchError.invalid("Path \(excluded) on \(rawHost) is excluded by the Rules of Engagement.")
        }

        guard matches(host: rawHost) else {
            throw WorkbenchError.invalid("Destination host \(rawHost) is outside the case's authorized scope. Only operator-authorized in-scope targets may be contacted.")
        }
        return rawHost
    }

    // MARK: - IP / CIDR / ISO8601 Helpers

    private enum ParsedIP {
        case v4([UInt8])
        case v6([UInt8])
    }

    private struct ParsedCIDR {
        let network: ParsedIP
        let prefix: Int
    }

    private static func parseIP(_ string: String) -> ParsedIP? {
        var addr4 = in_addr()
        if string.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            let bytes = withUnsafeBytes(of: &addr4) { Array($0) }
            return .v4(bytes)
        }
        var addr6 = in6_addr()
        if string.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            let bytes = withUnsafeBytes(of: &addr6) { Array($0) }
            return .v6(bytes)
        }
        return nil
    }

    private static func parseCIDR(_ cidr: String) -> ParsedCIDR? {
        let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), prefix >= 0 else { return nil }
        let hostPart = parts[0].hasPrefix("[") && parts[0].hasSuffix("]")
            ? String(parts[0].dropFirst().dropLast())
            : String(parts[0])
        guard let ip = parseIP(hostPart) else { return nil }
        switch ip {
        case .v4:
            guard prefix <= 32 else { return nil }
        case .v6:
            guard prefix <= 128 else { return nil }
        }
        return ParsedCIDR(network: ip, prefix: prefix)
    }

    private static func cidrContains(_ cidr: ParsedCIDR, ip: ParsedIP) -> Bool {
        let netBytes: [UInt8]
        let ipBytes: [UInt8]
        switch (cidr.network, ip) {
        case (.v4(let n), .v4(let i)):
            netBytes = n; ipBytes = i
        case (.v6(let n), .v6(let i)):
            netBytes = n; ipBytes = i
        default:
            return false
        }
        let fullBytes = cidr.prefix / 8
        let remBits = cidr.prefix % 8
        for idx in 0..<fullBytes {
            if netBytes[idx] != ipBytes[idx] { return false }
        }
        if remBits > 0 {
            let mask = UInt8(0xFF << (8 - remBits))
            if (netBytes[fullBytes] & mask) != (ipBytes[fullBytes] & mask) { return false }
        }
        return true
    }

    private static func parseISO8601(_ value: String) -> Date? {
        let f1 = ISO8601DateFormatter()
        f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f1.date(from: value) { return d }
        let f2 = ISO8601DateFormatter()
        f2.formatOptions = [.withInternetDateTime]
        return f2.date(from: value)
    }
}

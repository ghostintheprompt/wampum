import CryptoKit
import Foundation
import Security

public struct SweepCredentialSecrets: Codable, Equatable, Sendable {
    public var identities: String?
    public var urlTemplate: String?

    public init(identities: String? = nil, urlTemplate: String? = nil) {
        self.identities = identities
        self.urlTemplate = urlTemplate
    }

    public var hasValues: Bool {
        !(identities ?? "").isEmpty || !(urlTemplate ?? "").isEmpty
    }
}

public struct KeychainCredentialStore {
    private static let defaultService = "com.ghostintheprompt.wampum.sweep"
    private let service: String

    public init() {
        self.service = Self.defaultService
    }

    public init(service: String) {
        self.service = service
    }

    public static func account(stateDirectory: URL, profile: String) -> String {
        let namespace = stateDirectory.standardizedFileURL.resolvingSymlinksInPath().path + "\u{0}" + profile
        let digest = SHA256.hash(data: Data(namespace.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        return "sweep-\(digest)"
    }

    public func read(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw keychainError("read", status: status)
        }
        return data
    }

    public func write(_ data: Data, account: String) throws {
        guard data.count <= 65_536 else {
            throw WorkbenchError.invalid("Sweep credentials exceed the 64 KB Keychain entry limit.")
        }

        var attributes = baseQuery(account: account)
        attributes[kSecValueData as String] = data
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecSuccess { return }
        guard status == errSecDuplicateItem else {
            throw keychainError("save", status: status)
        }

        let updateStatus = SecItemUpdate(
            baseQuery(account: account) as CFDictionary,
            [kSecValueData as String: data] as CFDictionary
        )
        guard updateStatus == errSecSuccess else {
            throw keychainError("update", status: updateStatus)
        }
    }

    public func delete(account: String) throws {
        let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw keychainError("delete", status: status)
        }
    }

    private func baseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }

    private func keychainError(_ operation: String, status: OSStatus) -> WorkbenchError {
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        return .invalid("Could not \(operation) sweep credentials in macOS Keychain: \(message)")
    }
}

import Foundation
import Security
import NetGuardCore

public protocol SecretStoring: Sendable {
    func saveSecret(_ secret: String, forKey key: String) throws
    func loadSecret(forKey key: String) throws -> String?
    func deleteSecret(forKey key: String) throws
    func deleteAllSecrets() throws
}

/// Stores proxy credentials and other sensitive material exclusively in macOS Keychain Services.
public struct KeychainSecretStore: SecretStoring {
    public let serviceName: String

    public init(serviceName: String = "com.netguard.macos.secrets") {
        self.serviceName = serviceName
    }

    public func saveSecret(_ secret: String, forKey key: String) throws {
        guard let data = secret.data(using: .utf8) else {
            throw NetGuardError.invalidInput("Unable to UTF-8 encode secret")
        }
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: serviceName,
            kSecAttrAccount: key
        ]

        let attributes: [CFString: Any] = [
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlock
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData] = data
            addQuery[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlock
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw NetGuardError.keychainError(status: addStatus, operation: "SecItemAdd")
            }
        } else if updateStatus != errSecSuccess {
            throw NetGuardError.keychainError(status: updateStatus, operation: "SecItemUpdate")
        }
    }

    public func loadSecret(forKey key: String) throws -> String? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: serviceName,
            kSecAttrAccount: key,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw NetGuardError.keychainError(status: status, operation: "SecItemCopyMatching")
        }
        return String(data: data, encoding: .utf8)
    }

    public func deleteSecret(forKey key: String) throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: serviceName,
            kSecAttrAccount: key
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NetGuardError.keychainError(status: status, operation: "SecItemDelete")
        }
    }

    public func deleteAllSecrets() throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: serviceName
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw NetGuardError.keychainError(status: status, operation: "SecItemDeleteAll")
        }
    }
}

/// In-memory secret store for deterministic unit & security testing.
public final class InMemorySecretStore: SecretStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: String] = [:]

    public init() {}

    public func saveSecret(_ secret: String, forKey key: String) throws {
        lock.withLock { storage[key] = secret }
    }

    public func loadSecret(forKey key: String) throws -> String? {
        lock.withLock { storage[key] }
    }

    public func deleteSecret(forKey key: String) throws {
        lock.withLock { _ = storage.removeValue(forKey: key) }
    }

    public func deleteAllSecrets() throws {
        lock.withLock { storage.removeAll() }
    }
}

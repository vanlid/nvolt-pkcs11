import Foundation
import Security

/// Where the GitHub fine-grained token lives.
protocol TokenStore: Sendable {
    func load() throws -> String?
    func save(_ token: String) throws
    func clear() throws
}

/// Keychain generic password, `WhenUnlockedThisDeviceOnly`, no user presence
/// (sync must work without Face ID), app's default access group.
struct KeychainTokenStore: TokenStore {
    static let service = "com.vanlid.nvolt.token"
    static let account = "github"

    private var base: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    func load() throws -> String? {
        var q = base
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess, let data = out as? Data else { throw VaultError(HWError.message(st)) }
        return String(decoding: data, as: UTF8.self)
    }

    /// Updates in place (a failed add never loses the old token); adds when
    /// there is none yet.
    func save(_ token: String) throws {
        let attrs: [String: Any] = [
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var st = SecItemUpdate(base as CFDictionary, attrs as CFDictionary)
        if st == errSecItemNotFound {
            var q = base
            q.merge(attrs) { _, new in new }
            st = SecItemAdd(q as CFDictionary, nil)
        }
        guard st == errSecSuccess else { throw VaultError(HWError.message(st)) }
    }

    func clear() throws {
        let st = SecItemDelete(base as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw VaultError(HWError.message(st)) }
    }
}

/// UI tests: nothing touches the Keychain.
final class MemoryTokenStore: TokenStore, @unchecked Sendable {
    // @unchecked Sendable: `token` is guarded by `mu`.
    private let mu = NSLock()
    private var token: String?

    func load() throws -> String? { mu.withLock { token } }
    func save(_ token: String) throws { mu.withLock { self.token = token } }
    func clear() throws { mu.withLock { token = nil } }
}

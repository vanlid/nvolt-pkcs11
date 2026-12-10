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

/// A token for one git host other than github.com (25.3). `host` is Go's
/// NormalizeHost form; Go sends the token only to https://`host`. The token
/// never appears in descriptions.
struct HostToken: Equatable, Sendable, Codable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    let host: String
    let username: String
    let token: String

    var description: String { "HostToken(host: \(host), username: \(username), token: <hidden>)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: ["host": host, "username": username]) }
}

/// Tokens for other git hosts, one per host.
protocol HostTokenStore: Sendable {
    /// Every stored token, sorted by host.
    func all() throws -> [HostToken]
    /// Adds or replaces the token of `token.host`.
    func save(_ token: HostToken) throws
    func delete(host: String) throws
}

/// Keychain generic passwords like the GitHub token (`WhenUnlockedThisDeviceOnly`,
/// no user presence), service `com.vanlid.nvolt.hosttoken`, account = host,
/// data = JSON {username, token}.
struct KeychainHostTokenStore: HostTokenStore {
    static let service = "com.vanlid.nvolt.hosttoken"

    private struct Stored: Codable {
        let username: String
        let token: String
    }

    private func base(_ host: String? = nil) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let host { q[kSecAttrAccount as String] = host }
        return q
    }

    func all() throws -> [HostToken] {
        var q = base()
        q[kSecReturnAttributes as String] = true
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return [] }
        guard st == errSecSuccess, let items = out as? [[String: Any]] else { throw VaultError(HWError.message(st)) }
        return items.compactMap { item -> HostToken? in
            guard let host = item[kSecAttrAccount as String] as? String,
                  let data = item[kSecValueData as String] as? Data,
                  let s = try? JSONDecoder().decode(Stored.self, from: data) else { return nil }
            return HostToken(host: host, username: s.username, token: s.token)
        }.sorted { $0.host < $1.host }
    }

    func save(_ token: HostToken) throws {
        let data = try JSONEncoder().encode(Stored(username: token.username, token: token.token))
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var st = SecItemUpdate(base(token.host) as CFDictionary, attrs as CFDictionary)
        if st == errSecItemNotFound {
            var q = base(token.host)
            q.merge(attrs) { _, new in new }
            st = SecItemAdd(q as CFDictionary, nil)
        }
        guard st == errSecSuccess else { throw VaultError(HWError.message(st)) }
    }

    func delete(host: String) throws {
        let st = SecItemDelete(base(host) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw VaultError(HWError.message(st)) }
    }
}

/// Tests and the fake UI mode: nothing touches the Keychain.
final class MemoryHostTokenStore: HostTokenStore, @unchecked Sendable {
    // @unchecked Sendable: `tokens` is guarded by `mu`.
    private let mu = NSLock()
    private var tokens: [String: HostToken]

    init(_ initial: [HostToken] = []) {
        tokens = Dictionary(initial.map { ($0.host, $0) }, uniquingKeysWith: { _, b in b })
    }

    func all() throws -> [HostToken] { mu.withLock { tokens.values.sorted { $0.host < $1.host } } }
    func save(_ token: HostToken) throws { mu.withLock { tokens[token.host] = token } }
    func delete(host: String) throws { _ = mu.withLock { tokens.removeValue(forKey: host) } }
}

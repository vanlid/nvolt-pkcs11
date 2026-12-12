import Foundation
import LocalAuthentication
import Security

/// Minimal generic-password Keychain access for the HW layer. Items live in
/// the app's default access group (free Apple ID: no shared groups), service
/// `Keychain.service`, data-protection keychain, this device only.
enum Keychain {
    static let service = "com.vanlid.nvolt.hw"

    private static func base(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// Stores data under account, replacing an existing item (delete + add).
    /// `access` nil -> plain `WhenUnlockedThisDeviceOnly`.
    static func replace(account: String, data: Data, access: SecAccessControl?, generic: Data? = nil) throws(HWError) {
        try delete(account: account)
        var q = base(account)
        q[kSecValueData as String] = data
        if let access {
            q[kSecAttrAccessControl as String] = access
        } else {
            q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        if let generic { q[kSecAttrGeneric as String] = generic }
        let st = SecItemAdd(q as CFDictionary, nil)
        guard st == errSecSuccess else { throw .other(HWError.message(st)) }
    }

    /// Reads the item's data; `context` authenticates an access-controlled item
    /// without another prompt when it was already evaluated.
    static func read(account: String, context: LAContext?, machineID: String) throws(HWError) -> Data {
        var q = base(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context { q[kSecUseAuthenticationContext as String] = context }
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        guard st == errSecSuccess else { throw HWError.classify(status: st, machineID: machineID) }
        guard let data = out as? Data else { throw .other("Keychain item \(account) has no data") }
        return data
    }

    /// The item's kSecAttrGeneric, or nil when absent; throws keyGone when the
    /// item does not exist. Attribute reads never prompt.
    static func attributes(account: String, machineID: String) throws(HWError) -> [String: Any] {
        var q = base(account)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        // Never show UI for an attribute probe.
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        // The item exists but its access control wants UI: present, no attributes.
        if st == errSecInteractionNotAllowed { return [:] }
        guard st == errSecSuccess else { throw HWError.classify(status: st, machineID: machineID) }
        return out as? [String: Any] ?? [:]
    }

    /// Deletes the item; a missing item is not an error.
    static func delete(account: String) throws(HWError) {
        let st = SecItemDelete(base(account) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw .other(HWError.message(st)) }
    }
}

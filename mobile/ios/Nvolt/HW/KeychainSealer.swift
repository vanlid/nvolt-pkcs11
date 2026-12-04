import Foundation
import LocalAuthentication
import NvoltCore
import Security

/// Seals the 64-byte ML-KEM seed in a Keychain item (gomobile `MobileSealer`).
///
/// - Item `nvolt-pq-<machineID>`, `WhenUnlockedThisDeviceOnly` +
///   `.userPresence`: reading it needs Face ID (or the passcode).
/// - `seal` stores the seed and returns only the reference
///   `"keychain:nvolt-pq-<machineID>"`; the core frames it as
///   `"NVPQ1"|"keychain"|reference` (Join's sealed blob).
/// - `unseal` accepts only its own reference and reads the item with the
///   shared, already-authenticated `LAContext` (one Face ID per unlock).
public final class KeychainSealer: NSObject, MobileSealerProtocol, @unchecked Sendable {
    public static let sealerName = "keychain"
    static let prefix = "keychain:"

    public let machineID: String
    /// Sendable invariant: evaluated by the caller before this sealer is
    /// created and only read afterwards (passed to SecItemCopyMatching), never
    /// re-evaluated or mutated, so sharing it across Go threads is safe.
    private let context: LAContext?
    private let errors = ErrorBox()

    /// - Parameter context: the caller's authenticated context for `unseal`
    ///   (nil: the system prompts on read). `seal` never prompts.
    public init(machineID: String, context: LAContext?) {
        self.machineID = machineID
        self.context = context
    }

    /// Keychain account of `machineID`'s sealed seed.
    public static func account(_ machineID: String) -> String { "nvolt-pq-\(machineID)" }

    /// The payload `seal` returns for `machineID`. Pure.
    public static func reference(for machineID: String) -> Data {
        Data((prefix + account(machineID)).utf8)
    }

    /// Validates a payload and returns its account; rejects anything but a
    /// reference to `machineID`'s item. Pure.
    public static func parseReference(_ payload: Data, machineID: String) throws(HWError) -> String {
        guard let s = String(data: payload, encoding: .utf8), s.hasPrefix(prefix) else {
            throw .badReference("not a keychain reference")
        }
        let acct = String(s.dropFirst(prefix.count))
        guard acct == account(machineID) else {
            throw .badReference("sealed for \(acct), expected \(account(machineID))")
        }
        return acct
    }

    /// The last hardware error this sealer threw to Go (see `HWIdentity.diagnose`).
    public var lastError: HWError? { errors.value }

    private func record<T>(_ body: () throws(HWError) -> T) throws(HWError) -> T {
        errors.value = nil
        do {
            return try body()
        } catch {
            errors.value = error
            throw error
        }
    }

    // MARK: MobileSealerProtocol

    public func name() -> String { Self.sealerName }

    /// Stores seed as `nvolt-pq-<machineID>` (replacing an older item on
    /// re-join) and returns the reference. No prompt.
    public func seal(_ seed: Data?) throws -> Data {
        try record { () throws(HWError) -> Data in
            guard let seed, !seed.isEmpty else { throw .other("keychain seal: empty seed") }
            var cfErr: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &cfErr)
            else {
                throw .other("access control: \(cfErr?.takeRetainedValue().localizedDescription ?? "?")")
            }
            try Keychain.replace(account: Self.account(machineID), data: seed, access: access)
            return Self.reference(for: machineID)
        }
    }

    /// Reads the seed the reference points at. The returned Data is a
    /// CF-backed copy Swift cannot zero; the core zeroes only its own copy.
    public func unseal(_ blob: Data?) throws -> Data {
        try record { () throws(HWError) -> Data in
            let acct = try Self.parseReference(blob ?? Data(), machineID: machineID)
            return try Keychain.read(account: acct, context: context, machineID: machineID)
        }
    }
}

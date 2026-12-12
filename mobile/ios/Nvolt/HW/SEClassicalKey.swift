import CryptoKit
import Foundation
import LocalAuthentication
import NvoltCore
import Security

/// Lock 1 on iOS: a Secure Enclave P-256 key-agreement key, implementing the
/// gomobile `MobileClassicalKey` interface (pkg/mobile).
///
/// - Created with `.privateKeyUsage + .biometryCurrentSet`
///   (`WhenUnlockedThisDeviceOnly`): every use needs Face ID, and re-enrolling
///   Face ID invalidates the key for good (`HWError.keyGone`).
/// - Its opaque `dataRepresentation` (only usable by this device's Secure
///   Enclave) is kept as Keychain item `nvolt-se-<machineID>`.
/// - One key per joined repo (ruling R6); the machine ID is the user's name
///   plus its public key's fingerprint suffix (`HWIdentity.machineID(name:spki:)`, rc2).
///
/// gomobile calls it from Go threads: the state is immutable apart from
/// `lastError`, which is lock-protected. Sendable invariant: the LAContext
/// captured by `key` (via `load`) has already been evaluated by the caller and
/// is only read afterwards (never re-evaluated or mutated), so sharing it
/// across threads is safe.
public final class SEClassicalKey: NSObject, MobileClassicalKeyProtocol, @unchecked Sendable {
    public let machineID: String
    /// SPKI DER of the public key (what the vault stores).
    public let spki: Data
    private let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    private let errors = ErrorBox()

    static func account(_ machineID: String) -> String { "nvolt-se-\(machineID)" }

    init(key: SecureEnclave.P256.KeyAgreement.PrivateKey, machineID: String) {
        self.key = key
        self.spki = key.publicKey.derRepresentation
        self.machineID = machineID
    }

    /// The last hardware error this key threw to Go (see `HWIdentity.diagnose`).
    public var lastError: HWError? { errors.value }

    /// Creates a new Secure Enclave key, derives its machine ID from
    /// `machineName` and stores the key blob as `nvolt-se-<machineID>` (with
    /// the current biometry state, so a later re-enrolment is detected before
    /// the key is used). No prompt.
    public static func create(machineName: String) throws(HWError) -> SEClassicalKey {
        guard SecureEnclave.isAvailable else { throw .unavailable("this device has no Secure Enclave") }
        var cfErr: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &cfErr)
        else {
            throw .other("access control: \(cfErr?.takeRetainedValue().localizedDescription ?? "?")")
        }
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        do {
            key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        } catch {
            // Nothing to be "gone" yet: creation failures are never keyGone.
            throw HWError.resolveSEFailure(error, machineID: "", itemPresent: true,
                                           storedHash: nil, currentHash: nil)
        }
        let id = HWIdentity.machineID(name: machineName, spki: key.publicKey.derRepresentation)
        try Keychain.replace(account: account(id), data: key.dataRepresentation, access: nil,
                             generic: HWIdentity.biometryStateHash())
        return SEClassicalKey(key: key, machineID: id)
    }

    /// Loads the key of `machineID`, bound to `context` (authenticated once by
    /// the caller with `HWIdentity.authenticatedContext`). Throws
    /// `.keyGone` when the item is missing or Face ID changed since creation.
    public static func load(machineID: String, context: LAContext) throws(HWError) -> SEClassicalKey {
        guard SecureEnclave.isAvailable else { throw .unavailable("this device has no Secure Enclave") }
        let attrs = try Keychain.attributes(account: account(machineID), machineID: machineID)
        if let stored = attrs[kSecAttrGeneric as String] as? Data,
           let now = context.domainState.biometry.stateHash, stored != now {
            throw .keyGone(machineID: machineID)
        }
        let blob = try Keychain.read(account: account(machineID), context: nil, machineID: machineID)
        do {
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: blob, authenticationContext: context)
            return SEClassicalKey(key: key, machineID: machineID)
        } catch {
            throw seFailure(error, machineID: machineID)
        }
    }

    /// Re-checks the cause of a failed SE operation: keyGone only when the key
    /// item is gone or Face ID was re-enrolled since creation (see
    /// `HWError.resolveSEFailure`); e.g. an expired context is not keyGone.
    static func seFailure(_ error: Error, machineID: String) -> HWError {
        var present = true
        var stored: Data?
        do {
            let attrs = try Keychain.attributes(account: account(machineID), machineID: machineID)
            stored = attrs[kSecAttrGeneric as String] as? Data
        } catch {
            present = !error.offersRejoin
        }
        return HWError.resolveSEFailure(error, machineID: machineID, itemPresent: present,
                                        storedHash: stored, currentHash: HWIdentity.biometryStateHash())
    }

    // MARK: MobileClassicalKeyProtocol

    public func keyType() -> String { "p256" }

    public func publicDER() throws -> Data { spki }

    /// ECDH with the 65-byte uncompressed ephemeral point: the raw 32-byte
    /// shared secret (X coordinate, as Go crypto/ecdh), in a fresh buffer.
    public func recover(_ ct: Data?) throws -> Data {
        errors.value = nil
        do {
            guard let ct, ct.count == 65, ct.first == 0x04 else {
                throw HWError.other("p256 recover: want a 65-byte uncompressed point, got \(ct?.count ?? 0) bytes")
            }
            let peer: P256.KeyAgreement.PublicKey
            do {
                peer = try P256.KeyAgreement.PublicKey(x963Representation: ct)
            } catch {
                throw HWError.other("p256 recover: invalid point: \(error.localizedDescription)")
            }
            do {
                let shared = try key.sharedSecretFromKeyAgreement(with: peer)
                return shared.withUnsafeBytes { Data($0) }
            } catch {
                throw Self.seFailure(error, machineID: machineID)
            }
        } catch {
            let hw = HWError.classify(error, machineID: machineID)
            errors.value = hw
            throw hw
        }
    }
}

/// Lock-protected slot for the last error (written on Go threads).
final class ErrorBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: HWError?
    var value: HWError? {
        get { lock.withLock { _value } }
        set { lock.withLock { _value = newValue } }
    }
}

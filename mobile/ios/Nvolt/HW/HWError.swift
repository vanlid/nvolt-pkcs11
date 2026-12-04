import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

/// Hardware-layer failure, typed so the UI can explain it (Review Focus 1/2).
///
/// Errors thrown by `SEClassicalKey` / `KeychainSealer` inside a gomobile call
/// (Join/Unlock) reach Swift again as a Go error string, so the UI recovers the
/// typed error with `HWIdentity.diagnose(_:key:sealer:)`.
public enum HWError: Error, Equatable, Sendable {
    /// The device key or the sealed seed of `machineID` no longer exists or no
    /// longer works: Face ID was re-enrolled (`biometryCurrentSet` invalidates
    /// the Secure Enclave key), the Keychain item is missing (app reinstalled,
    /// bundle ID / signing team changed) or the key blob is unusable.
    /// Recovery: delete the identity and join the vault again.
    case keyGone(machineID: String)
    /// The user cancelled the Face ID / passcode prompt (or the system did).
    case cancelled
    /// Face ID did not recognise the user (retry is possible).
    case authFailed
    /// No Secure Enclave, or Face ID not enrolled / locked out.
    case unavailable(String)
    /// The sealed blob does not reference this machine's Keychain item.
    case badReference(String)
    /// Anything else (message for logs / the UI).
    case other(String)

    /// True when the only way forward is re-joining the vault.
    public var offersRejoin: Bool {
        if case .keyGone = self { return true }
        return false
    }
}

extension HWError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .keyGone(let id):
            return "The device key for \(id) is gone (Face ID was changed, or the app was reinstalled or re-signed "
                + "under another identity). The vault data is safe, but this iPhone can no longer unlock it: "
                + "remove this device's identity and join the vault again, then ask another machine to grant access."
        case .cancelled:
            return "Authentication was cancelled."
        case .authFailed:
            return "Face ID did not recognise you. Try again."
        case .unavailable(let why):
            return "Secure hardware is not available: \(why)"
        case .badReference(let why):
            return "The sealed key on this device does not belong to this identity: \(why)"
        case .other(let msg):
            return msg
        }
    }
}

extension HWError {
    /// Maps a Security / CryptoKit / LocalAuthentication error raised while
    /// using the identity of `machineID` to an `HWError`. Pure (unit-tested).
    public static func classify(_ error: Error, machineID: String) -> HWError {
        if let hw = error as? HWError { return hw }
        if let la = error as? LAError {
            switch la.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback:
                return .cancelled
            case .authenticationFailed:
                return .authFailed
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
                return .unavailable(la.localizedDescription)
            case .invalidContext, .notInteractive:
                return .other(la.localizedDescription)
            default:
                return .other(la.localizedDescription)
            }
        }
        let ns = error as NSError
        switch ns.domain {
        case NSOSStatusErrorDomain:
            return classify(status: OSStatus(ns.code), machineID: machineID)
        case TKError.errorDomain:
            // The Secure Enclave refuses the key blob: invalidated by a
            // biometry change, or not created on this device.
            switch TKError.Code(rawValue: ns.code) {
            case .objectNotFound, .corruptedData, .badParameter:
                return .keyGone(machineID: machineID)
            case .canceledByUser:
                return .cancelled
            case .authenticationFailed:
                return .authFailed
            default:
                return .other(ns.localizedDescription)
            }
        default:
            if let ck = error as? CryptoKitError, case .underlyingCoreCryptoError = ck {
                return .keyGone(machineID: machineID)
            }
            return .other(ns.localizedDescription)
        }
    }

    /// Maps a Keychain status code. Pure (unit-tested).
    public static func classify(status: OSStatus, machineID: String) -> HWError {
        switch status {
        case errSecItemNotFound, errSecInvalidItemRef:
            return .keyGone(machineID: machineID)
        case errSecUserCanceled:
            return .cancelled
        case errSecAuthFailed:
            return .authFailed
        case errSecNotAvailable, errSecInteractionNotAllowed:
            return .unavailable(message(status))
        default:
            return .other(message(status))
        }
    }

    static func message(_ status: OSStatus) -> String {
        let text = SecCopyErrorMessageString(status, nil) as String? ?? "unknown error"
        return "Keychain error \(status): \(text)"
    }
}

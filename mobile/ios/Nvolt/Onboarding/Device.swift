import Foundation
import LocalAuthentication
import NvoltCore
import UIKit

/// What the app knows about this device for naming (rc2). Seam: tests inject
/// model strings.
struct DeviceInfo: Equatable, Sendable {
    /// `UIDevice.current.model`: "iPhone", "iPad", "iPod touch". Not
    /// `UIDevice.name`, which is only "iPhone" without Apple's restricted
    /// user-assigned-device-name entitlement.
    let model: String

    /// The device word for the name prefill and the hostname sent to Join:
    /// the model lowercased and sanitized by Go ("ipad", "ipod-touch").
    var label: String {
        let s = MobileSanitizeDeviceName(model.lowercased())
        return s.isEmpty ? "device" : s
    }

    /// The device noun in UI texts ("this iPad"): the model as Apple spells
    /// it, "device" when unknown.
    var noun: String { model.isEmpty ? "device" : model }

    @MainActor static var current: DeviceInfo { DeviceInfo(model: UIDevice.current.model) }
}

/// Prompt-free "can this device ever unlock?" check, run before Join creates
/// any key (Secure Enclave key, Keychain item) or pushes anything. Seam:
/// tests inject the answer.
protocol BiometryCheck: Sendable {
    /// nil when Face ID / Touch ID can be evaluated; else a short,
    /// non-sensitive reason.
    func unavailableReason() -> String?
    /// A fresh Face ID / Touch ID confirmation (the unlock's own prompt,
    /// `HWIdentity.authenticatedContext`); throws when cancelled or failed.
    /// Gates what would read the stored token out of the app (Show QR).
    func confirm(reason: String) async throws
}

enum BiometryRefusal {
    /// The user-facing refusal for `reason`.
    static func text(_ reason: String) -> String {
        "Not joined: this device has no Face ID/Touch ID; it can never unlock this vault's keys (\(reason)). "
            + "Nothing was created or pushed."
    }
}

/// `LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`:
/// shows no prompt. The unlock needs biometrics (the SE key is
/// `biometryCurrentSet`), so a device without them could join but never unlock.
struct LiveBiometryCheck: BiometryCheck {
    func confirm(reason: String) async throws {
        let ctx = try await HWIdentity.authenticatedContext(reason: reason)
        ctx.invalidate()
    }

    func unavailableReason() -> String? {
        var err: NSError?
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) { return nil }
        // Locked out after failed attempts: biometrics exist, the passcode
        // re-enables them. Not a reason to refuse Join.
        if let err, (err as Error as? LAError)?.code == .biometryLockout { return nil }
        return err.flatMap(Self.reason) ?? "biometrics unavailable"
    }

    /// Our own fixed wording for the LAError codes (never the system text).
    static func reason(_ error: Error) -> String? {
        guard let la = error as? LAError else { return nil }
        switch la.code {
        case .biometryNotAvailable: return "biometry not available"
        case .biometryNotEnrolled: return "no face or fingerprint enrolled"
        case .biometryLockout: return "biometry locked out"
        case .passcodeNotSet: return "no device passcode set"
        default: return "biometrics unavailable"
        }
    }
}

/// UI tests on the simulator (no enrolled face): the fake client never
/// touches hardware. `confirmError` makes `confirm` fail (cancel/failure).
struct AvailableBiometry: BiometryCheck {
    var confirmError: Error?
    func unavailableReason() -> String? { nil }
    func confirm(reason: String) async throws {
        if let confirmError { throw confirmError }
    }
}

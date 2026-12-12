import Foundation
import LocalAuthentication

/// Entry points of the hardware layer for the app (plan E Task 3).
///
/// Join (no prompt):
///
///     let (key, sealer) = try HWIdentity.createForJoin(machineName: name)  // name from the Join screen
///     do { blob = try client.join(repoID, machineID: key.machineID, hostname: ..., ck: key, s: sealer) }
///     catch { HWIdentity.deleteIdentity(machineID: key.machineID); throw HWIdentity.diagnose(error, key: key, sealer: sealer) }
///     // persist {repoID: (key.machineID, blob)} (ruling R6)
///
/// Unlock (exactly one Face ID):
///
///     let ctx = try await HWIdentity.authenticatedContext(reason: "Unlock demo/default")
///     let (key, sealer) = try HWIdentity.loadForUnlock(machineID: id, context: ctx)  // HWError.keyGone early
///     do { try client.unlock(..., machineID: id, ck: key, s: sealer, sealedBlob: blob) }   // off the main actor
///     catch { throw HWIdentity.diagnose(error, key: key, sealer: sealer) }
///
/// Use fresh key/sealer objects per operation (their `lastError` is per call).
public enum HWIdentity {
    /// Machine ID of a new device key (rc2): Go's rule, shared with the CLI
    /// (`<name>-<7 chars of the SPKI fingerprint>`, see `MachineNaming`).
    /// Only used at Join: stored IDs (also rc1's `<prefix>-iphone-<8 hex>`)
    /// are never recomputed. Pure.
    public static func machineID(name: String, spki: Data) -> String {
        MachineNaming.machineID(name: name, spki: spki)
    }

    /// A fresh Secure Enclave key (and its Keychain item) plus the sealer bound
    /// to its machine ID, for `Client.join`. No prompt (Join never unseals).
    public static func createForJoin(machineName: String) throws(HWError)
        -> (key: SEClassicalKey, sealer: KeychainSealer)
    {
        // Same prompt-free check as AppModel.join, for any flow that creates keys.
        if let reason = LiveBiometryCheck().unavailableReason() { throw .unavailable(BiometryRefusal.text(reason)) }
        let key = try SEClassicalKey.create(machineName: machineName)
        return (key, KeychainSealer(machineID: key.machineID, context: nil))
    }

    /// Key and sealer of `machineID`, both bound to the already-authenticated
    /// `context`, for `Client.unlock`. Throws `.keyGone` up front when either
    /// Keychain item is missing or Face ID was re-enrolled.
    public static func loadForUnlock(machineID: String, context: LAContext) throws(HWError)
        -> (key: SEClassicalKey, sealer: KeychainSealer)
    {
        let key = try SEClassicalKey.load(machineID: machineID, context: context)
        _ = try Keychain.attributes(account: KeychainSealer.account(machineID), machineID: machineID)
        return (key, KeychainSealer(machineID: machineID, context: context))
    }

    /// Removes both Keychain items of `machineID` (re-join cleanup, failed
    /// join). Missing items are fine.
    public static func deleteIdentity(machineID: String) throws(HWError) {
        try Keychain.delete(account: SEClassicalKey.account(machineID))
        try Keychain.delete(account: KeychainSealer.account(machineID))
    }

    /// Prompts Face ID once and returns the evaluated context to pass to
    /// `loadForUnlock` (the SE key and the Keychain read then reuse it).
    /// Biometrics-only: the SE key is `biometryCurrentSet`, so a passcode
    /// fallback would not cover it.
    public static func authenticatedContext(reason: String) async throws(HWError) -> sending LAContext {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = ""
        var err: NSError?
        // No identity is involved yet: these failures are never keyGone.
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            throw .unavailable(err?.localizedDescription ?? "Face ID is not available")
        }
        do {
            // N8: the prompt's `.inactive` keeps the app's typed drafts.
            _ = try await BiometricPrompt.showing {
                try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            }
        } catch {
            let hw = HWError.classify(error, machineID: "")
            throw hw.offersRejoin ? .other(error.localizedDescription) : hw
        }
        return ctx
    }

    /// The typed error behind a failed Join/Unlock: what the key or sealer
    /// threw inside the Go call (Go only passes the message back), else the
    /// error itself classified. Show `errorDescription`; offer re-join when
    /// `offersRejoin`.
    public static func diagnose(_ error: Error, key: SEClassicalKey?, sealer: KeychainSealer?) -> HWError {
        if let hw = error as? HWError { return hw }
        if let hw = key?.lastError ?? sealer?.lastError { return hw }
        return .other(error.localizedDescription)
    }

    /// Current Face ID enrolment state hash (stored with the SE key: a change
    /// means `biometryCurrentSet` has invalidated it).
    static func biometryStateHash() -> Data? {
        let ctx = LAContext()
        var err: NSError?
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        return ctx.domainState.biometry.stateHash
    }
}

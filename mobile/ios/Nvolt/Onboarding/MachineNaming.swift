import Foundation
import NvoltCore

/// Machine names on the Join screen (rc2). Every rule is Go's
/// (pkg/mobile naming.go -> pkg/core/machineid), shared with the CLI and
/// Android: nothing here re-implements the ID rule.
enum MachineNaming {
    /// Prefill for the name field: `<shared prefix><device>` when the repo's
    /// machine IDs share a first segment (e.g. "acme-"), else `m-<device>`.
    /// `device` is the raw model ("iPad"); Go lowercases and sanitizes it.
    static func suggest(existing ids: [String], device: String) -> String {
        let json = (try? JSONEncoder().encode(ids)).map { String(decoding: $0, as: UTF8.self) } ?? "[]"
        return MobileSuggestMachineName(json, device.lowercased())
    }

    /// Why `name` cannot be used, or nil. Empty (after trimming) is refused
    /// here; the rest is Go's ValidateMachineName.
    static func validationError(_ name: String) -> String? {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return "Enter a name for this device." }
        var err: NSError?
        guard MobileValidateMachineName(trimmed, &err) else {
            return err?.localizedDescription ?? "invalid machine name"
        }
        return nil
    }

    /// The machine ID Go derives from `name` and the device key's SPKI DER:
    /// `<name>-<7 chars of the key fingerprint>`.
    static func machineID(name: String, spki: Data) -> String {
        MobileMachineID(name.trimmingCharacters(in: .whitespacesAndNewlines), MobileFingerprint(spki))
    }
}

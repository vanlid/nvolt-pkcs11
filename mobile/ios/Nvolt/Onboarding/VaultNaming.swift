import Foundation
import NvoltCore
import UIKit
import UniformTypeIdentifiers

/// Names of new projects and environments (25.3). The rules are Go's
/// (pkg/mobile NormalizeProjectName = the CLI's `push -p` sanitizer,
/// ValidateEnvironmentName), shared with Android.
enum VaultNaming {
    /// The name a new project gets ("My App" -> "my-app"), or the reason it cannot.
    static func project(_ raw: String) -> Result<String, VaultError> {
        var err: NSError?
        let name = MobileNormalizeProjectName(raw, &err)
        if let err { return .failure(VaultError(err.localizedDescription)) }
        return .success(name)
    }

    /// Why `name` cannot be a new environment's name, or nil.
    static func environmentError(_ name: String) -> String? {
        var err: NSError?
        guard MobileValidateEnvironmentName(name, &err) else {
            return err?.localizedDescription ?? "invalid environment name"
        }
        return nil
    }
}

/// The one way a secret (a value, an exported .env) reaches the pasteboard:
/// this device only (no Handoff / Universal Clipboard) and expiring.
enum SecretPasteboard {
    /// Copied values expire from the pasteboard after this long. Debug
    /// builds take `-uiTestClipboardSeconds <n>` so the UI test of the
    /// expiry does not wait a minute (rc2 item 27 G).
    static var seconds: TimeInterval {
        #if DEBUG
        let override = UserDefaults.standard.double(forKey: "uiTestClipboardSeconds")
        if override > 0 { return override }
        #endif
        return 60
    }

    static func copy(_ value: String) {
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(seconds)])
    }
}

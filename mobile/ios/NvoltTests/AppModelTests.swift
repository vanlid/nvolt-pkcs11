import XCTest

@testable import Nvolt

/// The error routing of the UI (Review Focus 1, 5; rulings R13, R14).
final class AppModelTests: XCTestCase {
    private func kind(_ error: Error, repo: String? = "r") -> UIMessage.Kind {
        AppModel.classify(error, repo: repo).kind
    }

    func testTokenErrorsGoToSettings() {
        for text in [
            "sync: GitHub token missing or invalid: authentication required",
            "the GitHub token has no access to this repo (needs contents: read/write): 403",
            "push: the GitHub token needs contents: write on this repo: authorization failed",
            "clone: repository not found or the token cannot see it: repository not found",
        ] {
            XCTAssertEqual(kind(VaultError(text)), .token, text)
        }
        // Also when it comes back through the hardware layer (Join pushes).
        XCTAssertEqual(kind(HWError.other("push: GitHub token missing or invalid: x")), .token)
    }

    func testConflictOffersDiscard() {
        let m = AppModel.classify(VaultError("push: sync conflict: the remote changed meanwhile"), repo: "r")
        XCTAssertEqual(m.kind, .conflict(repo: "r"))
        XCTAssertTrue(m.text.hasPrefix("sync conflict"))
    }

    func testHardwareErrors() {
        XCTAssertEqual(kind(HWError.keyGone(machineID: "wvanl-iphone-1")),
                       .keyGone(repo: "r", machineID: "wvanl-iphone-1"))
        XCTAssertEqual(kind(HWError.cancelled), .info)
        XCTAssertEqual(kind(HWError.authFailed), .error)
        XCTAssertEqual(kind(VaultError("environment is locked: unlock it first")), .error)
    }

    func testLockedDetection() {
        XCTAssertTrue(VaultErrorText.isLocked("reveal: environment is locked: unlock it first"))
        XCTAssertFalse(VaultErrorText.isLocked("locked while unlocking: unlock again"))
    }
}

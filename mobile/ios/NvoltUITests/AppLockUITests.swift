import XCTest

/// Settings > Lock app with Face ID (rc1 A11) on the fake client: the prompt
/// is FakeAppLockAuth (succeeds, or cancels with `-uiTestConfirmCancels YES`).
/// The real Face ID / passcode prompt is a device step (checklist-e.md).
@MainActor
final class AppLockUITests: XCTestCase {
    private let timeout: TimeInterval = 10
    private var app: XCUIApplication!

    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
        app = XCUIApplication()
    }

    override func tearDown() async throws {
        app.terminate()
        app = nil
        try await super.tearDown()
    }

    private func launch(_ extra: [String]) {
        app.launchArguments = ["-uiTestFakeClient"] + extra
        app.launch()
    }

    private var repo: XCUIElement { app.buttons["repo-vanlid_nvolt-test-vault"] }
    private var unlockButton: XCUIElement { app.buttons["appUnlockButton"].firstMatch }

    /// Off by default: no cover, the repo list right away; the toggle is in Settings, off.
    func testOffByDefault() {
        launch([])
        XCTAssertTrue(repo.waitForExistence(timeout: timeout))
        XCTAssertFalse(unlockButton.exists)
        app.buttons["settingsButton"].tap()
        let toggle = app.switches["appLockToggle"]
        for _ in 0..<4 where !toggle.exists { app.swipeUp() }
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        XCTAssertEqual(toggle.value as? String, "0")
    }

    /// On: the automatic prompt at start succeeds and the repo list shows.
    func testOnUnlocksAtStart() {
        launch(["-appLockEnabled", "YES"])
        XCTAssertTrue(repo.waitForExistence(timeout: timeout))
        XCTAssertTrue(repo.isHittable, "not covered after the unlock")
        XCTAssertFalse(unlockButton.exists)
    }

    /// A cancelled prompt keeps the cover with Unlock; no name is on screen.
    func testCancelKeepsLocked() {
        launch(["-appLockEnabled", "YES", "-uiTestConfirmCancels", "YES"])
        XCTAssertTrue(unlockButton.waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts["appLockedText"].firstMatch.exists)
        XCTAssertFalse(repo.exists && repo.isHittable, "the repo list stays covered")
        unlockButton.tap()
        XCTAssertTrue(unlockButton.waitForExistence(timeout: timeout), "still locked after another cancel")
        XCTAssertFalse(repo.exists && repo.isHittable)
    }

    /// Turning it on with a cancelled prompt leaves it off and says why.
    func testEnableCancelledStaysOff() {
        launch(["-uiTestConfirmCancels", "YES"])
        XCTAssertTrue(app.buttons["settingsButton"].waitForExistence(timeout: timeout))
        app.buttons["settingsButton"].tap()
        let toggle = app.switches["appLockToggle"]
        for _ in 0..<4 where !toggle.exists { app.swipeUp() }
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        XCTAssertTrue(app.staticTexts["appLockMessage"].waitForExistence(timeout: timeout))
        XCTAssertEqual(toggle.value as? String, "0")
    }
}

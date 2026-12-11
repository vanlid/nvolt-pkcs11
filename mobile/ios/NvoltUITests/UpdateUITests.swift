import XCTest

/// Settings > Updates (rc3 item 1, iOS checks only) on the fake client with a fake update checker
/// (`-uiTestUpdate none|available|error`; no network).
@MainActor
final class UpdateUITests: XCTestCase {
    private let timeout: TimeInterval = 10
    private var app: XCUIApplication!

    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
    }

    override func tearDown() async throws {
        app?.terminate()
        app = nil
        try await super.tearDown()
    }

    private func launch(_ mode: String) {
        app = XCUIApplication()
        app.launchArguments = ["-uiTestFakeClient", "-uiTestUpdate", mode]
        app.launch()
        XCTAssertTrue(app.navigationBars["pqvolt"].waitForExistence(timeout: timeout))
        let settings = app.buttons["settingsButton"]
        XCTAssertTrue(settings.waitForExistence(timeout: timeout))
        settings.tap()
    }

    private func scrollTo(_ element: XCUIElement) {
        for _ in 0..<5 where !(element.exists && element.isHittable) { app.swipeUp() }
    }

    /// Taps Check for updates and returns the status text.
    private func check() -> XCUIElement {
        let button = app.buttons["checkUpdatesButton"]
        scrollTo(button)
        XCTAssertTrue(button.waitForExistence(timeout: timeout))
        button.tap()
        let status = app.staticTexts["updateStatus"]
        let p = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == true AND NOT (label BEGINSWITH %@)", "Checking"), object: status)
        XCTAssertEqual(XCTWaiter().wait(for: [p], timeout: timeout), .completed)
        scrollTo(status)
        return status
    }

    func testUpToDate() {
        launch("none")
        let status = check()
        XCTAssertEqual(status.label, "Up to date: v1.0.25.3 (build 5, g0000005) (stable).")
        XCTAssertFalse(app.buttons["updateReleaseLink"].exists || app.links["updateReleaseLink"].exists)
    }

    func testUpdateAvailableSaysReinstallWithSideloadly() {
        launch("available")
        let toggle = app.switches["includeRCToggle"]
        scrollTo(toggle)
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        XCTAssertEqual(toggle.value as? String, "0")
        let status = check()
        XCTAssertTrue(status.label.hasPrefix("Update available: v1.0.25.3-rc2 (reinstall with Sideloadly)."), status.label)
        // The release link sits below the status text: on the iPad it can still be off screen or not yet
        // laid out when the status has just appeared, so scroll to it and wait.
        let link = app.buttons["updateReleaseLink"].exists ? app.buttons["updateReleaseLink"] : app.links["updateReleaseLink"]
        for _ in 0..<5 where !link.exists { app.swipeUp() }
        XCTAssertTrue(link.waitForExistence(timeout: timeout))
    }

    func testCheckFailureIsShown() {
        launch("error")
        let status = check()
        XCTAssertTrue(status.label.hasPrefix("Update check failed: release v1.0.25.3-rc2: release.json.sig"), status.label)
    }
}

import UIKit
import XCTest

/// Layout screenshots of the main screens on the fake client, portrait and
/// landscape (rc2 item 23 B: native iPad). Runs only when the runner gets
/// NVOLT_SCREENSHOT_DIR (xcodebuild: TEST_RUNNER_NVOLT_SCREENSHOT_DIR=<dir>,
/// a directory on the internal disk); skipped in the normal test run.
@MainActor
final class ScreenshotTests: XCTestCase {
    private let timeout: TimeInterval = 10
    private var app: XCUIApplication!
    private var dir: URL!

    override func setUp() async throws {
        try await super.setUp()
        guard let path = ProcessInfo.processInfo.environment["NVOLT_SCREENSHOT_DIR"], !path.isEmpty else {
            throw XCTSkip("NVOLT_SCREENSHOT_DIR not set")
        }
        dir = URL(fileURLWithPath: path, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        continueAfterFailure = false
        app = XCUIApplication()
    }

    override func tearDown() async throws {
        XCUIDevice.shared.orientation = .portrait
        app?.terminate()
        app = nil
        try await super.tearDown()
    }

    private func launch(scan: String? = nil) {
        XCUIDevice.shared.orientation = .portrait
        app.launchArguments = ["-uiTestFakeClient"] + (scan.map { ["-uiTestScanResult", $0] } ?? [])
        app.launch()
    }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "missing \(element)", file: file, line: line)
        element.tap()
    }

    /// `<name>-portrait.png` and `<name>-landscape.png` of the current screen.
    private func shoot(_ name: String) throws {
        let model = UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
        for (o, label) in [(UIDeviceOrientation.portrait, "portrait"), (.landscapeLeft, "landscape")] {
            XCUIDevice.shared.orientation = o
            Thread.sleep(forTimeInterval: 1.5) // rotation animation
            let png = XCUIScreen.main.screenshot().pngRepresentation
            try png.write(to: dir.appendingPathComponent("\(model)-\(name)-\(label).png"))
        }
        XCUIDevice.shared.orientation = .portrait
        Thread.sleep(forTimeInterval: 1)
    }

    private func openKeys() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["project-demo"])
        tap(app.buttons["env-default"])
    }

    func testScreens() throws {
        launch()
        XCTAssertTrue(app.buttons["repo-vanlid_nvolt-test-vault"].waitForExistence(timeout: timeout))
        try shoot("01-repos")
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        XCTAssertTrue(app.buttons["project-demo"].waitForExistence(timeout: timeout))
        try shoot("02-repo")
        tap(app.buttons["project-demo"])
        tap(app.buttons["env-default"])
        XCTAssertTrue(app.buttons["key-API_KEY"].waitForExistence(timeout: timeout))
        try shoot("03-keys")
        tap(app.buttons["key-API_KEY"])
        tap(app.buttons["revealButton"])
        XCTAssertTrue(app.staticTexts["secretValue"].waitForExistence(timeout: timeout))
        try shoot("04-secret-revealed")
        app.navigationBars.buttons.element(boundBy: 0).tap()
        tap(app.buttons["grantLink"])
        XCTAssertTrue(app.buttons["machine-acme-laptop-Lp0p+x1"].waitForExistence(timeout: timeout))
        try shoot("05-grant")
        app.swipeUp()
        try shoot("06-grant-scrolled")
    }

    func testJoinSettingsLicense() throws {
        launch()
        tap(app.buttons["repo-vanlid_new-vault"])
        tap(app.buttons["joinButton"])
        XCTAssertTrue(app.textFields["machineNameField"].waitForExistence(timeout: timeout))
        try shoot("07-join")
        tap(app.textFields["machineNameField"])
        try shoot("08-join-keyboard")
        tap(app.buttons["confirmJoinButton"])
        XCTAssertTrue(app.staticTexts["joinMachineID"].waitForExistence(timeout: timeout))
        try shoot("09-joined")
        app.terminate()
        launch()
        tap(app.buttons["settingsButton"])
        XCTAssertTrue(app.secureTextFields["tokenField"].waitForExistence(timeout: timeout))
        try shoot("10-settings")
        let made = app.staticTexts["aboutAttribution"]
        for _ in 0..<3 where !made.isHittable { app.swipeUp() }
        try shoot("11-settings-about")
        tap(app.buttons["licenseLink"])
        XCTAssertTrue(app.staticTexts["licenseText"].waitForExistence(timeout: timeout))
        try shoot("12-license")
    }

    func testQRSheet() throws {
        launch(scan: "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault&token=ghp_uiTestToken123")
        tap(app.buttons["scanQRButton"])
        XCTAssertTrue(app.buttons["fakeScanDeliver"].waitForExistence(timeout: timeout))
        try shoot("13-scan-sheet")
        tap(app.buttons["fakeScanDeliver"])
        XCTAssertTrue(app.staticTexts["linkRepo"].waitForExistence(timeout: timeout))
        try shoot("14-link-confirm")
    }
}

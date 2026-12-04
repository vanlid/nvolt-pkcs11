import XCTest

/// Drives the real SwiftUI screens against the in-app fake client
/// (launch argument `-uiTestFakeClient`, ruling R5): no Secure Enclave, no
/// network. Fake data: see Nvolt/Client/FakeVaultClient.swift.
@MainActor
final class NvoltUITests: XCTestCase {
    private let timeout: TimeInterval = 10
    private var app: XCUIApplication!

    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments = ["-uiTestFakeClient"]
        app.launch()
    }

    override func tearDown() async throws {
        app.terminate()
        app = nil
        try await super.tearDown()
    }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "missing \(element)", file: file, line: line)
        element.tap()
    }

    /// Repos -> repo -> project -> environment -> keys of the fake test vault.
    private func openKeys() {
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["project-demo"])
        tap(app.buttons["env-default"])
    }

    func testNavigatesRepoToKeys() {
        openKeys()
        XCTAssertTrue(app.buttons["key-API_KEY"].waitForExistence(timeout: timeout))
        XCTAssertTrue(app.buttons["key-DB_URL"].exists)
        // Names only: no value is on screen in the key list.
        XCTAssertFalse(app.staticTexts["s3cret-value-123"].exists)
    }

    func testRevealRequiresUnlock() {
        openKeys()
        tap(app.buttons["key-API_KEY"])
        let state = app.staticTexts["lockState"]
        XCTAssertTrue(state.waitForExistence(timeout: timeout))
        XCTAssertEqual(state.label, "Locked")
        XCTAssertFalse(app.staticTexts["secretValue"].exists)
        XCTAssertFalse(app.staticTexts["s3cret-value-123"].exists)

        tap(app.buttons["revealButton"])
        let value = app.staticTexts["secretValue"]
        XCTAssertTrue(value.waitForExistence(timeout: timeout))
        XCTAssertEqual(value.label, "s3cret-value-123")
        XCTAssertEqual(state.label, "Unlocked")

        // Background: master keys are dropped and the value is cleared.
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(state.waitForExistence(timeout: timeout))
        let locked = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", "Locked"), object: state)
        XCTAssertEqual(XCTWaiter().wait(for: [locked], timeout: timeout), .completed, "still \(state.label)")
        XCTAssertFalse(app.staticTexts["secretValue"].exists)
    }

    func testJoinShowsMachineId() {
        tap(app.buttons["repo-vanlid_new-vault"])
        tap(app.buttons["joinButton"])
        tap(app.buttons["confirmJoinButton"])
        let id = app.staticTexts["joinMachineID"]
        XCTAssertTrue(id.waitForExistence(timeout: timeout))
        XCTAssertTrue(id.label.hasPrefix("wvanl-iphone-"), "machine ID was \(id.label)")
        let hint = app.staticTexts["grantHint"]
        XCTAssertTrue(hint.exists)
        XCTAssertTrue(hint.label.contains("grant \(id.label)"), "hint was \(hint.label)")
    }

    func testTokenErrorPointsToSettings() {
        tap(app.buttons["repo-vanlid_broken-token"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.contains("GitHub token"), "message was \(message.label)")
        tap(app.buttons["openSettingsButton"])
        XCTAssertTrue(app.secureTextFields["tokenField"].waitForExistence(timeout: timeout))
    }
}

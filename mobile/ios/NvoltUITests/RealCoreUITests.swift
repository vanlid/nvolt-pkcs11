import XCTest

/// `fixture.json` of internal/tools/iosfixture (only what this test reads).
private struct Fixture: Decodable {
    let project: String
    let environment: String
    let key: String
    let expected: String
}

/// The screens on the REAL Go core (gomobile NvoltCore), not the fake
/// client (rc2 item 27 G): the app clones the iosfixture vault (local
/// file:// git repo, no network) and unlocks as the fixture's machine with a
/// software P-256 key and the "fake" sealer (launch argument
/// `-uiTestFixtureVault <dir>`, Debug builds only). Decryption, wrap
/// unwrapping and Lock are Go's. Secure Enclave / Face ID are not involved:
/// they stay in the device test.
@MainActor
final class RealCoreUITests: XCTestCase {
    private let timeout: TimeInterval = 20
    private var app: XCUIApplication!
    private var fixture: Fixture!

    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
        // scripts/ios-build.sh test sets TEST_RUNNER_NVOLT_FIXTURE.
        guard let dir = ProcessInfo.processInfo.environment["NVOLT_FIXTURE"], !dir.isEmpty else {
            // Fail, not skip: a silently skipped real-core test proves nothing.
            XCTFail("NVOLT_FIXTURE is not set: run with scripts/ios-build.sh test (internal/tools/iosfixture)")
            return
        }
        let data = try Data(contentsOf: URL(fileURLWithPath: dir).appendingPathComponent("fixture.json"))
        fixture = try JSONDecoder().decode(Fixture.self, from: data)
        app = XCUIApplication()
        app.launchArguments = ["-uiTestFixtureVault", dir]
        app.launch()
    }

    override func tearDown() async throws {
        app?.terminate()
        app = nil
        try await super.tearDown()
    }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "missing \(element)", file: file, line: line)
        element.tap()
    }

    private func waitLabel(_ element: XCUIElement, _ label: String, file: StaticString = #filePath, line: UInt = #line) {
        let p = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", label), object: element)
        XCTAssertEqual(XCTWaiter().wait(for: [p], timeout: timeout), .completed,
                       "label was \(element.label)", file: file, line: line)
    }

    /// List -> reveal (Go Unlock + Reveal) -> background locks (Go Lock) ->
    /// reveal again unlocks again.
    func testRevealOnRealCoreAndLockOnBackground() {
        // iosfixture's bare repo is <out>/owner/vault.git: repo ID owner_vault.
        tap(app.buttons["repo-owner_vault"])
        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["env-\(fixture.environment)"])
        let key = app.buttons["key-\(fixture.key)"]
        XCTAssertTrue(key.waitForExistence(timeout: timeout))
        XCTAssertFalse(app.staticTexts[fixture.expected].exists, "names only in the key list")
        key.tap()

        let state = app.staticTexts["lockState"]
        XCTAssertTrue(state.waitForExistence(timeout: timeout))
        XCTAssertEqual(state.label, "Locked")
        tap(app.buttons["revealButton"])
        let value = app.staticTexts["secretValue"]
        XCTAssertTrue(value.waitForExistence(timeout: timeout), "reveal failed: \(app.staticTexts["messageText"].label)")
        XCTAssertEqual(value.label, fixture.expected, "decrypted by the Go core")
        waitLabel(state, "Unlocked")

        // Background -> foreground: the Go client's keys are zeroed.
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(state.waitForExistence(timeout: timeout))
        waitLabel(state, "Locked")
        XCTAssertFalse(app.staticTexts["secretValue"].exists)

        // Reveal unlocks again (Go Unlock from the stored sealed blob).
        tap(app.buttons["revealButton"])
        XCTAssertTrue(value.waitForExistence(timeout: timeout))
        XCTAssertEqual(value.label, fixture.expected)
    }

    /// The Lock button zeroes the key in Go: the next reveal has to unlock.
    func testLockButtonOnRealCore() {
        tap(app.buttons["repo-owner_vault"])
        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["env-\(fixture.environment)"])
        let state = app.staticTexts["lockState"]
        tap(app.buttons["unlockButton"])
        waitLabel(state, "Unlocked")
        tap(app.buttons["lockButton"])
        waitLabel(state, "Locked")
    }
}

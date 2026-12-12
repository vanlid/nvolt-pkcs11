import UIKit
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
    }

    /// Launches on the fake client; `scan` is what the fake QR scanner
    /// delivers (launch argument `-uiTestScanResult`).
    private func launch(scan: String? = nil, extra: [String] = []) {
        app.launchArguments = ["-uiTestFakeClient"] + (scan.map { ["-uiTestScanResult", $0] } ?? []) + extra
        app.launch()
    }

    override func tearDown() async throws {
        app.terminate()
        app = nil
        try await super.tearDown()
    }

    /// The device word Go derives from UIDevice.model: "ipad" on a native
    /// iPad simulator (rc2 item 23 B), "iphone" on an iPhone.
    private var deviceWord: String { UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone" }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "missing \(element)", file: file, line: line)
        element.tap()
    }

    /// Scrolls the list up until `element` is on screen (List rows below the
    /// fold are not created yet; the Grant list is longer than a phone screen).
    private func scrollTo(_ element: XCUIElement) {
        for _ in 0..<4 where !(element.exists && element.isHittable) { app.swipeUp() }
    }

    /// Repos -> repo -> project -> environment -> keys of the fake test vault.
    private func openKeys() {
        launch()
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

    /// A visible, labelled "Add secret" button in the list (the toolbar "+"
    /// was missed on the iPad); it opens the same add screen as the "+".
    func testAddSecretButtonInList() {
        openKeys()
        let inList = app.buttons["addSecretListButton"]
        XCTAssertTrue(inList.waitForExistence(timeout: timeout))
        XCTAssertEqual(inList.label, "Add secret")
        inList.tap()
        XCTAssertTrue(app.textFields["newKeyField"].waitForExistence(timeout: timeout))
        app.navigationBars.buttons.element(boundBy: 0).tap()
        // The toolbar "+" opens the same screen.
        tap(app.buttons["addSecretButton"])
        XCTAssertTrue(app.textFields["newKeyField"].waitForExistence(timeout: timeout))
    }

    /// Sync says what happened (Go's SyncMessage), never a bare "Up to date".
    func testSyncShowsSummary() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.hasPrefix("Updated: 2 new change(s)"), "message was \(message.label)")
        tap(app.buttons["syncButton"])
        let upToDate = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", "Already up to date"),
                                                 object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [upToDate], timeout: timeout), .completed, "message was \(message.label)")
    }

    /// rc2 UX: Sync in the toolbar of the screens below the repo screen,
    /// Push there only once a local change waits.
    func testToolbarSyncAndPushBelowRepo() {
        openKeys()
        let sync = app.buttons["headerSyncButton"]
        XCTAssertTrue(sync.waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["headerPushButton"].exists, "nothing to push yet")
        sync.tap()
        let message = app.staticTexts["messageText"]
        let upToDate = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", "Already up to date"),
                                                 object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [upToDate], timeout: timeout), .completed, "message was \(message.label)")
        tap(app.buttons["addSecretListButton"])
        XCTAssertTrue(app.buttons["headerSyncButton"].waitForExistence(timeout: timeout))
        let key = app.textFields["newKeyField"]
        tap(key)
        key.typeText("TOOLBAR_KEY")
        // A vertical-axis TextField: a text view, not a text field.
        let value = app.descendants(matching: .any).matching(identifier: "valueField").firstMatch
        tap(value)
        value.typeText("v")
        tap(app.buttons["saveButton"])
        let push = app.buttons["headerPushButton"]
        XCTAssertTrue(push.waitForExistence(timeout: timeout))
        push.tap()
        let pushed = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", "Pushed"), object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [pushed], timeout: timeout), .completed, "message was \(message.label)")
        XCTAssertFalse(app.buttons["headerPushButton"].exists)
    }

    /// Grant lists machines without access first (selectable), refused ones
    /// with their reason, granted ones greyed with their scheme and, for v1,
    /// an explicit re-wrap.
    func testGrantScreenShowsAccess() {
        openKeys()
        tap(app.buttons["grantLink"])
        let laptop = app.buttons["machine-acme-laptop-Lp0p+x1"]
        XCTAssertTrue(laptop.waitForExistence(timeout: timeout))
        XCTAssertTrue(laptop.isEnabled)
        XCTAssertTrue(app.staticTexts["reason-acme-pc-NoPQ123"].label.contains("pqvolt machine upgrade"))
        XCTAssertFalse(app.buttons["machine-acme-pc-NoPQ123"].exists, "refused machines are not selectable")
        XCTAssertEqual(app.staticTexts["access-acme-mac-AbC12_x"].label, "has access (v1, rsa-oaep-sha256)")
        // The classical scheme per machine: in the access label, or (no access) in the machine caption.
        XCTAssertEqual(app.staticTexts["access-acme-srv-X25k9q1"].label, "has access (classical-v1, x25519)")
        XCTAssertFalse(app.buttons["rewrap-acme-srv-X25k9q1"].exists, "no ML-KEM: no re-wrap")
        XCTAssertTrue(app.staticTexts["machineInfo-acme-pc-NoPQ123"].label.hasSuffix("· rsa-oaep-sha256"),
                      app.staticTexts["machineInfo-acme-pc-NoPQ123"].label)
        XCTAssertFalse(app.buttons["machine-acme-mac-AbC12_x"].exists, "granted machines are not selectable")
        XCTAssertFalse(app.buttons["grantButton"].exists, "a tap on the machine grants it, no extra button")

        // The machine code is on every row; a tap opens the approval, it does not grant yet.
        XCTAssertEqual(app.staticTexts["machineCode-acme-laptop-Lp0p+x1"].label, "code PX2W-YMBW-CDFX-KMH8-YBF0")
        laptop.tap()
        XCTAssertEqual(app.staticTexts["approveCode"].waitForExistence(timeout: timeout) ? app.staticTexts["approveCode"].label : "",
                       "PX2W-YMBW-CDFX-KMH8-YBF0")
        tap(app.buttons["approveByEyeButton"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.hasPrefix("Granted acme-laptop-Lp0p+x1"), "message was \(message.label)")
        let laptopAccess = app.staticTexts["access-acme-laptop-Lp0p+x1"]
        XCTAssertTrue(laptopAccess.waitForExistence(timeout: timeout))
        XCTAssertEqual(laptopAccess.label, "has access (hybrid v2, p256-ecdh)")

        tap(app.buttons["rewrap-acme-mac-AbC12_x"])
        let rewrapped = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label BEGINSWITH %@",
                                                                        "Re-wrapped acme-mac-AbC12_x as v2"), object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [rewrapped], timeout: timeout), .completed, "message was \(message.label)")
        let macAccess = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", "has access (hybrid v2, rsa-oaep-sha256)"),
                                                  object: app.staticTexts["access-acme-mac-AbC12_x"])
        XCTAssertEqual(XCTWaiter().wait(for: [macAccess], timeout: timeout), .completed)
        XCTAssertFalse(app.buttons["rewrap-acme-mac-AbC12_x"].exists)
    }

    /// Holders are multi-selectable; "Revoke selected" opens the confirm
    /// sheet (rotation switch on by default), then revokes with rotation and pushes.
    func testRevokeWithRotation() {
        openKeys()
        tap(app.buttons["grantLink"])
        scrollTo(app.buttons["revokeButton"]) // machine codes make the rows taller
        XCTAssertFalse(app.buttons["revokeButton"].isEnabled, "nothing selected yet")
        XCTAssertFalse(app.buttons["Revoke without rotating"].exists, "one button; the sheet's switch chooses")
        let select = app.buttons["select-acme-mac-AbC12_x"]
        tap(select)
        let selected = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", "selected"), object: select)
        XCTAssertEqual(XCTWaiter().wait(for: [selected], timeout: timeout), .completed)
        scrollTo(app.buttons["revokeButton"])
        tap(app.buttons["revokeButton"])
        XCTAssertTrue(app.navigationBars["Revoke access?"].waitForExistence(timeout: timeout))
        XCTAssertEqual(app.switches["rotateToggle"].value as? String, "1", "rotation is the default")
        XCTAssertTrue(app.staticTexts["revokeExplanation"].label.contains("rotated"))
        tap(app.buttons["revokeConfirmButton"])
        let message = app.staticTexts["messageText"]
        let done = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label BEGINSWITH %@",
                                                                   "Revoked acme-mac-AbC12_x"), object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [done], timeout: timeout), .completed)
        XCTAssertFalse(app.staticTexts["access-acme-mac-AbC12_x"].exists)
        XCTAssertFalse(app.staticTexts["rotationPending"].exists)
    }

    /// Without rotation: the plain warning, then a "Rotation pending" banner
    /// on the access screen and the key list.
    func testRevokeWithoutRotationShowsPending() {
        openKeys()
        tap(app.buttons["grantLink"])
        tap(app.buttons["select-acme-mac-AbC12_x"])
        scrollTo(app.buttons["revokeButton"])
        tap(app.buttons["revokeButton"])
        let toggle = app.switches["rotateToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        // Tap the switch itself (right edge), not the label.
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        let off = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", "0"), object: toggle)
        XCTAssertEqual(XCTWaiter().wait(for: [off], timeout: timeout), .completed)
        let warning = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label CONTAINS %@",
                                                                      "still know the old key until you rotate"),
                                                object: app.staticTexts["revokeExplanation"])
        XCTAssertEqual(XCTWaiter().wait(for: [warning], timeout: timeout), .completed)
        tap(app.buttons["revokeConfirmButton"])
        // The banner is the list's first section: scroll back to the top.
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        app.swipeDown()
        app.swipeDown()
        let banner = app.staticTexts["rotationPending"]
        XCTAssertTrue(banner.waitForExistence(timeout: timeout))
        XCTAssertEqual(banner.label, "Rotation pending: acme-mac-AbC12_x")
        app.navigationBars.buttons.element(boundBy: 0).tap()
        XCTAssertTrue(app.staticTexts["rotationPending"].waitForExistence(timeout: timeout))
    }

    func testAboutAndLicense() {
        launch()
        XCTAssertTrue(app.navigationBars["pqvolt"].waitForExistence(timeout: timeout))
        tap(app.buttons["settingsButton"])
        let made = app.staticTexts["aboutAttribution"]
        for _ in 0..<3 where !made.exists { app.swipeUp() }
        XCTAssertTrue(made.waitForExistence(timeout: timeout))
        XCTAssertEqual(made.label,
                       "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.")
        XCTAssertTrue(app.buttons["aboutRepoLink"].exists || app.links["aboutRepoLink"].exists)
        // Settings grew an "Other git hosts" section (25.3): License can be below the fold.
        let license = app.buttons["licenseLink"]
        for _ in 0..<3 where !(license.exists && license.isHittable) { app.swipeUp() }
        tap(license)
        let text = app.staticTexts["licenseText"]
        XCTAssertTrue(text.waitForExistence(timeout: timeout))
        XCTAssertTrue(text.label.contains("Portions Copyright (c) 2025-2026 vanlid"))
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

    /// Copy puts the value on the pasteboard with an expiry; it is gone after
    /// the timeout (shortened to 3 s by `-uiTestClipboardSeconds`; 60 s in
    /// the app). rc2 item 27 G.
    func testCopyExpiresFromClipboard() {
        UIPasteboard.general.items = [] // the runner may write; only reading prompts
        launch(extra: ["-uiTestClipboardSeconds", "3"])
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["project-demo"])
        tap(app.buttons["env-default"])
        tap(app.buttons["key-API_KEY"])
        tap(app.buttons["revealButton"])
        XCTAssertTrue(app.staticTexts["secretValue"].waitForExistence(timeout: timeout))
        tap(app.buttons["copyButton"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertEqual(message.label, "Copied. The clipboard clears in 3 s.")
        // hasStrings is a detection API: no paste prompt for the runner.
        XCTAssertTrue(UIPasteboard.general.hasStrings, "the copied value is on the pasteboard")
        let gone = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in !UIPasteboard.general.hasStrings },
                                             object: nil)
        XCTAssertEqual(XCTWaiter().wait(for: [gone], timeout: 15), .completed, "the pasteboard item did not expire")
    }

    func testJoinShowsMachineId() {
        launch()
        tap(app.buttons["repo-vanlid_new-vault"])
        tap(app.buttons["joinButton"])
        // Prefilled from the repo's shared prefix ("acme-") + the device word
        // ("iphone"; "ipad" on the iPad, where the app runs natively).
        let field = app.textFields["machineNameField"]
        XCTAssertTrue(field.waitForExistence(timeout: timeout))
        let prefilled = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", "acme-\(deviceWord)"),
                                                  object: field)
        XCTAssertEqual(XCTWaiter().wait(for: [prefilled], timeout: timeout), .completed,
                       "name was \(String(describing: field.value))")
        tap(app.buttons["confirmJoinButton"])
        let id = app.staticTexts["joinMachineID"]
        XCTAssertTrue(id.waitForExistence(timeout: timeout))
        XCTAssertTrue(id.label.hasPrefix("acme-\(deviceWord)-"), "machine ID was \(id.label)")
        XCTAssertEqual(id.label.count, "acme-\(deviceWord)-".count + 7, "machine ID was \(id.label)")
        let hint = app.staticTexts["grantHint"]
        XCTAssertTrue(hint.exists)
        XCTAssertTrue(hint.label.contains("grant \(id.label)"), "hint was \(hint.label)")
    }

    func testJoinNameIsEditableAndValidated() {
        launch()
        tap(app.buttons["repo-vanlid_new-vault"])
        tap(app.buttons["joinButton"])
        let field = app.textFields["machineNameField"]
        tap(field)
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 20) + "my/phone")
        XCTAssertTrue(app.staticTexts["machineNameError"].waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["confirmJoinButton"].isEnabled)
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 6) + "-phone")
        let gone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"),
                                             object: app.staticTexts["machineNameError"])
        XCTAssertEqual(XCTWaiter().wait(for: [gone], timeout: timeout), .completed)
        tap(app.buttons["confirmJoinButton"])
        let id = app.staticTexts["joinMachineID"]
        XCTAssertTrue(id.waitForExistence(timeout: timeout))
        XCTAssertTrue(id.label.hasPrefix("my-phone-"), "machine ID was \(id.label)")
    }

    func testScanQRConfirmAddsRepo() {
        launch(scan: "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault&token=ghp_uiTestToken123")
        tap(app.buttons["scanQRButton"])
        tap(app.buttons["fakeScanDeliver"])
        let repo = app.staticTexts["linkRepo"]
        XCTAssertTrue(repo.waitForExistence(timeout: timeout))
        XCTAssertEqual(repo.label, "https://github.com/vanlid/qr-vault")
        XCTAssertTrue(app.staticTexts["linkTokenNotice"].exists)
        XCTAssertFalse(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "ghp_uiTestToken123"))
            .firstMatch.exists, "the token must never be shown")
        // Nothing is added before confirming.
        XCTAssertFalse(app.buttons["repo-vanlid_qr-vault"].exists)
        tap(app.buttons["confirmLinkButton"])
        XCTAssertTrue(app.buttons["repo-vanlid_qr-vault"].waitForExistence(timeout: timeout))
        tap(app.buttons["settingsButton"])
        XCTAssertTrue(app.staticTexts["tokenStatus"].waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts["tokenStatus"].label.hasPrefix("A token is stored"))
    }

    func testScanBadQRFromSettingsChangesNothing() {
        launch(scan: "https://example.com/not-nvolt")
        tap(app.buttons["settingsButton"])
        tap(app.buttons["scanQRSettingsButton"])
        tap(app.buttons["fakeScanDeliver"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.contains("not a pqvolt QR code"), "message was \(message.label)")
        XCTAssertFalse(app.staticTexts["linkRepo"].exists)
        XCTAssertTrue(app.staticTexts["tokenStatus"].label.hasPrefix("No token stored"))
    }

    func testTokenErrorPointsToSettings() {
        launch()
        tap(app.buttons["repo-vanlid_broken-token"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.contains("GitHub token"), "message was \(message.label)")
        tap(app.buttons["openSettingsButton"])
        XCTAssertTrue(app.secureTextFields["tokenField"].waitForExistence(timeout: timeout))
    }

    // MARK: - 25.3 Edit and Show QR

    /// The "New value" text view (vertical-axis TextField).
    private var valueField: XCUIElement {
        app.descendants(matching: .any).matching(identifier: "valueField").firstMatch
    }

    /// Waits until the New value draft no longer holds the secret.
    private func waitDraftCleared(_ why: String, file: StaticString = #filePath, line: UInt = #line) {
        let cleared = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            (self.valueField.value as? String) != "s3cret-value-123"
        }, object: nil)
        XCTAssertEqual(XCTWaiter().wait(for: [cleared], timeout: timeout), .completed,
                       "\(why): draft still \(String(describing: valueField.value))", file: file, line: line)
    }

    private func openSecretAndEdit() {
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["project-demo"])
        tap(app.buttons["env-default"])
        tap(app.buttons["key-API_KEY"])
        XCTAssertTrue(app.buttons["revealButton"].waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["editButton"].exists, "Edit is shown only while the value is revealed")
        tap(app.buttons["revealButton"])
        tap(app.buttons["editButton"])
        XCTAssertEqual(valueField.value as? String, "s3cret-value-123", "Edit fills New value")
    }

    /// Edit copies the revealed value into New value; Hide drops that draft
    /// (and Edit is gone with the value), Lock drops it too.
    func testEditFillsNewValueAndHideClearsIt() {
        launch()
        openSecretAndEdit()
        tap(app.buttons["hideButton"])
        waitDraftCleared("Hide")
        XCTAssertFalse(app.buttons["editButton"].exists)

        tap(app.buttons["revealButton"])
        tap(app.buttons["editButton"])
        XCTAssertEqual(valueField.value as? String, "s3cret-value-123")
        tap(app.buttons["lockButton"])
        waitDraftCleared("Lock")
        XCTAssertFalse(app.staticTexts["secretValue"].exists)
    }

    /// The 30 s auto-hide (3 s here) drops the Edit draft; background does too.
    func testEditDraftClearedOnAutoHideAndBackground() {
        launch(extra: ["-uiTestRevealSeconds", "3"])
        openSecretAndEdit()
        waitDraftCleared("auto-hide")
        XCTAssertFalse(app.staticTexts["secretValue"].exists)

        tap(app.buttons["revealButton"])
        tap(app.buttons["editButton"])
        XCUIDevice.shared.press(.home)
        app.activate()
        waitDraftCleared("background")
    }

    /// Show QR: repo only by default; the token toggle shows the warning and
    /// is off again when the screen is opened again.
    func testShowQRTokenToggleDefaultsOff() {
        launch(extra: ["-uiTestGitHubToken", "github_pat_UITEST123"])
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["showQRButton"])
        let code = app.descendants(matching: .any).matching(identifier: "repoQRCode").firstMatch
        XCTAssertTrue(code.waitForExistence(timeout: timeout))
        XCTAssertEqual(code.value as? String, "repo only")
        let toggle = app.switches["includeTokenToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        XCTAssertEqual(toggle.value as? String, "0", "off when the screen opens")
        XCTAssertFalse(app.staticTexts["tokenWarning"].exists)

        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        let on = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", "1"), object: toggle)
        XCTAssertEqual(XCTWaiter().wait(for: [on], timeout: timeout), .completed)
        XCTAssertTrue(app.staticTexts["tokenWarning"].waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts["tokenWarning"].label.contains("photographs"))
        XCTAssertEqual(code.value as? String, "repo and token")
        // The token is never on screen as text.
        XCTAssertFalse(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "UITEST123")).firstMatch.exists)

        app.navigationBars.buttons.element(boundBy: 0).tap()
        tap(app.buttons["showQRButton"])
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        XCTAssertEqual(toggle.value as? String, "0", "off again when the screen opens again")
        XCTAssertEqual(code.value as? String, "repo only")
    }

    /// Review 25.4 D-L6: where iOS gives no screenshot-hidden layer, the token
    /// QR is not drawn and a visible warning says why; repo-only still draws.
    func testShowQRTokenRefusedWithoutScreenshotHiding() {
        launch(extra: ["-uiTestGitHubToken", "github_pat_UITEST123", "-uiTestNoScreenshotHiding", "YES"])
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["showQRButton"])
        let code = app.descendants(matching: .any).matching(identifier: "repoQRCode").firstMatch
        XCTAssertTrue(code.waitForExistence(timeout: timeout))
        XCTAssertEqual(code.value as? String, "repo only")
        let toggle = app.switches["includeTokenToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        let refused = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", "not shown"), object: code)
        XCTAssertEqual(XCTWaiter().wait(for: [refused], timeout: timeout), .completed, "value was \(String(describing: code.value))")
        XCTAssertTrue(code.label.contains("does not let pqvolt keep the code out of screenshots"), code.label)
    }

    /// Review 25.4 D-L3: with a sheet open, leaving and coming back to the
    /// app drops the cover window again: the sheet is usable.
    func testSheetUsableAfterBackground() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["machinesButton"])
        tap(app.buttons["remove-acme-mac-AbC12_x"])
        XCTAssertTrue(app.navigationBars["Remove machine?"].waitForExistence(timeout: timeout))
        XCUIDevice.shared.press(.home)
        XCTAssertTrue(app.wait(for: .runningBackground, timeout: timeout))
        app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: timeout))
        XCTAssertFalse(app.otherElements["privacyCover"].waitForExistence(timeout: 2), "cover gone when active")
        let toggle = app.switches["removeRotateToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        XCTAssertTrue(toggle.isHittable, "the sheet is not covered")
    }

    /// Cancelling the Face ID confirmation leaves the code repo-only.
    func testShowQRTokenNeedsFaceID() {
        launch(extra: ["-uiTestGitHubToken", "github_pat_UITEST123", "-uiTestConfirmCancels", "YES"])
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["showQRButton"])
        let toggle = app.switches["includeTokenToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.contains("Face ID cancelled"), "message was \(message.label)")
        XCTAssertEqual(toggle.value as? String, "0")
        XCTAssertFalse(app.staticTexts["tokenWarning"].exists)
        let code = app.descendants(matching: .any).matching(identifier: "repoQRCode").firstMatch
        XCTAssertEqual(code.value as? String, "repo only")
    }

    /// Without a stored GitHub token the toggle stays off and says why.
    func testShowQRWithoutTokenStaysRepoOnly() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["showQRButton"])
        let toggle = app.switches["includeTokenToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.contains("No GitHub token"), "message was \(message.label)")
        XCTAssertEqual(toggle.value as? String, "0")
    }

    // MARK: - 25.3 machine QR for approving

    private static let laptopQR = "nvolt://machine?id=acme-laptop-Lp0p%2Bx1&fp=PX2W-YMBW-CDFX-KMH8-YBF0"

    private func openGrant(scan: String) {
        launch(scan: scan)
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["project-demo"])
        tap(app.buttons["env-default"])
        tap(app.buttons["grantLink"])
    }

    /// Approve by scan (the fake scanner delivers the laptop's machine QR):
    /// the codes match, Grant is offered and grants.
    func testApproveByScanMatchGrants() {
        openGrant(scan: Self.laptopQR)
        tap(app.buttons["approveByScanButton"])
        tap(app.buttons["fakeMachineScanDeliver"])
        XCTAssertTrue(app.descendants(matching: .any).matching(identifier: "approveMatch").firstMatch.waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["approveByEyeButton"].exists)
        tap(app.buttons["approveGrantButton"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        XCTAssertTrue(message.label.hasPrefix("Granted acme-laptop-Lp0p+x1"), "message was \(message.label)")
    }

    /// A QR with another code than the record: no Grant, only Close; nothing granted.
    func testApproveByScanMismatchRefuses() {
        openGrant(scan: "nvolt://machine?id=acme-laptop-Lp0p%2Bx1&fp=7151-T4PN-RHHE-HTWG-N2VY")
        tap(app.buttons["machine-acme-laptop-Lp0p+x1"])
        tap(app.buttons["approveScanButton"])
        tap(app.buttons["fakeMachineScanDeliver"])
        XCTAssertTrue(app.descendants(matching: .any).matching(identifier: "approveMismatch").firstMatch
            .waitForExistence(timeout: timeout))
        let why = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "The codes differ")).firstMatch
        XCTAssertTrue(why.waitForExistence(timeout: timeout), "mismatch reason shown")
        XCTAssertFalse(app.buttons["approveGrantButton"].exists)
        XCTAssertFalse(app.buttons["approveByEyeButton"].exists)
        tap(app.buttons["approveCloseButton"])
        XCTAssertTrue(app.buttons["machine-acme-laptop-Lp0p+x1"].waitForExistence(timeout: timeout), "still not granted")
    }

    /// This device's code: QR and code from its own keys (fake: one "Face ID").
    func testMachineQRShowsOwnCode() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["machineQRButton"])
        let code = app.staticTexts["ownMachineCode"]
        XCTAssertTrue(code.waitForExistence(timeout: timeout))
        XCTAssertEqual(code.label, "S3TT-JA99-0ZVC-ZBZF-X15A")
        XCTAssertTrue(app.descendants(matching: .any)["machineQRCode"].exists)
        XCTAssertFalse(app.descendants(matching: .any)["ownMachineWarning"].exists)
        // A10: this device's protection tags (fake: Secure Enclave + Keychain sealer)
        XCTAssertEqual(app.staticTexts["ownProtectionTags"].label, "Protection: [hw, pq:keychain]")
    }

    /// V15: Remove repo asks first, then the repo is gone from the list.
    func testRemoveRepo() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        let remove = app.buttons["removeRepoButton"]
        XCTAssertTrue(app.staticTexts["joinedAs"].waitForExistence(timeout: timeout))
        app.swipeUp() // the last row: off the home-indicator edge
        scrollTo(remove)
        let enabled = XCTNSPredicateExpectation(predicate: NSPredicate(format: "enabled == true"), object: remove)
        XCTAssertEqual(XCTWaiter().wait(for: [enabled], timeout: timeout), .completed, "Remove repo stays disabled")
        tap(remove)
        tap(app.buttons["removeRepoConfirmButton"].firstMatch)
        XCTAssertTrue(app.buttons["repo-vanlid_new-vault"].waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["repo-vanlid_nvolt-test-vault"].exists)
    }

    // MARK: 25.3 app gaps (new project / environment, rotate, remove machine, .env)

    private func waitForMessage(beginning prefix: String, file: StaticString = #filePath, line: UInt = #line) {
        let message = app.staticTexts["messageText"]
        let done = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label BEGINSWITH %@", prefix), object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [done], timeout: timeout), .completed,
                       "message: \(message.exists ? message.label : "none")", file: file, line: line)
    }

    /// New environment: name checked live by Go's rule, created (one Face ID
    /// in the app, none on the fake), pushed, and its key list opens unlocked.
    func testNewEnvironmentCreatesAndOpensKeys() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["project-demo"])
        tap(app.buttons["newEnvButton"])
        let field = app.textFields["newEnvField"]
        XCTAssertTrue(field.waitForExistence(timeout: timeout))
        field.tap()
        field.typeText("a/b")
        XCTAssertTrue(app.staticTexts["envError"].waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["createEnvButton"].isEnabled)
        for _ in 0..<3 { field.typeText(XCUIKeyboardKey.delete.rawValue) }
        field.typeText("staging")
        tap(app.buttons["createEnvButton"])
        waitForMessage(beginning: "Created demo/staging")
        XCTAssertTrue(app.navigationBars["demo/staging"].waitForExistence(timeout: timeout))
        XCTAssertEqual(app.staticTexts["lockState"].label, "Unlocked")
    }

    /// New project: the name is shown as Go will save it.
    func testNewProjectShowsSavedName() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        tap(app.buttons["newProjectButton"])
        let field = app.textFields["newProjectField"]
        XCTAssertTrue(field.waitForExistence(timeout: timeout))
        field.tap()
        field.typeText("My App")
        let preview = app.staticTexts["projectPreview"]
        XCTAssertTrue(preview.waitForExistence(timeout: timeout))
        XCTAssertEqual(preview.label, "Saved as my-app")
        XCTAssertEqual(app.textFields["newEnvField"].value as? String, "default")
        tap(app.buttons["createEnvButton"])
        waitForMessage(beginning: "Created my-app/default")
        XCTAssertTrue(app.navigationBars["my-app/default"].waitForExistence(timeout: timeout))
    }

    /// Revoke without rotation, then "Rotate key now" on the banner clears it.
    func testRotateNowResolvesPending() {
        openKeys()
        tap(app.buttons["grantLink"])
        tap(app.buttons["select-acme-mac-AbC12_x"])
        scrollTo(app.buttons["revokeButton"])
        tap(app.buttons["revokeButton"])
        let toggle = app.switches["rotateToggle"]
        XCTAssertTrue(toggle.waitForExistence(timeout: timeout))
        toggle.coordinate(withNormalizedOffset: CGVector(dx: 0.93, dy: 0.5)).tap()
        tap(app.buttons["revokeConfirmButton"])
        waitForMessage(beginning: "Revoked acme-mac-AbC12_x")
        app.navigationBars.buttons.element(boundBy: 0).tap()
        XCTAssertTrue(app.staticTexts["rotationPending"].waitForExistence(timeout: timeout))
        tap(app.buttons["rotateNowButton"])
        waitForMessage(beginning: "Rotated the key of demo/default")
        let gone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"),
                                             object: app.staticTexts["rotationPending"])
        XCTAssertEqual(XCTWaiter().wait(for: [gone], timeout: timeout), .completed)
    }

    /// Rotate key from the key list asks first.
    func testRotateKeyAsksFirst() {
        openKeys()
        let rotate = app.buttons["rotateKeyButton"]
        scrollTo(rotate)
        tap(rotate)
        tap(app.buttons["rotateConfirmButton"].firstMatch)
        waitForMessage(beginning: "Rotated the key of demo/default and pushed")
    }

    /// Machines > Remove: the sheet names what it touches, rotation on by
    /// default; the machine is gone afterwards. This device has no Remove.
    func testRemoveMachineEverywhere() {
        launch()
        tap(app.buttons["repo-vanlid_nvolt-test-vault"])
        let machines = app.buttons["machinesButton"]
        XCTAssertTrue(machines.waitForExistence(timeout: timeout))
        machines.tap()
        XCTAssertTrue(app.buttons["remove-acme-mac-AbC12_x"].waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["remove-acme-iphone-0f1e2d3c"].exists, "no Remove for this device")
        tap(app.buttons["remove-acme-mac-AbC12_x"])
        XCTAssertTrue(app.navigationBars["Remove machine?"].waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts["removeEnv-demo/default"].exists)
        XCTAssertEqual(app.switches["removeRotateToggle"].value as? String, "1", "rotation is the default")
        XCTAssertTrue(app.staticTexts["removeExplanation"].label.contains("rotated once"))
        scrollTo(app.buttons["removeConfirmButton"])
        tap(app.buttons["removeConfirmButton"])
        waitForMessage(beginning: "Removed acme-mac-AbC12_x and rotated the key of demo/default; pushed")
        let gone = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"),
                                             object: app.buttons["remove-acme-mac-AbC12_x"])
        XCTAssertEqual(XCTWaiter().wait(for: [gone], timeout: timeout), .completed)
    }

    /// Paste a .env, Check lists the names (new / replaced), Import writes them locally.
    func testImportDotEnv() {
        openKeys()
        let link = app.buttons["importDotEnvLink"]
        scrollTo(link)
        tap(link)
        let field = app.textFields["dotenvField"]
        XCTAssertTrue(field.waitForExistence(timeout: timeout))
        field.tap()
        field.typeText("# pasted\nexport NEW_ONE=x\nAPI_KEY='y'")
        tap(app.buttons["checkDotEnvButton"])
        XCTAssertTrue(app.staticTexts["dotenvNew"].waitForExistence(timeout: timeout))
        XCTAssertEqual(app.staticTexts["dotenvNew"].label, "New: NEW_ONE")
        XCTAssertEqual(app.staticTexts["dotenvReplace"].label, "Replaces: API_KEY")
        tap(app.buttons["importDotEnvButton"])
        waitForMessage(beginning: "Imported 2 secret(s) into demo/default locally")
        XCTAssertTrue(app.buttons["key-NEW_ONE"].waitForExistence(timeout: timeout))
    }

    /// Copy as .env warns first, then copies (expiring); the value is never on screen.
    func testCopyDotEnv() {
        UIPasteboard.general.items = []
        openKeys()
        let copy = app.buttons["copyDotEnvButton"]
        scrollTo(copy)
        tap(copy)
        tap(app.buttons["copyDotEnvConfirmButton"].firstMatch) // the action sheet lists it twice on some devices
        waitForMessage(beginning: "Copied 2 secret(s) of demo/default as .env")
        XCTAssertTrue(UIPasteboard.general.hasStrings)
        XCTAssertFalse(app.staticTexts["s3cret-value-123"].exists)
    }
}

import XCTest

/// S5 (signed vaults, 25.4) on the fake client: the QR's vault ID pins
/// without a sheet, a manual add shows the trust sheet, unverified keys are
/// marked, a grant of a non-member asks before it vouches, a pending machine
/// can be vouched for.
@MainActor
final class SignedUITests: XCTestCase {
    private let timeout: TimeInterval = 10
    private var app: XCUIApplication!
    private static let vaultID = "pqv1-qvna2j467lhwrkmfolqcw72p3p7d56bmjbt5g7up5b77bfv3j6da"
    private static let short = "QVNA-2J46-7LHW-RKMF-OLQC"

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

    private func launch(scan: String? = nil, signedRepo: String? = nil) {
        app.launchArguments = ["-uiTestFakeClient"] + (scan.map { ["-uiTestScanResult", $0] } ?? [])
            + (signedRepo.map { ["-uiTestSignedRepo", $0] } ?? [])
        app.launch()
    }

    private func tap(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "missing \(element)", file: file, line: line)
        element.tap()
    }

    private func scrollTo(_ element: XCUIElement) {
        for _ in 0..<5 where !(element.exists && element.isHittable) { app.swipeUp() }
    }

    private func waitLabel(_ element: XCUIElement, _ label: String, file: StaticString = #filePath, line: UInt = #line) {
        let p = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", label), object: element)
        XCTAssertEqual(XCTWaiter().wait(for: [p], timeout: timeout), .completed, "label was \(element.label)", file: file, line: line)
    }

    func testScanQRWithVaultIDAddsWithoutSheet() {
        launch(scan: "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault&vault=\(Self.vaultID)")
        tap(app.buttons["scanQRButton"])
        tap(app.buttons["fakeScanDeliver"])
        XCTAssertTrue(app.staticTexts["linkVaultID"].waitForExistence(timeout: timeout))
        tap(app.buttons["confirmLinkButton"])
        waitLabel(app.staticTexts["messageText"], "Signed vault \(Self.short) added.")
        XCTAssertFalse(app.buttons["trustVaultButton"].exists, "no sheet when the QR carried the vault ID")
        XCTAssertTrue(app.buttons["repo-vanlid_signed-vault"].exists)
    }

    func testManualAddShowsTrustSheet() {
        launch()
        let field = app.textFields["repoURLField"]
        tap(field)
        field.typeText("https://github.com/vanlid/signed-vault")
        tap(app.buttons["addRepoButton"])
        XCTAssertTrue(app.navigationBars["Signed vault"].waitForExistence(timeout: timeout))
        XCTAssertEqual(app.staticTexts["vaultShortID"].label, Self.short)
        XCTAssertEqual(app.staticTexts["vaultFullID"].label, Self.vaultID)
        let trust = app.buttons["trustVaultButton"]
        scrollTo(trust)
        XCTAssertTrue(app.staticTexts["trustHelp"].exists)
        trust.tap()
        waitLabel(app.staticTexts["messageText"], "Trusted signed vault \(Self.short).")
    }

    func testUnpinnedRepoOffersReviewVaultID() {
        launch(signedRepo: "unpinned")
        tap(app.buttons["repo-vanlid_signed-vault"])
        let review = app.buttons["reviewVaultIDButton"]
        XCTAssertTrue(review.waitForExistence(timeout: timeout))
        XCTAssertFalse(app.buttons["discardLocalButton"].exists)
        review.tap()
        let cancel = app.buttons["cancelTrustButton"]
        scrollTo(cancel)
        cancel.tap()
        XCTAssertTrue(review.waitForExistence(timeout: timeout), "the banner stays after Cancel")
        review.tap()
        let trust = app.buttons["trustVaultButton"]
        scrollTo(trust)
        trust.tap()
        waitLabel(app.staticTexts["messageText"], "Trusted signed vault \(Self.short).")
        XCTAssertTrue(app.buttons["project-app"].waitForExistence(timeout: timeout))
    }

    func testUnverifiedKeyIsMarked() {
        launch(signedRepo: "pinned")
        tap(app.buttons["repo-vanlid_signed-vault"])
        XCTAssertTrue(app.buttons["vaultLine"].waitForExistence(timeout: timeout))
        tap(app.buttons["project-app"])
        tap(app.buttons["env-default"])
        XCTAssertTrue(app.staticTexts["unverifiedBadge"].waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts["unverifiedKey-FORGED"].exists)
        XCTAssertFalse(app.buttons["key-FORGED"].exists, "an unverified key cannot be opened")
        tap(app.buttons["key-API_KEY"])
        tap(app.buttons["revealButton"])
        XCTAssertTrue(app.staticTexts["secretValue"].waitForExistence(timeout: timeout))
    }

    func testGrantNonMemberAsksBeforeVouching() {
        launch(signedRepo: "pinned")
        tap(app.buttons["repo-vanlid_signed-vault"])
        tap(app.buttons["project-app"])
        tap(app.buttons["env-default"])
        let grant = app.buttons["grantLink"]
        scrollTo(grant)
        grant.tap()
        let pc = app.buttons["machine-acme-pc-9zY+1Qa"]
        scrollTo(pc)
        pc.tap()
        tap(app.buttons["approveByEyeButton"])
        XCTAssertTrue(app.navigationBars["Vouch for acme-pc-9zY+1Qa?"].waitForExistence(timeout: timeout))
        // Review 25.4: the code (it covers the signing key) is what the user compares.
        XCTAssertEqual(app.staticTexts["vouchCode"].label, "HXHP-H8SP-9P1S-2RX5-1VPR")
        XCTAssertTrue(app.staticTexts["vouchCompare"].label.contains("covers its signing key"))
        XCTAssertFalse(app.descendants(matching: .any)["vouchScanned"].exists, "compared by eye")
        // The code sections come first now: the fingerprints may be below the fold.
        scrollTo(app.staticTexts["vouchPQFP"])
        XCTAssertTrue(app.staticTexts["vouchSigningFP"].exists)
        XCTAssertTrue(app.staticTexts["vouchDeviceFP"].exists)
        XCTAssertTrue(app.staticTexts["vouchPQFP"].exists)
        let vouch = app.buttons["vouchGrantButton"]
        scrollTo(vouch)
        vouch.tap()
        waitLabel(app.staticTexts["messageText"], "Granted acme-pc-9zY+1Qa on app/default locally. Push to publish it.")
    }

    /// Review 25.4 D-M2: a matching scan of the device's machine QR leads to
    /// the vouch dialog, which says the scan covered the signing key.
    func testScanMatchThenVouchAndGrant() {
        launch(scan: "nvolt://machine?id=acme-pc-9zY%2B1Qa&fp=HXHP-H8SP-9P1S-2RX5-1VPR", signedRepo: "pinned")
        tap(app.buttons["repo-vanlid_signed-vault"])
        tap(app.buttons["project-app"])
        tap(app.buttons["env-default"])
        let grant = app.buttons["grantLink"]
        scrollTo(grant)
        grant.tap()
        let pc = app.buttons["machine-acme-pc-9zY+1Qa"]
        scrollTo(pc)
        pc.tap()
        tap(app.buttons["approveScanButton"])
        tap(app.buttons["fakeMachineScanDeliver"])
        tap(app.buttons["approveGrantButton"])
        XCTAssertTrue(app.navigationBars["Vouch for acme-pc-9zY+1Qa?"].waitForExistence(timeout: timeout))
        XCTAssertEqual(app.staticTexts["vouchCode"].label, "HXHP-H8SP-9P1S-2RX5-1VPR")
        XCTAssertTrue(app.descendants(matching: .any)["vouchScanned"].exists)
        let vouch = app.buttons["vouchGrantButton"]
        scrollTo(vouch)
        vouch.tap()
        waitLabel(app.staticTexts["messageText"], "Granted acme-pc-9zY+1Qa on app/default locally. Push to publish it.")
    }

    func testVouchPendingMachine() {
        launch(signedRepo: "pinned")
        tap(app.buttons["repo-vanlid_signed-vault"])
        tap(app.buttons["project-app"])
        tap(app.buttons["env-default"])
        let grant = app.buttons["grantLink"]
        scrollTo(grant)
        grant.tap()
        tap(app.buttons["vouchButton"])
        XCTAssertTrue(app.navigationBars["Vouch for acme-laptop-Lp0p+x1?"].waitForExistence(timeout: timeout))
        XCTAssertEqual(app.staticTexts["vouchCode"].label, "PX2W-YMBW-CDFX-KMH8-YBF0")
        let vouch = app.buttons["vouchConfirmButton"]
        scrollTo(vouch)
        vouch.tap()
        waitLabel(app.staticTexts["messageText"], "Vouched for acme-laptop-Lp0p+x1 locally. Push to publish it.")
    }
}

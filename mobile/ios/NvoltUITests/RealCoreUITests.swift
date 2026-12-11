import XCTest

/// `fixture.json` of internal/tools/iosfixture (only what this test reads).
private struct Fixture: Decodable {
    let project: String
    let environment: String
    let key: String
    let expected: String
    // The rewritten-history vault (S0).
    let rewrite_repo_id: String
    let rewrite_branch: String
    let rewrite_dropped: String
    // The signed vault (25.4): not pinned in its app data.
    let signed_repo_id: String
    let signed_short: String
    let signed_vault_id: String
    // A joined machine that is not a member yet, and its v2 machine code (review 25.4).
    let signed_joiner_id: String
    let signed_joiner_code: String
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
    private var fixtureDir = ""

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
        fixtureDir = dir
    }

    /// `rewrite`: the fixture's rewritten-history vault (`-uiTestFixtureRewrite`);
    /// `signed`: its signed vault (`-uiTestFixtureSigned`, 25.4).
    private func launch(rewrite: Bool = false, signed: Bool = false) {
        app = XCUIApplication()
        app.launchArguments = ["-uiTestFixtureVault", fixtureDir] + (rewrite ? ["-uiTestFixtureRewrite"] : [])
            + (signed ? ["-uiTestFixtureSigned"] : [])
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
        launch()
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
        launch()
        tap(app.buttons["repo-owner_vault"])
        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["env-\(fixture.environment)"])
        let state = app.staticTexts["lockState"]
        tap(app.buttons["unlockButton"])
        waitLabel(state, "Unlocked")
        tap(app.buttons["lockButton"])
        waitLabel(state, "Locked")
    }

    /// S0 end to end: the fixture's clone of owner/rewrite.git pulled a commit
    /// the remote then lost (force push). Go's Sync refuses ("history
    /// rewritten"), the banner offers Review rewrite (not Discard), the sheet
    /// lists Go's dropped commit; Cancel changes nothing, Accept (Go
    /// AcceptRewrite) follows the remote and the vault still decrypts.
    func testRewrittenHistoryReviewAndAcceptOnRealCore() {
        launch(rewrite: true)
        tap(app.buttons["repo-\(fixture.rewrite_repo_id)"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        let refused = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label BEGINSWITH %@", "history rewritten"),
                                                object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [refused], timeout: timeout), .completed, "message was \(message.label)")
        XCTAssertFalse(app.buttons["discardLocalButton"].exists)

        tap(app.buttons["reviewRewriteButton"])
        XCTAssertTrue(app.navigationBars["Review rewrite"].waitForExistence(timeout: timeout))
        XCTAssertTrue(app.staticTexts[fixture.rewrite_branch].waitForExistence(timeout: timeout))
        let dropped = app.staticTexts[fixture.rewrite_dropped]
        for _ in 0..<4 where !(dropped.exists && dropped.isHittable) { app.swipeUp() }
        XCTAssertTrue(dropped.exists, "Go's dropped commit \(fixture.rewrite_dropped)")
        XCTAssertFalse(app.staticTexts["rewriteDiscardText"].exists, "nothing local to discard")
        let cancel = app.buttons["cancelRewriteButton"]
        for _ in 0..<4 where !(cancel.exists && cancel.isHittable) { app.swipeUp() }
        cancel.tap()
        let closed = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"),
                                               object: app.buttons["acceptRewriteButton"])
        XCTAssertEqual(XCTWaiter().wait(for: [closed], timeout: timeout), .completed)
        XCTAssertTrue(message.label.hasPrefix("history rewritten"), "message was \(message.label)")

        tap(app.buttons["reviewRewriteButton"])
        let accept = app.buttons["acceptRewriteButton"]
        XCTAssertTrue(accept.waitForExistence(timeout: timeout))
        for _ in 0..<4 where !(accept.exists && accept.isHittable) { app.swipeUp() }
        accept.tap()
        waitLabel(message, "Now following the rewritten history of \(fixture.rewrite_branch)")
        XCTAssertFalse(app.buttons["reviewRewriteButton"].exists)
        tap(app.buttons["syncButton"])
        waitLabel(message, "Already up to date")

        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["env-\(fixture.environment)"])
        tap(app.buttons["key-\(fixture.key)"])
        tap(app.buttons["revealButton"])
        let value = app.staticTexts["secretValue"]
        XCTAssertTrue(value.waitForExistence(timeout: timeout), "reveal failed: \(message.label)")
        XCTAssertEqual(value.label, fixture.expected)
    }

    /// 25.3 on the real Go core: New environment (Go checks the fixture
    /// machine's record against the software key + fake sealer, makes a key
    /// and pushes to the file:// vault), then Import .env with Go's parser.
    func testNewEnvironmentAndImportOnRealCore() {
        launch()
        tap(app.buttons["repo-owner_vault"])
        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["newEnvButton"])
        let field = app.textFields["newEnvField"]
        XCTAssertTrue(field.waitForExistence(timeout: timeout))
        field.tap()
        field.typeText("staging")
        tap(app.buttons["createEnvButton"])
        let title = fixture.project.isEmpty ? "staging" : "\(fixture.project)/staging"
        XCTAssertTrue(app.navigationBars[title].waitForExistence(timeout: timeout),
                      "create failed: \(app.staticTexts["messageText"].label)")
        waitLabel(app.staticTexts["lockState"], "Unlocked")
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.label.hasSuffix("and pushed. Grant other machines on its Grant screen."), message.label)

        let link = app.buttons["importDotEnvLink"]
        for _ in 0..<3 where !(link.exists && link.isHittable) { app.swipeUp() }
        tap(link)
        let text = app.textFields["dotenvField"]
        XCTAssertTrue(text.waitForExistence(timeout: timeout))
        text.tap()
        text.typeText("# pasted\nexport NEW_ONE=\"a b\"\nOTHER='x'")
        tap(app.buttons["checkDotEnvButton"])
        let new = app.staticTexts["dotenvNew"]
        XCTAssertTrue(new.waitForExistence(timeout: timeout), app.staticTexts["messageText"].label)
        XCTAssertEqual(new.label, "New: NEW_ONE, OTHER")
        tap(app.buttons["importDotEnvButton"])
        tap(app.buttons["key-NEW_ONE"])
        tap(app.buttons["revealButton"])
        let value = app.staticTexts["secretValue"]
        XCTAssertTrue(value.waitForExistence(timeout: timeout))
        XCTAssertEqual(value.label, "a b", "Go's parser drops export and the quotes")
    }

    /// S5 on the real Go core: the fixture's signed vault was added without
    /// its vault ID (as a manual add): opening it refuses ("confirm the vault
    /// ID first"), Review vault ID shows Go's short and full ID, Trust pins it
    /// (TrustVault), then Unlock (master and signing key from the one software
    /// unseal), verified Reveal, a signed Put and Push to the file:// remote.
    /// (The host-side verification of what was pushed is
    /// internal/tools/iosfixture TestSignedFixtureTrustUnlockPutVerify; the
    /// QR path needs a GitHub URL: covered on the fake client, SignedUITests.)
    func testSignedVaultTrustAndPut() {
        launch(signed: true)
        tap(app.buttons["repo-\(fixture.signed_repo_id)"])
        let message = app.staticTexts["messageText"]
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        let refused = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label CONTAINS %@", "confirm the vault ID first"),
                                                object: message)
        XCTAssertEqual(XCTWaiter().wait(for: [refused], timeout: timeout), .completed, "message was \(message.label)")
        XCTAssertFalse(app.buttons["discardLocalButton"].exists)
        tap(app.buttons["reviewVaultIDButton"])
        let short = app.staticTexts["vaultShortID"]
        XCTAssertTrue(short.waitForExistence(timeout: timeout))
        XCTAssertEqual(short.label, fixture.signed_short)
        XCTAssertEqual(app.staticTexts["vaultFullID"].label, fixture.signed_vault_id)
        let trust = app.buttons["trustVaultButton"]
        for _ in 0..<4 where !(trust.exists && trust.isHittable) { app.swipeUp() }
        trust.tap()
        waitLabel(message, "Trusted signed vault \(fixture.signed_short).")

        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["env-\(fixture.environment)"])
        tap(app.buttons["key-\(fixture.key)"])
        tap(app.buttons["revealButton"])
        let value = app.staticTexts["secretValue"]
        XCTAssertTrue(value.waitForExistence(timeout: timeout), "reveal failed: \(message.label)")
        XCTAssertEqual(value.label, fixture.expected, "verified and decrypted by the Go core")
        app.navigationBars.buttons.element(boundBy: 0).tap()

        tap(app.buttons["addSecretButton"])
        let name = app.textFields["newKeyField"]
        XCTAssertTrue(name.waitForExistence(timeout: timeout))
        name.tap()
        name.typeText("S5_NEW")
        // A vertical-axis TextField: a text view, not a text field.
        let field = app.descendants(matching: .any).matching(identifier: "valueField").firstMatch
        tap(field)
        field.typeText("signed-from-the-app")
        tap(app.buttons["saveButton"])
        waitLabel(message, "Saved S5_NEW locally. Push to publish it.")
        tap(app.buttons["pushNowButton"])
        waitLabel(message, "Pushed")
        XCTAssertTrue(app.buttons["key-S5_NEW"].waitForExistence(timeout: timeout))
    }

    /// Review 25.4 on the real Go core: granting the fixture's joiner (not a
    /// member yet) vouches for it; the dialog shows Go's v2 machine code
    /// (the one its device would show, from the fixture) and "Vouch and
    /// grant" passes it to GrantSigned, which checks it against the machine
    /// file; then Push.
    func testSignedVouchAndGrantWithTheCodeOnRealCore() {
        launch(signed: true)
        tap(app.buttons["repo-\(fixture.signed_repo_id)"])
        tap(app.buttons["reviewVaultIDButton"])
        XCTAssertTrue(app.staticTexts["vaultShortID"].waitForExistence(timeout: timeout))
        let trust = app.buttons["trustVaultButton"]
        for _ in 0..<4 where !(trust.exists && trust.isHittable) { app.swipeUp() }
        trust.tap()
        let message = app.staticTexts["messageText"]
        waitLabel(message, "Trusted signed vault \(fixture.signed_short).")
        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["env-\(fixture.environment)"])
        let grant = app.buttons["grantLink"]
        for _ in 0..<3 where !(grant.exists && grant.isHittable) { app.swipeUp() }
        tap(grant)
        let row = app.buttons["machine-\(fixture.signed_joiner_id)"]
        for _ in 0..<3 where !(row.exists && row.isHittable) { app.swipeUp() }
        tap(row)
        XCTAssertEqual(app.staticTexts["approveCode"].label, fixture.signed_joiner_code, "ListAccess: the v2 code")
        tap(app.buttons["approveByEyeButton"])
        XCTAssertTrue(app.navigationBars["Vouch for \(fixture.signed_joiner_id)?"].waitForExistence(timeout: timeout),
                      message.exists ? message.label : "no dialog")
        XCTAssertEqual(app.staticTexts["vouchCode"].label, fixture.signed_joiner_code, "GrantInfo: the v2 code")
        let vouch = app.buttons["vouchGrantButton"]
        for _ in 0..<3 where !(vouch.exists && vouch.isHittable) { app.swipeUp() }
        vouch.tap()
        waitLabel(message, "Granted \(fixture.signed_joiner_id) on \(fixture.project)/\(fixture.environment) locally. "
            + "Push to publish it.")
        tap(app.buttons["pushNowButton"])
        waitLabel(message, "Pushed")
    }

    /// S5 follow-up on the real Go core: New environment, Import .env, Copy
    /// as .env and Rotate key in the signed fixture vault (signed keyinfo,
    /// wraps and secrets; the signing key opened with the one software
    /// unseal), all pushed to the file:// remote.
    func testSignedNewEnvironmentImportRotateOnRealCore() {
        launch(signed: true)
        tap(app.buttons["repo-\(fixture.signed_repo_id)"])
        tap(app.buttons["reviewVaultIDButton"])
        // The sheet opens at medium height: rows below the fold exist once scrolled to.
        XCTAssertTrue(app.staticTexts["vaultShortID"].waitForExistence(timeout: timeout))
        let trust = app.buttons["trustVaultButton"]
        for _ in 0..<4 where !(trust.exists && trust.isHittable) { app.swipeUp() }
        trust.tap()
        let message = app.staticTexts["messageText"]
        waitLabel(message, "Trusted signed vault \(fixture.signed_short).")
        tap(app.buttons["project-\(fixture.project)"])
        tap(app.buttons["newEnvButton"])
        let field = app.textFields["newEnvField"]
        XCTAssertTrue(field.waitForExistence(timeout: timeout))
        field.tap()
        field.typeText("staging")
        tap(app.buttons["createEnvButton"])
        let title = fixture.project.isEmpty ? "staging" : "\(fixture.project)/staging"
        XCTAssertTrue(app.navigationBars[title].waitForExistence(timeout: timeout), "create failed: \(message.label)")
        XCTAssertTrue(message.label.hasSuffix("and pushed. Grant other machines on its Grant screen."), message.label)

        let link = app.buttons["importDotEnvLink"]
        for _ in 0..<3 where !(link.exists && link.isHittable) { app.swipeUp() }
        tap(link)
        let text = app.textFields["dotenvField"]
        XCTAssertTrue(text.waitForExistence(timeout: timeout))
        text.tap()
        text.typeText("SIGNED_ONE=a\nSIGNED_TWO=b")
        tap(app.buttons["checkDotEnvButton"])
        XCTAssertTrue(app.staticTexts["dotenvNew"].waitForExistence(timeout: timeout), message.label)
        tap(app.buttons["importDotEnvButton"])
        tap(app.buttons["pushNowButton"])
        waitLabel(message, "Pushed")

        let rotate = app.buttons["rotateKeyButton"]
        for _ in 0..<3 where !(rotate.exists && rotate.isHittable) { app.swipeUp() }
        tap(rotate)
        tap(app.buttons["rotateConfirmButton"].firstMatch)
        waitLabel(message, "Rotated the key of \(title) and pushed")
        for _ in 0..<3 where !app.buttons["key-SIGNED_ONE"].isHittable { app.swipeDown() }
        tap(app.buttons["key-SIGNED_ONE"])
        tap(app.buttons["revealButton"])
        let value = app.staticTexts["secretValue"]
        XCTAssertTrue(value.waitForExistence(timeout: timeout), "reveal failed: \(message.label)")
        XCTAssertEqual(value.label, "a", "signed, rotated and read back by the Go core")
    }
}

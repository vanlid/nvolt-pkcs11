import XCTest

/// S0: a sync refused because the remote history was rewritten (force push,
/// reset) offers "Review rewrite", never "Discard local changes"; the review
/// sheet lists the dropped commits and what accepting discards; Cancel
/// changes nothing, Accept follows the rewritten history. On the fake client
/// (`-uiTestFakeClient`) with `-uiTestRewrittenRepo <repo ID>`: Sync of that
/// repo refuses until accepted (FakeVaultClient.rewrite, branch "main",
/// dropped FakeVaultClient.uiTestRewriteDropped, 2 local changes).
/// RealCoreUITests has the same flow on the real Go core.
@MainActor
final class RewriteUITests: XCTestCase {
    private let timeout: TimeInterval = 10
    private let repo = "vanlid_nvolt-test-vault"
    /// FakeVaultClient.uiTestRewriteDropped (the app target's, not linked here).
    private let dropped = "abc1234 add machine acme-old-phone"
    private var app: XCUIApplication!

    override func setUp() async throws {
        try await super.setUp()
        continueAfterFailure = false
        app = XCUIApplication()
        app.launchArguments = ["-uiTestFakeClient", "-uiTestRewrittenRepo", repo]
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

    private func wait(_ element: XCUIElement, _ format: String, _ args: Any...,
                      file: StaticString = #filePath, line: UInt = #line) {
        let p = XCTNSPredicateExpectation(predicate: NSPredicate(format: format, argumentArray: args), object: element)
        XCTAssertEqual(XCTWaiter().wait(for: [p], timeout: timeout), .completed,
                       "\(element) did not match \(format) \(args)", file: file, line: line)
    }

    /// The sheet's Form rows below the fold are not created yet: scroll (and
    /// pull the medium-detent sheet up) until `element` is on screen.
    private func scrollTo(_ element: XCUIElement) {
        for _ in 0..<4 where !(element.exists && element.isHittable) { app.swipeUp() }
    }

    private var message: XCUIElement { app.staticTexts["messageText"] }

    /// Opens the repo (which syncs): the refused sync's banner.
    private func openRewritten() {
        tap(app.buttons["repo-\(repo)"])
        XCTAssertTrue(message.waitForExistence(timeout: timeout))
        wait(message, "label BEGINSWITH %@", "history rewritten")
    }

    private func openReview() {
        tap(app.buttons["reviewRewriteButton"])
        XCTAssertTrue(app.navigationBars["Review rewrite"].waitForExistence(timeout: timeout))
    }

    func testRewrittenSyncOffersReviewNotDiscard() {
        openRewritten()
        XCTAssertTrue(message.label.contains("tap Review rewrite"), "message was \(message.label)")
        let review = app.buttons["reviewRewriteButton"]
        XCTAssertTrue(review.waitForExistence(timeout: timeout))
        XCTAssertEqual(review.label, "Review rewrite")
        XCTAssertFalse(app.buttons["discardLocalButton"].exists, "a rewrite must never offer Discard local changes")
        XCTAssertFalse(app.buttons["Discard local changes"].exists)
        XCTAssertFalse(app.buttons["retryButton"].exists, "no conflict Retry either")
    }

    func testReviewListsDroppedCommitAndDiscardCount() {
        openRewritten()
        openReview()
        XCTAssertTrue(app.staticTexts["main"].waitForExistence(timeout: timeout), "the branch")
        let commit = app.staticTexts[dropped]
        scrollTo(commit)
        XCTAssertTrue(commit.exists, "the dropped commit")
        let discard = app.staticTexts["rewriteDiscardText"]
        scrollTo(discard)
        XCTAssertEqual(discard.label, "2 local changes not pushed will be discarded")
        let accept = app.buttons["acceptRewriteButton"]
        scrollTo(accept)
        XCTAssertEqual(accept.label, "Accept rewritten history")
        XCTAssertTrue(app.buttons["cancelRewriteButton"].exists)
    }

    func testCancelClosesReviewWithoutChange() {
        openRewritten()
        openReview()
        let cancel = app.buttons["cancelRewriteButton"]
        scrollTo(cancel)
        cancel.tap()
        wait(app.buttons["acceptRewriteButton"], "exists == false")
        XCTAssertFalse(app.navigationBars["Review rewrite"].exists)
        // Nothing accepted: the banner still offers the review, and a new
        // Sync still refuses the rewritten history.
        XCTAssertTrue(message.label.hasPrefix("history rewritten"), "message was \(message.label)")
        XCTAssertTrue(app.buttons["reviewRewriteButton"].exists)
        tap(app.buttons["syncButton"])
        wait(message, "label BEGINSWITH %@", "history rewritten")
        XCTAssertTrue(app.buttons["reviewRewriteButton"].waitForExistence(timeout: timeout))
        // The review opens again with the same content.
        openReview()
        let commit = app.staticTexts[dropped]
        scrollTo(commit)
        XCTAssertTrue(commit.exists, "the dropped commit")
    }

    func testAcceptFollowsRewrittenHistory() {
        openRewritten()
        openReview()
        let accept = app.buttons["acceptRewriteButton"]
        scrollTo(accept)
        accept.tap()
        wait(accept, "exists == false")
        wait(message, "label == %@", "Now following the rewritten history of main")
        XCTAssertFalse(app.buttons["reviewRewriteButton"].exists)
        // The next Sync pulls normally again.
        tap(app.buttons["syncButton"])
        wait(message, "label BEGINSWITH %@", "Updated: 2 new change(s)")
        XCTAssertFalse(app.buttons["reviewRewriteButton"].exists)
    }
}

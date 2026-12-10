import XCTest

@testable import Nvolt

/// S0: a remote history that was rewritten is refused, and the user can
/// review and accept it (same as `pqvolt vault accept-rewrite`).
@MainActor
final class RewriteTests: XCTestCase {
    private let repo = "vanlid_nvolt-test-vault"

    private func makeModel(_ fake: FakeVaultClient) -> AppModel {
        AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                 device: .current, biometry: AvailableBiometry()) { _ in fake }
    }

    func testRewrittenErrorIsNotAConflict() {
        let e = VaultError("history rewritten: the remote branch main no longer contains commit abc1234 that this device already pulled")
        XCTAssertEqual(AppModel.classify(e, repo: "r").kind, .rewritten(repo: "r"))
        // Wrapped by an operation prefix, still recognized.
        XCTAssertEqual(AppModel.classify(VaultError("sync: " + e.message), repo: "r").kind, .rewritten(repo: "r"))
        XCTAssertNotEqual(AppModel.classify(e, repo: "r").kind, .conflict(repo: "r"))
    }

    func testSyncOfRewrittenRepoShowsRewrittenBanner() async {
        let fake = FakeVaultClient()
        fake.rewrite(repoID: repo, dropped: ["abc1234 add key"], localChanges: 0)
        let m = makeModel(fake)
        await m.sync(repo)
        XCTAssertEqual(m.message?.kind, .rewritten(repo: repo))
        XCTAssertTrue(m.message?.text.hasPrefix("history rewritten") == true)
    }

    func testReviewFillsPendingRewrite() async throws {
        let fake = FakeVaultClient()
        fake.rewrite(repoID: repo, dropped: ["abc1234 add key", "def5678 add machine"], localChanges: 2)
        let m = makeModel(fake)
        await m.reviewRewrite(repo)
        let p = try XCTUnwrap(m.pendingRewrite)
        XCTAssertEqual(p.repo, repo)
        XCTAssertEqual(p.info.branch, "main")
        XCTAssertEqual(p.info.dropped, ["abc1234 add key", "def5678 add machine"])
        XCTAssertEqual(p.info.localChanges, 2)
        XCTAssertEqual(p.info.discardText, "2 local changes not pushed will be discarded")
        XCTAssertEqual(RewriteInfo(rewritten: true, branch: "main", seen: "a", remote: "b", dropped: [], localChanges: 1).discardText,
                       "1 local change not pushed will be discarded")
        XCTAssertNil(RewriteInfo(rewritten: true, branch: "main", seen: "a", remote: "b", dropped: [], localChanges: 0).discardText)
    }

    func testAcceptUsesStatusRemoteAndClears() async {
        let fake = FakeVaultClient()
        fake.rewrite(repoID: repo, dropped: ["abc1234 add key"], localChanges: 1)
        let m = makeModel(fake)
        await m.reviewRewrite(repo)
        let remote = m.pendingRewrite?.info.remote
        await m.acceptRewrite()
        XCTAssertNil(m.pendingRewrite)
        XCTAssertEqual(fake.acceptedRewrites.map(\.repo), [repo])
        XCTAssertEqual(fake.acceptedRewrites.map(\.expectRemote), [remote])
        XCTAssertEqual(m.message?.kind, .info)
        XCTAssertEqual(m.message?.text, "Now following the rewritten history of main")
        // The repo syncs again.
        await m.sync(repo)
        XCTAssertEqual(m.message?.kind, .info)
    }

    func testCancelChangesNothing() async {
        let fake = FakeVaultClient()
        fake.rewrite(repoID: repo, dropped: ["abc1234 add key"], localChanges: 0)
        let m = makeModel(fake)
        await m.reviewRewrite(repo)
        m.cancelRewrite()
        XCTAssertNil(m.pendingRewrite)
        XCTAssertTrue(fake.acceptedRewrites.isEmpty)
        await m.sync(repo)
        XCTAssertEqual(m.message?.kind, .rewritten(repo: repo))
    }
}

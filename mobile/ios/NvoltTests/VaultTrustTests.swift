import XCTest

@testable import Nvolt

/// S5 Task 4: the QR link's vault ID is pinned without a sheet; a signed
/// vault added without it (or switched to signed elsewhere) shows the trust
/// sheet and pins only on "Trust this vault" (fake client).
@MainActor
final class VaultTrustTests: XCTestCase {
    private let fake = FakeVaultClient()
    private let repo = FakeVaultClient.signedRepoID
    private static let qr = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault&vault=\(FakeVaultClient.signedVaultID)"
    private static let plainQR = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault"

    private func makeModel(joined: Bool = false) -> AppModel {
        let fake = self.fake
        var ids = FakeVaultClient.seededIdentities
        if joined { ids[repo] = FakeVaultClient.seededSignedIdentity }
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(ids),
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    func testQRWithVaultIDPinsWithoutSheet() async {
        let model = makeModel()
        model.scanned(Self.qr)
        XCTAssertEqual(model.pendingLink?.vaultID, FakeVaultClient.signedVaultID)
        await model.confirmLink()
        XCTAssertNil(model.pendingTrust, "the QR's vault ID needs no sheet")
        XCTAssertEqual(model.message?.text, "Signed vault \(FakeVaultClient.signedShort) added.")
        XCTAssertEqual(model.message?.kind, .info)
        XCTAssertEqual(fake.signedRepos[repo]?.pinned, true)
        XCTAssertTrue(fake.trustCalls.isEmpty, "Go pinned it in AddRepoWithVault, not TrustVault")
    }

    func testQRWithAnotherVaultIDIsRefused() async {
        let model = makeModel()
        let other = "pqv1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        model.scanned("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault&vault=\(other)")
        await model.confirmLink()
        XCTAssertNil(model.pendingTrust)
        XCTAssertEqual(model.message?.kind, .unverified)
        XCTAssertTrue(model.message?.text.hasPrefix("signed vault: the QR code's vault ID") ?? false, model.message?.text ?? "")
        XCTAssertFalse(model.repos.contains { $0.id == repo }, "nothing added")
    }

    func testManualAddOfSignedRepoAsks() async {
        let model = makeModel()
        await model.addRepo(FakeVaultClient.signedURL)
        let t = try? XCTUnwrap(model.pendingTrust)
        XCTAssertEqual(t?.repo, repo)
        XCTAssertEqual(t?.readOnly, false)
        XCTAssertEqual(t?.status.short, FakeVaultClient.signedShort)
        XCTAssertEqual(t?.status.members.map(\.id), FakeVaultClient.signedMembers.map(\.id))
        XCTAssertEqual(VaultTrustSheet.title(t!.status), "Signed vault")
        XCTAssertEqual(fake.signedRepos[repo]?.pinned, false, "nothing pinned before Trust")
    }

    func testQRWithoutVaultIDOnSignedRepoAsks() async {
        let model = makeModel()
        model.scanned(Self.plainQR)
        XCTAssertNil(model.pendingLink?.vaultID)
        await model.confirmLink()
        XCTAssertNotNil(model.pendingTrust, "a QR without a vault ID on a signed repo always shows the sheet")
    }

    func testUnsignedAddAsksNothing() async {
        let model = makeModel()
        await model.addRepo("https://github.com/vanlid/plain-vault")
        XCTAssertNil(model.pendingTrust)
        XCTAssertNil(model.message)
    }

    func testTrustPassesVaultIDAndMachineID() async {
        let model = makeModel(joined: true)
        await model.addRepo(FakeVaultClient.signedURL)
        await model.trustVault()
        XCTAssertNil(model.pendingTrust)
        XCTAssertEqual(fake.trustCalls.count, 1)
        XCTAssertEqual(fake.trustCalls.first?.vaultID, FakeVaultClient.signedVaultID)
        XCTAssertEqual(fake.trustCalls.first?.machineID, FakeVaultClient.seededMachineID)
        XCTAssertEqual(fake.signedRepos[repo]?.pinned, true)
        XCTAssertEqual(model.message?.text, "Trusted signed vault \(FakeVaultClient.signedShort).")
    }

    func testTrustWithoutIdentityPassesEmptyMachineID() async {
        let model = makeModel()
        await model.addRepo(FakeVaultClient.signedURL)
        await model.trustVault()
        XCTAssertEqual(fake.trustCalls.first?.machineID, "")
    }

    func testCancelTrustChangesNothing() async {
        let model = makeModel()
        await model.addRepo(FakeVaultClient.signedURL)
        model.cancelTrust()
        XCTAssertNil(model.pendingTrust)
        XCTAssertTrue(fake.trustCalls.isEmpty)
        XCTAssertEqual(fake.signedRepos[repo]?.pinned, false)
    }

    func testNotTrustedClassification() {
        let m = AppModel.classify(VaultError("signed vault: confirm the vault ID first"), repo: "r")
        XCTAssertEqual(m.kind, .notTrusted(repo: "r"))
        XCTAssertEqual(m.text, "signed vault: confirm the vault ID first")
        let n = AppModel.classify(VaultError("signed vault: not trusted yet: confirm vault ID QVNA-2J46"), repo: "r")
        XCTAssertEqual(n.kind, .notTrusted(repo: "r"))
        // Even inside a sync-conflict-looking text: never Discard local changes.
        let c = AppModel.classify(VaultError("sync conflict: signed vault: confirm the vault ID first"), repo: "r")
        XCTAssertEqual(c.kind, .notTrusted(repo: "r"))
        XCTAssertEqual(AppModel.classify(VaultError("sync conflict: x"), repo: "r").kind, .conflict(repo: "r"))
    }

    func testSyncOfUnpinnedRepoOffersReview() async {
        fake.seedSignedRepo(pinned: false)
        let model = makeModel(joined: true)
        await model.openRepo(repo)
        XCTAssertEqual(model.message?.kind, .notTrusted(repo: repo))
        XCTAssertNil(model.pendingTrust, "nothing opens or pins by itself")
        await model.reviewVaultID(repo)
        XCTAssertEqual(model.pendingTrust?.readOnly, false)
        XCTAssertTrue(fake.trustCalls.isEmpty)
        await model.trustVault()
        XCTAssertEqual(fake.signedRepos[repo]?.pinned, true)
    }

    func testSwitchedTitle() async {
        fake.seedSignedRepo(pinned: false)
        let st = fake.signedRepos[repo]!
        fake.signedRepos[repo] = VaultStatus(signed: true, vaultID: st.vaultID, short: st.short, pinned: false, switched: true,
                                             members: st.members)
        let model = makeModel(joined: true)
        await model.reviewVaultID(repo)
        XCTAssertEqual(VaultTrustSheet.title(model.pendingTrust!.status), "This vault switched to signed changes")
    }

    func testVaultLineAndReadOnlySheet() async {
        fake.seedSignedRepo(pinned: true)
        let model = makeModel(joined: true)
        await model.openRepo(repo)
        XCTAssertEqual(model.vaultStatuses[repo]?.short, FakeVaultClient.signedShort)
        await model.reviewVaultID(repo)
        XCTAssertEqual(model.pendingTrust?.readOnly, true, "trusted: the sheet is vault info")
        await model.trustVault()
        XCTAssertTrue(fake.trustCalls.isEmpty, "read-only never pins")
        await model.openRepo("vanlid_nvolt-test-vault")
        XCTAssertEqual(model.vaultStatuses["vanlid_nvolt-test-vault"]?.signed, false)
    }

    func testForgetTrust() async {
        fake.seedSignedRepo(pinned: true)
        let model = makeModel(joined: true)
        await model.reviewVaultID(repo)
        await model.forgetTrust(repo)
        XCTAssertNil(model.pendingTrust)
        XCTAssertEqual(fake.forgetTrustCalls, [repo])
        XCTAssertEqual(fake.signedRepos[repo]?.pinned, false)
        XCTAssertEqual(model.vaultStatuses[repo]?.pinned, false)
    }

    /// Review 25.4: a link in the clone and a changed layout of a pinned
    /// vault are errors with the "remove and re-add" hint (never Discard,
    /// never a trust sheet).
    func testRepoBrokenErrorsCarryTheHint() async {
        let link = "symbolic link in the repository: machines/x.json is a symbolic link; pqvolt refuses vault repos "
            + "with links (they could point outside the clone): remove it from the repository"
        let layout = "vault layout changed: \(repo) was added as an org vault and now looks like a project vault; refused"
        for text in [link, "sync conflict: " + link, layout] {
            let m = AppModel.classify(VaultError(text), repo: repo)
            XCTAssertEqual(m.kind, .error, text)
            XCTAssertTrue(m.text.hasPrefix(text), m.text)
            XCTAssertTrue(m.text.hasSuffix(VaultErrorText.repoBrokenHint), m.text)
        }
        XCTAssertTrue(VaultErrorText.repoBrokenHint.contains("remove the repo (Remove repo on its screen) and add it again"))
        let model = makeModel()
        fake.setSyncError("vanlid_nvolt-test-vault", link)
        await model.sync("vanlid_nvolt-test-vault")
        XCTAssertEqual(model.message?.kind, .error)
        XCTAssertTrue(model.message?.text.contains("remove the repo (Remove repo on its screen) and add it again") ?? false)
    }

    func testShowQRCarriesPinnedVaultID() async throws {
        fake.seedSignedRepo(pinned: true)
        let model = makeModel(joined: true)
        await model.loadRepos()
        await model.loadVaultStatus(repo)
        let link = try model.repoLink(repo)
        XCTAssertEqual(link, Self.qr)
        XCTAssertEqual(try OnboardingLink.parse(link).vaultID, FakeVaultClient.signedVaultID)
        // Not trusted yet: no QR (never an ID this device has not pinned).
        fake.signedRepos[repo] = VaultStatus(signed: true, vaultID: FakeVaultClient.signedVaultID,
                                             short: FakeVaultClient.signedShort, pinned: false, switched: false, members: [])
        await model.loadVaultStatus(repo)
        XCTAssertThrowsError(try model.repoLink(repo))
        // Unsigned repos: the 25.3 link (once their status is loaded, as Show QR does).
        await model.loadVaultStatus("vanlid_nvolt-test-vault")
        XCTAssertFalse(try model.repoLink("vanlid_nvolt-test-vault").contains("vault="))
    }
}

import CoreImage
import SwiftUI
import XCTest

@testable import Nvolt

/// 25.3 app items: Edit for a revealed secret (a draft filled by Edit is
/// dropped with the value: Hide, 30 s, Lock, background, leaving, Save) and
/// Show QR (the CLI's link, built by Go; token only when asked, off on every
/// open and when the app leaves the foreground).
@MainActor
final class EditQRTests: XCTestCase {
    private let repo = "vanlid_nvolt-test-vault"
    private var ref: EnvRef { EnvRef(repo: repo, project: "demo", env: "default") }
    private let token = "github_pat_11ABCDEFG0123456789_abcdefXYZ"
    private var tokens: MemoryTokenStore!
    private var fake: FakeVaultClient!

    private func makeModel(token: String? = nil, confirmError: Error? = nil) async -> AppModel {
        let fake = FakeVaultClient()
        self.fake = fake
        tokens = MemoryTokenStore()
        if let token { try? tokens.save(token) }
        let model = AppModel(tokens: tokens, hostTokens: MemoryHostTokenStore(),
                             identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                             device: .current, biometry: AvailableBiometry(confirmError: confirmError)) { _ in fake }
        await model.loadRepos()
        // As Show QR does when it opens (the code needs the vault status).
        await model.loadVaultStatus(repo)
        return model
    }

    private func revealedModel() async -> AppModel {
        let model = await makeModel()
        model.path = [.repo(repo), .secret(ref, key: "API_KEY")]
        await model.reveal(ref, key: "API_KEY")
        XCTAssertEqual(model.revealed?.value, "s3cret-value-123")
        return model
    }

    // MARK: Edit

    func testEditOnlyWhileRevealed() async {
        let model = await makeModel()
        XCTAssertNil(model.edit(ref, key: "API_KEY"), "nothing revealed: Edit has nothing to copy")
        XCTAssertNil(model.editFill)
        await model.reveal(ref, key: "API_KEY")
        XCTAssertNil(model.edit(ref, key: "DB_URL"), "another key's value is never copied")
        XCTAssertEqual(model.edit(ref, key: "API_KEY"), "s3cret-value-123")
        XCTAssertEqual(model.editFill?.key, "API_KEY")
    }

    func testEditDraftDroppedOnHide() async {
        let model = await revealedModel()
        _ = model.edit(ref, key: "API_KEY")
        model.hide() // also what the 30 s auto-hide calls
        XCTAssertNil(model.editFill)
    }

    func testEditDraftDroppedOnLock() async {
        let model = await revealedModel()
        _ = model.edit(ref, key: "API_KEY")
        model.lock()
        XCTAssertNil(model.editFill)
    }

    /// The app switcher / Face ID prompt for another environment (inactive)
    /// and the background both lock, and with them drop the draft.
    func testEditDraftDroppedOnInactiveAndBackground() async {
        for phase in [ScenePhase.inactive, .background] {
            let model = await revealedModel()
            _ = model.edit(ref, key: "API_KEY")
            model.scenePhaseChanged(phase)
            XCTAssertNil(model.editFill, "\(phase)")
            XCTAssertNil(model.revealed)
        }
    }

    func testEditDraftDroppedOnLeavingAndSave() async {
        let model = await revealedModel()
        _ = model.edit(ref, key: "API_KEY")
        model.path.removeLast()
        XCTAssertNil(model.editFill, "leaving the screen")

        let saved = await revealedModel()
        _ = saved.edit(ref, key: "API_KEY")
        let ok = await saved.save(ref, key: "API_KEY", value: "s3cret-value-124")
        XCTAssertTrue(ok)
        XCTAssertNil(saved.editFill, "Save")
    }

    // MARK: Show QR

    func testRepoLinkIsRepoOnlyByDefault() async throws {
        let model = await makeModel(token: token)
        XCTAssertTrue(model.canShowQR(repo))
        XCTAssertFalse(model.qrIncludeToken)
        let link = try model.repoLink(repo)
        XCTAssertEqual(link, "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fnvolt-test-vault")
        XCTAssertFalse(link.contains(token))
        // The same link the scanner accepts.
        XCTAssertEqual(try OnboardingLink.parse(link), OnboardingLink(repo: "https://github.com/vanlid/nvolt-test-vault", token: nil))
    }

    func testTokenOnlyWhenAskedAndResetOnReopen() async throws {
        let model = await makeModel(token: token)
        model.path = [.repo(repo), .repoQR(repo)]
        await model.setQRIncludeToken(true)
        XCTAssertTrue(model.qrIncludeToken)
        let link = try model.repoLink(repo)
        XCTAssertEqual(try OnboardingLink.parse(link), OnboardingLink(repo: "https://github.com/vanlid/nvolt-test-vault", token: token))
        XCTAssertEqual(link, try RepoLink.build(repo: "https://github.com/vanlid/nvolt-test-vault", token: token))

        // Leaving and opening the screen again: off.
        model.path.removeLast()
        model.path.append(.repoQR(repo))
        XCTAssertFalse(model.qrIncludeToken)
        XCTAssertFalse(try model.repoLink(repo).contains("token="))

        // Leaving the foreground: off.
        await model.setQRIncludeToken(true)
        model.scenePhaseChanged(.inactive)
        XCTAssertFalse(model.qrIncludeToken)
    }

    /// The token leaves the app only after a fresh Face ID: cancel or
    /// failure keeps the QR repo-only.
    func testTokenNeedsFaceID() async throws {
        for err in [HWError.cancelled, HWError.authFailed] {
            let model = await makeModel(token: token, confirmError: err)
            model.path = [.repo(repo), .repoQR(repo)]
            await model.setQRIncludeToken(true)
            XCTAssertFalse(model.qrIncludeToken, "\(err)")
            XCTAssertNotNil(model.message)
            XCTAssertFalse(try model.repoLink(repo).contains("token="))
        }
    }

    /// Left the screen while Face ID ran: the toggle stays off.
    func testTokenNotEnabledAfterLeavingDuringFaceID() async {
        let model = await makeModel(token: token)
        model.path = [.repo(repo)]
        await model.setQRIncludeToken(true)
        XCTAssertFalse(model.qrIncludeToken)
    }

    func testTokenToggleNeedsAStoredToken() async {
        let model = await makeModel(token: nil)
        await model.setQRIncludeToken(true)
        XCTAssertFalse(model.qrIncludeToken)
        XCTAssertEqual(model.message?.kind, .token)
    }

    /// Other git hosts have no QR (the link format is GitHub-only), so no
    /// host token can ever end up in one.
    func testNoQRForOtherHosts() {
        XCTAssertThrowsError(try RepoLink.build(repo: "https://gitlab.com/acme/vault", token: nil))
        XCTAssertThrowsError(try RepoLink.build(repo: "https://gitlab.com/acme/vault", token: "glpat-SECRET")) { e in
            XCTAssertFalse(e.localizedDescription.contains("SECRET"))
        }
    }

    /// Review 25.4 D-L1: no vault status (still loading, or it failed, e.g.
    /// the vault ID no longer matches): no code at all, never one silently
    /// without the vault ID; the failure is named.
    func testNoQRWithoutVaultStatus() async throws {
        let model = await makeModel(token: token)
        XCTAssertNoThrow(try model.repoLink(repo))
        // Not loaded yet (a fresh model): refused with a "checking" text.
        let f: FakeVaultClient = fake
        let fresh = AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(),
                             identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                             device: .current, biometry: AvailableBiometry()) { _ in f }
        await fresh.loadRepos()
        XCTAssertThrowsError(try fresh.repoLink(repo)) { e in
            XCTAssertTrue(e.localizedDescription.hasPrefix("Checking the vault"), e.localizedDescription)
        }
        // The status load failed: refused, with Go's reason.
        fake.setVaultStatusError(repo, "signed vault: vault ID mismatch: this machine trusts AAAA, the vault is BBBB")
        await model.loadVaultStatus(repo)
        XCTAssertThrowsError(try model.repoLink(repo)) { e in
            XCTAssertTrue(e.localizedDescription.contains("could not be checked"), e.localizedDescription)
            XCTAssertTrue(e.localizedDescription.contains("vault ID mismatch"), e.localizedDescription)
        }
        fake.setVaultStatusError(repo, nil)
        await model.loadVaultStatus(repo)
        XCTAssertNoThrow(try model.repoLink(repo))
    }

    /// Review 25.4 D-L6: a token QR is drawn only inside the screenshot-hidden
    /// layer; without that layer (or while recorded) it is refused, visibly.
    func testTokenQRNeedsTheScreenshotLayer() {
        XCTAssertEqual(RepoQRView.codeState(withToken: false, captured: false, hidingAvailable: false), .plain)
        XCTAssertEqual(RepoQRView.codeState(withToken: false, captured: true, hidingAvailable: false), .plain)
        XCTAssertEqual(RepoQRView.codeState(withToken: true, captured: false, hidingAvailable: true), .hidden)
        XCTAssertEqual(RepoQRView.codeState(withToken: true, captured: true, hidingAvailable: true), .refusedCaptured)
        XCTAssertEqual(RepoQRView.codeState(withToken: true, captured: false, hidingAvailable: false), .refusedNoHiding)
        XCTAssertTrue(RepoQRView.noHidingText.contains("not shown"))
        // The simulator's iOS has the layer (the app's normal path).
        XCTAssertTrue(ScreenshotHidden<EmptyView>.isAvailable)
    }

    /// The drawn QR code decodes back to the link.
    func testQRImageDecodesToTheLink() throws {
        let link = try RepoLink.build(repo: "https://github.com/vanlid/nvolt-test-vault", token: token)
        let image = try XCTUnwrap(RepoQRView.image(link)?.cgImage)
        let detector = try XCTUnwrap(CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
        let found = detector.features(in: CIImage(cgImage: image)).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
        XCTAssertEqual(found, [link])
    }
}

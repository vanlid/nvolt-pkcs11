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

    private func makeModel(token: String? = nil, confirmError: Error? = nil) async -> AppModel {
        let fake = FakeVaultClient()
        tokens = MemoryTokenStore()
        if let token { try? tokens.save(token) }
        let model = AppModel(tokens: tokens, hostTokens: MemoryHostTokenStore(),
                             identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                             device: .current, biometry: AvailableBiometry(confirmError: confirmError)) { _ in fake }
        await model.loadRepos()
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

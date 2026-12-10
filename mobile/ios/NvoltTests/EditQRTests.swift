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

    private func makeModel(token: String? = nil) async -> AppModel {
        let fake = FakeVaultClient()
        tokens = MemoryTokenStore()
        if let token { try? tokens.save(token) }
        let model = AppModel(tokens: tokens, hostTokens: MemoryHostTokenStore(),
                             identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                             device: .current, biometry: AvailableBiometry()) { _ in fake }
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


}

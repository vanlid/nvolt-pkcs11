import SwiftUI
import XCTest

@testable import Nvolt

/// Opened by the test by hand: the fake client's Unlock waits in it the way
/// the real one waits for the Face ID prompt.
private actor Gate {
    private var entered = false
    private var isOpen = false
    private var enteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var openWaiters: [CheckedContinuation<Void, Never>] = []

    /// Called by Unlock: signals "prompt is up", then waits for `open`.
    func pass() async {
        entered = true
        enteredWaiters.forEach { $0.resume() }
        enteredWaiters = []
        if isOpen { return }
        await withCheckedContinuation { openWaiters.append($0) }
    }

    func waitEntered() async {
        if entered { return }
        await withCheckedContinuation { enteredWaiters.append($0) }
    }

    func open() {
        isOpen = true
        openWaiters.forEach { $0.resume() }
        openWaiters = []
    }
}

/// App lifecycle vs unlocked keys (rc2 item 27 G; ledger item 21 "Face ID
/// prompt makes the app inactive -> re-locks other environments").
///
/// On a device the Face ID prompt turns the scene `.inactive` while the
/// unlock that asked for it waits. The decision: `.inactive` locks every
/// environment unlocked so far but lets the pending unlock finish;
/// `.background` locks and also drops whatever is still running.
@MainActor
final class LifecycleTests: XCTestCase {
    private let repo = "vanlid_nvolt-test-vault"
    private var envA: EnvRef { EnvRef(repo: repo, project: "demo", env: "default") }
    private var envB: EnvRef { EnvRef(repo: repo, project: "demo", env: "prod") }

    private func makeModel(_ fake: FakeVaultClient) -> AppModel {
        AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                 device: .current, biometry: AvailableBiometry()) { _ in fake }
    }

    private func reveals(_ fake: FakeVaultClient, _ ref: EnvRef) async -> Bool {
        (try? await fake.reveal(ref.repo, project: ref.project, environment: ref.env, key: "API_KEY")) != nil
    }

    func testDecision() {
        XCTAssertEqual(AppModel.lifecycleAction(for: .active), .init(lock: false, dropInFlight: false))
        XCTAssertEqual(AppModel.lifecycleAction(for: .inactive), .init(lock: true, dropInFlight: false))
        XCTAssertEqual(AppModel.lifecycleAction(for: .background), .init(lock: true, dropInFlight: true))
    }

    func testActiveChangesNothing() async {
        let fake = FakeVaultClient()
        let model = makeModel(fake)
        await model.unlock(envA)
        model.scenePhaseChanged(.active)
        XCTAssertTrue(model.isUnlocked(envA))
        let stillOpen = await reveals(fake, envA)
        XCTAssertTrue(stillOpen)
    }

    /// The Face ID prompt for B makes the app inactive: A is locked (its key
    /// zeroed in the client too), B's unlock still completes.
    func testFaceIDPromptInactiveRelocksOtherEnvironments() async {
        let fake = FakeVaultClient()
        let model = makeModel(fake)
        await model.unlock(envA)
        XCTAssertTrue(model.isUnlocked(envA))

        let gate = Gate()
        fake.unlockGate = { await gate.pass() }
        let unlockB = Task { await model.unlock(envB) }
        await gate.waitEntered()            // the "prompt" is up
        model.scenePhaseChanged(.inactive)  // ... which makes the scene inactive
        await gate.open()                   // user authenticated
        await unlockB.value

        XCTAssertTrue(model.isUnlocked(envB), "the unlock that showed the prompt survives it")
        XCTAssertNil(model.message, "no error: \(model.message?.text ?? "")")
        XCTAssertFalse(model.isUnlocked(envA), "every other environment is locked again")
        let aOpen = await reveals(fake, envA)
        let bOpen = await reveals(fake, envB)
        XCTAssertFalse(aOpen, "A's master key is gone from the client")
        XCTAssertTrue(bOpen)
    }

    /// Going to the background while an unlock waits drops it: nothing is
    /// unlocked afterwards, in the model or in the client.
    func testBackgroundDuringUnlockDropsIt() async {
        let fake = FakeVaultClient()
        let model = makeModel(fake)
        let gate = Gate()
        fake.unlockGate = { await gate.pass() }
        let unlockB = Task { await model.unlock(envB) }
        await gate.waitEntered()
        model.scenePhaseChanged(.background)
        await gate.open()
        await unlockB.value

        XCTAssertFalse(model.isUnlocked(envB))
        XCTAssertEqual(model.message?.text, "Locked because the app left the foreground: unlock again.")
        let bOpen = await reveals(fake, envB)
        XCTAssertFalse(bOpen, "locked again after the late unlock")
    }

    /// A reveal that completes after the app went to the background never
    /// shows its value.
    func testBackgroundDuringRevealShowsNothing() async {
        let fake = FakeVaultClient()
        let model = makeModel(fake)
        let gate = Gate()
        fake.unlockGate = { await gate.pass() }
        let reveal = Task { await model.reveal(envA, key: "API_KEY") }
        await gate.waitEntered()
        model.scenePhaseChanged(.background)
        await gate.open()
        await reveal.value
        XCTAssertNil(model.revealed)
        XCTAssertFalse(model.isUnlocked(envA))
    }

    /// Inactive and background both clear a shown value and bump the
    /// privacy epoch (screens drop typed drafts on it).
    func testLeavingForegroundDropsShownValue() async {
        for phase in [ScenePhase.inactive, .background] {
            let fake = FakeVaultClient()
            let model = makeModel(fake)
            await model.reveal(envA, key: "API_KEY")
            XCTAssertEqual(model.revealed?.value, "s3cret-value-123")
            let epoch = model.privacyEpoch
            model.scenePhaseChanged(phase)
            XCTAssertNil(model.revealed, "\(phase)")
            XCTAssertEqual(model.privacyEpoch, epoch + 1, "\(phase)")
            XCTAssertFalse(model.isUnlocked(envA), "\(phase)")
        }
    }

    /// N8 (review 25.4): the `.inactive` caused by our own Face ID prompt
    /// keeps typed drafts (no privacy-epoch bump); it still re-locks other
    /// environments. Any other `.inactive` (app switcher) still drops drafts.
    func testOwnFaceIDPromptKeepsDrafts() async {
        let fake = FakeVaultClient()
        let model = makeModel(fake)
        await model.unlock(envA)
        let gate = Gate()
        fake.unlockGate = { await BiometricPrompt.showing { await gate.pass() } }
        let unlockB = Task { await model.unlock(envB) }
        await gate.waitEntered()            // our prompt is up
        XCTAssertTrue(BiometricPrompt.isShowing)
        let epoch = model.privacyEpoch
        model.scenePhaseChanged(.inactive)
        XCTAssertEqual(model.privacyEpoch, epoch, "drafts survive our own prompt")
        XCTAssertFalse(model.isUnlocked(envA), "other environments are still locked again")
        await gate.open()
        await unlockB.value
        XCTAssertFalse(BiometricPrompt.isShowing)
        XCTAssertTrue(model.isUnlocked(envB))
        model.scenePhaseChanged(.active)
        model.scenePhaseChanged(.inactive)  // app switcher: no prompt up
        XCTAssertEqual(model.privacyEpoch, epoch + 1)
    }

    /// Going to the background while our prompt is up still drops drafts.
    func testBackgroundDuringOwnPromptDropsDrafts() async {
        let model = makeModel(FakeVaultClient())
        let epoch = model.privacyEpoch
        await BiometricPrompt.showing { @MainActor in model.scenePhaseChanged(.background) }
        XCTAssertEqual(model.privacyEpoch, epoch + 1)
    }

    // MARK: - Token read at launch while the device is locked

    /// iOS may launch (prewarm) the app before the device is unlocked: the
    /// Keychain token (`WhenUnlocked`) can't be read then. Coming to the
    /// foreground reads it again and gives the client the token.
    /// Locked reads either fail (errSecInteractionNotAllowed: "could not be
    /// read" banner) or look like no token at all (not found, no banner);
    /// both recover.
    func testActiveReloadsTokenUnreadableAtLaunch() {
        for throwsWhenLocked in [true, false] {
            checkReload(throwsWhenLocked: throwsWhenLocked)
        }
    }

    private func checkReload(throwsWhenLocked: Bool) {
        let tokens = LockedTokenStore(token: "ghp_test", throwsWhenLocked: throwsWhenLocked)
        var clientTokens: [String] = []
        let fake = FakeVaultClient()
        let model = AppModel(tokens: tokens, hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                             device: .current, biometry: AvailableBiometry()) { t in
            clientTokens.append(t)
            return fake
        }
        XCTAssertFalse(model.hasToken)
        XCTAssertEqual(model.message?.kind, throwsWhenLocked ? .token : nil)

        model.scenePhaseChanged(.active) // still locked: nothing changes
        XCTAssertFalse(model.hasToken)
        XCTAssertEqual(clientTokens, [""])

        tokens.locked = false
        model.scenePhaseChanged(.active)
        XCTAssertTrue(model.hasToken)
        XCTAssertEqual(clientTokens, ["", "ghp_test"])
        XCTAssertNil(model.message, "the stale 'could not be read' banner goes")

        model.scenePhaseChanged(.active) // token in place: no new client
        XCTAssertEqual(clientTokens, ["", "ghp_test"])
    }

    /// No token stored at all: becoming active never makes a new client.
    func testActiveWithoutStoredTokenKeepsClient() {
        var made = 0
        let model = AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore([:]),
                             device: .current, biometry: AvailableBiometry()) { _ in
            made += 1
            return FakeVaultClient()
        }
        model.scenePhaseChanged(.active)
        XCTAssertFalse(model.hasToken)
        XCTAssertEqual(made, 1)
    }
}

/// A Keychain whose `WhenUnlocked` items can't be read until `locked` is false.
private final class LockedTokenStore: TokenStore, @unchecked Sendable {
    // @unchecked Sendable: only used on the main actor in these tests.
    var locked = true
    private let token: String
    private let throwsWhenLocked: Bool
    init(token: String, throwsWhenLocked: Bool) {
        self.token = token
        self.throwsWhenLocked = throwsWhenLocked
    }
    func load() throws -> String? {
        guard locked else { return token }
        if throwsWhenLocked { throw VaultError(HWError.message(errSecInteractionNotAllowed)) }
        return nil
    }
    func save(_ token: String) throws {}
    func clear() throws {}
}

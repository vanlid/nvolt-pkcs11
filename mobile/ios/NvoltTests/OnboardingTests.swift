import LocalAuthentication
import NvoltCore
import UIKit
import XCTest

@testable import Nvolt

/// rc2: machine naming on the Join screen and QR onboarding. The rules live
/// in Go (pkg/mobile naming.go / ParseLink); these tests pin the app's use of
/// them. The QR "scanner" is the `AppModel.scanned(_:)` seam: the camera only
/// hands it the decoded text.
@MainActor
final class OnboardingTests: XCTestCase {
    private var tokens: MemoryTokenStore!
    private var clientTokens: [String] = []
    private var fake: FakeVaultClient!

    /// Biometry seam: what `canEvaluatePolicy` would report.
    private struct StubBiometry: BiometryCheck {
        let problem: String?
        func unavailableReason() -> String? { problem }
        func confirm(reason: String) async throws {}
    }

    private func makeModel(token: String? = nil,
                           identities: [String: RepoIdentity] = [:],
                           deviceModel: String = "iPhone",
                           biometryProblem: String? = nil) throws -> AppModel {
        tokens = MemoryTokenStore()
        if let token { try tokens.save(token) }
        clientTokens = []
        let fake = FakeVaultClient()
        self.fake = fake
        return AppModel(tokens: tokens, hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(identities),
                        device: DeviceInfo(model: deviceModel),
                        biometry: StubBiometry(problem: biometryProblem)) { [weak self] t in
            self?.clientTokens.append(t)
            return fake
        }
    }

    private static let validRepo = "https://github.com/vanlid/qr-vault"
    private static let secret = "ghp_Secret123token"
    private static func link(token: String? = nil) -> String {
        "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault.git" + (token.map { "&token=\($0)" } ?? "")
    }

    // MARK: machine naming

    func testSuggestedNameUsesTheRepoPrefix() {
        // Shared first segment "acme-" -> acme-<device>; the device word is
        // UIDevice.model (UIDevice.name is only "iPhone" without a restricted
        // entitlement), sanitized by Go.
        let acme = ["acme-mac-AbC12_x", "acme-pc-9zY+1Qa"]
        XCTAssertEqual(MachineNaming.suggest(existing: acme, device: "iPhone"), "acme-iphone")
        XCTAssertEqual(MachineNaming.suggest(existing: acme, device: "iPad"), "acme-ipad")
        // No shared prefix (or only one machine): the CLI default m-<device>.
        XCTAssertEqual(MachineNaming.suggest(existing: [], device: "iPhone"), "m-iphone")
        XCTAssertEqual(MachineNaming.suggest(existing: ["acme-mac-AbC12_x"], device: "iPhone"), "m-iphone")
        XCTAssertEqual(MachineNaming.suggest(existing: ["acme-mac-1", "corp-pc-2"], device: "iPod touch"),
                       "m-ipod-touch")
    }

    func testDeviceWordComesFromTheModel() {
        XCTAssertEqual(DeviceInfo(model: "iPhone").label, "iphone")
        XCTAssertEqual(DeviceInfo(model: "iPad").label, "ipad")
        XCTAssertEqual(DeviceInfo(model: "iPod touch").label, "ipod-touch")
        XCTAssertEqual(DeviceInfo(model: "").label, "device", "Go's fallback for an empty label")
    }

    /// rc2 item 23 B: the app is native on the iPad (TARGETED_DEVICE_FAMILY
    /// "1,2"), so the live device word follows the idiom of the simulator the
    /// tests run on: "ipad" on an iPad, "iphone" on an iPhone.
    @MainActor
    func testLiveDeviceWordMatchesTheIdiom() {
        let expected = UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
        XCTAssertEqual(DeviceInfo.current.label, expected, "model \(UIDevice.current.model)")
        XCTAssertEqual(DeviceInfo.current.noun, expected == "ipad" ? "iPad" : "iPhone")
    }

    /// Regular width (iPad): content centered at most 720 pt wide, never
    /// less than the 20 pt list margin.
    func testReadableWidthMargin() {
        XCTAssertEqual(ReadableWidth.margin(width: 1376, maxWidth: 720), 328)
        XCTAssertEqual(ReadableWidth.margin(width: 744, maxWidth: 720), 20)
        XCTAssertEqual(ReadableWidth.margin(width: 0, maxWidth: 720), 20)
    }

    /// The device noun in the UI texts ("this iPad").
    func testDeviceNoun() {
        XCTAssertEqual(DeviceInfo(model: "iPhone").noun, "iPhone")
        XCTAssertEqual(DeviceInfo(model: "iPad").noun, "iPad")
        XCTAssertEqual(DeviceInfo(model: "iPod touch").noun, "iPod touch")
        XCTAssertEqual(DeviceInfo(model: "").noun, "device")
    }

    /// An iPad joined as `…-iphone-…` with hostname "iPhone" in rc1: the
    /// prefill and the hostname sent to Join now both come from the model.
    func testIPadPrefillAndHostname() async throws {
        let model = try makeModel(deviceModel: "iPad")
        await model.loadMachines("vanlid_new-vault")
        XCTAssertEqual(model.suggestedMachineName("vanlid_new-vault"), "acme-ipad")
        await model.join("vanlid_new-vault", name: "acme-ipad")
        let id = try XCTUnwrap(model.identities["vanlid_new-vault"]?.machineID)
        XCTAssertTrue(id.hasPrefix("acme-ipad-"), id)
        let me = try XCTUnwrap(model.machines["vanlid_new-vault"]?.first { $0.id == id })
        XCTAssertEqual(me.hostname, "ipad")
        XCTAssertEqual(fake.joinHostnames, ["ipad"])
    }

    // MARK: biometry pre-check (Join on a Mac without Touch ID failed after
    // the keys were created)

    func testJoinWithoutBiometryCreatesNothing() async throws {
        let model = try makeModel(biometryProblem: "biometry not available")
        await model.loadMachines("vanlid_new-vault")
        let machinesBefore = model.machines["vanlid_new-vault"]
        await model.join("vanlid_new-vault", name: "acme-iphone")
        XCTAssertEqual(fake.joinHostnames, [], "client.join (key creation, push) must not run")
        XCTAssertNil(model.identities["vanlid_new-vault"])
        XCTAssertEqual(model.machines["vanlid_new-vault"], machinesBefore)
        let m = try XCTUnwrap(model.message)
        XCTAssertEqual(m.kind, .error)
        XCTAssertTrue(m.text.contains("this device has no Face ID/Touch ID; it can never unlock"), m.text)
        XCTAssertTrue(m.text.contains("biometry not available"), m.text)
    }

    func testJoinWithBiometryProceeds() async throws {
        let model = try makeModel(biometryProblem: nil)
        await model.join("vanlid_new-vault", name: "acme-iphone")
        XCTAssertEqual(fake.joinHostnames, ["iphone"])
        XCTAssertNotNil(model.identities["vanlid_new-vault"])
    }

    func testBiometryReasonsAreNonSensitive() {
        XCTAssertEqual(LiveBiometryCheck.reason(LAError(.biometryNotAvailable)), "biometry not available")
        XCTAssertEqual(LiveBiometryCheck.reason(LAError(.biometryNotEnrolled)), "no face or fingerprint enrolled")
        XCTAssertEqual(LiveBiometryCheck.reason(LAError(.passcodeNotSet)), "no device passcode set")
        XCTAssertNil(LiveBiometryCheck.reason(NSError(domain: "other", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "anything else is not repeated"])))
    }

    func testNameValidationComesFromGo() {
        XCTAssertNil(MachineNaming.validationError("acme-iphone"))
        XCTAssertNotNil(MachineNaming.validationError(""), "empty name is refused in the UI")
        XCTAssertNotNil(MachineNaming.validationError("   "))
        for bad in ["a/b", "a\\b", "a..b", "a\u{7}b"] {
            XCTAssertNotNil(MachineNaming.validationError(bad), bad)
        }
    }

    func testMachineIDIsGoRule() throws {
        let spki = Data("some public key".utf8)
        let id = MachineNaming.machineID(name: "acme-iphone", spki: spki)
        XCTAssertEqual(id, MobileMachineID("acme-iphone", MobileFingerprint(spki)))
        XCTAssertTrue(id.hasPrefix("acme-iphone-"))
        XCTAssertEqual(id.count, "acme-iphone-".count + 7)
        XCTAssertNil(id.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\:")))
    }

    func testModelSuggestsFromLoadedMachines() async throws {
        let model = try makeModel()
        XCTAssertEqual(model.suggestedMachineName("vanlid_new-vault"), "m-iphone", "machines not loaded yet")
        await model.loadMachines("vanlid_new-vault")
        XCTAssertEqual(model.suggestedMachineName("vanlid_new-vault"), "acme-iphone")
    }

    func testJoinUsesTheEditedName() async throws {
        let model = try makeModel()
        await model.loadMachines("vanlid_new-vault")
        await model.join("vanlid_new-vault", name: "  my-phone ")
        XCTAssertNil(model.message?.text)
        let id = try XCTUnwrap(model.identities["vanlid_new-vault"]?.machineID)
        XCTAssertTrue(id.hasPrefix("my-phone-"), id)
        XCTAssertEqual(id.count, "my-phone-".count + 7)
        XCTAssertEqual(model.joinStatus("vanlid_new-vault"), .joined(machineID: id))
    }

    func testJoinRefusesAnInvalidName() async throws {
        let model = try makeModel()
        await model.join("vanlid_new-vault", name: "../evil")
        XCTAssertNil(model.identities["vanlid_new-vault"])
        XCTAssertEqual(model.message?.kind, .error)
    }

    /// rc1 phones joined as `<prefix>-iphone-<8 hex>`: the stored ID is used
    /// as is (never recomputed), so the Keychain items and the per-repo
    /// {machineID, blob} keep matching after the update.
    func testRC1IdentityIsUsedUnchanged() async throws {
        let legacy = FakeVaultClient.seededMachineID
        XCTAssertNil(MachineNaming.validationError(legacy))
        let model = try makeModel(identities: FakeVaultClient.seededIdentities)
        await model.loadMachines("vanlid_nvolt-test-vault")
        XCTAssertEqual(model.joinStatus("vanlid_nvolt-test-vault"), .joined(machineID: legacy))
        XCTAssertEqual(KeychainSealer.account(legacy), "nvolt-pq-" + legacy)
        XCTAssertEqual(SEClassicalKey.account(legacy), "nvolt-se-" + legacy)
        let ref = EnvRef(repo: "vanlid_nvolt-test-vault", project: "demo", env: "default")
        await model.reveal(ref, key: "API_KEY")
        XCTAssertEqual(model.revealed?.value, "s3cret-value-123")
    }

    // MARK: QR onboarding

    func testScanWithTokenWaitsForConfirmThenStores() async throws {
        let model = try makeModel(token: "old_token")
        await model.loadRepos()
        let before = model.repos
        model.startScan()
        XCTAssertTrue(model.scanning)

        model.scanned(Self.link(token: Self.secret))
        XCTAssertFalse(model.scanning)
        let link = try XCTUnwrap(model.pendingLink)
        XCTAssertEqual(link.repo, Self.validRepo, "canonical repo from Go")
        XCTAssertTrue(link.hasToken)
        // Nothing stored or cloned before confirm.
        XCTAssertEqual(try tokens.load(), "old_token")
        XCTAssertEqual(model.repos, before)
        XCTAssertEqual(clientTokens, ["old_token"])

        await model.confirmLink()
        XCTAssertNil(model.pendingLink)
        XCTAssertEqual(try tokens.load(), Self.secret)
        XCTAssertEqual(clientTokens.last, Self.secret, "client recreated with the new token")
        XCTAssertTrue(model.hasToken)
        XCTAssertTrue(model.repos.contains { $0.id == "vanlid_qr-vault" })
        XCTAssertFalse(model.message?.text.contains(Self.secret) ?? false)
    }

    /// Review 25.4 D-L2: the QR's token is stored only after the add
    /// succeeded. A QR whose vault ID does not match the repo is not added,
    /// and the stored token (and the client) stay as they were.
    func testFailedAddKeepsTheStoredToken() async throws {
        let model = try makeModel(token: "old_token")
        let other = "pqv1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        model.scanned("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault&vault=\(other)&token=\(Self.secret)")
        XCTAssertEqual(model.pendingLink?.hasToken, true)
        await model.confirmLink()
        XCTAssertTrue(model.message?.text.contains("does not match") ?? false, model.message?.text ?? "")
        XCTAssertFalse(model.repos.contains { $0.id == FakeVaultClient.signedRepoID }, "nothing added")
        XCTAssertEqual(try tokens.load(), "old_token", "the stored token is unchanged")
        XCTAssertEqual(clientTokens.last, "old_token", "the client runs with the stored token again")
        XCTAssertFalse(model.message?.text.contains(Self.secret) ?? false)

        // The same QR with the right vault ID: added, then the token is stored.
        model.scanned("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault"
            + "&vault=\(FakeVaultClient.signedVaultID)&token=\(Self.secret)")
        await model.confirmLink()
        XCTAssertEqual(try tokens.load(), Self.secret)
        XCTAssertEqual(clientTokens.last, Self.secret)
    }

    /// Review 25.4 D-N6: a scanned link (it may hold a token) does not wait
    /// in the background; `.inactive` (Control Center, a prompt) keeps it.
    func testScannedLinkDroppedInTheBackground() throws {
        let model = try makeModel(token: "old_token")
        model.scanned(Self.link(token: Self.secret))
        model.scenePhaseChanged(.inactive)
        XCTAssertNotNil(model.pendingLink)
        model.scenePhaseChanged(.background)
        XCTAssertNil(model.pendingLink)
        XCTAssertEqual(try tokens.load(), "old_token")
    }

    func testScanWithoutTokenKeepsTheStoredToken() async throws {
        let model = try makeModel(token: "old_token")
        model.scanned(Self.link())
        XCTAssertEqual(model.pendingLink?.hasToken, false)
        await model.confirmLink()
        XCTAssertEqual(try tokens.load(), "old_token")
        XCTAssertEqual(clientTokens, ["old_token"], "client not recreated")
        XCTAssertTrue(model.repos.contains { $0.id == "vanlid_qr-vault" })
    }

    func testCancelStoresNothing() async throws {
        let model = try makeModel()
        await model.loadRepos()
        let before = model.repos
        model.scanned(Self.link(token: Self.secret))
        XCTAssertNotNil(model.pendingLink)
        model.cancelOnboarding()
        XCTAssertNil(model.pendingLink)
        XCTAssertFalse(model.scanning)
        await model.confirmLink() // no pending link: no-op
        XCTAssertNil(try tokens.load())
        XCTAssertEqual(model.repos, before)
    }

    func testBadQRIsAStrictErrorWithoutStateChange() async throws {
        let bad = [
            "",
            "https://github.com/vanlid/qr-vault",
            "nvolt://add?repo=http%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault",
            "nvolt://add?repo=https%3A%2F%2Fgitlab.com%2Fvanlid%2Fqr-vault&token=\(Self.secret)",
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault&token=\(Self.secret)&x=1",
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault&token=bad-token!",
            "NVOLT://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault",
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fqr-vault&token=",
        ]
        for text in bad {
            let model = try makeModel(token: "old_token")
            model.startScan()
            model.scanned(text)
            XCTAssertNil(model.pendingLink, text)
            XCTAssertFalse(model.scanning)
            XCTAssertEqual(model.message?.kind, .error, text)
            XCTAssertFalse(model.message?.text.contains(Self.secret) ?? true, "error must not echo the token")
            XCTAssertEqual(try tokens.load(), "old_token")
            XCTAssertEqual(clientTokens, ["old_token"])
        }
    }

    func testLinkNeverPrintsItsToken() throws {
        let link = try OnboardingLink.parse(Self.link(token: Self.secret))
        XCTAssertEqual(link.token, Self.secret)
        for s in [String(describing: link), String(reflecting: link), "\(link)"] {
            XCTAssertFalse(s.contains(Self.secret), s)
        }
        XCTAssertNil(try OnboardingLink.parse(Self.link()).token)
    }
}

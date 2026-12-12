import UIKit
import XCTest

@testable import Nvolt

/// 25.3 app gaps compared with the CLI: new project / environment, rotate
/// (and resolving rotation pending), remove a machine everywhere, .env
/// import / copy. On the fake client; the Go rules themselves are tested in
/// pkg/mobile (manage_test.go, dotenv_test.go).
@MainActor
final class AppGapsTests: XCTestCase {
    private var fake: FakeVaultClient!

    private func makeModel() -> AppModel {
        let fake = FakeVaultClient()
        self.fake = fake
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(),
                        identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    private let repo = "vanlid_nvolt-test-vault"
    private var ref: EnvRef { EnvRef(repo: repo, project: "demo", env: "default") }
    private let mac = "acme-mac-AbC12_x"
    private let srv = "acme-srv-X25k9q1"

    override func tearDown() {
        UIPasteboard.general.items = []
        super.tearDown()
    }

    // MARK: names (Go's rules through NvoltCore)

    func testProjectAndEnvironmentNamesAreGos() {
        XCTAssertEqual(try VaultNaming.project("My Cool App!").get(), "my-cool-app")
        XCTAssertThrowsError(try VaultNaming.project("!!!").get())
        XCTAssertThrowsError(try VaultNaming.project("machines").get())
        XCTAssertNil(VaultNaming.environmentError("staging"))
        XCTAssertNotNil(VaultNaming.environmentError("a/b"))
        XCTAssertNotNil(VaultNaming.environmentError(".hidden"))
        XCTAssertNotNil(VaultNaming.environmentError(""))
    }

    // MARK: new project / environment

    func testCreateEnvironmentUnlocksPushesAndOpensKeys() async {
        let model = makeModel()
        await model.loadEnvs(repo, project: "demo")
        let ok = await model.createEnvironment(repo, project: "demo", environment: "staging")
        XCTAssertTrue(ok, model.message?.text ?? "")
        let new = EnvRef(repo: repo, project: "demo", env: "staging")
        XCTAssertTrue(model.isUnlocked(new), "the new key stays unlocked")
        XCTAssertEqual(model.envs[AppModel.envsKey(repo, "demo")], ["default", "prod", "staging"])
        XCTAssertEqual(model.path.last, .keys(new))
        XCTAssertEqual(fake.pushCount, 1, "pushed at once")
        XCTAssertEqual(fake.createCalls, ["demo/staging"])
        XCTAssertTrue(model.message?.text.hasPrefix("Created demo/staging") ?? false, model.message?.text ?? "")
        // secrets can be added right away, no unlock
        let saved = await model.save(new, key: "K", value: "v")
        XCTAssertTrue(saved)
    }

    func testCreateProject() async {
        let model = makeModel()
        let ok = await model.createEnvironment(repo, project: "web-app", environment: "default")
        XCTAssertTrue(ok)
        XCTAssertEqual(model.projects[repo], ["demo", "web-app"])
    }

    func testCreateExistingEnvironmentIsRefused() async {
        let model = makeModel()
        let ok = await model.createEnvironment(repo, project: "demo", environment: "default")
        XCTAssertFalse(ok)
        XCTAssertEqual(model.message?.kind, .error)
        XCTAssertTrue(model.message?.text.contains("already exists") ?? false, model.message?.text ?? "")
        XCTAssertEqual(fake.pushCount, 0)
    }

    func testCreateBadNameNeverReachesTheClient() async {
        let model = makeModel()
        let ok = await model.createEnvironment(repo, project: "demo", environment: "a/b")
        XCTAssertFalse(ok)
        XCTAssertTrue(fake.createCalls.isEmpty)
    }

    func testCreateWithoutJoinIsRefused() async {
        let model = makeModel()
        let ok = await model.createEnvironment("vanlid_new-vault", project: "app", environment: "x")
        XCTAssertFalse(ok)
        XCTAssertTrue(model.message?.text.contains("has not joined") ?? false)
        XCTAssertTrue(fake.createCalls.isEmpty)
    }

    func testCreatePushFailureKeepsPushNow() async {
        let model = makeModel()
        fake.failNextPush = "push: network is down"
        _ = await model.createEnvironment(repo, project: "demo", environment: "qa")
        XCTAssertEqual(model.message?.kind, .pushHint(repo: repo))
        XCTAssertEqual(model.unpushedCount(repo), AppModel.unpushedUnknown)
    }

    // MARK: rotate

    func testRotateResolvesRotationPending() async {
        let model = makeModel()
        await model.revoke(ref, machineIDs: [mac], rotate: false)
        XCTAssertEqual(model.rotationPending[ref]?.bannerText, "Rotation pending: \(mac)")
        let pushes = fake.pushCount
        await model.rotate(ref)
        XCTAssertNil(model.rotationPending[ref]?.bannerText)
        XCTAssertEqual(model.message?.text, "Rotated the key of demo/default and pushed")
        XCTAssertEqual(fake.rotateCalls, ["demo/default"])
        XCTAssertEqual(fake.pushCount, pushes + 1)
        XCTAssertTrue(model.isUnlocked(ref))
    }

    func testRotateUnlocksFirst() async {
        let model = makeModel()
        XCTAssertFalse(model.isUnlocked(ref))
        await model.rotate(ref)
        XCTAssertEqual(model.message?.kind, .info, model.message?.text ?? "")
        XCTAssertTrue(model.isUnlocked(ref))
    }

    func testRotateConfirmationText() {
        let t = RotateText.confirmation("demo/default")
        XCTAssertTrue(t.contains("re-encrypted") && t.contains("demo/default") && t.contains("Pushed"), t)
    }

    // MARK: remove machine

    func testRemoveMachineWithRotation() async {
        let model = makeModel()
        await model.startRemoveMachine(repo, machineID: mac)
        let plan = try? XCTUnwrap(model.removalPlan)
        XCTAssertEqual(plan?.envs.map(\.label), ["demo/default"])
        XCTAssertEqual(plan?.canRemove, true)
        XCTAssertEqual(plan?.canRotate, true)
        await model.confirmRemoveMachine(repo, rotate: true)
        XCTAssertNil(model.removalPlan)
        XCTAssertEqual(model.message?.text, "Removed \(mac) and rotated the key of demo/default; pushed")
        XCTAssertFalse(model.machines[repo]?.contains { $0.id == mac } ?? true)
        XCTAssertEqual(fake.removeCalls.last?.rotate, true)
        XCTAssertEqual(fake.removeCalls.last?.unlocked, true, "locked env: one Face ID")
        XCTAssertTrue(model.isUnlocked(ref), "kept unlocked with the new key")
        XCTAssertNil(model.rotationPending[ref]?.bannerText)
        XCTAssertEqual(fake.pushCount, 1)
    }

    func testRemoveMachineWithUnlockedEnvsAsksNoFaceID() async {
        let model = makeModel()
        await model.unlock(ref)
        await model.startRemoveMachine(repo, machineID: mac)
        await model.confirmRemoveMachine(repo, rotate: true)
        XCTAssertEqual(fake.removeCalls.last?.unlocked, false)
    }

    func testRemoveMachineWithoutRotationLeavesPending() async {
        let model = makeModel()
        await model.loadKeys(ref)
        await model.startRemoveMachine(repo, machineID: mac)
        await model.confirmRemoveMachine(repo, rotate: false)
        XCTAssertEqual(model.message?.text, "Removed \(mac) without rotating (rotation pending); pushed")
        XCTAssertEqual(model.rotationPending[ref]?.bannerText, "Rotation pending: \(mac)")
        // Review 25.4 D-M1: Go needs this device's keys without rotation too (like Revoke): one Face ID.
        XCTAssertEqual(fake.removeCalls.last?.unlocked, true, "one Face ID without rotation")
        XCTAssertFalse(model.isUnlocked(ref))
    }

    /// Review 25.4 D-M1 (prompt counter): removing a machine without rotation
    /// asks for exactly one Face ID, also when every environment is unlocked;
    /// cancelling it removes nothing.
    func testRemoveWithoutRotationAlwaysAsksOnce() async {
        let model = makeModel()
        await model.unlock(ref)
        let before = fake.promptCount
        await model.startRemoveMachine(repo, machineID: mac)
        await model.confirmRemoveMachine(repo, rotate: false)
        XCTAssertEqual(fake.promptCount, before + 1, "one Face ID, although demo/default is unlocked")
        XCTAssertEqual(fake.removeCalls.count, 1)
        XCTAssertTrue(model.message?.text.hasPrefix("Removed \(mac) without rotating") ?? false, model.message?.text ?? "")
    }

    /// The fake refuses nil device keys without rotation as Go does: the
    /// model never sends them (the error never shows).
    func testRemoveWithoutRotationNeverSendsNoKeys() async throws {
        let fake = FakeVaultClient()
        let id = try XCTUnwrap(FakeVaultClient.seededIdentities[repo])
        do {
            try await fake.removeMachine(repo, machineID: mac, identity: id, rotate: false, unlockReason: nil)
            XCTFail("Go refuses nil keys without rotation")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("this device's keys are required"), error.localizedDescription)
        }
    }

    /// With rotation and every affected environment unlocked: no Face ID (25.3, unchanged).
    func testRemoveWithRotationUnlockedCountsNoPrompt() async {
        let model = makeModel()
        await model.unlock(ref)
        let before = fake.promptCount
        await model.startRemoveMachine(repo, machineID: mac)
        await model.confirmRemoveMachine(repo, rotate: true)
        XCTAssertEqual(fake.promptCount, before)
    }

    /// Q15 "Full access required": a machine in an environment this device cannot open is not
    /// removable, with or without rotation; nothing changes.
    func testRemoveRefusedWithoutAccessToEveryEnv() async {
        let model = makeModel()
        fake.seedForeignEnv(repo, project: "web", env: "lx", machines: [mac, srv])
        await model.startRemoveMachine(repo, machineID: mac)
        let plan = model.removalPlan
        XCTAssertEqual(plan?.canRemove, false)
        XCTAssertEqual(plan?.canRotate, false)
        XCTAssertEqual(plan?.rotateReason, "")
        XCTAssertEqual(plan?.reason, "this device has no access to web/lx, so it cannot remove this machine: "
            + "remove it from a device or computer with access to every environment it is in")
        for rotate in [true, false] {
            await model.confirmRemoveMachine(repo, rotate: rotate)
        }
        XCTAssertTrue(fake.removeCalls.isEmpty, "nothing is removed")
    }

    func testRemoveOwnMachineIsRefusedInThePlan() async {
        let model = makeModel()
        await model.startRemoveMachine(repo, machineID: FakeVaultClient.seededMachineID)
        XCTAssertEqual(model.removalPlan?.canRemove, false)
        XCTAssertTrue(model.removalPlan?.reason.contains("own machine") ?? false)
    }

    func testRemoveLastHolderIsRefusedInThePlan() async {
        // srv holds demo/default with others; make it the only one on a new env.
        let model = makeModel()
        _ = await model.createEnvironment(repo, project: "demo", environment: "solo")
        await model.startRemoveMachine(repo, machineID: srv)
        XCTAssertEqual(model.removalPlan?.canRemove, true)
        await model.startRemoveMachine(repo, machineID: FakeVaultClient.seededMachineID)
        XCTAssertEqual(model.removalPlan?.canRemove, false)
    }

    func testRemoveTexts() {
        let plan = RemovalPlan(machineID: mac, hostname: "mac", envs: [.init(project: "demo", env: "default",
                                                                            label: "demo/default", lastHolder: false,
                                                                            canRotate: true)],
                               canRemove: true, reason: "", canRotate: true, rotateReason: "", managed: true)
        let r = RemoveText.confirmation(plan: plan, rotate: true)
        XCTAssertTrue(r.contains("rotated once") && r.contains("demo/default"), r)
        let n = RemoveText.confirmation(plan: plan, rotate: false)
        XCTAssertTrue(n.contains("NOT rotated") && n.contains("Rotation pending"), n)
        let none = RemovalPlan(machineID: mac, hostname: "", envs: [], canRemove: true, reason: "", canRotate: true,
                               rotateReason: "", managed: true)
        XCTAssertTrue(RemoveText.confirmation(plan: none, rotate: true).contains("no access to any environment"))
    }

    func testRemovalPlanDecodesGoJSON() throws {
        let json = #"{"machine_id":"x1","hostname":"h","envs":[{"project":"demo","env":"prod","label":"demo/prod","last_holder":false,"can_rotate":false}],"can_remove":true,"reason":"","can_rotate":false,"rotate_reason":"","managed":true}"#
        let p = try JSONDecoder().decode(RemovalPlan.self, from: Data(json.utf8))
        XCTAssertEqual(p.envs.first?.label, "demo/prod")
        XCTAssertFalse(p.canRotate)
        XCTAssertEqual(p.rotateReason, "")
        XCTAssertTrue(p.managed)
    }

    // MARK: .env

    private let dotenv = "# from a laptop\nexport NEW_ONE=\"a b\"\nAPI_KEY='replaced'\n"

    func testImportPreviewThenImport() async {
        let model = makeModel()
        model.path = [.keys(ref), .importDotEnv(ref)]
        let preview = await model.previewDotEnv(ref, text: dotenv)
        XCTAssertEqual(preview, DotEnvPreview(new: ["NEW_ONE"], replace: ["API_KEY"]))
        XCTAssertFalse(model.isUnlocked(ref), "the preview needs no unlock")
        let ok = await model.importDotEnv(ref, text: dotenv, count: 2)
        XCTAssertTrue(ok)
        XCTAssertEqual(model.path.last, .keys(ref), "back to the key list")
        XCTAssertEqual(model.keys[ref], ["API_KEY", "DB_URL", "NEW_ONE"])
        XCTAssertEqual(model.message?.kind, .pushHint(repo: repo))
        XCTAssertEqual(model.message?.text, "Imported 2 secret(s) into demo/default locally. Push to publish them.")
        await model.reveal(ref, key: "NEW_ONE")
        XCTAssertEqual(model.revealed?.value, "a b")
    }

    func testImportErrorNeverEchoesTheText() async {
        let model = makeModel()
        let preview = await model.previewDotEnv(ref, text: "A=1\nsupersecretvalue")
        XCTAssertNil(preview)
        XCTAssertEqual(model.message?.kind, .error)
        XCTAssertFalse(model.message?.text.contains("supersecret") ?? true)
        XCTAssertTrue(model.message?.text.contains("line 2") ?? false)
    }

    func testCopyDotEnvUsesTheExpiringLocalPasteboard() async {
        let model = makeModel()
        await model.copyDotEnv(ref)
        XCTAssertEqual(model.message?.text, "Copied 2 secret(s) of demo/default as .env. The clipboard clears in 60 s.")
        XCTAssertTrue(model.isUnlocked(ref))
        XCTAssertEqual(UIPasteboard.general.string, "API_KEY=s3cret-value-123\nDB_URL=postgres://fake\n")
        XCTAssertFalse(model.message?.text.contains("s3cret") ?? true, "the banner never shows a value")
        XCTAssertNil(model.revealed, "nothing is shown")
    }

    func testCopyDotEnvDroppedWhenBackgrounded() async {
        let model = makeModel()
        UIPasteboard.general.items = []
        fake.unlockGate = { @MainActor in model.scenePhaseChanged(.background) }
        await model.copyDotEnv(ref)
        XCTAssertNil(UIPasteboard.general.string)
    }
}

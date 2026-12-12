import NvoltCore
import XCTest

@testable import Nvolt

/// rc2 items 10 (sync feedback from Go's SyncWithSummary/SyncMessage) and 11
/// (Grant screen from Go's ListAccess, Rewrap) against the fake client.
@MainActor
final class AccessSyncTests: XCTestCase {
    private let fake = FakeVaultClient()

    private func makeModel() -> AppModel {
        let fake = self.fake
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    private let repo = "vanlid_nvolt-test-vault"
    private var ref: EnvRef { EnvRef(repo: repo, project: "demo", env: "default") }

    // MARK: item 10

    func testSyncMessageIsGoText() {
        XCTAssertEqual(SyncText.message(#"{"pulled":2,"head":"grant x","local_unpushed":0}"#),
                       MobileSyncMessage(#"{"pulled":2,"head":"grant x","local_unpushed":0}"#))
        XCTAssertEqual(SyncText.message(#"{"pulled":0,"head":"","local_unpushed":0}"#), "Already up to date")
        XCTAssertEqual(SyncText.message(#"{"pulled":0,"head":"","local_unpushed":3}"#),
                       "Already up to date · 3 local change(s) not pushed")
    }

    func testSyncShowsWhatHappened() async {
        let model = makeModel()
        await model.sync(repo)
        XCTAssertEqual(model.message?.kind, .info)
        XCTAssertEqual(model.message?.text, "Updated: 2 new change(s) (latest: add machine acme-laptop-Lp0p+x1)")
        await model.sync(repo)
        XCTAssertEqual(model.message?.text, "Already up to date")
        await model.reveal(ref, key: "API_KEY") // unlock
        _ = await model.save(ref, key: "NEW", value: "v")
        await model.sync(repo)
        XCTAssertEqual(model.message?.text, "Already up to date · 1 local change(s) not pushed")
        await model.push(repo)
        await model.sync(repo)
        XCTAssertEqual(model.message?.text, "Already up to date")
        XCTAssertNotEqual(model.message?.text, "Up to date")
    }

    /// rc2 UX: the toolbar Push of the lower screens shows only while local
    /// changes wait (count from the sync summary, unknown after a local edit).
    func testUnpushedDrivesToolbarPush() async {
        let model = makeModel()
        await model.sync(repo)
        XCTAssertEqual(model.unpushedCount(repo), 0)
        XCTAssertNil(model.unpushedHint(repo))
        await model.reveal(ref, key: "API_KEY") // unlock
        _ = await model.save(ref, key: "NEW", value: "v")
        XCTAssertEqual(model.unpushedCount(repo), AppModel.unpushedUnknown)
        XCTAssertEqual(model.unpushedHint(repo), "Local changes not pushed")
        await model.sync(repo)
        XCTAssertEqual(model.unpushedCount(repo), 1)
        XCTAssertEqual(model.unpushedHint(repo), "1 local change(s) not pushed")
        await model.push(repo)
        XCTAssertEqual(model.message?.text, "Pushed")
        XCTAssertEqual(model.unpushedCount(repo), 0)
        XCTAssertNil(model.unpushedHint(repo))
    }

    func testOpeningARepoShowsTheSyncMessage() async {
        let model = makeModel()
        await model.openRepo(repo)
        XCTAssertEqual(model.message?.text, "Updated: 2 new change(s) (latest: add machine acme-laptop-Lp0p+x1)")
        XCTAssertNotNil(model.projects[repo])
    }

    func testSyncErrorsStillClassified() async {
        let model = makeModel()
        await model.sync("vanlid_broken-token")
        XCTAssertEqual(model.message?.kind, .token)
    }

    // MARK: item 11

    func testAccessDecodesGoJSON() throws {
        let json = #"[{"id":"a-1","hostname":"h","key_type":"p256","has_pq":true,"has_access":true,"#
            + #""wrap_scheme":"v1","can_grant":false,"can_rewrap":true,"reason":"has access"}]"#
        let a = try XCTUnwrap(JSONDecoder().decode([AccessInfo].self, from: Data(json.utf8)).first)
        XCTAssertEqual(a.id, "a-1")
        XCTAssertTrue(a.hasAccess)
        XCTAssertEqual(a.wrapScheme, "v1")
        XCTAssertTrue(a.canRewrap)
        XCTAssertFalse(a.canGrant)
        XCTAssertEqual(a.accessLabel, "has access (v1)")
        let v2 = AccessInfo(id: "b", hostname: "", keyType: "p256", hasPQ: true, hasAccess: true, wrapScheme: "v2",
                            canGrant: false, canRewrap: false, reason: "has access")
        XCTAssertEqual(v2.accessLabel, "has access (hybrid v2)")
        XCTAssertEqual(a.classicalAlg, "", "older cores send no classical_alg")
    }

    /// A10: listings and OwnMachine carry protection tags; older cores none.
    func testProtectionTagsDecode() throws {
        let m = try JSONDecoder().decode([MachineInfo].self, from: Data(
            #"[{"id":"p","hostname":"h","key_type":"p256","has_pq":true,"tags":["hw","pq:keychain"]},{"id":"o","hostname":"h"}]"#.utf8))
        XCTAssertEqual(m[0].tags, ["hw", "pq:keychain"])
        XCTAssertEqual(m[1].tags, [])
        XCTAssertEqual(formatTags(m[0].tags), "[hw, pq:keychain]")
        XCTAssertEqual(formatTags(m[1].tags), "")
        let a = try XCTUnwrap(JSONDecoder().decode([AccessInfo].self, from: Data(
            #"[{"id":"a","hostname":"h","key_type":"rsa","tags":["tpm","pq:tpm"]}]"#.utf8)).first)
        XCTAssertEqual(a.tags, ["tpm", "pq:tpm"])
        let own = try JSONDecoder().decode(OwnMachine.self, from: Data(
            #"{"id":"x","code":"C","link":"l","tags":["hw","pq:keychain"]}"#.utf8))
        XCTAssertEqual(own.tags, ["hw", "pq:keychain"])
    }

    /// rc2: ListAccess sends `classical_alg` (keytype.SchemeFor) and
    /// wrap_scheme "classical"; the label names both.
    func testAccessLabelShowsClassicalScheme() throws {
        let json = #"[{"id":"a","hostname":"h","key_type":"p256","has_pq":true,"has_access":true,"wrap_scheme":"v2","#
            + #""classical_alg":"p256-ecdh","can_grant":false,"can_rewrap":false,"reason":"has access"},"#
            + #"{"id":"b","hostname":"h","key_type":"x25519","has_pq":false,"has_access":true,"wrap_scheme":"classical","#
            + #""classical_alg":"x25519","can_grant":false,"can_rewrap":false,"reason":"has access"},"#
            + #"{"id":"c","hostname":"h","key_type":"rsa","has_pq":true,"has_access":true,"wrap_scheme":"v1","#
            + #""classical_alg":"rsa-oaep-sha256","can_grant":false,"can_rewrap":true,"reason":"has access"},"#
            + #"{"id":"d","hostname":"h","key_type":"p521","has_pq":true,"has_access":false,"wrap_scheme":"","#
            + #""classical_alg":"p521-ecdh","can_grant":true,"can_rewrap":false,"reason":""}]"#
        let list = try JSONDecoder().decode([AccessInfo].self, from: Data(json.utf8))
        XCTAssertEqual(list.map(\.classicalAlg), ["p256-ecdh", "x25519", "rsa-oaep-sha256", "p521-ecdh"])
        XCTAssertEqual(list[0].accessLabel, "has access (hybrid v2, p256-ecdh)")
        XCTAssertEqual(list[1].accessLabel, "has access (classical-v1, x25519)")
        XCTAssertEqual(list[2].accessLabel, "has access (v1, rsa-oaep-sha256)")
        XCTAssertEqual(list[3].schemeLabel, "p521-ecdh")
        // Without classical_alg (older core): the scheme alone.
        let old = AccessInfo(id: "e", hostname: "", keyType: "x25519", hasPQ: false, hasAccess: true,
                             wrapScheme: "classical", canGrant: false, canRewrap: false, reason: "has access")
        XCTAssertEqual(old.accessLabel, "has access (classical-v1)")
    }

    func testFakeAccessCarriesClassicalAlg() async throws {
        let model = makeModel()
        await model.loadAccess(ref)
        let list = try XCTUnwrap(model.access[ref])
        let mac = try XCTUnwrap(list.first { $0.id == "acme-mac-AbC12_x" })
        XCTAssertEqual(mac.classicalAlg, "rsa-oaep-sha256")
        XCTAssertEqual(mac.accessLabel, "has access (v1, rsa-oaep-sha256)")
        let laptop = try XCTUnwrap(list.first { $0.id == "acme-laptop-Lp0p+x1" })
        XCTAssertEqual(laptop.classicalAlg, "p256-ecdh")
        let srv = try XCTUnwrap(list.first { $0.id == "acme-srv-X25k9q1" })
        XCTAssertEqual(srv.accessLabel, "has access (classical-v1, x25519)")
        XCTAssertFalse(srv.canRewrap, "no ML-KEM: nothing to re-wrap to")
    }

    func testAccessListOrderAndStates() async throws {
        let model = makeModel()
        await model.loadAccess(ref)
        let list = try XCTUnwrap(model.access[ref])
        // Grantable first, then refused, then granted (Go's order); own machine hidden.
        XCTAssertEqual(list.map(\.id), ["acme-laptop-Lp0p+x1", "acme-pc-NoPQ123", "acme-mac-AbC12_x", "acme-srv-X25k9q1"])
        XCTAssertTrue(list[0].canGrant)
        XCTAssertFalse(list[1].canGrant)
        XCTAssertTrue(list[1].reason.contains("pqvolt machine upgrade"), list[1].reason)
        XCTAssertTrue(list[2].hasAccess)
        XCTAssertTrue(list[2].canRewrap)
    }

    func testGrantMovesMachineToHasAccess() async throws {
        let model = makeModel()
        let pushes = fake.pushCount
        await model.grant(ref, machineID: "acme-laptop-Lp0p+x1")
        XCTAssertEqual(model.message?.kind, .pushHint(repo: ref.repo), model.message?.text ?? "")
        XCTAssertEqual(model.message?.text, "Granted acme-laptop-Lp0p+x1 on \(ref.title) locally. Push to publish it.")
        XCTAssertEqual(fake.pushCount, pushes, "grant stays local until Push (as on Android)")
        XCTAssertEqual(model.unpushedCount(ref.repo), AppModel.unpushedUnknown)
        let laptop = try XCTUnwrap(model.access[ref]?.first { $0.id == "acme-laptop-Lp0p+x1" })
        XCTAssertTrue(laptop.hasAccess)
        XCTAssertEqual(laptop.wrapScheme, "v2")
        XCTAssertFalse(laptop.canGrant)
    }

    func testRewrapUnlocksAndUpgradesTheWrap() async throws {
        let model = makeModel()
        XCTAssertFalse(model.isUnlocked(ref))
        await model.rewrap(ref, machineID: "acme-mac-AbC12_x")
        XCTAssertEqual(model.message?.kind, .info, model.message?.text ?? "")
        XCTAssertTrue(model.message?.text.contains("Re-wrapped acme-mac-AbC12_x as v2") ?? false)
        XCTAssertTrue(model.isUnlocked(ref), "rewrap needs the environment unlocked, as grant")
        let mac = try XCTUnwrap(model.access[ref]?.first { $0.id == "acme-mac-AbC12_x" })
        XCTAssertEqual(mac.wrapScheme, "v2")
        XCTAssertFalse(mac.canRewrap)
    }
}

/// S5 Task 7 (signed vaults, 25.4): a grant vouches only after the
/// confirmation; pending machines can be vouched for; removed ones are
/// refused with the CLI hint; no extra Face ID once unlocked (fake client).
@MainActor
final class SignedGrantTests: XCTestCase {
    private let fake = FakeVaultClient()
    private let repo = FakeVaultClient.signedRepoID
    private var ref: EnvRef { EnvRef(repo: repo, project: "app", env: "default") }
    private let pc = "acme-pc-9zY+1Qa"
    private let laptop = "acme-laptop-Lp0p+x1"
    private let old = "acme-oldphone-R3m0v3d"

    override func setUp() async throws {
        try await super.setUp()
        fake.seedSignedRepo(pinned: true)
    }

    private func makeModel() -> AppModel {
        let fake = self.fake
        var ids = FakeVaultClient.seededIdentities
        ids[repo] = FakeVaultClient.seededSignedIdentity
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(ids),
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    func testNonMemberShowsVouchDialogFirst() async {
        let model = makeModel()
        await model.loadAccess(ref)
        XCTAssertEqual(model.access[ref]?.first { $0.id == pc }?.memberStatus, "not-member")
        model.startApprove(ref, machineID: pc)
        XCTAssertNotNil(model.approval)
        await model.confirmApprove()
        let v = try? XCTUnwrap(model.pendingVouch)
        XCTAssertEqual(v?.kind, .grant)
        XCTAssertEqual(v?.info.id, pc)
        XCTAssertEqual(v?.info.signingFP, FakeVaultClient.newSigningFP)
        XCTAssertFalse(v?.info.publicKeyFP.isEmpty ?? true)
        XCTAssertFalse(v?.info.pqFP.isEmpty ?? true)
        XCTAssertEqual(VouchText.title(pc), "Vouch for \(pc)?")
        XCTAssertTrue(fake.recordedAllowVouch.isEmpty, "nothing granted before the confirmation")
        XCTAssertEqual(fake.unlockCount, 0, "no Face ID before the confirmation")
    }

    /// Review 25.4: the vouch dialog shows the record's code (v2: it covers
    /// the signing key) and "Vouch and grant" passes the code the user
    /// compared with the device.
    func testVouchAndGrantPassesTheConfirmedCode() async {
        let model = makeModel()
        await model.loadAccess(ref)
        let code = FakeVaultClient.codes[pc]!
        model.startApprove(ref, machineID: pc)
        XCTAssertEqual(model.approval?.code, code)
        await model.confirmApprove()
        XCTAssertEqual(model.pendingVouch?.code, code)
        XCTAssertEqual(model.pendingVouch?.info.code, code)
        XCTAssertEqual(model.pendingVouch?.scanned, false, "compared by eye")
        await model.confirmVouch()
        XCTAssertEqual(fake.recordedCodes, [code])
        XCTAssertEqual(fake.recordedAllowVouch, [true])
    }

    /// A matching scan of the device's machine QR leads to the dialog with
    /// "scanned"; the scanned code is the one passed.
    func testScanMatchThenVouchPassesScannedCode() async {
        let model = makeModel()
        await model.loadAccess(ref)
        let code = FakeVaultClient.codes[pc]!
        model.approveByScan(ref, machineID: pc)
        model.machineScanned("nvolt://machine?id=acme-pc-9zY%2B1Qa&fp=\(code)")
        XCTAssertEqual(model.approval?.result, .match)
        await model.confirmApprove()
        XCTAssertEqual(model.pendingVouch?.scanned, true)
        await model.confirmVouch()
        XCTAssertEqual(fake.recordedCodes, [code])
    }

    /// The machine file changed after the user compared the code: the dialog
    /// is not shown (GrantInfo has another code) and nothing is granted.
    func testRecordChangedBeforeTheDialogRefuses() async {
        let model = makeModel()
        await model.loadAccess(ref)
        model.startApprove(ref, machineID: pc)
        fake.setRecordCode(pc, FakeVaultClient.otherCode)
        await model.confirmApprove()
        XCTAssertNil(model.pendingVouch)
        XCTAssertNil(model.approval)
        XCTAssertEqual(model.message?.text, VouchText.codeChanged(pc))
        XCTAssertTrue(fake.recordedAllowVouch.isEmpty)
    }

    /// The machine file changed while the dialog was up: Go refuses the
    /// vouch (ErrApproval) and nothing is granted.
    func testRecordChangedUnderTheDialogIsRefusedByGo() async {
        let model = makeModel()
        await model.loadAccess(ref)
        model.startApprove(ref, machineID: pc)
        await model.confirmApprove()
        XCTAssertNotNil(model.pendingVouch)
        fake.setRecordCode(pc, FakeVaultClient.otherCode)
        await model.confirmVouch()
        XCTAssertTrue(model.message?.text.contains("not the confirmed") ?? false, model.message?.text ?? "")
        XCTAssertEqual(model.message?.kind, .unverified)
        await model.loadAccess(ref)
        XCTAssertEqual(model.access[ref]?.first { $0.id == pc }?.hasAccess, false)
    }

    /// D-N3: a refreshed access list with another code for the machine:
    /// Grant from the approval sheet refuses.
    func testApprovalRefusedWhenTheListedCodeChanged() async {
        let model = makeModel()
        await model.loadAccess(ref)
        model.startApprove(ref, machineID: laptop)
        fake.setRecordCode(laptop, FakeVaultClient.otherCode)
        await model.loadAccess(ref)
        await model.confirmApprove()
        XCTAssertEqual(model.message?.text, VouchText.codeChanged(laptop))
        XCTAssertTrue(fake.recordedAllowVouch.isEmpty, "nothing granted")
    }

    func testCancelVouchCallsNothing() async {
        let model = makeModel()
        await model.loadAccess(ref)
        model.startApprove(ref, machineID: pc)
        await model.confirmApprove()
        model.cancelVouch()
        XCTAssertNil(model.pendingVouch)
        XCTAssertTrue(fake.recordedAllowVouch.isEmpty)
        XCTAssertEqual(fake.unlockCount, 0)
        XCTAssertEqual(model.access[ref]?.first { $0.id == pc }?.hasAccess, false)
    }

    func testVouchAndGrantPassesAllowVouchOnce() async {
        let model = makeModel()
        await model.loadAccess(ref)
        model.startApprove(ref, machineID: pc)
        await model.confirmApprove()
        await model.confirmVouch()
        XCTAssertEqual(fake.recordedAllowVouch, [true])
        XCTAssertEqual(model.message?.text, "Granted \(pc) on app/default locally. Push to publish it.")
        XCTAssertEqual(model.access[ref]?.first { $0.id == pc }?.memberStatus, "member")
        XCTAssertEqual(model.access[ref]?.first { $0.id == pc }?.hasAccess, true)
    }

    func testPendingOrMemberGrantNeverVouches() async {
        let model = makeModel()
        await model.loadAccess(ref)
        model.startApprove(ref, machineID: laptop)
        await model.confirmApprove()
        XCTAssertNil(model.pendingVouch, "no dialog for a pending member")
        XCTAssertEqual(fake.recordedAllowVouch, [false])
    }

    func testRemovedMachineCannotBeGranted() async {
        let model = makeModel()
        await model.loadAccess(ref)
        let row = model.access[ref]?.first { $0.id == old }
        XCTAssertEqual(row?.memberStatus, "removed")
        XCTAssertEqual(row?.canGrant, false)
        model.startApprove(ref, machineID: old)
        XCTAssertNil(model.approval)
        XCTAssertEqual(VouchText.removedHint(old), "Removed. Re-admit it from a computer: pqvolt machine grant \(old) --readmit")
    }

    func testVouchPendingMachine() async {
        let model = makeModel()
        await model.loadAccess(ref)
        await model.startVouch(ref, machineID: laptop)
        XCTAssertEqual(model.pendingVouch?.kind, .vouch)
        XCTAssertEqual(model.pendingVouch?.info.signingFP, FakeVaultClient.pendingSigningFP)
        XCTAssertTrue(fake.vouchCalls.isEmpty)
        XCTAssertEqual(model.pendingVouch?.code, FakeVaultClient.codes[laptop])
        await model.confirmVouch()
        XCTAssertEqual(fake.vouchCalls, [laptop])
        XCTAssertEqual(fake.recordedCodes, [FakeVaultClient.codes[laptop]!], "the code the dialog showed")
        XCTAssertEqual(model.message?.text, "Vouched for \(laptop) locally. Push to publish it.")
        XCTAssertEqual(model.message?.kind, .pushHint(repo: repo))
        XCTAssertTrue(fake.recordedAllowVouch.isEmpty, "a vouch is not a grant")
    }

    /// Spec 7: once the environment is unlocked, grant and vouch need no Face ID.
    func testNoExtraPromptWhenUnlocked() async {
        let model = makeModel()
        await model.unlock(ref)
        XCTAssertEqual(fake.unlockCount, 1)
        await model.loadAccess(ref)
        await model.startVouch(ref, machineID: laptop)
        await model.confirmVouch()
        model.startApprove(ref, machineID: pc)
        await model.confirmApprove()
        await model.confirmVouch()
        XCTAssertEqual(fake.vouchCalls, [laptop])
        XCTAssertEqual(fake.recordedAllowVouch, [true])
        XCTAssertEqual(fake.unlockCount, 1, "no second unlock")
    }

    func testUnsignedGrantUnchanged() async {
        let model = makeModel()
        let plain = EnvRef(repo: "vanlid_nvolt-test-vault", project: "demo", env: "default")
        await model.loadAccess(plain)
        model.startApprove(plain, machineID: "acme-laptop-Lp0p+x1")
        await model.confirmApprove()
        XCTAssertNil(model.pendingVouch)
        XCTAssertTrue(fake.recordedAllowVouch.isEmpty, "unsigned vaults call Grant, never GrantSigned")
        XCTAssertEqual(model.message?.text, "Granted acme-laptop-Lp0p+x1 on demo/default locally. Push to publish it.")
    }

    /// 25.3 Remove machine in a signed vault: the removal record and the
    /// rotation-pending entry are signed, so without rotation it still asks
    /// for this device's keys unless the environments are unlocked.
    func testSignedRemoveWithoutRotationUnlocksOnlyWhenNeeded() async {
        let model = makeModel()
        await model.openRepo(repo)
        await model.startRemoveMachine(repo, machineID: "acme-mac-AbC12_x")
        await model.confirmRemoveMachine(repo, rotate: false)
        XCTAssertEqual(fake.removeCalls.last?.unlocked, true, "signed: the keys are needed to sign")

        let again = makeModel()
        await again.openRepo(repo)
        await again.unlock(ref)
        await again.startRemoveMachine(repo, machineID: "acme-laptop-Lp0p+x1")
        XCTAssertNotNil(again.removalPlan)
        await again.confirmRemoveMachine(repo, rotate: false)
        XCTAssertEqual(fake.removeCalls.last?.unlocked, false, "an unlocked environment signs: no Face ID")
    }
}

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

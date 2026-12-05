import NvoltCore
import XCTest

@testable import Nvolt

/// rc2 items 10 (sync feedback from Go's SyncWithSummary/SyncMessage) and 11
/// (Grant screen from Go's ListAccess, Rewrap) against the fake client.
@MainActor
final class AccessSyncTests: XCTestCase {
    private func makeModel() -> AppModel {
        let fake = FakeVaultClient()
        return AppModel(tokens: MemoryTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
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
    }

    func testAccessListOrderAndStates() async throws {
        let model = makeModel()
        await model.loadAccess(ref)
        let list = try XCTUnwrap(model.access[ref])
        // Grantable first, then refused, then granted (Go's order); own machine hidden.
        XCTAssertEqual(list.map(\.id), ["acme-laptop-Lp0p+x1", "acme-pc-NoPQ123", "acme-mac-AbC12_x"])
        XCTAssertTrue(list[0].canGrant)
        XCTAssertFalse(list[1].canGrant)
        XCTAssertTrue(list[1].reason.contains("nvolt machine upgrade"), list[1].reason)
        XCTAssertTrue(list[2].hasAccess)
        XCTAssertTrue(list[2].canRewrap)
    }

    func testGrantMovesMachineToHasAccess() async throws {
        let model = makeModel()
        await model.grant(ref, machineID: "acme-laptop-Lp0p+x1")
        XCTAssertEqual(model.message?.kind, .info)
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

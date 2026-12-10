import XCTest

@testable import Nvolt

/// rc2 items 12 (revoke with/without rotation, rotation pending) and 13
/// (About: attribution, link, bundled LICENSE).
@MainActor
final class RevokeAboutTests: XCTestCase {
    private var fake: FakeVaultClient!

    private func makeModel() -> AppModel {
        let fake = FakeVaultClient()
        self.fake = fake
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    private let repo = "vanlid_nvolt-test-vault"
    private var ref: EnvRef { EnvRef(repo: repo, project: "demo", env: "default") }
    private let mac = "acme-mac-AbC12_x"
    private let laptop = "acme-laptop-Lp0p+x1"

    // MARK: item 12

    func testRotationStatusDecodesGoJSON() throws {
        let json = #"{"pending":true,"removed":[{"machine_id":"a-1","removed_at":"2026-12-05T10:00:00Z","removed_by":"b-2"}]}"#
        let s = try JSONDecoder().decode(RotationStatus.self, from: Data(json.utf8))
        XCTAssertTrue(s.pending)
        XCTAssertEqual(s.removed.map(\.machineID), ["a-1"])
        XCTAssertEqual(s.removed.first?.removedBy, "b-2")
        XCTAssertEqual(s.bannerText, "Rotation pending: a-1")
        XCTAssertNil(RotationStatus(pending: false, removed: []).bannerText)
    }

    func testRevokeWithRotationUnlocksRemovesAndPushes() async throws {
        let model = makeModel()
        await model.loadAccess(ref)
        XCTAssertFalse(model.isUnlocked(ref))
        await model.revoke(ref, machineIDs: [mac], rotate: true)
        XCTAssertEqual(model.message?.kind, .info, model.message?.text ?? "")
        XCTAssertEqual(model.message?.text, "Revoked \(mac) on demo/default, rotated its key and pushed")
        XCTAssertTrue(model.isUnlocked(ref), "one unlock; stays unlocked with the new key")
        XCTAssertFalse(model.access[ref]?.contains { $0.id == mac && $0.hasAccess } ?? true)
        XCTAssertEqual(fake.revokeCalls.last?.rotate, true)
        XCTAssertNil(model.rotationPending[ref]?.bannerText)
        XCTAssertEqual(fake.pushCount, 1)
    }

    func testRevokeWithoutRotationLeavesPendingUntilARotatingRevoke() async throws {
        let model = makeModel()
        await model.revoke(ref, machineIDs: [mac], rotate: false)
        XCTAssertEqual(model.message?.text, "Revoked \(mac) on demo/default without rotating (rotation pending) and pushed")
        XCTAssertEqual(model.rotationPending[ref]?.bannerText, "Rotation pending: \(mac)")
        // Still shown after a sync and after reloading the key list.
        await model.sync(repo)
        XCTAssertEqual(model.rotationPending[ref]?.bannerText, "Rotation pending: \(mac)")
        await model.loadKeys(ref)
        XCTAssertEqual(model.rotationPending[ref]?.bannerText, "Rotation pending: \(mac)")
        // A rotating revoke clears it.
        await model.grant(ref, machineID: laptop)
        await model.revoke(ref, machineIDs: [laptop], rotate: true)
        XCTAssertNil(model.rotationPending[ref]?.bannerText)
    }

    func testRevokeRefusalIsShownVerbatim() async throws {
        let model = makeModel()
        await model.revoke(ref, machineIDs: ["acme-pc-NoPQ123"], rotate: true)
        XCTAssertEqual(model.message?.kind, .error)
        XCTAssertEqual(model.message?.text, "revoke: machine acme-pc-NoPQ123 has no access to default")
        XCTAssertEqual(fake.pushCount, 0, "nothing pushed after a refusal")
    }

    func testRevokePushFailureKeepsPushNow() async throws {
        let model = makeModel()
        fake.failNextPush = "push: network is down"
        await model.revoke(ref, machineIDs: [mac], rotate: true)
        XCTAssertEqual(model.message?.kind, .pushHint(repo: repo))
        XCTAssertTrue(model.message?.text.contains("network is down") ?? false)
    }

    func testConfirmationTextsSayWhatHappens() {
        let rotate = RevokeText.confirmation(ids: [mac], env: "demo/default", rotate: true)
        XCTAssertTrue(rotate.contains("rotated"), rotate)
        let keep = RevokeText.confirmation(ids: [mac], env: "demo/default", rotate: false)
        XCTAssertTrue(keep.contains("still know the old key until you rotate"), keep)
        XCTAssertTrue(keep.contains(mac))
    }

    // MARK: item 13

    func testAttributionText() {
        XCTAssertEqual(About.attribution,
                       "pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.")
        XCTAssertFalse(About.attribution.contains("fork of"))
        XCTAssertEqual(About.repoURL.absoluteString, "https://github.com/pqvolt/pqvolt")
    }

    func testBundledLicenseIsTheRepoLicense() throws {
        let text = try XCTUnwrap(About.licenseText())
        XCTAssertTrue(text.contains("Copyright (c) 2025 nvolt.io"))
        XCTAssertTrue(text.contains("Portions Copyright (c) 2025-2026 vanlid"))
        XCTAssertTrue(text.contains("Commons Clause"))
        XCTAssertTrue(text.hasPrefix("MIT License with Commons Clause"))
    }
}

import XCTest

@testable import Nvolt

/// S5 Task 6: unverified files of a signed vault are listed with a marker
/// and Go's reason, never revealed or edited; the rest of the list works;
/// unsigned vaults are unchanged (fake client).
@MainActor
final class UnverifiedTests: XCTestCase {
    private let fake = FakeVaultClient()
    private let repo = FakeVaultClient.signedRepoID
    private var ref: EnvRef { EnvRef(repo: repo, project: "app", env: "default") }

    private func makeModel() -> AppModel {
        let fake = self.fake
        var ids = FakeVaultClient.seededIdentities
        ids[repo] = FakeVaultClient.seededSignedIdentity
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(ids),
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    func testUnverifiedKeyIsMarkedWithItsProblem() async {
        fake.seedSignedRepo(pinned: true)
        let model = makeModel()
        await model.loadKeys(ref)
        XCTAssertEqual(model.keys[ref], ["API_KEY", "FORGED"], "the list stays usable")
        XCTAssertEqual(model.unverifiedProblem(ref, key: "FORGED"), FakeVaultClient.forgedProblem)
        XCTAssertNil(model.unverifiedProblem(ref, key: "API_KEY"))
        XCTAssertNil(model.message)
    }

    func testUnverifiedKeyIsNeverRevealedOrEdited() async {
        fake.seedSignedRepo(pinned: true)
        let model = makeModel()
        await model.loadKeys(ref)
        await model.reveal(ref, key: "FORGED")
        XCTAssertNil(model.revealed)
        XCTAssertEqual(model.message?.kind, .unverified)
        XCTAssertEqual(model.message?.text, FakeVaultClient.forgedProblem)
        XCTAssertEqual(fake.unlockCount, 0, "refused before any unlock (no Face ID)")
        XCTAssertNil(model.edit(ref, key: "FORGED"))
        // The others reveal normally.
        await model.reveal(ref, key: "API_KEY")
        XCTAssertEqual(model.revealed?.value, "signed-value-1")
    }

    func testRevealErrorFromGoIsUnverifiedAndUnchanged() async {
        fake.seedSignedRepo(pinned: true)
        let model = makeModel()
        // The list was loaded before the forged file arrived: Go refuses at reveal.
        fake.unverifiedKeys = [:]
        await model.loadKeys(ref)
        fake.unverifiedKeys = ["\(repo)/app/default/API_KEY": "signed vault: secrets/default/API_KEY.enc.json: not signed"]
        await model.reveal(ref, key: "API_KEY")
        XCTAssertNil(model.revealed)
        XCTAssertEqual(model.message?.kind, .unverified)
        XCTAssertEqual(model.message?.text, "signed vault: secrets/default/API_KEY.enc.json: not signed")
    }

    func testClassification() {
        let m = AppModel.classify(VaultError("signed vault: secrets/default/X.enc.json: not signed"), repo: "r")
        XCTAssertEqual(m.kind, .unverified)
        XCTAssertEqual(m.text, "signed vault: secrets/default/X.enc.json: not signed")
    }

    func testUnsignedVaultHasNoBadges() async {
        let model = makeModel()
        let plain = EnvRef(repo: "vanlid_nvolt-test-vault", project: "demo", env: "default")
        await model.loadKeys(plain)
        XCTAssertEqual(model.keys[plain], ["API_KEY", "DB_URL"])
        XCTAssertNil(model.keyStatuses[plain], "ListKeys, not ListKeysStatus")
        XCTAssertNil(model.unverifiedProblem(plain, key: "API_KEY"))
    }
}

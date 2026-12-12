import XCTest

@testable import Nvolt

/// V15: per-repo Remove (Go forgets the repo; the app forgets this device's
/// identity for it).
@MainActor
final class RemoveRepoTests: XCTestCase {
    private let repo = "vanlid_nvolt-test-vault"
    private let other = "vanlid_new-vault"
    private var fake: FakeVaultClient!
    private var store: MemoryIdentityStore!

    private func makeModel(_ identities: [String: RepoIdentity] = FakeVaultClient.seededIdentities) -> AppModel {
        let fake = FakeVaultClient()
        self.fake = fake
        store = MemoryIdentityStore(identities)
        return AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: store,
                        device: DeviceInfo(model: "iPhone"), biometry: AvailableBiometry()) { _ in fake }
    }

    func testRemoveForgetsTheRepoAndThisDevicesIdentity() async {
        let model = makeModel()
        await model.loadRepos()
        let ref = EnvRef(repo: repo, project: "demo", env: "default")
        await model.unlock(ref)
        XCTAssertTrue(model.isUnlocked(ref))
        model.path = [.repo(repo)]

        await model.removeRepo(repo)

        XCTAssertEqual(fake.removedRepos, [repo])
        XCTAssertFalse(model.repos.contains { $0.id == repo })
        XCTAssertTrue(model.repos.contains { $0.id == other })
        XCTAssertNil(store.identity(for: repo))
        XCTAssertNil(model.identities[repo])
        XCTAssertEqual(fake.forgottenIdentities, [FakeVaultClient.seededMachineID])
        XCTAssertFalse(model.isUnlocked(ref))
        XCTAssertEqual(model.path, [])
        XCTAssertEqual(model.message?.kind, .info)
        XCTAssertTrue(model.message?.text.contains("pqvolt machine rm \(FakeVaultClient.seededMachineID)") ?? false,
                      model.message?.text ?? "")
    }

    /// The same machine ID in another repo: its Secure Enclave key stays.
    func testRemoveKeepsAnIdentityAnotherRepoUses() async {
        let shared = FakeVaultClient.seededIdentities[repo]!
        let model = makeModel([repo: shared, other: shared])
        await model.loadRepos()
        await model.removeRepo(repo)
        XCTAssertNil(store.identity(for: repo))
        XCTAssertNotNil(store.identity(for: other))
        XCTAssertEqual(fake.forgottenIdentities, [], "the other repo still uses the key")
    }

    /// Go refuses: nothing of this device's identity is touched.
    func testFailedRemoveKeepsTheIdentity() async {
        let model = makeModel()
        await model.loadRepos()
        fake.removeRepoError = "remove repo \(repo): permission denied"
        await model.removeRepo(repo)
        XCTAssertNotNil(store.identity(for: repo))
        XCTAssertEqual(fake.forgottenIdentities, [])
        XCTAssertTrue(model.repos.contains { $0.id == repo })
        XCTAssertTrue(model.message?.text.contains("permission denied") ?? false)
    }

    func testConfirmationSaysWhatStays() {
        let text = RemoveRepoText.confirmation(repo, noun: "iPhone", machineID: "acme-iphone-1")
        XCTAssertTrue(text.contains("Nothing is pushed"))
        XCTAssertTrue(text.contains("pqvolt machine rm acme-iphone-1"))
        XCTAssertFalse(RemoveRepoText.confirmation(repo, noun: "iPhone", machineID: nil).contains("machine rm"))
    }
}

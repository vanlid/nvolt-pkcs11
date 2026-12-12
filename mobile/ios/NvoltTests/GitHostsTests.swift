import XCTest

@testable import Nvolt

/// 25.3 other git hosts: a typed URL on another host asks for that host's
/// token before anything is cloned or stored; the token is stored per host
/// and set on every new client; GitHub is unchanged. URL rules are Go's
/// (`RepoURLInfo`, real gomobile core).
@MainActor
final class GitHostsTests: XCTestCase {
    private var fake: FakeVaultClient!
    private var hostStore: MemoryHostTokenStore!
    private var tokens: MemoryTokenStore!
    private var clientTokens: [String] = []

    private func makeModel(hosts: [HostToken] = []) throws -> AppModel {
        let fake = FakeVaultClient()
        self.fake = fake
        hostStore = MemoryHostTokenStore(hosts)
        tokens = MemoryTokenStore()
        try tokens.save("github_pat_x")
        clientTokens = []
        return AppModel(tokens: tokens, hostTokens: hostStore, identityStore: MemoryIdentityStore([:]),
                        device: .current, biometry: AvailableBiometry()) { [weak self] t in
            self?.clientTokens.append(t)
            return fake
        }
    }

    private func added(_ m: AppModel) -> [String] { m.repos.map(\.url) }

    func testRepoURLInfoComesFromGo() throws {
        let gl = try RepoURLInfo.check("https://GitLab.com:443/g/sub/v.git")
        XCTAssertEqual(gl, RepoURLInfo(url: "https://gitlab.com/g/sub/v.git", host: "gitlab.com", github: false, username: "oauth2"))
        let gh = try RepoURLInfo.check("acme/vault")
        XCTAssertTrue(gh.github)
        XCTAssertEqual(gh.url, "https://github.com/acme/vault")
        XCTAssertThrowsError(try RepoURLInfo.check("http://gitlab.com/a/b"))
        XCTAssertThrowsError(try RepoURLInfo.check("https://oauth2:glpat-SECRET@gitlab.com/a/b")) { e in
            XCTAssertFalse(e.localizedDescription.contains("SECRET"))
        }
    }

    func testGitHubURLAddsWithoutAPrompt() async throws {
        let m = try makeModel()
        await m.addRepo("https://github.com/acme/new-vault")
        XCTAssertNil(m.pendingHost)
        XCTAssertTrue(added(m).contains("https://github.com/acme/new-vault"))
        XCTAssertTrue(fake.hostTokenCalls.isEmpty)
    }

    func testOtherHostAsksBeforeAnythingThenStoresPerHost() async throws {
        let m = try makeModel()
        let before = added(m)
        await m.addRepo("https://GitLab.com/acme/vault.git")
        let p = try XCTUnwrap(m.pendingHost)
        XCTAssertEqual(p.host, "gitlab.com")
        XCTAssertEqual(added(m), before, "nothing cloned before the token question")
        XCTAssertTrue(try hostStore.all().isEmpty, "nothing stored before the token question")

        await m.saveHostTokenAndAdd(username: "", token: " glpat-SECRET ")
        XCTAssertNil(m.pendingHost)
        XCTAssertEqual(fake.hostTokenCalls, ["gitlab.com|oauth2|glpat-SECRET"])
        XCTAssertEqual(try hostStore.all(), [HostToken(host: "gitlab.com", username: "oauth2", token: "glpat-SECRET")])
        XCTAssertTrue(added(m).contains("https://gitlab.com/acme/vault.git"))
        XCTAssertEqual(try tokens.load(), "github_pat_x", "the GitHub token is untouched")
        XCTAssertEqual(m.hostTokens.map(\.host), ["gitlab.com"])
        XCTAssertFalse(m.message?.text.contains("SECRET") ?? false)
        XCTAssertFalse(String(describing: try hostStore.all()).contains("SECRET"))
    }

    func testOwnUserName() async throws {
        let m = try makeModel()
        await m.addRepo("https://bitbucket.org/ws/vault")
        XCTAssertEqual(m.pendingHost?.username, "x-token-auth")
        await m.saveHostTokenAndAdd(username: "alice", token: "bbtok")
        XCTAssertEqual(fake.hostTokenCalls, ["bitbucket.org|alice|bbtok"])
    }

    func testStoredHostSkipsPromptAndIsSetOnEveryNewClient() async throws {
        let m = try makeModel(hosts: [HostToken(host: "git.example.com:8443", username: "bob", token: "gtok")])
        XCTAssertEqual(fake.hostTokenCalls, ["git.example.com:8443|bob|gtok"], "set on the first client")
        await m.addRepo("https://git.example.com:8443/team/vault")
        XCTAssertNil(m.pendingHost)
        XCTAssertTrue(added(m).contains("https://git.example.com:8443/team/vault"))
        await m.saveToken("github_pat_new")
        XCTAssertEqual(clientTokens, ["github_pat_x", "github_pat_new"])
        XCTAssertEqual(fake.hostTokenCalls.filter { $0 == "git.example.com:8443|bob|gtok" }.count, 2,
                       "set again on the client the new GitHub token made")
    }

    func testCancelAndAddWithoutToken() async throws {
        let m = try makeModel()
        let before = added(m)
        await m.addRepo("https://codeberg.org/acme/vault")
        m.cancelHostToken()
        XCTAssertNil(m.pendingHost)
        XCTAssertEqual(added(m), before)
        await m.addRepo("https://codeberg.org/acme/vault")
        await m.addPendingWithoutToken()
        XCTAssertTrue(added(m).contains("https://codeberg.org/acme/vault"))
        XCTAssertTrue(fake.hostTokenCalls.isEmpty)
        XCTAssertTrue(try hostStore.all().isEmpty)
    }

    func testRefusedTokenIsNotStoredAndNothingAdded() async throws {
        let m = try makeModel()
        fake.refusedHostToken = "bad"
        let before = added(m)
        await m.addRepo("https://gitlab.com/acme/vault")
        await m.saveHostTokenAndAdd(username: "", token: "bad")
        XCTAssertEqual(m.message?.kind, .error)
        XCTAssertTrue(try hostStore.all().isEmpty)
        XCTAssertEqual(added(m), before)
    }

    func testBadURLShowsGoErrorAndChangesNothing() async throws {
        let m = try makeModel()
        await m.addRepo("http://gitlab.com/acme/vault")
        XCTAssertNil(m.pendingHost)
        XCTAssertTrue(m.message?.text.hasPrefix("invalid repo URL: only https://") ?? false, m.message?.text ?? "")
    }

    func testRemoveHostToken() async throws {
        let m = try makeModel(hosts: [HostToken(host: "gitlab.com", username: "oauth2", token: "glpat-x")])
        XCTAssertEqual(m.hostTokens.map(\.host), ["gitlab.com"])
        await m.removeHostToken("gitlab.com")
        XCTAssertTrue(m.hostTokens.isEmpty)
        XCTAssertTrue(try hostStore.all().isEmpty)
        XCTAssertEqual(fake.hostTokenCalls.last, "gitlab.com||")
        XCTAssertEqual(m.message?.text, "Token for gitlab.com removed")
    }

    func testHostTokenErrorsAreNotGitHubTokenErrors() {
        let host = AppModel.classify(VaultError("clone https://gitlab.com/a/b: token for gitlab.com missing or invalid: authentication required"), repo: nil)
        XCTAssertEqual(host.kind, .token)
        XCTAssertFalse(host.text.contains("GitHub token in Settings"))
        XCTAssertFalse(host.text.contains("remove it in Settings"))
        // GitLab answers 404 to a token that cannot see a private repo
        let notFound = AppModel.classify(VaultError("clone https://gitlab.com/a/b: repository not found or the token for gitlab.com cannot see it: repository not found"), repo: nil)
        XCTAssertEqual(notFound.kind, .token)
        XCTAssertFalse(notFound.text.contains("GitHub token in Settings"))
        let gh = AppModel.classify(VaultError("fetch: GitHub token missing or invalid: authentication required"), repo: nil)
        XCTAssertTrue(gh.text.contains("Check the GitHub token in Settings"))
    }

    func testFailedAddDropsTheNewHostTokenAndSaysSo() async throws {
        let m = try makeModel()
        fake.addRepoError = "clone https://gitlab.com/acme/vault: token for gitlab.com missing or invalid: authentication required"
        await m.addRepo("https://gitlab.com/acme/vault")
        await m.saveHostTokenAndAdd(username: "", token: "glpat-WRONG")
        XCTAssertTrue(try hostStore.all().isEmpty)
        XCTAssertTrue(m.hostTokens.isEmpty)
        XCTAssertEqual(fake.hostTokenCalls.last, "gitlab.com||")
        let text = m.message?.text ?? ""
        XCTAssertTrue(text.hasSuffix("The token for gitlab.com was not kept."), text)
        XCTAssertFalse(text.contains("glpat-WRONG"))
        XCTAssertFalse(text.contains("remove it in Settings"))
        XCTAssertTrue(added(m).isEmpty)
    }

    func testFailedAddKeepsATokenThatExistedBeforeTheAdd() async throws {
        let m = try makeModel(hosts: [HostToken(host: "gitlab.com", username: "oauth2", token: "glpat-OLD")])
        fake.addRepoError = "clone https://gitlab.com/acme/vault: token for gitlab.com missing or invalid: authentication required"
        await m.addRepo("https://gitlab.com/acme/vault")
        XCTAssertEqual(try hostStore.all().map(\.token), ["glpat-OLD"])
        XCTAssertEqual(m.hostTokens.map(\.host), ["gitlab.com"])
        XCTAssertFalse(m.message?.text.contains("was not kept") ?? true)
    }

    func testHostTokenDescriptionHidesToken() {
        let t = HostToken(host: "gitlab.com", username: "oauth2", token: "glpat-SECRET")
        XCTAssertFalse(String(describing: t).contains("SECRET"))
        XCTAssertFalse(String(reflecting: t).contains("SECRET"))
        XCTAssertFalse(String(describing: Mirror(reflecting: t).children.map(\.value)).contains("SECRET"))
    }
}

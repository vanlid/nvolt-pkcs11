import Foundation
import Observation
import SwiftUI

/// One environment of a project in a repo.
struct EnvRef: Hashable, Sendable {
    let repo: String
    let project: String
    let env: String

    var title: String { project.isEmpty ? env : "\(project)/\(env)" }
}

/// Navigation destinations (NavigationStack path).
enum Route: Hashable {
    case repo(String)
    case envs(repo: String, project: String)
    case keys(EnvRef)
    /// `key` nil: add a new secret.
    case secret(EnvRef, key: String?)
    case join(String)
    case grant(EnvRef)
    /// Show QR: the repo's onboarding link (`pqvolt mobile link`) as a QR code.
    case repoQR(String)
    /// This device's machine QR and code in a repo, for another device's
    /// "Approve by scan" (25.3).
    case machineQR(String)
    /// The repo's machines, with Remove machine (25.3, `pqvolt machine rm`).
    case machines(String)
    /// Paste a .env into an environment (25.3, `pqvolt push -f`).
    case importDotEnv(EnvRef)
    case settings
    case license
}

/// This iPhone vs one repo.
enum JoinStatus: Equatable {
    /// Machine list not loaded yet.
    case unknown
    case notJoined
    case joined(machineID: String)
    /// Identity stored here, but the machine is gone from the repo (removed
    /// on another machine): only a re-join helps.
    case missingRemote(machineID: String)
}

/// The banner at the bottom of every screen. Never carries secret values.
struct UIMessage: Identifiable {
    enum Kind: Equatable {
        case info
        case error
        /// Token missing/invalid/without access: offer Settings (Review Focus 5).
        case token
        /// "sync conflict": offer Discard local changes + Retry.
        case conflict(repo: String)
        /// "history rewritten": offer Review rewrite (never Discard local changes).
        case rewritten(repo: String)
        /// The device key is gone: offer re-join (Review Focus 1/2).
        case keyGone(repo: String, machineID: String)
        /// A local change waits for Push.
        case pushHint(repo: String)
        /// Signed vault (25.4): the vault ID is not confirmed yet: offer Review
        /// vault ID (the trust sheet). Never Discard local changes, never pins.
        case notTrusted(repo: String)
        /// Signed vault (25.4): a file or change that does not verify (Go's
        /// "signed vault: ..." text, shown as is).
        case unverified
    }

    let id = UUID()
    let text: String
    let kind: Kind
    /// For `.conflict`: re-runs the operation that failed.
    var retry: (@MainActor () async -> Void)?
}

/// A git host with a stored token, as Settings lists it (never the token).
struct HostTokenEntry: Identifiable, Equatable, Sendable {
    let host: String
    let username: String
    var id: String { host }
}

/// Approving one machine on the Grant screen (25.3, machine QR for
/// approving): the vault record's `code` is compared with the device, by
/// scanning its machine QR or by eye. Grant is offered while `result` is
/// `.unchecked` (by-eye "Codes match") or `.match`, never after `.mismatch`.
struct Approval: Equatable {
    enum Result: Equatable {
        case unchecked
        case match
        /// Why the scan does not fit this machine.
        case mismatch(String)
    }

    let ref: EnvRef
    let machineID: String
    let code: String
    var result: Result = .unchecked
}

/// The trust sheet of a signed vault (25.4): first contact or a switch to
/// signed (asks), or read-only vault info (`readOnly`, from the repo screen).
struct PendingTrust: Equatable {
    let repo: String
    let status: VaultStatus
    var readOnly = false
}

/// A vouch confirmation (25.4, signed vaults): granting a machine that is not
/// a member yet (`.grant`: the grant vouches for it) or vouching for a
/// pending machine (`.vouch`). Shows its signing, device and PQ key
/// fingerprints; nothing is written before the user confirms.
struct VouchRequest: Equatable {
    enum Kind: Equatable { case grant, vouch }
    let ref: EnvRef
    let info: GrantInfo
    let kind: Kind
    /// The machine code the user confirmed with the device (review 25.4):
    /// `.grant` the approval's code (scanned or compared by eye), `.vouch`
    /// the code the dialog shows (compared by eye). Go writes the vouch only
    /// when it is still the code of the machine file.
    let code: String
    /// `.grant` after a matching scan of the device's machine QR.
    var scanned = false
}

/// The vouch confirmation's texts (the same on Android).
enum VouchText {
    static func title(_ id: String) -> String { "Vouch for \(id)?" }
    static let grantBody = "This device is not a member of the vault yet. Granting access also vouches for it: it can then "
        + "sign changes. Only continue if this is a device you trust."
    static let vouchBody = "This machine is pending: it can read what it was granted but cannot sign changes until a member "
        + "vouches for its signing key. Only continue if this is a device you trust."
    static let compare = "Compare the machine code with what that device shows (pqvolt app: This device's code; a computer: "
        + "`pqvolt machine show`). The code covers its signing key too: vouch only when they are equal."
    static let scannedMatch = "The scanned machine QR matched this code, which covers the signing key too."
    /// The record changed between the approval and the vouch confirmation.
    static func codeChanged(_ id: String) -> String {
        "The vault's record for \(id) changed since you compared its code: nothing was granted. Compare the code again."
    }
    static func removedHint(_ id: String) -> String { "Removed. Re-admit it from a computer: pqvolt machine grant \(id) --readmit" }
    static func vouched(_ id: String) -> String { "Vouched for \(id) locally. Push to publish it." }
}

/// The one revealed secret value (cleared on background, navigation, 30 s).
struct RevealedValue: Equatable {
    let ref: EnvRef
    let key: String
    let value: String
}

/// Edit copied the revealed value of `key` into the Secret screen's "New
/// value" draft. While set, that draft holds a vault value: it is dropped
/// together with the revealed value (Hide, the 30 s auto-hide, Lock,
/// background, leaving the screen, Save). `id` tells two Edits apart.
struct EditFill: Equatable {
    let id = UUID()
    let ref: EnvRef
    let key: String
}

/// All app state and flows. Lives on the main actor; every `VaultClient` call
/// is awaited off it (see `GoVaultClient`).
@MainActor
@Observable
final class AppModel {
    var path: [Route] = [] {
        didSet {
            // Leaving a screen drops what it showed.
            message = nil
            revealed = nil
            // Show QR opens repo-only every time (like `--with-token`).
            qrIncludeToken = false
            approval = nil
            machineScanning = false
            removalPlan = nil
            pendingVouch = nil
        }
    }
    private(set) var busy = 0
    var message: UIMessage?
    private(set) var hasToken = false
    /// Hosts with a stored token (Settings list), sorted; never the token.
    private(set) var hostTokens: [HostTokenEntry] = []
    /// A typed repo URL on a git host without a stored token: the repo list
    /// asks for that host's token (or adds without one) before anything is
    /// cloned or stored.
    private(set) var pendingHost: RepoURLInfo?
    /// The rewrite review sheet: shown while set.
    var pendingRewrite: (repo: String, info: RewriteInfo)?
    /// The trust sheet of a signed vault (25.4): shown while set. Nothing is
    /// pinned until `trustVault()`.
    var pendingTrust: PendingTrust?
    /// Signed-vault state per repo (VaultStatus), loaded with the repo: the
    /// repo screen's vault line and Show QR's vault ID. In memory only.
    private(set) var vaultStatuses: [String: VaultStatus] = [:]
    /// Why VaultStatus failed for a repo (e.g. a vault ID mismatch after the
    /// vault was re-created): the repo screen offers Forget trust then.
    private(set) var vaultStatusErrors: [String: String] = [:]

    private(set) var repos: [RepoInfo] = []
    private(set) var projects: [String: [String]] = [:]
    private(set) var envs: [String: [String]] = [:]
    private(set) var keys: [EnvRef: [String]] = [:]
    /// Signed vaults (25.4): every key's verification status (ListKeysStatus);
    /// nil for unsigned vaults (ListKeys, no badges).
    private(set) var keyStatuses: [EnvRef: [KeyStatus]] = [:]
    private(set) var machines: [String: [MachineInfo]] = [:]
    /// Grant screen: every machine's access to the environment (Go's order).
    private(set) var access: [EnvRef: [AccessInfo]] = [:]
    /// Rotation-pending state per environment (shown as a banner).
    private(set) var rotationPending: [EnvRef: RotationStatus] = [:]
    private(set) var identities: [String: RepoIdentity]
    /// Machine ID shown on the Join screen right after a join.
    private(set) var justJoined: [String: String] = [:]
    /// Environments unlocked in this session (the Go client holds the keys).
    private(set) var unlocked: Set<EnvRef> = []
    private(set) var revealed: RevealedValue? {
        // An Edit-filled draft lives exactly as long as the value it came from.
        didSet {
            if let f = editFill, revealed?.ref != f.ref || revealed?.key != f.key { editFill = nil }
        }
    }
    /// Set while the Secret screen's draft holds what Edit copied from the
    /// revealed value; the screen clears its draft when this goes back to nil.
    private(set) var editFill: EditFill?
    /// Show QR: put this device's GitHub token in the QR too. Off whenever a
    /// screen opens or the app leaves the foreground.
    private(set) var qrIncludeToken = false
    /// Local changes per repo waiting for Push: the count from the last sync
    /// summary (local_unpushed), `unpushedUnknown` after a local edit since
    /// (Go has no cheap count); absent = nothing to push.
    private(set) var unpushed: [String: Int] = [:]
    static let unpushedUnknown = -1
    /// Bumped whenever the app leaves the foreground: screens drop typed drafts.
    /// Not bumped for the `.inactive` of our own Face ID prompt (N8).
    private(set) var privacyEpoch = 0
    /// Bumped when the app goes to the background. An unlock or reveal that
    /// spans a bump is dropped. Not bumped for `.inactive`: the Face ID
    /// prompt itself makes the app inactive, and its result may arrive
    /// before the app is active again.
    private var backgroundEpoch = 0

    /// The approval sheet of the Grant screen (nil = closed, unless scanning).
    private(set) var approval: Approval?
    /// The approval sheet shows the camera (Approve by scan).
    private(set) var machineScanning = false
    /// What the running machine scan is for: the environment and, from the
    /// approval sheet, the machine it must be (nil = any).
    private var approveScope: (ref: EnvRef, target: String?)?
    /// This device's machine QR per repo (machine QR screen), loaded with one Face ID.
    private(set) var ownMachines: [String: OwnMachine] = [:]
    /// The Remove machine confirmation (Machines screen): Go's plan; nil = closed.
    var removalPlan: RemovalPlan?
    /// The vouch confirmation of the Grant screen (25.4, signed vaults); nil = closed.
    private(set) var pendingVouch: VouchRequest?

    /// The QR scanner sheet is up.
    var scanning = false
    /// A scanned onboarding link waiting for the user's confirmation
    /// (nothing is stored or cloned before `confirmLink`).
    private(set) var pendingLink: OnboardingLink?
    /// UI tests only: the text the fake scanner delivers instead of the camera.
    private(set) var fakeScanResult: String?

    /// This device (model -> name prefill and the hostname sent to Join).
    let device: DeviceInfo
    private let biometry: BiometryCheck
    private var client: VaultClient
    private let tokens: TokenStore
    private let hostTokenStore: HostTokenStore
    private let identityStore: IdentityStore
    private let makeClient: (String) throws -> VaultClient

    init(tokens: TokenStore, hostTokens: HostTokenStore, identityStore: IdentityStore, device: DeviceInfo,
         biometry: BiometryCheck, makeClient: @escaping (String) throws -> VaultClient) {
        self.device = device
        self.biometry = biometry
        self.tokens = tokens
        self.hostTokenStore = hostTokens
        self.identityStore = identityStore
        self.makeClient = makeClient
        identities = identityStore.all()
        var startMessage: UIMessage?
        let token: String
        do {
            token = try tokens.load() ?? ""
        } catch {
            token = ""
            startMessage = UIMessage(text: "The stored GitHub token could not be read: set it again in Settings.",
                                     kind: .token)
        }
        hasToken = !token.isEmpty
        do {
            client = try makeClient(token)
            if let problem = applyHostTokens(to: client) { startMessage = startMessage ?? problem }
        } catch {
            client = UnavailableClient(reason: error.localizedDescription)
            startMessage = UIMessage(text: error.localizedDescription, kind: .error)
        }
        message = startMessage
    }

    /// Sets every stored host token on a new client and refreshes
    /// `hostTokens`. A token Go refuses (or a Keychain failure) is skipped
    /// and reported; the GitHub token never depends on them.
    private func applyHostTokens(to client: VaultClient) -> UIMessage? {
        let stored: [HostToken]
        do {
            stored = try hostTokenStore.all()
        } catch {
            hostTokens = []
            return UIMessage(text: "The stored tokens for other git hosts could not be read: add them again.", kind: .error)
        }
        var problem: UIMessage?
        var applied: [HostTokenEntry] = []
        for t in stored {
            do {
                try client.setHostToken(host: t.host, username: t.username, token: t.token)
                applied.append(HostTokenEntry(host: t.host, username: t.username))
            } catch {
                problem = UIMessage(text: "The stored token for \(t.host) was not used: \(error.localizedDescription)",
                                    kind: .error)
            }
        }
        hostTokens = applied
        return problem
    }

    /// The real app: Go client, Keychain token, identities in Application Support.
    static func live() -> AppModel {
        let dir = dataDirectory()
        return AppModel(tokens: KeychainTokenStore(), hostTokens: KeychainHostTokenStore(),
                        identityStore: FileIdentityStore(directory: dir),
                        device: .current, biometry: LiveBiometryCheck()) { token in
            try GoVaultClient(dataDir: dir, token: token)
        }
    }

    /// UI tests (`-uiTestFakeClient`): fake client, nothing persisted.
    /// `scanResult` replaces the camera (`-uiTestScanResult <text>`);
    /// `rewrittenRepo` has its remote history rewritten (`-uiTestRewrittenRepo <repo ID>`,
    /// FakeVaultClient.uiTestRewrite);
    /// `token` pre-stores a GitHub token (`-uiTestGitHubToken <text>`);
    /// `confirmCancels` makes every Face ID confirmation cancel
    /// (`-uiTestConfirmCancels YES`).
    /// `signedRepo` ("pinned" / "unpinned", `-uiTestSignedRepo`): the fake's
    /// signed vault already added, this iPhone a member (25.4).
    static func fake(scanResult: String? = nil, rewrittenRepo: String? = nil, token: String? = nil,
                     confirmCancels: Bool = false, signedRepo: String? = nil) -> AppModel {
        let fake = FakeVaultClient()
        if let rewrittenRepo { fake.rewrite(repoID: rewrittenRepo, dropped: FakeVaultClient.uiTestRewriteDropped, localChanges: 2) }
        var identities = FakeVaultClient.seededIdentities
        if let signedRepo {
            fake.seedSignedRepo(pinned: signedRepo == "pinned")
            identities[FakeVaultClient.signedRepoID] = FakeVaultClient.seededSignedIdentity
        }
        let tokens = MemoryTokenStore()
        if let token { try? tokens.save(token) }
        let model = AppModel(tokens: tokens, hostTokens: MemoryHostTokenStore(),
                             identityStore: MemoryIdentityStore(identities),
                             device: .current,
                             biometry: AvailableBiometry(confirmError: confirmCancels ? HWError.cancelled : nil)) { _ in
            fake
        }
        model.fakeScanResult = scanResult
        return model
    }

    /// Application Support/nvolt: app-internal, excluded from backup (the
    /// clones are re-fetchable and the identities useless on another device).
    static func dataDirectory() -> URL {
        let fm = FileManager.default
        var dir = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("nvolt", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        return dir
    }

    var isBusy: Bool { busy > 0 }

    // MARK: - Plumbing

    /// Runs `op`, turning failures into the banner. Conflicts get a Retry
    /// that runs `op` again.
    func perform(_ repo: String? = nil, _ op: @escaping @MainActor () async throws -> Void) async {
        busy += 1
        defer { busy -= 1 }
        do {
            try await op()
        } catch {
            var m = Self.classify(error, repo: repo)
            if case .conflict = m.kind {
                m.retry = { [weak self] in await self?.perform(repo, op) }
            }
            message = m
        }
    }

    /// Maps an error to what the UI shows. Pure (no state).
    nonisolated static func classify(_ error: Error, repo: String?) -> UIMessage {
        if let hw = error as? HWError {
            switch hw {
            case .cancelled:
                return UIMessage(text: "Face ID cancelled. Nothing was unlocked.", kind: .info)
            case .keyGone(let id):
                return UIMessage(text: (hw.errorDescription ?? "") + "\n\nAfterwards, on another machine: pqvolt machine rm \(id)",
                                 kind: repo.map { .keyGone(repo: $0, machineID: id) } ?? .error)
            default:
                break
            }
        }
        let text = error.localizedDescription
        if VaultErrorText.isHostToken(text) {
            return UIMessage(text: text, kind: .token)
        }
        if VaultErrorText.isToken(text) {
            return UIMessage(text: text + "\n\nCheck the GitHub token in Settings (fine-grained, contents: read/write on this repo).",
                             kind: .token)
        }
        // Review 25.4: a link in the clone or a changed layout of a pinned vault.
        if VaultErrorText.isRepoBroken(text) {
            return UIMessage(text: text + "\n\n" + VaultErrorText.repoBrokenHint, kind: .error)
        }
        // Signed vaults, before the conflict check: never Discard local changes.
        if VaultErrorText.isNotTrusted(text) {
            return UIMessage(text: text, kind: repo.map { .notTrusted(repo: $0) } ?? .unverified)
        }
        if VaultErrorText.isSignedVault(text) {
            return UIMessage(text: text, kind: .unverified)
        }
        // Before the conflict check: a rewrite must never offer Discard local changes.
        if VaultErrorText.isRewritten(text), let repo {
            return UIMessage(text: String(text[text.range(of: VaultErrorText.rewritten)!.lowerBound...]),
                             kind: .rewritten(repo: repo))
        }
        if VaultErrorText.isConflict(text), let repo {
            return UIMessage(text: String(text[text.range(of: VaultErrorText.conflict)!.lowerBound...]),
                             kind: .conflict(repo: repo))
        }
        return UIMessage(text: text, kind: .error)
    }

    // MARK: - Loading

    func loadRepos() async {
        await perform { self.repos = try await self.client.listRepos() }
    }

    /// Opening a repo syncs first (fresh machine list for the join check);
    /// a failed sync still shows the local clone.
    func openRepo(_ repo: String) async {
        await perform(repo) {
            let summary: String
            do {
                summary = try await self.client.sync(repo)
            } catch {
                self.unlocked = self.unlocked.filter { $0.repo != repo }
                try? await self.loadRepo(repo)
                await self.loadVaultStatus(repo)
                throw error
            }
            self.noteSummary(repo, summary)
            try await self.loadRepo(repo)
            await self.loadVaultStatus(repo)
            await self.refreshPending(repo: repo)
            self.message = UIMessage(text: SyncText.message(summary), kind: .info)
        }
    }

    // MARK: - Local changes (Push in the toolbar of the screens below the repo)

    /// > 0: that many local changes; `unpushedUnknown`: some; 0: none known.
    func unpushedCount(_ repo: String) -> Int { unpushed[repo] ?? 0 }

    /// "1 local change(s) not pushed" / "Local changes not pushed"; nil when nothing waits.
    func unpushedHint(_ repo: String) -> String? {
        let n = unpushedCount(repo)
        if n > 0 { return "\(n) local change(s) not pushed" }
        return n == Self.unpushedUnknown ? "Local changes not pushed" : nil
    }

    private func noteSummary(_ repo: String, _ summary: String) {
        guard let data = summary.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let n = obj["local_unpushed"] as? Int else { return }
        unpushed[repo] = n > 0 ? n : nil
    }

    private func markUnpushed(_ repo: String) { unpushed[repo] = Self.unpushedUnknown }

    /// After Sync/Push from a lower screen: re-read the list that screen shows.
    private func refreshShown(_ repo: String) async {
        switch path.last {
        case .envs(let r, let project) where r == repo:
            if let e = try? await client.listEnvs(repo, project: project) { envs[Self.envsKey(repo, project)] = e }
        case .keys(let ref) where ref.repo == repo:
            try? await fetchKeys(ref)
        case .grant(let ref) where ref.repo == repo:
            try? await refreshAccess(ref)
        default:
            break
        }
    }

    private func loadRepo(_ repo: String) async throws {
        projects[repo] = try await client.listProjects(repo)
        machines[repo] = try await client.listMachines(repo)
    }

    func loadEnvs(_ repo: String, project: String) async {
        await perform(repo) { self.envs[Self.envsKey(repo, project)] = try await self.client.listEnvs(repo, project: project) }
    }

    /// The key list of `ref`: in a signed vault with each key's verification
    /// status (spec 6: unverified files are listed and marked, not failed);
    /// in an unsigned vault the names as before.
    private func fetchKeys(_ ref: EnvRef) async throws {
        if try await isSigned(ref.repo) {
            let ks = try await client.listKeysStatus(ref.repo, project: ref.project, environment: ref.env)
            keyStatuses[ref] = ks
            keys[ref] = ks.map(\.name)
        } else {
            keyStatuses[ref] = nil
            keys[ref] = try await client.listKeys(ref.repo, project: ref.project, environment: ref.env)
        }
    }

    /// Whether `repo` is a signed vault (cached VaultStatus, else loaded).
    private func isSigned(_ repo: String) async throws -> Bool {
        if let st = vaultStatuses[repo] { return st.signed }
        let st = try await client.vaultStatus(repo)
        vaultStatuses[repo] = st
        return st.signed
    }

    /// Go's problem text when `key` of `ref` did not verify (signed vaults); nil otherwise.
    func unverifiedProblem(_ ref: EnvRef, key: String) -> String? {
        guard let k = keyStatuses[ref]?.first(where: { $0.name == key }), !k.verified else { return nil }
        return k.problem.isEmpty ? "signed vault: \(key) does not verify" : k.problem
    }

    func loadKeys(_ ref: EnvRef) async {
        await perform(ref.repo) {
            try await self.fetchKeys(ref)
            self.rotationPending[ref] = try? await self.client.rotationPending(ref.repo, project: ref.project,
                                                                               environment: ref.env)
        }
    }

    /// Re-reads the rotation-pending state of every environment of `repo`
    /// the app has shown (after a sync it may have changed remotely).
    private func refreshPending(repo: String) async {
        let refs = Set(keys.keys).union(rotationPending.keys).union(access.keys).filter { $0.repo == repo }
        for ref in refs {
            rotationPending[ref] = try? await client.rotationPending(ref.repo, project: ref.project, environment: ref.env)
        }
    }

    /// The Grant screen's list, without this device's own machine.
    func loadAccess(_ ref: EnvRef) async {
        await perform(ref.repo) { try await self.refreshAccess(ref) }
    }

    private func refreshAccess(_ ref: EnvRef) async throws {
        let own = identities[ref.repo]?.machineID
        access[ref] = try await client.listAccess(ref.repo, project: ref.project, environment: ref.env)
            .filter { $0.id != own }
        rotationPending[ref] = try? await client.rotationPending(ref.repo, project: ref.project, environment: ref.env)
    }

    func loadMachines(_ repo: String) async {
        await perform(repo) { self.machines[repo] = try await self.client.listMachines(repo) }
    }

    static func envsKey(_ repo: String, _ project: String) -> String { repo + "\u{0}" + project }

    func joinStatus(_ repo: String) -> JoinStatus {
        guard let id = identities[repo] else { return .notJoined }
        guard let ms = machines[repo] else { return .unknown }
        return ms.contains { $0.id == id.machineID } ? .joined(machineID: id.machineID) : .missingRemote(machineID: id.machineID)
    }

    // MARK: - Repo actions

    /// Manual add. GitHub URLs (and hosts with a stored token) are added at
    /// once; a URL on another git host without a token becomes
    /// `pendingHost` first, so the host is shown before a token is asked for
    /// or used.
    func addRepo(_ url: String) async {
        pendingHost = nil
        await perform {
            let info = try RepoURLInfo.check(url.trimmingCharacters(in: .whitespacesAndNewlines))
            if !info.github, !self.hostTokens.contains(where: { $0.host == info.host }) {
                self.pendingHost = info
                return
            }
            let id = try await self.client.addRepo(info.url)
            self.repos = try await self.client.listRepos()
            try await self.askTrustIfSigned(id)
        }
    }

    /// The user gave `pendingHost`'s token: Go checks it, it is stored in
    /// the Keychain for that host only, then the repo is added. `username`
    /// "" = the host's default.
    func saveHostTokenAndAdd(username: String, token: String) async {
        guard let info = pendingHost else { return }
        pendingHost = nil
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let t = HostToken(host: info.host, username: user.isEmpty ? info.username : user,
                          token: token.trimmingCharacters(in: .whitespacesAndNewlines))
        await perform {
            try self.client.setHostToken(host: t.host, username: t.username, token: t.token)
            try self.hostTokenStore.save(t)
            self.hostTokens = try self.hostTokenStore.all().map { HostTokenEntry(host: $0.host, username: $0.username) }
            let id: String
            do {
                id = try await self.client.addRepo(info.url)
            } catch {
                // The add failed: the token typed for it is not kept (nothing stored before this add is touched).
                try? self.hostTokenStore.delete(host: info.host)
                try? self.client.setHostToken(host: info.host, username: "", token: "")
                self.hostTokens.removeAll { $0.host == info.host }
                let m = Self.classify(error, repo: nil)
                self.message = UIMessage(text: m.text + "\n\nThe token for \(info.host) was not kept.", kind: m.kind)
                return
            }
            self.repos = try await self.client.listRepos()
            self.message = UIMessage(text: "Added \(id) and saved the token for \(info.host)", kind: .info)
            try await self.askTrustIfSigned(id)
        }
    }

    /// Adds `pendingHost`'s repo without a token (public repos only).
    func addPendingWithoutToken() async {
        guard let info = pendingHost else { return }
        pendingHost = nil
        await perform {
            let id = try await self.client.addRepo(info.url)
            self.repos = try await self.client.listRepos()
            try await self.askTrustIfSigned(id)
        }
    }

    func cancelHostToken() {
        pendingHost = nil
    }

    /// Settings: forget `host`'s token (Keychain and the running client).
    /// Its repos stay (public repos still sync).
    func removeHostToken(_ host: String) async {
        await perform {
            try self.hostTokenStore.delete(host: host)
            try self.client.setHostToken(host: host, username: "", token: "")
            self.hostTokens.removeAll { $0.host == host }
            self.message = UIMessage(text: "Token for \(host) removed", kind: .info)
        }
    }

    func sync(_ repo: String) async {
        await perform(repo) {
            let summary: String
            do {
                summary = try await self.client.sync(repo)
            } catch {
                self.unlocked = self.unlocked.filter { $0.repo != repo }
                await self.loadVaultStatus(repo)
                throw error
            }
            self.noteSummary(repo, summary)
            try await self.loadRepo(repo)
            await self.loadVaultStatus(repo)
            await self.refreshPending(repo: repo)
            await self.refreshShown(repo)
            // Go's wording, verbatim: "Updated: N new change(s) …" / "Already up to date" [+ unpushed].
            self.message = UIMessage(text: SyncText.message(summary), kind: .info)
        }
    }

    func push(_ repo: String) async {
        await perform(repo) {
            try await self.client.push(repo, message: self.commitMessage(repo, "update"))
            self.unpushed[repo] = nil
            try await self.loadRepo(repo)
            await self.refreshShown(repo)
            self.message = UIMessage(text: "Pushed", kind: .info)
        }
    }

    /// The conflict way out (confirmed in the UI): drop local edits, keep the remote.
    func discardLocal(_ repo: String) async {
        await perform(repo) {
            try await self.client.discardLocal(repo)
            self.unpushed[repo] = nil
            self.unlocked = self.unlocked.filter { $0.repo != repo }
            try await self.loadRepo(repo)
            self.message = UIMessage(text: "Local changes discarded", kind: .info)
        }
    }

    /// Loads what the rewrite would drop and opens the review sheet.
    func reviewRewrite(_ repo: String) async {
        await perform(repo) {
            let info = try await self.client.rewriteStatus(repo)
            if info.rewritten {
                self.pendingRewrite = (repo, info)
            } else {
                self.message = UIMessage(text: "The remote history is no longer rewritten. Sync again.", kind: .info)
            }
        }
    }

    /// Confirmed in the sheet: follow the rewritten history (local changes not pushed are discarded).
    func acceptRewrite() async {
        guard let (repo, info) = pendingRewrite else { return }
        pendingRewrite = nil
        await perform(repo) {
            try await self.client.acceptRewrite(repo, expectRemote: info.remote)
            self.unpushed[repo] = nil
            self.unlocked = self.unlocked.filter { $0.repo != repo }
            try await self.loadRepo(repo)
            self.message = UIMessage(text: "Now following the rewritten history of \(info.branch)", kind: .info)
        }
    }

    func cancelRewrite() {
        pendingRewrite = nil
    }

    private func commitMessage(_ repo: String, _ what: String) -> String {
        "pqvolt iOS: \(what) from \(identities[repo]?.machineID ?? device.label)"
    }

    // MARK: - Signed vaults: trust (25.4)

    /// After an add without a QR vault ID: a signed vault this device has not
    /// pinned opens the trust sheet (first contact). Nothing is pinned here.
    private func askTrustIfSigned(_ repo: String) async throws {
        let status = try await client.vaultStatus(repo)
        vaultStatuses[repo] = status
        if status.signed && !status.pinned {
            pendingTrust = PendingTrust(repo: repo, status: status)
        }
    }

    /// The repo's signed-vault state for its vault line and Show QR (errors
    /// are kept for the vault line; nothing is pinned).
    func loadVaultStatus(_ repo: String) async {
        do {
            vaultStatuses[repo] = try await client.vaultStatus(repo)
            vaultStatusErrors[repo] = nil
        } catch {
            vaultStatuses[repo] = nil
            vaultStatusErrors[repo] = error.localizedDescription
        }
    }

    /// "Review vault ID" (banner) / the vault line: the sheet with the vault
    /// ID and members. Pinned: read-only info; else it asks (first contact,
    /// or "switched" when the vault was switched to signed elsewhere).
    func reviewVaultID(_ repo: String) async {
        await perform(repo) {
            let status = try await self.client.vaultStatus(repo)
            self.vaultStatuses[repo] = status
            guard status.signed else {
                self.message = UIMessage(text: "\(repo) is not a signed vault.", kind: .info)
                return
            }
            self.pendingTrust = PendingTrust(repo: repo, status: status, readOnly: status.pinned)
        }
    }

    /// "Trust this vault": pins the vault ID the sheet showed (Go refuses
    /// another one), with this device's machine ID (a pending device then
    /// publishes its signing key), then reloads the repo.
    func trustVault() async {
        guard let t = pendingTrust, !t.readOnly else { return }
        pendingTrust = nil
        await perform(t.repo) {
            try await self.client.trustVault(t.repo, vaultID: t.status.vaultID,
                                             machineID: self.identities[t.repo]?.machineID ?? "")
            await self.loadVaultStatus(t.repo)
            if self.path.contains(.repo(t.repo)) {
                let summary = try await self.client.sync(t.repo)
                self.noteSummary(t.repo, summary)
                try await self.loadRepo(t.repo)
                await self.refreshShown(t.repo)
            }
            self.message = UIMessage(text: "Trusted signed vault \(t.status.short).", kind: .info)
        }
    }

    /// Cancel / Close: nothing is pinned; a banner stays as it was.
    func cancelTrust() {
        pendingTrust = nil
    }

    /// "Forget trust for this vault" (confirmed): Go forgets the pinned ID
    /// (the app's `pqvolt vault forget-trust`); the next use asks again.
    func forgetTrust(_ repo: String) async {
        pendingTrust = nil
        await perform(repo) {
            try await self.client.forgetTrust(repo)
            self.unlocked = self.unlocked.filter { $0.repo != repo }
            self.revealed = nil
            await self.loadVaultStatus(repo)
            self.message = UIMessage(text: "Forgot the vault ID of \(repo). The app shows it again and asks before using the vault.",
                                     kind: .info)
        }
    }

    // MARK: - Join

    /// Prefill for the Join screen's name field (Go's rule): the repo's
    /// shared machine-ID prefix + "iphone", else "m-iphone".
    func suggestedMachineName(_ repo: String) -> String {
        MachineNaming.suggest(existing: (machines[repo] ?? []).map(\.id), device: device.model)
    }

    /// Creates a fresh device identity for `repo` and joins with it as
    /// `<name>-<key fingerprint suffix>`; the identity is stored before the
    /// grant hint is shown.
    func join(_ repo: String, name: String) async {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        await perform(repo) {
            if let problem = MachineNaming.validationError(name) { throw VaultError(problem) }
            // Prompt-free, before any key, Keychain item or push exists.
            if let reason = self.biometry.unavailableReason() { throw VaultError(BiometryRefusal.text(reason)) }
            let identity = try await self.client.join(repo, machineName: name, hostname: self.device.label)
            try self.identityStore.set(identity, for: repo)
            self.identities[repo] = identity
            self.justJoined[repo] = identity.machineID
            self.machines[repo] = try? await self.client.listMachines(repo)
        }
    }

    /// Remove repo (V15, confirmed): Go forgets the repo on this device, then
    /// this device's identity for it goes too (Secure Enclave key and
    /// Keychain item, unless another repo uses the same machine ID). Nothing
    /// is pushed: the machine record stays in the vault.
    func removeRepo(_ repo: String) async {
        await perform(repo) {
            let identity = self.identities[repo]
            try await self.client.removeRepo(repo)
            try self.identityStore.remove(repo)
            self.identities[repo] = nil
            if let identity, !self.identities.values.contains(where: { $0.machineID == identity.machineID }) {
                try await self.client.forgetIdentity(machineID: identity.machineID)
            }
            self.unlocked = self.unlocked.filter { $0.repo != repo }
            self.keys = self.keys.filter { $0.key.repo != repo }
            self.envs = self.envs.filter { !$0.key.hasPrefix(repo + "\u{0}") }
            self.projects[repo] = nil
            self.machines[repo] = nil
            self.vaultStatuses[repo] = nil
            self.vaultStatusErrors[repo] = nil
            self.unpushed[repo] = nil
            self.justJoined[repo] = nil
            self.path = []
            self.repos = try await self.client.listRepos()
            self.message = UIMessage(text: "Removed \(repo) from this \(self.device.noun)."
                + (identity.map { " Its machine record stays in the vault: on a computer run pqvolt machine rm \($0.machineID)" } ?? ""),
                kind: .info)
        }
    }

    /// The device key is gone (or the machine was removed): forget this
    /// iPhone's identity for `repo` and go to the Join screen.
    func rejoin(_ repo: String) async {
        await perform(repo) {
            if let old = self.identities[repo] {
                try await self.client.forgetIdentity(machineID: old.machineID)
            }
            try self.identityStore.remove(repo)
            self.identities[repo] = nil
            self.unlocked = self.unlocked.filter { $0.repo != repo }
            if self.path.last != .join(repo) { self.path.append(.join(repo)) }
        }
    }

    // MARK: - Unlock and secrets

    func isUnlocked(_ ref: EnvRef) -> Bool { unlocked.contains(ref) }

    /// One Face ID, then the environment's master key is in memory.
    func unlock(_ ref: EnvRef) async {
        await perform(ref.repo) { try await self.unlockNow(ref) }
    }

    private func unlockNow(_ ref: EnvRef) async throws {
        guard let identity = identities[ref.repo] else {
            throw VaultError("This \(device.noun) has not joined this repo yet: open the repo and Join it first.")
        }
        let epoch = backgroundEpoch
        try await client.unlock(ref.repo, project: ref.project, environment: ref.env, identity: identity,
                                reason: "Unlock \(ref.title)")
        // The app went to the background while the unlock ran. Its Lock may
        // have come before Go stored the key, so lock again.
        guard backgroundEpoch == epoch else {
            client.lock()
            throw VaultError("Locked because the app left the foreground: unlock again.")
        }
        unlocked.insert(ref)
    }

    /// Runs `op`; if the environment is locked, unlocks it (Face ID) and
    /// runs it once more.
    private func withUnlock<T: Sendable>(_ ref: EnvRef, _ op: (VaultClient) async throws -> T) async throws -> T {
        do {
            return try await op(client)
        } catch where VaultErrorText.isLocked(error.localizedDescription) {
            unlocked.remove(ref)
            try await unlockNow(ref)
            return try await op(client)
        }
    }

    func lock() {
        client.lock()
        unlocked.removeAll()
        revealed = nil
    }

    func reveal(_ ref: EnvRef, key: String) async {
        // An unverified secret (signed vault) is never decrypted or shown.
        if let problem = unverifiedProblem(ref, key: key) {
            message = UIMessage(text: problem, kind: .unverified)
            return
        }
        await perform(ref.repo) {
            let epoch = self.backgroundEpoch
            let value = try await self.withUnlock(ref) {
                try await $0.reveal(ref.repo, project: ref.project, environment: ref.env, key: key)
            }
            // Never show a value that arrives after the app went to the background.
            guard self.backgroundEpoch == epoch else { return }
            self.revealed = RevealedValue(ref: ref, key: key, value: value)
        }
    }

    func hide() { revealed = nil }

    /// Edit: the revealed value of `key` for the "New value" draft, or nil
    /// when it is not revealed (the button is shown only while it is). The
    /// draft it fills is dropped with the value (`editFill`).
    func edit(_ ref: EnvRef, key: String) -> String? {
        guard unverifiedProblem(ref, key: key) == nil, let r = revealed, r.ref == ref, r.key == key else { return nil }
        editFill = EditFill(ref: ref, key: key)
        return r.value
    }

    /// Put in the local clone; Push publishes it.
    func save(_ ref: EnvRef, key: String, value: String) async -> Bool {
        var ok = false
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.put(ref.repo, project: ref.project, environment: ref.env, key: key, value: value)
            }
            self.revealed = nil
            self.markUnpushed(ref.repo)
            try await self.fetchKeys(ref)
            // A new secret: back to the key list (before the message: navigation clears it).
            if case .secret(let r, nil) = self.path.last, r == ref { self.path.removeLast() }
            self.message = UIMessage(text: "Saved \(key) locally. Push to publish it.", kind: .pushHint(repo: ref.repo))
            ok = true
        }
        return ok
    }

    func delete(_ ref: EnvRef, key: String) async {
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.delete(ref.repo, project: ref.project, environment: ref.env, key: key)
            }
            self.markUnpushed(ref.repo)
            try await self.fetchKeys(ref)
            if case .secret = self.path.last { self.path.removeLast() }
            self.message = UIMessage(text: "Deleted \(key) locally. Push to publish it.", kind: .pushHint(repo: ref.repo))
        }
    }

    /// Grants `machineID` on the environment locally (needs it unlocked: Face ID
    /// the first time). Not pushed: several grants in a row go out with one Push,
    /// as on Android (user ruling 2026-12-06).
    func grant(_ ref: EnvRef, machineID: String) async {
        await grant(ref, machineID: machineID, allowVouch: nil, code: "")
    }

    /// `allowVouch` nil: Go Grant (unsigned vaults, as before); else Go
    /// GrantSigned (signed vaults; true only after the vouch confirmation).
    private func grant(_ ref: EnvRef, machineID: String, allowVouch: Bool?, code: String) async {
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                if let allowVouch {
                    try await $0.grantSigned(ref.repo, project: ref.project, environment: ref.env, machineID: machineID,
                                             allowVouch: allowVouch, code: code)
                } else {
                    try await $0.grant(ref.repo, project: ref.project, environment: ref.env, machineID: machineID)
                }
            }
            self.markUnpushed(ref.repo)
            self.message = UIMessage(text: "Granted \(machineID) on \(ref.title) locally. Push to publish it.",
                                     kind: .pushHint(repo: ref.repo))
            try? await self.refreshAccess(ref)
        }
    }

    // MARK: - Approving a machine (25.3: machine QR / machine code)

    /// Tap on a grantable machine: opens its approval (the code is compared before Grant).
    func startApprove(_ ref: EnvRef, machineID: String) {
        guard let row = access[ref]?.first(where: { $0.id == machineID && $0.canGrant }) else { return }
        message = nil
        approval = Approval(ref: ref, machineID: row.id, code: row.code)
    }

    /// Closes the approval sheet (and a running scan).
    func cancelApprove() {
        approval = nil
        machineScanning = false
        approveScope = nil
    }

    /// "Approve by scan": the camera reads the device's machine QR. From the
    /// approval sheet it must be that machine; from the screen any pending one.
    func approveByScan(_ ref: EnvRef, machineID: String? = nil) {
        message = nil
        approveScope = (ref, machineID)
        machineScanning = true
    }

    /// Back from the camera to the approval (or closed, when there is none).
    func cancelMachineScan() {
        machineScanning = false
        approveScope = nil
    }

    /// A decoded machine QR (camera or test seam). Parsed by Go only; the
    /// scanned ID is looked up in the pulled access list and the codes
    /// compared. A match offers Grant; a different code, or another machine
    /// than the one being approved, is a mismatch that never offers Grant.
    /// Nothing is granted here.
    func machineScanned(_ text: String) {
        machineScanning = false
        guard let scope = approveScope else { return }
        approveScope = nil
        let ref = scope.ref
        let scanned: MachineLink
        do {
            scanned = try MachineLink.parse(text)
        } catch {
            approval = nil
            message = UIMessage(text: "Not a pqvolt machine QR: " + error.localizedDescription, kind: .error)
            return
        }
        let rows = access[ref] ?? []
        if let target = scope.target, scanned.id != target {
            approval = Approval(ref: ref, machineID: target, code: rows.first { $0.id == target }?.code ?? "",
                                result: .mismatch("The scanned QR is machine \(scanned.id), not \(target). "
                                    + "Do not grant \(target) on the strength of this scan."))
            return
        }
        guard let row = rows.first(where: { $0.id == scanned.id }) else {
            approval = nil
            let own = identities[ref.repo]?.machineID == scanned.id
            message = UIMessage(text: own ? "That is this \(device.noun)'s own machine QR."
                                    : "Machine \(scanned.id) is not in this repo's machine list. Sync, or let that device join first.",
                                kind: .error)
            return
        }
        if row.hasAccess {
            approval = nil
            message = UIMessage(text: "\(row.id) already has access to \(ref.title).", kind: .info)
        } else if !row.canGrant {
            approval = nil
            message = UIMessage(text: "\(row.id) cannot be granted: \(row.reason.isEmpty ? "refused" : row.reason)", kind: .error)
        } else if row.code.isEmpty || row.code != scanned.code {
            approval = Approval(ref: ref, machineID: row.id, code: row.code,
                                result: .mismatch("The codes differ: the vault's record for \(row.id) is not the device "
                                    + "you scanned. Do not grant it; someone may have changed the record. Ask that "
                                    + "device to join again, or remove the record."))
        } else {
            approval = Approval(ref: ref, machineID: row.id, code: row.code, result: .match)
        }
    }

    /// Grant from the approval sheet: after a matching scan, or the by-eye
    /// "Codes match". Never after a mismatch, never without a code.
    func confirmApprove() async {
        guard let a = approval, !a.code.isEmpty else { return }
        if case .mismatch = a.result { return }
        // Review 25.4 D-N3: the listed record must still have the code the user compared.
        guard access[a.ref]?.first(where: { $0.id == a.machineID })?.code == a.code else {
            approval = nil
            message = UIMessage(text: VouchText.codeChanged(a.machineID), kind: .error)
            return
        }
        let status = access[a.ref]?.first { $0.id == a.machineID }?.memberStatus ?? ""
        if status == "not-member" {
            // Signed vault: this grant would vouch for the machine: ask first
            // (the sheet stays up: the confirmation replaces the approval).
            await perform(a.ref.repo) {
                let info = try await self.client.grantInfo(a.ref.repo, machineID: a.machineID)
                // The code the user confirmed must still be the record's (review 25.4 C-M2 / D-N3).
                guard info.code == a.code else { throw VaultError(VouchText.codeChanged(a.machineID)) }
                self.pendingVouch = VouchRequest(ref: a.ref, info: info, kind: .grant, code: a.code,
                                                 scanned: a.result == .match)
                self.approval = nil
            }
            if pendingVouch == nil { approval = nil }
            return
        }
        approval = nil
        // Signed vault: a member or pending member, never a vouch; unsigned: Grant as before.
        await grant(a.ref, machineID: a.machineID, allowVouch: status.isEmpty ? nil : false, code: a.code)
    }

    // MARK: - Signed vaults: vouch (25.4)

    /// "Vouch" on a pending machine: its fingerprints first (no unlock yet).
    func startVouch(_ ref: EnvRef, machineID: String) async {
        message = nil
        await perform(ref.repo) {
            let info = try await self.client.grantInfo(ref.repo, machineID: machineID)
            self.pendingVouch = VouchRequest(ref: ref, info: info, kind: .vouch, code: info.code)
        }
    }

    func cancelVouch() {
        pendingVouch = nil
    }

    /// Confirmed: grant with the vouch (`allowVouch: true`, the only call that
    /// passes it), or vouch for a pending machine. Local until Push; unlocks
    /// the environment (Face ID) only when it is locked.
    func confirmVouch() async {
        guard let v = pendingVouch, !v.code.isEmpty else { return }
        pendingVouch = nil
        switch v.kind {
        case .grant:
            await grant(v.ref, machineID: v.info.id, allowVouch: true, code: v.code)
        case .vouch:
            await perform(v.ref.repo) {
                try await self.withUnlock(v.ref) { try await $0.vouch(v.ref.repo, machineID: v.info.id, code: v.code) }
                self.markUnpushed(v.ref.repo)
                self.message = UIMessage(text: VouchText.vouched(v.info.id), kind: .pushHint(repo: v.ref.repo))
                try? await self.refreshAccess(v.ref)
            }
        }
    }

    /// This device's machine QR for `repo` (Go OwnMachine): the code from
    /// its own keys, which needs one Face ID to read the ML-KEM key.
    func loadOwnMachine(_ repo: String) async {
        await perform(repo) {
            guard let identity = self.identities[repo] else {
                throw VaultError("This \(self.device.noun) has not joined this repo yet: Join it first.")
            }
            let epoch = self.backgroundEpoch
            let own = try await self.client.ownMachine(repo, identity: identity,
                                                       reason: "Show this \(self.device.noun)'s machine code")
            guard self.backgroundEpoch == epoch else { return }
            self.ownMachines[repo] = own
        }
    }

    /// Revokes `machineIDs` on one environment (one unlock if locked), then
    /// pushes. Go's refusals (own machine, last holder, no access) come back
    /// verbatim and nothing is pushed. A failed push leaves the change local
    /// with "Push now".
    func revoke(_ ref: EnvRef, machineIDs: [String], rotate: Bool) async {
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.revoke(ref.repo, project: ref.project, environment: ref.env, machineIDs: machineIDs,
                                    rotate: rotate)
            }
            let ids = machineIDs.joined(separator: ", ")
            let what = "Revoked \(ids) on \(ref.title)" + (rotate ? ", rotated its key" : " without rotating (rotation pending)")
            try? await self.refreshAccess(ref)
            do {
                try await self.client.push(ref.repo, message: self.commitMessage(
                    ref.repo, "revoke \(ids) on \(ref.title)" + (rotate ? " and rotate" : " (rotation pending)")))
                self.unpushed[ref.repo] = nil
                self.message = UIMessage(text: what + " and pushed", kind: .info)
            } catch {
                self.markUnpushed(ref.repo)
                self.message = UIMessage(text: what + " locally, but the push failed: " + error.localizedDescription,
                                         kind: .pushHint(repo: ref.repo))
            }
        }
    }

    /// Replaces `machineID`'s v1 wrap with a hybrid v2 one (needs the
    /// environment unlocked, as grant) and pushes.
    func rewrap(_ ref: EnvRef, machineID: String) async {
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.rewrap(ref.repo, project: ref.project, environment: ref.env, machineID: machineID)
            }
            do {
                try await self.client.push(ref.repo, message: self.commitMessage(ref.repo, "re-wrap \(machineID) as v2 on \(ref.title)"))
            } catch {
                self.markUnpushed(ref.repo) // the change stays local: Push in the toolbar
                throw error
            }
            self.unpushed[ref.repo] = nil
            self.message = UIMessage(text: "Re-wrapped \(machineID) as v2 on \(ref.title) and pushed", kind: .info)
            try? await self.refreshAccess(ref)
        }
    }

    // MARK: - 25.3 app gaps: new project / environment

    /// Creates `project`/`environment` (a new project of an org vault, or a
    /// new environment of an existing one; project "" in a project vault):
    /// one Face ID checks this device's record against its own keys, then a
    /// new key is wrapped for this device only and kept unlocked, and it is
    /// pushed at once (another device creating the same name meanwhile would
    /// otherwise end up with a second key). Opens the new key list. `project`
    /// must already be `VaultNaming.project`'s form.
    func createEnvironment(_ repo: String, project: String, environment: String) async -> Bool {
        var ok = false
        await perform(repo) {
            if let problem = VaultNaming.environmentError(environment) { throw VaultError(problem) }
            guard let identity = self.identities[repo] else {
                throw VaultError("This \(self.device.noun) has not joined this repo yet: Join it first.")
            }
            let ref = EnvRef(repo: repo, project: project, env: environment)
            let epoch = self.backgroundEpoch
            try await self.client.createEnvironment(repo, project: project, environment: environment, identity: identity,
                                                    reason: "Create \(ref.title)")
            if self.backgroundEpoch == epoch { self.unlocked.insert(ref) } else { self.client.lock() }
            try? await self.loadRepo(repo)
            self.envs[Self.envsKey(repo, project)] = try? await self.client.listEnvs(repo, project: project)
            let what = "Created \(ref.title) with a new key for this \(self.device.noun) only"
            self.path.append(.keys(ref))
            do {
                try await self.client.push(repo, message: self.commitMessage(repo, "create \(ref.title)"))
                self.unpushed[repo] = nil
                self.message = UIMessage(text: what + " and pushed. Grant other machines on its Grant screen.", kind: .info)
            } catch {
                self.markUnpushed(repo)
                self.message = UIMessage(text: what + " locally, but the push failed: " + error.localizedDescription,
                                         kind: .pushHint(repo: repo))
            }
            ok = true
        }
        return ok
    }

    // MARK: - 25.3 app gaps: rotate

    /// Rotates the environment's key (one unlock if locked; clears rotation
    /// pending), then pushes. A failed push leaves it local with "Push now".
    func rotate(_ ref: EnvRef) async {
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.rotate(ref.repo, project: ref.project, environment: ref.env)
            }
            self.rotationPending[ref] = try? await self.client.rotationPending(ref.repo, project: ref.project,
                                                                               environment: ref.env)
            let what = "Rotated the key of \(ref.title)"
            do {
                try await self.client.push(ref.repo, message: self.commitMessage(ref.repo, "rotate \(ref.title)"))
                self.unpushed[ref.repo] = nil
                self.message = UIMessage(text: what + " and pushed", kind: .info)
            } catch {
                self.markUnpushed(ref.repo)
                self.message = UIMessage(text: what + " locally, but the push failed: " + error.localizedDescription,
                                         kind: .pushHint(repo: ref.repo))
            }
        }
    }

    // MARK: - 25.3 app gaps: remove a machine everywhere

    /// Opens the Remove machine confirmation with Go's plan (no unlock).
    func startRemoveMachine(_ repo: String, machineID: String) async {
        await perform(repo) {
            let own = self.identities[repo]?.machineID ?? ""
            self.removalPlan = try await self.client.removeMachinePlan(repo, machineID: machineID, selfID: own)
        }
    }

    func cancelRemoveMachine() { removalPlan = nil }

    /// Removes the planned machine (record and every wrap), rotating each
    /// affected key once (one Face ID for the environments not unlocked yet)
    /// or recording rotation pending (one Face ID: this device's keys, review
    /// 25.4 D-M1), then pushes.
    func confirmRemoveMachine(_ repo: String, rotate: Bool) async {
        guard let plan = removalPlan else { return }
        removalPlan = nil
        await perform(repo) {
            guard let identity = self.identities[repo] else {
                throw VaultError("This \(self.device.noun) has not joined this repo yet: Join it first.")
            }
            let refs = plan.envs.map { EnvRef(repo: repo, project: $0.project, env: $0.env) }
            // Unsigned (review 25.4 D-M1): without rotation Go needs this device's keys (one Face ID), like
            // Revoke; with rotation the environments not unlocked yet need them.
            var needsUnlock = !rotate || refs.contains { !self.unlocked.contains($0) }
            // Signed vault (25.4): the removal record and a rotation-pending entry are signed too, so this
            // device's keys are needed unless every affected environment (and one at least) is unlocked.
            if self.vaultStatuses[repo]?.signed == true {
                needsUnlock = refs.contains { !self.unlocked.contains($0) } || !self.unlocked.contains { $0.repo == repo }
            }
            let epoch = self.backgroundEpoch
            try await self.client.removeMachine(repo, machineID: plan.machineID, identity: identity, rotate: rotate,
                                                unlockReason: needsUnlock ? "Remove \(plan.machineID)" : nil)
            if rotate {
                if self.backgroundEpoch == epoch { self.unlocked.formUnion(refs) } else { self.client.lock() }
            }
            self.machines[repo] = try? await self.client.listMachines(repo)
            await self.refreshPending(repo: repo)
            let what = "Removed \(plan.machineID)" + (plan.envs.isEmpty ? "" : rotate
                ? " and rotated the key of " + plan.envs.map(\.label).joined(separator: ", ")
                : " without rotating (rotation pending)")
            do {
                try await self.client.push(repo, message: self.commitMessage(repo, "remove machine \(plan.machineID)"
                    + (rotate && !plan.envs.isEmpty ? " (keys rotated)" : "")))
                self.unpushed[repo] = nil
                self.message = UIMessage(text: what + "; pushed", kind: .info)
            } catch {
                self.markUnpushed(repo)
                self.message = UIMessage(text: what + " locally, but the push failed: " + error.localizedDescription,
                                         kind: .pushHint(repo: repo))
            }
        }
    }

    // MARK: - 25.3 app gaps: .env import / export

    /// The key names a pasted .env would add and replace (no unlock). Errors
    /// name line numbers only, never the text.
    func previewDotEnv(_ ref: EnvRef, text: String) async -> DotEnvPreview? {
        var out: DotEnvPreview?
        await perform(ref.repo) {
            out = try await self.client.previewDotEnv(ref.repo, project: ref.project, environment: ref.env, text: text)
        }
        return out
    }

    /// Encrypts every KEY=VALUE of `text` locally (one unlock if locked);
    /// Push publishes it. Returns to the key list on success.
    func importDotEnv(_ ref: EnvRef, text: String, count: Int) async -> Bool {
        var ok = false
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.importDotEnv(ref.repo, project: ref.project, environment: ref.env, text: text)
            }
            self.markUnpushed(ref.repo)
            try await self.fetchKeys(ref)
            if case .importDotEnv(let r) = self.path.last, r == ref { self.path.removeLast() }
            self.message = UIMessage(text: "Imported \(count) secret(s) into \(ref.title) locally. Push to publish them.",
                                     kind: .pushHint(repo: ref.repo))
            ok = true
        }
        return ok
    }

    /// Copies every secret of the environment as .env text (one unlock if
    /// locked) to the pasteboard: this device only, cleared after 60 s. The
    /// text is never kept in the model or shown.
    func copyDotEnv(_ ref: EnvRef) async {
        await perform(ref.repo) {
            let epoch = self.backgroundEpoch
            let text = try await self.withUnlock(ref) {
                try await $0.exportDotEnv(ref.repo, project: ref.project, environment: ref.env)
            }
            guard self.backgroundEpoch == epoch else { return }
            SecretPasteboard.copy(text)
            let n = (try? await self.client.listKeys(ref.repo, project: ref.project, environment: ref.env).count) ?? 0
            self.message = UIMessage(text: "Copied \(n) secret(s) of \(ref.title) as .env. The clipboard clears in "
                + "\(Int(SecretPasteboard.seconds)) s.", kind: .info)
        }
    }

    // MARK: - Settings and lifecycle

    /// Stores (or with "" removes) the token and recreates the client with it.
    func saveToken(_ raw: String) async {
        let token = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        await perform {
            try self.applyToken(token)
            self.message = UIMessage(text: token.isEmpty ? "Token removed" : "Token saved", kind: .info)
        }
    }

    /// The one token path (Settings and QR): Keychain, then a new client.
    private func applyToken(_ token: String) throws {
        if token.isEmpty { try tokens.clear() } else { try tokens.save(token) }
        try swapClient(token: token)
        hasToken = !token.isEmpty
    }

    /// A new client with `token` (nothing stored): every key is locked first.
    private func swapClient(token: String) throws {
        client.lock()
        unlocked.removeAll()
        revealed = nil
        client = try makeClient(token)
        if let problem = applyHostTokens(to: client) { message = problem }
    }

    // MARK: - Show QR (the same link as `pqvolt mobile link`)

    /// Whether `repo` can be shown as a QR code: the link format is
    /// GitHub-only, so repos on other git hosts have no QR.
    func canShowQR(_ repo: String) -> Bool {
        guard let url = repos.first(where: { $0.id == repo })?.url else { return false }
        return (try? RepoLink.build(repo: url, token: nil)) != nil
    }

    /// The link Show QR encodes for `repo`: repo only, or with this device's
    /// GitHub token while `qrIncludeToken` is on. Built by Go (BuildLink, the
    /// CLI's builder); never a host token.
    func repoLink(_ repo: String) throws -> String {
        guard let url = repos.first(where: { $0.id == repo })?.url else {
            throw VaultError("Unknown repo \(repo).")
        }
        var token: String?
        if qrIncludeToken {
            token = try tokens.load()
            if token?.isEmpty ?? true { throw VaultError("No GitHub token is stored on this \(device.noun).") }
        }
        // Signed vault (25.4): the link carries the vault ID this device pinned,
        // so the scanning device pins it too (never an ID it has not trusted).
        var vaultID: String?
        // Review 25.4 D-L1: without a vault status (still loading, or it failed: e.g. the vault ID no longer
        // matches) the code is not drawn, never silently without the vault ID.
        guard let status = vaultStatuses[repo] else {
            if let problem = vaultStatusErrors[repo] {
                throw VaultError("The vault could not be checked, so no QR code is shown: \(problem)")
            }
            throw VaultError("Checking the vault…")
        }
        if status.signed {
            guard status.pinned else {
                throw VaultError("Confirm this vault's ID first (tap its vault line on the repo screen): the QR code carries it.")
            }
            vaultID = status.vaultID
        }
        return try RepoLink.build(repo: url, vaultID: vaultID, token: token)
    }

    /// The "Include this device's token" toggle. Turning it on needs a
    /// stored GitHub token and a fresh Face ID (the token cannot otherwise be
    /// read out of the app); without a token, on cancel or failure it stays
    /// off and says why. On lasts for this screen visit only.
    func setQRIncludeToken(_ on: Bool) async {
        guard on else { qrIncludeToken = false; return }
        let token = (try? tokens.load()) ?? nil
        guard let token, !token.isEmpty else {
            qrIncludeToken = false
            message = UIMessage(text: "No GitHub token is stored on this \(device.noun): set one in Settings first.",
                                kind: .token)
            return
        }
        let screen = path.last
        let epoch = backgroundEpoch
        do {
            try await biometry.confirm(reason: "Show this \(device.noun)'s GitHub token in a QR code")
        } catch {
            qrIncludeToken = false
            if case .cancelled? = error as? HWError {
                message = UIMessage(text: "Face ID cancelled. The QR code stays without the token.", kind: .info)
            } else {
                message = Self.classify(error, repo: nil)
            }
            return
        }
        // Left the screen or the foreground while Face ID ran: stay off.
        guard path.last == screen, backgroundEpoch == epoch, case .repoQR = screen else { return }
        qrIncludeToken = true
    }

    // MARK: - QR onboarding (`pqvolt mobile link`)

    func startScan() {
        pendingLink = nil
        scanning = true
    }

    /// The scanner's result (camera or test seam). Parsed by Go only; a
    /// valid link waits in `pendingLink` for confirmation, anything else is
    /// an error and changes nothing.
    func scanned(_ text: String) {
        scanning = false
        do {
            pendingLink = try OnboardingLink.parse(text)
        } catch {
            pendingLink = nil
            // Go's parse errors never contain the token.
            message = UIMessage(text: "This is not a pqvolt QR code (from `pqvolt mobile link`): "
                + error.localizedDescription, kind: .error)
        }
    }

    func cancelOnboarding() {
        scanning = false
        pendingLink = nil
    }

    /// Confirmed: add (clone) the repo, with the link's token (if any) in
    /// the client; the token is stored (the Settings token path) only once
    /// the add succeeded. A failed add (e.g. the QR's vault ID does not
    /// match) restores the client with the stored token (review 25.4 D-L2).
    func confirmLink() async {
        guard let link = pendingLink else { return }
        pendingLink = nil
        await perform {
            if let token = link.token { try self.swapClient(token: token) }
            let id: String
            do {
                // A QR with a vault ID: Go pins it after checking the clone is that vault (no sheet).
                id = try await self.client.addRepo(link.repo, vaultID: link.vaultID)
            } catch {
                if link.token != nil {
                    // The stored token was never touched: back to it.
                    let stored = (try? self.tokens.load()) ?? nil
                    try? self.swapClient(token: stored ?? "")
                }
                throw error
            }
            if let token = link.token {
                try self.tokens.save(token)
                self.hasToken = true
            }
            self.repos = try await self.client.listRepos()
            if link.vaultID != nil {
                let status = try await self.client.vaultStatus(id)
                self.vaultStatuses[id] = status
                self.message = UIMessage(text: "Signed vault \(status.short) added."
                    + (link.hasToken ? " The GitHub token was saved." : ""), kind: .info)
                return
            }
            self.message = UIMessage(text: "Added \(id)" + (link.hasToken ? " and saved the GitHub token" : ""),
                                     kind: .info)
            try await self.askTrustIfSigned(id)
        }
    }

    /// Not in the foreground (app switcher, background, locked screen):
    /// zero the master keys and drop shown values and drafts (Review Focus 3).
    ///
    /// The Face ID prompt also makes the app inactive: that lock runs before
    /// the authenticated unlock starts, so it does not undo it, but it does
    /// re-lock every OTHER unlocked environment (by design: `.inactive` is
    /// also the app switcher; LifecycleTests pins this, rc2 item 27 G). It
    /// keeps typed drafts, though (`BiometricPrompt.isShowing`, N8).
    func scenePhaseChanged(_ phase: ScenePhase) {
        if phase == .active { reloadTokenIfMissing() }
        let action = Self.lifecycleAction(for: phase)
        guard action.lock else { return }
        if action.dropInFlight {
            backgroundEpoch += 1
            // A scanned link (it may hold a token) does not wait in the background (review 25.4 D-N6).
            pendingLink = nil
        }
        lock()
        // A token QR never survives leaving the foreground.
        qrIncludeToken = false
        // Our own Face ID prompt (`.inactive` while it is up) keeps typed
        // drafts: the user did not leave the app (review 25.4 N8).
        if action.dropInFlight || !BiometricPrompt.isShowing { privacyEpoch += 1 }
    }

    /// What a scene phase does to the keys (the decision `scenePhaseChanged`
    /// applies; unit-tested in LifecycleTests).
    struct LifecycleAction: Equatable {
        /// Zero every master key, drop the shown value and typed drafts.
        let lock: Bool
        /// Also drop an unlock/reveal still running (it must not land after).
        let dropInFlight: Bool
    }

    nonisolated static func lifecycleAction(for phase: ScenePhase) -> LifecycleAction {
        switch phase {
        case .active: LifecycleAction(lock: false, dropInFlight: false)
        // The app really left: nothing started before may complete.
        case .background: LifecycleAction(lock: true, dropInFlight: true)
        // .inactive: app switcher, Control Center, and our own Face ID
        // prompt. The unlock that showed the prompt must survive it.
        default: LifecycleAction(lock: true, dropInFlight: false)
        }
    }

    /// iOS may launch (prewarm) the app before the device is unlocked, and
    /// `init` runs then: the token (`WhenUnlockedThisDeviceOnly`) can't be
    /// read and the client starts without it. On coming to the foreground,
    /// read it again and recreate the client if it is there now.
    private func reloadTokenIfMissing() {
        let unavailable = client is UnavailableClient
        guard !hasToken || unavailable else { return }
        let token: String
        do {
            token = try tokens.load() ?? ""
        } catch {
            return // still not readable (locked): try again next time
        }
        guard !token.isEmpty || unavailable else { return }
        guard let fresh = try? makeClient(token) else { return }
        client.lock()
        unlocked.removeAll()
        revealed = nil
        client = fresh
        hasToken = !token.isEmpty
        if message?.kind == .token || unavailable { message = nil }
    }

    func openSettings() {
        path.append(.settings)
    }
}

/// Stand-in when the Go client could not be created: every call explains why.
private struct UnavailableClient: VaultClient {
    let reason: String
    private func fail() throws -> Never { throw VaultError("The vault client is not available: \(reason)") }
    func addRepo(_ url: String, vaultID: String?) async throws -> String { try fail() }
    func setHostToken(host: String, username: String, token: String) throws { try fail() }
    func listRepos() async throws -> [RepoInfo] { try fail() }
    func listProjects(_ repoID: String) async throws -> [String] { try fail() }
    func listEnvs(_ repoID: String, project: String) async throws -> [String] { try fail() }
    func listKeys(_ repoID: String, project: String, environment: String) async throws -> [String] { try fail() }
    func listMachines(_ repoID: String) async throws -> [MachineInfo] { try fail() }
    func reveal(_ repoID: String, project: String, environment: String, key: String) async throws -> String { try fail() }
    func put(_ repoID: String, project: String, environment: String, key: String, value: String) async throws { try fail() }
    func delete(_ repoID: String, project: String, environment: String, key: String) async throws { try fail() }
    func grant(_ repoID: String, project: String, environment: String, machineID: String) async throws { try fail() }
    func listAccess(_ repoID: String, project: String, environment: String) async throws -> [AccessInfo] { try fail() }
    func rewrap(_ repoID: String, project: String, environment: String, machineID: String) async throws { try fail() }
    func revoke(_ repoID: String, project: String, environment: String, machineIDs: [String], rotate: Bool) async throws { try fail() }
    func rotationPending(_ repoID: String, project: String, environment: String) async throws -> RotationStatus { try fail() }
    func sync(_ repoID: String) async throws -> String { try fail() }
    func discardLocal(_ repoID: String) async throws { try fail() }
    func rewriteStatus(_ repoID: String) async throws -> RewriteInfo { try fail() }
    func acceptRewrite(_ repoID: String, expectRemote: String) async throws { try fail() }
    func push(_ repoID: String, message: String) async throws { try fail() }
    func join(_ repoID: String, machineName: String, hostname: String) async throws -> RepoIdentity { try fail() }
    func unlock(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                reason: String) async throws { try fail() }
    func forgetIdentity(machineID: String) async throws { try fail() }
    func ownMachine(_ repoID: String, identity: RepoIdentity, reason: String) async throws -> OwnMachine { try fail() }
    func createEnvironment(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                           reason: String) async throws { try fail() }
    func rotate(_ repoID: String, project: String, environment: String) async throws { try fail() }
    func removeMachinePlan(_ repoID: String, machineID: String, selfID: String) async throws -> RemovalPlan { try fail() }
    func removeMachine(_ repoID: String, machineID: String, identity: RepoIdentity, rotate: Bool,
                       unlockReason: String?) async throws { try fail() }
    func previewDotEnv(_ repoID: String, project: String, environment: String, text: String) async throws -> DotEnvPreview { try fail() }
    func importDotEnv(_ repoID: String, project: String, environment: String, text: String) async throws { try fail() }
    func exportDotEnv(_ repoID: String, project: String, environment: String) async throws -> String { try fail() }
    func lock() {}
    func vaultStatus(_ repoID: String) async throws -> VaultStatus { try fail() }
    func trustVault(_ repoID: String, vaultID: String, machineID: String) async throws { try fail() }
    func forgetTrust(_ repoID: String) async throws { try fail() }
    func removeRepo(_ repoID: String) async throws { try fail() }
    func listKeysStatus(_ repoID: String, project: String, environment: String) async throws -> [KeyStatus] { try fail() }
    func grantInfo(_ repoID: String, machineID: String) async throws -> GrantInfo { try fail() }
    func grantSigned(_ repoID: String, project: String, environment: String, machineID: String,
                     allowVouch: Bool, code: String) async throws { try fail() }
    func vouch(_ repoID: String, machineID: String, code: String) async throws { try fail() }
}

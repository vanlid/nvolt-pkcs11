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
    case settings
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
        /// The device key is gone: offer re-join (Review Focus 1/2).
        case keyGone(repo: String, machineID: String)
        /// A local change waits for Push.
        case pushHint(repo: String)
    }

    let id = UUID()
    let text: String
    let kind: Kind
    /// For `.conflict`: re-runs the operation that failed.
    var retry: (@MainActor () async -> Void)?
}

/// The one revealed secret value (cleared on background, navigation, 30 s).
struct RevealedValue: Equatable {
    let ref: EnvRef
    let key: String
    let value: String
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
        }
    }
    private(set) var busy = 0
    var message: UIMessage?
    private(set) var hasToken = false

    private(set) var repos: [RepoInfo] = []
    private(set) var projects: [String: [String]] = [:]
    private(set) var envs: [String: [String]] = [:]
    private(set) var keys: [EnvRef: [String]] = [:]
    private(set) var machines: [String: [MachineInfo]] = [:]
    private(set) var identities: [String: RepoIdentity]
    /// Machine ID shown on the Join screen right after a join.
    private(set) var justJoined: [String: String] = [:]
    /// Environments unlocked in this session (the Go client holds the keys).
    private(set) var unlocked: Set<EnvRef> = []
    private(set) var revealed: RevealedValue?
    /// Bumped whenever the app leaves the foreground: screens drop typed drafts.
    private(set) var privacyEpoch = 0
    /// Bumped when the app goes to the background. An unlock or reveal that
    /// spans a bump is dropped. Not bumped for `.inactive`: the Face ID
    /// prompt itself makes the app inactive, and its result may arrive
    /// before the app is active again.
    private var backgroundEpoch = 0

    static let hostname = "iPhone"

    private var client: VaultClient
    private let tokens: TokenStore
    private let identityStore: IdentityStore
    private let makeClient: (String) throws -> VaultClient

    init(tokens: TokenStore, identityStore: IdentityStore, makeClient: @escaping (String) throws -> VaultClient) {
        self.tokens = tokens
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
        } catch {
            client = UnavailableClient(reason: error.localizedDescription)
            startMessage = UIMessage(text: error.localizedDescription, kind: .error)
        }
        message = startMessage
    }

    /// The real app: Go client, Keychain token, identities in Application Support.
    static func live() -> AppModel {
        let dir = dataDirectory()
        return AppModel(tokens: KeychainTokenStore(), identityStore: FileIdentityStore(directory: dir)) { token in
            try GoVaultClient(dataDir: dir, token: token)
        }
    }

    /// UI tests (`-uiTestFakeClient`): fake client, nothing persisted.
    static func fake() -> AppModel {
        let fake = FakeVaultClient()
        return AppModel(tokens: MemoryTokenStore(), identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities)) { _ in
            fake
        }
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
                return UIMessage(text: (hw.errorDescription ?? "") + "\n\nAfterwards, on another machine: nvolt machine rm \(id)",
                                 kind: repo.map { .keyGone(repo: $0, machineID: id) } ?? .error)
            default:
                break
            }
        }
        let text = error.localizedDescription
        if VaultErrorText.isToken(text) {
            return UIMessage(text: text + "\n\nCheck the GitHub token in Settings (fine-grained, contents: read/write on this repo).",
                             kind: .token)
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
            do {
                try await self.client.sync(repo)
            } catch {
                self.unlocked = self.unlocked.filter { $0.repo != repo }
                try? await self.loadRepo(repo)
                throw error
            }
            try await self.loadRepo(repo)
        }
    }

    private func loadRepo(_ repo: String) async throws {
        projects[repo] = try await client.listProjects(repo)
        machines[repo] = try await client.listMachines(repo)
    }

    func loadEnvs(_ repo: String, project: String) async {
        await perform(repo) { self.envs[Self.envsKey(repo, project)] = try await self.client.listEnvs(repo, project: project) }
    }

    func loadKeys(_ ref: EnvRef) async {
        await perform(ref.repo) {
            self.keys[ref] = try await self.client.listKeys(ref.repo, project: ref.project, environment: ref.env)
        }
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

    func addRepo(_ url: String) async {
        await perform {
            _ = try await self.client.addRepo(url.trimmingCharacters(in: .whitespacesAndNewlines))
            self.repos = try await self.client.listRepos()
        }
    }

    func sync(_ repo: String) async {
        await perform(repo) {
            do {
                try await self.client.sync(repo)
            } catch {
                self.unlocked = self.unlocked.filter { $0.repo != repo }
                throw error
            }
            try await self.loadRepo(repo)
            self.message = UIMessage(text: "Up to date", kind: .info)
        }
    }

    func push(_ repo: String) async {
        await perform(repo) {
            try await self.client.push(repo, message: self.commitMessage(repo, "update"))
            try await self.loadRepo(repo)
            self.message = UIMessage(text: "Pushed", kind: .info)
        }
    }

    /// The conflict way out (confirmed in the UI): drop local edits, keep the remote.
    func discardLocal(_ repo: String) async {
        await perform(repo) {
            try await self.client.discardLocal(repo)
            self.unlocked = self.unlocked.filter { $0.repo != repo }
            try await self.loadRepo(repo)
            self.message = UIMessage(text: "Local changes discarded", kind: .info)
        }
    }

    private func commitMessage(_ repo: String, _ what: String) -> String {
        "nvolt iOS: \(what) from \(identities[repo]?.machineID ?? Self.hostname)"
    }

    // MARK: - Join

    /// Creates a fresh device identity for `repo` and joins with it; the
    /// identity is stored before the grant hint is shown.
    func join(_ repo: String) async {
        await perform(repo) {
            let identity = try await self.client.join(repo, hostname: Self.hostname)
            try self.identityStore.set(identity, for: repo)
            self.identities[repo] = identity
            self.justJoined[repo] = identity.machineID
            self.machines[repo] = try? await self.client.listMachines(repo)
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
            throw VaultError("This iPhone has not joined this repo yet: open the repo and Join it first.")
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

    /// Put in the local clone; Push publishes it.
    func save(_ ref: EnvRef, key: String, value: String) async -> Bool {
        var ok = false
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.put(ref.repo, project: ref.project, environment: ref.env, key: key, value: value)
            }
            self.revealed = nil
            self.keys[ref] = try await self.client.listKeys(ref.repo, project: ref.project, environment: ref.env)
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
            self.keys[ref] = try await self.client.listKeys(ref.repo, project: ref.project, environment: ref.env)
            if case .secret = self.path.last { self.path.removeLast() }
            self.message = UIMessage(text: "Deleted \(key) locally. Push to publish it.", kind: .pushHint(repo: ref.repo))
        }
    }

    /// Grants `machineID` on the environment (needs it unlocked) and pushes.
    func grant(_ ref: EnvRef, machineID: String) async {
        await perform(ref.repo) {
            try await self.withUnlock(ref) {
                try await $0.grant(ref.repo, project: ref.project, environment: ref.env, machineID: machineID)
            }
            try await self.client.push(ref.repo, message: self.commitMessage(ref.repo, "grant \(machineID) on \(ref.title)"))
            self.message = UIMessage(text: "Granted \(machineID) on \(ref.title) and pushed", kind: .info)
        }
    }

    // MARK: - Settings and lifecycle

    /// Stores (or with "" removes) the token and recreates the client with it.
    func saveToken(_ raw: String) async {
        let token = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        await perform {
            if token.isEmpty { try self.tokens.clear() } else { try self.tokens.save(token) }
            self.client.lock()
            self.unlocked.removeAll()
            self.revealed = nil
            self.client = try self.makeClient(token)
            self.hasToken = !token.isEmpty
            self.message = UIMessage(text: token.isEmpty ? "Token removed" : "Token saved", kind: .info)
        }
    }

    /// Not in the foreground (app switcher, background, locked screen):
    /// zero the master keys and drop shown values and drafts (Review Focus 3).
    ///
    /// The Face ID prompt also makes the app inactive: that lock runs before
    /// the authenticated unlock starts, so it does not undo it.
    func scenePhaseChanged(_ phase: ScenePhase) {
        guard phase != .active else { return }
        if phase == .background { backgroundEpoch += 1 }
        lock()
        privacyEpoch += 1
    }

    func openSettings() {
        path.append(.settings)
    }
}

/// Stand-in when the Go client could not be created: every call explains why.
private struct UnavailableClient: VaultClient {
    let reason: String
    private func fail() throws -> Never { throw VaultError("The vault client is not available: \(reason)") }
    func addRepo(_ url: String) async throws -> String { try fail() }
    func listRepos() async throws -> [RepoInfo] { try fail() }
    func listProjects(_ repoID: String) async throws -> [String] { try fail() }
    func listEnvs(_ repoID: String, project: String) async throws -> [String] { try fail() }
    func listKeys(_ repoID: String, project: String, environment: String) async throws -> [String] { try fail() }
    func listMachines(_ repoID: String) async throws -> [MachineInfo] { try fail() }
    func reveal(_ repoID: String, project: String, environment: String, key: String) async throws -> String { try fail() }
    func put(_ repoID: String, project: String, environment: String, key: String, value: String) async throws { try fail() }
    func delete(_ repoID: String, project: String, environment: String, key: String) async throws { try fail() }
    func grant(_ repoID: String, project: String, environment: String, machineID: String) async throws { try fail() }
    func sync(_ repoID: String) async throws { try fail() }
    func discardLocal(_ repoID: String) async throws { try fail() }
    func push(_ repoID: String, message: String) async throws { try fail() }
    func join(_ repoID: String, hostname: String) async throws -> RepoIdentity { try fail() }
    func unlock(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                reason: String) async throws { try fail() }
    func forgetIdentity(machineID: String) async throws { try fail() }
    func lock() {}
}

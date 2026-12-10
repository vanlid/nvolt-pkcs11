import Foundation
import NvoltCore

/// A vault repo registered in the app (pkg/mobile ListRepos).
struct RepoInfo: Codable, Hashable, Sendable, Identifiable {
    let id: String
    let url: String
    /// "org" or "project".
    let kind: String
}

/// A machine of a vault repo (pkg/mobile ListMachines).
struct MachineInfo: Codable, Hashable, Sendable, Identifiable {
    let id: String
    let hostname: String
    let keyType: String
    let hasPQ: Bool
    /// The machine code of the record (combined fingerprint of its classical
    /// and ML-KEM public keys, "XXXX-XXXX-XXXX-XXXX-XXXX"); "" when its keys
    /// do not decode (25.3).
    let code: String

    enum CodingKeys: String, CodingKey {
        case id, hostname, code
        case keyType = "key_type"
        case hasPQ = "has_pq"
    }

    init(id: String, hostname: String, keyType: String, hasPQ: Bool, code: String = "") {
        self.id = id
        self.hostname = hostname
        self.keyType = keyType
        self.hasPQ = hasPQ
        self.code = code
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        keyType = try c.decodeIfPresent(String.self, forKey: .keyType) ?? ""
        hasPQ = try c.decodeIfPresent(Bool.self, forKey: .hasPQ) ?? false
        code = try c.decodeIfPresent(String.self, forKey: .code) ?? ""
    }
}

/// One machine's access to an environment (pkg/mobile ListAccess): Go
/// decides `canGrant`/`canRewrap`/`reason` and the order (grantable, refused,
/// granted).
struct AccessInfo: Codable, Hashable, Sendable, Identifiable {
    let id: String
    let hostname: String
    /// "rsa", "p256", "p384", "p521", "x25519".
    let keyType: String
    let hasPQ: Bool
    let hasAccess: Bool
    /// "v1" (RSA-OAEP), "v2" (hybrid), "classical" (classical-v1: EC/X25519
    /// without ML-KEM) or "" (no access / unparsable wrap).
    let wrapScheme: String
    /// The machine key's classical scheme (Go keytype.SchemeFor:
    /// "rsa-oaep-sha256", "p256-ecdh", "p384-ecdh", "p521-ecdh", "x25519");
    /// "" for an unknown key type or a core that does not send it.
    let classicalAlg: String
    let canGrant: Bool
    let canRewrap: Bool
    let reason: String
    /// The record's machine code (as `MachineInfo.code`); "" when its keys do not decode.
    let code: String

    enum CodingKeys: String, CodingKey {
        case id, hostname, reason, code
        case keyType = "key_type"
        case hasPQ = "has_pq"
        case hasAccess = "has_access"
        case wrapScheme = "wrap_scheme"
        case classicalAlg = "classical_alg"
        case canGrant = "can_grant"
        case canRewrap = "can_rewrap"
    }

    init(id: String, hostname: String, keyType: String, hasPQ: Bool, hasAccess: Bool, wrapScheme: String,
         classicalAlg: String = "", canGrant: Bool, canRewrap: Bool, reason: String, code: String = "") {
        self.id = id
        self.hostname = hostname
        self.keyType = keyType
        self.hasPQ = hasPQ
        self.hasAccess = hasAccess
        self.wrapScheme = wrapScheme
        self.classicalAlg = classicalAlg
        self.canGrant = canGrant
        self.canRewrap = canRewrap
        self.reason = reason
        self.code = code
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        keyType = try c.decodeIfPresent(String.self, forKey: .keyType) ?? ""
        hasPQ = try c.decodeIfPresent(Bool.self, forKey: .hasPQ) ?? false
        hasAccess = try c.decodeIfPresent(Bool.self, forKey: .hasAccess) ?? false
        wrapScheme = try c.decodeIfPresent(String.self, forKey: .wrapScheme) ?? ""
        // Added in rc2: absent from older cores.
        classicalAlg = try c.decodeIfPresent(String.self, forKey: .classicalAlg) ?? ""
        canGrant = try c.decodeIfPresent(Bool.self, forKey: .canGrant) ?? false
        canRewrap = try c.decodeIfPresent(Bool.self, forKey: .canRewrap) ?? false
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        // Added in 25.3: absent from older cores.
        code = try c.decodeIfPresent(String.self, forKey: .code) ?? ""
    }

    /// The wrap scheme in words: "v1", "hybrid v2", "classical-v1"; "" for none.
    var wrapLabel: String {
        switch wrapScheme {
        case "v1": "v1"
        case "v2": "hybrid v2"
        case "classical": "classical-v1"
        default: ""
        }
    }

    /// The classical scheme alone, for machines without access ("p256-ecdh").
    var schemeLabel: String { classicalAlg }

    /// "has access (hybrid v2, p256-ecdh)" / "has access (classical-v1,
    /// x25519)" / "has access (v1, rsa-oaep-sha256)"; without classical_alg
    /// just the wrap scheme.
    var accessLabel: String {
        let parts = [wrapLabel, classicalAlg].filter { !$0.isEmpty }
        if wrapLabel.isEmpty { return reason.isEmpty ? "has access" : reason }
        return "has access (\(parts.joined(separator: ", ")))"
    }
}

/// pkg/mobile OwnMachine: this device's machine QR in one repo. `code` comes
/// from the device's own keys; `vaultCode` is the code of the repo's record
/// for `id` ("" when not listed). They differ when someone changed the record.
struct OwnMachine: Decodable, Equatable, Sendable {
    let id: String
    let code: String
    /// The machine QR payload (`nvolt://machine?id=..&fp=..`), built by Go.
    let link: String
    let inVault: Bool
    let vaultCode: String

    enum CodingKeys: String, CodingKey {
        case id, code, link
        case inVault = "in_vault"
        case vaultCode = "vault_code"
    }

    init(id: String, code: String, link: String, inVault: Bool, vaultCode: String) {
        self.id = id
        self.code = code
        self.link = link
        self.inVault = inVault
        self.vaultCode = vaultCode
    }

    var recordMatches: Bool { inVault && vaultCode == code }
}

/// pkg/mobile RotationPending: machines removed without rotating the key.
struct RotationStatus: Codable, Hashable, Sendable {
    struct Removal: Codable, Hashable, Sendable {
        let machineID: String
        let removedAt: String
        let removedBy: String

        enum CodingKeys: String, CodingKey {
            case machineID = "machine_id"
            case removedAt = "removed_at"
            case removedBy = "removed_by"
        }
    }

    let pending: Bool
    let removed: [Removal]

    init(pending: Bool, removed: [Removal]) {
        self.pending = pending
        self.removed = removed
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        pending = try c.decode(Bool.self, forKey: .pending)
        removed = try c.decodeIfPresent([Removal].self, forKey: .removed) ?? []
    }

    /// "Rotation pending: a, b", or nil when nothing is pending.
    var bannerText: String? {
        pending ? "Rotation pending: " + removed.map(\.machineID).joined(separator: ", ") : nil
    }
}

/// pkg/mobile RemoveMachinePlan: what "Remove machine" would touch, for the
/// confirmation (25.3, `pqvolt machine rm`).
struct RemovalPlan: Decodable, Equatable, Sendable {
    struct Env: Decodable, Equatable, Sendable {
        let project: String
        let env: String
        let label: String
        let lastHolder: Bool
        let canRotate: Bool

        enum CodingKeys: String, CodingKey {
            case project, env, label
            case lastHolder = "last_holder"
            case canRotate = "can_rotate"
        }

        init(project: String, env: String, label: String, lastHolder: Bool, canRotate: Bool) {
            self.project = project
            self.env = env
            self.label = label
            self.lastHolder = lastHolder
            self.canRotate = canRotate
        }
    }

    let machineID: String
    let hostname: String
    /// The environments (every project) where the machine has a wrap.
    let envs: [Env]
    let canRemove: Bool
    /// Why it cannot be removed ("" when it can).
    let reason: String
    let canRotate: Bool
    /// Why the keys cannot be rotated from this device ("" when they can).
    let rotateReason: String
    /// A removal without rotation is recorded as rotation pending.
    let managed: Bool

    enum CodingKeys: String, CodingKey {
        case hostname, envs, reason, managed
        case machineID = "machine_id"
        case canRemove = "can_remove"
        case canRotate = "can_rotate"
        case rotateReason = "rotate_reason"
    }

    init(machineID: String, hostname: String, envs: [Env], canRemove: Bool, reason: String, canRotate: Bool,
         rotateReason: String, managed: Bool) {
        self.machineID = machineID
        self.hostname = hostname
        self.envs = envs
        self.canRemove = canRemove
        self.reason = reason
        self.canRotate = canRotate
        self.rotateReason = rotateReason
        self.managed = managed
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        machineID = try c.decode(String.self, forKey: .machineID)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        envs = try c.decodeIfPresent([Env].self, forKey: .envs) ?? []
        canRemove = try c.decodeIfPresent(Bool.self, forKey: .canRemove) ?? false
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        canRotate = try c.decodeIfPresent(Bool.self, forKey: .canRotate) ?? false
        rotateReason = try c.decodeIfPresent(String.self, forKey: .rotateReason) ?? ""
        managed = try c.decodeIfPresent(Bool.self, forKey: .managed) ?? false
    }
}

/// pkg/mobile PreviewDotEnv: the key names (never values) a pasted .env adds
/// and replaces.
struct DotEnvPreview: Decodable, Equatable, Sendable {
    let new: [String]
    let replace: [String]

    init(new: [String], replace: [String]) {
        self.new = new
        self.replace = replace
    }

    var count: Int { new.count + replace.count }
}

/// pkg/mobile RewriteStatus: whether the remote history was rewritten (force
/// push, reset) and what accepting it would drop.
struct RewriteInfo: Decodable, Equatable, Sendable {
    let rewritten: Bool
    let branch: String
    let seen: String
    /// Remote head hash; AcceptRewrite refuses when it moved since.
    let remote: String
    /// "<7 hex> <subject>" of the commits this device had and the remote lost.
    let dropped: [String]
    let localChanges: Int

    enum CodingKeys: String, CodingKey {
        case rewritten, branch, seen, remote, dropped
        case localChanges = "local_changes"
    }

    init(rewritten: Bool, branch: String, seen: String, remote: String, dropped: [String], localChanges: Int) {
        self.rewritten = rewritten
        self.branch = branch
        self.seen = seen
        self.remote = remote
        self.dropped = dropped
        self.localChanges = localChanges
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rewritten = try c.decodeIfPresent(Bool.self, forKey: .rewritten) ?? false
        branch = try c.decodeIfPresent(String.self, forKey: .branch) ?? ""
        seen = try c.decodeIfPresent(String.self, forKey: .seen) ?? ""
        remote = try c.decodeIfPresent(String.self, forKey: .remote) ?? ""
        dropped = try c.decodeIfPresent([String].self, forKey: .dropped) ?? []
        localChanges = try c.decodeIfPresent(Int.self, forKey: .localChanges) ?? 0
    }

    /// "N local changes not pushed will be discarded"; nil when N is 0.
    var discardText: String? {
        localChanges > 0
            ? "\(localChanges) local \(localChanges == 1 ? "change" : "changes") not pushed will be discarded" : nil
    }
}

/// Sync feedback text: Go's SyncMessage of a SyncWithSummary JSON, shown
/// verbatim (same wording as Android).
enum SyncText {
    static func message(_ summaryJSON: String) -> String { MobileSyncMessage(summaryJSON) }
}

/// What this iPhone stores per joined repo (ruling R6): its machine ID there
/// and the framed sealed blob Join returned (only a Keychain reference inside).
struct RepoIdentity: Codable, Hashable, Sendable {
    let machineID: String
    let sealedBlob: Data
}

/// The app's view of pkg/mobile's Client plus the device hardware.
///
/// Every method may block (git, network, Secure Enclave, Face ID) and runs off
/// the main actor; list results are decoded off the main actor too (Review
/// Focus 4). `GoVaultClient` is the real one; `FakeVaultClient` backs the UI
/// tests (`-uiTestFakeClient`, ruling R5).
protocol VaultClient: Sendable {
    func addRepo(_ url: String) async throws -> String
    /// The token Go sends to the git host `host` (never github.com: that is
    /// the client's GitHub token); `username` "" = the host's default,
    /// `token` "" removes it. In memory only: set again for every new client.
    /// Quick (no network, no repo lock).
    func setHostToken(host: String, username: String, token: String) throws
    func listRepos() async throws -> [RepoInfo]
    func listProjects(_ repoID: String) async throws -> [String]
    func listEnvs(_ repoID: String, project: String) async throws -> [String]
    func listKeys(_ repoID: String, project: String, environment: String) async throws -> [String]
    func listMachines(_ repoID: String) async throws -> [MachineInfo]
    func reveal(_ repoID: String, project: String, environment: String, key: String) async throws -> String
    func put(_ repoID: String, project: String, environment: String, key: String, value: String) async throws
    func delete(_ repoID: String, project: String, environment: String, key: String) async throws
    func grant(_ repoID: String, project: String, environment: String, machineID: String) async throws
    /// Every machine with its access to the environment (no unlock needed).
    func listAccess(_ repoID: String, project: String, environment: String) async throws -> [AccessInfo]
    /// Replaces a v1 wrap of `machineID` with a hybrid v2 one (needs unlock); Push publishes it.
    func rewrap(_ repoID: String, project: String, environment: String, machineID: String) async throws
    /// Removes the machines' access to one environment (needs unlock; Push
    /// publishes it). rotate: re-encrypt with a new key once; else leave a
    /// rotation-pending entry.
    func revoke(_ repoID: String, project: String, environment: String, machineIDs: [String], rotate: Bool) async throws
    func rotationPending(_ repoID: String, project: String, environment: String) async throws -> RotationStatus
    /// Pulls; returns the SyncWithSummary JSON (`SyncText.message` shows it).
    func sync(_ repoID: String) async throws -> String
    func discardLocal(_ repoID: String) async throws
    /// Fetches and reports whether the remote history was rewritten.
    func rewriteStatus(_ repoID: String) async throws -> RewriteInfo
    /// Follows the rewritten history (discards local changes not pushed);
    /// refuses when the remote head is no longer `expectRemote`.
    func acceptRewrite(_ repoID: String, expectRemote: String) async throws
    func push(_ repoID: String, message: String) async throws

    /// New project / environment (25.3, the CLI's first `push -p -e`): one
    /// Face ID (the device's record is checked against its own keys), a new
    /// master key wrapped for this device only, kept unlocked. Local until Push.
    func createEnvironment(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                           reason: String) async throws
    /// Rotates the environment's key (needs unlock; clears rotation pending). Local until Push.
    func rotate(_ repoID: String, project: String, environment: String) async throws
    /// What removing `machineID` from the repo touches (no unlock).
    func removeMachinePlan(_ repoID: String, machineID: String, selfID: String) async throws -> RemovalPlan
    /// Removes `machineID` (record and every wrap), rotating each affected
    /// key once or recording rotation pending. `unlockReason` non-nil: one
    /// Face ID to unlock the environments not unlocked yet; nil: none needed.
    /// Local until Push.
    func removeMachine(_ repoID: String, machineID: String, identity: RepoIdentity, rotate: Bool,
                       unlockReason: String?) async throws
    /// The key names a pasted .env would add / replace (no unlock).
    func previewDotEnv(_ repoID: String, project: String, environment: String, text: String) async throws -> DotEnvPreview
    /// Encrypts every KEY=VALUE of `text` (needs unlock). Local until Push.
    func importDotEnv(_ repoID: String, project: String, environment: String, text: String) async throws
    /// Every secret as .env text (needs unlock). For the clipboard only.
    func exportDotEnv(_ repoID: String, project: String, environment: String) async throws -> String

    /// Creates a fresh device identity (Secure Enclave key + Keychain sealer)
    /// and joins `repoID` with it as `<machineName>-<key fingerprint suffix>`
    /// (Go's machine-ID rule). Nothing is left behind on failure.
    func join(_ repoID: String, machineName: String, hostname: String) async throws -> RepoIdentity

    /// One Face ID, then unwraps the environment's master key into memory.
    /// Hardware failures come back as `HWError` (keyGone -> offer re-join).
    func unlock(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                reason: String) async throws

    /// This device's machine QR for `repoID` (Go OwnMachine): one Face ID to
    /// read the ML-KEM key of `identity`, then the code from the device's
    /// own keys and whether the repo's record matches it.
    func ownMachine(_ repoID: String, identity: RepoIdentity, reason: String) async throws -> OwnMachine

    /// Removes the device key items of `machineID` (before a re-join).
    func forgetIdentity(machineID: String) async throws

    /// Zeroes every unlocked master key. Fast and non-blocking: callable from
    /// the main actor (pkg/mobile's Lock never waits behind a repo operation).
    func lock()
}

/// Error strings of pkg/mobile the UI reacts to.
enum VaultErrorText {
    /// errLocked: the environment needs an unlock first.
    static let locked = "environment is locked"
    /// errSyncConflict prefix.
    static let conflict = "sync conflict"
    /// errHistoryRewritten prefix.
    static let rewritten = "history rewritten"
    /// gitErr messages about the GitHub token (ruling R13).
    static let token = [
        "GitHub token missing or invalid",
        "the GitHub token has no access",
        "contents: write",
        "repository not found or the token cannot see it",
    ]

    static func isLocked(_ text: String) -> Bool { text.contains(locked) }
    static func isConflict(_ text: String) -> Bool { text.contains(conflict) }
    static func isRewritten(_ text: String) -> Bool { text.contains(rewritten) }
    static func isToken(_ text: String) -> Bool { token.contains { text.contains($0) } }
    /// gitErr messages about another git host's token ("token for <host> ...", 25.3).
    static func isHostToken(_ text: String) -> Bool { text.contains("token for ") && !text.contains("GitHub token") }
}

/// An error carrying only a message (Go errors, fake client errors).
struct VaultError: LocalizedError, Sendable {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

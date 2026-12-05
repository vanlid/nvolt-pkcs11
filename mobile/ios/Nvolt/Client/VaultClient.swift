import Foundation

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

    enum CodingKeys: String, CodingKey {
        case id, hostname
        case keyType = "key_type"
        case hasPQ = "has_pq"
    }

    init(id: String, hostname: String, keyType: String, hasPQ: Bool) {
        self.id = id
        self.hostname = hostname
        self.keyType = keyType
        self.hasPQ = hasPQ
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        keyType = try c.decodeIfPresent(String.self, forKey: .keyType) ?? ""
        hasPQ = try c.decodeIfPresent(Bool.self, forKey: .hasPQ) ?? false
    }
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
    func listRepos() async throws -> [RepoInfo]
    func listProjects(_ repoID: String) async throws -> [String]
    func listEnvs(_ repoID: String, project: String) async throws -> [String]
    func listKeys(_ repoID: String, project: String, environment: String) async throws -> [String]
    func listMachines(_ repoID: String) async throws -> [MachineInfo]
    func reveal(_ repoID: String, project: String, environment: String, key: String) async throws -> String
    func put(_ repoID: String, project: String, environment: String, key: String, value: String) async throws
    func delete(_ repoID: String, project: String, environment: String, key: String) async throws
    func grant(_ repoID: String, project: String, environment: String, machineID: String) async throws
    func sync(_ repoID: String) async throws
    func discardLocal(_ repoID: String) async throws
    func push(_ repoID: String, message: String) async throws

    /// Creates a fresh device identity (Secure Enclave key + Keychain sealer)
    /// and joins `repoID` with it as `<machineName>-<key fingerprint suffix>`
    /// (Go's machine-ID rule). Nothing is left behind on failure.
    func join(_ repoID: String, machineName: String, hostname: String) async throws -> RepoIdentity

    /// One Face ID, then unwraps the environment's master key into memory.
    /// Hardware failures come back as `HWError` (keyGone -> offer re-join).
    func unlock(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                reason: String) async throws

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
    /// gitErr messages about the GitHub token (ruling R13).
    static let token = [
        "GitHub token missing or invalid",
        "the GitHub token has no access",
        "contents: write",
        "repository not found or the token cannot see it",
    ]

    static func isLocked(_ text: String) -> Bool { text.contains(locked) }
    static func isConflict(_ text: String) -> Bool { text.contains(conflict) }
    static func isToken(_ text: String) -> Bool { token.contains { text.contains($0) } }
}

/// An error carrying only a message (Go errors, fake client errors).
struct VaultError: LocalizedError, Sendable {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

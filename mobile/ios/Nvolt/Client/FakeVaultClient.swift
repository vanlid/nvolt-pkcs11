import Foundation

/// In-memory `VaultClient` for the XCUITests (launch argument
/// `-uiTestFakeClient`, ruling R5). No hardware, no network, no Keychain.
///
/// Fake data:
/// - `vanlid_nvolt-test-vault` (org): this iPhone joined as
///   `seededMachineID` (an rc1-style ID: rc2 never recomputes stored IDs) and granted; project `demo`, envs `default`/`prod`,
///   keys `API_KEY` = "s3cret-value-123" and `DB_URL`. Locked until unlocked.
/// - `vanlid_new-vault` (org): not joined; its machines share the prefix
///   `acme-`, so the Join screen suggests `acme-iphone`; Join adds
///   `<name>-<7 chars>` (Go's machine-ID rule).
/// - `vanlid_broken-token` (org): every Sync fails with the pkg/mobile token
///   error (Review Focus 5).
final class FakeVaultClient: VaultClient, @unchecked Sendable {
    static let launchArgument = "-uiTestFakeClient"
    static let seededMachineID = "acme-iphone-0f1e2d3c"
    static let seededIdentities = [
        "vanlid_nvolt-test-vault": RepoIdentity(machineID: seededMachineID, sealedBlob: Data("NVPQ1fake".utf8)),
    ]

    private struct EnvKey: Hashable { let repo, project, env: String }

    // @unchecked Sendable: every field below is guarded by `mu`.
    private let mu = NSLock()
    private var repos: [RepoInfo] = [
        RepoInfo(id: "vanlid_nvolt-test-vault", url: "https://github.com/vanlid/nvolt-test-vault", kind: "org"),
        RepoInfo(id: "vanlid_new-vault", url: "https://github.com/vanlid/new-vault", kind: "org"),
        RepoInfo(id: "vanlid_broken-token", url: "https://github.com/vanlid/broken-token", kind: "org"),
    ]
    private var projects: [String: [String]] = [
        "vanlid_nvolt-test-vault": ["demo"],
        "vanlid_new-vault": ["app"],
        "vanlid_broken-token": ["app"],
    ]
    private var envs: [String: [String]] = [
        "vanlid_nvolt-test-vault/demo": ["default", "prod"],
        "vanlid_new-vault/app": ["default"],
        "vanlid_broken-token/app": ["default"],
    ]
    private var secrets: [EnvKey: [String: String]] = [
        EnvKey(repo: "vanlid_nvolt-test-vault", project: "demo", env: "default"):
            ["API_KEY": "s3cret-value-123", "DB_URL": "postgres://fake"],
        EnvKey(repo: "vanlid_nvolt-test-vault", project: "demo", env: "prod"): ["API_KEY": "prod-value"],
    ]
    private var machines: [String: [MachineInfo]] = [
        "vanlid_nvolt-test-vault": [
            MachineInfo(id: "acme-mac-AbC12_x", hostname: "mac-mini", keyType: "rsa", hasPQ: true),
            MachineInfo(id: seededMachineID, hostname: "iPhone", keyType: "p256", hasPQ: true),
        ],
        "vanlid_new-vault": [
            MachineInfo(id: "acme-mac-AbC12_x", hostname: "mac-mini", keyType: "rsa", hasPQ: true),
            MachineInfo(id: "acme-pc-9zY+1Qa", hostname: "pc", keyType: "rsa", hasPQ: true),
        ],
    ]
    private var granted: Set<String> = [seededMachineID]
    private let syncErrors = [
        "vanlid_broken-token": "GitHub token missing or invalid: authentication required",
    ]
    private var unlocked: Set<EnvKey> = []
    private var joins = 0
    private var hostnames: [String] = []
    /// Hostnames of the Join calls so far (tests: was Join called, with what).
    var joinHostnames: [String] { mu.withLock { hostnames } }

    private func locked<T>(_ body: () throws -> T) async throws -> T {
        // A little latency, like the real client's off-main work.
        try await Task.sleep(for: .milliseconds(30))
        return try mu.withLock(body)
    }

    private func requireUnlocked(_ k: EnvKey) throws {
        guard unlocked.contains(k) else { throw VaultError("environment is locked: unlock it first") }
    }

    func addRepo(_ url: String) async throws -> String {
        try await locked {
            let parts = url.split(separator: "/").suffix(2).map(String.init)
            guard parts.count == 2, url.hasPrefix("https://") else { throw VaultError("not a GitHub repo URL: \(url)") }
            let id = parts.joined(separator: "_")
            if !repos.contains(where: { $0.id == id }) { repos.append(RepoInfo(id: id, url: url, kind: "org")) }
            return id
        }
    }

    func listRepos() async throws -> [RepoInfo] { try await locked { repos } }
    func listProjects(_ repoID: String) async throws -> [String] { try await locked { projects[repoID] ?? [] } }

    func listEnvs(_ repoID: String, project: String) async throws -> [String] {
        try await locked { envs["\(repoID)/\(project)"] ?? [] }
    }

    func listKeys(_ repoID: String, project: String, environment: String) async throws -> [String] {
        try await locked { (secrets[EnvKey(repo: repoID, project: project, env: environment)] ?? [:]).keys.sorted() }
    }

    func listMachines(_ repoID: String) async throws -> [MachineInfo] { try await locked { machines[repoID] ?? [] } }

    func reveal(_ repoID: String, project: String, environment: String, key: String) async throws -> String {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            guard let v = secrets[k]?[key] else { throw VaultError("no secret \(key)") }
            return v
        }
    }

    func put(_ repoID: String, project: String, environment: String, key: String, value: String) async throws {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            secrets[k, default: [:]][key] = value
        }
    }

    func delete(_ repoID: String, project: String, environment: String, key: String) async throws {
        try await locked { secrets[EnvKey(repo: repoID, project: project, env: environment)]?[key] = nil }
    }

    func grant(_ repoID: String, project: String, environment: String, machineID: String) async throws {
        try await locked {
            try requireUnlocked(EnvKey(repo: repoID, project: project, env: environment))
            granted.insert(machineID)
        }
    }

    func sync(_ repoID: String) async throws {
        try await locked { if let e = syncErrors[repoID] { throw VaultError(e) } }
    }

    func discardLocal(_ repoID: String) async throws { try await locked {} }

    func push(_ repoID: String, message: String) async throws {
        try await locked { if let e = syncErrors[repoID] { throw VaultError(e) } }
    }

    func join(_ repoID: String, machineName: String, hostname: String) async throws -> RepoIdentity {
        if let problem = MachineNaming.validationError(machineName) { throw VaultError(problem) }
        return try await locked {
            joins += 1
            hostnames.append(hostname)
            let id = MachineNaming.machineID(name: machineName, spki: Data("fake-key-\(joins)".utf8))
            machines[repoID, default: []].append(MachineInfo(id: id, hostname: hostname, keyType: "p256", hasPQ: true))
            return RepoIdentity(machineID: id, sealedBlob: Data("NVPQ1fake".utf8))
        }
    }

    func unlock(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                reason: String) async throws {
        try await locked {
            guard granted.contains(identity.machineID) else {
                throw VaultError("\(identity.machineID) has no access to \(project)/\(environment) yet: "
                    + "ask another machine to grant it")
            }
            unlocked.insert(EnvKey(repo: repoID, project: project, env: environment))
        }
    }

    func forgetIdentity(machineID: String) async throws { try await locked {} }

    func lock() {
        mu.withLock { unlocked.removeAll() }
    }
}

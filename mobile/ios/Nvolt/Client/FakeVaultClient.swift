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

    /// Machine codes of the fake records (any canonical codes; the fake never
    /// computes one). The seeded iPhone's record has `ownCode`, which its own
    /// keys give too (`ownMachine`), unless a test changes the record.
    static let codes = [
        "acme-mac-AbC12_x": "RGZY-NPAS-78VV-K32A-P17D",
        "acme-laptop-Lp0p+x1": "PX2W-YMBW-CDFX-KMH8-YBF0",
        "acme-pc-NoPQ123": "4XB7-C2HA-3CTJ-TCEK-32J3",
        seededMachineID: ownCode,
        // acme-srv-X25k9q1: none (its record's keys "do not decode").
        "acme-pc-9zY+1Qa": "HXHP-H8SP-9P1S-2RX5-1VPR",
    ]
    static let ownCode = "S3TT-JA99-0ZVC-ZBZF-X15A"
    /// A code no fake record has (a scanned QR of another device).
    static let otherCode = "7151-T4PN-RHHE-HTWG-N2VY"
    /// The machine QR the laptop shows, and one with another code (planted record).
    static let laptopQR = "nvolt://machine?id=acme-laptop-Lp0p%2Bx1&fp=PX2W-YMBW-CDFX-KMH8-YBF0"
    static let laptopOtherCodeQR = "nvolt://machine?id=acme-laptop-Lp0p%2Bx1&fp=7151-T4PN-RHHE-HTWG-N2VY"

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
            MachineInfo(id: "acme-laptop-Lp0p+x1", hostname: "laptop", keyType: "p256", hasPQ: true),
            MachineInfo(id: "acme-pc-NoPQ123", hostname: "pc", keyType: "rsa", hasPQ: false),
            MachineInfo(id: seededMachineID, hostname: "iPhone", keyType: "p256", hasPQ: true),
            // A classical-only machine (x25519, no ML-KEM) with a classical-v1 wrap.
            MachineInfo(id: "acme-srv-X25k9q1", hostname: "srv", keyType: "x25519", hasPQ: false),
        ],
        "vanlid_new-vault": [
            MachineInfo(id: "acme-mac-AbC12_x", hostname: "mac-mini", keyType: "rsa", hasPQ: true),
            MachineInfo(id: "acme-pc-9zY+1Qa", hostname: "pc", keyType: "rsa", hasPQ: true),
        ],
    ]
    /// Wraps per environment: machine ID -> scheme ("v1"/"v2"/"classical").
    /// In demo/default the Mac still has a v1 wrap (re-wrap offered), the
    /// laptop none (grantable), the PC has no ML-KEM (refused: hybrid policy),
    /// the x25519 server a classical-v1 wrap (no ML-KEM: no re-wrap).
    private var wraps: [EnvKey: [String: String]] = [
        EnvKey(repo: "vanlid_nvolt-test-vault", project: "demo", env: "default"):
            [seededMachineID: "v2", "acme-mac-AbC12_x": "v1", "acme-srv-X25k9q1": "classical"],
        EnvKey(repo: "vanlid_nvolt-test-vault", project: "demo", env: "prod"): [seededMachineID: "v2"],
    ]
    /// Remote commits the next sync pulls: (count, newest subject).
    private var remote: [String: (Int, String)] = [
        "vanlid_nvolt-test-vault": (2, "add machine acme-laptop-Lp0p+x1"),
    ]
    /// Local, unpushed file changes per repo.
    private var local: [String: Int] = [:]
    /// Rotation-pending removals per environment.
    private var pendingRemovals: [EnvKey: [RotationStatus.Removal]] = [:]
    private var revokes: [(ids: [String], rotate: Bool)] = []
    private var rewrites: [String: RewriteInfo] = [:]
    private var accepted: [(repo: String, expectRemote: String)] = []
    private var pushes = 0
    private var nextPushError: String?

    /// The commits `-uiTestRewrittenRepo` reports as dropped (2 local changes discarded).
    static let uiTestRewriteDropped = ["abc1234 add machine acme-old-phone"]

    /// Tests: the repo's remote history was rewritten: Sync refuses and
    /// RewriteStatus reports `dropped` / `localChanges` until it is accepted.
    func rewrite(repoID: String, dropped: [String], localChanges: Int) {
        mu.withLock {
            rewrites[repoID] = RewriteInfo(rewritten: true, branch: "main", seen: "1111111aaaa", remote: "2222222bbbb",
                                           dropped: dropped, localChanges: localChanges)
        }
    }
    /// Tests: AcceptRewrite calls so far.
    var acceptedRewrites: [(repo: String, expectRemote: String)] { mu.withLock { accepted } }
    /// Tests: Revoke calls so far.
    var revokeCalls: [(ids: [String], rotate: Bool)] { mu.withLock { revokes } }
    /// Tests: successful pushes so far.
    var pushCount: Int { mu.withLock { pushes } }
    /// Tests: the next Push fails with this message.
    var failNextPush: String? {
        get { mu.withLock { nextPushError } }
        set { mu.withLock { nextPushError = newValue } }
    }
    private let syncErrors = [
        "vanlid_broken-token": "GitHub token missing or invalid: authentication required",
    ]
    private var unlocked: Set<EnvKey> = []
    private var gate: (@Sendable () async -> Void)?
    /// Tests: awaited at the start of every Unlock, before anything is
    /// unlocked; stands in for the Face ID prompt (LifecycleTests).
    var unlockGate: (@Sendable () async -> Void)? {
        get { mu.withLock { gate } }
        set { mu.withLock { gate = newValue } }
    }
    private var recordCodes = codes
    /// Tests: the code of `id`'s record in the repo (nil = keys that do not decode).
    func setRecordCode(_ id: String, _ code: String?) { mu.withLock { recordCodes[id] = code } }
    private var ownMachineCalls = 0
    /// Tests: OwnMachine calls so far (each one is a Face ID in the real app).
    var ownMachineCount: Int { mu.withLock { ownMachineCalls } }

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

    /// SetHostToken calls ("host|user|token"); a token equal to
    /// `refusedHostToken` is refused like Go refuses a bad one.
    private var hostTokenLog: [String] = []
    private var refusedToken: String?
    var hostTokenCalls: [String] { mu.withLock { hostTokenLog } }
    var refusedHostToken: String? {
        get { mu.withLock { refusedToken } }
        set { mu.withLock { refusedToken = newValue } }
    }

    func setHostToken(host: String, username: String, token: String) throws {
        try mu.withLock {
            if !token.isEmpty, token == refusedToken {
                throw VaultError("invalid token (no spaces or control characters)")
            }
            hostTokenLog.append("\(host)|\(username)|\(token)")
        }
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

    func listMachines(_ repoID: String) async throws -> [MachineInfo] {
        try await locked {
            (machines[repoID] ?? []).map {
                MachineInfo(id: $0.id, hostname: $0.hostname, keyType: $0.keyType, hasPQ: $0.hasPQ, code: recordCodes[$0.id] ?? "")
            }
        }
    }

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
            local[repoID, default: 0] += 1
        }
    }

    func delete(_ repoID: String, project: String, environment: String, key: String) async throws {
        try await locked {
            secrets[EnvKey(repo: repoID, project: project, env: environment)]?[key] = nil
            local[repoID, default: 0] += 1
        }
    }

    func grant(_ repoID: String, project: String, environment: String, machineID: String) async throws {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            guard wraps[k]?[machineID] == nil else { return } // already granted: no-op, as Go
            guard let m = machines[repoID]?.first(where: { $0.id == machineID }), m.hasPQ else {
                throw VaultError("machine \(machineID) needs `pqvolt machine upgrade` (vault policy: hybrid)")
            }
            wraps[k, default: [:]][machineID] = "v2"
            local[repoID, default: 0] += 1
        }
    }

    func listAccess(_ repoID: String, project: String, environment: String) async throws -> [AccessInfo] {
        try await locked {
            let w = wraps[EnvKey(repo: repoID, project: project, env: environment)] ?? [:]
            let list = (machines[repoID] ?? []).map { m -> AccessInfo in
                if let scheme = w[m.id] {
                    return AccessInfo(id: m.id, hostname: m.hostname, keyType: m.keyType, hasPQ: m.hasPQ, hasAccess: true,
                                      wrapScheme: scheme, classicalAlg: Self.classicalAlg(m.keyType), canGrant: false,
                                      canRewrap: (scheme == "v1" || scheme == "classical") && m.hasPQ,
                                      reason: "has access", code: recordCodes[m.id] ?? "")
                }
                return AccessInfo(id: m.id, hostname: m.hostname, keyType: m.keyType, hasPQ: m.hasPQ, hasAccess: false,
                                  wrapScheme: "", classicalAlg: Self.classicalAlg(m.keyType), canGrant: m.hasPQ,
                                  canRewrap: false,
                                  reason: m.hasPQ ? "" : "machine \(m.id) needs `pqvolt machine upgrade` (vault policy: hybrid)",
                                  code: recordCodes[m.id] ?? "")
            }
            // Go's order: grantable, refused, granted; by id within.
            func group(_ a: AccessInfo) -> Int { a.canGrant ? 0 : (a.hasAccess ? 2 : 1) }
            return list.sorted { (group($0), $0.id) < (group($1), $1.id) }
        }
    }

    /// Go's keytype.SchemeFor.
    static func classicalAlg(_ keyType: String) -> String {
        switch keyType {
        case "rsa", "": "rsa-oaep-sha256"
        case "p256": "p256-ecdh"
        case "p384": "p384-ecdh"
        case "p521": "p521-ecdh"
        case "x25519": "x25519"
        default: ""
        }
    }

    /// Go's refusals, same wording (pkg/mobile Revoke).
    func revoke(_ repoID: String, project: String, environment: String, machineIDs: [String], rotate: Bool) async throws {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            guard !machineIDs.isEmpty else { throw VaultError("revoke: no machine IDs given") }
            if machineIDs.contains(Self.seededMachineID) {
                throw VaultError("revoke: this device's machine \(Self.seededMachineID) cannot revoke itself")
            }
            let w = wraps[k] ?? [:]
            for id in machineIDs.sorted() where w[id] == nil {
                throw VaultError("revoke: machine \(id) has no access to \(environment)")
            }
            guard w.keys.contains(where: { !machineIDs.contains($0) }) else {
                throw VaultError("revoke: no machine would keep access to \(environment)")
            }
            for id in machineIDs { wraps[k]?[id] = nil }
            if rotate {
                pendingRemovals[k] = nil
            } else {
                pendingRemovals[k, default: []] += machineIDs.map {
                    RotationStatus.Removal(machineID: $0, removedAt: "2026-12-05T10:00:00Z", removedBy: Self.seededMachineID)
                }
            }
            revokes.append((machineIDs, rotate))
            local[repoID, default: 0] += 1
        }
    }

    func rotationPending(_ repoID: String, project: String, environment: String) async throws -> RotationStatus {
        try await locked {
            let r = pendingRemovals[EnvKey(repo: repoID, project: project, env: environment)] ?? []
            return RotationStatus(pending: !r.isEmpty, removed: r)
        }
    }

    func rewrap(_ repoID: String, project: String, environment: String, machineID: String) async throws {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            guard ["v1", "classical"].contains(wraps[k]?[machineID]) else { throw VaultError("machine \(machineID) has no v1 wrap in \(environment)") }
            wraps[k]?[machineID] = "v2"
            local[repoID, default: 0] += 1
        }
    }

    func sync(_ repoID: String) async throws -> String {
        try await locked {
            if let e = syncErrors[repoID] { throw VaultError(e) }
            if let r = rewrites[repoID] {
                throw VaultError("history rewritten: the remote branch \(r.branch) no longer contains commit "
                    + "\(r.seen.prefix(7)) that this device already pulled (force push or reset); nothing was pulled. "
                    + "If the rewrite was intended, tap Review rewrite.")
            }
            let (pulled, head) = remote[repoID] ?? (0, "")
            remote[repoID] = nil
            let summary: [String: Any] = ["pulled": pulled, "head": head, "local_unpushed": local[repoID] ?? 0]
            return String(decoding: try JSONSerialization.data(withJSONObject: summary), as: UTF8.self)
        }
    }

    func discardLocal(_ repoID: String) async throws { try await locked { local[repoID] = nil } }

    func rewriteStatus(_ repoID: String) async throws -> RewriteInfo {
        try await locked {
            rewrites[repoID] ?? RewriteInfo(rewritten: false, branch: "main", seen: "", remote: "", dropped: [], localChanges: 0)
        }
    }

    func acceptRewrite(_ repoID: String, expectRemote: String) async throws {
        try await locked {
            guard let r = rewrites[repoID], r.remote == expectRemote else {
                throw VaultError("the remote moved again since the status was shown; review it again")
            }
            rewrites[repoID] = nil
            local[repoID] = nil
            accepted.append((repoID, expectRemote))
        }
    }

    func push(_ repoID: String, message: String) async throws {
        try await locked {
            if let e = syncErrors[repoID] { throw VaultError(e) }
            if let e = nextPushError {
                nextPushError = nil
                throw VaultError(e)
            }
            local[repoID] = nil
            pushes += 1
        }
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
        await unlockGate?()
        try await locked {
            guard wraps[EnvKey(repo: repoID, project: project, env: environment)]?[identity.machineID] != nil else {
                throw VaultError("\(identity.machineID) has no access to \(project)/\(environment) yet: "
                    + "ask another machine to grant it")
            }
            unlocked.insert(EnvKey(repo: repoID, project: project, env: environment))
        }
    }

    func ownMachine(_ repoID: String, identity: RepoIdentity, reason: String) async throws -> OwnMachine {
        await unlockGate?()
        return try await locked {
            ownMachineCalls += 1
            let listed = (machines[repoID] ?? []).contains { $0.id == identity.machineID }
            let id = identity.machineID.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(.init(charactersIn: "-._"))) ?? ""
            return OwnMachine(id: identity.machineID, code: Self.ownCode,
                              link: "nvolt://machine?id=\(id)&fp=\(Self.ownCode)", inVault: listed,
                              vaultCode: listed ? recordCodes[identity.machineID] ?? "" : "")
        }
    }

    func forgetIdentity(machineID: String) async throws { try await locked {} }

    func lock() {
        mu.withLock { unlocked.removeAll() }
    }
}

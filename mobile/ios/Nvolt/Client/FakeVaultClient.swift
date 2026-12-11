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
    private var syncErrors = [
        "vanlid_broken-token": "GitHub token missing or invalid: authentication required",
    ]
    /// Tests: every Sync / Push of `repoID` fails with `text` (nil: clears it).
    func setSyncError(_ repoID: String, _ text: String?) { mu.withLock { syncErrors[repoID] = text } }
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
    private var ownSigning: (state: String, warning: String) = ("ok", "")
    /// Tests: OwnMachine's signing state in a signed vault (Go's "ok",
    /// "mismatch", "not-in-vault", "none", "unreadable") and warning.
    func setOwnSigning(_ state: String, warning: String) { mu.withLock { ownSigning = (state, warning) } }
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

    /// AddRepo fails with this Go error text (after the call is made).
    var addRepoError: String? {
        get { mu.withLock { addRepoErr } }
        set { mu.withLock { addRepoErr = newValue } }
    }
    private var addRepoErr: String?

    func addRepo(_ url: String, vaultID: String?) async throws -> String {
        try await locked {
            if let e = addRepoErr { throw VaultError(e) }
            let parts = url.split(separator: "/").suffix(2).map(String.init)
            guard parts.count == 2, url.hasPrefix("https://") else { throw VaultError("not a GitHub repo URL: \(url)") }
            let id = parts.joined(separator: "_")
            // Go AddRepoWithVault: the clone must be the QR's signed vault.
            let template = signedTemplates[url]
            if let vaultID {
                guard let template else {
                    throw VaultError("signed vault: the QR code names a signed vault but this repository is not signed: not added")
                }
                guard template.vaultID == vaultID else {
                    throw VaultError("signed vault: the QR code's vault ID (\(Self.short(vaultID))) does not match this "
                        + "repository's vault (\(template.short)): not added")
                }
            }
            if !repos.contains(where: { $0.id == id }) {
                repos.append(RepoInfo(id: id, url: url, kind: "org"))
                if let template {
                    projects[id] = ["app"]
                    envs["\(id)/app"] = ["default"]
                    machines[id] = Self.signedMachines
                }
            }
            if let template {
                let pinned = vaultID != nil || (signed[id]?.pinned ?? false)
                signed[id] = VaultStatus(signed: true, vaultID: template.vaultID, short: template.short, pinned: pinned,
                                         switched: false, members: signed[id]?.members ?? template.members)
            }
            return id
        }
    }

    func listRepos() async throws -> [RepoInfo] { try await locked { repos } }
    func listProjects(_ repoID: String) async throws -> [String] {
        try await locked {
            try requireTrusted(repoID)
            return projects[repoID] ?? []
        }
    }

    func listEnvs(_ repoID: String, project: String) async throws -> [String] {
        try await locked {
            try requireTrusted(repoID)
            return envs["\(repoID)/\(project)"] ?? []
        }
    }

    func listKeys(_ repoID: String, project: String, environment: String) async throws -> [String] {
        try await locked {
            try requireTrusted(repoID)
            return (secrets[EnvKey(repo: repoID, project: project, env: environment)] ?? [:]).keys.sorted()
        }
    }

    func listMachines(_ repoID: String) async throws -> [MachineInfo] {
        try await locked {
            try requireTrusted(repoID)
            return (machines[repoID] ?? []).map {
                MachineInfo(id: $0.id, hostname: $0.hostname, keyType: $0.keyType, hasPQ: $0.hasPQ, code: recordCodes[$0.id] ?? "",
                            status: memberStatusLocked(repoID, $0.id))
            }
        }
    }

    func reveal(_ repoID: String, project: String, environment: String, key: String) async throws -> String {
        try await locked {
            try requireTrusted(repoID)
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            if let problem = unverified["\(repoID)/\(project)/\(environment)/\(key)"] { throw VaultError(problem) }
            guard let v = secrets[k]?[key] else { throw VaultError("no secret \(key)") }
            return v
        }
    }

    func put(_ repoID: String, project: String, environment: String, key: String, value: String) async throws {
        try await locked {
            try requireTrusted(repoID)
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
        try await locked { try grantLocked(repoID, project: project, environment: environment, machineID: machineID,
                                           allowVouch: false) }
    }

    /// Go Grant / GrantSigned: in a signed vault a machine that is not a
    /// member yet needs `allowVouch` (the grant vouches for it); a removed
    /// one is refused (re-admission is CLI-only).
    private func grantLocked(_ repoID: String, project: String, environment: String, machineID: String,
                             allowVouch: Bool) throws {
        try requireTrusted(repoID)
        if signed[repoID] != nil {
            switch memberStatusLocked(repoID, machineID) {
            case "removed":
                throw VaultError("signed vault: machine \(machineID) was removed: re-admit it with "
                    + "`pqvolt machine grant \(machineID) --readmit`")
            case "not-member" where !allowVouch:
                throw VaultError("signed vault: machine \(machineID) is not a member of this vault: a member must vouch for it")
            case "unverified":
                throw VaultError("signed vault: machines/\(machineID).json: not signed")
            default:
                break
            }
        }
        do {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            guard wraps[k]?[machineID] == nil else { return } // already granted: no-op, as Go
            guard let m = machines[repoID]?.first(where: { $0.id == machineID }), m.hasPQ else {
                throw VaultError("machine \(machineID) needs `pqvolt machine upgrade` (vault policy: hybrid)")
            }
            wraps[k, default: [:]][machineID] = signed[repoID] != nil ? "v3" : "v2"
            local[repoID, default: 0] += 1
            if allowVouch, memberStatusLocked(repoID, machineID) == "not-member" { setMemberStatus(repoID, machineID, "member") }
        }
    }

    func listAccess(_ repoID: String, project: String, environment: String) async throws -> [AccessInfo] {
        try await locked {
            try requireTrusted(repoID)
            let w = wraps[EnvKey(repo: repoID, project: project, env: environment)] ?? [:]
            let list = (machines[repoID] ?? []).map { m -> AccessInfo in
                let st = memberStatusLocked(repoID, m.id)
                if let scheme = w[m.id] {
                    return AccessInfo(id: m.id, hostname: m.hostname, keyType: m.keyType, hasPQ: m.hasPQ, hasAccess: true,
                                      wrapScheme: scheme, classicalAlg: Self.classicalAlg(m.keyType), canGrant: false,
                                      canRewrap: (scheme == "v1" || scheme == "classical") && m.hasPQ,
                                      reason: "has access", code: recordCodes[m.id] ?? "", memberStatus: st)
                }
                var reason = m.hasPQ ? "" : "machine \(m.id) needs `pqvolt machine upgrade` (vault policy: hybrid)"
                if st == "removed" { reason = "signed vault: machine \(m.id) was removed" }
                if st == "unverified" { reason = "signed vault: machines/\(m.id).json: not signed" }
                return AccessInfo(id: m.id, hostname: m.hostname, keyType: m.keyType, hasPQ: m.hasPQ, hasAccess: false,
                                  wrapScheme: "", classicalAlg: Self.classicalAlg(m.keyType),
                                  canGrant: m.hasPQ && st != "removed" && st != "unverified",
                                  canRewrap: false, reason: reason, code: recordCodes[m.id] ?? "", memberStatus: st)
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
            try requireTrusted(repoID)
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
            unlockCalls += 1
            try requireTrusted(repoID)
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
            let isSigned = signed[repoID] != nil
            let signedFP = isSigned && listed && ownSigning.state == "ok" ? Self.ownSigningFP : ""
            return OwnMachine(id: identity.machineID, code: Self.ownCode,
                              link: "nvolt://machine?id=\(id)&fp=\(Self.ownCode)", inVault: listed,
                              vaultCode: listed ? recordCodes[identity.machineID] ?? "" : "",
                              signingFP: signedFP, vaultSigningFP: isSigned && listed ? Self.ownSigningFP : "",
                              signing: isSigned ? ownSigning.state : "", warning: isSigned ? ownSigning.warning : "",
                              tags: ["hw", "pq:keychain"])
        }
    }

    // MARK: 25.3 app gaps (new env, rotate, remove machine, .env)

    private var rotations: [EnvKey] = []
    private var removeLog: [(id: String, rotate: Bool, unlocked: Bool)] = []
    private var createLog: [String] = []
    /// Tests: Rotate calls so far ("project/env").
    var rotateCalls: [String] { mu.withLock { rotations.map { "\($0.project)/\($0.env)" } } }
    /// Tests: RemoveMachine calls so far; `unlocked`: a Face ID unlock was asked for.
    var removeCalls: [(id: String, rotate: Bool, unlocked: Bool)] { mu.withLock { removeLog } }
    /// Tests: CreateEnvironment calls so far ("project/env"; each one is a Face ID in the real app).
    var createCalls: [String] { mu.withLock { createLog } }

    func createEnvironment(_ repoID: String, project: String, environment: String, identity: RepoIdentity,
                           reason: String) async throws {
        await unlockGate?()
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            if !(wraps[k] ?? [:]).isEmpty || !(secrets[k] ?? [:]).isEmpty {
                let where_ = project.isEmpty ? environment : "\(project)/\(environment)"
                throw VaultError("environment \(where_) already exists: ask a machine with access to grant this device")
            }
            createLog.append("\(project)/\(environment)")
            if !(projects[repoID] ?? []).contains(project) { projects[repoID, default: []].append(project); projects[repoID]?.sort() }
            envs["\(repoID)/\(project)", default: []].append(environment)
            envs["\(repoID)/\(project)"]?.sort()
            wraps[k] = [identity.machineID: "v2"]
            secrets[k] = [:]
            unlocked.insert(k)
            local[repoID, default: 0] += 1
        }
    }

    func rotate(_ repoID: String, project: String, environment: String) async throws {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            pendingRemovals[k] = nil
            rotations.append(k)
            local[repoID, default: 0] += 1
        }
    }

    private func planLocked(_ repoID: String, machineID: String, selfID: String) throws -> RemovalPlan {
        guard let m = machines[repoID]?.first(where: { $0.id == machineID }) else {
            throw VaultError("machine \(machineID) is not in this repo's machine list")
        }
        var envList: [RemovalPlan.Env] = []
        var last: [String] = []
        var cannot: [String] = []
        for k in wraps.keys.filter({ $0.repo == repoID }).sorted(by: { ($0.project, $0.env) < ($1.project, $1.env) }) {
            let w = wraps[k] ?? [:]
            guard w[machineID] != nil else { continue }
            let label = k.project.isEmpty ? k.env : "\(k.project)/\(k.env)"
            let isLast = !w.keys.contains { $0 != machineID }
            let own = w[selfID] != nil
            if isLast { last.append(label) } else if !own { cannot.append(label) }
            envList.append(.init(project: k.project, env: k.env, label: label, lastHolder: isLast, canRotate: own && !isLast))
        }
        var reason = ""
        if machineID == selfID {
            reason = "this device cannot remove its own machine: remove it from another device or computer"
        } else if !last.isEmpty {
            reason = "no other machine could open \(last.joined(separator: ", ")) any more (its secrets would become "
                + "unreadable): grant another machine first, or retire it with `pqvolt machine rm --force` on a computer"
        }
        else if !cannot.isEmpty {
            // Q15 (full access required): same text as Go's removalPlanFor.
            reason = "this device has no access to \(cannot.joined(separator: ", ")), so it cannot remove this machine: "
                + "remove it from a device or computer with access to every environment it is in"
        }
        let canRemove = reason.isEmpty
        return RemovalPlan(machineID: machineID, hostname: m.hostname, envs: envList, canRemove: canRemove, reason: reason,
                           canRotate: canRemove, rotateReason: "", managed: true)
    }

    /// Test seam (Q15): an environment this device holds no wrap in, with `machines` as holders.
    func seedForeignEnv(_ repoID: String, project: String, env: String, machines: [String]) {
        mu.withLock { wraps[EnvKey(repo: repoID, project: project, env: env)] = Dictionary(uniqueKeysWithValues: machines.map { ($0, "v2") }) }
    }

    func removeMachinePlan(_ repoID: String, machineID: String, selfID: String) async throws -> RemovalPlan {
        try await locked { try planLocked(repoID, machineID: machineID, selfID: selfID) }
    }

    func removeMachine(_ repoID: String, machineID: String, identity: RepoIdentity, rotate: Bool,
                       unlockReason: String?) async throws {
        if unlockReason != nil { await unlockGate?() }
        try await locked {
            let plan = try planLocked(repoID, machineID: machineID, selfID: identity.machineID)
            guard plan.canRemove else { throw VaultError("remove machine: \(plan.reason)") }
            let keys = plan.envs.map { EnvKey(repo: repoID, project: $0.project, env: $0.env) }
            if rotate, unlockReason == nil, let k = keys.first(where: { !unlocked.contains($0) }) {
                throw VaultError("remove machine: classical key and sealer are required to unlock \(k.project)/\(k.env)")
            }
            // Go (review 25.4 D-M1): unsigned without rotation needs this device's keys.
            if !rotate, unlockReason == nil, signed[repoID] == nil {
                throw VaultError("remove machine: this device's keys are required (Face ID / fingerprint) to remove a machine")
            }
            for k in keys {
                wraps[k]?[machineID] = nil
                if rotate {
                    pendingRemovals[k] = nil
                    unlocked.insert(k)
                } else {
                    pendingRemovals[k, default: []].append(RotationStatus.Removal(
                        machineID: machineID, removedAt: "2026-12-10T10:00:00Z", removedBy: identity.machineID))
                }
            }
            machines[repoID]?.removeAll { $0.id == machineID }
            removeLog.append((machineID, rotate, unlockReason != nil))
            local[repoID, default: 0] += 1
        }
    }

    /// A small stand-in for Go's parser (pkg/core/dotenv; the real one is
    /// tested in Go): comments, blank lines, `export `, quotes, later wins.
    static func parseDotEnv(_ text: String) throws -> [(String, String)] {
        var out: [(String, String)] = []
        for (i, raw) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            var line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("export ") { line = String(line.dropFirst(7)).trimmingCharacters(in: .whitespaces) }
            guard let eq = line.firstIndex(of: "=") else {
                throw VaultError("invalid format at line \(i + 1) (expected KEY=VALUE)")
            }
            let k = line[..<eq].trimmingCharacters(in: .whitespaces)
            let v = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            guard !k.isEmpty else { throw VaultError("empty key at line \(i + 1)") }
            if let j = out.firstIndex(where: { $0.0 == k }) { out[j].1 = v } else { out.append((k, v)) }
        }
        if out.isEmpty { throw VaultError("no KEY=VALUE lines found") }
        return out
    }

    func previewDotEnv(_ repoID: String, project: String, environment: String, text: String) async throws -> DotEnvPreview {
        try await locked {
            let have = secrets[EnvKey(repo: repoID, project: project, env: environment)] ?? [:]
            let keys = try Self.parseDotEnv(text).map(\.0)
            return DotEnvPreview(new: keys.filter { have[$0] == nil }.sorted(), replace: keys.filter { have[$0] != nil }.sorted())
        }
    }

    func importDotEnv(_ repoID: String, project: String, environment: String, text: String) async throws {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            for (key, value) in try Self.parseDotEnv(text) { secrets[k, default: [:]][key] = value }
            local[repoID, default: 0] += 1
        }
    }

    func exportDotEnv(_ repoID: String, project: String, environment: String) async throws -> String {
        try await locked {
            let k = EnvKey(repo: repoID, project: project, env: environment)
            try requireUnlocked(k)
            let s = secrets[k] ?? [:]
            guard !s.isEmpty else { throw VaultError("no secrets in \(environment)") }
            return s.keys.sorted().map { key in
                let v = s[key]!
                let q = v.contains { " \t\n\"'\\".contains($0) } ? "\"" + v.replacingOccurrences(of: "\"", with: "\\\"") + "\"" : v
                return "\(key)=\(q)\n"
            }.joined()
        }
    }

    private var forgotten: [String] = []
    /// Tests: machine IDs whose identity (SE key + Keychain item) was deleted.
    var forgottenIdentities: [String] { mu.withLock { forgotten } }
    func forgetIdentity(machineID: String) async throws { try await locked { forgotten.append(machineID) } }

    private var removed: [String] = []
    private var removeError: String?
    /// Tests: RemoveRepo calls so far.
    var removedRepos: [String] { mu.withLock { removed } }
    /// Tests: RemoveRepo fails with this message (nothing removed).
    var removeRepoError: String? {
        get { mu.withLock { removeError } }
        set { mu.withLock { removeError = newValue } }
    }

    func removeRepo(_ repoID: String) async throws {
        try await locked {
            removed.append(repoID)
            if let removeError { throw VaultError(removeError) }
            guard repos.contains(where: { $0.id == repoID }) else { throw VaultError("unknown repo \"\(repoID)\"") }
            repos.removeAll { $0.id == repoID }
            signed[repoID] = nil
            unlocked = unlocked.filter { $0.repo != repoID }
        }
    }

    func lock() {
        mu.withLock { unlocked.removeAll() }
    }

    // MARK: Signed vaults (25.4)

    /// A signed vault the fake knows: adding `signedURL` (manually, or from a
    /// QR with `signedVaultID`) makes `signedRepoID`.
    static let signedURL = "https://github.com/vanlid/signed-vault"
    static let signedRepoID = "vanlid_signed-vault"
    static let signedVaultID = "pqv1-qvna2j467lhwrkmfolqcw72p3p7d56bmjbt5g7up5b77bfv3j6da"
    static let signedShort = "QVNA-2J46-7LHW-RKMF-OLQC"
    static let ownSigningFP = "SHA256:iPhoneSignKey0123456789abcdefghijklmnopqrstu="
    static let pendingSigningFP = "SHA256:LaptopSignKey0123456789abcdefghijklmnopqrstu="
    static let newSigningFP = "SHA256:PcSignKey0123456789abcdefghijklmnopqrstuvwxy="
    static let macSigningFP = "SHA256:MacSignKey0123456789abcdefghijklmnopqrstuvwx="
    /// The signed repo's members: the Mac (member), this iPhone (member), the
    /// laptop (pending: after an opt-in), the PC (not a member yet: a grant
    /// vouches), an old phone (removed).
    static let signedMembers: [VaultStatus.Member] = [
        .init(id: "acme-mac-AbC12_x", status: "member", signingFP: macSigningFP),
        .init(id: seededMachineID, status: "member", signingFP: ownSigningFP),
        .init(id: "acme-laptop-Lp0p+x1", status: "pending", signingFP: pendingSigningFP),
        .init(id: "acme-pc-9zY+1Qa", status: "not-member", signingFP: newSigningFP),
        .init(id: "acme-oldphone-R3m0v3d", status: "removed", signingFP: ""),
    ]
    static let signedMachines: [MachineInfo] = [
        MachineInfo(id: "acme-mac-AbC12_x", hostname: "mac-mini", keyType: "rsa", hasPQ: true),
        MachineInfo(id: seededMachineID, hostname: "iPhone", keyType: "p256", hasPQ: true),
        MachineInfo(id: "acme-laptop-Lp0p+x1", hostname: "laptop", keyType: "p256", hasPQ: true),
        MachineInfo(id: "acme-pc-9zY+1Qa", hostname: "pc", keyType: "rsa", hasPQ: true),
        MachineInfo(id: "acme-oldphone-R3m0v3d", hostname: "old-phone", keyType: "p256", hasPQ: true),
    ]
    /// The unverified secret of the seeded signed repo (a forged file).
    static let forgedProblem = "signed vault: secrets/default/FORGED.enc.json: signature does not verify"

    private var signed: [String: VaultStatus] = [:]
    private var signedTemplates: [String: VaultStatus] = [
        signedURL: VaultStatus(signed: true, vaultID: signedVaultID, short: signedShort, pinned: false, switched: false,
                               members: signedMembers),
    ]
    private var unverified: [String: String] = [:]
    private var infos: [String: GrantInfo] = [:]
    private var allowVouchLog: [Bool] = []
    private var codeLog: [String] = []
    private var trustLog: [(repo: String, vaultID: String, machineID: String)] = []
    private var vouchLog: [String] = []
    private var forgetLog: [String] = []
    private var unlockCalls = 0

    /// Tests: signed repos by ID (set one to make a repo signed; `pinned`
    /// false: every operation but VaultStatus/TrustVault says "confirm the
    /// vault ID first").
    var signedRepos: [String: VaultStatus] {
        get { mu.withLock { signed } }
        set { mu.withLock { signed = newValue } }
    }
    /// Tests: "repo/project/env/key" -> Go's problem text (ListKeysStatus marks it, Reveal refuses it).
    var unverifiedKeys: [String: String] {
        get { mu.withLock { unverified } }
        set { mu.withLock { unverified = newValue } }
    }
    /// Tests: GrantInfo answers by machine ID (default: from the member list).
    var grantInfos: [String: GrantInfo] {
        get { mu.withLock { infos } }
        set { mu.withLock { infos = newValue } }
    }
    /// Tests: the allowVouch flag of every GrantSigned call.
    var recordedAllowVouch: [Bool] { mu.withLock { allowVouchLog } }
    /// Tests: the code of every GrantSigned / Vouch call (review 25.4).
    var recordedCodes: [String] { mu.withLock { codeLog } }
    var trustCalls: [(repo: String, vaultID: String, machineID: String)] { mu.withLock { trustLog } }
    var vouchCalls: [String] { mu.withLock { vouchLog } }
    var forgetTrustCalls: [String] { mu.withLock { forgetLog } }
    /// Tests: Unlock calls so far (each one is a Face ID in the real app).
    var unlockCount: Int { mu.withLock { unlockCalls } }
    /// Tests: every Face ID the real app would show so far (Unlock,
    /// OwnMachine, CreateEnvironment, RemoveMachine with the device keys).
    var promptCount: Int {
        mu.withLock { unlockCalls + ownMachineCalls + createLog.count + removeLog.filter(\.unlocked).count }
    }

    /// UI tests (`-uiTestSignedRepo`): `signedRepoID` already added, this
    /// iPhone a member (`seededMachineID`, identity `seededSignedIdentity`)
    /// with access to `app/default`, keys API_KEY and FORGED (unverified);
    /// `pinned` false: the vault ID still needs confirming.
    func seedSignedRepo(pinned: Bool) {
        mu.withLock {
            let id = Self.signedRepoID
            if !repos.contains(where: { $0.id == id }) {
                repos.append(RepoInfo(id: id, url: Self.signedURL, kind: "org"))
            }
            projects[id] = ["app"]
            envs["\(id)/app"] = ["default"]
            machines[id] = Self.signedMachines
            let k = EnvKey(repo: id, project: "app", env: "default")
            secrets[k] = ["API_KEY": "signed-value-1", "FORGED": "forged-value"]
            wraps[k] = [Self.seededMachineID: "v3", "acme-mac-AbC12_x": "v3"]
            unverified["\(id)/app/default/FORGED"] = Self.forgedProblem
            signed[id] = VaultStatus(signed: true, vaultID: Self.signedVaultID, short: Self.signedShort, pinned: pinned,
                                     switched: false, members: Self.signedMembers)
        }
    }

    static let seededSignedIdentity = RepoIdentity(machineID: seededMachineID, sealedBlob: Data("NVPQ1fake".utf8))

    static func short(_ vaultID: String) -> String {
        let body = vaultID.hasPrefix("pqv1-") ? String(vaultID.dropFirst(5)).uppercased() : vaultID.uppercased()
        let s = Array(body.prefix(20))
        return stride(from: 0, to: s.count, by: 4).map { String(s[$0..<min($0 + 4, s.count)]) }.joined(separator: "-")
    }

    private func requireTrusted(_ repoID: String) throws {
        if let st = signed[repoID], !st.pinned { throw VaultError("signed vault: confirm the vault ID first") }
    }

    private func memberStatusLocked(_ repoID: String, _ machineID: String) -> String {
        guard let st = signed[repoID] else { return "" }
        return st.members.first { $0.id == machineID }?.status ?? "not-member"
    }

    private func setMemberStatus(_ repoID: String, _ machineID: String, _ status: String) {
        guard let st = signed[repoID] else { return }
        var ms = st.members.filter { $0.id != machineID }
        let fp = st.members.first { $0.id == machineID }?.signingFP ?? ""
        ms.append(.init(id: machineID, status: status, signingFP: fp))
        ms.sort { $0.id < $1.id }
        signed[repoID] = VaultStatus(signed: true, vaultID: st.vaultID, short: st.short, pinned: st.pinned,
                                     switched: st.switched, members: ms)
    }

    func vaultStatus(_ repoID: String) async throws -> VaultStatus {
        try await locked {
            if let e = statusErrors[repoID] { throw VaultError(e) }
            return signed[repoID] ?? .unsigned
        }
    }

    private var statusErrors: [String: String] = [:]
    /// Tests: VaultStatus of `repoID` fails with `text` (nil: clears it).
    func setVaultStatusError(_ repoID: String, _ text: String?) { mu.withLock { statusErrors[repoID] = text } }

    func trustVault(_ repoID: String, vaultID: String, machineID: String) async throws {
        try await locked {
            guard let st = signed[repoID] else { throw VaultError("signed vault: this repository is not a signed vault") }
            guard st.vaultID == vaultID else {
                throw VaultError("signed vault: vault ID mismatch: this machine trusts \(Self.short(vaultID)), the vault is \(st.short)")
            }
            signed[repoID] = VaultStatus(signed: true, vaultID: st.vaultID, short: st.short, pinned: true,
                                         switched: st.switched, members: st.members)
            trustLog.append((repoID, vaultID, machineID))
        }
    }

    func forgetTrust(_ repoID: String) async throws {
        try await locked {
            forgetLog.append(repoID)
            guard let st = signed[repoID] else { return }
            signed[repoID] = VaultStatus(signed: true, vaultID: st.vaultID, short: st.short, pinned: false,
                                         switched: st.switched, members: st.members)
            unlocked = unlocked.filter { $0.repo != repoID }
        }
    }

    func listKeysStatus(_ repoID: String, project: String, environment: String) async throws -> [KeyStatus] {
        try await locked {
            try requireTrusted(repoID)
            return (secrets[EnvKey(repo: repoID, project: project, env: environment)] ?? [:]).keys.sorted().map { k in
                let problem = unverified["\(repoID)/\(project)/\(environment)/\(k)"] ?? ""
                return KeyStatus(name: k, verified: problem.isEmpty, problem: problem)
            }
        }
    }

    func grantInfo(_ repoID: String, machineID: String) async throws -> GrantInfo {
        try await locked {
            try requireTrusted(repoID)
            if let g = infos[machineID] { return g }
            guard let m = machines[repoID]?.first(where: { $0.id == machineID }) else {
                throw VaultError("machine \(machineID) not found in vault")
            }
            let st = memberStatusLocked(repoID, machineID)
            let fp = signed[repoID]?.members.first { $0.id == machineID }?.signingFP ?? ""
            return GrantInfo(id: m.id, hostname: m.hostname, status: st, needsVouch: st == "not-member",
                             readmit: st == "removed", signingFP: fp,
                             publicKeyFP: "SHA256:Classical\(m.id.count)abcdefghijklmnopqrstuvwxyz0123=",
                             pqFP: "SHA256:MLKEM\(m.id.count)abcdefghijklmnopqrstuvwxyz0123456=",
                             code: recordCodes[m.id] ?? "")
        }
    }

    func grantSigned(_ repoID: String, project: String, environment: String, machineID: String,
                     allowVouch: Bool, code: String) async throws {
        try await locked {
            try requireTrusted(repoID)
            try requireUnlocked(EnvKey(repo: repoID, project: project, env: environment))
            allowVouchLog.append(allowVouch) // past the unlock: one entry per grant the app asked for
            codeLog.append(code)
            if allowVouch, memberStatusLocked(repoID, machineID) == "not-member" { try checkApprovedLocked(machineID, code) }
            try grantLocked(repoID, project: project, environment: environment, machineID: machineID, allowVouch: allowVouch)
        }
    }

    /// Go vaultops.CheckApproved (same wording): a vouch needs the confirmed
    /// code of the machine file as it is now.
    private func checkApprovedLocked(_ machineID: String, _ approved: String) throws {
        let code = recordCodes[machineID] ?? ""
        if approved.isEmpty {
            throw VaultError("signed vault: vouching for \(machineID) pins its signing key: confirm its machine code \(code) "
                + "on that device first (pqvolt machine show, or the app's own machine QR)")
        }
        if approved != code {
            throw VaultError("signed vault: the machine file of \(machineID) has machine code \(code), not the confirmed "
                + "\(approved): nothing was vouched (the file is not the device you checked, or it changed)")
        }
    }

    func vouch(_ repoID: String, machineID: String, code: String) async throws {
        try await locked {
            try requireTrusted(repoID)
            guard signed[repoID] != nil else { throw VaultError("vouch: only signed vaults have members") }
            guard unlocked.contains(where: { $0.repo == repoID }) else {
                throw VaultError("environment is locked: unlock it first")
            }
            let st = memberStatusLocked(repoID, machineID)
            guard st == "pending" || st == "not-member" else {
                throw VaultError("signed vault: machine \(machineID) is \(st): nothing to vouch for")
            }
            codeLog.append(code)
            try checkApprovedLocked(machineID, code)
            setMemberStatus(repoID, machineID, "member")
            vouchLog.append(machineID)
            local[repoID, default: 0] += 1
        }
    }
}

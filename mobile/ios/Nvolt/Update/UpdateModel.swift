import Foundation
import NvoltCore
import Observation

/// This app's build identity for updates (rc3 item 1), from Info.plist keys fed by build
/// settings in project.yml (the ONE place CI stamps: `PQVOLT_BUILD_NUMBER`, `PQVOLT_BUILD_COMMIT`,
/// `PQVOLT_UPDATE_FAMILY`). A local build has build 0 and no commit and cannot check.
struct AppUpdateIdentity: Equatable, Sendable {
    var family: String
    var base: String
    var build: String
    var commit: String

    var isDev: Bool { family == "dev" }

    static func fromBundle(_ bundle: Bundle = .main) -> AppUpdateIdentity {
        let info = bundle.infoDictionary ?? [:]
        func s(_ k: String) -> String { (info[k] as? String) ?? "" }
        let short = s("CFBundleShortVersionString")
        return AppUpdateIdentity(
            family: s("PQVOLTUpdateFamily").isEmpty ? "release" : s("PQVOLTUpdateFamily"),
            base: String(short.split(separator: "-", maxSplits: 1).first ?? ""),
            build: s("PQVOLTBuildNumber"),
            commit: s("PQVOLTBuildCommit"))
    }
}

/// Go CheckUpdate's answer.
struct UpdateCheck: Decodable, Equatable, Sendable {
    var current: String
    var family: String
    var channel: String
    var available: Bool
    var release: String?
    var version: String?
    var asset: String?
    var sha256: String?
    var size: Int64?
    var url: String?
    var releaseURL: String?
    var skipped: [String]?

    enum CodingKeys: String, CodingKey {
        case current, family, channel, available, release, version, asset, sha256, size, url, skipped
        case releaseURL = "release_url"
    }
}

/// Checks for an update (Go pkg/mobile CheckUpdate: release.json's hybrid signature is verified
/// before anything in it is read; only pqvolt/pqvolt's GitHub releases are fetched). iOS checks
/// only: the user reinstalls with Sideloadly.
protocol UpdateChecker: Sendable {
    /// `channel`: stable or rc (ignored by the dev family). Returns Go's JSON.
    func check(channel: String) async throws -> String
}

struct GoUpdateChecker: UpdateChecker {
    var identity: AppUpdateIdentity = .fromBundle()

    func check(channel: String) async throws -> String {
        let id = identity
        return try await Task.detached {
            var err: NSError?
            let s = MobileCheckUpdate(MobileUpdatePlatformIOS, id.family, channel, id.base, id.build, id.commit, &err)
            if let err { throw VaultError(err.localizedDescription) }
            return s
        }.value
    }
}

/// The channel setting (release family): stable (default) or rc.
protocol UpdateChannelStore: AnyObject {
    var channel: String { get set }
}

final class DefaultsUpdateChannelStore: UpdateChannelStore {
    private let key = "updateChannel"
    var channel: String {
        get { UserDefaults.standard.string(forKey: key) == UpdateText.rc ? UpdateText.rc : UpdateText.stable }
        set { UserDefaults.standard.set(newValue, forKey: key) }
    }
}

final class MemoryUpdateChannelStore: UpdateChannelStore {
    var channel: String
    init(_ channel: String = UpdateText.stable) { self.channel = channel }
}

/// Settings > About > Check for updates: only on the user's tap, never in the background.
@MainActor
@Observable
final class UpdateModel {
    private let checker: UpdateChecker
    private let channels: UpdateChannelStore
    let isDev: Bool

    private(set) var channel: String
    private(set) var working = false
    /// The last result (up to date, update available, an error); nil = none yet.
    private(set) var status: String?
    /// The update found by the last check (nil = none).
    private(set) var update: UpdateCheck?

    init(checker: UpdateChecker, channels: UpdateChannelStore, isDev: Bool) {
        self.checker = checker
        self.channels = channels
        self.isDev = isDev
        channel = channels.channel
    }

    static func live() -> UpdateModel {
        let id = AppUpdateIdentity.fromBundle()
        return UpdateModel(checker: GoUpdateChecker(identity: id), channels: DefaultsUpdateChannelStore(), isDev: id.isDev)
    }

    var includeRC: Bool {
        get { channel == UpdateText.rc }
        set {
            channel = newValue ? UpdateText.rc : UpdateText.stable
            channels.channel = channel
            status = nil
            update = nil
        }
    }

    /// False in the dev app: the dev release has no dev app build yet, so a check could never find
    /// one (rc1 review L7). Let the dev app check again once the dev release carries one.
    var canCheck: Bool { !isDev }

    func check() async {
        guard canCheck, !working else { return }
        working = true
        defer { working = false }
        status = UpdateText.checking
        update = nil
        do {
            let json = try await checker.check(channel: channel)
            let r = try JSONDecoder().decode(UpdateCheck.self, from: Data(json.utf8))
            if r.available {
                update = r
                status = UpdateText.available(r)
            } else {
                status = UpdateText.upToDate(r)
            }
        } catch {
            status = UpdateText.failed(error.localizedDescription)
        }
    }
}

/// The update texts (Android has the same ones where they apply).
enum UpdateText {
    static let stable = "stable"
    static let rc = "rc"
    static let button = "Check for updates"
    static let includeRC = "Include release candidates"
    static let devChannel = "This dev build follows dev builds only."
    static let devNoCheck = "The dev release has no dev app build yet: install a newer dev build by hand."
    static let checking = "Checking for updates…"

    static func upToDate(_ r: UpdateCheck) -> String {
        let s = "Up to date: \(r.current) (\(r.channel))."
        guard let skipped = r.skipped, !skipped.isEmpty else { return s }
        return s + "\nNewer releases that cannot be used:\n" + skipped.joined(separator: "\n")
    }

    static func available(_ r: UpdateCheck) -> String {
        "Update available: \(r.release ?? "?") (reinstall with Sideloadly). \(r.version ?? ""); you have \(r.current)."
    }

    static func failed(_ detail: String) -> String { "Update check failed: \(detail)" }
}

#if DEBUG
/// UI tests (`-uiTestUpdate none|available|error`): a fixed answer, no network.
struct FakeUpdateChecker: UpdateChecker {
    static let launchArgument = "-uiTestUpdate"
    var mode: String

    func check(channel: String) async throws -> String {
        switch mode {
        case "available":
            return #"{"current":"v1.0.25.3 (build 5, g0000005)","family":"release","channel":"\#(channel)","available":true,"release":"v1.0.25.3-rc2","version":"v1.0.25.3 (build 20, g0000014)","asset":"pqvolt-ios.ipa","sha256":"\#(String(repeating: "ab", count: 32))","size":30000000,"url":"https://github.com/pqvolt/pqvolt/releases/download/v1.0.25.3-rc2/pqvolt-ios.ipa","release_url":"https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc2","skipped":[]}"#
        case "error":
            throw VaultError("release v1.0.25.3-rc2: release.json.sig: signature does not verify; not updating")
        default:
            return #"{"current":"v1.0.25.3 (build 5, g0000005)","family":"release","channel":"\#(channel)","available":false,"skipped":[]}"#
        }
    }
}
#endif

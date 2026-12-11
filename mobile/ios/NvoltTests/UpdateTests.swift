import XCTest

@testable import Nvolt

/// Settings > Check for updates (rc3 item 1): the model over a fake checker, the Go JSON, the
/// build identity, and one real Go call (an unstamped build is refused before any network).
@MainActor
final class UpdateTests: XCTestCase {
    final class RecordingChecker: UpdateChecker, @unchecked Sendable {
        var channels: [String] = []
        var answer: Result<String, Error>
        init(_ answer: Result<String, Error>) { self.answer = answer }
        func check(channel: String) async throws -> String {
            channels.append(channel)
            return try answer.get()
        }
    }

    private let upToDate = #"{"current":"v1.0.25.3 (build 5, g0000005)","family":"release","channel":"stable","available":false,"skipped":["v1.0.25.4-rc1: no release.json (not signed yet)"]}"#
    private let available = #"{"current":"v1.0.25.3 (build 5, g0000005)","family":"release","channel":"rc","available":true,"release":"v1.0.25.3-rc2","version":"v1.0.25.3 (build 20, g0000014)","asset":"pqvolt-ios.ipa","sha256":"ab","size":30000000,"url":"https://github.com/pqvolt/pqvolt/releases/download/v1.0.25.3-rc2/pqvolt-ios.ipa","release_url":"https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc2","skipped":[]}"#

    func testUpToDateListsSkipped() async {
        let c = RecordingChecker(.success(upToDate))
        let m = UpdateModel(checker: c, channels: MemoryUpdateChannelStore(), isDev: false)
        await m.check()
        XCTAssertEqual(c.channels, ["stable"])
        XCTAssertNil(m.update)
        XCTAssertEqual(m.status, "Up to date: v1.0.25.3 (build 5, g0000005) (stable).\nNewer releases that cannot be used:\nv1.0.25.4-rc1: no release.json (not signed yet)")
    }

    func testAvailableUsesTheRCSettingAndSaysSideloadly() async {
        let store = MemoryUpdateChannelStore()
        let c = RecordingChecker(.success(available))
        let m = UpdateModel(checker: c, channels: store, isDev: false)
        m.includeRC = true
        XCTAssertEqual(store.channel, "rc")
        await m.check()
        XCTAssertEqual(c.channels, ["rc"])
        XCTAssertEqual(m.update?.release, "v1.0.25.3-rc2")
        XCTAssertEqual(m.update?.releaseURL, "https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc2")
        XCTAssertEqual(m.status, "Update available: v1.0.25.3-rc2 (reinstall with Sideloadly). v1.0.25.3 (build 20, g0000014); you have v1.0.25.3 (build 5, g0000005).")
        m.includeRC = false
        XCTAssertNil(m.update)
        XCTAssertEqual(store.channel, "stable")
    }

    func testFailureIsShown() async {
        let m = UpdateModel(checker: RecordingChecker(.failure(VaultError("signature does not verify"))),
                            channels: MemoryUpdateChannelStore("rc"), isDev: false)
        XCTAssertTrue(m.includeRC)
        await m.check()
        XCTAssertNil(m.update)
        XCTAssertEqual(m.status, "Update check failed: signature does not verify")
    }

    /// rc1 review L7: the dev app does not check (the dev release has no dev app build yet).
    func testDevAppDoesNotCheck() async {
        let c = RecordingChecker(.success(available))
        let m = UpdateModel(checker: c, channels: MemoryUpdateChannelStore(), isDev: true)
        XCTAssertFalse(m.canCheck)
        await m.check()
        XCTAssertEqual(c.channels, [])
        XCTAssertNil(m.update)
        XCTAssertNil(m.status)
        XCTAssertTrue(UpdateModel(checker: c, channels: MemoryUpdateChannelStore(), isDev: false).canCheck)
    }

    func testIdentityFromInfoPlist() {
        let id = AppUpdateIdentity.fromBundle()
        XCTAssertEqual(id.family, "release")
        XCTAssertNotNil(id.base.range(of: #"^[0-9]+(\.[0-9]+)+$"#, options: .regularExpression), "base \(id.base) is the marketing version")
        XCTAssertEqual(id.build, "0", "local builds are unstamped (project.yml default)")
        XCTAssertEqual(id.commit, "")
    }

    /// The real Go core refuses an unstamped build before it touches the network.
    func testGoRefusesAnUnstampedBuild() async {
        let m = UpdateModel(checker: GoUpdateChecker(identity: AppUpdateIdentity(family: "release", base: "1.0.25.3", build: "0", commit: "")),
                            channels: MemoryUpdateChannelStore(), isDev: false)
        await m.check()
        XCTAssertTrue(m.status?.contains("no release build number") == true, m.status ?? "")
    }
}

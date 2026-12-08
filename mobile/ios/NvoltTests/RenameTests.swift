import XCTest

@testable import Nvolt

/// rc2 item 14: the app is "pqvolt" (bundle ID dev.vanlid.pqvolt), but every
/// Keychain name and crypto label keeps its nvolt spelling, so stored items
/// and sealed references stay compatible with the core and the CLI.
@MainActor
final class RenameTests: XCTestCase {
    private func info(_ key: String) -> String? {
        Bundle.main.object(forInfoDictionaryKey: key) as? String
    }

    func testAppIdentityIsPqvolt() {
        XCTAssertEqual(Bundle.main.bundleIdentifier, "dev.vanlid.pqvolt")
        XCTAssertEqual(info("CFBundleDisplayName"), "pqvolt")
        XCTAssertEqual(info("CFBundleName"), "pqvolt")
        XCTAssertEqual(info("CFBundleExecutable"), "pqvolt")
        XCTAssertEqual(info("CFBundleShortVersionString"), "1.0.25.2")
        XCTAssertEqual(info("CFBundleVersion"), "1002503")
        XCTAssertEqual(Brand.name, "pqvolt")
    }

    func testUsageDescriptionsSayPqvolt() throws {
        let camera = try XCTUnwrap(info("NSCameraUsageDescription"))
        XCTAssertTrue(camera.contains("pqvolt"), camera)
        XCTAssertTrue(camera.contains("`pqvolt mobile link`"), camera)
        let faceID = try XCTUnwrap(info("NSFaceIDUsageDescription"))
        XCTAssertTrue(faceID.contains("pqvolt"), faceID)
    }

    func testAppIconIsInTheBundle() throws {
        let icons = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "CFBundleIcons") as? [String: Any])
        let primary = try XCTUnwrap(icons["CFBundlePrimaryIcon"] as? [String: Any])
        XCTAssertEqual(primary["CFBundleIconName"] as? String, "AppIcon")
        // actool compiles the single-size icon into Assets.car (no loose PNGs).
        XCTAssertNotNil(Bundle.main.url(forResource: "Assets", withExtension: "car"))
    }

    /// DO NOT CHANGE: renaming any of these orphans existing Keychain items
    /// or breaks the sealed references the Go core stores in the vault.
    func testKeychainAndCryptoNamesStayNvolt() throws {
        let id = "acme-iphone-0123abcd"
        XCTAssertEqual(Keychain.service, "com.vanlid.nvolt.hw")
        XCTAssertEqual(KeychainTokenStore.service, "com.vanlid.nvolt.token")
        XCTAssertEqual(KeychainTokenStore.account, "github")
        XCTAssertEqual(KeychainSealer.account(id), "nvolt-pq-acme-iphone-0123abcd")
        XCTAssertEqual(SEClassicalKey.account(id), "nvolt-se-acme-iphone-0123abcd")
        XCTAssertEqual(KeychainSealer.prefix, "keychain:")
        XCTAssertEqual(try KeychainSealer.parseReference(Data("keychain:nvolt-pq-\(id)".utf8), machineID: id),
                       "nvolt-pq-\(id)")
    }
}

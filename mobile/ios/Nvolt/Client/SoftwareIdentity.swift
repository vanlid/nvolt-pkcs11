#if DEBUG
import CryptoKit
import Foundation
import NvoltCore

// Debug builds only (never in Release): software stand-ins for the Secure
// Enclave key and the Keychain sealer, used by the simulator tests
// (NvoltTests, NvoltDeviceTests) and by the UI tests on the real Go core
// (`-uiTestFixtureVault`, rc2 item 27 G). Before item 27 G these lived in
// TestSupport/HWFakes.swift, compiled into the test bundles only; the UI
// test runner cannot inject code into the app, so the app now carries them
// in Debug.

/// Software stand-in for the Secure Enclave key (simulator tests): CryptoKit
/// software P-256, same SPKI / ECDH contract as `SEClassicalKey`.
final class SoftwareClassicalKey: NSObject, MobileClassicalKeyProtocol, @unchecked Sendable {
    let key: P256.KeyAgreement.PrivateKey

    init(key: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey()) {
        self.key = key
    }

    /// From a raw 32-byte private scalar (Go `ecdh.PrivateKey.Bytes()`).
    convenience init(rawScalar: Data) throws {
        self.init(key: try P256.KeyAgreement.PrivateKey(rawRepresentation: rawScalar))
    }

    func keyType() -> String { "p256" }

    func publicDER() throws -> Data { key.publicKey.derRepresentation }

    func recover(_ ct: Data?) throws -> Data {
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: ct ?? Data())
        return try key.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}

/// Identity sealer named "fake" (mirrors internal/tools/iosfixture): the
/// payload is the seed itself. TEST ONLY.
final class FakeSealer: NSObject, MobileSealerProtocol, @unchecked Sendable {
    func name() -> String { "fake" }
    func seal(_ seed: Data?) throws -> Data { Data(seed ?? Data()) }
    func unseal(_ blob: Data?) throws -> Data { Data(blob ?? Data()) }
}

/// `fixture.json` written by internal/tools/iosfixture (ruling R10).
struct FixtureVault: Decodable {
    let test_only: Bool
    let repo_url: String
    let laptop_machine_id: String
    let laptop_p256_scalar_b64: String
    let laptop_sealed_blob_b64: String
    let sealer_name: String
    let project: String
    let environment: String
    let key: String
    let expected: String

    static func load(dir: String) throws -> FixtureVault {
        let data = try Data(contentsOf: URL(fileURLWithPath: dir).appendingPathComponent("fixture.json"))
        let fx = try JSONDecoder().decode(FixtureVault.self, from: data)
        guard fx.test_only, fx.sealer_name == "fake" else { throw VaultError("not a test fixture: \(dir)") }
        return fx
    }
}

extension AppModel {
    /// `-uiTestFixtureVault <dir>`: the REAL Go client (gomobile) on the
    /// iosfixture vault (a local file:// git repo, no network), as the
    /// fixture's machine "laptop" with its software key and "fake" sealer
    /// instead of the Secure Enclave + Face ID. Fresh data directory per
    /// launch; the repo is cloned before the first screen.
    static let fixtureLaunchArgument = "-uiTestFixtureVault"

    static func fixture(dir: String) -> AppModel {
        let data = FileManager.default.temporaryDirectory
            .appendingPathComponent("nvolt-uitest-\(UUID().uuidString)", isDirectory: true)
        var identities: [String: RepoIdentity] = [:]
        let setup: Result<SoftwareClassicalKey, Error> = Result {
            let fx = try FixtureVault.load(dir: dir)
            try FileManager.default.createDirectory(at: data, withIntermediateDirectories: true)
            guard let c = MobileNewClient(data.path, "") else { throw VaultError("could not create the vault client") }
            var err: NSError?
            let id = c.addRepo(fx.repo_url, error: &err)
            if let err { throw VaultError("fixture clone: \(err.localizedDescription)") }
            guard let blob = Data(base64Encoded: fx.laptop_sealed_blob_b64),
                  let scalar = Data(base64Encoded: fx.laptop_p256_scalar_b64) else {
                throw VaultError("fixture.json: bad base64")
            }
            identities[id] = RepoIdentity(machineID: fx.laptop_machine_id, sealedBlob: blob)
            return try SoftwareClassicalKey(rawScalar: scalar)
        }
        return AppModel(tokens: MemoryTokenStore(), identityStore: MemoryIdentityStore(identities),
                        device: .current, biometry: AvailableBiometry()) { token in
            try GoVaultClient(dataDir: data, token: token, testKey: setup.get())
        }
    }
}
#endif

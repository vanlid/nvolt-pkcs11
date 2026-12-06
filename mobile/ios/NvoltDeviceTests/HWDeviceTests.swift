import CryptoKit
import Foundation
import LocalAuthentication
import XCTest

@testable import Nvolt

/// Hardware tests: run on a real iPhone only (checklist; ruling R11). They
/// prompt for Face ID. `scripts/ios-build.sh device-build` only builds them.
final class HWDeviceTests: XCTestCase {
    private func requireSecureEnclave() throws {
        guard SecureEnclave.isAvailable else { throw XCTSkip("no Secure Enclave (simulator?)") }
    }

    /// One Face ID prompt for the whole test, like the app's unlock.
    private func authenticatedContext() async throws -> LAContext {
        try await HWIdentity.authenticatedContext(reason: "nvolt device test")
    }

    /// The real SEClassicalKey.recover() agrees with software ECDH (what Go's
    /// crypto/ecdh computes on the laptop) in both directions.
    func testSEECDHMatchesSoftware() async throws {
        try requireSecureEnclave()
        let ctx = try await authenticatedContext()
        let created = try SEClassicalKey.create(machineName: "m-iphone-test")
        defer { try? HWIdentity.deleteIdentity(machineID: created.machineID) }
        XCTAssertEqual(created.keyType(), "p256")
        XCTAssertEqual(created.machineID, HWIdentity.machineID(name: "m-iphone-test", spki: created.spki))

        // Load through the Keychain item with the authenticated context.
        let key = try SEClassicalKey.load(machineID: created.machineID, context: ctx)
        let sePub = try P256.KeyAgreement.PublicKey(derRepresentation: key.publicDER())

        // Direction 1: sender (ephemeral software key) -> SE recover.
        let eph = P256.KeyAgreement.PrivateKey()
        let senderShared = try eph.sharedSecretFromKeyAgreement(with: sePub).withUnsafeBytes { Data($0) }
        let seShared = try key.recover(eph.publicKey.x963Representation)
        XCTAssertEqual(seShared.count, 32)
        XCTAssertEqual(seShared, senderShared)

        // Direction 2: the SE public point as the ciphertext for a software
        // key's recover() equals SE recover() of that key's point.
        let soft = SoftwareClassicalKey()
        let viaSoft = try soft.recover(sePub.x963Representation)
        let viaSE = try key.recover(soft.key.publicKey.x963Representation)
        XCTAssertEqual(viaSoft, viaSE)

        // Garbage point is rejected, not a key-gone error.
        XCTAssertThrowsError(try key.recover(Data(repeating: 4, count: 65))) { err in
            XCTAssertFalse((err as? HWError)?.offersRejoin ?? true)
        }
    }

    /// seal -> unseal through the real Keychain sealer with one authenticated
    /// context returns the seed; a deleted item reads as keyGone.
    func testKeychainSealRoundTrip() async throws {
        try requireSecureEnclave()
        let ctx = try await authenticatedContext()
        let id = "m-iphone-test\(String(UUID().uuidString.prefix(4)).lowercased())"
        defer { try? HWIdentity.deleteIdentity(machineID: id) }

        let seed = Data((0..<64).map { _ in UInt8.random(in: 0...255) })
        let sealer = KeychainSealer(machineID: id, context: ctx)
        let ref = try sealer.seal(seed)
        XCTAssertEqual(ref, KeychainSealer.reference(for: id))
        // The no-UI presence probe loadForUnlock uses sees the protected item.
        XCTAssertNoThrow(try Keychain.attributes(account: KeychainSealer.account(id), machineID: id))
        XCTAssertEqual(try sealer.unseal(ref), seed)

        // Re-join overwrites the item.
        let seed2 = Data((0..<64).map { _ in UInt8.random(in: 0...255) })
        _ = try sealer.seal(seed2)
        XCTAssertEqual(try sealer.unseal(ref), seed2)

        try HWIdentity.deleteIdentity(machineID: id)
        XCTAssertThrowsError(try sealer.unseal(ref)) { err in
            XCTAssertEqual(err as? HWError, .keyGone(machineID: id))
        }
    }
}

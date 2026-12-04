import CryptoKit
import Foundation
import NvoltCore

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

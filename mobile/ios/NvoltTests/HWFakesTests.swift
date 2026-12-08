import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import NvoltCore
import Security
import XCTest

@testable import Nvolt

/// Fixture written by internal/tools/iosfixture (ruling R10).
private struct Fixture: Decodable {
    let test_only: Bool
    let repo_url: String
    let repo_id: String
    let app_data: String
    let laptop_machine_id: String
    let laptop_p256_scalar_b64: String
    let laptop_sealed_blob_b64: String
    let sealer_name: String
    let project: String
    let environment: String
    let key: String
    let expected: String
}

/// Simulator tests of the HW layer: the full Join -> Grant -> Unlock -> Reveal
/// flow with software fakes, plus the pure parts of the real HW classes.
final class HWFakesTests: XCTestCase {
    private var tempDirs: [URL] = []

    override func tearDown() {
        for d in tempDirs { try? FileManager.default.removeItem(at: d) }
        tempDirs = []
        super.tearDown()
    }

    /// A temp dir inside the simulator container (internal disk).
    private func tempDir(_ name: String) -> URL {
        let d = FileManager.default.temporaryDirectory
            .appendingPathComponent("nvolt-\(name)-\(UUID().uuidString)", isDirectory: true)
        tempDirs.append(d)
        return d
    }

    private func loadFixture() throws -> (dir: URL, fx: Fixture) {
        // scripts/ios-build.sh test sets TEST_RUNNER_NVOLT_FIXTURE
        // (xcodebuild strips the TEST_RUNNER_ prefix).
        guard let dir = ProcessInfo.processInfo.environment["NVOLT_FIXTURE"], !dir.isEmpty else {
            // Fail (not skip): a silently skipped end-to-end test proves nothing.
            throw NSError(domain: "HWFakesTests", code: 1, userInfo: [NSLocalizedDescriptionKey:
                "NVOLT_FIXTURE is not set: run this test with scripts/ios-build.sh test, "
                + "which generates the vault fixture (internal/tools/iosfixture)"])
        }
        let data = try Data(contentsOf: URL(fileURLWithPath: dir).appendingPathComponent("fixture.json"))
        let fx = try JSONDecoder().decode(Fixture.self, from: data)
        XCTAssertTrue(fx.test_only)
        return (URL(fileURLWithPath: dir), fx)
    }

    /// A Go client on a fresh copy of the fixture's app data, where the host
    /// tool already added the repo (fx.repo_id): the core's AddRepo accepts
    /// only github.com repos, so the file:// vault cannot be added here.
    private func seededClient(_ name: String, _ fixture: (dir: URL, fx: Fixture)) throws -> MobileClient {
        let d = tempDir(name)
        try FileManager.default.copyItem(at: fixture.dir.appendingPathComponent(fixture.fx.app_data), to: d)
        return try XCTUnwrap(MobileNewClient(d.path, ""))
    }

    /// Calls a String-returning gomobile method (NSErrorPointer convention).
    private func call(_ what: String, _ body: (NSErrorPointer) -> String) throws -> String {
        var err: NSError?
        let s = body(&err)
        if let err {
            throw NSError(domain: err.domain, code: err.code,
                          userInfo: [NSLocalizedDescriptionKey: "\(what): \(err.localizedDescription)"])
        }
        return s
    }

    func testSoftwareFakeJoinUnlockReveal() throws {
        let fixture = try loadFixture()
        let fx = fixture.fx

        // Phone: software stand-ins for the SE key and the Keychain sealer.
        let phone = try seededClient("phone", fixture)
        let phoneRepo = fx.repo_id
        let phoneKey = SoftwareClassicalKey()
        let phoneSealer = FakeSealer()
        let phoneID = HWIdentity.machineID(name: MachineNaming.suggest(existing: [], device: "iPhone"), spki: try phoneKey.publicDER())
        XCTAssertTrue(phoneID.hasPrefix("m-iphone-"), phoneID)
        let phoneBlob = try phone.join(phoneRepo, machineID: phoneID, hostname: "iPhone",
                                       ck: phoneKey, s: phoneSealer)
        XCTAssertEqual(phoneBlob.prefix(5), Data("NVPQ1".utf8))

        // Not granted yet: unlock must fail.
        XCTAssertThrowsError(try phone.unlock(phoneRepo, project: fx.project, environment: fx.environment,
                                              machineID: phoneID, ck: phoneKey, s: phoneSealer,
                                              sealedBlob: phoneBlob))

        // Laptop: unlock with the fixture's key + blob, grant the phone, push.
        let laptop = try seededClient("laptop", fixture)
        let lapRepo = fx.repo_id
        try laptop.sync(lapRepo) // its app data predates the phone's join
        let lapKey = try SoftwareClassicalKey(rawScalar: XCTUnwrap(Data(base64Encoded: fx.laptop_p256_scalar_b64)))
        let lapBlob = try XCTUnwrap(Data(base64Encoded: fx.laptop_sealed_blob_b64))
        try laptop.unlock(lapRepo, project: fx.project, environment: fx.environment,
                          machineID: fx.laptop_machine_id, ck: lapKey, s: FakeSealer(), sealedBlob: lapBlob)
        let machines = try call("listMachines") { laptop.listMachines(lapRepo, error: $0) }
        XCTAssertTrue(machines.contains(phoneID), "laptop clone should see the joined phone: \(machines)")
        try laptop.grant(lapRepo, project: fx.project, environment: fx.environment, machineID: phoneID)
        try laptop.push(lapRepo, message: "grant \(phoneID)")

        // Phone: sync, unlock, reveal.
        try phone.sync(phoneRepo)
        try phone.unlock(phoneRepo, project: fx.project, environment: fx.environment,
                         machineID: phoneID, ck: phoneKey, s: phoneSealer, sealedBlob: phoneBlob)
        let value = try call("reveal") {
            phone.reveal(phoneRepo, project: fx.project, environment: fx.environment, key: fx.key, error: $0)
        }
        XCTAssertEqual(value, fx.expected)

        // Lock zeroes the keys: reveal fails afterwards.
        phone.lock()
        XCTAssertThrowsError(try call("reveal after lock") {
            phone.reveal(phoneRepo, project: fx.project, environment: fx.environment, key: fx.key, error: $0)
        })
    }

    // MARK: pure parts of the real HW layer

    func testMachineIDFromNameAndSPKI() throws {
        // Go's rule (pkg/core/machineid): <name>-<first 7 chars of the
        // fingerprint base64, / \ : -> _>. sha256("") = 47DEQpj8...
        XCTAssertEqual(HWIdentity.machineID(name: "acme-iphone", spki: Data()), "acme-iphone-47DEQpj")
        let key = P256.KeyAgreement.PrivateKey()
        let spki = key.publicKey.derRepresentation
        let id = HWIdentity.machineID(name: "acme-iphone", spki: spki)
        let b64 = Data(SHA256.hash(data: spki)).base64EncodedString()
        let suffix = String(b64.prefix(7)).map { "/\\:".contains($0) ? "_" : String($0) }.joined()
        XCTAssertEqual(id, "acme-iphone-" + suffix)
        XCTAssertNil(id.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\ ")))
        XCTAssertEqual(HWIdentity.machineID(name: "acme-iphone", spki: spki), id, "deterministic")
    }

    func testKeychainSealerReference() throws {
        let id = "acme-iphone-0123abcd"
        let ref = KeychainSealer.reference(for: id)
        XCTAssertEqual(String(data: ref, encoding: .utf8), "keychain:nvolt-pq-acme-iphone-0123abcd")
        XCTAssertEqual(try KeychainSealer.parseReference(ref, machineID: id), "nvolt-pq-acme-iphone-0123abcd")
        XCTAssertEqual(KeychainSealer(machineID: id, context: nil).name(), "keychain")

        let bad: [Data] = [
            Data(),
            Data("nvolt-pq-acme-iphone-0123abcd".utf8),           // no prefix
            Data("keychain:nvolt-pq-acme-iphone-ffffffff".utf8),  // another machine
            Data("keychain:nvolt-se-acme-iphone-0123abcd".utf8),  // the SE item
            Data("keychain:".utf8),
            Data([0xff, 0xfe]),                                    // not UTF-8
        ]
        for b in bad {
            XCTAssertThrowsError(try KeychainSealer.parseReference(b, machineID: id)) { err in
                guard case .badReference = err as? HWError else { return XCTFail("want badReference, got \(err)") }
            }
            // unseal rejects it before touching the Keychain.
            XCTAssertThrowsError(try KeychainSealer(machineID: id, context: nil).unseal(b))
        }
    }

    func testErrorClassification() {
        let id = "acme-iphone-0123abcd"
        XCTAssertEqual(HWError.classify(status: errSecItemNotFound, machineID: id), .keyGone(machineID: id))
        XCTAssertEqual(HWError.classify(status: errSecUserCanceled, machineID: id), .cancelled)
        XCTAssertEqual(HWError.classify(status: errSecAuthFailed, machineID: id), .authFailed)
        let ns = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound))
        XCTAssertEqual(HWError.classify(ns, machineID: id), .keyGone(machineID: id))
        XCTAssertEqual(HWError.classify(LAErrorFor(.userCancel), machineID: id), .cancelled)
        XCTAssertEqual(HWError.classify(LAErrorFor(.authenticationFailed), machineID: id), .authFailed)
        XCTAssertTrue(HWError.keyGone(machineID: id).offersRejoin)
        XCTAssertFalse(HWError.cancelled.offersRejoin)
        XCTAssertTrue(HWError.keyGone(machineID: id).localizedDescription.contains("join"))

        // diagnose() recovers what the sealer recorded behind a Go error.
        let sealer = KeychainSealer(machineID: id, context: nil)
        XCTAssertThrowsError(try sealer.unseal(Data("keychain:other".utf8)))
        let goErr = NSError(domain: "go", code: 1, userInfo: [NSLocalizedDescriptionKey: "unlock: ..."])
        guard case .badReference = HWIdentity.diagnose(goErr, key: nil, sealer: sealer) else {
            return XCTFail("diagnose should return the sealer's recorded error")
        }
        XCTAssertEqual(HWIdentity.diagnose(goErr, key: nil, sealer: nil), .other("unlock: ..."))
    }

    /// SE refusals and corecrypto errors are never keyGone by themselves
    /// (an expired LAContext also produces them): only missing item / changed
    /// Face ID enrolment leads to the destructive re-join.
    func testSEFailureNeedsEvidenceForKeyGone() {
        let id = "acme-iphone-0123abcd"
        let tk = [TKError.Code.corruptedData, .badParameter, .objectNotFound]
            .map { NSError(domain: TKError.errorDomain, code: $0.rawValue) }
        let cc: Error = CryptoKitError.underlyingCoreCryptoError(error: 1)
        for e in tk + [cc as NSError] {
            XCTAssertFalse(HWError.classify(e, machineID: id).offersRejoin, "classify(\(e))")
            // Item present, same (or unknown) enrolment: not keyGone.
            let same = Data([1, 2, 3])
            XCTAssertFalse(HWError.resolveSEFailure(e, machineID: id, itemPresent: true,
                                                    storedHash: same, currentHash: same).offersRejoin)
            XCTAssertFalse(HWError.resolveSEFailure(e, machineID: id, itemPresent: true,
                                                    storedHash: nil, currentHash: same).offersRejoin)
            // Evidence: Face ID re-enrolled, or the item is gone.
            XCTAssertEqual(HWError.resolveSEFailure(e, machineID: id, itemPresent: true,
                                                    storedHash: Data([1]), currentHash: Data([2])),
                           .keyGone(machineID: id))
            XCTAssertEqual(HWError.resolveSEFailure(e, machineID: id, itemPresent: false,
                                                    storedHash: nil, currentHash: nil),
                           .keyGone(machineID: id))
        }
        XCTAssertEqual(HWError.classify(NSError(domain: TKError.errorDomain,
                                                code: TKError.Code.canceledByUser.rawValue), machineID: id), .cancelled)
        // Even an errSecItemNotFound status from the SE op is downgraded while
        // the item demonstrably exists.
        let nf = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound))
        guard case .other = HWError.resolveSEFailure(nf, machineID: id, itemPresent: true,
                                                     storedHash: nil, currentHash: nil) else {
            return XCTFail("errSecItemNotFound with item present must not be keyGone")
        }
        // A cancel stays a cancel.
        XCTAssertEqual(HWError.resolveSEFailure(LAErrorFor(.userCancel), machineID: id, itemPresent: true,
                                                storedHash: nil, currentHash: nil), .cancelled)
    }
}

private func LAErrorFor(_ code: LAError.Code) -> Error { LAError(code) }

import CoreImage
import NvoltCore
import XCTest

@testable import Nvolt

/// 25.3 machine QR for approving: the Grant screen's approval (scan seam
/// `machineScanned`, by-eye "Codes match"), and this device's own machine QR.
/// The scanned text is parsed by the real Go core (MachineLink); the client
/// is the fake.
@MainActor
final class MachineQRTests: XCTestCase {
    private let repo = "vanlid_nvolt-test-vault"
    private let laptop = "acme-laptop-Lp0p+x1"
    private var ref: EnvRef { EnvRef(repo: repo, project: "demo", env: "default") }
    private var fake: FakeVaultClient!

    private func makeModel() async -> AppModel {
        let fake = FakeVaultClient()
        self.fake = fake
        let model = AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(),
                             identityStore: MemoryIdentityStore(FakeVaultClient.seededIdentities),
                             device: .current, biometry: AvailableBiometry(confirmError: nil)) { _ in fake }
        await model.loadRepos()
        model.path = [.repo(repo), .grant(ref)]
        await model.loadAccess(ref)
        return model
    }

    /// Go BuildMachineLink (the payload a device's machine QR carries).
    private func qr(_ id: String, _ code: String) -> String {
        var err: NSError?
        let s = MobileBuildMachineLink(id, code, &err)
        XCTAssertNil(err)
        return s
    }

    private func hasAccess(_ model: AppModel, _ id: String) -> Bool {
        model.access[ref]?.first { $0.id == id }?.hasAccess ?? false
    }

    func testAccessRowsCarryCodes() async {
        let model = await makeModel()
        XCTAssertEqual(model.access[ref]?.first { $0.id == laptop }?.code, "PX2W-YMBW-CDFX-KMH8-YBF0")
        XCTAssertEqual(model.access[ref]?.first { $0.id == "acme-srv-X25k9q1" }?.code, "")
    }

    func testTapOpensApprovalWithoutGranting() async {
        let model = await makeModel()
        model.startApprove(ref, machineID: laptop)
        XCTAssertEqual(model.approval, Approval(ref: ref, machineID: laptop, code: "PX2W-YMBW-CDFX-KMH8-YBF0"))
        XCTAssertFalse(hasAccess(model, laptop), "nothing granted before the code is confirmed")
        // granted and refused machines have no approval
        model.cancelApprove()
        model.startApprove(ref, machineID: "acme-mac-AbC12_x")
        XCTAssertNil(model.approval)
        model.startApprove(ref, machineID: "acme-pc-NoPQ123")
        XCTAssertNil(model.approval)
    }

    func testScanMatchOffersGrant() async {
        let model = await makeModel()
        model.approveByScan(ref)
        XCTAssertTrue(model.machineScanning)
        model.machineScanned(FakeVaultClient.laptopQR)
        XCTAssertFalse(model.machineScanning)
        XCTAssertEqual(model.approval?.result, .match)
        XCTAssertEqual(model.approval?.machineID, laptop)
        XCTAssertFalse(hasAccess(model, laptop))
        await model.confirmApprove()
        XCTAssertNil(model.approval)
        XCTAssertTrue(hasAccess(model, laptop))
        XCTAssertTrue(model.message?.text.hasPrefix("Granted \(laptop)") ?? false, model.message?.text ?? "")
    }

    func testScanMismatchNeverGrants() async {
        let model = await makeModel()
        model.approveByScan(ref)
        model.machineScanned(FakeVaultClient.laptopOtherCodeQR)
        guard case .mismatch(let why)? = model.approval?.result else { return XCTFail("\(String(describing: model.approval))") }
        XCTAssertTrue(why.contains("The codes differ"), why)
        await model.confirmApprove()
        XCTAssertNotNil(model.approval, "a mismatch is never confirmed")
        XCTAssertFalse(hasAccess(model, laptop))
    }

    func testScanFromApprovalMustBeThatMachine() async {
        let model = await makeModel()
        model.startApprove(ref, machineID: laptop)
        model.approveByScan(ref, machineID: laptop)
        let link = try? MachineLink.parse(FakeVaultClient.laptopQR)
        XCTAssertEqual(link?.id, laptop)
        // another (registered) machine's QR
        model.machineScanned(qr("acme-mac-AbC12_x", "RGZY-NPAS-78VV-K32A-P17D"))
        guard case .mismatch(let why)? = model.approval?.result else { return XCTFail("\(String(describing: model.approval))") }
        XCTAssertTrue(why.contains("is machine acme-mac-AbC12_x, not \(laptop)"), why)
        XCTAssertEqual(model.approval?.machineID, laptop)
        await model.confirmApprove()
        XCTAssertFalse(hasAccess(model, laptop))
    }

    func testScanRefusesUnknownGrantedOwnAndRepoLinks() async {
        let model = await makeModel()
        for (text, expect) in [
            (qr("stranger-1", FakeVaultClient.otherCode), "is not in this repo's machine list"),
            (qr("acme-mac-AbC12_x", "RGZY-NPAS-78VV-K32A-P17D"), "already has access"),
            (qr(FakeVaultClient.seededMachineID, FakeVaultClient.ownCode), "own machine QR"),
            (qr("acme-pc-NoPQ123", "4XB7-C2HA-3CTJ-TCEK-32J3"), "cannot be granted"),
            ("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault", "Not a pqvolt machine QR: this is a repo link"),
            ("hello", "Not a pqvolt machine QR"),
        ] {
            model.approveByScan(ref)
            model.machineScanned(text)
            XCTAssertNil(model.approval, text)
            XCTAssertTrue(model.message?.text.contains(expect) ?? false, "\(text): \(model.message?.text ?? "nil")")
        }
        XCTAssertFalse(hasAccess(model, "acme-pc-NoPQ123"))
    }

    func testByEyeGrantAndNoCodeNoGrant() async {
        let model = await makeModel()
        model.startApprove(ref, machineID: laptop)
        await model.confirmApprove()
        XCTAssertTrue(hasAccess(model, laptop), "Codes match grants")

        // a grantable record without a code: no by-eye grant
        fake.setRecordCode(laptop, nil)
        await model.loadAccess(ref)
        let ref2 = EnvRef(repo: repo, project: "demo", env: "prod")
        model.path = [.repo(repo), .grant(ref2)]
        await model.loadAccess(ref2)
        model.startApprove(ref2, machineID: laptop)
        XCTAssertEqual(model.approval?.code, "")
        await model.confirmApprove()
        XCTAssertFalse(model.access[ref2]?.first { $0.id == laptop }?.hasAccess ?? true)
    }

    func testLeavingTheScreenDropsTheApproval() async {
        let model = await makeModel()
        model.startApprove(ref, machineID: laptop)
        model.approveByScan(ref, machineID: laptop)
        model.path.removeLast()
        XCTAssertNil(model.approval)
        XCTAssertFalse(model.machineScanning)
    }

    func testOwnMachineQR() async throws {
        let model = await makeModel()
        await model.loadOwnMachine(repo)
        let own = try XCTUnwrap(model.ownMachines[repo])
        XCTAssertEqual(own.code, FakeVaultClient.ownCode)
        XCTAssertTrue(own.recordMatches)
        XCTAssertEqual(fake.ownMachineCount, 1)
        // the link parses (real Go) back to this device's ID and code, and the drawn QR decodes to it
        let link = try MachineLink.parse(own.link)
        XCTAssertEqual(link, MachineLink(id: FakeVaultClient.seededMachineID, code: own.code))
        let image = try XCTUnwrap(RepoQRView.image(own.link)?.cgImage)
        let detector = try XCTUnwrap(CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
        let found = detector.features(in: CIImage(cgImage: image)).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
        XCTAssertEqual(found, [own.link])

        // someone changed the record: the device still shows its own code, flagged
        fake.setRecordCode(FakeVaultClient.seededMachineID, FakeVaultClient.otherCode)
        await model.loadOwnMachine(repo)
        let tampered = try XCTUnwrap(model.ownMachines[repo])
        XCTAssertEqual(tampered.code, FakeVaultClient.ownCode)
        XCTAssertFalse(tampered.recordMatches)
    }

    /// Review 25.4 D-M3: in a signed vault Go's signing state decides; the
    /// screen warns for every state but "ok" (the case the old
    /// `signingMatches` let through: no local key, a key planted in the vault).
    func testOwnMachineSignedStates() async throws {
        let fake = FakeVaultClient()
        let signed = FakeVaultClient.signedRepoID
        fake.seedSignedRepo(pinned: true)
        var ids = FakeVaultClient.seededIdentities
        ids[signed] = FakeVaultClient.seededSignedIdentity
        let m = AppModel(tokens: MemoryTokenStore(), hostTokens: MemoryHostTokenStore(), identityStore: MemoryIdentityStore(ids),
                         device: .current, biometry: AvailableBiometry()) { _ in fake }
        await m.loadOwnMachine(signed)
        let ok = try XCTUnwrap(m.ownMachines[signed])
        XCTAssertTrue(ok.signingOK)
        XCTAssertNil(ok.signingWarning)
        let planted = "The vault publishes a signing key for this device, but this device holds none: someone else put it there."
        fake.setOwnSigning("none", warning: planted)
        await m.loadOwnMachine(signed)
        let none = try XCTUnwrap(m.ownMachines[signed])
        XCTAssertEqual(none.signingFP, "", "no local key")
        XCTAssertFalse(none.vaultSigningFP.isEmpty, "the vault publishes one")
        XCTAssertEqual(none.signingWarning, planted)
        // an unsigned vault has no signing state and no such warning
        await m.loadOwnMachine(repo)
        XCTAssertNil(m.ownMachines[repo]?.signingWarning)
    }

    func testOwnMachineNeedsAJoin() async {
        let model = await makeModel()
        await model.loadOwnMachine("vanlid_new-vault")
        XCTAssertNil(model.ownMachines["vanlid_new-vault"])
        XCTAssertTrue(model.message?.text.contains("has not joined this repo") ?? false)
    }

    /// The Go side of what the apps compare: a machine QR from BuildMachineLink
    /// parses to the same ID and canonical code; typed codes normalize.
    func testGoMachineLinkRoundTrip() throws {
        let link = qr(laptop, "px2w ymbw cdfx kmh8 ybfo")
        XCTAssertEqual(link, FakeVaultClient.laptopQR)
        XCTAssertEqual(try MachineLink.parse(link), MachineLink(id: laptop, code: "PX2W-YMBW-CDFX-KMH8-YBF0"))
        XCTAssertThrowsError(try MachineLink.parse("nvolt://machine?id=a-b&fp=PX2W"))
    }
}

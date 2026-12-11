import NvoltCore
import XCTest

@testable import Nvolt

/// S5 Task 1: the client types for signed vaults decode pkg/mobile's JSON
/// (shapes copied from the Go output of S4), the QR link's vault ID, and the
/// error classification helpers.
final class SignedClientTests: XCTestCase {
    private static let vaultID = "pqv1-qvna2j467lhwrkmfolqcw72p3p7d56bmjbt5g7up5b77bfv3j6da"

    private func decode<T: Decodable>(_ t: T.Type, _ json: String) throws -> T {
        try JSONDecoder().decode(t, from: Data(json.utf8))
    }

    func testVaultStatusDecodes() throws {
        let s = try decode(VaultStatus.self, #"""
            {"signed":true,"vault_id":"\#(Self.vaultID)","short":"QVNA-2J46-7LHW-RKMF-OLQC","pinned":true,"switched":false,
             "members":[{"id":"laptop","status":"member","signing_fp":"SHA256:2yHdmi34KKhS4l5a8YSsC80Jc6MimGMinS+jxdgamLw="},
                        {"id":"wvanl-pixel-abcdef12","status":"not-member","signing_fp":""}]}
            """#)
        XCTAssertTrue(s.signed)
        XCTAssertTrue(s.pinned)
        XCTAssertFalse(s.switched)
        XCTAssertEqual(s.vaultID, Self.vaultID)
        XCTAssertEqual(s.short, "QVNA-2J46-7LHW-RKMF-OLQC")
        XCTAssertEqual(s.members.map(\.id), ["laptop", "wvanl-pixel-abcdef12"])
        XCTAssertEqual(s.members[0].status, "member")
        XCTAssertEqual(s.members[0].line, "signing 2yHdmi34KKhS")
        XCTAssertEqual(s.members[1].line, "not a member yet")

        let unsigned = try decode(VaultStatus.self,
                                  #"{"signed":false,"vault_id":"","short":"","pinned":false,"switched":false,"members":[]}"#)
        XCTAssertFalse(unsigned.signed)
        XCTAssertEqual(unsigned, VaultStatus.unsigned)
    }

    func testMemberLines() {
        func line(_ status: String, _ fp: String) -> String {
            VaultStatus.Member(id: "x", status: status, signingFP: fp).line
        }
        XCTAssertEqual(line("member", "SHA256:abcdefghijklmnop"), "signing abcdefghijkl")
        XCTAssertEqual(line("pending", "SHA256:abcdefghijklmnop"), "pending")
        XCTAssertEqual(line("removed", ""), "removed")
        XCTAssertEqual(line("unverified", ""), "unverified")
        XCTAssertEqual(SigningText.short("SHA256:2yHdmi34KKhS4l5a8YSs"), "2yHdmi34KKhS")
        XCTAssertEqual(SigningText.short(""), "")
    }

    func testKeyStatusDecodes() throws {
        let ks = try decode([KeyStatus].self, #"""
            [{"name":"API_KEY","verified":true,"problem":""},
             {"name":"FORGED","verified":false,"problem":"signed vault: secrets/default/FORGED.enc.json: not signed"}]
            """#)
        XCTAssertEqual(ks.map(\.name), ["API_KEY", "FORGED"])
        XCTAssertTrue(ks[0].verified)
        XCTAssertFalse(ks[1].verified)
        XCTAssertEqual(ks[1].problem, "signed vault: secrets/default/FORGED.enc.json: not signed")
    }

    func testGrantInfoDecodes() throws {
        let g = try decode(GrantInfo.self, #"""
            {"id":"wvanl-pixel-abcdef12","hostname":"Pixel","status":"not-member","needs_vouch":true,"readmit":false,
             "signing_fp":"SHA256:xXW4M3P072s5nv0ehX/P/66hBy7C6rlo4xktGxP/9+8=",
             "public_key_fp":"SHA256:nlE8yIs81EzuFV6AYlbO6WwOmF2xRq6OnkrnhwlqAT4=",
             "pq_fp":"SHA256:Y2UfDa8wb6/PHGBXhB9AEQ9QzeFci0qL0pTwFl026U0="}
            """#)
        XCTAssertEqual(g.id, "wvanl-pixel-abcdef12")
        XCTAssertEqual(g.hostname, "Pixel")
        XCTAssertEqual(g.status, "not-member")
        XCTAssertTrue(g.needsVouch)
        XCTAssertFalse(g.readmit)
        XCTAssertEqual(g.signingFP, "SHA256:xXW4M3P072s5nv0ehX/P/66hBy7C6rlo4xktGxP/9+8=")
        XCTAssertEqual(g.publicKeyFP, "SHA256:nlE8yIs81EzuFV6AYlbO6WwOmF2xRq6OnkrnhwlqAT4=")
        XCTAssertEqual(g.pqFP, "SHA256:Y2UfDa8wb6/PHGBXhB9AEQ9QzeFci0qL0pTwFl026U0=")
    }

    func testListingsGainStatus() throws {
        let ms = try decode([MachineInfo].self, #"""
            [{"id":"laptop","hostname":"laptop","key_type":"rsa","has_pq":true,"code":"S52B-6P68-QG9X-0KM6-N8PG","status":"member"},
             {"id":"bad","hostname":"x","key_type":"p256","has_pq":true,"code":"","status":"unverified","problem":"signed vault: machines/bad.json: not signed"},
             {"id":"old","hostname":"old","key_type":"rsa","has_pq":false,"code":""}]
            """#)
        XCTAssertEqual(ms.map(\.status), ["member", "unverified", ""])
        XCTAssertEqual(ms[1].problem, "signed vault: machines/bad.json: not signed")
        let as_ = try decode([AccessInfo].self, #"""
            [{"id":"p","hostname":"Pixel","key_type":"p256","has_pq":true,"code":"BV9J-KGZF-9HRA-KTFS-APNE","has_access":false,
              "wrap_scheme":"","classical_alg":"p256-ecdh","can_grant":true,"can_rewrap":false,"reason":"","member_status":"not-member"},
             {"id":"u","hostname":"u","key_type":"rsa","has_pq":true,"has_access":false,"can_grant":true,"reason":""}]
            """#)
        XCTAssertEqual(as_[0].memberStatus, "not-member")
        XCTAssertEqual(as_[1].memberStatus, "", "unsigned vaults: absent")
        let own = try decode(OwnMachine.self, #"""
            {"id":"p","code":"BV9J","link":"nvolt://machine?id=p&fp=BV9J","in_vault":true,"vault_code":"BV9J",
             "signing_fp":"SHA256:aaaaaaaaaaaaaaaa","vault_signing_fp":"SHA256:bbbbbbbbbbbbbbbb",
             "signing":"mismatch","warning":"The vault publishes another signing key for this device"}
            """#)
        XCTAssertEqual(own.signingFP, "SHA256:aaaaaaaaaaaaaaaa")
        XCTAssertEqual(own.vaultSigningFP, "SHA256:bbbbbbbbbbbbbbbb")
        XCTAssertFalse(own.signingOK)
        XCTAssertEqual(own.signingWarning, "The vault publishes another signing key for this device")
        let plain = try decode(OwnMachine.self, #"{"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"C"}"#)
        XCTAssertEqual(plain.signingFP, "")
        XCTAssertFalse(plain.signedVault)
        XCTAssertNil(plain.signingWarning, "unsigned: nothing to compare")
        let ok = try decode(OwnMachine.self, #"{"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"C","signing":"ok"}"#)
        XCTAssertTrue(ok.signingOK)
        XCTAssertNil(ok.signingWarning)
    }

    /// Review 25.4 D-M3: a device without its own signing key while the vault
    /// publishes one (the case `signingMatches` let through) is "do not vouch",
    /// as is every state but "ok"; a missing warning still warns.
    func testOwnMachineEveryStateButOKWarns() throws {
        let noLocal = try decode(OwnMachine.self, #"""
            {"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"D","vault_signing_fp":"SHA256:planted",
             "signing":"none","warning":"The vault publishes a signing key for this device, but this device holds none"}
            """#)
        XCTAssertEqual(noLocal.signingFP, "")
        XCTAssertFalse(noLocal.signingOK)
        XCTAssertEqual(noLocal.signingWarning, "The vault publishes a signing key for this device, but this device holds none")
        for state in ["mismatch", "not-in-vault", "none", "unreadable", "something-new"] {
            let o = OwnMachine(id: "p", code: "C", link: "l", inVault: true, vaultCode: "C", signing: state)
            XCTAssertFalse(o.signingOK, state)
            XCTAssertNotNil(o.signingWarning, state)
        }
    }

    /// Review 25.4: GrantInfo carries the record's code (v2 in signed vaults).
    func testGrantInfoCode() throws {
        let g = try decode(GrantInfo.self, #"""
            {"id":"pc","hostname":"pc","status":"not-member","needs_vouch":true,"readmit":false,"signing_fp":"SHA256:s",
             "public_key_fp":"SHA256:c","pq_fp":"SHA256:q","code":"HXHP-H8SP-9P1S-2RX5-1VPR"}
            """#)
        XCTAssertEqual(g.code, "HXHP-H8SP-9P1S-2RX5-1VPR")
        let old = try decode(GrantInfo.self, #"{"id":"pc"}"#)
        XCTAssertEqual(old.code, "", "older cores: no code, the dialog cannot vouch")
    }

    func testOnboardingLinkVaultID() throws {
        let with = try OnboardingLink.parse(
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault&vault=\(Self.vaultID)")
        XCTAssertEqual(with.repo, "https://github.com/vanlid/signed-vault")
        XCTAssertEqual(with.vaultID, Self.vaultID)
        XCTAssertNil(with.token)
        let without = try OnboardingLink.parse("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fvault")
        XCTAssertNil(without.vaultID)
        XCTAssertThrowsError(try OnboardingLink.parse(
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fvault&vault=sha256%3Aabc"))
        // The token stays out of every description; the vault ID is not secret.
        let tok = try OnboardingLink.parse(
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fv&vault=\(Self.vaultID)&token=ghp_secret123")
        XCTAssertFalse(String(describing: tok).contains("ghp_secret123"))
    }

    func testRepoLinkWithVaultID() throws {
        let l = try RepoLink.build(repo: "https://github.com/vanlid/signed-vault", vaultID: Self.vaultID, token: nil)
        XCTAssertEqual(l, "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Fvanlid%2Fsigned-vault&vault=\(Self.vaultID)")
        XCTAssertEqual(try OnboardingLink.parse(l).vaultID, Self.vaultID)
        XCTAssertEqual(try RepoLink.build(repo: "https://github.com/vanlid/v", vaultID: nil, token: nil),
                       try RepoLink.build(repo: "https://github.com/vanlid/v", token: nil))
    }

    func testErrorClassificationHelpers() {
        XCTAssertTrue(VaultErrorText.isSignedVault("signed vault: secrets/default/X.enc.json: not signed"))
        XCTAssertFalse(VaultErrorText.isSignedVault("environment is locked: unlock it first"))
        XCTAssertTrue(VaultErrorText.isNotTrusted("signed vault: confirm the vault ID first"))
        XCTAssertTrue(VaultErrorText.isNotTrusted("signed vault: the vault ID is not trusted yet"))
        XCTAssertFalse(VaultErrorText.isNotTrusted("signed vault: secrets/default/X.enc.json: not signed"))
    }

    /// The fake's seams record what the model asked for.
    func testFakeSeams() async throws {
        let fake = FakeVaultClient()
        fake.signedRepos["r"] = VaultStatus(signed: true, vaultID: Self.vaultID, short: "QVNA-2J46-7LHW-RKMF-OLQC",
                                            pinned: false, switched: false, members: [])
        let st = try await fake.vaultStatus("r")
        XCTAssertFalse(st.pinned)
        try await fake.trustVault("r", vaultID: Self.vaultID, machineID: "me")
        let pinned = try await fake.vaultStatus("r")
        XCTAssertTrue(pinned.pinned)
        XCTAssertEqual(fake.trustCalls.map(\.machineID), ["me"])
        do {
            try await fake.trustVault("r", vaultID: "pqv1-other", machineID: "")
            XCTFail("wrong ID trusted")
        } catch {}
        let unsigned = try await fake.vaultStatus("vanlid_nvolt-test-vault")
        XCTAssertFalse(unsigned.signed)
    }
}

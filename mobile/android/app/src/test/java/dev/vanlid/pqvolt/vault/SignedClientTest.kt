package dev.vanlid.pqvolt.vault

import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.ui.FakeNaming
import dev.vanlid.pqvolt.ui.FakeVaultClient
import dev.vanlid.pqvolt.ui.SIGNED_LINK
import dev.vanlid.pqvolt.ui.SIGNED_PLAIN_LINK
import dev.vanlid.pqvolt.ui.SIGNED_SHORT
import dev.vanlid.pqvolt.ui.SIGNED_URL
import dev.vanlid.pqvolt.ui.SIGNED_VAULT_ID
import dev.vanlid.pqvolt.ui.shortId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * S5 Task 2 (plain JVM, real Go where it matters): the parsed types for signed vaults read pkg/mobile's JSON
 * (shapes copied from the Go output of S4), the QR link's vault ID, the link builder and the error helpers.
 */
class SignedClientTest {
    @Test
    fun vaultStatusParses() {
        val s = VaultStatus.parse(
            """{"signed":true,"vault_id":"$SIGNED_VAULT_ID","short":"$SIGNED_SHORT","pinned":true,"switched":false,""" +
                """"members":[{"id":"laptop","status":"member","signing_fp":"SHA256:2yHdmi34KKhS4l5a8YSsC80Jc6MimGMinS+jxdgamLw="},""" +
                """{"id":"wvanl-pixel-abcdef12","status":"not-member","signing_fp":""}]}""",
        )
        assertTrue(s.signed)
        assertTrue(s.pinned)
        assertFalse(s.switched)
        assertEquals(SIGNED_VAULT_ID, s.vaultId)
        assertEquals(SIGNED_SHORT, s.short)
        assertEquals(listOf("laptop", "wvanl-pixel-abcdef12"), s.members.map { it.id })
        assertEquals("signing 2yHdmi34KKhS", s.members[0].line)
        assertEquals("not a member yet", s.members[1].line)
        assertEquals(VaultStatus.UNSIGNED, VaultStatus.parse("""{"signed":false,"vault_id":"","short":"","pinned":false,"switched":false,"members":[]}"""))
    }

    @Test
    fun memberLines() {
        fun line(st: String, fp: String) = VaultStatus.Member("x", st, fp).line
        assertEquals("signing abcdefghijkl", line("member", "SHA256:abcdefghijklmnop"))
        assertEquals("pending", line("pending", "SHA256:abcdefghijklmnop"))
        assertEquals("removed", line("removed", ""))
        assertEquals("unverified", line("unverified", ""))
        assertEquals("2yHdmi34KKhS", SigningText.short("SHA256:2yHdmi34KKhS4l5a8YSs"))
        assertEquals("", SigningText.short(""))
    }

    @Test
    fun keyStatusParses() {
        val ks = KeyStatus.parseList(
            """[{"name":"API_KEY","verified":true,"problem":""},""" +
                """{"name":"FORGED","verified":false,"problem":"signed vault: secrets/default/FORGED.enc.json: not signed"}]""",
        )
        assertEquals(listOf("API_KEY", "FORGED"), ks.map { it.name })
        assertTrue(ks[0].verified)
        assertFalse(ks[1].verified)
        assertEquals("signed vault: secrets/default/FORGED.enc.json: not signed", ks[1].problem)
    }

    @Test
    fun grantInfoParses() {
        val g = GrantInfo.parse(
            """{"id":"wvanl-pixel-abcdef12","hostname":"Pixel","status":"not-member","needs_vouch":true,"readmit":false,""" +
                """"signing_fp":"SHA256:xXW4M3P072s5nv0ehX/P/66hBy7C6rlo4xktGxP/9+8=",""" +
                """"public_key_fp":"SHA256:nlE8yIs81EzuFV6AYlbO6WwOmF2xRq6OnkrnhwlqAT4=",""" +
                """"pq_fp":"SHA256:Y2UfDa8wb6/PHGBXhB9AEQ9QzeFci0qL0pTwFl026U0="}""",
        )
        assertEquals(
            GrantInfo(
                "wvanl-pixel-abcdef12", "Pixel", "not-member", true, false, "SHA256:xXW4M3P072s5nv0ehX/P/66hBy7C6rlo4xktGxP/9+8=",
                "SHA256:nlE8yIs81EzuFV6AYlbO6WwOmF2xRq6OnkrnhwlqAT4=", "SHA256:Y2UfDa8wb6/PHGBXhB9AEQ9QzeFci0qL0pTwFl026U0=",
            ),
            g,
        )
    }

    @Test
    fun listingsGainStatus() {
        val ms = AppState.parseMachines(
            """[{"id":"laptop","hostname":"laptop","key_type":"rsa","has_pq":true,"code":"S52B","status":"member"},""" +
                """{"id":"bad","hostname":"x","key_type":"p256","has_pq":true,"status":"unverified","problem":"signed vault: machines/bad.json: not signed"},""" +
                """{"id":"old","hostname":"old","key_type":"rsa","has_pq":false}]""",
        )
        assertEquals(listOf("member", "unverified", ""), ms.map { it.status })
        assertEquals("signed vault: machines/bad.json: not signed", ms[1].problem)
        val acc = AppState.parseAccess(
            """[{"id":"p","hostname":"Pixel","key_type":"p256","has_pq":true,"has_access":false,"wrap_scheme":"",""" +
                """"classical_alg":"p256-ecdh","can_grant":true,"can_rewrap":false,"reason":"","member_status":"not-member"},""" +
                """{"id":"u","hostname":"u","key_type":"rsa","has_pq":true,"has_access":false,"can_grant":true,"reason":""}]""",
        )
        assertEquals("not-member", acc[0].memberStatus)
        assertEquals("unsigned vaults: absent", "", acc[1].memberStatus)
        val own = OwnMachine.parse(
            """{"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"C",""" +
                """"signing_fp":"SHA256:aaaaaaaaaaaaaaaa","vault_signing_fp":"SHA256:bbbbbbbbbbbbbbbb",""" +
                """"signing":"mismatch","warning":"The vault publishes another signing key for this device"}""",
        )
        assertEquals("SHA256:aaaaaaaaaaaaaaaa", own.signingFp)
        assertFalse(own.signingOk)
        assertEquals("The vault publishes another signing key for this device", own.signingWarning)
        val plain = OwnMachine.parse("""{"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"C"}""")
        assertEquals("", plain.signingFp)
        assertFalse(plain.signedVault)
        assertNull("unsigned: nothing to compare", plain.signingWarning)
        val ok = OwnMachine.parse("""{"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"C","signing":"ok"}""")
        assertTrue(ok.signingOk)
        assertNull(ok.signingWarning)
    }

    /**
     * Review 25.4 D-M3: a device without its own signing key while the vault publishes one (the case signingMatches
     * let through) is "do not vouch", as is every state but "ok"; a missing warning still warns.
     */
    @Test
    fun ownMachineEveryStateButOkWarns() {
        val none = OwnMachine.parse(
            """{"id":"p","code":"C","link":"l","in_vault":true,"vault_code":"D","vault_signing_fp":"SHA256:planted",""" +
                """"signing":"none","warning":"The vault publishes a signing key for this device, but this device holds none"}""",
        )
        assertEquals("", none.signingFp)
        assertFalse(none.signingOk)
        assertEquals("The vault publishes a signing key for this device, but this device holds none", none.signingWarning)
        for (state in listOf("mismatch", "not-in-vault", "none", "unreadable", "something-new")) {
            val o = OwnMachine("p", "C", "l", true, "C", signing = state)
            assertFalse(state, o.signingOk)
            assertTrue(state, o.signingWarning != null)
        }
    }

    /** Review 25.4: GrantInfo carries the record's code (v2 in signed vaults); older cores: none. */
    @Test
    fun grantInfoCode() {
        val g = GrantInfo.parse(
            """{"id":"pc","hostname":"pc","status":"not-member","needs_vouch":true,"readmit":false,"signing_fp":"SHA256:s",""" +
                """"public_key_fp":"SHA256:c","pq_fp":"SHA256:q","code":"HXHP-H8SP-9P1S-2RX5-1VPR"}""",
        )
        assertEquals("HXHP-H8SP-9P1S-2RX5-1VPR", g.code)
        assertEquals("", GrantInfo.parse("""{"id":"pc"}""").code)
    }

    /** Review 25.4 D-N1: a key status without "verified" is not verified (fail closed). */
    @Test
    fun keyStatusWithoutVerifiedIsUnverified() {
        val ks = KeyStatus.parseList("""[{"name":"A","verified":true},{"name":"B"}]""")
        assertTrue(ks[0].verified)
        assertFalse(ks[1].verified)
    }

    /** Real Go: the vault ID of a QR link, and the fake gives Go's answers for the signed links the flow tests scan. */
    @Test
    fun onboardingLinkVaultId() {
        val with = GoNaming.parseLink(SIGNED_LINK)
        assertEquals(SIGNED_URL, with.repo)
        assertEquals(SIGNED_VAULT_ID, with.vaultId)
        assertNull(with.token)
        assertNull(GoNaming.parseLink(SIGNED_PLAIN_LINK).vaultId)
        for (uri in listOf(SIGNED_LINK, SIGNED_PLAIN_LINK)) {
            val go = GoNaming.parseLink(uri)
            val f = FakeNaming().parseLink(uri)
            assertEquals(go.repo, f.repo)
            assertEquals(go.vaultId, f.vaultId)
            assertEquals(go.token, f.token)
        }
        assertTrue(runCatching { GoNaming.parseLink("$SIGNED_PLAIN_LINK&vault=sha256%3Aabc") }.isFailure)
        val tok = GoNaming.parseLink("$SIGNED_LINK&token=ghp_secret123")
        assertFalse(tok.toString().contains("ghp_secret123"))
        assertEquals(SIGNED_SHORT, shortId(SIGNED_VAULT_ID))
    }

    @Test
    fun repoLinkWithVaultId() {
        val l = GoNaming.repoLink(SIGNED_URL, null, SIGNED_VAULT_ID)
        assertEquals(SIGNED_LINK, l)
        assertEquals(l, FakeNaming().repoLink(SIGNED_URL, null, SIGNED_VAULT_ID))
        assertEquals(SIGNED_VAULT_ID, GoNaming.parseLink(l).vaultId)
        assertEquals(GoNaming.repoLink(SIGNED_URL, "github_pat_x"), GoNaming.repoLink(SIGNED_URL, "github_pat_x", null))
    }

    @Test
    fun errorHelpers() {
        assertTrue(VaultClient.isSignedVault("signed vault: secrets/default/X.enc.json: not signed"))
        assertFalse(VaultClient.isSignedVault("environment is locked: unlock it first"))
        assertTrue(VaultClient.isNotTrusted("signed vault: confirm the vault ID first"))
        assertTrue(VaultClient.isNotTrusted("signed vault: not trusted yet: confirm vault ID QVNA-2J46-7LHW-RKMF-OLQC"))
        assertFalse(VaultClient.isNotTrusted("signed vault: secrets/default/X.enc.json: not signed"))
        assertTrue(VaultClient.isRepoBroken("sync: symbolic link in the repository: machines/x.json is a symbolic link"))
        assertTrue(VaultClient.isRepoBroken("vault layout changed: r was added as an org vault"))
        assertFalse(VaultClient.isRepoBroken("signed vault: secrets/default/X.enc.json: not signed"))
    }

    @Test
    fun fakeSeams() {
        val f = FakeVaultClient()
        val id = f.addRepo(SIGNED_URL, null)
        assertFalse(VaultStatus.parse(f.vaultStatus(id)).pinned)
        assertTrue(runCatching { f.listKeys(id, "web", "prod") }.exceptionOrNull()!!.message!!.contains("confirm the vault ID first"))
        f.trustVault(id, SIGNED_VAULT_ID, "me")
        assertTrue(VaultStatus.parse(f.vaultStatus(id)).pinned)
        assertTrue(runCatching { f.trustVault(id, "pqv1-other", "") }.isFailure)
        assertFalse(VaultStatus.parse(f.vaultStatus("acme_vault")).signed)
        assertTrue(runCatching { f.addRepo(SIGNED_URL, "pqv1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") }.isFailure)
    }
}

package dev.vanlid.pqvolt.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.UiMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** S5 Tasks 5-7 (signed vaults, 25.4) on the fake client: the trust dialog, unverified markers, vouch. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class SignedFlowsTest {
    @get:Rule
    val rule = createComposeRule()

    private fun show(h: Harness): Harness {
        rule.setContent { NvoltRoot(h.state) }
        return h
    }

    private fun click(text: String) = rule.onNodeWithText(text).performClick()
    private fun seen(text: String, substring: Boolean = false) =
        rule.onNodeWithText(text, substring = substring).assertIsDisplayed()
    private fun absent(text: String, substring: Boolean = false) =
        rule.onNodeWithText(text, substring = substring).assertDoesNotExist()

    /** The fake signed vault, added (pinned or not), this phone joined as [MACHINE] with app/default ("web"/"prod" in the fake lists). */
    private fun signed(pinned: Boolean): Harness {
        val c = FakeVaultClient()
        c.repos = "[]" // the signed repo alone: it is the first row on the small Robolectric screen
        c.addRepo(SIGNED_URL, if (pinned) SIGNED_VAULT_ID else null)
        c.calls.clear()
        c.repoMachines[SIGNED_REPO] =
            """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true,"status":"member"},""" +
            """{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true,"status":"member"}]"""
        val h = Harness(client = c)
        h.ids.ids[SIGNED_REPO] = MACHINE
        h.blobs.blobs[SIGNED_REPO] = byteArrayOf(9, 9)
        return h
    }

    // --- Task 5: QR with vault ID, trust dialog -----------------------------------------------

    @Test
    fun qrWithVaultIdPinsWithoutDialog() {
        val h = Harness()
        h.state.onScanned(SIGNED_LINK)
        assertEquals(SIGNED_VAULT_ID, h.state.pendingLink?.vaultId)
        h.state.confirmLink()
        assertNull("the QR's vault ID needs no dialog", h.state.pendingTrust)
        assertEquals("Signed vault $SIGNED_SHORT added.", h.state.message?.text)
        assertEquals(UiMessage.Kind.INFO, h.state.message?.kind)
        assertTrue(h.client.signedRepos[SIGNED_REPO]!!.pinned)
        assertTrue("Go pinned it in AddRepoWithVault, not TrustVault", h.client.trustCalls.isEmpty())
        assertTrue("addRepo:$SIGNED_URL:vault=$SIGNED_VAULT_ID" in h.client.calls)
    }

    @Test
    fun qrWithoutVaultIdOnSignedRepoAsks() {
        val h = Harness()
        h.state.onScanned(SIGNED_PLAIN_LINK)
        assertNull(h.state.pendingLink?.vaultId)
        h.state.confirmLink()
        assertNotNull("a QR without a vault ID on a signed repo always asks", h.state.pendingTrust)
    }

    @Test
    fun manualAddOfSignedRepoAsks() {
        val h = show(Harness())
        h.state.addRepo(SIGNED_URL)
        val t = h.state.pendingTrust!!
        assertEquals(SIGNED_REPO, t.repoId)
        assertFalse(t.readOnly)
        assertEquals(SIGNED_STATUS.members.map { it.id }, t.status.members.map { it.id })
        assertFalse("nothing pinned before Trust", h.client.signedRepos[SIGNED_REPO]!!.pinned)
        seen("Signed vault")
        seen(SIGNED_SHORT)
        seen(SIGNED_VAULT_ID)
        // The dialog scrolls on the small Robolectric screen: the rows exist.
        rule.onNodeWithText("signing ${LAPTOP_SIGNING_FP.removePrefix("SHA256:").take(12)}").assertExists()
        rule.onNodeWithText("pending").assertExists()
        rule.onNodeWithText(TrustText.HELP).assertExists()
        rule.onNodeWithTag(TRUST_VAULT_TAG).assertIsDisplayed()
        rule.onNodeWithTag(CANCEL_TRUST_TAG).assertIsDisplayed()
    }

    @Test
    fun unsignedAddAsksNothing() {
        val h = Harness()
        h.state.addRepo("https://github.com/acme/new-vault")
        assertNull(h.state.pendingTrust)
    }

    @Test
    fun trustPassesVaultIdAndMachineId() {
        val h = show(Harness())
        h.ids.ids[SIGNED_REPO] = MACHINE
        h.state.addRepo(SIGNED_URL)
        rule.onNodeWithTag(TRUST_VAULT_TAG).performClick()
        assertNull(h.state.pendingTrust)
        assertEquals(listOf(Triple(SIGNED_REPO, SIGNED_VAULT_ID, MACHINE)), h.client.trustCalls)
        assertTrue(h.client.signedRepos[SIGNED_REPO]!!.pinned)
        assertEquals("Trusted signed vault $SIGNED_SHORT.", h.state.message?.text)
    }

    @Test
    fun cancelTrustChangesNothing() {
        val h = show(Harness())
        h.state.addRepo(SIGNED_URL)
        rule.onNodeWithTag(CANCEL_TRUST_TAG).performClick()
        assertNull(h.state.pendingTrust)
        assertTrue(h.client.trustCalls.isEmpty())
        assertFalse(h.client.signedRepos[SIGNED_REPO]!!.pinned)
    }

    @Test
    fun notTrustedClassification() {
        val m = AppState.classify(Exception("signed vault: confirm the vault ID first"), "r", "m")
        assertEquals(UiMessage.Kind.NOT_TRUSTED, m.kind)
        assertEquals("signed vault: confirm the vault ID first", m.text)
        assertEquals(UiMessage.Kind.NOT_TRUSTED, AppState.classify(Exception("signed vault: not trusted yet: confirm vault ID X"), "r", "m").kind)
        // Even inside a sync-conflict-looking text: never Discard local changes.
        assertEquals(UiMessage.Kind.NOT_TRUSTED, AppState.classify(Exception("sync conflict: signed vault: confirm the vault ID first"), "r", "m").kind)
        assertEquals(UiMessage.Kind.CONFLICT, AppState.classify(Exception("sync conflict: x"), "r", "m").kind)
    }

    @Test
    fun syncOfUnpinnedRepoOffersReviewNeverDiscard() {
        val h = show(signed(pinned = false))
        click(SIGNED_REPO)
        assertEquals(UiMessage.Kind.NOT_TRUSTED, h.state.message?.kind)
        absent("Discard local changes")
        assertNull("nothing opens or pins by itself", h.state.pendingTrust)
        rule.onNodeWithTag(REVIEW_VAULT_ID_TAG).performClick()
        assertFalse(h.state.pendingTrust!!.readOnly)
        rule.onNodeWithTag(TRUST_VAULT_TAG).performClick()
        assertTrue(h.client.signedRepos[SIGNED_REPO]!!.pinned)
    }

    @Test
    fun switchedTitle() {
        val h = signed(pinned = false)
        h.client.signedRepos[SIGNED_REPO] = h.client.signedRepos[SIGNED_REPO]!!.copy(switched = true)
        h.state.reviewVaultId(SIGNED_REPO)
        assertEquals("This vault switched to signed changes", TrustText.title(h.state.pendingTrust!!.status))
        assertEquals("Signed vault", TrustText.title(SIGNED_STATUS))
    }

    @Test
    fun vaultLineAndReadOnlyDialog() {
        val h = show(signed(pinned = true))
        click(SIGNED_REPO)
        seen("Signed vault $SIGNED_SHORT", substring = true)
        rule.onNodeWithTag(VAULT_LINE_TAG).performClick()
        assertTrue("trusted: the dialog is vault info", h.state.pendingTrust!!.readOnly)
        rule.onNodeWithTag(CLOSE_TRUST_TAG).assertIsDisplayed()
        rule.onNodeWithTag(TRUST_VAULT_TAG).assertDoesNotExist()
        h.state.trustVault()
        assertTrue("read-only never pins", h.client.trustCalls.isEmpty())
        rule.onNodeWithTag(CLOSE_TRUST_TAG).performClick()
        assertNull(h.state.pendingTrust)
    }

    @Test
    fun unsignedRepoLine() {
        val h = show(Harness())
        click("acme_vault")
        seen("Unsigned vault", substring = true)
        assertTrue(h.state.vaultStatus?.signed == false)
    }

    @Test
    fun forgetTrustAsksFirst() {
        val h = show(signed(pinned = true))
        click(SIGNED_REPO)
        rule.onNodeWithTag(VAULT_LINE_TAG).performClick()
        rule.onNodeWithTag(FORGET_TRUST_TAG).performScrollTo().performClick()
        seen(TrustText.FORGET)
        assertTrue("forgetTrust" !in h.client.calls)
        click("Forget trust")
        assertTrue("forgetTrust" in h.client.calls)
        assertFalse(h.client.signedRepos[SIGNED_REPO]!!.pinned)
    }

    @Test
    fun showQrCarriesPinnedVaultId() {
        val h = show(signed(pinned = true))
        h.state.open(Screen.Repo(SIGNED_REPO))
        h.state.open(Screen.RepoQr(SIGNED_REPO))
        assertEquals(SIGNED_LINK, h.state.qrLink)
        val u = signed(pinned = false)
        u.state.open(Screen.RepoQr(SIGNED_REPO))
        assertNull("not trusted yet: no QR", u.state.qrLink)
        val plain = Harness()
        plain.state.open(Screen.RepoQr("acme_vault"))
        assertFalse(plain.state.qrLink!!.contains("vault="))
    }

    // --- Task 6: unverified markers --------------------------------------------------------

    private val forged = "signed vault: secrets/prod/DB_URL.enc.json: signature does not verify"

    @Test
    fun unverifiedKeyIsMarkedAndNeverOpened() {
        val h = signed(pinned = true)
        h.client.unverifiedKeys["$SIGNED_REPO/web/prod/DB_URL"] = forged
        show(h)
        click(SIGNED_REPO); click("web"); click("prod")
        seen("API_KEY")
        seen("DB_URL")
        rule.onNodeWithTag(UNVERIFIED_BADGE_TAG).assertIsDisplayed()
        seen(forged)
        assertTrue("listKeysStatus" in h.client.calls)
        click("DB_URL")
        assertTrue("an unverified row does not open", h.state.screen is Screen.Keys)
        // The others reveal normally.
        click("API_KEY")
        click("Reveal")
        seen("s3cret-value")
    }

    @Test
    fun unverifiedRevealRefusedBeforeUnlock() {
        val h = signed(pinned = true)
        h.client.unverifiedKeys["$SIGNED_REPO/web/prod/DB_URL"] = forged
        h.state.open(Screen.Repo(SIGNED_REPO))
        h.state.open(Screen.Envs(SIGNED_REPO, "web"))
        h.state.open(Screen.Keys(SIGNED_REPO, "web", "prod"))
        val secret = Screen.Secret(SIGNED_REPO, "web", "prod", "DB_URL")
        h.state.open(secret)
        h.state.reveal(secret)
        assertNull(h.state.revealed)
        assertEquals(UiMessage.Kind.UNVERIFIED, h.state.message?.kind)
        assertEquals(forged, h.state.message?.text)
        assertTrue("refused before any unlock (no fingerprint)", "unlock" !in h.client.calls)
    }

    @Test
    fun unverifiedClassificationShowsGoText() {
        val m = AppState.classify(Exception("signed vault: secrets/prod/X.enc.json: not signed"), "r", "m")
        assertEquals(UiMessage.Kind.UNVERIFIED, m.kind)
        assertEquals("signed vault: secrets/prod/X.enc.json: not signed", m.text)
    }

    @Test
    fun unsignedVaultHasNoBadges() {
        val h = show(Harness().also {
            it.ids.ids["acme_vault"] = MACHINE
            it.blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
            it.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        })
        click("acme_vault"); click("web"); click("prod")
        seen("DB_URL")
        rule.onNodeWithTag(UNVERIFIED_BADGE_TAG).assertDoesNotExist()
        assertTrue("listKeysStatus" !in h.client.calls)
    }

    // --- Task 7: grant vouches only after confirmation; vouch pending machines ------------------------

    private val grantScreen = Screen.Grant(SIGNED_REPO, "web", "prod")

    private fun signedGrant(): Harness {
        val h = signed(pinned = true)
        h.client.access =
            """[{"id":"pc","hostname":"pc","key_type":"rsa","has_pq":true,"has_access":false,"wrap_scheme":"",""" +
            """"classical_alg":"rsa-oaep-sha256","can_grant":true,"can_rewrap":false,"reason":"","code":"$OTHER_CODE","member_status":"not-member"},""" +
            """{"id":"tablet","hostname":"tab","key_type":"p256","has_pq":true,"has_access":false,"wrap_scheme":"",""" +
            """"classical_alg":"p256-ecdh","can_grant":true,"can_rewrap":false,"reason":"","code":"$PHONE_CODE","member_status":"pending"},""" +
            """{"id":"old-phone","hostname":"old","key_type":"p256","has_pq":true,"has_access":false,"wrap_scheme":"",""" +
            """"classical_alg":"p256-ecdh","can_grant":false,"can_rewrap":false,"reason":"signed vault: machine old-phone was removed","code":"","member_status":"removed"},""" +
            """{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true,"has_access":true,"wrap_scheme":"v3",""" +
            """"classical_alg":"rsa-oaep-sha256","can_grant":false,"can_rewrap":false,"reason":"has access","code":"$LAPTOP_CODE","member_status":"member"}]"""
        h.state.open(grantScreen)
        return h
    }

    @Test
    fun nonMemberShowsVouchDialogFirst() {
        val h = show(signedGrant())
        h.state.startApprove("pc")
        click("Codes match, grant")
        val v = h.state.pendingVouch!!
        assertEquals(dev.vanlid.pqvolt.VouchRequest.Kind.GRANT, v.kind)
        seen("Vouch for pc?")
        seen(dev.vanlid.pqvolt.VouchText.GRANT_BODY)
        rule.onNodeWithText("Signing key").assertExists()
        rule.onNodeWithText("Device key").assertExists()
        rule.onNodeWithText("PQ key").assertExists()
        rule.onNodeWithText(CLASSICAL_FP).assertExists()
        rule.onNodeWithText(PQ_FP).assertExists()
        assertTrue("nothing granted before the confirmation", h.client.recordedAllowVouch.isEmpty())
        assertTrue("no fingerprint before the confirmation", "unlock" !in h.client.calls)
    }

    @Test
    fun cancelVouchCallsNothing() {
        val h = show(signedGrant())
        h.state.startApprove("pc")
        click("Codes match, grant")
        click("Cancel")
        assertNull(h.state.pendingVouch)
        assertTrue(h.client.recordedAllowVouch.isEmpty())
        assertTrue(h.client.calls.none { it.startsWith("grant:") || it.startsWith("grantSigned") || it == "unlock" })
    }

    @Test
    fun vouchAndGrantPassesAllowVouchOnce() {
        val h = show(signedGrant())
        h.state.startApprove("pc")
        click("Codes match, grant")
        rule.onNodeWithTag(VOUCH_GRANT_TAG).performClick()
        assertEquals(listOf(true), h.client.recordedAllowVouch)
        assertTrue("grantSigned:pc:vouch=true" in h.client.calls)
    }

    @Test
    fun pendingMemberGrantNeverVouches() {
        val h = signedGrant()
        h.state.startApprove("tablet")
        h.state.confirmApprove(grantScreen)
        assertNull("no dialog for a pending member", h.state.pendingVouch)
        assertEquals(listOf(false), h.client.recordedAllowVouch)
    }

    @Test
    fun removedMachineCannotBeGranted() {
        val h = show(signedGrant())
        h.state.startApprove("old-phone")
        assertNull(h.state.approval)
        val hint = dev.vanlid.pqvolt.VouchText.removedHint("old-phone")
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(hint, substring = true))
        rule.onNodeWithText(hint, substring = true).assertExists()
    }

    @Test
    fun vouchPendingMachine() {
        val h = show(signedGrant())
        h.state.startVouch(grantScreen, "tablet")
        assertEquals(dev.vanlid.pqvolt.VouchRequest.Kind.VOUCH, h.state.pendingVouch?.kind)
        seen("Vouch for tablet?")
        rule.onNodeWithText(PENDING_SIGNING_FP).assertExists()
        assertTrue(h.client.calls.none { it.startsWith("vouch:") })
        rule.onNodeWithTag(VOUCH_CONFIRM_TAG).performClick()
        assertTrue("vouch:tablet" in h.client.calls)
        assertEquals("Vouched for tablet locally. Push to publish it.", h.state.message?.text)
        assertEquals(SIGNED_REPO, h.state.message?.pushRepo)
        assertTrue("a vouch is not a grant", h.client.recordedAllowVouch.isEmpty())
    }

    /** Spec 7: once the environment is unlocked, grant and vouch need no second fingerprint. */
    @Test
    fun noExtraPromptWhenUnlocked() {
        val h = signedGrant()
        h.state.startVouch(grantScreen, "tablet")
        h.state.confirmVouch()
        h.state.startApprove("pc")
        h.state.confirmApprove(grantScreen)
        h.state.confirmVouch()
        assertTrue("vouch:tablet" in h.client.calls)
        assertEquals(listOf(true), h.client.recordedAllowVouch)
        assertEquals("one unlock for both", 1, h.client.calls.count { it == "unlock" })
    }

    @Test
    fun unsignedGrantUnchanged() {
        val h = Harness()
        h.ids.ids["acme_vault"] = MACHINE
        h.blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
        val g = Screen.Grant("acme_vault", "web", "prod")
        h.state.open(g)
        h.state.startApprove("laptop")
        h.state.confirmApprove(g)
        assertNull(h.state.pendingVouch)
        assertTrue("unsigned vaults call Grant, never GrantSigned", h.client.recordedAllowVouch.isEmpty())
        assertTrue("grant:laptop" in h.client.calls)
    }
}

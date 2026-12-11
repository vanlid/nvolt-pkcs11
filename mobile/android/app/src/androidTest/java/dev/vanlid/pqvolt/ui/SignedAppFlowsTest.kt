package dev.vanlid.pqvolt.ui

import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.MainActivity
import dev.vanlid.pqvolt.Screen
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * S5 (signed vaults, 25.4) on the emulator: the real MainActivity, the shared fake client and the REAL Go naming
 * (GoNaming parses the QR's vault ID). The QR's vault ID pins without a dialog, a manual add asks, unverified keys
 * are marked, a grant of a non-member asks before it vouches, a pending machine can be vouched for.
 */
@RunWith(AndroidJUnit4::class)
class SignedAppFlowsTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val client = FakeVaultClient()
    private val blobs = MemBlobStore()
    private val ids = MemMachineIdStore()
    private var scenario: ActivityScenario<MainActivity>? = null
    private lateinit var state: AppState

    @After
    fun tearDown() {
        scenario?.close()
        AppUnderTest.reset()
    }

    private fun launch() {
        state = AppState(clientFactory = { client }, device = FakeDevice(), blobs = blobs, tokens = MemTokenStore(), ids = ids, hostTokens = MemHostTokenStore())
        scenario = AppUnderTest.launch(state)
    }

    /** The fake signed vault added and pinned, this phone a member with access to web/prod. */
    private fun signedJoined() {
        client.repos = "[]"
        client.addRepo(SIGNED_URL, SIGNED_VAULT_ID)
        client.calls.clear()
        ids.ids[SIGNED_REPO] = MACHINE
        blobs.blobs[SIGNED_REPO] = byteArrayOf(9, 9)
        client.repoMachines[SIGNED_REPO] =
            """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true,"status":"member"},""" +
            """{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true,"status":"member"}]"""
    }

    @Test
    fun scanQrWithVaultIdAddsWithoutDialog() {
        launch()
        rule.waitText("acme_vault")
        rule.runOnIdle { state.onScanned(SIGNED_LINK) }
        rule.waitText(SIGNED_URL)
        rule.clickText("Add")
        rule.waitText("Signed vault $SIGNED_SHORT added.")
        rule.waitGone("Trust this vault")
        assertTrue(client.signedRepos[SIGNED_REPO]!!.pinned)
    }

    @Test
    fun manualAddShowsTrustDialog() {
        launch()
        rule.waitText("acme_vault")
        rule.runOnIdle { state.addRepo(SIGNED_URL) }
        rule.waitText(SIGNED_SHORT)
        rule.waitText(SIGNED_VAULT_ID)
        rule.clickText("Trust this vault")
        rule.waitText("Trusted signed vault $SIGNED_SHORT.")
        assertTrue(client.signedRepos[SIGNED_REPO]!!.pinned)
    }

    @Test
    fun unverifiedKeyIsMarked() {
        signedJoined()
        client.unverifiedKeys["$SIGNED_REPO/web/prod/DB_URL"] = "signed vault: secrets/prod/DB_URL.enc.json: not signed"
        launch()
        rule.clickText(SIGNED_REPO)
        rule.waitText("Signed vault $SIGNED_SHORT", substring = true)
        rule.clickText("web")
        rule.clickText("prod")
        rule.waitText("Unverified")
        rule.waitText("signed vault: secrets/prod/DB_URL.enc.json: not signed")
        rule.clickText("DB_URL")
        rule.waitText("Unverified") // still the key list
        rule.clickText("API_KEY")
        rule.clickText("Reveal")
        rule.waitText("s3cret-value")
    }

    @Test
    fun grantNonMemberAsksBeforeVouching() {
        signedJoined()
        client.access =
            """[{"id":"pc","hostname":"pc","key_type":"rsa","has_pq":true,"has_access":false,"wrap_scheme":"",""" +
            """"classical_alg":"rsa-oaep-sha256","can_grant":true,"can_rewrap":false,"reason":"","code":"$OTHER_CODE","member_status":"not-member"},""" +
            """{"id":"tablet","hostname":"tab","key_type":"p256","has_pq":true,"has_access":false,"wrap_scheme":"",""" +
            """"classical_alg":"p256-ecdh","can_grant":true,"can_rewrap":false,"reason":"","code":"$PHONE_CODE","member_status":"pending"}]"""
        launch()
        rule.runOnIdle { state.open(Screen.Grant(SIGNED_REPO, "web", "prod")) }
        rule.clickText("pc")
        rule.clickText("Codes match, grant")
        rule.waitText("Vouch for pc?")
        // Review 25.4: the dialog shows the code (it covers the signing key), and Vouch and grant passes it.
        rule.onNodeWithTag(VOUCH_CODE_TAG).assertTextEquals(OTHER_CODE)
        assertTrue("nothing granted before the confirmation", client.recordedAllowVouch.isEmpty())
        rule.onNodeWithTag(VOUCH_GRANT_TAG).performClick()
        rule.waitText("Granted pc on prod locally, not pushed yet")
        assertEquals(listOf(true), client.recordedAllowVouch)
        assertEquals(listOf(OTHER_CODE), client.recordedCodes)

        rule.onNodeWithTag(VOUCH_TAG).performClick()
        rule.waitText("Vouch for tablet?")
        rule.onNodeWithTag(VOUCH_CODE_TAG).assertTextEquals(PHONE_CODE)
        rule.onNodeWithTag(VOUCH_CONFIRM_TAG).performClick()
        rule.waitText("Vouched for tablet locally. Push to publish it.")
        assertTrue("vouch:tablet" in client.calls)
        assertEquals(listOf(OTHER_CODE, PHONE_CODE), client.recordedCodes)
        assertEquals("one fingerprint for both", 1, client.calls.count { it == "unlock" })
    }
}

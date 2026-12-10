package dev.vanlid.pqvolt.ui

import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.MainActivity
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * S0 on the emulator, parity with the iOS RewriteUITests: a sync refused
 * because the remote history was rewritten offers "Review rewrite", never
 * "Discard local changes"; the dialog lists the dropped commit and the
 * discard count; Cancel changes nothing, Accept follows the rewritten
 * history. The vault client is the shared fake (sharedTest/Fakes.kt);
 * RealCoreTest has the same flow on the real Go core.
 */
@RunWith(AndroidJUnit4::class)
class RewriteFlowsTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val client = FakeVaultClient()
    private var scenario: ActivityScenario<MainActivity>? = null

    private val rewrittenText = "history rewritten: the remote branch main no longer contains commit abc1234 " +
        "that this device already pulled (force push or reset); nothing was pulled. " +
        "If the rewrite was intended, tap Review rewrite."

    @Before
    fun rewritten() {
        client.syncError = rewrittenText
        client.rewriteDropped = listOf("abc1234 add machine acme-old-phone")
        client.rewriteLocalChanges = 2
        client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
    }

    @After
    fun tearDown() {
        scenario?.close()
        AppUnderTest.reset()
    }

    /** Launches joined to acme_vault and opens it (which syncs): the refused sync's banner. */
    private fun openRewritten() {
        val ids = MemMachineIdStore().apply { ids["acme_vault"] = MACHINE }
        val blobs = MemBlobStore().apply { blobs["acme_vault"] = byteArrayOf(9, 9) }
        scenario = AppUnderTest.launch(
            AppState(clientFactory = { client }, device = FakeDevice(), blobs = blobs, tokens = MemTokenStore(), ids = ids, hostTokens = MemHostTokenStore()),
        )
        rule.clickText("acme_vault")
        rule.waitText("history rewritten", substring = true)
    }

    private fun openReview() {
        rule.clickText("Review rewrite")
        rule.waitText("Accept rewritten history")
    }

    @Test
    fun rewrittenSyncOffersReviewNotDiscard() {
        openRewritten()
        rule.waitText("Review rewrite")
        rule.waitGone("Discard local changes")
        rule.waitGone("sync conflict", substring = true)
        assertTrue("no review before the tap", "rewriteStatus" !in client.calls)
    }

    @Test
    fun reviewListsDroppedCommitAndDiscardCount() {
        openRewritten()
        openReview()
        assertTrue("rewriteStatus" in client.calls)
        rule.waitText("Branch main")
        rule.waitText("Commits no longer on the remote")
        rule.waitText("abc1234 add machine acme-old-phone")
        rule.waitText("2 local changes not pushed will be discarded")
        rule.waitText("Cancel")
        assertTrue("confirm first", client.accepted.isEmpty())
    }

    @Test
    fun cancelClosesReviewWithoutChange() {
        openRewritten()
        openReview()
        rule.clickText("Cancel")
        rule.waitGone("Accept rewritten history")
        rule.waitGone("abc1234 add machine acme-old-phone")
        assertTrue("nothing accepted", client.accepted.isEmpty())
        assertTrue("acceptRewrite" !in client.calls)
        // The banner still offers the review, which opens again.
        rule.waitText("history rewritten", substring = true)
        openReview()
        rule.waitText("abc1234 add machine acme-old-phone")
    }

    @Test
    fun acceptFollowsRewrittenHistory() {
        openRewritten()
        openReview()
        rule.clickText("Accept rewritten history")
        rule.waitText("Now following the rewritten history of main")
        rule.waitGone("Accept rewritten history")
        rule.waitGone("Review rewrite")
        rule.waitGone("history rewritten", substring = true)
        assertEquals("AcceptRewrite with the status's remote head", listOf("acme_vault" to "2222222bbbb"), client.accepted)
    }
}

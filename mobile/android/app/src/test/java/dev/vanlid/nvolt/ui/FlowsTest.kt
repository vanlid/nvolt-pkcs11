package dev.vanlid.nvolt.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.nvolt.hw.HardwareUnavailable
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class FlowsTest {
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

    private fun joined(h: Harness = Harness()): Harness {
        h.blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
        h.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        return h
    }

    private fun openSecret(key: String = "API_KEY") {
        click("acme_vault"); click("web"); click("prod"); click(key)
    }

    // --- the four plan tests -------------------------------------------------

    @Test
    fun navigatesRepoToKeys() {
        val h = show(joined())
        click("acme_vault")
        seen("Joined as $MACHINE", substring = true)
        click("web")
        click("prod")
        seen("API_KEY")
        seen("DB_URL")
        absent("s3cret-value")
        assertTrue("names only, no reveal", "reveal" !in h.client.calls)
    }

    @Test
    fun revealRequiresUnlock() {
        val h = show(joined())
        openSecret()
        absent("s3cret-value")
        assertTrue("unlock" !in h.client.calls)
        click("Reveal")
        seen("s3cret-value")
        assertEquals(listOf("unlock", "reveal"), h.client.calls.filter { it == "unlock" || it == "reveal" })
        assertArrayEquals("the stored sealed blob is passed to Unlock", byteArrayOf(9, 9), h.client.unlockBlob)
    }

    @Test
    fun joinShowsMachineIdToGrant() {
        val h = show(Harness())
        click("acme_vault")
        seen("Not joined", substring = true)
        click("Join this phone")
        seen(MACHINE, substring = true)
        click("Join")
        assertArrayEquals("blob persisted", byteArrayOf(1, 2, 3), h.blobs.blobs["acme_vault"])
        seen("Ask another machine to grant $MACHINE", substring = true)
        seen("nvolt machine grant $MACHINE", substring = true)
        assertEquals(listOf("join:$MACHINE"), h.client.calls.filter { it.startsWith("join") })
    }

    @Test
    fun conflictShowsMessage() {
        val h = Harness()
        h.client.syncError = "sync conflict: web/secrets/prod/API_KEY.json changed locally and on the remote"
        show(joined(h))
        click("acme_vault")
        seen("sync conflict: web/secrets/prod/API_KEY.json", substring = true)
        click("Discard local changes")
        assertTrue("confirm first", "discardLocal" !in h.client.calls)
        click("Yes, discard")
        assertTrue("discardLocal" in h.client.calls)
        absent("sync conflict", substring = true)
    }

    // --- review focus 1: half-join ---------------------------------------------

    @Test
    fun halfJoinOffersRedoNeverSilently() {
        val h = Harness()
        h.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        show(h) // machine JSON pushed, sealed blob never saved
        click("acme_vault")
        seen("Join was interrupted", substring = true)
        assertTrue("no automatic join", h.client.calls.none { it.startsWith("join") })
        click("Redo join")
        assertEquals("same device machine ID", listOf("join:$MACHINE"), h.client.calls.filter { it.startsWith("join") })
        assertArrayEquals(byteArrayOf(1, 2, 3), h.blobs.blobs["acme_vault"])
        seen("Ask another machine to grant $MACHINE", substring = true)
    }

    @Test
    fun blobWithoutRemoteMachineOffersRejoin() {
        val h = Harness()
        h.blobs.blobs["acme_vault"] = byteArrayOf(9)
        show(h)
        click("acme_vault")
        seen("not registered in this repo", substring = true)
        assertTrue(h.client.calls.none { it.startsWith("join") })
        click("Re-join")
        assertEquals(listOf("join:$MACHINE"), h.client.calls.filter { it.startsWith("join") })
    }

    @Test
    fun joinBlobSaveFailureShowsNoGrantHint() {
        val h = Harness(blobs = MemBlobStore(failSave = true))
        show(h)
        click("acme_vault")
        click("Join this phone")
        click("Join")
        absent("Ask another machine to grant", substring = true)
        seen("disk full", substring = true)
    }

    // --- review focus 3: biometric cancel, lock on stop, auto-hide ------------

    @Test
    fun biometricCancelFailsRevealCleanly() {
        val h = joined()
        h.client.unlockError = "unlock: biometric: cancelled"
        show(h)
        openSecret()
        click("Reveal")
        seen("Fingerprint: cancelled", substring = true)
        absent("s3cret-value")
        assertTrue("reveal" !in h.client.calls)
        assertNull(h.state.revealed)
    }

    @Test
    fun stopLocksAndHidesValue() {
        val h = show(joined())
        openSecret()
        click("Reveal")
        seen("s3cret-value")
        rule.runOnIdle { h.state.onStop() }
        absent("s3cret-value")
        assertEquals(1, h.client.lockCount)
        click("Reveal")
        seen("s3cret-value")
        assertEquals("fingerprint again after background", 2, h.client.calls.count { it == "unlock" })
    }

    @Test
    fun revealedValueAutoHidesAfter30s() {
        show(joined())
        openSecret()
        seen("Reveal")
        rule.mainClock.autoAdvance = false
        click("Reveal")
        rule.mainClock.advanceTimeBy(29_000)
        seen("s3cret-value")
        rule.mainClock.advanceTimeBy(2_000)
        absent("s3cret-value")
    }

    // --- review focus 4: read-only token --------------------------------------

    @Test
    fun readOnlyTokenPushShowsContentsWrite() {
        val h = joined()
        h.client.pushError = "push: the GitHub token needs contents: write on this repo: authorization failed"
        show(h)
        click("acme_vault")
        click("Push")
        seen("contents: write", substring = true)
    }

    // --- hardware, settings, edit ---------------------------------------------

    @Test
    fun hardwareUnavailableShowsErrorScreen() {
        show(Harness(device = FakeDevice(HardwareUnavailable("StrongBox is not available on this device (device key)"))))
        seen("Hardware unavailable")
        seen("StrongBox is not available", substring = true)
        absent("acme_vault")
    }

    @Test
    fun tokenChangeRecreatesClient() {
        val h = show(Harness())
        click("Settings")
        rule.onNodeWithText("GitHub token").performTextInput("github_pat_new")
        click("Save token")
        assertEquals("github_pat_new", h.tokens.token)
        assertEquals(listOf("github_pat_x", "github_pat_new"), h.tokensSeen)
        assertEquals("old client locked", 1, h.client.lockCount)
    }

    @Test
    fun editUnlocksThenPutsLocally() {
        val h = show(joined())
        openSecret()
        rule.onNodeWithText("New value").performTextInput("v2")
        click("Save")
        assertEquals(listOf("unlock", "put"), h.client.calls.filter { it == "unlock" || it == "put" })
        assertEquals("v2", h.client.values["API_KEY"])
        assertTrue("push" !in h.client.calls)
    }

    @Test
    fun grantPicksMachine() {
        val h = joined()
        h.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true},""" +
            """{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false}]"""
        show(h)
        click("acme_vault"); click("web"); click("prod")
        click("Grant access")
        click("laptop")
        assertTrue("grant:laptop" in h.client.calls)
        seen("Granted laptop", substring = true)
    }
}

package dev.vanlid.pqvolt.ui

import android.content.ClipData
import android.content.ClipDescription
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.MainActivity
import dev.vanlid.pqvolt.vault.GoNaming
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The real MainActivity on an emulator (rc2 item 27 G), parity with the iOS
 * NvoltUITests: list, join, reveal/copy, clipboard expiry, lock on
 * background. The vault client is the shared fake (sharedTest/Fakes.kt);
 * naming is the REAL Go code (GoNaming over the gomobile library), the
 * device a fake (no StrongBox on an emulator). RealCoreTest covers the real
 * Go client.
 */
@RunWith(AndroidJUnit4::class)
class AppFlowsTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val client = FakeVaultClient()
    private val blobs = MemBlobStore()
    private val ids = MemMachineIdStore()
    private var scenario: ActivityScenario<MainActivity>? = null
    private var focusNote = ""

    @After
    fun tearDown() {
        scenario?.close()
        AppUnderTest.reset()
    }

    private fun joined() {
        ids.ids["acme_vault"] = MACHINE
        blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
        client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
    }

    private lateinit var state: AppState

    private fun launch() {
        state = AppState(clientFactory = { client }, device = FakeDevice(), blobs = blobs, tokens = MemTokenStore(), ids = ids, hostTokens = MemHostTokenStore())
        scenario = AppUnderTest.launch(state)
    }

    /**
     * For the clipboard tests: launch, then make sure MainActivity has window
     * focus BEFORE anything is revealed (Focus.ensure may send it to the
     * background and back, which drops a revealed value).
     */
    private fun launchFocused() {
        launch()
        focusNote = Focus.ensure(rule, scenario!!)
    }

    private fun openSecret() {
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("web")
        rule.clickText("prod")
        rule.clickText("API_KEY")
    }

    private fun reveal() {
        rule.clickText("Reveal")
        rule.waitText("s3cret-value")
    }

    @Test
    fun listShowsNamesOnly() {
        joined()
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("web")
        rule.clickText("prod")
        rule.waitText("API_KEY")
        rule.waitText("DB_URL")
        rule.waitGone("s3cret-value")
        assertTrue("names only, no reveal", "reveal" !in client.calls)
    }

    @Test
    fun joinShowsMachineIdToGrant() {
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Not joined", substring = true)
        rule.clickText("Join this phone")
        // Go SuggestMachineName + MachineID, through the gomobile library.
        val name = GoNaming.suggestName(client.machines, "Pixel 10")
        val id = GoNaming.machineId(name, GoNaming.fingerprint(FAKE_DER))
        rule.waitText("Machine ID: $id")
        rule.clickText("Join")
        rule.waitText("Ask another machine to grant $id", substring = true)
        rule.waitText("pqvolt machine grant $id", substring = true)
        assertArrayEquals("blob persisted", byteArrayOf(1, 2, 3), blobs.blobs["acme_vault"])
        assertEquals(id, ids.ids["acme_vault"])
    }

    @Test
    fun revealAndCopyFlagsTheClipSensitive() {
        joined()
        launchFocused()
        openSecret()
        rule.waitText("Reveal")
        assertTrue("no unlock before Reveal", "unlock" !in client.calls)
        reveal()
        assertArrayEquals("the stored sealed blob goes to Unlock", byteArrayOf(9, 9), client.unlockBlob)
        copyAndWaitForOurClip()
        val clip = AppUnderTest.primaryClip()!!
        assertEquals("s3cret-value", clip.getItemAt(0).text.toString())
        assertTrue(clip.description.extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE))
    }

    @Test
    fun copiedValueLeavesTheClipboardAfterTimeout() {
        SecretClipboard.clearAfterMillis = 2_000
        joined()
        launchFocused()
        openSecret()
        reveal()
        copyAndWaitForOurClip()
        rule.waitUntil(WAIT_MS) { clipboardCleared() }
    }

    /**
     * Taps Copy and waits until the clipboard holds pqvolt's clip. Android
     * 10+ lets only the app with window focus read the clipboard (a read
     * without focus returns null), and right after an emulator boot a system
     * window can hold focus for a while. So: wait for MainActivity's focus
     * BEFORE the tap (the 2 s expiry timers of the tests below start at the
     * tap, and a check that finds no focus clears on refocus, before this
     * could see the clip), then for the clip. A timeout says what was last
     * seen (focus, clip) instead of a bare ComposeTimeoutException (CI run
     * 47530719410: every Copy test timed out here, with no detail).
     */
    private fun copyAndWaitForOurClip() {
        rule.waitText("Copy")
        try {
            rule.waitUntil(CLIP_WAIT_MS) { hasWindowFocus() }
        } catch (e: ComposeTimeoutException) {
            throw AssertionError(
                "MainActivity has no window focus after $CLIP_WAIT_MS ms (a system window holds it?)\n" +
                    "at launch: ${focusNote.ifEmpty { "focused" }}\nnow:\n${Focus.diagnostics()}",
                e,
            )
        }
        rule.clickText("Copy")
        var seen = "nothing read yet"
        try {
            rule.waitUntil(CLIP_WAIT_MS) {
                val focused = hasWindowFocus()
                val c = AppUnderTest.primaryClip()
                seen = "window focus=$focused, clip=" +
                    (c?.let { "label=${it.description.label}, items=${it.itemCount}" } ?: "null")
                focused && c?.description?.label == SecretClipboard.LABEL
            }
        } catch (e: ComposeTimeoutException) {
            throw AssertionError(
                "pqvolt's clip not readable after $CLIP_WAIT_MS ms; last seen: $seen\nnow:\n${Focus.diagnostics()}",
                e,
            )
        }
    }

    private fun hasWindowFocus(): Boolean = Focus.has(scenario!!)

    private fun clipboardCleared(): Boolean {
        val c = AppUnderTest.primaryClip()
        return c == null || c.itemCount == 0 || c.getItemAt(0).text.isNullOrEmpty()
    }

    /** Another app's clip set before the timer fires is never touched. */
    @Test
    fun replacedClipIsLeftAlone() {
        SecretClipboard.clearAfterMillis = 2_000
        joined()
        launchFocused()
        openSecret()
        reveal()
        copyAndWaitForOurClip()
        AppUnderTest.setPrimaryClip(ClipData.newPlainText("other app", "copied elsewhere"))
        Thread.sleep(5_000) // well past the 2 s timer
        assertEquals("copied elsewhere", AppUnderTest.primaryClip()?.getItemAt(0)?.text?.toString())
    }

    /** Same label, other text (e.g. a second pqvolt copy's text changed by hand): not ours, left alone. */
    @Test
    fun sameLabelOtherTextIsLeftAlone() {
        SecretClipboard.clearAfterMillis = 2_000
        joined()
        launchFocused()
        openSecret()
        reveal()
        copyAndWaitForOurClip()
        AppUnderTest.setPrimaryClip(ClipData.newPlainText(SecretClipboard.LABEL, "not the secret"))
        Thread.sleep(5_000)
        assertEquals("not the secret", AppUnderTest.primaryClip()?.getItemAt(0)?.text?.toString())
    }

    /**
     * The timer fires while MainActivity is stopped; cleared by the time it is
     * back. Note: ActivityScenario stops it by starting a helper activity of
     * the SAME app, which keeps clipboard access, so the deferred-until-focus
     * path (another app in front) is only exercised on a device (full test 5.4b2).
     */
    @Test
    fun expiryWhileStoppedStillClears() {
        SecretClipboard.clearAfterMillis = 2_000
        joined()
        launchFocused()
        openSecret()
        reveal()
        copyAndWaitForOurClip()
        scenario!!.moveToState(Lifecycle.State.CREATED)
        Thread.sleep(5_000)
        scenario!!.moveToState(Lifecycle.State.RESUMED)
        rule.waitUntil(WAIT_MS) { clipboardCleared() }
    }

    @Test
    fun backgroundLocksAndDropsTheValue() {
        joined()
        launch()
        openSecret()
        reveal()
        val locksBefore = client.lockCount
        // Home / app switcher: onStop (Lifecycle CREATED), then back to the front.
        scenario!!.moveToState(Lifecycle.State.CREATED)
        rule.waitUntil(WAIT_MS) { client.lockCount > locksBefore }
        scenario!!.moveToState(Lifecycle.State.RESUMED)
        rule.waitGone("s3cret-value")
        rule.waitText("Reveal")
        rule.clickText("Back")
        rule.waitText("Locked")
        // Reveal unlocks again.
        rule.clickText("API_KEY")
        reveal()
        assertEquals(2, client.calls.count { it == "unlock" })
    }

    // --- 25.3: Edit and Show QR -----------------------------------------------------

    /** Edit fills New value; Hide drops that draft; so does going to the background. */
    @Test
    fun editDraftDroppedOnHideAndBackground() {
        joined()
        launch()
        openSecret()
        reveal()
        rule.clickText("Edit")
        rule.waitUntil(WAIT_MS) { state.editFilled }
        val drops = state.editDrops
        rule.clickText("Hide")
        rule.waitUntil(WAIT_MS) { !state.editFilled && state.editDrops == drops + 1 }
        rule.waitGone("Edit")

        reveal()
        rule.clickText("Edit")
        rule.waitUntil(WAIT_MS) { state.editFilled }
        scenario!!.moveToState(Lifecycle.State.CREATED)
        rule.waitUntil(WAIT_MS) { !state.editFilled }
        scenario!!.moveToState(Lifecycle.State.RESUMED)
        rule.waitGone("s3cret-value")
    }

    /** Show QR draws Go BuildLink's link: repo only, the token only when switched on, off again on reopen. */
    @Test
    fun showQrUsesGoLinkAndTokenResets() {
        joined()
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("Show QR")
        rule.waitUntil(WAIT_MS) { state.qrLink != null }
        assertEquals(GoNaming.repoLink("https://github.com/acme/vault", null), state.qrLink)
        rule.onNodeWithTag(INCLUDE_TOKEN_TAG).performScrollTo().performClick()
        rule.waitUntil(WAIT_MS) { state.qrIncludeToken }
        assertEquals(GoNaming.repoLink("https://github.com/acme/vault", "github_pat_x"), state.qrLink)
        rule.clickText("Back")
        rule.clickText("Show QR")
        rule.waitUntil(WAIT_MS) { state.qrLink != null }
        assertTrue("off again on reopen", !state.qrIncludeToken)
        assertEquals(GoNaming.repoLink("https://github.com/acme/vault", null), state.qrLink)
    }

    // --- 25.3: machine QR for approving -------------------------------------------

    /**
     * Approve by scan with the REAL Go parser (GoNaming.parseMachineLink): the camera
     * cannot run here, so the decoded text goes straight into the scan seam
     * (AppState.onMachineScanned, what the scanner calls). A match offers Grant.
     */
    @Test
    fun approveByScanMatchGrants() {
        joined()
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("web")
        rule.clickText("prod")
        rule.clickText("Grant access")
        rule.waitText("code $LAPTOP_CODE", substring = true)
        rule.runOnIdle { state.onMachineScanned(LAPTOP_OTHER_CODE_QR) }
        rule.waitText("The codes differ", substring = true)
        rule.clickText("Close")
        rule.runOnIdle { state.onMachineScanned(LAPTOP_QR) }
        rule.waitText("Match: the scanned code equals the vault's record.")
        rule.clickText("Grant")
        rule.waitText("Granted laptop", substring = true)
        assertEquals(listOf("grant:laptop"), client.calls.filter { it.startsWith("grant:") })
    }

    /** This phone's code: the QR and the code from OwnMachine, with the fake device's sealer. */
    @Test
    fun ownMachineQrShown() {
        joined()
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("This phone's code")
        rule.waitText(PHONE_CODE)
        rule.onNodeWithTag(MACHINE_QR_TAG).assertExists()
        assertTrue("ownMachine:$MACHINE" in client.calls)
    }

    // --- 25.3: app gaps (new project / environment, remove machine, .env) ----------

    /** New project: the saved name is Go's (NormalizeProjectName via gomobile); created, pushed, key list opens. */
    @Test
    fun newProjectUsesGoNameAndOpensKeys() {
        joined()
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("New project")
        rule.onNode(hasSetTextAction() and hasText("Project name")).performTextInput("My App")
        rule.waitText("Saved as ${GoNaming.projectName("My App")}")
        rule.clickText("Create project")
        rule.waitText("Created my-app/default with a new key for this phone only; pushed")
        assertTrue("createEnvironment:my-app/default:$MACHINE" in client.calls)
        rule.waitText("Unlocked")
    }

    /** Remove machine: the confirmation names the environments, rotation on by default. */
    @Test
    fun removeMachineWithRotation() {
        joined()
        client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true},""" +
            """{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true}]"""
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("Machines")
        rule.clickText("Remove laptop")
        rule.waitText("web/prod")
        rule.waitText("rotated once", substring = true)
        rule.clickText("Remove")
        rule.waitText("Removed laptop and rotated the key of web/prod; pushed")
        assertTrue("removeMachine:laptop:rotate=true:self=$MACHINE" in client.calls)
    }

    /** Import .env: masked field, Check lists names only, Import writes them. */
    @Test
    fun importDotEnvChecksThenImports() {
        joined()
        launch()
        rule.clickText("acme_vault")
        rule.waitText("Joined as $MACHINE")
        rule.clickText("web")
        rule.clickText("prod")
        rule.clickText("Import .env")
        rule.onNode(hasSetTextAction() and hasText(".env text")).performTextInput("export NEW_ONE=x\nAPI_KEY=y")
        rule.clickText("Check")
        rule.waitText("New: NEW_ONE")
        rule.waitText("Replaces: API_KEY")
        rule.clickText("Import 2 secret(s)")
        rule.waitText("Imported 2 secret(s) into web/prod locally, not pushed yet")
        rule.waitText("NEW_ONE")
    }
}

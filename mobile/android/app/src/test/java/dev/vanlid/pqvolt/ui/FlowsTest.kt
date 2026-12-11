package dev.vanlid.pqvolt.ui

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.UiMessage
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.hw.BiometricFailure
import dev.vanlid.pqvolt.hw.HardwareUnavailable
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
        h.ids.ids["acme_vault"] = MACHINE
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
        val id = idFor("m-pixel-10")
        click("acme_vault")
        seen("Not joined", substring = true)
        click("Join this phone")
        seen("Machine ID: $id")
        click("Join")
        assertArrayEquals("blob persisted", byteArrayOf(1, 2, 3), h.blobs.blobs["acme_vault"])
        assertEquals("ID stored for this repo", id, h.ids.ids["acme_vault"])
        seen("Ask another machine to grant $id", substring = true)
        seen("pqvolt machine grant $id", substring = true)
        assertEquals(listOf("join:$id"), h.client.calls.filter { it.startsWith("join") })
        assertEquals("device name as hostname", "Pixel 10", h.client.joinHostname)
    }

    // --- rc2: sync summary (item 10) ----------------------------------------------------

    @Test
    fun syncShowsGoSummaryText() {
        val h = joined()
        show(h)
        click("acme_vault")
        seen("Already up to date") // opening a repo syncs and reports it too
        h.client.syncSummary = SYNC_SUMMARIES[1]
        click("Sync")
        seen("Updated: 2 new change(s) (latest: add GREETING) · 1 local change(s) not pushed")
        absent("Up to date")
    }

    @Test
    fun openingRepoShowsPulledChanges() {
        val h = joined()
        h.client.syncSummary = SYNC_SUMMARIES[2]
        show(h)
        click("acme_vault")
        seen("Updated: 1 new change(s)")
    }

    // --- rc2: grant screen with access state (item 11) ---------------------------------

    private val accessJson =
        """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false,"has_access":false,""" +
            """"classical_alg":"rsa-oaep-sha256","wrap_scheme":"","can_grant":true,"can_rewrap":false,"reason":"","code":"$LAPTOP_CODE"},""" +
            """{"id":"oldbox","hostname":"old","key_type":"p256","has_pq":false,"has_access":false,""" +
            """"classical_alg":"p256-ecdh","wrap_scheme":"","can_grant":false,"can_rewrap":false,"reason":"machine oldbox needs `pqvolt machine upgrade` (vault policy: hybrid)"},""" +
            """{"id":"mac-v1","hostname":"m1","key_type":"p256","has_pq":true,"has_access":true,""" +
            """"classical_alg":"rsa-oaep-sha256","wrap_scheme":"v1","can_grant":false,"can_rewrap":true,"reason":"has access"},""" +
            """{"id":"mac-v2","hostname":"m2","key_type":"p256","has_pq":true,"has_access":true,""" +
            """"classical_alg":"p256-ecdh","wrap_scheme":"v2","can_grant":false,"can_rewrap":false,"reason":"has access"},""" +
            """{"id":"x-srv","hostname":"srv","key_type":"x25519","has_pq":false,"has_access":true,""" +
            """"classical_alg":"x25519","wrap_scheme":"classical","can_grant":false,"can_rewrap":false,"reason":"has access"},""" +
            """{"id":"p384-box","hostname":"b384","key_type":"p384","has_pq":true,"has_access":false,""" +
            """"classical_alg":"p384-ecdh","wrap_scheme":"","can_grant":true,"can_rewrap":false,"reason":"","code":"$LAPTOP_CODE"},""" +
            """{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true,"has_access":true,""" +
            """"classical_alg":"p256-ecdh","wrap_scheme":"v2","can_grant":false,"can_rewrap":false,"reason":"has access"}]"""

    private fun openGrant(h: Harness): Harness {
        h.client.access = accessJson
        show(h)
        click("acme_vault"); click("web"); click("prod")
        click("Grant access")
        return h
    }

    @Test
    fun grantShowsAccessAndOnlyGrantableAreSelectable() {
        val h = openGrant(joined())
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v1")) // codes make the rows taller
        seen("has access (v1, rsa-oaep-sha256)", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("has access (hybrid v2, p256-ecdh)", substring = true))
        seen("has access (hybrid v2, p256-ecdh)", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("has access (classical-v1, x25519)", substring = true))
        seen("has access (classical-v1, x25519)", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("will get a hybrid v2 wrap", substring = true))
        seen("p384 · p384-ecdh · no access · will get a hybrid v2 wrap", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("laptop"))
        seen("rsa · rsa-oaep-sha256 · no access · will get a classical-v1 wrap", substring = true)
        seen("needs `pqvolt machine upgrade` (vault policy: hybrid)", substring = true)
        absent(MACHINE) // this phone is not offered
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("oldbox"))
        click("oldbox")
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v2"))
        click("mac-v2")
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v1"))
        click("mac-v1")
        assertTrue("no grant for granted or refused machines", h.client.calls.none { it.startsWith("grant:") })
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("laptop"))
        click("laptop")
        click("Codes match, grant")
        assertEquals(listOf("grant:laptop"), h.client.calls.filter { it.startsWith("grant:") })
    }

    @Test
    fun rewrapIsExplicitAndUnlocks() {
        val h = openGrant(joined())
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v1")) // codes make the rows taller
        rule.onAllNodesWithText("Re-wrap as v2").assertCountEquals(1) // only the v1 machine
        click("Re-wrap as v2")
        assertEquals(listOf("unlock", "rewrap:mac-v1"), h.client.calls.filter { it == "unlock" || it.startsWith("rewrap") })
        seen("Re-wrapped mac-v1", substring = true)
        seen("Push now")
    }

    // --- rc2: revoke (item 12) -------------------------------------------------------------

    private fun selectAndRevoke(h: Harness, rotate: Boolean = true) {
        openGrant(h)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v1")) // codes make the rows taller
        click("mac-v1") // has access: toggles selection, never grants
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v2"))
        click("mac-v2")
        assertTrue(h.client.calls.none { it.startsWith("grant:") })
        click("Revoke selected")
        seen("Revoke access?")
        rule.onNodeWithText("Rotate the key (recommended)").assertIsOn() // default
        if (!rotate) click("Rotate the key (recommended)")
        assertTrue("confirm first", h.client.calls.none { it.startsWith("revoke") })
        click("Revoke")
    }

    @Test
    fun revokeSelectedRotatesOnceAndPushes() {
        val h = joined()
        selectAndRevoke(h)
        seen("rotated", substring = true) // dialog text is gone, message mentions the rotation
        assertEquals(listOf("unlock", "revoke:mac-v1,mac-v2:rotate=true", "push"),
            h.client.calls.filter { it == "unlock" || it.startsWith("revoke") || it == "push" })
        absent("Rotation pending", substring = true)
    }

    @Test
    fun revokeConfirmTextsArePlain() {
        val h = joined()
        openGrant(h)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v1")) // codes make the rows taller
        click("mac-v1")
        click("Revoke selected")
        seen("rotated", substring = true)
        absent("still know the old key", substring = true)
        click("Rotate the key (recommended)") // switch off: the warning replaces the rotation text
        rule.onNodeWithText("Rotate the key (recommended)").assertIsOff()
        seen("still know the old key", substring = true)
        click("Cancel")
        assertTrue(h.client.calls.none { it.startsWith("revoke") })
        click("Revoke selected") // reopened: rotation is on again
        rule.onNodeWithText("Rotate the key (recommended)").assertIsOn()
        seen("rotated", substring = true)
        click("Cancel")
        assertTrue(h.client.calls.none { it.startsWith("revoke") })
    }

    @Test
    fun revokeWithoutRotatingShowsPendingBanner() {
        val h = joined()
        selectAndRevoke(h, rotate = false)
        assertTrue("revoke:mac-v1,mac-v2:rotate=false" in h.client.calls)
        assertTrue("push" in h.client.calls)
        seen("Rotation pending: mac-v1, mac-v2", substring = true)
        click("Back")
        seen("Rotation pending: mac-v1, mac-v2", substring = true) // keys screen too
    }

    @Test
    fun rotatingRevokeClearsPending() {
        val h = joined()
        h.client.pending["acme_vault/web/prod"] =
            """{"pending":true,"removed":[{"machine_id":"oldie","removed_at":"2026-12-01T00:00:00Z","removed_by":"x"}]}"""
        openGrant(h)
        seen("Rotation pending: oldie", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("mac-v1"))
        click("mac-v1")
        click("Revoke selected")
        click("Revoke")
        absent("Rotation pending", substring = true)
    }

    @Test
    fun revokeRefusalShowsGoMessage() {
        val h = joined()
        h.client.revokeError = "revoke: would leave no machine with access to prod"
        selectAndRevoke(h)
        seen("would leave no machine with access to prod", substring = true)
        assertTrue("push" !in h.client.calls)
    }

    @Test
    fun failedPushAfterRevokeOffersPushNow() {
        val h = joined()
        h.client.pushError = "push: network unreachable"
        selectAndRevoke(h)
        seen("network unreachable", substring = true)
        seen("Push now")
    }

    @Test
    fun revokeButtonNeedsASelection() {
        openGrant(joined())
        rule.onNodeWithText("Revoke selected").assertIsNotEnabled()
        absent("Revoke without rotating") // one button; the dialog's switch chooses
    }

    // --- rc2: About (item 13) --------------------------------------------------------------

    @Test
    fun settingsAboutAndLicense() {
        show(Harness())
        click("Settings")
        rule.onNodeWithText("License").performScrollTo()
        seen("pqvolt by vanlid, based on nvolt by iluxav (nvolt.io). Not affiliated with or endorsed by nvolt.io.")
        seen("https://github.com/pqvolt/pqvolt", substring = true)
        seen("Version 1.0.25.3", substring = true)
        absent("fork of nvolt", substring = true)
        click("License")
        seen("Commons Clause", substring = true)
        seen("Portions Copyright (c) 2025-2026 vanlid", substring = true)
    }

    // --- rc2: lock state on the keys screen (item 7) -------------------------------

    private fun openKeys() {
        click("acme_vault"); click("web"); click("prod")
    }

    @Test
    fun keysScreenShowsLockStateAndLocks() {
        val h = show(joined())
        openKeys()
        seen("Locked")
        rule.onNodeWithText("Lock").assertIsNotEnabled()
        click("API_KEY")
        click("Reveal") // unlocks automatically
        seen("s3cret-value")
        click("Back")
        seen("Unlocked")
        click("Lock")
        assertEquals(1, h.client.lockCount)
        seen("Locked")
        rule.onNodeWithText("Lock").assertIsNotEnabled()
        click("API_KEY")
        click("Reveal")
        assertEquals("fingerprint again after Lock", 2, h.client.calls.count { it == "unlock" })
    }

    @Test
    fun stopShowsLocked() {
        val h = show(joined())
        openSecret()
        click("Reveal")
        click("Back")
        seen("Unlocked")
        rule.runOnIdle { h.state.onStop() }
        seen("Locked")
    }

    @Test
    fun goLockedErrorCorrectsIndicator() {
        val h = show(joined())
        openSecret()
        click("Reveal")
        rule.runOnIdle { h.client.lock() } // Go dropped the key (e.g. remote rotation on sync)
        click("Hide")
        click("Reveal")
        assertEquals(2, h.client.calls.count { it == "unlock" })
        click("Back")
        seen("Unlocked")
    }

    // --- rc2: Push now (item 9) ---------------------------------------------------------

    private fun saveDraft() {
        openSecret()
        rule.onNodeWithText("New value").performTextInput("v2")
        click("Save")
    }

    @Test
    fun saveOffersPushNow() {
        val h = show(joined())
        saveDraft()
        seen("Saved API_KEY locally", substring = true)
        click("Push now")
        assertTrue("push" in h.client.calls)
        seen("Pushed")
        absent("Push now")
    }

    @Test
    fun deleteOffersPushNow() {
        val h = show(joined())
        openSecret()
        click("Delete")
        click("Yes, delete")
        seen("Deleted API_KEY locally", substring = true)
        click("Push now")
        assertTrue("push" in h.client.calls)
    }

    @Test
    fun pushNowConflictShowsDiscard() {
        val h = joined()
        h.client.pushError = "push: sync conflict: web/secrets/prod/API_KEY.json changed locally and on the remote"
        show(h)
        saveDraft()
        click("Push now")
        seen("sync conflict: web/secrets/prod/API_KEY.json", substring = true)
        seen("Discard local changes")
    }

    @Test
    fun pushNowReadOnlyToken() {
        val h = joined()
        h.client.pushError = "push: the GitHub token needs contents: write on this repo: authorization failed"
        show(h)
        saveDraft()
        click("Push now")
        seen("contents: write", substring = true)
    }

    @Test
    fun noPushNowWithoutPendingChange() {
        val h = show(joined())
        click("acme_vault")
        click("Sync")
        seen("Already up to date")
        absent("Push now")
        click("Back")
        click("Settings")
        rule.onNodeWithText("GitHub token").performTextInput("github_pat_new")
        click("Save token")
        seen("Token saved")
        absent("Push now")
        assertTrue("push" !in h.client.calls)
    }

    // --- rc2: machine name ------------------------------------------------------

    private fun nameField() = rule.onNode(hasSetTextAction() and hasText("Machine name"))
    private fun nameText(): String = nameField().fetchSemanticsNode().config[SemanticsProperties.EditableText].text

    @Test
    fun joinNamePrefilledWithRepoPrefix() {
        val h = Harness()
        h.client.machines = """[{"id":"acme-laptop-AbCdEf1","hostname":"mac","key_type":"rsa","has_pq":false},""" +
            """{"id":"acme-mac-XyZ1234","hostname":"mac","key_type":"p256","has_pq":true}]"""
        show(h)
        click("acme_vault")
        click("Join this phone")
        assertEquals("acme-pixel-10", nameText())
        seen("Machine ID: ${idFor("acme-pixel-10")}")
    }

    @Test
    fun editedNameGivesTheMachineId() {
        val h = show(Harness())
        click("acme_vault")
        click("Join this phone")
        nameField().performTextReplacement("kitchen-phone")
        seen("Machine ID: ${idFor("kitchen-phone")}")
        click("Join")
        assertEquals(listOf("join:${idFor("kitchen-phone")}"), h.client.calls.filter { it.startsWith("join") })
    }

    @Test
    fun invalidNameShowsErrorInlineAndBlocksJoin() {
        val h = show(Harness())
        click("acme_vault")
        click("Join this phone")
        nameField().performTextReplacement("a/b")
        rule.onNodeWithText("Join").assertIsNotEnabled()
        seen("invalid machine name", substring = true) // Go's ValidateMachineName text
        nameField().performTextReplacement("")
        rule.onNodeWithText("Join").assertIsNotEnabled()
        seen("enter a machine name", substring = true)
        assertTrue(h.client.calls.none { it.startsWith("join") })
        assertTrue(h.ids.ids.isEmpty())
    }

    @Test
    fun idStoredBeforeJoinSoAKilledJoinIsRecognised() {
        val h = Harness()
        h.client.joinError = "push: network unreachable"
        show(h)
        click("acme_vault")
        click("Join this phone")
        click("Join")
        seen("network unreachable", substring = true)
        assertEquals(idFor("m-pixel-10"), h.ids.ids["acme_vault"])
        assertTrue(h.blobs.blobs.isEmpty())
    }

    @Test
    fun rc1InstallKeepsItsIdAndUnlocks() {
        // rc1 joined as <prefix>-<8 hex sha256(DER)>, sealing key nvolt-seal-<id>, no stored ID.
        val device = FakeDevice().apply { sealers += RC1_ID }
        val h = Harness(device = device)
        h.blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
        h.client.machines = """[{"id":"$RC1_ID","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        show(h)
        openSecret()
        click("Reveal")
        seen("s3cret-value")
        assertEquals(RC1_ID, h.client.unlockMachine)
        assertEquals("adopted", RC1_ID, h.ids.ids["acme_vault"])
        click("Back"); click("Back"); click("Back")
        seen("Joined as $RC1_ID", substring = true)
    }

    @Test
    fun blobWithUnknownIdRejoinsThroughNameField() {
        val h = Harness()
        h.blobs.blobs["acme_vault"] = byteArrayOf(9)
        show(h)
        click("acme_vault")
        seen("not registered in this repo", substring = true)
        click("Re-join")
        assertEquals("m-pixel-10", nameText())
        assertTrue(h.client.calls.none { it.startsWith("join") })
    }

    @Test
    fun rc1LookalikeWithoutSealingKeyIsNotAdopted() {
        val h = Harness()
        h.client.machines = """[{"id":"$RC1_ID","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        show(h)
        click("acme_vault")
        seen("Not joined", substring = true)
        assertTrue(h.ids.ids.isEmpty())
    }

    @Test
    fun rc1HalfJoinRedoKeepsRc1Id() {
        val device = FakeDevice().apply { sealers += RC1_ID }
        val h = Harness(device = device)
        h.client.machines = """[{"id":"$RC1_ID","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        show(h)
        click("acme_vault")
        click("Redo join")
        assertEquals(listOf("join:$RC1_ID"), h.client.calls.filter { it.startsWith("join") })
    }

    // --- rc2: QR onboarding -------------------------------------------------------

    private val link = LINK
    private val tokenLink = TOKEN_LINK

    /** Stands in for the camera: the test feeds the decoded text. */
    private var scanned: ((String) -> Unit)? = null

    private fun showScanning(h: Harness): Harness {
        rule.setContent {
            NvoltRoot(h.state, scanner = { onResult, onCancel ->
                scanned = onResult
                androidx.compose.material3.TextButton(onClick = onCancel) { androidx.compose.material3.Text("Fake cancel") }
            })
        }
        return h
    }

    private fun scan(text: String) {
        rule.runOnIdle { requireNotNull(scanned) { "scanner not shown" }(text) }
        rule.waitForIdle()
    }

    @Test
    fun scanLinkWithTokenConfirmsBeforeStoring() {
        val h = showScanning(Harness())
        click("Scan QR")
        scan(tokenLink)
        seen("https://github.com/acme/new-vault", substring = true)
        seen("token (hidden) will be stored", substring = true)
        absent("SECRET123", substring = true)
        assertEquals("nothing stored before confirm", "github_pat_x", h.tokens.token)
        assertTrue(h.client.calls.none { it.startsWith("addRepo") })
        click("Add")
        assertEquals("github_pat_SECRET123", h.tokens.token)
        assertEquals("client recreated with the token", "github_pat_SECRET123", h.tokensSeen.last())
        assertEquals(listOf("addRepo:https://github.com/acme/new-vault"), h.client.calls.filter { it.startsWith("addRepo") })
        absent("SECRET123", substring = true)
    }

    @Test
    fun scanLinkWithoutTokenKeepsToken() {
        val h = showScanning(Harness())
        click("Scan QR")
        scan(link)
        absent("token (hidden) will be stored", substring = true)
        click("Add")
        assertEquals("github_pat_x", h.tokens.token)
        assertEquals(listOf("addRepo:https://github.com/acme/new-vault"), h.client.calls.filter { it.startsWith("addRepo") })
    }

    @Test
    fun scanCancelStoresNothing() {
        val h = showScanning(Harness())
        click("Scan QR")
        scan(tokenLink)
        click("Cancel")
        assertEquals("github_pat_x", h.tokens.token)
        assertTrue(h.client.calls.none { it.startsWith("addRepo") })
        assertEquals(listOf("github_pat_x"), h.tokensSeen)
    }

    @Test
    fun badQrChangesNoState() {
        val h = showScanning(Harness())
        click("Scan QR")
        scan(BAD_LINK)
        seen("Not a pqvolt link", substring = true)
        absent("SECRET123", substring = true)
        absent("Add")
        assertEquals("github_pat_x", h.tokens.token)
        assertEquals(listOf("github_pat_x"), h.tokensSeen)
        assertTrue(h.client.calls.none { it.startsWith("addRepo") })
        assertNull(h.state.pendingLink)
    }

    @Test
    fun scanFromSettings() {
        val h = showScanning(Harness())
        click("Settings")
        click("Scan QR")
        scan(tokenLink)
        click("Add")
        assertEquals("github_pat_SECRET123", h.tokens.token)
        assertTrue(h.client.calls.any { it.startsWith("addRepo:") })
    }

    @Test
    fun scannerCancelReturns() {
        showScanning(Harness())
        click("Scan QR")
        click("Fake cancel")
        seen("Scan QR")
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

    // --- S0: rewritten remote history ------------------------------------------

    private val rewrittenText = "history rewritten: the remote branch main no longer contains commit abc1234 " +
        "that this device already pulled (force push or reset); nothing was pulled."

    @Test
    fun rewrittenErrorIsNotAConflict() {
        val m = dev.vanlid.pqvolt.AppState.classify(Exception(rewrittenText), "r", "m")
        assertEquals(dev.vanlid.pqvolt.UiMessage.Kind.REWRITTEN, m.kind)
        assertEquals("r", m.repoId)
        val wrapped = dev.vanlid.pqvolt.AppState.classify(Exception("sync: $rewrittenText"), "r", "m")
        assertEquals(dev.vanlid.pqvolt.UiMessage.Kind.REWRITTEN, wrapped.kind)
        assertTrue(wrapped.text.startsWith("history rewritten"))
    }

    @Test
    fun rewrittenBannerOffersReviewNeverDiscard() {
        val h = Harness()
        h.client.syncError = rewrittenText
        show(joined(h))
        click("acme_vault")
        seen("history rewritten", substring = true)
        seen("Review rewrite")
        absent("Discard local changes")
    }

    @Test
    fun reviewShowsDroppedCommitsAndDiscardCount() {
        val h = Harness()
        h.client.syncError = rewrittenText
        h.client.rewriteDropped = listOf("abc1234 add key", "def5678 add machine")
        h.client.rewriteLocalChanges = 2
        show(joined(h))
        click("acme_vault")
        click("Review rewrite")
        seen("abc1234 add key")
        seen("def5678 add machine")
        seen("2 local changes not pushed will be discarded")
        seen("Accept rewritten history")
        seen("Cancel")
    }

    @Test
    fun discardCountSingular() {
        val h = Harness()
        h.client.syncError = rewrittenText
        h.client.rewriteLocalChanges = 1
        show(joined(h))
        click("acme_vault")
        click("Review rewrite")
        seen("1 local change not pushed will be discarded")
    }

    @Test
    fun acceptUsesStatusRemoteAndFollows() {
        val h = Harness()
        h.client.syncError = rewrittenText
        show(joined(h))
        click("acme_vault")
        click("Review rewrite")
        assertTrue("confirm first", h.client.accepted.isEmpty())
        click("Accept rewritten history")
        assertEquals(listOf("acme_vault" to "2222222bbbb"), h.client.accepted)
        seen("Now following the rewritten history of main")
        absent("Accept rewritten history")
        absent("history rewritten", substring = true)
    }

    @Test
    fun cancelChangesNothing() {
        val h = Harness()
        h.client.syncError = rewrittenText
        show(joined(h))
        click("acme_vault")
        click("Review rewrite")
        click("Cancel")
        absent("Accept rewritten history")
        assertTrue(h.client.accepted.isEmpty())
        seen("Review rewrite")
    }

    @Test
    fun reviewOfNoLongerRewrittenSaysSyncAgain() {
        val h = Harness()
        h.client.syncError = rewrittenText
        h.client.rewriteStatusRewritten = false
        show(joined(h))
        click("acme_vault")
        click("Review rewrite")
        seen("The remote history is no longer rewritten. Sync again.")
        absent("Accept rewritten history")
    }

    // --- review focus 1: half-join ---------------------------------------------

    @Test
    fun halfJoinOffersRedoNeverSilently() {
        val h = Harness()
        h.ids.ids["acme_vault"] = MACHINE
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
        h.ids.ids["acme_vault"] = MACHINE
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

    // --- other git hosts (25.3) ----------------------------------------------

    private fun typeRepo(url: String) {
        rule.onNodeWithText("Repo URL").performTextInput(url)
        click("Add repo")
    }

    @Test
    fun githubUrlAddsWithoutAskingForAHostToken() {
        val h = show(Harness())
        typeRepo("acme/new-vault")
        assertEquals(listOf("addRepo:https://github.com/acme/new-vault"), h.client.calls.filter { it.startsWith("addRepo") })
        assertNull(h.state.pendingHost)
        assertTrue(h.client.hostTokenCalls.isEmpty())
    }

    @Test
    fun otherHostAsksForItsTokenBeforeAnything() {
        val h = show(Harness())
        typeRepo("https://GitLab.com/acme/vault.git")
        seen("Token for gitlab.com")
        seen("only to https://gitlab.com", substring = true)
        assertTrue("nothing cloned yet", h.client.calls.none { it.startsWith("addRepo") })
        assertTrue("nothing stored yet", h.hostTokens.tokens.isEmpty())
        rule.onNodeWithText("Host token").performTextInput("glpat-SECRET")
        click("Save token and add")
        assertEquals(listOf("gitlab.com|oauth2|glpat-SECRET"), h.client.hostTokenCalls)
        assertEquals("oauth2", h.hostTokens.tokens.getValue("gitlab.com").username)
        assertEquals("glpat-SECRET", h.hostTokens.tokens.getValue("gitlab.com").token)
        assertEquals(listOf("addRepo:https://gitlab.com/acme/vault.git"), h.client.calls.filter { it.startsWith("addRepo") })
        assertEquals("the GitHub token is untouched", "github_pat_x", h.tokens.token)
        absent("glpat-SECRET", substring = true)
        seen("token for gitlab.com saved", substring = true)
    }

    @Test
    fun hostTokenWithOwnUserName() {
        val h = show(Harness())
        typeRepo("https://bitbucket.org/ws/vault")
        rule.onNodeWithText("User name").performTextInput("alice")
        rule.onNodeWithText("Host token").performTextInput("bbtok")
        click("Save token and add")
        assertEquals(listOf("bitbucket.org|alice|bbtok"), h.client.hostTokenCalls)
    }

    @Test
    fun storedHostSkipsThePromptAndIsAppliedToEveryClient() {
        val h = show(Harness(hostTokens = MemHostTokenStore(dev.vanlid.pqvolt.vault.HostToken("git.example.com:8443", "bob", "gtok"))))
        assertEquals("applied at start", listOf("git.example.com:8443|bob|gtok"), h.client.hostTokenCalls)
        typeRepo("https://git.example.com:8443/team/vault")
        assertNull(h.state.pendingHost)
        assertEquals(listOf("addRepo:https://git.example.com:8443/team/vault"), h.client.calls.filter { it.startsWith("addRepo") })
        // a new GitHub token recreates the client: the host token is set again
        click("Settings")
        rule.onNodeWithText("GitHub token").performTextInput("github_pat_new")
        click("Save token")
        assertEquals(2, h.client.hostTokenCalls.count { it == "git.example.com:8443|bob|gtok" })
    }

    @Test
    fun addWithoutTokenAndCancel() {
        val h = show(Harness())
        typeRepo("https://GitLab.com/acme/vault.git")
        click("Cancel")
        assertNull(h.state.pendingHost)
        assertTrue(h.client.calls.none { it.startsWith("addRepo") })
        typeRepo("https://GitLab.com/acme/vault.git")
        click("Add without token")
        assertEquals(listOf("addRepo:https://gitlab.com/acme/vault.git"), h.client.calls.filter { it.startsWith("addRepo") })
        assertTrue(h.hostTokens.tokens.isEmpty())
        assertTrue(h.client.hostTokenCalls.isEmpty())
    }

    @Test
    fun refusedHostTokenIsNotStoredAndNothingIsAdded() {
        val h = Harness()
        h.client.refuseHostToken = "bad"
        show(h)
        typeRepo("https://GitLab.com/acme/vault.git")
        rule.onNodeWithText("Host token").performTextInput("bad")
        click("Save token and add")
        seen("invalid token", substring = true)
        assertTrue(h.hostTokens.tokens.isEmpty())
        assertTrue(h.client.calls.none { it.startsWith("addRepo") })
    }

    @Test
    fun hostTokenErrorsPointAtTheHostToken() {
        val host = dev.vanlid.pqvolt.AppState.classify(
            Exception("clone https://gitlab.com/a/b: token for gitlab.com missing or invalid: authentication required"), null, "m")
        assertTrue(host.text.contains("Check this host's token: remove it in Settings, then add the repo again to enter a new one."))
        // GitLab answers 404 to a token that cannot see a private repo
        val notFound = dev.vanlid.pqvolt.AppState.classify(
            Exception("clone https://gitlab.com/a/b: repository not found or the token for gitlab.com cannot see it: repository not found"), null, "m")
        assertTrue(notFound.text.contains("this host's token"))
        val gh = dev.vanlid.pqvolt.AppState.classify(Exception("fetch: GitHub token missing or invalid: authentication required"), null, "m")
        assertFalse(gh.text.contains("this host's token"))
    }

    @Test
    fun failedAddWithANewHostTokenSaysHowToReplaceIt() {
        val h = Harness()
        h.client.addRepoError = "clone https://gitlab.com/acme/vault.git: token for gitlab.com missing or invalid: authentication required"
        show(h)
        typeRepo("https://GitLab.com/acme/vault.git")
        rule.onNodeWithText("Host token").performTextInput("glpat-WRONG")
        click("Save token and add")
        seen("remove it in Settings, then add the repo again", substring = true)
        absent("glpat-WRONG", substring = true)
        assertEquals("the token stays stored (Settings lists it)", "glpat-WRONG", h.hostTokens.tokens.getValue("gitlab.com").token)
    }

    @Test
    fun badRepoUrlShowsGoErrorAndChangesNothing() {
        val h = show(Harness())
        typeRepo(BAD_REPO_URL)
        seen(BAD_REPO_URL_ERROR, substring = true)
        assertNull(h.state.pendingHost)
        assertTrue(h.client.calls.none { it.startsWith("addRepo") })
    }

    @Test
    fun settingsListsAndRemovesHostTokens() {
        val h = show(Harness(hostTokens = MemHostTokenStore(dev.vanlid.pqvolt.vault.HostToken("gitlab.com", "oauth2", "glpat-SECRET"))))
        click("Settings")
        rule.onNodeWithText("gitlab.com (user oauth2)").performScrollTo().assertIsDisplayed()
        absent("glpat-SECRET", substring = true)
        rule.onNodeWithText("Remove").performScrollTo().performClick()
        assertTrue(h.hostTokens.tokens.isEmpty())
        assertEquals("gitlab.com||", h.client.hostTokenCalls.last())
        absent("gitlab.com (user oauth2)")
        seen("Token for gitlab.com removed")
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
        show(h)
        click("acme_vault"); click("web"); click("prod")
        click("Grant access")
        click("laptop")
        seen("Grant laptop?")
        seen(LAPTOP_CODE)
        assertTrue("nothing granted before the code is confirmed", h.client.calls.none { it.startsWith("grant:") })
        click("Codes match, grant")
        assertTrue("grant:laptop" in h.client.calls)
        seen("Granted laptop", substring = true)
    }

    // --- 25.3: machine QR for approving ------------------------------------------------

    private fun openGrantScanning(h: Harness): Harness {
        h.client.access = accessJson
        showScanning(h)
        click("acme_vault"); click("web"); click("prod")
        click("Grant access")
        return h
    }

    private fun grants(h: Harness) = h.client.calls.filter { it.startsWith("grant:") }

    @Test
    fun grantRowsShowMachineCodes() {
        openGrant(joined())
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("laptop"))
        seen("code $LAPTOP_CODE", substring = true)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("oldbox"))
        seen("no machine code (its keys do not decode)", substring = true)
    }

    @Test
    fun approveByScanMatchOffersGrant() {
        val h = openGrantScanning(joined())
        click("Approve by scan")
        scan(LAPTOP_QR)
        seen("Grant laptop?")
        seen("Match: the scanned code equals the vault's record.")
        assertTrue(grants(h).isEmpty())
        click("Grant")
        assertEquals(listOf("grant:laptop"), grants(h))
        seen("Granted laptop", substring = true)
    }

    @Test
    fun approveByScanMismatchNeverOffersGrant() {
        val h = openGrantScanning(joined())
        click("Approve by scan")
        scan(LAPTOP_OTHER_CODE_QR)
        seen("The codes differ", substring = true)
        absent("Grant")
        absent("Codes match, grant")
        absent("Scan device QR")
        click("Close")
        absent("Grant laptop?")
        assertTrue(grants(h).isEmpty())
    }

    @Test
    fun scanFromDialogMustBeThatMachine() {
        val h = openGrantScanning(joined())
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("laptop"))
        click("laptop")
        click("Scan device QR")
        scan(P384_QR) // another pending machine's QR
        seen("The scanned QR is machine p384-box, not laptop", substring = true)
        absent("Codes match, grant")
        assertTrue(grants(h).isEmpty())
        // the dialog's scan with the right QR matches
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("laptop"))
        click("Close")
        click("laptop")
        click("Scan device QR")
        scan(LAPTOP_QR)
        click("Grant")
        assertEquals(listOf("grant:laptop"), grants(h))
    }

    @Test
    fun approveByScanRefusesUnknownGrantedAndNonMachineQrs() {
        val h = openGrantScanning(joined())
        click("Approve by scan")
        scan(UNKNOWN_QR)
        seen("Machine stranger-1 is not in this repo's machine list", substring = true)
        click("Approve by scan")
        scan(LINK)
        seen("Not a pqvolt machine QR: this is a repo link", substring = true)
        click("Approve by scan")
        scan("nvolt://machine?id=mac-v2&fp=$OTHER_CODE")
        seen("mac-v2 already has access", substring = true)
        absent("Grant mac-v2?")
        assertTrue(grants(h).isEmpty())
    }

    @Test
    fun noCodeNoByEyeGrant() {
        val h = joined()
        h.client.access = """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false,"has_access":false,""" +
            """"classical_alg":"rsa-oaep-sha256","wrap_scheme":"","can_grant":true,"can_rewrap":false,"reason":"","code":""}]"""
        show(h)
        click("acme_vault"); click("web"); click("prod")
        click("Grant access")
        click("laptop")
        seen("(none: its keys do not decode)")
        absent("Codes match, grant")
        absent("Scan device QR")
    }

    @Test
    fun ownMachineQrShowsCode() {
        val h = show(joined())
        click("acme_vault")
        click("This phone's code")
        seen(PHONE_CODE)
        seen("Machine: $MACHINE")
        rule.onNodeWithTag(MACHINE_QR_TAG).assertIsDisplayed()
        assertTrue("ownMachine:$MACHINE" in h.client.calls)
        absent("does not match this phone's keys", substring = true)
    }

    // --- A10: protection tags -----------------------------------------------------------------

    @Test
    fun protectionTagsOnMachinesAccessAndThisPhonesCode() {
        val h = joined()
        h.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true,"tags":["hw","pq:strongbox"]},""" +
            """{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true,"tags":["tpm","pq:tpm"]}]"""
        h.client.access = """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true,"has_access":false,""" +
            """"classical_alg":"rsa-oaep-sha256","wrap_scheme":"","can_grant":true,"can_rewrap":false,"reason":"","code":"$LAPTOP_CODE",""" +
            """"tags":["tpm","pq:tpm"]}]"""
        show(h)
        click("acme_vault")
        click("This phone's code")
        rule.onNodeWithText("Protection: [hw, pq:strongbox]").performScrollTo().assertIsDisplayed()
        rule.runOnIdle { h.state.back() }
        click("Machines")
        seen("[tpm, pq:tpm]", substring = true)
        seen("[hw, pq:strongbox]", substring = true)
        rule.runOnIdle { h.state.back() }
        click("web"); click("prod")
        click("Grant access")
        seen("[tpm, pq:tpm]", substring = true)
    }

    @Test
    fun noTagsFromAnOlderCoreShowNothing() {
        val m = dev.vanlid.pqvolt.AppState.parseMachines("""[{"id":"a","hostname":"h","key_type":"rsa","has_pq":false}]""")
        assertEquals(emptyList<String>(), m[0].tags)
        assertEquals("", dev.vanlid.pqvolt.formatTags(m[0].tags))
        assertEquals("[hw, pq:strongbox]", dev.vanlid.pqvolt.formatTags(listOf("hw", "pq:strongbox")))
    }

    @Test
    fun ownMachineQrWarnsOnTamperedRecord() {
        val h = joined()
        h.client.ownVaultCode = OTHER_CODE
        show(h)
        click("acme_vault")
        click("This phone's code")
        seen(PHONE_CODE)
        rule.onNodeWithText("does not match this phone's keys", substring = true).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun ownMachineQrOnlyWhenJoined() {
        show(Harness())
        click("acme_vault")
        absent("This phone's code")
    }

    @Test
    fun ownMachineQrBiometricCancelShowsNoCode() {
        val h = joined()
        h.client.ownMachineError = "biometric: cancelled"
        show(h)
        click("acme_vault")
        click("This phone's code")
        seen("Fingerprint: cancelled", substring = true)
        absent(PHONE_CODE)
    }

    // --- final-review fixes ---------------------------------------------------

    @Test
    fun switchingRepoNeverShowsPreviousRepoJoinButtons() {
        val io = ManualDispatcher()
        val client = FakeVaultClient()
        client.repos = """[{"id":"acme_vault","url":"https://github.com/acme/vault","kind":"org"},""" +
            """{"id":"beta_vault","url":"https://github.com/beta/vault","kind":"org"}]"""
        client.repoMachines["acme_vault"] = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        client.repoMachines["beta_vault"] = "[]"
        val h = show(Harness(client = client, io = io, ids = MemMachineIdStore().apply { ids["acme_vault"] = MACHINE }))
        io.runAll()
        click("acme_vault"); io.runAll()
        seen("Redo join")
        click("Back"); io.runAll()
        click("beta_vault") // B's sync/list still pending
        rule.waitForIdle()
        assertTrue(io.pending > 0)
        absent("Redo join")
        absent("Join this phone")
        io.runAll()
        seen("Join this phone")
        absent("Redo join")
        assertTrue(h.client.calls.none { it.startsWith("join") })
    }

    @Test
    fun overlappingOpsKeepBusyUntilLastFinishes() {
        val io = ManualDispatcher()
        val client = FakeVaultClient().apply {
            machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
        }
        val blobs = MemBlobStore().apply { this.blobs["acme_vault"] = byteArrayOf(9, 9) }
        val h = show(Harness(client = client, blobs = blobs, io = io, ids = MemMachineIdStore().apply { ids["acme_vault"] = MACHINE }))
        io.runAll()
        click("acme_vault"); io.runAll()
        click("web"); io.runAll()
        click("prod"); io.runAll()
        click("API_KEY"); io.runAll()
        click("Reveal"); io.runAll() // unlocks; later reveals are one io call
        assertTrue(!h.state.busy)
        val s = h.state.screen as dev.vanlid.pqvolt.Screen.Secret
        h.state.reveal(s)          // 1 io step
        h.state.push("acme_vault") // push + reload: several io steps
        assertTrue(h.state.busy)
        io.runOne() // reveal finishes
        assertTrue("second op still running", h.state.busy)
        io.runAll()
        assertTrue(!h.state.busy)
    }

    @Test
    fun stopDuringRevealDropsLateValue() {
        val h = joined()
        h.client.onReveal = { h.state.onStop() }
        show(h)
        openSecret()
        click("Reveal")
        rule.waitForIdle()
        assertNull(h.state.revealed)
        absent("s3cret-value")
    }

    @Test
    fun failedSaveKeepsDraft() {
        val h = joined()
        h.client.unlockError = "unlock: biometric: cancelled"
        show(h)
        openSecret()
        rule.onNodeWithText("New value").performTextInput("v2")
        click("Save")
        seen("Fingerprint: cancelled", substring = true)
        assertEquals("draft kept", 2, draftLength())
        h.client.unlockError = null
        click("Save")
        assertEquals("v2", h.client.values["API_KEY"])
        assertEquals("draft cleared on success", 0, draftLength())
    }

    private fun draftLength(): Int = rule.onNode(hasSetTextAction() and hasText("New value"))
        .fetchSemanticsNode().config[SemanticsProperties.EditableText].text.length

    // --- rc2 UX: Sync/Push in the header of the lower screens -----------------------

    private fun headerSync() = rule.onNodeWithTag(HEADER_SYNC_TAG)
    private fun headerPush() = rule.onNodeWithTag(HEADER_PUSH_TAG)

    @Test
    fun headerOffersSyncBelowRepoScreenOnly() {
        val h = show(joined())
        headerSync().assertDoesNotExist() // repo list
        click("acme_vault")
        headerSync().assertDoesNotExist() // the repo screen has its own Sync/Push
        rule.onAllNodesWithText("Sync").assertCountEquals(1)
        click("web")
        headerSync().assertIsDisplayed().assertIsEnabled() // environments
        headerPush().assertDoesNotExist()
        click("prod")
        headerSync().assertIsDisplayed() // keys
        headerPush().assertDoesNotExist()
        click("API_KEY")
        headerSync().assertIsDisplayed() // secret
        click("Back")
        click("Grant access")
        headerSync().assertIsDisplayed() // access
        headerPush().assertDoesNotExist()
        assertTrue("push" !in h.client.calls)
    }

    @Test
    fun headerSyncShowsSummaryAndUnpushedCount() {
        val h = show(joined())
        openKeys()
        val syncsBefore = h.client.calls.count { it == "sync" }
        h.client.syncSummary = SYNC_SUMMARIES[1]
        headerSync().performClick()
        seen("Updated: 2 new change(s) (latest: add GREETING) · 1 local change(s) not pushed")
        seen("1 local change(s) not pushed")
        headerPush().assertIsDisplayed().assertIsEnabled()
        assertTrue("no fingerprint for Sync", "unlock" !in h.client.calls)
        assertEquals(syncsBefore + 1, h.client.calls.count { it == "sync" })
        seen("API_KEY") // still on the keys screen
    }

    @Test
    fun headerPushAppearsAfterLocalEditAndPushes() {
        val h = show(joined())
        saveDraft()
        seen("Saved API_KEY locally", substring = true)
        seen("Local changes not pushed")
        headerPush().performClick()
        assertTrue("push" in h.client.calls)
        seen("Pushed")
        headerPush().assertDoesNotExist()
        absent("Local changes not pushed")
        headerSync().assertIsDisplayed()
    }

    @Test
    fun headerActionsDisabledWhileBusy() {
        val io = ManualDispatcher()
        val client = FakeVaultClient().apply {
            machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true}]"""
            syncSummary = SYNC_SUMMARIES[1]
        }
        val blobs = MemBlobStore().apply { this.blobs["acme_vault"] = byteArrayOf(9, 9) }
        show(Harness(client = client, blobs = blobs, io = io, ids = MemMachineIdStore().apply { ids["acme_vault"] = MACHINE }))
        io.runAll()
        click("acme_vault"); io.runAll()
        click("web"); io.runAll()
        click("prod"); io.runAll()
        headerSync().assertIsEnabled()
        headerPush().assertIsEnabled() // the repo screen's sync reported 1 local change
        headerSync().performClick()
        rule.waitForIdle()
        assertTrue(io.pending > 0)
        headerSync().assertIsNotEnabled()
        headerPush().assertIsNotEnabled()
        io.runAll()
        rule.waitForIdle()
        headerSync().assertIsEnabled()
        headerPush().assertIsEnabled()
    }

    // --- token read again when the app comes back (same as iOS reloadTokenIfMissing) ---

    @Test
    fun tokenUnreadableAtStartIsReadAgainOnStart() {
        val tokens = MemTokenStore().apply { failLoad = true }
        val h = Harness(tokens = tokens)
        assertEquals(false, h.state.hasToken)
        assertEquals(UiMessage.Kind.ERROR, h.state.message?.kind)
        assertEquals(listOf(""), h.tokensSeen)

        h.state.onStart() // still unreadable: nothing changes
        assertEquals(false, h.state.hasToken)
        assertEquals(listOf(""), h.tokensSeen)

        tokens.failLoad = false
        h.state.onStart()
        assertTrue(h.state.hasToken)
        assertEquals(listOf("", "github_pat_x"), h.tokensSeen)
        assertNull(h.state.message) // the stale "could not be read" banner goes

        h.state.onStart() // token in place: no new client
        assertEquals(listOf("", "github_pat_x"), h.tokensSeen)
    }

    @Test
    fun noStoredTokenKeepsClientOnStart() {
        val h = Harness(tokens = MemTokenStore(token = null))
        h.state.onStart()
        assertEquals(false, h.state.hasToken)
        assertEquals(listOf(""), h.tokensSeen)
    }

    // --- 25.3: Edit for a revealed value -------------------------------------------

    private fun revealAndEdit(h: Harness) {
        openSecret()
        absent("Edit") // only while the value is revealed
        click("Reveal")
        seen("s3cret-value")
        click("Edit")
        assertEquals("Edit fills New value", "s3cret-value".length, draftLength())
        assertTrue(h.state.editFilled)
    }

    @Test
    fun editFillsNewValueAndHideDropsIt() {
        val h = show(joined())
        revealAndEdit(h)
        click("Hide")
        assertEquals("Hide drops the Edit draft", 0, draftLength())
        absent("Edit")
        assertTrue(!h.state.editFilled)
    }

    @Test
    fun editDraftDroppedOnAutoHide() {
        val h = show(joined())
        revealAndEdit(h)
        rule.mainClock.autoAdvance = false
        rule.mainClock.advanceTimeBy(29_000)
        assertEquals("still within 30 s", 12, draftLength())
        rule.mainClock.advanceTimeBy(2_000)
        absent("s3cret-value")
        assertEquals("the 30 s auto-hide drops the Edit draft", 0, draftLength())
        assertTrue(!h.state.editFilled)
    }

    @Test
    fun editDraftDroppedOnLockAndStop() {
        val h = show(joined())
        revealAndEdit(h)
        rule.runOnIdle { h.state.lock() }
        absent("s3cret-value")
        assertEquals("Lock drops the Edit draft", 0, draftLength())

        click("Reveal")
        click("Edit")
        assertEquals(12, draftLength())
        rule.runOnIdle { h.state.onStop() }
        assertEquals("stop drops the Edit draft", 0, draftLength())
    }

    @Test
    fun editedDraftSavesAndLeavingDropsIt() {
        val h = show(joined())
        revealAndEdit(h)
        click("Back")
        click("API_KEY")
        assertEquals("leaving the screen drops the Edit draft", 0, draftLength())
        click("Reveal")
        click("Edit")
        click("Save")
        assertEquals("s3cret-value", h.client.values["API_KEY"])
        assertEquals(0, draftLength())
    }

    /** A draft the user only typed keeps the rc2 behaviour: Hide does not drop it. */
    @Test
    fun typedDraftSurvivesHide() {
        show(joined())
        openSecret()
        rule.onNodeWithText("New value").performTextInput("v2")
        click("Reveal")
        click("Hide")
        assertEquals(2, draftLength())
    }

    // --- 25.3: Show QR -------------------------------------------------------------

    private fun includeToken() = rule.onNodeWithTag(INCLUDE_TOKEN_TAG).performScrollTo()

    @Test
    fun showQrIsRepoOnlyByDefaultAndTokenResetsOnReopen() {
        val h = show(joined())
        click("acme_vault")
        click("Show QR")
        rule.onNodeWithTag(REPO_QR_TAG).assertIsDisplayed()
        includeToken().assertIsOff()
        assertEquals("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault", h.state.qrLink)
        absent(QR_TOKEN_WARNING)

        includeToken().performClick()
        includeToken().assertIsOn()
        assertEquals("one fingerprint before the token shows", 1, (h.device as FakeDevice).confirms.size)
        assertEquals("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault&token=github_pat_x", h.state.qrLink)
        rule.onNodeWithText(QR_TOKEN_WARNING).assertExists()
        absent("github_pat_x", substring = true) // never shown as text

        click("Back")
        click("Show QR")
        includeToken().assertIsOff()
        assertTrue("off again on reopen", h.state.qrLink?.contains("token") == false)

        includeToken().performClick()
        includeToken().assertIsOn()
        rule.runOnIdle { h.state.onStop() }
        includeToken().assertIsOff()
        assertTrue("a stop drops the token", h.state.qrLink?.contains("token") == false)
    }

    /** The token leaves the app only after a fresh fingerprint: cancel or failure keeps the QR repo-only. */
    @Test
    fun showQrTokenNeedsFingerprint() {
        val device = FakeDevice().apply { confirmError = BiometricFailure(BiometricFailure.Kind.CANCELLED) }
        val h = show(Harness(device = device))
        click("acme_vault")
        click("Show QR")
        includeToken().performClick()
        seen("Fingerprint cancelled", substring = true)
        includeToken().assertIsOff()
        assertEquals(1, device.confirms.size)
        assertTrue(h.state.qrLink?.contains("token") == false)
        absent(QR_TOKEN_WARNING)
    }

    @Test
    fun showQrTokenFingerprintFailureStaysOff() {
        val device = FakeDevice().apply { confirmError = BiometricFailure(BiometricFailure.Kind.FAILED) }
        val h = show(Harness(device = device))
        click("acme_vault")
        click("Show QR")
        includeToken().performClick()
        seen("Fingerprint: authentication failed", substring = true)
        includeToken().assertIsOff()
        assertTrue(h.state.qrLink?.contains("token") == false)
    }

    @Test
    fun showQrWithoutTokenStaysRepoOnly() {
        val h = show(Harness(tokens = MemTokenStore(null)))
        click("acme_vault")
        click("Show QR")
        includeToken().performClick()
        seen("No GitHub token is stored on this phone", substring = true)
        includeToken().assertIsOff()
        assertTrue(h.state.qrLink?.contains("token") == false)
    }

    // --- review 25.4 app lows ----------------------------------------------------------

    /**
     * D-L1: a failed VaultStatus (e.g. the vault ID no longer matches) shows no code at all, never one silently
     * without the vault ID, and names the reason.
     */
    @Test
    fun showQrRefusedWhenTheVaultCheckFailed() {
        val h = joined()
        h.client.vaultStatusError = "signed vault: vault ID mismatch: this machine trusts AAAA, the vault is BBBB"
        show(h)
        h.state.open(Screen.Repo("acme_vault"))
        h.state.open(Screen.RepoQr("acme_vault"))
        rule.waitForIdle()
        assertNull("no code", h.state.qrLink)
        rule.onNodeWithTag(REPO_QR_TAG).assertDoesNotExist()
        rule.onNodeWithTag(REPO_QR_ERROR_TAG).assertIsDisplayed()
        seen("could not be checked", substring = true)
        seen("vault ID mismatch", substring = true)
        h.client.vaultStatusError = null
        rule.runOnIdle { h.state.back() }
        h.state.open(Screen.RepoQr("acme_vault"))
        rule.waitForIdle()
        assertEquals("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault", h.state.qrLink)
        assertNull(h.state.qrError)
    }

    /**
     * D-L2: the QR's token is stored only after the add succeeded. A QR whose vault ID does not match is not
     * added, and the stored token (and the Client) stay as they were.
     */
    @Test
    fun failedQrAddKeepsTheStoredToken() {
        val h = Harness()
        h.state.onScanned(SIGNED_WRONG_TOKEN_LINK)
        assertEquals(true, h.state.pendingLink?.hasToken)
        h.state.confirmLink()
        assertTrue(h.state.message?.text, h.state.message?.text?.contains("does not match") == true)
        assertEquals("the stored token is unchanged", "github_pat_x", h.tokens.token)
        assertEquals("the Client runs with the stored token again", "github_pat_x", h.tokensSeen.last())
        assertTrue(h.state.message?.text?.contains("SECRET123") == false)

        h.state.onScanned(SIGNED_TOKEN_LINK)
        h.state.confirmLink()
        assertEquals("github_pat_SECRET123", h.tokens.token)
        assertEquals("github_pat_SECRET123", h.tokensSeen.last())
    }

    /** D-L4: the Keys screen of another environment never shows the previous one's keys, while loading or after a failure. */
    @Test
    fun keysOfAnotherEnvNeverShowThePreviousKeys() {
        val h = joined()
        h.client.envs = """["prod","staging"]"""
        show(h)
        click("acme_vault"); click("web"); click("prod")
        seen("API_KEY")
        assertEquals(listOf("API_KEY", "DB_URL"), h.state.keys)
        click("Back")
        h.client.listKeysError = "network down"
        click("staging")
        seen("network down", substring = true)
        assertTrue("no keys of prod", h.state.keys.isEmpty())
        absent("API_KEY")
        rule.onNodeWithText("Copy as .env").assertIsNotEnabled()
    }

    /** D-L5: the Settings GitHub-token draft is dropped on stop, like the other secret drafts. */
    @Test
    fun settingsTokenDraftDroppedOnStop() {
        val h = show(Harness())
        click("Settings")
        rule.onNodeWithText("GitHub token").performTextInput("github_pat_typed")
        assertEquals(16, tokenDraftLength())
        rule.runOnIdle { h.state.onStop() }
        assertEquals("dropped on stop", 0, tokenDraftLength())
        assertEquals("nothing stored", "github_pat_x", h.tokens.token)
    }

    /** D-N5 / D-N6: a stop drops the .env check (its text is gone) and a scanned link waiting for Add. */
    @Test
    fun stopDropsDotEnvCheckAndScannedLink() {
        val h = joined()
        h.state.open(Screen.Repo("acme_vault"))
        val imp = Screen.ImportDotEnv("acme_vault", "web", "prod")
        h.state.open(imp)
        h.state.previewDotEnv(imp, "A=1")
        assertEquals(1, h.state.dotenvPreview?.count)
        h.state.onScanned(TOKEN_LINK)
        assertEquals(true, h.state.pendingLink?.hasToken)
        h.state.onStop()
        assertNull(h.state.dotenvPreview)
        assertNull(h.state.pendingLink)
        assertEquals("github_pat_x", h.tokens.token)
    }

    /**
     * D-L7: a failed VaultStatus forgets the cached signed/unsigned answer: a repo cached as unsigned that is
     * signed now is never listed through ListKeys without its markers.
     */
    @Test
    fun failedVaultStatusForgetsTheCachedKind() {
        val h = joined()
        val keys = Screen.Keys("acme_vault", "web", "prod")
        h.state.open(Screen.Repo("acme_vault"))
        h.state.open(Screen.Envs("acme_vault", "web"))
        h.state.open(keys)
        assertTrue("unsigned: ListKeys", "listKeysStatus" !in h.client.calls)
        h.state.back(); h.state.back()
        // Switched to signed elsewhere, and its status now fails on this phone.
        h.client.signedRepos["acme_vault"] = SIGNED_STATUS.copy(pinned = true)
        h.client.vaultStatusError = "network down"
        h.state.open(Screen.Repo("acme_vault")) // the failed status load
        h.client.vaultStatusError = null
        h.client.calls.clear()
        h.state.open(Screen.Envs("acme_vault", "web"))
        h.state.open(keys)
        assertTrue("asked again", "vaultStatus" in h.client.calls)
        assertTrue("signed now: ListKeysStatus (markers)", "listKeysStatus" in h.client.calls)
    }

    private fun tokenDraftLength(): Int = rule.onNode(hasSetTextAction() and hasText("GitHub token"))
        .fetchSemanticsNode().config[SemanticsProperties.EditableText].text.length

    /** Other git hosts have no QR: the link format is GitHub-only, so no host token goes into one. */
    @Test
    fun noShowQrForOtherHosts() {
        val client = FakeVaultClient().apply {
            repos = """[{"id":"gitlab.com_acme_vault","url":"https://gitlab.com/acme/vault.git","kind":"org"}]"""
        }
        show(Harness(client = client))
        click("gitlab.com_acme_vault")
        seen("Sync")
        absent("Show QR")
    }
}

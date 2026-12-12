package dev.vanlid.pqvolt.ui

import android.content.ClipboardManager
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.vault.DotEnvPreview
import dev.vanlid.pqvolt.vault.RemovalPlan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * 25.3 app gaps compared with the CLI (Robolectric, fake client): New project /
 * New environment, Rotate key (and resolving rotation pending), Remove machine,
 * Import .env / Copy as .env. The Go rules themselves are tested in pkg/mobile.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class GapsFlowsTest {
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
    private fun field(label: String) = rule.onNode(hasSetTextAction() and hasText(label))

    private fun joined(h: Harness = Harness()): Harness {
        h.ids.ids["acme_vault"] = MACHINE
        h.blobs.blobs["acme_vault"] = byteArrayOf(9, 9)
        h.client.machines = """[{"id":"$MACHINE","hostname":"Pixel","key_type":"p256","has_pq":true},""" +
            """{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":true}]"""
        return h
    }

    private fun openKeys(h: Harness): Harness {
        show(h)
        click("acme_vault"); click("web"); click("prod")
        return h
    }

    private fun gapCalls(h: Harness, vararg prefixes: String) =
        h.client.calls.filter { c -> prefixes.any { c.startsWith(it) } }

    // --- new project / environment ----------------------------------------------

    @Test
    fun newEnvironmentCreatesUnlocksPushesAndOpensKeys() {
        val h = joined()
        show(h)
        click("acme_vault"); click("web")
        click("New environment")
        field("Environment name").performTextInput("staging")
        click("Create environment")
        assertEquals(listOf("createEnvironment:web/staging:$MACHINE", "push"), gapCalls(h, "createEnvironment", "push"))
        assertEquals(Screen.Keys("acme_vault", "web", "staging"), h.state.screen)
        assertTrue(h.state.isUnlocked("acme_vault", "web", "staging"))
        seen("Created web/staging with a new key for this phone only; pushed")
        seen("Unlocked")
    }

    @Test
    fun newEnvironmentNameIsCheckedByGosRule() {
        val h = joined()
        show(h)
        click("acme_vault"); click("web")
        click("New environment")
        rule.onNodeWithText("Create environment").assertIsNotEnabled()
        field("Environment name").performTextInput("a/b")
        seen("an environment name cannot contain '/' or '\\'")
        rule.onNodeWithText("Create environment").assertIsNotEnabled()
        field("Environment name").performTextReplacement("qa")
        rule.onNodeWithText("Create environment").assertIsEnabled()
        click("Cancel")
        assertTrue(h.client.calls.none { it.startsWith("createEnvironment") })
    }

    @Test
    fun newProjectShowsTheSavedName() {
        val h = joined()
        show(h)
        click("acme_vault")
        click("New project")
        field("Project name").performTextInput("My App")
        seen("Saved as my-app")
        field("Environment name").assert(hasText("default"))
        click("Create project")
        assertTrue(h.client.calls.contains("createEnvironment:my-app/default:$MACHINE"))
        assertEquals(Screen.Keys("acme_vault", "my-app", "default"), h.state.screen)
    }

    @Test
    fun newProjectOnlyWhenJoinedAndInAnOrgVault() {
        show(Harness())
        click("acme_vault")
        absent("New project")
        absent("Machines")
    }

    @Test
    fun existingEnvironmentIsRefusedAndNothingPushed() {
        val h = joined()
        show(h)
        click("acme_vault"); click("web")
        click("New environment")
        field("Environment name").performTextInput("prod")
        click("Create environment")
        seen("already exists", substring = true)
        assertTrue("push" !in h.client.calls)
    }

    @Test
    fun createPushFailureKeepsPushNow() {
        val h = joined()
        h.client.pushError = "push: network is down"
        show(h)
        click("acme_vault"); click("web")
        click("New environment")
        field("Environment name").performTextInput("qa")
        click("Create environment")
        seen("Created web/qa with a new key for this phone only locally, push failed", substring = true)
        seen("Push now")
    }

    // --- rotate -------------------------------------------------------------------

    @Test
    fun rotateKeyAsksThenUnlocksRotatesAndPushes() {
        val h = openKeys(joined())
        click("Rotate key")
        seen("Rotate key?")
        assertTrue("asked first", h.client.calls.none { it.startsWith("rotate") })
        click("Rotate and push")
        assertEquals(listOf("unlock", "rotate:web/prod", "push"), gapCalls(h, "unlock", "rotate", "push"))
        seen("Rotated the key of web/prod; pushed")
    }

    @Test
    fun rotateKeyNowResolvesPending() {
        val h = joined()
        h.client.pending["acme_vault/web/prod"] =
            """{"pending":true,"removed":[{"machine_id":"oldie","removed_at":"2026-12-01T00:00:00Z","removed_by":"x"}]}"""
        openKeys(h)
        seen("Rotation pending: oldie", substring = true)
        click("Rotate key now")
        assertTrue("rotate:web/prod" in h.client.calls)
        absent("Rotation pending", substring = true)
    }

    // --- V15: remove repo -------------------------------------------------------------

    /** Two repos, this phone joined acme_vault (its sealing key exists). Repos are listed at start: set them first. */
    private fun twoRepos(): Harness {
        val c = FakeVaultClient()
        c.repos = """[{"id":"acme_vault","url":"https://github.com/acme/vault","kind":"org"},""" +
            """{"id":"acme_other","url":"https://github.com/acme/other","kind":"org"}]"""
        val h = joined(Harness(client = c))
        (h.device as FakeDevice).sealers += MACHINE
        return h
    }

    @Test
    fun removeRepoAsksFirstThenForgetsTheRepoAndThisPhonesKeys() {
        val h = twoRepos()
        show(h)
        click("acme_vault")
        click("Remove repo")
        seen("Remove acme_vault from this phone?")
        seen("pqvolt machine rm $MACHINE", substring = true)
        click("Cancel")
        assertTrue(h.client.calls.none { it.startsWith("removeRepo") })
        assertEquals(MACHINE, h.ids.ids["acme_vault"])
        click("Remove repo")
        click("Remove")
        assertEquals(listOf("removeRepo:acme_vault"), h.client.calls.filter { it.startsWith("removeRepo") })
        assertFalse("machine ID forgotten", "acme_vault" in h.ids.ids)
        assertFalse("sealed blob forgotten", "acme_vault" in h.blobs.blobs)
        assertFalse("sealing key deleted", MACHINE in (h.device as FakeDevice).sealers)
        assertEquals(Screen.Repos, h.state.screen)
        seen("Removed acme_vault from this phone", substring = true)
        assertEquals(listOf("acme_other"), h.state.repos.map { it.id })
        absent("acme_vault")
    }

    @Test
    fun removeRepoKeepsASealingKeyAnotherRepoUses() {
        val h = twoRepos()
        h.ids.ids["acme_other"] = MACHINE // the same machine name in both repos
        show(h)
        click("acme_vault")
        click("Remove repo")
        click("Remove")
        assertFalse("acme_vault" in h.ids.ids)
        assertTrue("acme_other still needs it", MACHINE in (h.device as FakeDevice).sealers)
    }

    @Test
    fun failedRemoveRepoKeepsThisPhonesKeys() {
        val h = twoRepos()
        h.client.removeRepoError = "remove repo acme_vault: permission denied"
        show(h)
        click("acme_vault")
        click("Remove repo")
        click("Remove")
        seen("permission denied", substring = true)
        assertEquals(MACHINE, h.ids.ids["acme_vault"])
        assertTrue(MACHINE in (h.device as FakeDevice).sealers)
    }

    // --- remove machine --------------------------------------------------------------

    private fun openMachines(h: Harness): Harness {
        show(h)
        click("acme_vault")
        click("Machines")
        return h
    }

    @Test
    fun removeMachineWithRotationIsTheDefault() {
        val h = openMachines(joined())
        seen("this phone")
        absent("Remove $MACHINE")
        click("Remove laptop")
        seen("Remove laptop?")
        seen("web/prod")
        rule.onNodeWithText("Rotate the keys (recommended)").assertIsOn()
        seen("rotated once", substring = true)
        assertTrue("confirm first", h.client.calls.none { it.startsWith("removeMachine:") })
        click("Remove")
        assertEquals(listOf("removeMachine:laptop:rotate=true:self=$MACHINE", "push"), gapCalls(h, "removeMachine:", "push"))
        seen("Removed laptop and rotated the key of web/prod; pushed")
        absent("Remove laptop")
        assertTrue(h.state.isUnlocked("acme_vault", "web", "prod"))
    }

    @Test
    fun removeMachineWithoutRotationWarns() {
        val h = openMachines(joined())
        click("Remove laptop")
        click("Rotate the keys (recommended)")
        rule.onNodeWithText("Rotate the keys (recommended)").assertIsOff()
        seen("NOT rotated", substring = true)
        click("Remove")
        assertTrue("removeMachine:laptop:rotate=false:self=$MACHINE" in h.client.calls)
        seen("Removed laptop without rotating (rotation pending); pushed")
        assertFalse(h.state.isUnlocked("acme_vault", "web", "prod"))
    }

    /**
     * Review 25.4 D-M1 (prompt counter): without rotation Go now unseals this phone's keys (one fingerprint, through
     * the device the app always passes), also when the environment is unlocked; with rotation of an unlocked
     * environment, none.
     */
    @Test
    fun removeWithoutRotationPromptsOnce() {
        val h = joined()
        h.client.unlock("acme_vault", "web", "prod", MACHINE, h.device, byteArrayOf(9, 9)) // the environment is unlocked
        openMachines(h)
        click("Remove laptop")
        click("Rotate the keys (recommended)")
        click("Remove")
        assertEquals("one fingerprint without rotation", 1, h.client.removePrompts)
        seen("Removed laptop without rotating (rotation pending); pushed")
    }

    @Test
    fun removeWithRotationOfUnlockedEnvNeedsNoPrompt() {
        val h = joined()
        h.client.unlock("acme_vault", "web", "prod", MACHINE, h.device, byteArrayOf(9, 9)) // the environment is unlocked
        openMachines(h)
        click("Remove laptop")
        click("Remove")
        assertEquals(0, h.client.removePrompts)
    }

    @Test
    fun removeRefusedPlanOffersOnlyClose() {
        val h = joined()
        h.client.removalPlan = """{"machine_id":"laptop","hostname":"mac","envs":[{"project":"web","env":"solo","label":"web/solo",""" +
            """"last_holder":true,"can_rotate":false}],"can_remove":false,"reason":"no other machine could open web/solo any more",""" +
            """"can_rotate":false,"rotate_reason":"","managed":true}"""
        openMachines(h)
        click("Remove laptop")
        seen("no other machine could open web/solo any more")
        absent("Remove")
        click("Close")
        assertTrue(h.client.calls.none { it.startsWith("removeMachine:") })
    }

    /** Q15 (full access required): no access to one of the machine's environments: refused, with or without rotation. */
    @Test
    fun removeWithoutAccessToEveryEnvIsRefused() {
        val h = joined()
        val reason = "this device has no access to web/lx, so it cannot remove this machine: " +
            "remove it from a device or computer with access to every environment it is in"
        h.client.removalPlan = """{"machine_id":"laptop","hostname":"mac","envs":[{"project":"web","env":"lx","label":"web/lx",""" +
            """"last_holder":false,"can_rotate":false}],"can_remove":false,"reason":"$reason","can_rotate":false,""" +
            """"rotate_reason":"","managed":true}"""
        openMachines(h)
        click("Remove laptop")
        seen(reason)
        absent("Rotate the keys (recommended)")
        absent("Remove")
        click("Close")
        assertTrue(h.client.calls.none { it.startsWith("removeMachine:") })
    }

    @Test
    fun removalPlanParsesGoJson() {
        val p = RemovalPlan.parse(
            """{"machine_id":"x1","hostname":"h","envs":[{"project":"demo","env":"prod","label":"demo/prod","last_holder":false,""" +
                """"can_rotate":true}],"can_remove":true,"reason":"","can_rotate":true,"rotate_reason":"","managed":true}""",
        )
        assertEquals(listOf("demo/prod"), p.envs)
        assertEquals(listOf("demo" to "prod"), p.refs)
        assertTrue(p.canRemove && p.canRotate && p.managed)
        assertEquals(DotEnvPreview(listOf("A"), listOf("B")), DotEnvPreview.parse("""{"new":["A"],"replace":["B"]}"""))
    }

    // --- .env -------------------------------------------------------------------------

    @Test
    fun importDotEnvChecksNamesThenImports() {
        val h = openKeys(joined())
        click("Import .env")
        rule.onNodeWithText("Check").assertIsNotEnabled()
        field(".env text").performTextInput("# pasted\nexport NEW_ONE=x\nAPI_KEY='y'")
        click("Check")
        seen("New: NEW_ONE")
        seen("Replaces: API_KEY")
        assertTrue("the check needs no unlock", "unlock" !in h.client.calls)
        click("Import 2 secret(s)")
        assertEquals(listOf("unlock", "importDotEnv:2"), gapCalls(h, "unlock", "importDotEnv"))
        assertEquals(Screen.Keys("acme_vault", "web", "prod"), h.state.screen)
        seen("Imported 2 secret(s) into web/prod locally, not pushed yet")
        rule.waitForIdle()
        assertTrue("NEW_ONE" in h.state.keys)
        assertEquals("x", h.client.values["NEW_ONE"])
    }

    @Test
    fun importErrorNeverEchoesTheText() {
        val h = openKeys(joined())
        click("Import .env")
        field(".env text").performTextInput("A=1\nsupersecretvalue")
        click("Check")
        seen("invalid format at line 2", substring = true)
        assertFalse("the message never echoes the text", h.state.message!!.text.contains("supersecret"))
        assertTrue(h.client.calls.none { it.startsWith("importDotEnv") })
    }

    @Test
    fun importTextDroppedOnStop() {
        val h = openKeys(joined())
        click("Import .env")
        field(".env text").performTextInput("A=1")
        rule.onNodeWithText("Check").assertIsEnabled()
        h.state.onStop()
        rule.waitForIdle()
        rule.onNodeWithText("Check").assertIsNotEnabled()
    }

    @Test
    fun copyDotEnvWarnsThenCopiesSensitiveClip() {
        val h = openKeys(joined())
        click("Copy as .env")
        seen("Copy as .env?")
        assertTrue("asked first", h.client.calls.none { it == "exportDotEnv" })
        click("Copy")
        assertEquals(listOf("unlock", "exportDotEnv"), gapCalls(h, "unlock", "exportDotEnv"))
        seen("Copied 2 secret(s) of web/prod as .env. The clipboard clears in 60 s.")
        absent("s3cret-value", substring = true)
        val cm = ApplicationProvider.getApplicationContext<android.content.Context>().getSystemService(ClipboardManager::class.java)
        val clip = cm.primaryClip!!
        assertEquals(SecretClipboard.LABEL, clip.description.label)
        assertEquals("API_KEY=s3cret-value\nDB_URL=v-DB_URL\n", clip.getItemAt(0).text.toString())
    }
}

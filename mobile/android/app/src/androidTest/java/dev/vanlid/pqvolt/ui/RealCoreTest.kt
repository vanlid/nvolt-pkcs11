package dev.vanlid.pqvolt.ui

import android.util.Base64
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.MainActivity
import dev.vanlid.pqvolt.vault.GoVaultClient
import java.io.File
import java.util.UUID
import java.util.zip.ZipInputStream
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The real MainActivity on the REAL Go core (gomobile Client) and a local
 * fixture vault (rc2 item 27 G): internal/tools/iosfixture -target android,
 * zipped into the test APK by the androidFixtureZip gradle task. The vault is
 * a bare git repo the fixture's app data already cloned via file://
 * (pkg/mobile serves it in-process, no network); this phone plays the fixture's machine "laptop" with a software
 * P-256 key and the "fake" sealer. Unlock, unwrap, decrypt and Lock are Go's;
 * StrongBox and the fingerprint prompt stay in the device test.
 */
@RunWith(AndroidJUnit4::class)
class RealCoreTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private lateinit var root: File
    private lateinit var fx: JSONObject
    private lateinit var repoId: String
    private var scenario: ActivityScenario<MainActivity>? = null

    @Before
    fun unpackFixture() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        root = File(ctx.cacheDir, "fixture-${UUID.randomUUID()}")
        // androidTest assets live in the test APK: the instrumentation's own context.
        InstrumentationRegistry.getInstrumentation().context.assets.open("fixture.zip").use { input ->
            ZipInputStream(input).use { zip ->
                while (true) {
                    val e = zip.nextEntry ?: break
                    val f = File(root, e.name).canonicalFile
                    require(f.path.startsWith(root.canonicalPath + File.separator)) { "zip entry outside root: ${e.name}" }
                    if (e.isDirectory) f.mkdirs() else {
                        f.parentFile?.mkdirs()
                        f.outputStream().use { zip.copyTo(it) }
                    }
                }
            }
        }
        fx = JSONObject(File(root, "fixture.json").readText())
        assertTrue(fx.getBoolean("test_only"))
    }

    @After
    fun tearDown() {
        scenario?.close()
        AppUnderTest.reset()
        root.deleteRecursively()
    }

    private fun b64(k: String): ByteArray = Base64.decode(fx.getString(k), Base64.DEFAULT)

    private fun launch() {
        launchApp(fx.getString("app_data"), fx.getString("repo_id"), fx.getString("repo_url"), "owner/vault.git")
        val machine = fx.getString("laptop_machine_id")
        rule.clickText(repoId)
        rule.waitText("Joined as $machine")
        rule.clickText(fx.getString("project"))
        rule.clickText(fx.getString("environment"))
    }

    /**
     * The fixture's app data has the repo already added (the core's
     * AddRepo accepts only github.com, so a file:// vault cannot be added
     * here). Its remote is the host path the fixture was made at: point it
     * at the bare repo unpacked here ([bare], relative to the fixture), so
     * Sync on opening works.
     */
    private fun launchApp(appData: String, id: String, hostUrl: String, bare: String) {
        val data = File(root, appData)
        repoId = id
        val url = "file://" + File(root, bare).absolutePath
        for (f in listOf(File(data, "repos.json"), File(data, "repos/$repoId/.git/config"))) {
            val text = f.readText()
            assertTrue("$f does not name $hostUrl", text.contains(hostUrl))
            f.writeText(text.replace(hostUrl, url))
        }
        assertTrue(GoVaultClient(data.path, "").listRepos().contains("\"$repoId\""))
        val machine = fx.getString("laptop_machine_id")
        scenario = AppUnderTest.launch(
            AppState(
                clientFactory = { token -> GoVaultClient(data.path, token) },
                device = SoftwareDevice(b64("laptop_p256_scalar_b64"), b64("laptop_p256_public_der_b64")),
                blobs = MemBlobStore().apply { blobs[repoId] = b64("laptop_sealed_blob_b64") },
                tokens = MemTokenStore(null),
                ids = MemMachineIdStore().apply { ids[repoId] = machine },
                hostTokens = MemHostTokenStore(),
            ),
        )
    }

    @Test
    fun revealOnRealCoreThenBackgroundLocks() {
        launch()
        val key = fx.getString("key")
        val expected = fx.getString("expected")
        rule.waitText("Locked")
        rule.clickText(key)
        rule.waitGone(expected)
        rule.clickText("Reveal")
        rule.waitText(expected) // Go Unlock (software key + fake sealer) + Reveal

        scenario!!.moveToState(Lifecycle.State.CREATED) // onStop: Go Lock
        scenario!!.moveToState(Lifecycle.State.RESUMED)
        rule.waitGone(expected)
        rule.clickText("Back")
        rule.waitText("Locked")

        rule.clickText(key)
        rule.clickText("Reveal")
        rule.waitText(expected) // unlocks again from the stored sealed blob
    }

    @Test
    fun lockButtonLocksTheEnvironment() {
        launch()
        val key = fx.getString("key")
        val expected = fx.getString("expected")
        rule.clickText(key)
        rule.clickText("Reveal")
        rule.waitText(expected)
        rule.clickText("Back")
        rule.waitText("Unlocked")
        rule.clickText("Lock")
        rule.waitText("Locked")
    }

    /**
     * S0 end to end: the fixture's clone of owner/rewrite.git pulled a commit
     * the remote then lost (force push). Go's Sync refuses ("history
     * rewritten"), the banner offers Review rewrite (not Discard), the dialog
     * lists Go's dropped commit; Cancel changes nothing, Accept (Go
     * AcceptRewrite) follows the remote and the vault still decrypts.
     */
    @Test
    fun rewrittenHistoryReviewAndAcceptOnRealCore() {
        launchApp(
            fx.getString("rewrite_app_data"), fx.getString("rewrite_repo_id"),
            fx.getString("rewrite_repo_url"), "owner/rewrite.git",
        )
        val branch = fx.getString("rewrite_branch")
        val dropped = fx.getString("rewrite_dropped")
        rule.clickText(repoId)
        rule.waitText("history rewritten", substring = true)
        rule.waitText("Review rewrite")
        rule.waitGone("Discard local changes")

        rule.clickText("Review rewrite")
        rule.waitText("Branch $branch")
        rule.waitText(dropped)
        rule.waitGone("not pushed will be discarded", substring = true)
        rule.clickText("Cancel")
        rule.waitGone("Accept rewritten history")
        rule.waitText("history rewritten", substring = true)

        rule.clickText("Review rewrite")
        rule.clickText("Accept rewritten history")
        rule.waitText("Now following the rewritten history of $branch")
        rule.waitGone("history rewritten", substring = true)

        rule.clickText(fx.getString("project"))
        rule.clickText(fx.getString("environment"))
        rule.clickText(fx.getString("key"))
        rule.clickText("Reveal")
        rule.waitText(fx.getString("expected"))
    }

    /**
     * 25.3 on the REAL Go core: New environment (Go checks this machine's record against the
     * software key + fake sealer, makes a key, pushes to the file:// vault), then Import .env
     * (Go's parser) and Copy as .env (Go's export).
     */
    @Test
    fun newEnvironmentImportAndCopyOnRealCore() {
        launch()
        rule.clickText("Back") // to the environments
        rule.clickText("New environment")
        rule.onNode(hasSetTextAction() and hasText("Environment name")).performTextInput("staging")
        rule.clickText("Create environment")
        rule.waitText("Created ${fx.getString("project")}/staging with a new key for this phone only; pushed")
        rule.waitText("Unlocked")
        rule.clickText("Import .env")
        rule.onNode(hasSetTextAction() and hasText(".env text")).performTextInput("# pasted\nexport NEW_ONE=\"a b\"\nOTHER='x'")
        rule.clickText("Check")
        rule.waitText("New: NEW_ONE, OTHER")
        rule.clickText("Import 2 secret(s)")
        rule.waitText("Imported 2 secret(s)", substring = true)
        rule.clickText("NEW_ONE")
        rule.clickText("Reveal")
        rule.waitText("a b")
        rule.clickText("Back")
        rule.clickText("Copy as .env")
        rule.clickText("Copy")
        rule.waitText("Copied 2 secret(s)", substring = true)
    }

    /**
     * S5 on the REAL Go core: the fixture's signed vault was added without its vault ID (as a manual add).
     * Opening it refuses ("confirm the vault ID first", Review vault ID, never Discard); the dialog shows Go's
     * short and full vault ID; Trust pins it (TrustVault); then Unlock (master and signing key from one
     * software unseal), verified Reveal, a signed Put and Push to the file:// remote. The host-side
     * verification of the push is internal/tools/iosfixture TestSignedFixtureTrustUnlockPutVerify; the QR path
     * needs a GitHub URL (SignedAppFlowsTest, fake client).
     */
    @Test
    fun signedVaultTrustAndPut() {
        launchApp(
            fx.getString("signed_app_data"), fx.getString("signed_repo_id"),
            fx.getString("signed_repo_url"), "owner/signed.git",
        )
        val short = fx.getString("signed_short")
        rule.clickText(repoId)
        rule.waitText("confirm the vault ID first", substring = true)
        rule.waitText("Review vault ID")
        rule.waitGone("Discard local changes")
        rule.clickText("Review vault ID")
        rule.waitText(short)
        rule.waitText(fx.getString("signed_vault_id"))
        rule.clickText("Trust this vault")
        rule.waitText("Trusted signed vault $short.")
        rule.waitText("Signed vault $short", substring = true)

        rule.clickText(fx.getString("project"))
        rule.clickText(fx.getString("environment"))
        rule.clickText(fx.getString("key"))
        rule.clickText("Reveal")
        rule.waitText(fx.getString("expected")) // verified and decrypted by the Go core
        rule.clickText("Back")
        rule.clickText("Add secret")
        rule.onNode(hasSetTextAction() and hasText("Name")).performTextInput("S5_NEW")
        rule.onNode(hasSetTextAction() and hasText("Value")).performTextInput("signed-from-the-app")
        rule.clickText("Save")
        rule.waitText("Saved S5_NEW locally, not pushed yet")
        rule.clickText("Push now")
        rule.waitText("Pushed")
    }

    /**
     * Review 25.4 on the REAL Go core: granting the fixture's joiner (not a member yet) vouches for it; the dialog
     * shows Go's v2 machine code (the one its device would show, from the fixture) and "Vouch and grant" passes it to
     * GrantSigned, which checks it against the machine file; then Push.
     */
    @Test
    fun signedVouchAndGrantWithTheCodeOnRealCore() {
        launchApp(
            fx.getString("signed_app_data"), fx.getString("signed_repo_id"),
            fx.getString("signed_repo_url"), "owner/signed.git",
        )
        val short = fx.getString("signed_short")
        val joiner = fx.getString("signed_joiner_id")
        val code = fx.getString("signed_joiner_code")
        rule.clickText(repoId)
        rule.clickText("Review vault ID")
        rule.clickText("Trust this vault")
        rule.waitText("Trusted signed vault $short.")
        rule.clickText(fx.getString("project"))
        rule.clickText(fx.getString("environment"))
        rule.clickText("Grant access")
        rule.clickText(joiner)
        rule.waitText(code) // ListAccess: the v2 code
        rule.clickText("Codes match, grant")
        rule.waitText("Vouch for $joiner?")
        rule.onNodeWithTag(VOUCH_CODE_TAG).assertTextEquals(code) // GrantInfo: the v2 code
        rule.onNodeWithTag(VOUCH_GRANT_TAG).performClick()
        rule.waitText("Granted $joiner on ${fx.getString("environment")} locally, not pushed yet")
        rule.clickText("Push now")
        rule.waitText("Pushed")
    }

    /**
     * S5 follow-up on the REAL Go core: New environment, Import .env and Rotate key in the signed fixture vault
     * (signed keyinfo, wraps and secrets; the signing key opened with the one software unseal), pushed to the
     * file:// remote, then read back.
     */
    @Test
    fun signedNewEnvironmentImportRotateOnRealCore() {
        launchApp(
            fx.getString("signed_app_data"), fx.getString("signed_repo_id"),
            fx.getString("signed_repo_url"), "owner/signed.git",
        )
        val short = fx.getString("signed_short")
        val project = fx.getString("project")
        rule.clickText(repoId)
        rule.clickText("Review vault ID")
        rule.clickText("Trust this vault")
        rule.waitText("Trusted signed vault $short.")
        rule.clickText(project)
        rule.clickText("New environment")
        rule.onNode(hasSetTextAction() and hasText("Environment name")).performTextInput("staging")
        rule.clickText("Create environment")
        rule.waitText("Created $project/staging with a new key for this phone only; pushed")
        rule.clickText("Import .env")
        rule.onNode(hasSetTextAction() and hasText(".env text")).performTextInput("SIGNED_ONE=a\nSIGNED_TWO=b")
        rule.clickText("Check")
        rule.waitText("New: SIGNED_ONE, SIGNED_TWO")
        rule.clickText("Import 2 secret(s)")
        rule.waitText("Imported 2 secret(s)", substring = true)
        rule.clickText("Rotate key")
        rule.clickText("Rotate and push")
        rule.waitText("Rotated the key of $project/staging; pushed")
        rule.clickText("SIGNED_ONE")
        rule.clickText("Reveal")
        rule.waitText("a")
    }
}

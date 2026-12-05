package dev.vanlid.pqvolt.ui

import android.util.Base64
import androidx.compose.ui.test.junit4.createEmptyComposeRule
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
 * a bare git repo opened via file:// (pkg/mobile serves it in-process, no
 * network); this phone plays the fixture's machine "laptop" with a software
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
        val data = File(root, "app-data").apply { mkdirs() }
        val url = "file://" + File(root, "owner/vault.git").absolutePath
        // Clone first (same data dir the app's Client opens).
        repoId = GoVaultClient(data.path, "").addRepo(url)
        val machine = fx.getString("laptop_machine_id")
        scenario = AppUnderTest.launch(
            AppState(
                clientFactory = { token -> GoVaultClient(data.path, token) },
                device = SoftwareDevice(b64("laptop_p256_scalar_b64"), b64("laptop_p256_public_der_b64")),
                blobs = MemBlobStore().apply { blobs[repoId] = b64("laptop_sealed_blob_b64") },
                tokens = MemTokenStore(null),
                ids = MemMachineIdStore().apply { ids[repoId] = machine },
            ),
        )
        rule.clickText(repoId)
        rule.waitText("Joined as $machine")
        rule.clickText(fx.getString("project"))
        rule.clickText(fx.getString("environment"))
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
}

package dev.vanlid.pqvolt.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.platform.app.InstrumentationRegistry
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.MainActivity
import dev.vanlid.pqvolt.NvoltApplication
import dev.vanlid.pqvolt.hw.P256
import dev.vanlid.pqvolt.vault.Device
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import javax.crypto.KeyAgreement
import mobile.ClassicalKey
import mobile.Sealer

/** Instrumented-test plumbing (rc2 item 27 G): the real MainActivity on a test [AppState]. */
object AppUnderTest {
    val app: NvoltApplication get() = ApplicationProvider.getApplicationContext()

    /** Starts [state] and launches MainActivity on it (NvoltApplication.stateOverride). */
    fun launch(state: AppState): ActivityScenario<MainActivity> {
        app.stateOverride = state
        state.start()
        return ActivityScenario.launch(MainActivity::class.java)
    }

    fun reset() {
        app.stateOverride = null
        SecretClipboard.clearAfterMillis = SecretClipboard.CLEAR_AFTER_MILLIS
    }

    /** Sets the primary clip as another app would (main thread). */
    fun setPrimaryClip(clip: ClipData) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            app.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        }
    }

    /** The current primary clip, read on the main thread (the app has input focus). */
    fun primaryClip(): ClipData? {
        var clip: ClipData? = null
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            clip = app.getSystemService(ClipboardManager::class.java).primaryClip
        }
        return clip
    }
}

const val WAIT_MS = 20_000L

/** For the clipboard: the read also needs MainActivity's window focus, which a system window can hold a while after an emulator boot. */
const val CLIP_WAIT_MS = 45_000L

/** Waits for [text] (state loads run on Dispatchers.IO, which the rule does not track). */
fun ComposeTestRule.waitText(text: String, substring: Boolean = false) {
    waitUntil(WAIT_MS) { onAllNodesWithText(text, substring = substring).fetchSemanticsNodes().isNotEmpty() }
}

fun ComposeTestRule.waitGone(text: String, substring: Boolean = false) {
    waitUntil(WAIT_MS) { onAllNodesWithText(text, substring = substring).fetchSemanticsNodes().isEmpty() }
}

fun ComposeTestRule.clickText(text: String) {
    waitText(text)
    onNodeWithText(text).performClick()
}

/**
 * Software stand-in for the StrongBox device (the emulator has none): a
 * software P-256 key and the identity sealer "fake" of internal/tools/iosfixture.
 * TEST ONLY.
 */
class SoftwareDevice(scalar: ByteArray, private val der: ByteArray) : Device {
    private val priv: PrivateKey = KeyFactory.getInstance("EC").generatePrivate(
        ECPrivateKeySpec(
            BigInteger(1, scalar),
            AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(ECParameterSpec::class.java)
            },
        ),
    )

    override val name = "Emulator"
    override fun publicDer(): ByteArray = der
    override fun hasSealer(machineId: String) = true
    override fun deleteSealer(machineId: String) = Unit

    override fun classicalKey(): ClassicalKey = object : ClassicalKey {
        override fun keyType(): String = "p256"
        override fun publicDER(): ByteArray = der
        override fun recover(ct: ByteArray): ByteArray = KeyAgreement.getInstance("ECDH").run {
            init(priv)
            doPhase(P256.publicKeyFromPoint(ct), true)
            generateSecret()
        }
    }

    override fun sealer(machineId: String): Sealer = object : Sealer {
        override fun name(): String = "fake"
        override fun seal(seed: ByteArray): ByteArray = seed.copyOf()
        override fun unseal(blob: ByteArray): ByteArray = blob.copyOf()
    }

    /** No fingerprint on the emulator: the confirmation succeeds. */
    override fun confirmUser(title: String) = Unit
}

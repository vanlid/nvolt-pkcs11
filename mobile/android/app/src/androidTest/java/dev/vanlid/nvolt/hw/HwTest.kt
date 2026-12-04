package dev.vanlid.nvolt.hw

import androidx.fragment.app.FragmentActivity
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.nvolt.MainActivity
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Device-only (Pixel with StrongBox). sealRoundTrip shows two biometric
 * prompts: touch the sensor for each.
 */
@RunWith(AndroidJUnit4::class)
class HwTest {
    private val ecAlias = "nvolt-ec-hwtest"
    private val sealMachine = "wvanl-pixel-hwtest"

    @After
    fun cleanup() {
        StrongBoxClassicalKey.delete(ecAlias)
        StrongBoxSealer.delete(sealMachine)
    }

    private fun be32(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return if (b.size >= 32) b.copyOfRange(b.size - 32, b.size) else ByteArray(32 - b.size) + b
    }

    @Test
    fun ecdhMatchesSoftware() {
        val hw = StrongBoxClassicalKey.getOrCreate(ecAlias)
        assertEquals("p256", hw.keyType())
        assertTrue(hw.machineId.matches(Regex("wvanl-pixel-[0-9a-f]{8}")))

        val soft = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val w = (soft.public as ECPublicKey).w
        val point = byteArrayOf(4) + be32(w.affineX) + be32(w.affineY)

        val hwPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(hw.publicDER()))
        val expected = KeyAgreement.getInstance("ECDH").run {
            init(soft.private)
            doPhase(hwPub, true)
            generateSecret()
        }
        assertArrayEquals(expected, hw.recover(point))
    }

    @Test
    fun sealRoundTrip() {
        var activity: FragmentActivity? = null
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity = it }
            val sealer = StrongBoxSealer.getOrCreate(sealMachine, Biometric({ activity }))
            assertEquals("strongbox", sealer.name())
            val seed = ByteArray(64) { it.toByte() }
            val blob = sealer.seal(seed)
            assertEquals(SealedBlob.IV_LEN + 64 + SealedBlob.TAG_LEN, blob.size)
            assertArrayEquals(seed, sealer.unseal(blob))
        }
    }
}

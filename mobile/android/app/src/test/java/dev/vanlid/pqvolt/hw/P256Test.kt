package dev.vanlid.pqvolt.hw

import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class P256Test {
    private fun keyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun be32(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return when {
            b.size == 32 -> b
            b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
            else -> ByteArray(32 - b.size) + b
        }
    }

    private fun point(pub: ECPublicKey) = byteArrayOf(4) + be32(pub.w.affineX) + be32(pub.w.affineY)

    @Test
    fun pointRoundTripsAndAgrees() {
        val a = keyPair()
        val b = keyPair()
        val peer = P256.publicKeyFromPoint(point(b.public as ECPublicKey))
        assertEquals((b.public as ECPublicKey).w, peer.w)

        fun ecdh(priv: java.security.PrivateKey, pub: java.security.PublicKey) =
            KeyAgreement.getInstance("ECDH").run { init(priv); doPhase(pub, true); generateSecret() }
        val viaPoint = ecdh(a.private, peer)
        assertEquals(32, viaPoint.size)
        assertArrayEquals(ecdh(b.private, a.public), viaPoint)
    }

    @Test
    fun rejectsMalformedPoints() {
        val good = point(keyPair().public as ECPublicKey)
        assertThrows(IllegalArgumentException::class.java) { P256.publicKeyFromPoint(good.copyOf(64)) }
        val compressed = good.copyOf().also { it[0] = 2 }
        assertThrows(IllegalArgumentException::class.java) { P256.publicKeyFromPoint(compressed) }
        val offCurve = good.copyOf().also { it[64] = (it[64].toInt() xor 1).toByte() }
        assertThrows(IllegalArgumentException::class.java) { P256.publicKeyFromPoint(offCurve) }
    }
}

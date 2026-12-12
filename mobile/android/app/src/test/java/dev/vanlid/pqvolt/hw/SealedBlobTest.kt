package dev.vanlid.pqvolt.hw

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SealedBlobTest {
    @Test
    fun joinIsIvThenCiphertext() {
        val iv = ByteArray(12) { it.toByte() }
        val ct = ByteArray(80) { (100 + it).toByte() }
        val blob = SealedBlob.join(iv, ct)
        assertEquals(92, blob.size)
        val (iv2, ct2) = SealedBlob.split(blob)
        assertArrayEquals(iv, iv2)
        assertArrayEquals(ct, ct2)
    }

    @Test
    fun joinRejectsWrongIvLength() {
        assertThrows(IllegalArgumentException::class.java) { SealedBlob.join(ByteArray(16), ByteArray(32)) }
    }

    @Test
    fun splitRejectsBlobWithoutRoomForTag() {
        // 12-byte IV + 16-byte GCM tag is the minimum (empty plaintext).
        SealedBlob.split(ByteArray(28))
        assertThrows(IllegalArgumentException::class.java) { SealedBlob.split(ByteArray(27)) }
        assertThrows(IllegalArgumentException::class.java) { SealedBlob.split(ByteArray(0)) }
    }
}

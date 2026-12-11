package dev.vanlid.pqvolt.hw

import org.junit.Assert.assertEquals
import org.junit.Test

/** Show QR's encoder, read back by the scanner's decoder (both ZXing core). */
class QrEncoderTest {
    @Test
    fun encodedLinkDecodes() {
        val text = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault&token=github_pat_ABC123"
        val m = QrEncoder.encode(text)
        val scale = 4
        val size = m.width * scale
        val y = ByteArray(size * size)
        for (r in 0 until size) for (c in 0 until size) {
            y[r * size + c] = (if (m[c / scale, r / scale]) 0x10 else 0xF0).toByte()
        }
        assertEquals(text, QrDecoder().decode(y, size, size, size))
    }
}

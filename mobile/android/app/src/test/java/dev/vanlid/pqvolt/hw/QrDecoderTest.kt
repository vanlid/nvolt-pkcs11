package dev.vanlid.pqvolt.hw

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** ZXing core round trip on a synthetic luminance plane (the camera itself cannot run on the JVM). */
class QrDecoderTest {
    private val text = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault&token=github_pat_ABC123"

    /** Renders [text] as a Y plane with [stride] >= width; dark modules = 0x10, light = 0xF0 (or swapped). */
    private fun plane(stride: Int, inverted: Boolean = false): Triple<ByteArray, Int, Int> {
        val size = 300
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val y = ByteArray(stride * size) { 0x55 }
        for (r in 0 until size) for (c in 0 until size) {
            val dark = m.get(c, r) != inverted
            y[r * stride + c] = (if (dark) 0x10 else 0xF0).toByte()
        }
        return Triple(y, size, size)
    }

    @Test
    fun decodesDarkOnLight() {
        val (y, w, h) = plane(stride = 320)
        assertEquals(text, QrDecoder().decode(y, 320, w, h))
    }

    @Test
    fun decodesLightOnDark() {
        val (y, w, h) = plane(stride = 300, inverted = true)
        assertEquals(text, QrDecoder().decode(y, 300, w, h))
    }

    @Test
    fun noQrGivesNull() {
        assertNull(QrDecoder().decode(ByteArray(100 * 100) { 0x7F }, 100, 100, 100))
    }
}

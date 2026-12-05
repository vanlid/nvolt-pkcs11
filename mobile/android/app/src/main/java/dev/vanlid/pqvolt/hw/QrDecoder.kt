package dev.vanlid.pqvolt.hw

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * QR decoding with the bundled ZXing core (no Play services / ML Kit). Input
 * is a camera frame's luminance (Y) plane. Both polarities are tried: the CLI
 * prints dark-on-light on a terminal, light-on-dark with NO_COLOR or when piped.
 * The decoded text is returned only (never logged): it may contain a token.
 */
class QrDecoder {
    private val reader = QRCodeReader()
    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    /** [y] holds [height] rows of [rowStride] bytes, of which the first [width] are pixels. */
    fun decode(y: ByteArray, rowStride: Int, width: Int, height: Int): String? {
        require(rowStride >= width && y.size >= rowStride * height) { "bad luminance plane" }
        val src = PlanarYUVLuminanceSource(y, rowStride, height, 0, 0, width, height, false)
        return decode(src) ?: decode(src.invert())
    }

    private fun decode(src: LuminanceSource): String? = try {
        reader.decode(BinaryBitmap(HybridBinarizer(src)), hints).text
    } catch (e: ReaderException) {
        null
    } finally {
        reader.reset()
    }
}

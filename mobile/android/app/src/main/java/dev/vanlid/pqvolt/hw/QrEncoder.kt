package dev.vanlid.pqvolt.hw

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/**
 * QR encoding with the bundled ZXing core (Show QR). Error correction M, as
 * the CLI's `pqvolt mobile link`; a quiet zone of 2 modules. The text is
 * never logged: it may contain a token.
 */
object QrEncoder {
    private val hints = mapOf(
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
        EncodeHintType.CHARACTER_SET to "UTF-8",
        EncodeHintType.MARGIN to 2,
    )

    /** The module matrix of [text] (one bit per module, quiet zone included). */
    fun encode(text: String): BitMatrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
}

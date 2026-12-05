package dev.vanlid.pqvolt.hw

/** The StrongBox sealer payload: 12-byte GCM IV followed by ciphertext||tag. */
object SealedBlob {
    const val IV_LEN = 12
    const val TAG_LEN = 16

    fun join(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == IV_LEN) { "GCM IV must be $IV_LEN bytes, got ${iv.size}" }
        return iv + ciphertext
    }

    /** Returns (iv, ciphertext||tag). */
    fun split(blob: ByteArray): Pair<ByteArray, ByteArray> {
        require(blob.size >= IV_LEN + TAG_LEN) { "sealed blob too short (${blob.size} bytes)" }
        return blob.copyOfRange(0, IV_LEN) to blob.copyOfRange(IV_LEN, blob.size)
    }
}

package dev.vanlid.nvolt.hw

import java.security.MessageDigest

/** The device's vault identity, derived from its hardware EC public key. */
object MachineId {
    const val PREFIX = "wvanl-pixel-"
    const val HOSTNAME = "Pixel"

    /** `wvanl-pixel-` + the first 8 lowercase hex chars of sha256(SPKI DER). */
    fun fromPublicDer(spkiDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        return PREFIX + digest.copyOf(4).joinToString("") { "%02x".format(it) }
    }
}

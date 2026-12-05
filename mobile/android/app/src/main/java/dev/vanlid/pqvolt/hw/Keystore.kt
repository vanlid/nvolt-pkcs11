package dev.vanlid.pqvolt.hw

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import java.security.ProviderException

internal const val ANDROID_KEYSTORE = "AndroidKeyStore"

internal fun androidKeyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

/** Runs a Keystore key generation, mapping a missing StrongBox to [HardwareUnavailable]. */
internal inline fun <T> strongBoxKeygen(what: String, gen: () -> T): T = try {
    gen()
} catch (e: StrongBoxUnavailableException) {
    throw HardwareUnavailable("StrongBox is not available on this device ($what)", e)
} catch (e: ProviderException) {
    // StrongBox refused the parameters (e.g. no AGREE_KEY support).
    throw HardwareUnavailable("StrongBox could not create the $what", e)
}

/** Refuses keys that are not StrongBox-backed (e.g. an older TEE key under our alias). */
internal fun requireStrongBox(info: KeyInfo, what: String) {
    if (info.securityLevel != KeyProperties.SECURITY_LEVEL_STRONGBOX) {
        throw HardwareUnavailable("the $what is not StrongBox-backed")
    }
}

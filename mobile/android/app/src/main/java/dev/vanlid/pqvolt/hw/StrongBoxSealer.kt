package dev.vanlid.pqvolt.hw

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import mobile.Sealer

/**
 * Seals the 64-byte ML-KEM seed with a StrongBox AES-256-GCM key that needs a
 * BIOMETRIC_STRONG authentication for every operation (timeout 0). Keystore
 * enforces that per-use auth on encryption as well as decryption for secret
 * keys, so both [seal] (at join) and [unseal] go through the prompt.
 * Payload = IV || ciphertext||tag (see [SealedBlob]); the core frames it.
 */
class StrongBoxSealer private constructor(
    private val alias: String,
    private val auth: CipherAuthenticator,
) : Sealer {

    override fun name(): String = NAME

    override fun seal(seed: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { initOrInvalidated { init(Cipher.ENCRYPT_MODE, key()) } }
        val authed = auth.authorize(cipher, "Protect this phone's vault key")
        val ct = authed.doFinal(seed)
        return SealedBlob.join(authed.iv, ct)
    }

    override fun unseal(blob: ByteArray): ByteArray {
        val (iv, ct) = SealedBlob.split(blob)
        val cipher = Cipher.getInstance(TRANSFORMATION).apply {
            initOrInvalidated { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(SealedBlob.TAG_LEN * 8, iv)) }
        }
        val authed = auth.authorize(cipher, "Unlock vault")
        return try {
            authed.doFinal(ct)
        } catch (e: AEADBadTagException) {
            throw IllegalStateException("sealed seed does not match this phone's sealing key", e)
        }
    }

    private fun key(): SecretKey =
        requireNotNull(androidKeyStore().getKey(alias, null) as SecretKey?) { "sealing key $alias is gone" }

    private inline fun initOrInvalidated(init: () -> Unit) = try {
        init()
    } catch (e: KeyPermanentlyInvalidatedException) {
        throw IllegalStateException("sealing key invalidated (biometric enrollment changed): join this phone again", e)
    }

    companion object {
        const val NAME = "strongbox"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"

        fun alias(machineId: String) = "nvolt-seal-$machineId"

        fun exists(machineId: String): Boolean = androidKeyStore().containsAlias(alias(machineId))

        /** Loads the sealing key for [machineId], generating it in StrongBox first. Throws [HardwareUnavailable]. */
        fun getOrCreate(machineId: String, auth: CipherAuthenticator): StrongBoxSealer {
            val alias = alias(machineId)
            val ks = androidKeyStore()
            if (ks.containsAlias(alias) && isPermanentlyInvalidated(ks.getKey(alias, null) as SecretKey)) {
                // New fingerprint enrolled: the old key can never be used again. Replace
                // it so a re-join can seal a fresh seed (the old sealed blob is dead anyway).
                ks.deleteEntry(alias)
            }
            if (!ks.containsAlias(alias)) {
                strongBoxKeygen("sealing key") {
                    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
                        init(
                            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                                .setKeySize(256)
                                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                                .setIsStrongBoxBacked(true)
                                .setUserAuthenticationRequired(true)
                                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                                .setInvalidatedByBiometricEnrollment(true)
                                .build(),
                        )
                        generateKey()
                    }
                }
            }
            val key = ks.getKey(alias, null) as SecretKey
            val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
            requireStrongBox(info, "sealing key")
            return StrongBoxSealer(alias, auth)
        }

        fun delete(machineId: String) = androidKeyStore().deleteEntry(alias(machineId))

        /** Cipher.init needs no auth for a per-use key, but fails once the key is invalidated. */
        private fun isPermanentlyInvalidated(key: SecretKey): Boolean = try {
            Cipher.getInstance(TRANSFORMATION).init(Cipher.ENCRYPT_MODE, key)
            false
        } catch (e: KeyPermanentlyInvalidatedException) {
            true
        }
    }
}

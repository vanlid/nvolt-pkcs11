package dev.vanlid.nvolt.hw

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement
import mobile.ClassicalKey

/**
 * The device's StrongBox P-256 key (PURPOSE_AGREE_KEY): the classical half of
 * the hybrid wrap. One per app install; the machine ID is derived from it.
 */
class StrongBoxClassicalKey private constructor(private val alias: String) : ClassicalKey {

    override fun keyType(): String = "p256"

    override fun publicDER(): ByteArray =
        requireNotNull(androidKeyStore().getCertificate(alias)) { "hardware key $alias is gone" }.publicKey.encoded

    /** ECDH of the hardware key with the core's 65-byte ephemeral point; a fresh 32-byte buffer. */
    override fun recover(ct: ByteArray): ByteArray {
        val peer = P256.publicKeyFromPoint(ct)
        val priv = requireNotNull(androidKeyStore().getKey(alias, null) as PrivateKey?) { "hardware key $alias is gone" }
        return KeyAgreement.getInstance("ECDH", ANDROID_KEYSTORE).run {
            init(priv)
            doPhase(peer, true)
            generateSecret()
        }
    }

    val machineId: String get() = MachineId.fromPublicDer(publicDER())

    companion object {
        const val ALIAS = "nvolt-ec-device"

        fun exists(alias: String = ALIAS): Boolean = androidKeyStore().containsAlias(alias)

        /** Loads the key, generating it in StrongBox on first use. Throws [HardwareUnavailable]. */
        fun getOrCreate(alias: String = ALIAS): StrongBoxClassicalKey {
            val ks = androidKeyStore()
            if (!ks.containsAlias(alias)) {
                strongBoxKeygen("device key") {
                    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
                        initialize(
                            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
                                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                                .setIsStrongBoxBacked(true)
                                .build(),
                        )
                        generateKeyPair()
                    }
                }
            }
            val priv = ks.getKey(alias, null) as PrivateKey
            val info = KeyFactory.getInstance(priv.algorithm, ANDROID_KEYSTORE).getKeySpec(priv, KeyInfo::class.java)
            requireStrongBox(info, "device key")
            return StrongBoxClassicalKey(alias)
        }

        fun delete(alias: String = ALIAS) = androidKeyStore().deleteEntry(alias)
    }
}

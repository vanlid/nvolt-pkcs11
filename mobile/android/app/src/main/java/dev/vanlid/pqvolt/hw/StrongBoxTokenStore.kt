package dev.vanlid.pqvolt.hw

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import dev.vanlid.pqvolt.vault.TokenStore
import dev.vanlid.pqvolt.vault.writeAtomic
import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * The GitHub token, AES-256-GCM encrypted with its own StrongBox key (no user
 * auth: the token only reaches GitHub, the vault needs the fingerprint).
 * [file] holds IV || ciphertext||tag. A missing StrongBox throws
 * [HardwareUnavailable] (no fallback).
 */
class StrongBoxTokenStore(private val file: File) : TokenStore {

    override fun load(): String? {
        if (!file.isFile) return null
        val (iv, ct) = SealedBlob.split(file.readBytes())
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(SealedBlob.TAG_LEN * 8, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    override fun save(token: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val ct = cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        writeAtomic(file, SealedBlob.join(cipher.iv, ct))
    }

    override fun clear() {
        file.delete()
    }

    private fun key(): SecretKey {
        val ks = androidKeyStore()
        if (!ks.containsAlias(ALIAS)) {
            strongBoxKeygen("token key") {
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
                    init(
                        KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                            .setKeySize(256)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setIsStrongBoxBacked(true)
                            .build(),
                    )
                    generateKey()
                }
            }
        }
        val key = ks.getKey(ALIAS, null) as SecretKey
        val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        requireStrongBox(info, "token key")
        return key
    }

    companion object {
        const val ALIAS = "nvolt-token"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}

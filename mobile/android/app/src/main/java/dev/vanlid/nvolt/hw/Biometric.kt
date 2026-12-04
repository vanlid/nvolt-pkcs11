package dev.vanlid.nvolt.hw

import android.os.Handler
import android.os.Looper
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.crypto.Cipher

/** Authorizes one Keystore cipher operation (per-use auth, timeout 0). */
fun interface CipherAuthenticator {
    /**
     * Returns [cipher] authorized for one doFinal, or throws
     * [BiometricFailure]. Blocks: never call it on the main thread.
     */
    fun authorize(cipher: Cipher, title: String): Cipher
}

/**
 * Shows a BIOMETRIC_STRONG [BiometricPrompt] bound to the cipher via
 * [BiometricPrompt.CryptoObject]. Go calls the Sealer on a background
 * thread; the prompt is posted to the main thread and the caller blocks until
 * the callback. [host] returns the resumed FragmentActivity to show the
 * prompt on (supplied by the UI), or null when none is in the foreground.
 */
class Biometric(
    private val host: () -> FragmentActivity?,
    private val timeoutSeconds: Long = 120,
) : CipherAuthenticator {

    override fun authorize(cipher: Cipher, title: String): Cipher {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "biometric prompt requested on the main thread: call the nvolt Client off the main thread"
        }
        val result = CompletableFuture<Cipher>()
        val main = Handler(Looper.getMainLooper())
        var prompt: BiometricPrompt? = null
        main.post {
            val activity = host()
            if (activity == null || activity.isFinishing || activity.isDestroyed) {
                result.completeExceptionally(BiometricFailure(BiometricFailure.Kind.UNAVAILABLE))
                return@post
            }
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    val c = r.cryptoObject?.cipher
                    if (c == null) {
                        result.completeExceptionally(BiometricFailure(BiometricFailure.Kind.FAILED))
                    } else {
                        result.complete(c)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    result.completeExceptionally(BiometricFailure.fromPromptError(errorCode))
                }
                // onAuthenticationFailed (finger not recognized): the prompt stays up for a retry.
            }
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            prompt = BiometricPrompt(activity, activity.mainExecutor, callback).also {
                it.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }
        }
        try {
            return result.get(timeoutSeconds, TimeUnit.SECONDS)
        } catch (e: TimeoutException) {
            main.post { prompt?.cancelAuthentication() }
            throw BiometricFailure(BiometricFailure.Kind.FAILED)
        } catch (e: ExecutionException) {
            throw e.cause as? BiometricFailure ?: BiometricFailure(BiometricFailure.Kind.FAILED)
        }
    }
}

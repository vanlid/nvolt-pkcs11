package dev.vanlid.pqvolt.hw

import android.os.Handler
import android.os.Looper
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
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

    override fun authorize(cipher: Cipher, title: String): Cipher =
        prompt(title, BiometricPrompt.CryptoObject(cipher)) { it.cryptoObject?.cipher }

    /**
     * A fresh BIOMETRIC_STRONG confirmation without a key operation: the same
     * prompt, for what would read the stored GitHub token out of the app (Show
     * QR with the token). Blocks (never on the main thread); throws
     * [BiometricFailure] on cancel or failure.
     */
    fun confirm(title: String) {
        prompt(title, null) { Unit }
    }

    /**
     * The app lock (rc1 A11): the same prompt, with the system's own screen-lock (PIN/pattern/password)
     * fallback, so a phone whose fingerprints are gone or locked out never locks the user out of the app. It
     * guards no key: vault unlocks stay BIOMETRIC_STRONG with a CryptoObject. Blocks (never on the main
     * thread); throws [BiometricFailure] on cancel or failure.
     */
    fun confirmDeviceOwner(title: String) {
        prompt(title, null, deviceCredential = true) { Unit }
    }

    private fun <T : Any> prompt(
        title: String,
        crypto: BiometricPrompt.CryptoObject?,
        deviceCredential: Boolean = false,
        onSuccess: (BiometricPrompt.AuthenticationResult) -> T?,
    ): T {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "biometric prompt requested on the main thread: call the pqvolt Client off the main thread"
        }
        val result = CompletableFuture<T>()
        val main = Handler(Looper.getMainLooper())
        val prompt = AtomicReference<BiometricPrompt?>(null)
        main.post {
            try {
                if (result.isDone) return@post // timed out or interrupted before we ran
                val activity = host()
                // BiometricPrompt commits a fragment: only on a resumed host whose state is not saved.
                if (activity == null || activity.isFinishing || activity.isDestroyed ||
                    !activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) ||
                    activity.supportFragmentManager.isStateSaved
                ) {
                    result.completeExceptionally(BiometricFailure(BiometricFailure.Kind.UNAVAILABLE))
                    return@post
                }
                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                        val c = onSuccess(r)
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
                    .apply {
                        if (deviceCredential) {
                            // No negative button with DEVICE_CREDENTIAL: the system shows "Use PIN" instead.
                            setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
                        } else {
                            setAllowedAuthenticators(BIOMETRIC_STRONG)
                            setNegativeButtonText("Cancel")
                        }
                    }
                    .build()
                prompt.set(
                    BiometricPrompt(activity, activity.mainExecutor, callback).also {
                        if (crypto != null) it.authenticate(info, crypto) else it.authenticate(info)
                    },
                )
            } catch (e: Exception) {
                // Never leave the Go thread waiting for a callback that cannot come.
                result.completeExceptionally(BiometricFailure(BiometricFailure.Kind.FAILED))
            }
        }
        try {
            return result.get(timeoutSeconds, TimeUnit.SECONDS)
        } catch (e: TimeoutException) {
            result.completeExceptionally(BiometricFailure(BiometricFailure.Kind.TIMEOUT))
            main.post { prompt.get()?.cancelAuthentication() }
            throw BiometricFailure(BiometricFailure.Kind.TIMEOUT)
        } catch (e: InterruptedException) {
            result.completeExceptionally(BiometricFailure(BiometricFailure.Kind.CANCELLED))
            main.post { prompt.get()?.cancelAuthentication() }
            Thread.currentThread().interrupt()
            throw BiometricFailure(BiometricFailure.Kind.CANCELLED)
        } catch (e: ExecutionException) {
            throw e.cause as? BiometricFailure ?: BiometricFailure(BiometricFailure.Kind.FAILED)
        }
    }
}

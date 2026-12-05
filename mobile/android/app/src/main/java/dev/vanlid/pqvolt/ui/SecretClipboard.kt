package dev.vanlid.pqvolt.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.annotation.VisibleForTesting
import java.security.MessageDigest

/**
 * The only way a secret reaches the clipboard (rc2 item 27 G: parity with
 * iOS's 60 s expiry). The clip is flagged sensitive (EXTRA_IS_SENSITIVE,
 * API 33+ = minSdk: no clipboard preview) and removed [clearAfterMillis]
 * after the copy, but ONLY if the clipboard still holds that clip (label
 * [LABEL] and the same text, compared by SHA-256): a clip another app set
 * meanwhile is never touched.
 *
 * Android 10+ lets only the focused app read the clipboard. If the timer
 * fires while pqvolt is in the background the check cannot run, so it waits
 * until the app has window focus again ([onWindowFocus]); until then the
 * clip stays (Android 13+ also clears it itself after about an hour).
 */
object SecretClipboard {
    const val LABEL = "pqvolt secret"
    const val CLEAR_AFTER_MILLIS = 60_000L

    /** Instrumented tests shorten it; the app never changes it. */
    @VisibleForTesting
    @Volatile
    var clearAfterMillis: Long = CLEAR_AFTER_MILLIS

    private val handler = Handler(Looper.getMainLooper())
    private var timer: Runnable? = null
    // Main thread only.
    private var copiedHash: ByteArray? = null
    private var expiresAt = 0L

    fun copy(context: Context, value: String) {
        val app = context.applicationContext
        val clip = ClipData.newPlainText(LABEL, value).apply {
            description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        app.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        val hash = sha256(value)
        val delay = clearAfterMillis
        handler.post {
            timer?.let { handler.removeCallbacks(it) }
            copiedHash = hash
            expiresAt = SystemClock.elapsedRealtime() + delay
            val r = Runnable { tryClear(app) }
            timer = r
            handler.postDelayed(r, delay)
        }
    }

    /** MainActivity calls this when it gains window focus: a check that was due in the background runs now. */
    fun onWindowFocus(context: Context) {
        if (copiedHash != null && SystemClock.elapsedRealtime() >= expiresAt) tryClear(context.applicationContext)
    }

    private fun tryClear(context: Context) {
        timer = null
        val ours = copiedHash ?: return
        val cm = context.getSystemService(ClipboardManager::class.java)
        val clip = try {
            cm.primaryClip
        } catch (e: SecurityException) {
            null
        }
        // Empty, or not readable (background; hasPrimaryClip is restricted the
        // same way, so the two cannot be told apart): check again on focus.
        // A pending check on an empty clipboard is harmless.
        if (clip == null) return
        copiedHash = null // read it: decided now, either way
        val text = if (clip.itemCount > 0) clip.getItemAt(0).text?.toString() else null
        if (clip.description.label == LABEL && text != null && MessageDigest.isEqual(sha256(text), ours)) {
            try {
                cm.clearPrimaryClip()
            } catch (e: SecurityException) {
                // Nothing more to do; Android 13+ clears it after about an hour.
            }
        }
    }

    private fun sha256(s: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
}

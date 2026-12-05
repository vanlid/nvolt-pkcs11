package dev.vanlid.pqvolt.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import androidx.annotation.VisibleForTesting

/**
 * The only way a secret reaches the clipboard (rc2 item 27 G: parity with
 * iOS's 60 s expiry). The clip is flagged sensitive (no clipboard preview)
 * and cleared [clearAfterMillis] after the copy.
 *
 * At expiry: if the app can read the clip description (foreground) it
 * clears only its own clip (label [LABEL]); in the background Android 10+
 * hides the description, so it clears unconditionally: a secret left on the
 * clipboard is worse than losing something copied elsewhere in that minute.
 */
object SecretClipboard {
    const val LABEL = "pqvolt secret"
    const val CLEAR_AFTER_MILLIS = 60_000L

    /** Instrumented tests shorten it; the app never changes it. */
    @VisibleForTesting
    @Volatile
    var clearAfterMillis: Long = CLEAR_AFTER_MILLIS

    private val handler = Handler(Looper.getMainLooper())
    private var pending: Runnable? = null

    fun copy(context: Context, value: String) {
        val app = context.applicationContext
        val clip = ClipData.newPlainText(LABEL, value).apply {
            description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        }
        app.getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        handler.post {
            pending?.let { handler.removeCallbacks(it) }
            val r = Runnable { clear(app) }
            pending = r
            handler.postDelayed(r, clearAfterMillis)
        }
    }

    private fun clear(context: Context) {
        pending = null
        val cm = context.getSystemService(ClipboardManager::class.java)
        val label = try {
            cm.primaryClipDescription?.label
        } catch (e: SecurityException) {
            null
        }
        // null: not readable from the background (or already empty): clear anyway.
        if (label == null || label == LABEL) {
            try {
                cm.clearPrimaryClip()
            } catch (e: SecurityException) {
                // Nothing more to do; Android 13+ clears it after about an hour.
            }
        }
    }
}

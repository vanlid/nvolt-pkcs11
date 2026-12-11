package dev.vanlid.pqvolt

import android.os.Bundle
import android.view.View
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import dev.vanlid.pqvolt.ui.NvoltRoot
import dev.vanlid.pqvolt.ui.SecretClipboard
import java.lang.ref.WeakReference

/**
 * The only activity. A FragmentActivity so it can host BiometricPrompt. The
 * whole window is FLAG_SECURE (no screenshots, blank in recents) and out of
 * autofill; onStop
 * zeroes the Client's master keys and drops any shown value.
 */
class MainActivity : FragmentActivity() {
    private val app get() = application as NvoltApplication

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // No autofill service sees or offers to save anything typed here (secret
        // values, the GitHub token); the other fields (repo URL, names) have
        // nothing worth autofilling either.
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        super.onCreate(savedInstanceState)
        app.host = WeakReference(this)
        setContent { NvoltRoot(app.state) }
    }

    override fun onStart() {
        super.onStart()
        app.host = WeakReference(this)
        app.state.onStart()
    }

    /** Resumed: a prompt can be shown now (the app lock's one automatic prompt, rc1 A11). */
    override fun onResume() {
        super.onResume()
        app.host = WeakReference(this)
        app.state.appLock.onResume()
    }

    /** A copied secret whose 60 s ran out in the background is checked (and cleared if still ours) now. */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) SecretClipboard.onWindowFocus(this)
    }

    override fun onStop() {
        app.state.onStop()
        super.onStop()
    }

    override fun onDestroy() {
        if (app.host?.get() === this) app.host = null
        super.onDestroy()
    }
}

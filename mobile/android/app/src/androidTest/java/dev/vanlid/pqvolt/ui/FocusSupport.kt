package dev.vanlid.pqvolt.ui

import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import dev.vanlid.pqvolt.MainActivity

/**
 * MainActivity's window focus for the clipboard tests (Android 10+: only the
 * focused app reads the clipboard, and SecretClipboard's expiry check reads
 * it).
 *
 * CI runs 47530719410 and 47554441841: on some emulator boots MainActivity
 * was RESUMED and "Displayed" but never got window focus, in every test and
 * again in the retried run (a new app process), while `dumpsys window`
 * showed the launcher focused before the tests and the app logged
 * "SurfaceComposerClient: Sync transaction timed out waiting for commit
 * callback". So the state is per boot and system-side: the new window never
 * becomes visible to InputDispatcher (its focus request stays NOT_VISIBLE),
 * which fits a window/shell transition that never finishes. WindowManager's
 * mCurrentFocus alone does not show it; InputDispatcher's focus and the
 * input_focus events (with their reason) do, so [diagnostics] logs those.
 *
 * [ensure] waits for focus and otherwise tries what a user would: wake +
 * dismiss keyguard + close system dialogs, then a fresh transition
 * (background and back). Restarting the launcher or SystemUI is left to
 * scripts/android-emulator-tests.sh before the tests: done here, with
 * MainActivity up, an `am crash com.android.systemui` cost MainActivity its
 * focus and broke the following tests on the local emulator. Product code
 * is not involved: the test still needs real window focus and the real
 * clipboard.
 */
object Focus {
    private const val TAG = "pqvoltFocus"

    fun has(scenario: ActivityScenario<MainActivity>): Boolean {
        var focused = false
        scenario.onActivity { focused = it.hasWindowFocus() }
        return focused
    }

    /** Runs [cmd] as the shell user (UiAutomation) and returns its stdout. */
    fun shell(cmd: String): String {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(cmd)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).use { it.readBytes().toString(Charsets.UTF_8) }
    }

    /** Who has focus per WindowManager and per InputDispatcher, and why (input_focus events). */
    fun diagnostics(): String = buildString {
        fun section(title: String, cmd: String, max: Int = 25, last: Boolean = false, keep: (String) -> Boolean) {
            append("## ").append(title).append('\n')
            val lines = try {
                shell(cmd).lines().filter(keep)
            } catch (e: Exception) {
                listOf("($cmd failed: $e)")
            }
            (if (last) lines.takeLast(max) else lines.take(max)).forEach { append("  ").append(it.trim().take(300)).append('\n') }
        }
        section("dumpsys window", "dumpsys window") {
            Regex("mCurrentFocus|mFocusedApp|mFocusedWindow|mObscuringWindow|mInputMethodWindow").containsMatchIn(it)
        }
        var inFocus = false
        section("dumpsys input (dispatcher focus)", "dumpsys input") { l ->
            val t = l.trim()
            if (t.startsWith("FocusedApplications") || t.startsWith("FocusedWindows") || t.startsWith("FocusRequests")) {
                inFocus = true
            } else if (t.endsWith(":") && !t.startsWith("displayId")) {
                inFocus = false
            }
            inFocus
        }
        section("input_focus / wm events (last)", "logcat -d -b events -t 600", max = 30, last = true) {
            Regex("input_focus|wm_focus|wm_set_resumed|wm_on_top_resumed").containsMatchIn(it)
        }
        section("activities", "dumpsys activity activities") {
            Regex("topResumedActivity|ResumedActivity|isSleeping").containsMatchIn(it)
        }
        section("power", "dumpsys power") { Regex("mWakefulness=|Display Power").containsMatchIn(it) }
    }

    /**
     * Waits until MainActivity has window focus; if it does not within
     * [quietMs], logs [diagnostics] and tries the remedies in order. Call it
     * while nothing is revealed (the background remedy runs onStop, which
     * locks and drops a revealed value). Returns "" when focus came without
     * help, else a note on what it took (or the diagnostics if nothing
     * helped) for the failure message of a later step.
     */
    fun ensure(rule: ComposeTestRule, scenario: ActivityScenario<MainActivity>, quietMs: Long = 10_000): String {
        if (waitFor(rule, scenario, quietMs)) return ""
        val before = diagnostics()
        Log.w(TAG, "MainActivity has no window focus after $quietMs ms:\n$before")
        val remedies = listOf<Pair<String, () -> Unit>>(
            "wake, dismiss keyguard, close system dialogs" to {
                shell("input keyevent KEYCODE_WAKEUP")
                shell("wm dismiss-keyguard")
                shell("am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS")
            },
            "background and back to the front" to {
                scenario.moveToState(Lifecycle.State.CREATED)
                scenario.moveToState(Lifecycle.State.RESUMED)
            },
        )
        for ((what, remedy) in remedies) {
            Log.w(TAG, "remedy: $what")
            try {
                remedy()
            } catch (e: Throwable) {
                Log.w(TAG, "remedy failed: $what", e)
            }
            if (waitFor(rule, scenario, 20_000)) {
                Log.w(TAG, "window focus after: $what")
                return "window focus came only after: $what; before it:\n$before"
            }
        }
        val after = diagnostics()
        Log.w(TAG, "no window focus after every remedy:\n$after")
        return "no window focus after every remedy; before them:\n$before\nafter them:\n$after"
    }

    private fun waitFor(rule: ComposeTestRule, scenario: ActivityScenario<MainActivity>, ms: Long): Boolean = try {
        rule.waitUntil(ms) { has(scenario) }
        true
    } catch (e: ComposeTimeoutException) {
        false
    }
}

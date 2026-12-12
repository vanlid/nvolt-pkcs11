package dev.vanlid.pqvolt

import android.content.Context
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.vanlid.pqvolt.hw.BiometricFailure
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The app lock's texts (the same meaning on iOS, which says "Face ID"). */
object AppLockText {
    const val TOGGLE = "Lock app with fingerprint"
    const val FOOTER = "Asks for your fingerprint when pqvolt opens and after 1 minute in the background, before any repo, " +
        "project, environment or key name is shown. Unlocking an environment still asks for its own fingerprint."
    const val TITLE = "Unlock pqvolt"
    const val ENABLE_TITLE = "Turn on the app lock"
    const val LOCKED = "pqvolt is locked"
    const val UNLOCK_BUTTON = "Unlock"
    fun failed(why: String) = "Not unlocked: $why"
    fun notEnabled(why: String) = "The app lock stays off: $why"
}

/** Where the setting lives: the app's usual preferences. Only a Boolean, never a secret. */
interface AppLockStore {
    var enabled: Boolean
}

class PrefsAppLockStore(context: Context) : AppLockStore {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
    override var enabled: Boolean
        get() = prefs.getBoolean("app_lock", false)
        set(value) { prefs.edit().putBoolean("app_lock", value).apply() }
}

class MemAppLockStore(override var enabled: Boolean = false) : AppLockStore

/** The system prompt that unlocks the app. Blocks (never on the main thread); throws [BiometricFailure]. */
fun interface AppLockAuth {
    fun authenticate(title: String)
}

/**
 * Optional app lock (rc1 A11): off by default. On: the app is locked when the process starts and again after
 * [GRACE_MS] in the background (stopped); while locked [locked] makes the UI show only the lock screen with
 * Unlock. The first resume after a lock asks once on its own; after a cancel or failure only Unlock asks again.
 *
 * It stores nothing but the on/off setting and does not unlock any environment: vault unlocks keep their own
 * fingerprint prompt (their StrongBox key is per-use, bound to the cipher).
 */
class AppLock(
    private val store: AppLockStore,
    private val auth: AppLockAuth,
    private val main: CoroutineContext,
    private val io: CoroutineContext,
    /** Monotonic, counts deep sleep too. */
    private val now: () -> Long = SystemClock::elapsedRealtime,
) {
    private val scope = CoroutineScope(SupervisorJob() + main)

    var enabled by mutableStateOf(runCatching { store.enabled }.getOrDefault(false)); private set
    var locked by mutableStateOf(enabled); private set
    /** The prompt is up. */
    var prompting by mutableStateOf(false); private set
    /** Why the last unlock failed (lock screen); null after a cancel or success. */
    var failure by mutableStateOf<String?>(null); private set
    /** Why turning it on failed (Settings). */
    var settingMessage by mutableStateOf<String?>(null); private set

    /** The next resume asks on its own (after a lock); cleared when asked. */
    private var promptPending = enabled
    /** When the activity stopped; null while started. */
    private var stoppedAt: Long? = null

    /** Activity stopped (background, screen off; also the screen-lock credential activity of our own prompt). */
    fun onStop() {
        if (enabled && stoppedAt == null) stoppedAt = now()
    }

    /** Activity started: locked before the first frame when it was away for [GRACE_MS] or more. */
    fun onStart() {
        val since = stoppedAt ?: return
        stoppedAt = null
        if (!enabled) return
        val away = now() - since
        if (away < 0 || away >= GRACE_MS) {
            locked = true
            promptPending = true
            failure = null
        }
    }

    /** Activity resumed (a prompt can be shown now): the one automatic prompt after a lock. */
    fun onResume() {
        if (!locked || !promptPending || prompting) return
        promptPending = false
        unlock()
    }

    /** The lock screen's Unlock button (and the automatic prompt). */
    fun unlock() {
        if (!locked || prompting) return
        prompting = true
        scope.launch {
            try {
                withContext(io) { auth.authenticate(AppLockText.TITLE) }
                locked = false
                failure = null
            } catch (e: Exception) {
                failure = reason(e)?.let(AppLockText::failed)
            } finally {
                prompting = false
            }
        }
    }

    /**
     * Settings switch. On: one prompt first (it must work before the app can lock itself); on cancel or failure
     * it stays off and says why. Off: no prompt (the app is unlocked already).
     */
    fun setLockEnabled(on: Boolean) {
        settingMessage = null
        if (!on) {
            enabled = false
            store.enabled = false
            locked = false
            promptPending = false
            stoppedAt = null
            return
        }
        if (enabled || prompting) return
        prompting = true
        scope.launch {
            try {
                withContext(io) { auth.authenticate(AppLockText.ENABLE_TITLE) }
                store.enabled = true
                enabled = true
            } catch (e: Exception) {
                settingMessage = AppLockText.notEnabled(reason(e) ?: "cancelled")
            } finally {
                prompting = false
            }
        }
    }

    companion object {
        /** About a minute in the background. */
        const val GRACE_MS = 60_000L

        /** Our fixed wording ([BiometricFailure]'s, without its prefix); null for a cancel. */
        fun reason(e: Exception): String? {
            val f = e as? BiometricFailure ?: return "failed"
            if (f.kind == BiometricFailure.Kind.CANCELLED) return null
            return f.message.orEmpty().removePrefix("biometric:").trim()
        }

        /** Tests and screens without the app lock: off, never prompts. */
        fun disabled(main: CoroutineContext, io: CoroutineContext) = AppLock(
            store = MemAppLockStore(false),
            auth = { throw BiometricFailure(BiometricFailure.Kind.UNAVAILABLE) },
            main = main,
            io = io,
        )
    }
}

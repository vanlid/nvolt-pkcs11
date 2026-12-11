package dev.vanlid.pqvolt.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.AppLock
import dev.vanlid.pqvolt.AppLockAuth
import dev.vanlid.pqvolt.AppLockText
import dev.vanlid.pqvolt.MemAppLockStore
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.hw.BiometricFailure
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** Counts prompts (titles); [error] makes them fail. */
class FakeAppLockAuth(var error: Exception? = null) : AppLockAuth {
    val titles = mutableListOf<String>()
    override fun authenticate(title: String) {
        titles += title
        error?.let { throw it }
    }
}

/**
 * Settings > Lock app with fingerprint (rc1 A11): off by default; on = locked at process start and after a
 * minute stopped, one automatic prompt per lock (on resume), cancel keeps the lock screen. The real
 * BiometricPrompt (with the screen-lock fallback) is a device step (checklist-d.md).
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class AppLockFlowsTest {
    @get:Rule
    val rule = createComposeRule()

    private var clock = 1_000_000L

    private class Setup(enabled: Boolean, val auth: FakeAppLockAuth, clock: () -> Long) {
        val store = MemAppLockStore(enabled)
        val lock = AppLock(store, auth, Dispatchers.Unconfined, Dispatchers.Unconfined, clock)
        val h = Harness(appLock = lock)
    }

    private fun show(enabled: Boolean, auth: FakeAppLockAuth = FakeAppLockAuth()): Setup {
        val s = Setup(enabled, auth) { clock }
        rule.setContent { NvoltRoot(s.h.state) }
        rule.waitForIdle()
        return s
    }

    private fun unlockButton() = rule.onNodeWithTag(APP_UNLOCK_TAG)

    /** Stopped for [ms], then started and resumed (as MainActivity calls them). */
    private fun away(s: Setup, ms: Long) {
        s.h.state.onStop()
        clock += ms
        s.h.state.onStart()
        s.lock.onResume()
        rule.waitForIdle()
    }

    @Test
    fun offByDefaultShowsReposAndNeverPrompts() {
        val s = show(enabled = false)
        rule.onNodeWithText("acme_vault").assertIsDisplayed()
        unlockButton().assertDoesNotExist()
        away(s, 3_600_000)
        rule.onNodeWithText("acme_vault").assertIsDisplayed()
        assertEquals(emptyList<String>(), s.auth.titles)
        assertFalse("prefs default", MemAppLockStore().enabled)
    }

    @Test
    fun lockedAtStartUntilThePromptSucceeds() {
        val s = show(enabled = true)
        unlockButton().assertIsDisplayed()
        rule.onNodeWithText(AppLockText.LOCKED).assertIsDisplayed()
        rule.onNodeWithText("acme_vault").assertDoesNotExist()
        s.lock.onResume()
        rule.waitForIdle()
        assertEquals(listOf(AppLockText.TITLE), s.auth.titles)
        rule.onNodeWithText("acme_vault").assertIsDisplayed()
        unlockButton().assertDoesNotExist()
        // Another resume (e.g. after a dialog): no second prompt.
        s.lock.onResume()
        assertEquals(1, s.auth.titles.size)
    }

    @Test
    fun cancelKeepsTheLockScreenWithoutALoop() {
        val s = show(enabled = true, auth = FakeAppLockAuth(BiometricFailure(BiometricFailure.Kind.CANCELLED)))
        s.lock.onResume()
        rule.waitForIdle()
        unlockButton().assertIsDisplayed()
        rule.onNodeWithText("acme_vault").assertDoesNotExist()
        assertNull("a cancel shows no error", s.lock.failure)
        s.lock.onResume()
        assertEquals("one automatic prompt per lock", 1, s.auth.titles.size)
        s.auth.error = null
        unlockButton().performClick()
        rule.waitForIdle()
        assertEquals(2, s.auth.titles.size)
        rule.onNodeWithText("acme_vault").assertIsDisplayed()
    }

    @Test
    fun failureIsShownAndStaysLocked() {
        val s = show(enabled = true, auth = FakeAppLockAuth(BiometricFailure(BiometricFailure.Kind.LOCKOUT)))
        s.lock.onResume()
        rule.waitForIdle()
        rule.onNodeWithText(AppLockText.failed("locked out, try again later or unlock the phone with its PIN")).assertIsDisplayed()
        unlockButton().assertIsDisplayed()
    }

    @Test
    fun shortBackgroundStaysUnlocked() {
        val s = show(enabled = true)
        s.lock.onResume()
        away(s, AppLock.GRACE_MS - 1)
        rule.onNodeWithText("acme_vault").assertIsDisplayed()
        assertEquals(1, s.auth.titles.size)
    }

    @Test
    fun aMinuteInTheBackgroundLocksAndPromptsOnce() {
        val s = show(enabled = true)
        s.lock.onResume()
        rule.waitForIdle()
        s.auth.error = BiometricFailure(BiometricFailure.Kind.CANCELLED)
        // Locked by onStart, before the first frame; the prompt only on resume.
        s.h.state.onStop()
        clock += AppLock.GRACE_MS
        s.h.state.onStart()
        rule.waitForIdle()
        assertTrue(s.lock.locked)
        assertEquals(1, s.auth.titles.size)
        unlockButton().assertIsDisplayed()
        s.lock.onResume()
        rule.waitForIdle()
        assertEquals(2, s.auth.titles.size)
        unlockButton().assertIsDisplayed()
    }

    @Test
    fun clockGoingBackwardsLocks() {
        val s = show(enabled = true)
        s.lock.onResume()
        s.h.state.onStop()
        clock -= 5
        s.h.state.onStart()
        assertTrue(s.lock.locked)
    }

    @Test
    fun lockScreenDropsTheOpenScreenFromView() {
        val s = show(enabled = true)
        s.lock.onResume()
        s.h.state.open(Screen.Settings)
        rule.waitForIdle()
        s.auth.error = BiometricFailure(BiometricFailure.Kind.CANCELLED)
        away(s, AppLock.GRACE_MS)
        rule.onNodeWithTag(APP_LOCK_TAG).assertDoesNotExist()
        unlockButton().assertIsDisplayed()
    }

    @Test
    fun enableAsksFirstAndStores() {
        val s = show(enabled = false)
        s.h.state.open(Screen.Settings)
        rule.waitForIdle()
        rule.onNodeWithTag(APP_LOCK_TAG).performScrollTo().assertIsOff().performClick()
        rule.onNodeWithTag(APP_LOCK_TAG).assertIsOn()
        assertTrue(s.store.enabled)
        assertEquals(listOf(AppLockText.ENABLE_TITLE), s.auth.titles)
        assertFalse("just authenticated", s.lock.locked)
        // Off: no prompt.
        rule.onNodeWithTag(APP_LOCK_TAG).performClick()
        rule.onNodeWithTag(APP_LOCK_TAG).assertIsOff()
        assertFalse(s.store.enabled)
        assertEquals(1, s.auth.titles.size)
    }

    @Test
    fun enableCancelledOrWithoutScreenLockStaysOff() {
        val s = show(enabled = false, auth = FakeAppLockAuth(BiometricFailure(BiometricFailure.Kind.CANCELLED)))
        s.h.state.open(Screen.Settings)
        rule.waitForIdle()
        rule.onNodeWithTag(APP_LOCK_TAG).performScrollTo().performClick()
        rule.onNodeWithTag(APP_LOCK_TAG).assertIsOff()
        rule.onNodeWithText(AppLockText.notEnabled("cancelled")).assertExists()
        s.auth.error = BiometricFailure(BiometricFailure.Kind.NO_CREDENTIAL)
        rule.onNodeWithTag(APP_LOCK_TAG).performClick()
        rule.onNodeWithText(AppLockText.notEnabled("no screen lock (PIN, pattern or password) is set on this phone")).assertExists()
        assertFalse(s.store.enabled)
    }
}

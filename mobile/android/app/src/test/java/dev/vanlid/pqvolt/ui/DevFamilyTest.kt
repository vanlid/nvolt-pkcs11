package dev.vanlid.pqvolt.ui

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * D1: the dev family (dev.vanlid.pqvolt.dev, "pqvolt dev") shows a DEV marker in every title bar and says so in
 * About; the release family shows neither. The variant's own package, label and icon: IdentityTest / DevIdentityTest.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class DevFamilyTest {
    @get:Rule
    val rule = createComposeRule()

    private fun show(dev: Boolean): Harness {
        val h = Harness()
        rule.setContent { CompositionLocalProvider(LocalDevFamily provides dev) { NvoltRoot(h.state) } }
        return h
    }

    @Test
    fun devFamilyShowsTheMarkerAndSaysSoInAbout() {
        show(dev = true)
        rule.onNodeWithTag(DEV_MARKER_TAG).assertIsDisplayed()
        rule.onNodeWithText("DEV").assertIsDisplayed()
        rule.onNodeWithText("Settings").performClick()
        rule.onNodeWithTag(DEV_MARKER_TAG).assertIsDisplayed()
        rule.onNodeWithText(DEV_ABOUT_TEXT, substring = true).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun releaseFamilyShowsNoMarker() {
        show(dev = false)
        rule.onNodeWithTag(DEV_MARKER_TAG).assertDoesNotExist()
        rule.onNodeWithText("Settings").performClick()
        rule.onNodeWithText(DEV_ABOUT_TEXT, substring = true).assertDoesNotExist()
    }
}

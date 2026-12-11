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
import dev.vanlid.pqvolt.Screen
import dev.vanlid.pqvolt.UpdateText
import dev.vanlid.pqvolt.vault.UpdateCheck
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** Settings > About > Check for updates with a fake Go updater and a fake installer (rc3 item 1). */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class UpdateFlowsTest {
    @get:Rule
    val rule = createComposeRule()

    private class Setup(
        val updater: FakeAppUpdater = FakeAppUpdater(),
        val installer: FakeApkInstaller = FakeApkInstaller(),
        val channels: MemChannelStore = MemChannelStore(),
        isDev: Boolean = false,
    ) {
        val h = Harness(updates = fakeUpdates(updater, installer, channels, isDev))
    }

    private fun show(s: Setup = Setup()): Setup {
        rule.setContent { NvoltRoot(s.h.state) }
        s.h.state.open(Screen.Settings)
        rule.waitForIdle()
        return s
    }

    private fun click(text: String) = rule.onNodeWithText(text).performScrollTo().performClick()
    private fun status() = rule.onNodeWithTag(UPDATE_STATUS_TAG)

    @Test
    fun upToDateShowsTheCurrentBuild() {
        val s = show()
        click(UpdateText.BUTTON)
        status().performScrollTo().assertIsDisplayed()
        rule.onNodeWithText("Up to date: v1.0.25.3 (build 5, g0000005) (stable).", substring = true).assertExists()
        assertEquals(listOf("check stable"), s.updater.calls)
        assertTrue("nothing downloaded", s.installer.installed.isEmpty())
    }

    @Test
    fun skippedReleasesAreListed() {
        val s = show(Setup(FakeAppUpdater(updateJson(false, skipped = listOf("v1.0.25.4-rc1: no release.json (not signed yet)")))))
        click(UpdateText.BUTTON)
        rule.onNodeWithText("v1.0.25.4-rc1: no release.json", substring = true).assertExists()
        assertEquals(1, s.updater.calls.size)
    }

    @Test
    fun includeReleaseCandidatesIsStoredAndUsed() {
        val s = show()
        rule.onNodeWithTag(INCLUDE_RC_TAG).performScrollTo().assertIsOff().performClick()
        rule.onNodeWithTag(INCLUDE_RC_TAG).assertIsOn()
        assertEquals("rc", s.channels.channel)
        click(UpdateText.BUTTON)
        assertEquals(listOf("check rc"), s.updater.calls)
    }

    @Test
    fun devAppHasNoChannelSetting() {
        show(Setup(isDev = true))
        rule.onNodeWithText(UpdateText.DEV_CHANNEL).performScrollTo().assertIsDisplayed()
        rule.onNodeWithTag(INCLUDE_RC_TAG).assertDoesNotExist()
    }

    /** rc1 review L7: the dev release has no dev-signed APK yet, so the dev app does not check at all. */
    @Test
    fun devAppHasNoUpdateCheckYet() {
        val s = show(Setup(FakeAppUpdater(updateJson(true)), isDev = true))
        rule.onNodeWithText(UpdateText.DEV_NO_CHECK).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText(UpdateText.BUTTON).assertDoesNotExist()
        s.h.state.updates.check()
        s.h.state.updates.downloadAndInstall()
        rule.waitForIdle()
        assertEquals(emptyList<String>(), s.updater.calls)
        assertTrue(s.installer.installed.isEmpty())
    }

    @Test
    fun updateDownloadsAndInstallsOnlyAfterConfirm() {
        val sha = "cd".repeat(32)
        val s = show(Setup(FakeAppUpdater(updateJson(true, sha = sha))))
        click(UpdateText.BUTTON)
        rule.onNodeWithText("Update available: v1.0.25.3-rc2").assertIsDisplayed()
        rule.onNodeWithText("v1.0.25.3 (build 20, g0000014), 41.2 MB", substring = true).assertIsDisplayed()
        assertEquals("no download before the confirm", listOf("check stable"), s.updater.calls)
        rule.onNodeWithText(UpdateText.INSTALL_BUTTON).performClick()
        assertEquals(listOf("check stable", "download stable $sha"), s.updater.calls)
        assertEquals(listOf("/cache/pqvolt-update/pqvolt-android.apk"), s.installer.installed)
        rule.onNodeWithText(UpdateText.CONFIRM).assertExists()
        s.h.state.updates.installFinished(false, "INSTALL_FAILED_UPDATE_INCOMPATIBLE")
        rule.onNodeWithText(UpdateText.installFailed("INSTALL_FAILED_UPDATE_INCOMPATIBLE")).assertExists()
    }

    @Test
    fun notNowDownloadsNothing() {
        val s = show(Setup(FakeAppUpdater(updateJson(true))))
        click(UpdateText.BUTTON)
        rule.onNodeWithText(UpdateText.NOT_NOW).performClick()
        rule.onNodeWithText("Update available: v1.0.25.3-rc2").assertDoesNotExist()
        assertEquals(listOf("check stable"), s.updater.calls)
    }

    @Test
    fun installPermissionIsAskedFirst() {
        val installer = FakeApkInstaller(allowed = false)
        val s = show(Setup(FakeAppUpdater(updateJson(true)), installer))
        click(UpdateText.BUTTON)
        rule.onNodeWithText(UpdateText.INSTALL_BUTTON).performClick()
        rule.onNodeWithText(UpdateText.PERMISSION_TITLE).assertIsDisplayed()
        assertEquals("nothing downloaded without the permission", listOf("check stable"), s.updater.calls)
        rule.onNodeWithText(UpdateText.OPEN_SETTINGS).performClick()
        assertEquals(1, installer.settingOpened)
        // Back from the setting: the offer is still there; now allowed.
        installer.allowed = true
        rule.onNodeWithText(UpdateText.INSTALL_BUTTON).performClick()
        assertEquals(1, installer.installed.size)
    }

    @Test
    fun goRefusalsAreShownAndNothingIsInstalled() {
        val updater = FakeAppUpdater(updateJson(true))
        val s = show(Setup(updater))
        click(UpdateText.BUTTON)
        updater.downloadError = "pqvolt-android.apk: sha256 00 does not match release.json (ab); not installing it"
        rule.onNodeWithText(UpdateText.INSTALL_BUTTON).performClick()
        rule.onNodeWithText("Update failed: pqvolt-android.apk: sha256 00 does not match", substring = true).assertExists()
        assertTrue(s.installer.installed.isEmpty())

        updater.checkError = "release v1.0.25.3-rc2: release.json.sig: signature does not verify; not updating"
        click(UpdateText.BUTTON)
        rule.onNodeWithText("Update failed: release v1.0.25.3-rc2: release.json.sig", substring = true).assertExists()
        rule.onNodeWithText("Update available: v1.0.25.3-rc2").assertDoesNotExist()
    }

    @Test
    fun manifestAsksToInstallAndKeepsTheReceiverPrivate() {
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val pm = ctx.packageManager
        val info = pm.getPackageInfo(ctx.packageName, android.content.pm.PackageManager.GET_PERMISSIONS or android.content.pm.PackageManager.GET_RECEIVERS)
        assertTrue(info.requestedPermissions.orEmpty().contains(android.Manifest.permission.REQUEST_INSTALL_PACKAGES))
        val r = info.receivers.orEmpty().single { it.name == "dev.vanlid.pqvolt.hw.UpdateInstallReceiver" }
        assertTrue("receiver not exported", !r.exported)
    }

    @Test
    fun parsesGoJson() {
        val c = UpdateCheck.parse(updateJson(true, skipped = listOf("x")))
        assertEquals("v1.0.25.3-rc2", c.release)
        assertEquals(41_200_000L, c.size)
        assertEquals(listOf("x"), c.skipped)
        assertTrue(c.url.startsWith("https://github.com/pqvolt/pqvolt/releases/download/"))
    }
}

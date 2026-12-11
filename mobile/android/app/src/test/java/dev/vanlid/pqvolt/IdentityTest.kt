package dev.vanlid.pqvolt

import android.content.Context
import android.graphics.drawable.AdaptiveIconDrawable
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.vanlid.pqvolt.hw.StrongBoxClassicalKey
import dev.vanlid.pqvolt.hw.StrongBoxSealer
import dev.vanlid.pqvolt.hw.StrongBoxTokenStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * rc2 rename (item 14): the app is "pqvolt" (dev.vanlid.pqvolt) with its own adaptive icon,
 * while every Keystore alias keeps its nvolt name (compatibility with sealed seeds; never rename).
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class IdentityTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun packageAndLabelArePqvolt() {
        assumeFalse("the dev variant has its own pin: DevIdentityTest", BuildConfig.DEV_FAMILY)
        assertFalse(BuildConfig.VERSION_NAME.endsWith("-dev"))
        assertEquals("dev.vanlid.pqvolt", ctx.packageName)
        assertEquals("dev.vanlid.pqvolt", BuildConfig.APPLICATION_ID)
        assertEquals("pqvolt", ctx.getString(ctx.applicationInfo.labelRes))
    }

    @Test
    fun launcherIconIsAdaptiveWithMonochromeLayer() {
        val info = ctx.applicationInfo
        assertNotEquals(0, info.icon)
        val icon = ctx.getDrawable(info.icon)
        assertTrue("launcher icon must be adaptive, got $icon", icon is AdaptiveIconDrawable)
        icon as AdaptiveIconDrawable
        assertNotNull(icon.foreground)
        assertNotNull(icon.background)
        assertNotNull("monochrome layer for themed icons", icon.monochrome)
    }

    @Test
    fun keystoreAliasesKeepTheirNvoltNames() {
        assertEquals("nvolt-ec-device", StrongBoxClassicalKey.ALIAS)
        assertEquals("nvolt-seal-acme-pixel-1dc14f18", StrongBoxSealer.alias("acme-pixel-1dc14f18"))
        assertEquals("nvolt-token", StrongBoxTokenStore.ALIAS)
    }
}

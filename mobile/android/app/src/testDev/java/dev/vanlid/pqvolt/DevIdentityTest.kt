package dev.vanlid.pqvolt

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/**
 * D1: the dev variant is its own app (dev.vanlid.pqvolt.dev, "pqvolt dev"), installable next to the release app and
 * never an update of it. Run with `./gradlew -Pnvolt.unsigned=true testDevUnitTest --tests '*IdentityTest*'` (the Compose flow tests need
 * the debug-only test manifest).
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class DevIdentityTest {
    private val ctx: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun packageAndLabelArePqvoltDev() {
        assertTrue(BuildConfig.DEV_FAMILY)
        assertEquals("dev.vanlid.pqvolt.dev", ctx.packageName)
        assertEquals("dev.vanlid.pqvolt.dev", BuildConfig.APPLICATION_ID)
        assertEquals("pqvolt dev", ctx.getString(ctx.applicationInfo.labelRes))
    }

    @Test
    fun devVersionNamesTheFamily() {
        assertTrue(BuildConfig.VERSION_NAME, BuildConfig.VERSION_NAME.endsWith("-dev"))
    }
}

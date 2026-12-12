package dev.vanlid.pqvolt

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** The LICENSE bundled at build time from the repo root (copyLicenseAsset) is the full text. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [36])
class LicenseAssetTest {
    @Test
    fun bundledLicenseHasBothCopyrightLines() {
        val text = ApplicationProvider.getApplicationContext<android.content.Context>()
            .assets.open("LICENSE").bufferedReader().readText()
        assertTrue(text.contains("Copyright (c) 2025 nvolt.io"))
        assertTrue(text.contains("Portions Copyright (c) 2025-2026 vanlid"))
        assertTrue(text.contains("Commons Clause"))
    }
}

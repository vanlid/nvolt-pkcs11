package dev.vanlid.pqvolt

import java.io.File
import java.nio.file.Files
import mobile.Mobile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Runs the golden vectors through the real Go core (pkg/mobile, via the
 * host-built libgojni and the .aar's gomobile classes).
 *
 * The whole testdata/vectors directory is bundled as test resources
 * (app/build.gradle.kts), so no file names are listed here: every *.json in
 * the bundled directory must open, and the expected count is taken from it.
 */
class VectorsTest {
    private fun vectorsDir(): File {
        // Any one vector locates the bundled directory; the rc1 p256 vector is permanent.
        val url = requireNotNull(javaClass.classLoader!!.getResource("p256-default.json")) { "testdata/vectors not bundled" }
        return requireNotNull(File(url.toURI()).parentFile)
    }

    @Test
    fun goldenVectorsOpen() {
        val dir = vectorsDir()
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }!!.sortedBy { it.name }
        // Floor = the 13-file set of rc2; new vectors raise the count automatically.
        assertTrue("expected at least 13 vectors in $dir, found ${files.size}", files.size >= 13)
        val json = files.joinToString(",", "[", "]") { it.readText() }
        val dataDir = Files.createTempDirectory("nvolt-vectors").toFile()
        try {
            val client = Mobile.newClient(dataDir.path, "")
            assertEquals("ok ${files.size}", client.runVectors(json))
        } finally {
            dataDir.deleteRecursively()
        }
    }

    /** The signed-vault vectors (testdata/vectors/signed, 25.4) through pkg/mobile RunSignedVectors. */
    @Test
    fun signedVectorsVerify() {
        // Any one signed vector locates the bundled signed/ directory.
        val url = requireNotNull(javaClass.classLoader!!.getResource("signed/sign-derive.json")) { "testdata/vectors/signed not bundled" }
        val dir = requireNotNull(File(url.toURI()).parentFile)
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }!!.sortedBy { it.name }
        assertTrue("expected at least 8 signed vectors in $dir, found ${files.size}", files.size >= 8)
        val json = files.joinToString(",", "[", "]") { it.readText() }
        val dataDir = Files.createTempDirectory("nvolt-signed-vectors").toFile()
        try {
            assertEquals("ok ${files.size}", Mobile.newClient(dataDir.path, "").runSignedVectors(json))
        } finally {
            dataDir.deleteRecursively()
        }
    }
}

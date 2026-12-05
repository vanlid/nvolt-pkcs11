package dev.vanlid.pqvolt

import java.nio.file.Files
import mobile.Mobile
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Runs the plan-A golden vectors through the real Go core (pkg/mobile, via
 * the host-built libgojni and the .aar's gomobile classes).
 */
class VectorsTest {
    private val vectors = listOf("p256-default.json", "p256-prod.json", "rsa-default.json", "rsa-prod.json")

    private fun resource(name: String): String =
        requireNotNull(javaClass.classLoader!!.getResource(name)) { "missing test resource $name" }.readText()

    @Test
    fun goldenVectorsOpen() {
        val json = vectors.joinToString(",", "[", "]") { resource(it) }
        val dataDir = Files.createTempDirectory("nvolt-vectors").toFile()
        try {
            val client = Mobile.newClient(dataDir.path, "")
            assertEquals("ok 4", client.runVectors(json))
        } finally {
            dataDir.deleteRecursively()
        }
    }
}

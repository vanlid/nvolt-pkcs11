package dev.vanlid.pqvolt.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The app's naming seam runs the Go rules (host-built libgojni), not a Kotlin copy. */
class NamingTest {
    private val der = "device-key".toByteArray()

    @Test
    fun suggestsRepoPrefixPlusSanitisedDevice() {
        val json = """[{"id":"acme-laptop-AbCdEf1"},{"id":"acme-mac-XyZ1234"}]"""
        assertEquals("acme-pixel-10", GoNaming.suggestName(json, "Pixel 10"))
    }

    @Test
    fun suggestsCliDefaultWithoutSharedPrefix() {
        assertEquals("m-pixel-10", GoNaming.suggestName("""[{"id":"laptop"}]""", "Pixel 10"))
        assertEquals("m-pixel-10", GoNaming.suggestName("[]", "Pixel 10"))
    }

    @Test
    fun machineIdIsNamePlusSevenCharFingerprintSuffix() {
        val fp = GoNaming.fingerprint(der)
        assertTrue(fp.startsWith("SHA256:"))
        val id = GoNaming.machineId("m-pixel-10", fp)
        val suffix = fp.removePrefix("SHA256:").take(7).replace('/', '_').replace('\\', '_').replace(':', '_')
        assertEquals("m-pixel-10-$suffix", id)
    }

    @Test
    fun nameErrors() {
        assertNull(GoNaming.nameError("m-pixel-10"))
        assertNotNull(GoNaming.nameError(""))
        assertNotNull(GoNaming.nameError("a/b"))
        assertNotNull(GoNaming.nameError("a..b"))
    }

    @Test
    fun parseLinkWithAndWithoutToken() {
        val plain = GoNaming.parseLink("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault")
        assertEquals("https://github.com/acme/vault", plain.repo)
        assertFalse(plain.hasToken)
        val withToken = GoNaming.parseLink("nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault.git&token=github_pat_ABC123")
        assertEquals("https://github.com/acme/vault", withToken.repo)
        assertEquals("github_pat_ABC123", withToken.token)
        assertFalse("toString hides the token", withToken.toString().contains("ABC123"))
    }

    @Test
    fun parseLinkRefusesOtherLinks() {
        for (bad in listOf(
            "https://github.com/acme/vault",
            "nvolt://add?repo=http%3A%2F%2Fgithub.com%2Facme%2Fvault",
            "nvolt://add?repo=https%3A%2F%2Fgitlab.com%2Facme%2Fvault",
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault&token=",
            "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fvault&x=1",
            "",
        )) {
            try {
                GoNaming.parseLink(bad)
                fail("accepted $bad")
            } catch (e: Exception) {
                assertTrue(!e.message.isNullOrBlank())
            }
        }
    }

    @Test
    fun rc1SuffixIsFirst8HexOfSha256() {
        // sha256("abc") = ba7816bf...
        assertEquals("ba7816bf", Rc1MachineId.suffix("abc".toByteArray()))
        assertTrue(Rc1MachineId.matches("acme-pixel-ba7816bf", "abc".toByteArray()))
        assertFalse(Rc1MachineId.matches("acme-pixel-ba7816bf0", "abc".toByteArray()))
        assertFalse(Rc1MachineId.matches("ba7816bf", "abc".toByteArray()))
    }
}

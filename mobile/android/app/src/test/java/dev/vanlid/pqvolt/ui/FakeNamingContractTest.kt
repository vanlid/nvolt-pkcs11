package dev.vanlid.pqvolt.ui

import dev.vanlid.pqvolt.vault.GoNaming
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Plain JVM, real Go: the flow tests' FakeNaming gives Go's answers for every input they use. */
class FakeNamingContractTest {
    private val fake = FakeNaming()

    @Test
    fun fingerprintAndIds() {
        assertEquals(GoNaming.fingerprint(FAKE_DER), fake.fingerprint(FAKE_DER))
        val fp = GoNaming.fingerprint(FAKE_DER)
        for (name in listOf("m-pixel-10", "acme-pixel-10", "kitchen-phone")) {
            assertEquals(name, GoNaming.machineId(name, fp), fake.machineId(name, fp))
        }
    }

    @Test
    fun suggestions() {
        val inputs = listOf(
            """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false}]""",
            """[{"id":"acme-laptop-AbCdEf1","hostname":"mac","key_type":"rsa","has_pq":false},""" +
                """{"id":"acme-mac-XyZ1234","hostname":"mac","key_type":"p256","has_pq":true}]""",
            "[]",
        )
        for (json in inputs) assertEquals(json, GoNaming.suggestName(json, "Pixel 10"), fake.suggestName(json, "Pixel 10"))
    }

    @Test
    fun nameErrors() {
        for (name in listOf("m-pixel-10", "kitchen-phone", "a/b", "", "a..b")) {
            assertEquals(name, GoNaming.nameError(name) == null, fake.nameError(name) == null)
        }
        assertTrue(GoNaming.nameError("a/b")!!.contains("invalid machine name"))
    }

    @Test
    fun syncMessages() {
        for (json in SYNC_SUMMARIES) assertEquals(json, GoNaming.syncMessage(json), fake.syncMessage(json))
    }

    @Test
    fun repoUrls() {
        for ((url, want) in REPO_URLS) {
            assertEquals(url, GoNaming.repoUrlInfo(url), FakeNaming().repoUrlInfo(url))
            assertEquals(url, want, GoNaming.repoUrlInfo(url))
        }
        val err = runCatching { GoNaming.repoUrlInfo(BAD_REPO_URL) }.exceptionOrNull()
        assertTrue("Go refuses http://", err?.message.orEmpty().startsWith(BAD_REPO_URL_ERROR))
    }

    @Test
    fun repoLinks() {
        for (token in listOf(null, "github_pat_x", "github_pat_SECRET123")) {
            assertEquals(GoNaming.repoLink("https://github.com/acme/vault", token), fake.repoLink("https://github.com/acme/vault", token))
        }
        for (url in listOf("https://gitlab.com/acme/vault.git", "https://git.example.com:8443/team/vault")) {
            assertTrue(url, runCatching { GoNaming.repoLink(url, null) }.isFailure)
            assertTrue(url, runCatching { fake.repoLink(url, null) }.isFailure)
            val err = runCatching { GoNaming.repoLink(url, "glpat-SECRET123") }.exceptionOrNull()
            assertTrue("Go's error never contains the token", err != null && !err.message.orEmpty().contains("SECRET123"))
        }
        // The link Show QR draws parses back to the same repo and token.
        val link = GoNaming.parseLink(GoNaming.repoLink("https://github.com/acme/vault", "github_pat_x"))
        assertEquals("https://github.com/acme/vault", link.repo)
        assertEquals("github_pat_x", link.token)
    }

    @Test
    fun links() {
        for (uri in listOf(LINK, TOKEN_LINK, SIGNED_WRONG_TOKEN_LINK, SIGNED_TOKEN_LINK)) {
            val go = GoNaming.parseLink(uri)
            val f = fake.parseLink(uri)
            assertEquals(go.repo, f.repo)
            assertEquals(go.token, f.token)
            assertEquals(go.vaultId, f.vaultId)
        }
        val err = runCatching { GoNaming.parseLink(BAD_LINK) }.exceptionOrNull()
        assertTrue("Go refuses the bad link", err != null)
        assertTrue("Go's error never contains the token", !err!!.message.orEmpty().contains("SECRET123"))
    }

    @Test
    fun machineLinks() {
        for (uri in listOf(LAPTOP_QR, LAPTOP_OTHER_CODE_QR, P384_QR, UNKNOWN_QR)) {
            assertEquals(uri, GoNaming.parseMachineLink(uri), fake.parseMachineLink(uri))
        }
        // the fakes' OwnMachine link is Go's BuildMachineLink
        assertEquals(mobile.Mobile.buildMachineLink(MACHINE, PHONE_CODE), "nvolt://machine?id=" + java.net.URLEncoder.encode(MACHINE, "UTF-8") + "&fp=$PHONE_CODE")
        for (bad in listOf(LINK, TOKEN_LINK, "nvolt://machine?id=laptop", "nvolt://machine?id=laptop&fp=PX2W")) {
            val go = runCatching { GoNaming.parseMachineLink(bad) }.exceptionOrNull()
            assertTrue(bad, go != null && runCatching { fake.parseMachineLink(bad) }.isFailure)
            assertTrue("Go's error never contains the token", !go!!.message.orEmpty().contains("SECRET123"))
        }
        assertTrue(runCatching { GoNaming.parseMachineLink(LINK) }.exceptionOrNull()!!.message!!.contains("repo link"))
    }

    @Test
    fun projectAndEnvironmentNames() {
        for (raw in listOf("My App", "web", "my-app", "@org/project", "!!!", "machines", "")) {
            val go = runCatching { GoNaming.projectName(raw) }
            val f = runCatching { fake.projectName(raw) }
            assertEquals(raw, go.getOrNull(), f.getOrNull())
            assertEquals(raw, go.isFailure, f.isFailure)
        }
        assertEquals("my-app", GoNaming.projectName("My App"))
        for (name in listOf("staging", "qa", "prod", "a/b", "", ".hidden", " x")) {
            assertEquals(name, GoNaming.envNameError(name), fake.envNameError(name))
        }
    }
}

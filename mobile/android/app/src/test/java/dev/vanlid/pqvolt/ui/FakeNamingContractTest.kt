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
    fun links() {
        for (uri in listOf(LINK, TOKEN_LINK)) {
            val go = GoNaming.parseLink(uri)
            val f = fake.parseLink(uri)
            assertEquals(go.repo, f.repo)
            assertEquals(go.token, f.token)
        }
        val err = runCatching { GoNaming.parseLink(BAD_LINK) }.exceptionOrNull()
        assertTrue("Go refuses the bad link", err != null)
        assertTrue("Go's error never contains the token", !err!!.message.orEmpty().contains("SECRET123"))
    }
}

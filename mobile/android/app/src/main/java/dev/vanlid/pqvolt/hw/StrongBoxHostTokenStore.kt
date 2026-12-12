package dev.vanlid.pqvolt.hw

import dev.vanlid.pqvolt.vault.HostToken
import dev.vanlid.pqvolt.vault.HostTokenStore
import dev.vanlid.pqvolt.vault.writeAtomic
import java.io.File
import org.json.JSONObject

/**
 * Tokens for other git hosts (25.3), one file per host in [dir], encrypted
 * like the GitHub token (AES-256-GCM, the same StrongBox key, no user auth).
 * The file name is the host with ':' as '_' (never in a host name); the
 * encrypted JSON holds host, username and token, and a file whose host does
 * not match its name is ignored.
 */
class StrongBoxHostTokenStore(private val dir: File) : HostTokenStore {

    /**
     * Every readable token. A file that does not decrypt or parse is skipped (review 25.4 D-N7: one bad file no
     * longer drops every host token); that host then asks for its token again. No StrongBox still fails.
     */
    override fun list(): List<HostToken> =
        (dir.listFiles { f -> f.isFile && f.name.endsWith(EXT) } ?: emptyArray())
            .mapNotNull { f ->
                try {
                    val o = JSONObject(StrongBoxTokenStore.decrypt(f.readBytes()))
                    HostToken(o.getString("host"), o.optString("username"), o.getString("token"))
                        .takeIf { fileName(it.host) == f.name }
                } catch (e: HardwareUnavailable) {
                    throw e
                } catch (e: Exception) {
                    null
                }
            }
            .sortedBy { it.host }

    override fun save(t: HostToken) {
        val json = JSONObject().put("host", t.host).put("username", t.username).put("token", t.token).toString()
        writeAtomic(File(dir, fileName(t.host)), StrongBoxTokenStore.encrypt(json))
    }

    override fun delete(host: String) {
        File(dir, fileName(host)).delete()
    }

    companion object {
        private const val EXT = ".enc"

        /** Go NormalizeHost output only ([a-z0-9.-] and one ':port'); anything else is refused. */
        fun fileName(host: String): String {
            require(host.isNotEmpty() && host.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' || it == ':' } &&
                !host.startsWith(".")) { "bad host" }
            return host.replace(':', '_') + EXT
        }
    }
}

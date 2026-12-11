package dev.vanlid.pqvolt.vault

import java.io.File

/** The sealed seed blob Join returned, one per repo (needed by every Unlock). */
interface BlobStore {
    fun load(repoId: String): ByteArray?
    fun save(repoId: String, blob: ByteArray)
    /** Forgets [repoId]'s blob (Remove repo); a missing one is fine. */
    fun remove(repoId: String)
}

/**
 * The machine ID this phone joined each repo as (chosen on the Join screen).
 * Written before Join pushes anything, so an interrupted join is recognised.
 */
interface MachineIdStore {
    fun load(repoId: String): String?
    fun save(repoId: String, machineId: String)
    /** Forgets [repoId]'s machine ID (Remove repo); a missing one is fine. */
    fun remove(repoId: String)
}

/** The GitHub token, encrypted at rest. */
interface TokenStore {
    fun load(): String?
    fun save(token: String)
    fun clear()
}

/**
 * A token for one git host other than github.com (25.3). [host] is Go's
 * NormalizeHost form; Go sends the token only to https://[host]. [token]
 * never appears in [toString].
 */
class HostToken(val host: String, val username: String, val token: String) {
    override fun toString(): String = "HostToken(host=$host, username=$username, token=<hidden>)"
}

/** Tokens for other git hosts, one per host, encrypted at rest. */
interface HostTokenStore {
    /** Every stored token, sorted by host. */
    fun list(): List<HostToken>
    /** Adds or replaces the token of [t].host. */
    fun save(t: HostToken)
    fun delete(host: String)
}

/** One file per repo in app-private storage, written atomically. */
class FileBlobStore(private val dir: File) : BlobStore {
    private fun file(repoId: String): File = repoFile(dir, repoId, ".sealed")

    override fun load(repoId: String): ByteArray? = file(repoId).takeIf { it.isFile }?.readBytes()

    override fun save(repoId: String, blob: ByteArray) = writeAtomic(file(repoId), blob)

    override fun remove(repoId: String) = deleteIfThere(file(repoId))
}

/** One small UTF-8 file per repo in app-private storage (no backup: see data_extraction_rules). */
class FileMachineIdStore(private val dir: File) : MachineIdStore {
    override fun load(repoId: String): String? =
        repoFile(dir, repoId, ".id").takeIf { it.isFile }?.readText(Charsets.UTF_8)?.takeIf { it.isNotEmpty() }

    override fun save(repoId: String, machineId: String) =
        writeAtomic(repoFile(dir, repoId, ".id"), machineId.toByteArray(Charsets.UTF_8))

    override fun remove(repoId: String) = deleteIfThere(repoFile(dir, repoId, ".id"))
}

private fun deleteIfThere(f: File) {
    if (!f.delete() && f.exists()) throw java.io.IOException("could not delete ${f.name}")
}

private fun repoFile(dir: File, repoId: String, ext: String): File {
    require(repoId.isNotEmpty() && repoId.none { it == '/' || it == '\\' } && repoId != "." && repoId != "..") { "bad repo id" }
    return File(dir, repoId + ext)
}

/** Writes via a temp file + fsync + rename, so a crash never leaves a half file. */
internal fun writeAtomic(target: File, data: ByteArray) {
    target.parentFile?.mkdirs()
    val tmp = File(target.parentFile, target.name + ".tmp")
    java.io.FileOutputStream(tmp).use { out ->
        out.write(data)
        out.fd.sync()
    }
    if (!tmp.renameTo(target)) {
        tmp.delete()
        throw java.io.IOException("could not save ${target.name}")
    }
}

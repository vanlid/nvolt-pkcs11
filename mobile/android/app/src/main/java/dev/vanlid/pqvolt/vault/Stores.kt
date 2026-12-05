package dev.vanlid.pqvolt.vault

import java.io.File

/** The sealed seed blob Join returned, one per repo (needed by every Unlock). */
interface BlobStore {
    fun load(repoId: String): ByteArray?
    fun save(repoId: String, blob: ByteArray)
}

/**
 * The machine ID this phone joined each repo as (chosen on the Join screen).
 * Written before Join pushes anything, so an interrupted join is recognised.
 */
interface MachineIdStore {
    fun load(repoId: String): String?
    fun save(repoId: String, machineId: String)
}

/** The GitHub token, encrypted at rest. */
interface TokenStore {
    fun load(): String?
    fun save(token: String)
    fun clear()
}

/** One file per repo in app-private storage, written atomically. */
class FileBlobStore(private val dir: File) : BlobStore {
    private fun file(repoId: String): File = repoFile(dir, repoId, ".sealed")

    override fun load(repoId: String): ByteArray? = file(repoId).takeIf { it.isFile }?.readBytes()

    override fun save(repoId: String, blob: ByteArray) = writeAtomic(file(repoId), blob)
}

/** One small UTF-8 file per repo in app-private storage (no backup: see data_extraction_rules). */
class FileMachineIdStore(private val dir: File) : MachineIdStore {
    override fun load(repoId: String): String? =
        repoFile(dir, repoId, ".id").takeIf { it.isFile }?.readText(Charsets.UTF_8)?.takeIf { it.isNotEmpty() }

    override fun save(repoId: String, machineId: String) =
        writeAtomic(repoFile(dir, repoId, ".id"), machineId.toByteArray(Charsets.UTF_8))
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

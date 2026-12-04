package dev.vanlid.nvolt.vault

import java.io.File

/** The sealed seed blob Join returned, one per repo (needed by every Unlock). */
interface BlobStore {
    fun load(repoId: String): ByteArray?
    fun save(repoId: String, blob: ByteArray)
}

/** The GitHub token, encrypted at rest. */
interface TokenStore {
    fun load(): String?
    fun save(token: String)
    fun clear()
}

/** One file per repo in app-private storage, written atomically. */
class FileBlobStore(private val dir: File) : BlobStore {
    private fun file(repoId: String): File {
        require(repoId.isNotEmpty() && repoId.none { it == '/' || it == '\\' } && repoId != "." && repoId != "..") { "bad repo id" }
        return File(dir, "$repoId.sealed")
    }

    override fun load(repoId: String): ByteArray? = file(repoId).takeIf { it.isFile }?.readBytes()

    override fun save(repoId: String, blob: ByteArray) = writeAtomic(file(repoId), blob)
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

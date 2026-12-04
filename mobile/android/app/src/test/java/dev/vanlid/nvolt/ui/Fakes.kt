package dev.vanlid.nvolt.ui

import dev.vanlid.nvolt.AppState
import dev.vanlid.nvolt.vault.BlobStore
import dev.vanlid.nvolt.vault.Device
import dev.vanlid.nvolt.vault.TokenStore
import dev.vanlid.nvolt.vault.VaultClient
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import mobile.ClassicalKey
import mobile.Sealer

const val MACHINE = "wvanl-pixel-1234abcd"

/** Scriptable in-memory stand-in for the gomobile Client. Messages mirror pkg/mobile. */
class FakeVaultClient : VaultClient {
    var repos = """[{"id":"acme_vault","url":"https://github.com/acme/vault","kind":"org"}]"""
    var projects = """["web"]"""
    var envs = """["prod"]"""
    var keys = """["API_KEY","DB_URL"]"""
    var machines = """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false}]"""
    val values = mutableMapOf("API_KEY" to "s3cret-value")
    /** Per-repo machine lists (default: [machines]). */
    val repoMachines = mutableMapOf<String, String>()
    /** Runs inside reveal, before it returns (e.g. to simulate onStop mid-call). */
    var onReveal: () -> Unit = {}

    var syncError: String? = null
    var pushError: String? = null
    var unlockError: String? = null

    private val unlocked = mutableSetOf<String>()
    val calls = mutableListOf<String>()
    var unlockBlob: ByteArray? = null
    var lockCount = 0

    private fun envKey(r: String, p: String, e: String) = "$r/$p/$e"
    private fun requireUnlocked(r: String, p: String, e: String) {
        if (envKey(r, p, e) !in unlocked) throw Exception("environment is locked: unlock it first")
    }

    override fun addRepo(url: String): String { calls += "addRepo"; return "x" }
    override fun listRepos() = repos
    override fun listProjects(repoId: String) = projects
    override fun listEnvs(repoId: String, project: String) = envs
    override fun listKeys(repoId: String, project: String, environment: String) = keys
    override fun reveal(repoId: String, project: String, environment: String, key: String): String {
        requireUnlocked(repoId, project, environment)
        calls += "reveal"
        onReveal()
        return values.getValue(key)
    }
    override fun put(repoId: String, project: String, environment: String, key: String, value: String) {
        requireUnlocked(repoId, project, environment); calls += "put"; values[key] = value
    }
    override fun delete(repoId: String, project: String, environment: String, key: String) {
        requireUnlocked(repoId, project, environment); calls += "delete"
    }
    override fun listMachines(repoId: String) = repoMachines[repoId] ?: machines
    override fun join(repoId: String, machineId: String, hostname: String, device: Device): ByteArray {
        calls += "join:$machineId"
        machines = """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false},""" +
            """{"id":"$machineId","hostname":"$hostname","key_type":"p256","has_pq":true}]"""
        return byteArrayOf(1, 2, 3)
    }
    override fun unlock(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray) {
        calls += "unlock"
        unlockError?.let { throw Exception(it) }
        unlockBlob = sealedBlob
        unlocked += envKey(repoId, project, environment)
    }
    override fun grant(repoId: String, project: String, environment: String, machineId: String) {
        requireUnlocked(repoId, project, environment); calls += "grant:$machineId"
    }
    override fun sync(repoId: String) { calls += "sync"; syncError?.let { throw Exception(it) } }
    override fun push(repoId: String, message: String) { calls += "push"; pushError?.let { throw Exception(it) } }
    override fun discardLocal(repoId: String) { calls += "discardLocal"; syncError = null }
    override fun lock() { lockCount++; unlocked.clear() }
}

class FakeDevice(private val error: Exception? = null) : Device {
    override val machineId: String get() { error?.let { throw it }; return MACHINE }
    override fun classicalKey(): ClassicalKey = throw UnsupportedOperationException("fake")
    override fun sealer(): Sealer = throw UnsupportedOperationException("fake")
}

class MemBlobStore(var failSave: Boolean = false) : BlobStore {
    val blobs = mutableMapOf<String, ByteArray>()
    override fun load(repoId: String) = blobs[repoId]
    override fun save(repoId: String, blob: ByteArray) {
        if (failSave) throw java.io.IOException("disk full")
        blobs[repoId] = blob
    }
}

class MemTokenStore(var token: String? = "github_pat_x") : TokenStore {
    override fun load() = token
    override fun save(token: String) { this.token = token }
    override fun clear() { token = null }
}

class Harness(
    val client: FakeVaultClient = FakeVaultClient(),
    device: Device = FakeDevice(),
    val blobs: MemBlobStore = MemBlobStore(),
    val tokens: MemTokenStore = MemTokenStore(),
    io: CoroutineContext = Dispatchers.Unconfined,
) {
    val tokensSeen = mutableListOf<String>()
    val state = AppState(
        clientFactory = { t -> tokensSeen += t; client },
        device = device,
        blobs = blobs,
        tokens = tokens,
        main = Dispatchers.Unconfined,
        io = io,
    ).also { it.start() }
}

/** An io dispatcher the test drains by hand, one blocking call at a time. */
class ManualDispatcher : CoroutineDispatcher() {
    private val queue = ArrayDeque<Runnable>()
    val pending: Int get() = queue.size
    override fun dispatch(context: CoroutineContext, block: Runnable) {
        queue.addLast(block)
    }
    fun runOne() = queue.removeFirst().run()
    fun runAll() {
        while (queue.isNotEmpty()) runOne()
    }
}

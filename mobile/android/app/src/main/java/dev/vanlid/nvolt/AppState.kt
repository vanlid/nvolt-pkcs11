package dev.vanlid.nvolt

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.vanlid.nvolt.hw.HardwareUnavailable
import dev.vanlid.nvolt.hw.MachineId
import dev.vanlid.nvolt.vault.BlobStore
import dev.vanlid.nvolt.vault.Device
import dev.vanlid.nvolt.vault.TokenStore
import dev.vanlid.nvolt.vault.VaultClient
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray

/** Where the user is. A back stack of these drives the UI. */
sealed interface Screen {
    data object Repos : Screen
    data object Settings : Screen
    /** The repo's own screen: join status, sync/push, its projects. */
    data class Repo(val repoId: String) : Screen
    data class Envs(val repoId: String, val project: String) : Screen
    data class Keys(val repoId: String, val project: String, val env: String) : Screen
    /** [key] null = add a new secret. */
    data class Secret(val repoId: String, val project: String, val env: String, val key: String?) : Screen
    data class Join(val repoId: String) : Screen
    data class Grant(val repoId: String, val project: String, val env: String) : Screen
}

data class RepoInfo(val id: String, val url: String, val kind: String)
data class MachineInfo(val id: String, val hostname: String, val keyType: String, val hasPq: Boolean)

/** This phone vs one repo: is our machine JSON there, is our sealed blob here. */
enum class JoinStatus {
    UNKNOWN,
    NOT_JOINED,
    JOINED,
    /** Machine JSON pushed but the sealed blob was never stored: offer Redo. */
    INTERRUPTED,
    /** Blob stored but the machine is gone from the repo (removed): offer Re-join. */
    MISSING_REMOTE,
}

data class UiMessage(val text: String, val kind: Kind, val repoId: String? = null) {
    enum class Kind { INFO, ERROR, BIOMETRIC, CONFLICT }
}

/**
 * All app state and flows. Every [VaultClient] and hardware call runs on [io]
 * (they block: network, git, biometric prompt); state is written on [main].
 * Secret values live only in [revealed]/[draft] and are dropped on [onStop].
 */
class AppState(
    private val clientFactory: (token: String) -> VaultClient,
    private val device: Device,
    private val blobs: BlobStore,
    private val tokens: TokenStore,
    private val main: CoroutineContext = Dispatchers.Main.immediate,
    private val io: CoroutineContext = Dispatchers.IO,
) {
    private val scope = CoroutineScope(SupervisorJob() + main)
    private var client: VaultClient? = null

    val stack = mutableStateListOf<Screen>(Screen.Repos)
    val screen: Screen get() = stack.last()

    /** Ops in flight; buttons are disabled while any runs (overlapping ops never re-enable early). */
    private var activeOps by mutableStateOf(0)
    val busy: Boolean get() = activeOps > 0
    var message by mutableStateOf<UiMessage?>(null); private set
    /** Hardware error: the app cannot work on this phone (no fallback). */
    var fatal by mutableStateOf<String?>(null); private set
    var machineId by mutableStateOf<String?>(null); private set
    var hasToken by mutableStateOf(false); private set

    var repos by mutableStateOf<List<RepoInfo>>(emptyList()); private set
    var projects by mutableStateOf<List<String>>(emptyList()); private set
    var envs by mutableStateOf<List<String>>(emptyList()); private set
    var keys by mutableStateOf<List<String>>(emptyList()); private set
    var machines by mutableStateOf<List<MachineInfo>>(emptyList()); private set
    var joinStatus by mutableStateOf(JoinStatus.UNKNOWN); private set
    /** Shown on the Join screen once the blob is stored. */
    var grantHint by mutableStateOf<String?>(null); private set

    /** The one revealed secret value (auto-hidden by the Secret screen after 30 s). */
    var revealed by mutableStateOf<String?>(null); private set
    /** Bumped on every [onStop]; screens key typed drafts on it so they are dropped too. */
    var stops by mutableStateOf(0); private set

    fun start() = launchOp {
        machineId = withContext(io) { device.machineId }
        val token = try {
            withContext(io) { tokens.load() }
        } catch (e: HardwareUnavailable) {
            throw e
        } catch (e: Exception) {
            // e.g. the token key was reset: run without a token, ask for it again.
            message = UiMessage("The stored GitHub token could not be read: set it again in Settings", UiMessage.Kind.ERROR)
            null
        }
        hasToken = !token.isNullOrEmpty()
        client = withContext(io) { clientFactory(token.orEmpty()) }
        loadRepos()
    }

    // --- navigation --------------------------------------------------------

    fun open(s: Screen) {
        leave()
        stack.add(s)
        load(s)
    }

    fun back(): Boolean {
        if (stack.size <= 1) return false
        leave()
        stack.removeAt(stack.lastIndex)
        load(screen)
        return true
    }

    /** Screen change: drop values and per-repo status so no screen shows another repo's state. */
    private fun leave() {
        dropSecrets()
        message = null
        grantHint = null
        joinStatus = JoinStatus.UNKNOWN
        projects = emptyList()
    }

    private fun load(s: Screen) = launchOp(repoOf(s)) {
        val c = requireClient()
        when (s) {
            Screen.Repos -> loadRepos()
            is Screen.Repo -> {
                // Fresh remote state first (machine list for the join check);
                // a failed sync still shows the local clone.
                try {
                    withContext(io) { c.sync(s.repoId) }
                } finally {
                    loadRepo(s.repoId)
                }
            }
            is Screen.Envs -> envs = strings(withContext(io) { c.listEnvs(s.repoId, s.project) })
            is Screen.Keys -> keys = strings(withContext(io) { c.listKeys(s.repoId, s.project, s.env) })
            is Screen.Grant -> machines = parseMachines(withContext(io) { c.listMachines(s.repoId) })
            is Screen.Join -> machines = parseMachines(withContext(io) { c.listMachines(s.repoId) })
            is Screen.Secret, Screen.Settings -> Unit
        }
    }

    private suspend fun loadRepos() {
        val c = client ?: return
        repos = withContext(io) { c.listRepos() }.let { json ->
            val a = JSONArray(json)
            List(a.length()) { a.getJSONObject(it).run { RepoInfo(getString("id"), getString("url"), getString("kind")) } }
        }
    }

    private suspend fun loadRepo(repoId: String) {
        val c = requireClient()
        val ps = strings(withContext(io) { c.listProjects(repoId) })
        val ms = parseMachines(withContext(io) { c.listMachines(repoId) })
        val id = machineId
        val present = id != null && ms.any { it.id == id }
        val haveBlob = withContext(io) { blobs.load(repoId) } != null
        if (repoOf(screen) != repoId) return // the user moved on: never show this repo's state elsewhere
        projects = ps
        machines = ms
        joinStatus = when {
            present && haveBlob -> JoinStatus.JOINED
            present -> JoinStatus.INTERRUPTED
            haveBlob -> JoinStatus.MISSING_REMOTE
            else -> JoinStatus.NOT_JOINED
        }
    }

    // --- repo actions -------------------------------------------------------

    fun addRepo(url: String) = launchOp {
        val c = requireClient()
        withContext(io) { c.addRepo(url.trim()) }
        loadRepos()
    }

    fun sync(repoId: String) = launchOp(repoId) {
        try {
            withContext(io) { requireClient().sync(repoId) }
            message = UiMessage("Up to date", UiMessage.Kind.INFO)
        } finally {
            loadRepo(repoId)
        }
    }

    fun push(repoId: String) = launchOp(repoId) {
        withContext(io) { requireClient().push(repoId, "nvolt mobile: update from ${MachineId.HOSTNAME}") }
        message = UiMessage("Pushed", UiMessage.Kind.INFO)
        loadRepo(repoId)
    }

    /** The conflict way out: drop local edits, keep the remote. Confirmed in the UI first. */
    fun discardLocal(repoId: String) = launchOp(repoId) {
        withContext(io) { requireClient().discardLocal(repoId) }
        message = UiMessage("Local changes discarded", UiMessage.Kind.INFO)
        reloadCurrent()
    }

    /**
     * Joins (or redoes an interrupted join for) this phone. The sealed blob is
     * stored before anything else; only then is the grant hint shown. The
     * machine ID always comes from the device key: never a second identity.
     */
    fun join(repoId: String) = launchOp(repoId) {
        val gen = stops
        val c = requireClient()
        val id = withContext(io) { device.machineId }
        val blob = withContext(io) { c.join(repoId, id, MachineId.HOSTNAME, device) }
        withContext(io) { blobs.save(repoId, blob) } // always persisted, even if the user left meanwhile
        if (stops != gen || repoOf(screen) != repoId) return@launchOp
        val orgVault = repos.firstOrNull { it.id == repoId }?.kind != "project"
        grantHint = "nvolt machine grant $id " + (if (orgVault) "-p <project> " else "") + "-e <environment>"
        if (screen != Screen.Join(repoId)) stack.add(Screen.Join(repoId))
        loadRepo(repoId)
    }

    // --- secrets --------------------------------------------------------------

    fun reveal(s: Screen.Secret) = launchOp(s.repoId) {
        val key = requireNotNull(s.key)
        val gen = stops
        val value = withUnlock(s.repoId, s.project, s.env) { it.reveal(s.repoId, s.project, s.env, key) }
        // Stopped or navigated away while Unlock/Reveal ran: the value must not appear later.
        if (stops == gen && screen == s) revealed = value
    }

    fun hide() {
        revealed = null
    }

    /** Put in the local clone (Push publishes it). */
    /** [onSaved] runs only on success (the screen clears its draft then; a failed save keeps it). */
    fun save(s: Screen.Secret, key: String, value: String, onSaved: () -> Unit = {}) = launchOp(s.repoId) {
        val gen = stops
        withUnlock(s.repoId, s.project, s.env) { it.put(s.repoId, s.project, s.env, key, value) }
        revealed = null
        message = UiMessage("Saved $key locally: Push on the repo screen to publish", UiMessage.Kind.INFO)
        if (stops != gen || screen != s) return@launchOp
        onSaved()
        if (s.key == null) {
            stack[stack.lastIndex] = s.copy(key = key)
        }
    }

    fun delete(s: Screen.Secret) = launchOp(s.repoId) {
        val key = requireNotNull(s.key)
        val gen = stops
        withUnlock(s.repoId, s.project, s.env) { it.delete(s.repoId, s.project, s.env, key) }
        if (stops == gen && screen == s) back()
        message = UiMessage("Deleted $key locally: Push on the repo screen to publish", UiMessage.Kind.INFO)
    }

    fun grant(s: Screen.Grant, machine: String) = launchOp(s.repoId) {
        withUnlock(s.repoId, s.project, s.env) { it.grant(s.repoId, s.project, s.env, machine) }
        message = UiMessage("Granted $machine on ${s.env} locally: Push on the repo screen to publish", UiMessage.Kind.INFO)
    }

    /** Runs [op]; if the environment is locked, unlocks it (fingerprint) and retries once. */
    private suspend fun <T> withUnlock(repoId: String, project: String, env: String, op: (VaultClient) -> T): T {
        val c = requireClient()
        return withContext(io) {
            try {
                op(c)
            } catch (e: Exception) {
                if (e.message?.contains(VaultClient.LOCKED) != true) throw e
                val blob = blobs.load(repoId)
                    ?: throw IllegalStateException("this phone has not joined this repo yet: Join it first")
                c.unlock(repoId, project, env, device.machineId, device, blob)
                op(c)
            }
        }
    }

    // --- settings / lifecycle ----------------------------------------------

    /** Stores the token (StrongBox-encrypted) and recreates the Client with it. */
    fun saveToken(token: String) = launchOp {
        val t = token.trim()
        withContext(io) {
            if (t.isEmpty()) tokens.clear() else tokens.save(t)
            client?.lock()
            client = clientFactory(t)
        }
        hasToken = t.isNotEmpty()
        message = UiMessage(if (t.isEmpty()) "Token removed" else "Token saved", UiMessage.Kind.INFO)
        loadRepos()
    }

    /** Activity stopped (background, screen off): zero master keys, drop shown values. */
    fun onStop() {
        dropSecrets()
        stops++
        val c = client ?: return
        scope.launch(io) { c.lock() }
    }

    fun dismissMessage() {
        message = null
    }

    private fun dropSecrets() {
        revealed = null
    }

    private suspend fun reloadCurrent() {
        when (val s = screen) {
            is Screen.Repo -> loadRepo(s.repoId)
            else -> load(s)
        }
    }

    // --- plumbing --------------------------------------------------------------

    private fun requireClient(): VaultClient = client ?: throw IllegalStateException("not ready yet")

    private fun repoOf(s: Screen): String? = when (s) {
        is Screen.Repo -> s.repoId
        is Screen.Envs -> s.repoId
        is Screen.Keys -> s.repoId
        is Screen.Secret -> s.repoId
        is Screen.Join -> s.repoId
        is Screen.Grant -> s.repoId
        Screen.Repos, Screen.Settings -> null
    }

    private fun launchOp(repoId: String? = null, op: suspend () -> Unit) {
        scope.launch {
            activeOps++
            try {
                op()
            } catch (e: HardwareUnavailable) {
                fatal = e.message ?: "StrongBox is not available"
            } catch (e: Exception) {
                message = classify(e, repoId, machineId ?: "<machine-id>")
            } finally {
                activeOps--
            }
        }
    }

    companion object {
        /** Maps a Go/Kotlin error to what the UI shows. Messages never carry secret values. */
        fun classify(e: Throwable, repoId: String?, machineId: String): UiMessage {
            val text = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
            return when {
                text.contains("biometric:") ->
                    UiMessage("Fingerprint: " + text.substringAfter("biometric:").trim() + ". Nothing was unlocked.", UiMessage.Kind.BIOMETRIC)
                text.contains(VaultClient.CONFLICT) ->
                    UiMessage(text.substring(text.indexOf(VaultClient.CONFLICT)), UiMessage.Kind.CONFLICT, repoId)
                text.contains("join this phone again") || text.contains("does not match this phone's sealing key") ||
                    text.contains("already joined and was granted") ->
                    UiMessage("$text\n\nOn another machine run: nvolt machine rm $machineId\nthen Join again here.", UiMessage.Kind.ERROR)
                else -> UiMessage(text, UiMessage.Kind.ERROR)
            }
        }

        fun strings(json: String): List<String> {
            val a = JSONArray(json)
            return List(a.length()) { a.getString(it) }
        }

        fun parseMachines(json: String): List<MachineInfo> {
            val a = JSONArray(json)
            return List(a.length()) {
                a.getJSONObject(it).run {
                    MachineInfo(getString("id"), optString("hostname"), optString("key_type"), optBoolean("has_pq"))
                }
            }
        }
    }
}

package dev.vanlid.pqvolt

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.vanlid.pqvolt.hw.HardwareUnavailable
import dev.vanlid.pqvolt.vault.BlobStore
import dev.vanlid.pqvolt.vault.Device
import dev.vanlid.pqvolt.vault.DotEnvPreview
import dev.vanlid.pqvolt.vault.GoNaming
import dev.vanlid.pqvolt.vault.GrantInfo
import dev.vanlid.pqvolt.vault.HostToken
import dev.vanlid.pqvolt.vault.HostTokenStore
import dev.vanlid.pqvolt.vault.KeyStatus
import dev.vanlid.pqvolt.vault.MachineIdStore
import dev.vanlid.pqvolt.vault.Naming
import dev.vanlid.pqvolt.vault.OnboardingLink
import dev.vanlid.pqvolt.vault.OwnMachine
import dev.vanlid.pqvolt.vault.Rc1MachineId
import dev.vanlid.pqvolt.vault.RemovalPlan
import dev.vanlid.pqvolt.vault.RepoUrlInfo
import dev.vanlid.pqvolt.vault.RewriteInfo
import dev.vanlid.pqvolt.vault.TokenStore
import dev.vanlid.pqvolt.vault.VaultClient
import dev.vanlid.pqvolt.vault.VaultStatus
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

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
    /** Show QR: the repo's onboarding link (`pqvolt mobile link`) as a QR code. */
    data class RepoQr(val repoId: String) : Screen
    /** This phone's machine QR and code in a repo, for another device's "Approve by scan" (25.3). */
    data class MachineQr(val repoId: String) : Screen
    /** The repo's machines with Remove machine (25.3, `pqvolt machine rm`). */
    data class Machines(val repoId: String) : Screen
    /** Paste a .env into an environment (25.3, `pqvolt push -f`). */
    data class ImportDotEnv(val repoId: String, val project: String, val env: String) : Screen
    data object License : Screen
}

data class RepoInfo(val id: String, val url: String, val kind: String)
/** [status]/[problem]: signed vaults only (25.4: member, pending, not-member, removed, unverified); "" otherwise. */
data class MachineInfo(
    val id: String,
    val hostname: String,
    val keyType: String,
    val hasPq: Boolean,
    val status: String = "",
    val problem: String = "",
    /** Protection tags from the record (A10, as the CLI's machine list): e.g. hw, pq:strongbox; empty from an older core. */
    val tags: List<String> = emptyList(),
)

/** Tags as the CLI prints them: "[hw, pq:strongbox]" ("" for none). */
fun formatTags(tags: List<String>): String = if (tags.isEmpty()) "" else tags.joinToString(", ", "[", "]")

/** Go's optional "tags" array (empty when absent). */
internal fun org.json.JSONObject.tags(): List<String> =
    optJSONArray("tags")?.let { a -> List(a.length()) { a.getString(it) } } ?: emptyList()

/** One ListAccess entry: [scheme] "v1" | "v2" | ""; [reason] why not grantable (or "has access"). */
data class AccessInfo(
    val id: String,
    val hostname: String,
    val keyType: String,
    val hasAccess: Boolean,
    val scheme: String,
    val canGrant: Boolean,
    val canRewrap: Boolean,
    val reason: String,
    /** classical_alg: rsa-oaep-sha256 | p256-ecdh | p384-ecdh | p521-ecdh | x25519 ("" from older cores). */
    val classicalAlg: String = "",
    val hasPq: Boolean = false,
    /** The machine code of the vault's record ("XXXX-XXXX-XXXX-XXXX-XXXX"; "" when its keys do not decode). */
    val code: String = "",
    /** Signed vaults (25.4): member, pending, not-member, removed, unverified; "" otherwise. A grant of a not-member vouches (asked first). */
    val memberStatus: String = "",
    /** Protection tags from the record (A10); empty from an older core. */
    val tags: List<String> = emptyList(),
) {
    /** wrap_scheme as shown: v1, hybrid v2, classical-v1 (or ""). */
    val wrapLabel: String
        get() = when (scheme) {
            "v1" -> "v1"
            "v2" -> "hybrid v2"
            "classical" -> "classical-v1"
            else -> ""
        }

    /** "has access (hybrid v2, p256-ecdh)" / "(classical-v1, x25519)" / "(v1, rsa-oaep-sha256)". */
    val accessLabel: String
        get() = "has access (" + listOf(wrapLabel, classicalAlg).filter { it.isNotEmpty() }.joinToString(", ").ifEmpty { "unknown" } + ")"

    /** What a grant would write for a machine without access. */
    val willGetLabel: String get() = if (hasPq) "will get a hybrid v2 wrap" else "will get a classical-v1 wrap"
}

/**
 * Approving one machine on the Grant screen (25.3, machine QR for approving): the vault
 * record's [code] is compared with the device, by scanning its machine QR or by eye.
 * Grant is offered while [result] is UNCHECKED (by-eye "Codes match") or MATCH, never
 * after a MISMATCH ([detail] says why).
 */
data class Approval(val machineId: String, val code: String, val result: Result = Result.UNCHECKED, val detail: String = "") {
    enum class Result { UNCHECKED, MATCH, MISMATCH }
}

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

/** One environment of one repo. */
data class EnvRef(val repoId: String, val project: String, val env: String)

/** [pushRepo]: a local change in that repo waits for Push (the banner offers "Push now"). */
data class UiMessage(val text: String, val kind: Kind, val repoId: String? = null, val pushRepo: String? = null) {
    /**
     * NOT_TRUSTED (25.4): a signed vault whose vault ID is not confirmed yet: offer Review vault ID (never
     * Discard local changes, never pins). UNVERIFIED (25.4): Go's "signed vault: ..." text, shown as is.
     */
    enum class Kind { INFO, ERROR, BIOMETRIC, CONFLICT, REWRITTEN, NOT_TRUSTED, UNVERIFIED }
}

/**
 * A vouch confirmation (25.4, signed vaults): granting a machine that is not a member yet ([Kind.GRANT]: the grant
 * vouches for it) or vouching for a pending machine ([Kind.VOUCH]). Shows its signing, device and PQ key
 * fingerprints; nothing is written before the user confirms.
 */
data class VouchRequest(
    val screen: Screen.Grant,
    val info: GrantInfo,
    val kind: Kind,
    /**
     * The machine code the user confirmed with the device (review 25.4): [Kind.GRANT] the approval's code (scanned or
     * compared by eye), [Kind.VOUCH] the code the dialog shows (compared by eye). Go writes the vouch only when it is
     * still the code of the machine file.
     */
    val code: String,
    /** [Kind.GRANT] after a matching scan of the device's machine QR. */
    val scanned: Boolean = false,
) {
    enum class Kind { GRANT, VOUCH }
}

/** The vouch confirmation's texts (the same on iOS). */
object VouchText {
    fun title(id: String) = "Vouch for $id?"
    const val GRANT_BODY = "This device is not a member of the vault yet. Granting access also vouches for it: it can then " +
        "sign changes. Only continue if this is a device you trust."
    const val VOUCH_BODY = "This machine is pending: it can read what it was granted but cannot sign changes until a member " +
        "vouches for its signing key. Only continue if this is a device you trust."
    const val COMPARE = "Compare the machine code with what that device shows (pqvolt app: This phone's code; a computer: " +
        "`pqvolt machine show`). The code covers its signing key too: vouch only when they are equal."
    const val SCANNED_MATCH = "The scanned machine QR matched this code, which covers the signing key too."
    /** The record changed between the approval and the vouch confirmation. */
    fun codeChanged(id: String) =
        "The vault's record for $id changed since you compared its code: nothing was granted. Compare the code again."
    fun removedHint(id: String) = "Removed. Re-admit it from a computer: pqvolt machine grant $id --readmit"
    fun vouched(id: String) = "Vouched for $id locally. Push to publish it."
}

/** The trust dialog of a signed vault (25.4): first contact or a switch to signed (asks), or read-only vault info. */
data class PendingTrust(val repoId: String, val status: VaultStatus, val readOnly: Boolean = false)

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
    private val ids: MachineIdStore,
    /** Tokens for git hosts other than github.com (25.3), one per host. */
    private val hostTokens: HostTokenStore,
    private val naming: Naming = GoNaming,
    private val main: CoroutineContext = Dispatchers.Main.immediate,
    private val io: CoroutineContext = Dispatchers.IO,
    /** Settings > About > Check for updates (rc3 item 1). */
    val updates: UpdateState = UpdateState.unavailable(main, io),
    /** Settings > Lock app with fingerprint (rc1 A11); off by default. */
    val appLock: AppLock = AppLock.disabled(main, io),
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
    /** The device key's fingerprint ("SHA256:..."): the suffix source of every machine ID of this phone. */
    var fingerprint by mutableStateOf<String?>(null); private set
    /** The device display name (hostname for Join, prefill source). */
    var deviceName by mutableStateOf(""); private set
    private var publicDer: ByteArray? = null
    /** The machine ID this phone has (or had) in the open repo; null = never joined it. */
    var machineId by mutableStateOf<String?>(null); private set
    /** Join screen: the name to prefill (Go SuggestMachineName). */
    var suggestedName by mutableStateOf<String?>(null); private set
    var hasToken by mutableStateOf(false); private set

    /** Hosts with a stored token (Settings list): host to user name; never the token. */
    var hosts by mutableStateOf<List<Pair<String, String>>>(emptyList()); private set
    /**
     * A typed repo URL on a git host without a stored token: the repo screen
     * asks for that host's token (or adds without one) before anything is
     * cloned or stored.
     */
    var pendingHost by mutableStateOf<RepoUrlInfo?>(null); private set

    /**
     * Local changes per repo waiting for Push: the count from the last sync
     * summary (local_unpushed), [UNPUSHED_UNKNOWN] after a local edit since
     * (Go has no cheap count), 0 / absent = nothing to push.
     */
    private val unpushed = mutableStateMapOf<String, Int>()

    /** > 0: that many local changes; [UNPUSHED_UNKNOWN]: some; 0: none known. */
    fun unpushedCount(repoId: String): Int = unpushed[repoId] ?: 0

    /** The repo whose Sync/Push the screen header offers: only the screens below the repo screen. */
    val headerRepo: String?
        get() = when (val s = screen) {
            is Screen.Envs, is Screen.Keys, is Screen.Secret, is Screen.Grant, is Screen.Machines, is Screen.ImportDotEnv -> repoOf(s)
            else -> null
        }

    var repos by mutableStateOf<List<RepoInfo>>(emptyList()); private set
    var projects by mutableStateOf<List<String>>(emptyList()); private set
    var envs by mutableStateOf<List<String>>(emptyList()); private set
    var keys by mutableStateOf<List<String>>(emptyList()); private set
    /** Keys screen of a signed vault (25.4): each key's verification status; empty for unsigned vaults. */
    var keyStatuses by mutableStateOf<List<KeyStatus>>(emptyList()); private set
    /** The environment [keys] / [keyStatuses] belong to. */
    private var keysFor: EnvRef? = null
    /** Whether a repo is signed (from its last VaultStatus); not UI state. */
    private val signedKnown = mutableMapOf<String, Boolean>()

    /** Go's problem text when [key] of the Keys screen's env did not verify (signed vaults); null otherwise. */
    fun unverifiedProblem(key: String): String? =
        keyStatuses.firstOrNull { it.name == key && !it.verified }?.let { it.problem.ifEmpty { "signed vault: $key does not verify" } }
    var machines by mutableStateOf<List<MachineInfo>>(emptyList()); private set
    /** Grant screen: every machine with its access to the env, in Go's order (grantable first). */
    var access by mutableStateOf<List<AccessInfo>>(emptyList()); private set
    /** Keys/Grant screen: machines removed from this env without a rotation (Go RotationPending); empty = none. */
    var rotationPending by mutableStateOf<List<String>>(emptyList()); private set
    var joinStatus by mutableStateOf(JoinStatus.UNKNOWN); private set
    /** Shown on the Join screen once the blob is stored. */
    var grantHint by mutableStateOf<String?>(null); private set

    /**
     * Environments this session unlocked (Go holds their keys; it has no query, so
     * the app tracks it like iOS). Cleared by Lock, onStop, a new Client and
     * DiscardLocal; a Go "locked" error (e.g. key dropped on a remote rotation)
     * removes the entry before the automatic re-unlock.
     */
    var unlocked by mutableStateOf<Set<EnvRef>>(emptySet()); private set

    fun isUnlocked(repoId: String, project: String, env: String) = EnvRef(repoId, project, env) in unlocked

    /**
     * Lock button: zeroes every unlocked environment's key (Go Client.Lock); the next reveal asks again.
     * The shown value (and a draft Edit filled from it) goes too.
     */
    fun lock() = launchOp {
        dropSecrets()
        unlocked = emptySet()
        val c = client ?: return@launchOp
        withContext(io) { c.lock() }
    }

    /** Camera scanner shown (Scan QR). */
    var scanning by mutableStateOf(false); private set
    /** A scanned, parsed link awaiting the user's confirmation: nothing is stored before that. */
    var pendingLink by mutableStateOf<OnboardingLink?>(null); private set

    /** The one revealed secret value (auto-hidden by the Secret screen after 30 s). */
    var revealed by mutableStateOf<String?>(null); private set
    /** Bumped on every [onStop]; screens key typed drafts on it so they are dropped too. */
    var stops by mutableStateOf(0); private set

    /**
     * The Secret screen's "New value" draft holds what Edit copied from [revealed].
     * Such a draft lives exactly as long as the value: Hide, the 30 s auto-hide,
     * Lock, stop, leaving the screen and Save drop it ([editDrops]). A draft the
     * user only typed keeps the rc2 behaviour (dropped on stop, leave and Save).
     */
    var editFilled by mutableStateOf(false); private set
    /** Bumped whenever an Edit-filled draft is dropped; the Secret screen keys its draft on it. */
    var editDrops by mutableStateOf(0); private set

    /** The approval dialog of the Grant screen (null = closed). */
    var approval by mutableStateOf<Approval?>(null); private set
    /** The camera is scanning a machine QR (Approve by scan); [approveTarget] the machine it must be, null = any. */
    var machineScanning by mutableStateOf(false); private set
    private var approveTarget: String? = null
    /** This phone's machine QR on [Screen.MachineQr] (null until loaded). */
    var ownMachine by mutableStateOf<OwnMachine?>(null); private set

    /** The vouch confirmation of the Grant screen (25.4, signed vaults); null = closed. */
    var pendingVouch by mutableStateOf<VouchRequest?>(null); private set

    /** The Remove machine confirmation (Machines screen): Go's plan; null = closed. */
    var removalPlan by mutableStateOf<RemovalPlan?>(null); private set
    /** Import .env: the key names the checked text adds / replaces (never values); null = not checked. */
    var dotenvPreview by mutableStateOf<DotEnvPreview?>(null); private set

    /** The trust dialog of a signed vault (25.4): shown while set. Nothing is pinned before [trustVault]. */
    var pendingTrust by mutableStateOf<PendingTrust?>(null); private set
    /** The open repo's signed-vault state (repo screen's vault line, Show QR's vault ID); null until loaded. */
    var vaultStatus by mutableStateOf<VaultStatus?>(null); private set
    /** Why VaultStatus failed for the open repo (e.g. a vault ID mismatch: the repo screen offers Forget trust). */
    var vaultStatusError by mutableStateOf<String?>(null); private set

    /** Show QR: the link drawn (repo only unless [qrIncludeToken]); null when there is none. */
    var qrLink by mutableStateOf<String?>(null); private set
    /** Show QR: "Include this device's token". Off whenever a screen opens and on every stop. */
    var qrIncludeToken by mutableStateOf(false); private set
    /** Show QR: why no code is drawn (vault not checked, or not confirmed yet); null when [qrLink] is set. */
    var qrError by mutableStateOf<String?>(null); private set

    fun start() = launchOp {
        val (der, name) = withContext(io) { device.publicDer() to device.name }
        publicDer = der
        fingerprint = naming.fingerprint(der)
        deviceName = name
        val token = try {
            withContext(io) { tokens.load() }
        } catch (e: HardwareUnavailable) {
            throw e
        } catch (e: Exception) {
            // e.g. the token key was reset: run without a token, ask for it again.
            message = UiMessage(TOKEN_UNREADABLE, UiMessage.Kind.ERROR)
            null
        }
        hasToken = !token.isNullOrEmpty()
        client = withContext(io) { newClient(token.orEmpty()) }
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
        qrIncludeToken = false
        qrLink = null
        approval = null
        machineScanning = false
        approveTarget = null
        ownMachine = null
        removalPlan = null
        pendingVouch = null
        dotenvPreview = null
        pendingHost = null
        message = null
        grantHint = null
        joinStatus = JoinStatus.UNKNOWN
        projects = emptyList()
        // Review 25.4 D-L4: never another screen's lists while the next one loads or fails (the key list is
        // dropped when another environment's Keys screen loads: its Secret screens use its statuses).
        envs = emptyList()
        machines = emptyList()
        access = emptyList()
        rotationPending = emptyList()
        machineId = null
        suggestedName = null
        vaultStatus = null
        vaultStatusError = null
        qrError = null
    }

    private fun load(s: Screen) = launchOp(repoOf(s)) {
        val c = requireClient()
        when (s) {
            Screen.Repos -> loadRepos()
            is Screen.Repo -> {
                // Fresh remote state first (machine list for the join check);
                // a failed sync still shows the local clone.
                try {
                    val summary = withContext(io) { c.syncWithSummary(s.repoId) }
                    noteSummary(s.repoId, summary)
                    if (screen == s) message = UiMessage(naming.syncMessage(summary), UiMessage.Kind.INFO)
                } finally {
                    loadVaultStatus(s.repoId)
                    loadRepo(s.repoId)
                }
            }
            is Screen.Envs -> envs = strings(withContext(io) { c.listEnvs(s.repoId, s.project) })
            is Screen.Keys -> {
                // Review 25.4 D-L4: another environment's keys and statuses never show while this one loads or fails.
                val ref = EnvRef(s.repoId, s.project, s.env)
                if (keysFor != ref) {
                    keys = emptyList()
                    keyStatuses = emptyList()
                    keysFor = ref
                }
                // Signed vault (25.4): every key with its verification status (spec 6: unverified files are
                // listed and marked, not failed); unsigned: the names as before.
                if (isSigned(s.repoId)) {
                    val ks = KeyStatus.parseList(withContext(io) { c.listKeysStatus(s.repoId, s.project, s.env) })
                    if (screen != s) return@launchOp
                    keyStatuses = ks
                    keys = ks.map { it.name }
                } else {
                    val ks = strings(withContext(io) { c.listKeys(s.repoId, s.project, s.env) })
                    if (screen != s) return@launchOp
                    keyStatuses = emptyList()
                    keys = ks
                }
                loadPending(s, s.repoId, s.project, s.env)
            }
            is Screen.Grant -> {
                // This phone's own ID in the repo, so it is never offered for grant/revoke.
                val id = withContext(io) { ids.load(s.repoId) }
                if (screen == s) machineId = id
                loadAccess(s)
                loadPending(s, s.repoId, s.project, s.env)
            }
            is Screen.Join -> {
                val json = withContext(io) { c.listMachines(s.repoId) }
                val ms = parseMachines(json)
                val id = machineIdFor(s.repoId, ms)
                if (screen != s) return@launchOp
                machines = ms
                machineId = id
                suggestedName = naming.suggestName(json, deviceName)
            }
            is Screen.RepoQr -> {
                loadVaultStatus(s.repoId)
                if (screen == s) showRepoOnlyQr(s.repoId)
            }
            is Screen.MachineQr -> loadOwnMachine(s)
            is Screen.Machines -> {
                val id = withContext(io) { ids.load(s.repoId) }
                val ms = parseMachines(withContext(io) { c.listMachines(s.repoId) })
                if (screen != s) return@launchOp
                machineId = id
                machines = ms
            }
            is Screen.Secret, is Screen.ImportDotEnv, Screen.Settings, Screen.License -> Unit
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
        val id = machineIdFor(repoId, ms)
        val present = id != null && ms.any { it.id == id }
        val haveBlob = withContext(io) { blobs.load(repoId) } != null
        if (repoOf(screen) != repoId) return // the user moved on: never show this repo's state elsewhere
        projects = ps
        machines = ms
        machineId = id
        joinStatus = when {
            present && haveBlob -> JoinStatus.JOINED
            present -> JoinStatus.INTERRUPTED
            haveBlob -> JoinStatus.MISSING_REMOTE
            else -> JoinStatus.NOT_JOINED
        }
    }

    /**
     * The machine ID this phone uses in [repoId]: the one stored at join, else an
     * rc1 join (rc1 stored nothing; its ID was `<prefix>-<8 hex sha256(DER)>`): a
     * repo machine with that suffix whose sealing key exists on this phone is
     * adopted and stored. null = this phone never joined the repo.
     */
    private suspend fun machineIdFor(repoId: String, ms: List<MachineInfo>): String? = withContext(io) {
        ids.load(repoId) ?: run {
            val der = publicDer ?: return@run null
            ms.map { it.id }
                .firstOrNull { Rc1MachineId.matches(it, der) && device.hasSealer(it) }
                ?.also { ids.save(repoId, it) }
        }
    }

    // --- repo actions -------------------------------------------------------

    /**
     * Manual add. GitHub URLs (and hosts with a stored token) are added at
     * once; a URL on another git host without a token becomes [pendingHost]
     * first, so the host is shown before a token is asked for or used.
     */
    fun addRepo(url: String) = launchOp {
        pendingHost = null
        val info = naming.repoUrlInfo(url.trim())
        if (!info.github && hosts.none { it.first == info.host }) {
            pendingHost = info
            return@launchOp
        }
        val c = requireClient()
        val id = withContext(io) { c.addRepo(info.url) }
        loadRepos()
        askTrustIfSigned(id)
    }

    /**
     * The user gave [pendingHost]'s token: Go checks it, it is stored
     * (StrongBox-encrypted) for that host only, then the repo is added.
     * [username] "" = the host's default.
     */
    fun saveHostTokenAndAdd(username: String, token: String) {
        val info = pendingHost ?: return
        pendingHost = null
        launchOp {
            val c = requireClient()
            val user = username.trim().ifEmpty { info.username }
            val t = HostToken(info.host, user, token.trim())
            withContext(io) {
                c.setHostToken(t.host, t.username, t.token)
                hostTokens.save(t)
            }
            loadHosts()
            val id = try {
                withContext(io) { c.addRepo(info.url) }
            } catch (e: Exception) {
                if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                // The add failed: the token typed for it is not kept (nothing stored before this add is touched).
                withContext(io) {
                    hostTokens.delete(info.host)
                    c.setHostToken(info.host, "", "")
                }
                loadHosts()
                val m = classify(e, null, machineId ?: "<machine-id>")
                message = m.copy(text = m.text + "\n\nThe token for ${info.host} was not kept.")
                return@launchOp
            }
            message = UiMessage("Added $id; token for ${info.host} saved", UiMessage.Kind.INFO)
            loadRepos()
            askTrustIfSigned(id)
        }
    }

    /** Adds [pendingHost]'s repo without a token (public repos only). */
    fun addPendingWithoutToken() {
        val info = pendingHost ?: return
        pendingHost = null
        launchOp {
            val c = requireClient()
            val id = withContext(io) { c.addRepo(info.url) }
            loadRepos()
            askTrustIfSigned(id)
        }
    }

    fun dismissHostToken() {
        pendingHost = null
    }

    /** Settings: forget [host]'s token (on this phone and in the running Client). Its repos stay. */
    fun removeHostToken(host: String) = launchOp {
        withContext(io) {
            hostTokens.delete(host)
            client?.setHostToken(host, "", "")
        }
        loadHosts()
        message = UiMessage("Token for $host removed", UiMessage.Kind.INFO)
    }

    private suspend fun loadHosts() {
        hosts = withContext(io) { hostTokens.list() }.map { it.host to it.username }
    }

    /**
     * A Client with the GitHub [token] and every stored host token. A host
     * token Go refuses (or that cannot be read) is skipped and reported; the
     * GitHub token never depends on them.
     */
    private suspend fun newClient(token: String): VaultClient {
        val c = withContext(io) { clientFactory(token) }
        val stored = try {
            withContext(io) { hostTokens.list() }
        } catch (e: HardwareUnavailable) {
            throw e
        } catch (e: Exception) {
            message = UiMessage("The stored tokens for other git hosts could not be read: add them again", UiMessage.Kind.ERROR)
            emptyList()
        }
        val applied = stored.filter { t ->
            try {
                withContext(io) { c.setHostToken(t.host, t.username, t.token) }
                true
            } catch (e: Exception) {
                message = UiMessage("The stored token for ${t.host} was not used: ${e.message}", UiMessage.Kind.ERROR)
                false
            }
        }
        hosts = applied.map { it.host to it.username }
        return c
    }

    /** The repo screen's Sync, also offered in the header of the screens below it (no fingerprint). */
    fun sync(repoId: String) = launchOp(repoId) {
        try {
            val summary = withContext(io) { requireClient().syncWithSummary(repoId) }
            noteSummary(repoId, summary)
            message = UiMessage(naming.syncMessage(summary), UiMessage.Kind.INFO)
        } finally {
            refreshAfterGit(repoId)
        }
    }

    /** The repo screen's Push, also in the header below it while [unpushedCount] is not 0. */
    fun push(repoId: String) = launchOp(repoId) {
        withContext(io) { requireClient().push(repoId, "pqvolt mobile: update from ${deviceName.ifBlank { "phone" }}") }
        unpushed.remove(repoId)
        message = UiMessage("Pushed", UiMessage.Kind.INFO)
        refreshAfterGit(repoId)
    }

    /** After Sync/Push: the repo state, plus the lower screen the user is on (its list may have changed). */
    private suspend fun refreshAfterGit(repoId: String) {
        loadRepo(repoId)
        val s = screen
        if (s !is Screen.Repo && repoOf(s) == repoId) load(s)
    }

    private fun noteSummary(repoId: String, summary: String) {
        val n = try { JSONObject(summary).optInt("local_unpushed", -1) } catch (e: Exception) { -1 }
        if (n >= 0) unpushed[repoId] = n
    }

    /** A local edit happened in [repoId]: Push has something to publish. */
    private fun markUnpushed(repoId: String) {
        unpushed[repoId] = UNPUSHED_UNKNOWN
    }

    /** The conflict way out: drop local edits, keep the remote. Confirmed in the UI first. */
    fun discardLocal(repoId: String) = launchOp(repoId) {
        withContext(io) { requireClient().discardLocal(repoId) }
        unpushed.remove(repoId)
        unlocked = unlocked.filterTo(mutableSetOf()) { it.repoId != repoId } // Go dropped the repo's keys
        message = UiMessage("Local changes discarded", UiMessage.Kind.INFO)
        reloadCurrent()
    }

    /** The rewrite review dialog: shown while set. */
    var pendingRewrite by mutableStateOf<Pair<String, RewriteInfo>?>(null); private set

    /** Loads what the rewrite would drop and opens the review dialog. */
    fun reviewRewrite(repoId: String) = launchOp(repoId) {
        val info = withContext(io) { RewriteInfo.parse(requireClient().rewriteStatus(repoId)) }
        if (info.rewritten) {
            pendingRewrite = repoId to info
        } else {
            message = UiMessage("The remote history is no longer rewritten. Sync again.", UiMessage.Kind.INFO)
        }
    }

    /** Confirmed in the dialog: follow the rewritten history (local changes not pushed are discarded). */
    fun acceptRewrite() {
        val (repoId, info) = pendingRewrite ?: return
        pendingRewrite = null
        launchOp(repoId) {
            withContext(io) { requireClient().acceptRewrite(repoId, info.remote) }
            unpushed.remove(repoId)
            unlocked = unlocked.filterTo(mutableSetOf()) { it.repoId != repoId } // Go dropped the repo's keys
            message = UiMessage("Now following the rewritten history of ${info.branch}", UiMessage.Kind.INFO)
            reloadCurrent()
        }
    }

    fun cancelRewrite() {
        pendingRewrite = null
    }

    /** Join screen: null when [name] is usable, else the reason (Go's ValidateMachineName). */
    fun nameError(name: String): String? = naming.nameError(name)

    /** Join screen: the machine ID [name] gives on this phone (Go MachineID). */
    fun previewMachineId(name: String): String? =
        fingerprint?.takeIf { nameError(name) == null }?.let { naming.machineId(name, it) }

    /**
     * Joins this phone. [name] given (Join screen): the machine ID is
     * Go MachineID(name, fingerprint). [name] null (Redo / Re-join): the ID this
     * phone already has in the repo, so a re-join never creates a second identity.
     * The ID is stored before Join pushes; the sealed blob is stored before
     * anything else afterwards; only then is the grant hint shown.
     */
    fun join(repoId: String, name: String? = null) = launchOp(repoId) {
        val gen = stops
        val c = requireClient()
        val id = if (name == null) {
            requireNotNull(machineId ?: withContext(io) { ids.load(repoId) }) { "no machine ID for this repo yet: use Join" }
        } else {
            nameError(name)?.let { throw IllegalArgumentException(it) }
            naming.machineId(name, requireNotNull(fingerprint) { "not ready yet" })
        }
        withContext(io) { ids.save(repoId, id) }
        machineId = id
        val blob = withContext(io) { c.join(repoId, id, deviceName, device) }
        withContext(io) { blobs.save(repoId, blob) } // always persisted, even if the user left meanwhile
        if (stops != gen || repoOf(screen) != repoId) return@launchOp
        val orgVault = repos.firstOrNull { it.id == repoId }?.kind != "project"
        grantHint = "pqvolt machine grant $id " + (if (orgVault) "-p <project> " else "") + "-e <environment>"
        if (screen != Screen.Join(repoId)) stack.add(Screen.Join(repoId))
        loadRepo(repoId)
    }

    // --- secrets --------------------------------------------------------------

    fun reveal(s: Screen.Secret) = launchOp(s.repoId) {
        val key = requireNotNull(s.key)
        // An unverified secret (signed vault) is never decrypted or shown.
        unverifiedProblem(key)?.let {
            message = UiMessage(it, UiMessage.Kind.UNVERIFIED, s.repoId)
            return@launchOp
        }
        val gen = stops
        val value = withUnlock(s.repoId, s.project, s.env) { it.reveal(s.repoId, s.project, s.env, key) }
        // Stopped or navigated away while Unlock/Reveal ran: the value must not appear later.
        if (stops == gen && screen == s) revealed = value
    }

    fun hide() {
        dropSecrets()
    }

    /**
     * Edit: the revealed value for the "New value" draft (null when nothing is
     * revealed: the button is shown only while it is). The draft it fills is
     * dropped together with the value ([editDrops]).
     */
    fun edit(): String? {
        val v = revealed ?: return null
        val k = (screen as? Screen.Secret)?.key
        if (k != null && unverifiedProblem(k) != null) return null
        editFilled = true
        return v
    }

    /** Put in the local clone (Push publishes it). */
    /** [onSaved] runs only on success (the screen clears its draft then; a failed save keeps it). */
    fun save(s: Screen.Secret, key: String, value: String, onSaved: () -> Unit = {}) = launchOp(s.repoId) {
        val gen = stops
        withUnlock(s.repoId, s.project, s.env) { it.put(s.repoId, s.project, s.env, key, value) }
        dropSecrets()
        markUnpushed(s.repoId)
        message = UiMessage("Saved $key locally, not pushed yet", UiMessage.Kind.INFO, pushRepo = s.repoId)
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
        markUnpushed(s.repoId)
        message = UiMessage("Deleted $key locally, not pushed yet", UiMessage.Kind.INFO, pushRepo = s.repoId)
    }

    fun grant(s: Screen.Grant, machine: String) = grantWith(s, machine, null, "")

    /**
     * [allowVouch] null: Go Grant (unsigned vaults, as before); else Go GrantSigned (true only after the vouch dialog),
     * with the machine [code] the user confirmed (review 25.4).
     */
    private fun grantWith(s: Screen.Grant, machine: String, allowVouch: Boolean?, code: String) = launchOp(s.repoId) {
        withUnlock(s.repoId, s.project, s.env) {
            if (allowVouch == null) it.grant(s.repoId, s.project, s.env, machine)
            else it.grantSigned(s.repoId, s.project, s.env, machine, allowVouch, code)
        }
        markUnpushed(s.repoId)
        message = UiMessage("Granted $machine on ${s.env} locally, not pushed yet", UiMessage.Kind.INFO, pushRepo = s.repoId)
        if (screen == s) loadAccess(s)
    }

    // --- approving a machine (25.3: machine QR / machine code) ------------------

    /** Tap on a grantable machine: opens its approval (the code is compared before Grant). */
    fun startApprove(machine: String) {
        val row = access.firstOrNull { it.id == machine && it.canGrant } ?: return
        message = null
        approval = Approval(row.id, row.code)
    }

    fun cancelApprove() {
        approval = null
    }

    /** "Approve by scan": the camera reads the device's machine QR; [machine] null = any pending machine. */
    fun approveByScan(machine: String? = approval?.machineId) {
        message = null
        approveTarget = machine
        machineScanning = true
    }

    fun cancelMachineScan() {
        machineScanning = false
    }

    /**
     * A decoded machine QR (the scan seam). Parsed by Go ParseMachineLink only; the
     * scanned ID is looked up in the pulled access list and the codes compared. A match
     * offers Grant; a different code (or another machine than the one being approved) is a
     * MISMATCH that never offers Grant. Nothing is granted here.
     */
    fun onMachineScanned(text: String) {
        machineScanning = false
        val target = approveTarget
        approveTarget = null
        val scanned = try {
            naming.parseMachineLink(text)
        } catch (e: Exception) {
            message = UiMessage("Not a pqvolt machine QR: " + (e.message ?: "unreadable"), UiMessage.Kind.ERROR)
            return
        }
        if (target != null && scanned.id != target) {
            val code = access.firstOrNull { it.id == target }?.code.orEmpty()
            approval = Approval(target, code, Approval.Result.MISMATCH,
                "The scanned QR is machine ${scanned.id}, not $target. Do not grant $target on the strength of this scan.")
            return
        }
        val row = access.firstOrNull { it.id == scanned.id }
        when {
            row == null -> message = UiMessage(
                "Machine ${scanned.id} is not in this repo's machine list. Sync, or let that device join first.", UiMessage.Kind.ERROR)
            row.id == machineId -> message = UiMessage("That is this phone's own machine QR.", UiMessage.Kind.ERROR)
            row.hasAccess -> message = UiMessage("${row.id} already has access to this environment.", UiMessage.Kind.INFO)
            !row.canGrant -> message = UiMessage("${row.id} cannot be granted: ${row.reason.ifEmpty { "refused" }}", UiMessage.Kind.ERROR)
            row.code.isEmpty() || row.code != scanned.code -> approval = Approval(row.id, row.code, Approval.Result.MISMATCH,
                "The codes differ: the vault's record for ${row.id} is not the device you scanned. Do not grant it; " +
                    "someone may have changed the record. Ask that device to join again, or remove the record.")
            else -> approval = Approval(row.id, row.code, Approval.Result.MATCH)
        }
    }

    /** Grant from the approval dialog: after a matching scan, or the by-eye "Codes match". Never after a mismatch. */
    fun confirmApprove(s: Screen.Grant) {
        val a = approval ?: return
        if (a.result == Approval.Result.MISMATCH || a.code.isEmpty()) return
        approval = null
        // Review 25.4 D-N3: the listed record must still have the code the user compared.
        if (access.firstOrNull { it.id == a.machineId }?.code != a.code) {
            message = UiMessage(VouchText.codeChanged(a.machineId), UiMessage.Kind.ERROR, s.repoId)
            return
        }
        val status = access.firstOrNull { it.id == a.machineId }?.memberStatus.orEmpty()
        if (status == "not-member") {
            // Signed vault: this grant would vouch for the machine: ask first.
            launchOp(s.repoId) {
                val info = GrantInfo.parse(withContext(io) { requireClient().grantInfo(s.repoId, a.machineId) })
                // The code the user confirmed must still be the record's (review 25.4 C-M2 / D-N3).
                if (info.code != a.code) throw IllegalStateException(VouchText.codeChanged(a.machineId))
                if (screen == s) {
                    pendingVouch = VouchRequest(s, info, VouchRequest.Kind.GRANT, a.code, scanned = a.result == Approval.Result.MATCH)
                }
            }
            return
        }
        // Signed vault: a member or pending member, never a vouch; unsigned: Grant as before.
        grantWith(s, a.machineId, if (status.isEmpty()) null else false, a.code)
    }

    // --- signed vaults: vouch (25.4) ------------------------------------------------

    /** "Vouch" on a pending machine: its fingerprints first (no unlock yet). */
    fun startVouch(s: Screen.Grant, machine: String) = launchOp(s.repoId) {
        message = null
        val info = GrantInfo.parse(withContext(io) { requireClient().grantInfo(s.repoId, machine) })
        if (screen == s) pendingVouch = VouchRequest(s, info, VouchRequest.Kind.VOUCH, info.code)
    }

    fun cancelVouch() {
        pendingVouch = null
    }

    /**
     * Confirmed: grant with the vouch (allowVouch true: the only call that passes it), or vouch for a pending
     * machine. Local until Push; unlocks the environment (fingerprint) only when it is locked.
     */
    fun confirmVouch() {
        val v = pendingVouch ?: return
        if (v.code.isEmpty()) return
        pendingVouch = null
        when (v.kind) {
            VouchRequest.Kind.GRANT -> grantWith(v.screen, v.info.id, true, v.code)
            VouchRequest.Kind.VOUCH -> launchOp(v.screen.repoId) {
                val s = v.screen
                withUnlock(s.repoId, s.project, s.env) { it.vouch(s.repoId, v.info.id, v.code) }
                markUnpushed(s.repoId)
                message = UiMessage(VouchText.vouched(v.info.id), UiMessage.Kind.INFO, pushRepo = s.repoId)
                if (screen == s) loadAccess(s)
            }
        }
    }

    /**
     * This phone's machine QR (Go OwnMachine): the code from the phone's own keys, which
     * needs the ML-KEM seed unsealed (one fingerprint). Not joined: says so.
     */
    private suspend fun loadOwnMachine(s: Screen.MachineQr) {
        val c = requireClient()
        val id = withContext(io) { ids.load(s.repoId) }
        val blob = withContext(io) { blobs.load(s.repoId) }
        if (id == null || blob == null) {
            if (screen == s) message = UiMessage("This phone has not joined this repo yet: Join it first", UiMessage.Kind.ERROR)
            return
        }
        val gen = stops
        val own = OwnMachine.parse(withContext(io) { c.ownMachine(s.repoId, id, device, blob) })
        if (stops == gen && screen == s) ownMachine = own
    }

    /** Explicit "re-wrap as v2" for a machine whose wrap is v1 (Go Rewrap; needs the env unlocked, like Grant). */
    fun rewrap(s: Screen.Grant, machine: String) = launchOp(s.repoId) {
        withUnlock(s.repoId, s.project, s.env) { it.rewrap(s.repoId, s.project, s.env, machine) }
        markUnpushed(s.repoId)
        message = UiMessage("Re-wrapped $machine as hybrid v2 on ${s.env} locally, not pushed yet", UiMessage.Kind.INFO, pushRepo = s.repoId)
        if (screen == s) loadAccess(s)
    }

    /**
     * Revokes [machines]' access to the env (Go Revoke; one fingerprint via the
     * automatic unlock), then pushes. A refusal shows Go's message and nothing
     * is pushed; a failed push keeps the change local and offers Push now
     * (a conflict keeps its Discard way out instead).
     */
    fun revoke(s: Screen.Grant, machines: List<String>, rotate: Boolean) = launchOp(s.repoId) {
        if (machines.isEmpty()) return@launchOp
        val ids = JSONArray(machines).toString()
        withUnlock(s.repoId, s.project, s.env) { it.revoke(s.repoId, s.project, s.env, ids, rotate) }
        val what = "Revoked ${machines.joinToString(", ")} from ${s.env}" +
            if (rotate) " and rotated its key" else " without rotating (rotation pending)"
        try {
            withContext(io) { requireClient().push(s.repoId, "pqvolt mobile: revoke ${machines.joinToString(" ")} from ${s.project}/${s.env}") }
            unpushed.remove(s.repoId)
            message = UiMessage("$what; pushed", UiMessage.Kind.INFO)
        } catch (e: Exception) {
            markUnpushed(s.repoId)
            val m = classify(e, s.repoId, machineId ?: "<machine-id>")
            message = if (m.kind == UiMessage.Kind.CONFLICT) m else m.copy(text = "$what locally, push failed: ${m.text}", pushRepo = s.repoId)
        }
        if (screen == s) {
            loadAccess(s)
            loadPending(s, s.repoId, s.project, s.env)
        }
    }

    private suspend fun loadPending(s: Screen, repoId: String, project: String, env: String) {
        val json = withContext(io) { requireClient().rotationPending(repoId, project, env) }
        val o = org.json.JSONObject(json)
        val ids = if (!o.optBoolean("pending")) emptyList() else o.optJSONArray("removed")?.let { a ->
            List(a.length()) { a.getJSONObject(it).optString("machine_id") }.filter { it.isNotEmpty() }
        }.orEmpty()
        if (screen == s) rotationPending = ids
    }

    private suspend fun loadAccess(s: Screen.Grant) {
        val list = parseAccess(withContext(io) { requireClient().listAccess(s.repoId, s.project, s.env) })
        if (screen == s) access = list
    }

    /** Runs [op]; if the environment is locked, unlocks it (fingerprint) and retries once. */
    private suspend fun <T> withUnlock(repoId: String, project: String, env: String, op: (VaultClient) -> T): T {
        val c = requireClient()
        val ref = EnvRef(repoId, project, env)
        val gen = stops
        var sawLocked = false
        val result = try {
            withContext(io) { unlockingOp(c, repoId, project, env, op) { sawLocked = true } }
        } catch (e: Exception) {
            if (sawLocked) unlocked = unlocked - ref
            throw e
        }
        // Stopped meanwhile: onStop locked (or is locking) the Client, never show Unlocked.
        if (stops == gen) unlocked = unlocked + ref
        return result
    }

    private suspend fun <T> unlockingOp(c: VaultClient, repoId: String, project: String, env: String, op: (VaultClient) -> T, onLocked: () -> Unit): T {
        return run {
            try {
                op(c)
            } catch (e: Exception) {
                if (e.message?.contains(VaultClient.LOCKED) != true) throw e
                onLocked()
                val blob = blobs.load(repoId)
                    ?: throw IllegalStateException("this phone has not joined this repo yet: Join it first")
                val id = ids.load(repoId) ?: machineIdFor(repoId, parseMachines(c.listMachines(repoId)))
                    ?: throw IllegalStateException("this phone has not joined this repo yet: Join it first")
                c.unlock(repoId, project, env, id, device, blob)
                op(c)
            }
        }
    }

    // --- 25.3 app gaps: new project / environment, rotate, remove machine, .env ---

    /** New project: the name it is saved as (Go's rule), or null with [projectNameError]. */
    fun projectNameFor(raw: String): String? = runCatching { naming.projectName(raw) }.getOrNull()

    fun projectNameError(raw: String): String? =
        runCatching { naming.projectName(raw) }.exceptionOrNull()?.let { it.message ?: "invalid project name" }

    /** New environment: null when [name] is usable, else Go's reason. */
    fun envNameError(name: String): String? = naming.envNameError(name)

    /** Pushes right after a change made here; a failed push keeps it local with Push now. */
    private suspend fun pushNow(repoId: String, what: String, commit: String) {
        try {
            withContext(io) { requireClient().push(repoId, "pqvolt mobile: $commit") }
            unpushed.remove(repoId)
            message = UiMessage("$what; pushed", UiMessage.Kind.INFO)
        } catch (e: Exception) {
            markUnpushed(repoId)
            val m = classify(e, repoId, machineId ?: "<machine-id>")
            message = if (m.kind == UiMessage.Kind.CONFLICT) m else m.copy(text = "$what locally, push failed: ${m.text}", pushRepo = repoId)
        }
    }

    /**
     * Creates [project]/[env] (a new project of an org vault, or a new environment; project "" in a
     * project vault): one fingerprint checks this phone's record against its own keys, then a new key
     * is wrapped for this phone only and kept unlocked. Pushed at once (another device creating the
     * same name meanwhile would otherwise end up with a second key), then its key list opens.
     * [project] must already be [projectNameFor]'s form.
     */
    fun createEnvironment(repoId: String, project: String, env: String) = launchOp(repoId) {
        naming.envNameError(env)?.let { throw IllegalArgumentException(it) }
        val id = withContext(io) { ids.load(repoId) }
        val blob = withContext(io) { blobs.load(repoId) }
        if (id == null || blob == null) throw IllegalStateException("this phone has not joined this repo yet: Join it first")
        val gen = stops
        withContext(io) { requireClient().createEnvironment(repoId, project, env, id, device, blob) }
        val ref = EnvRef(repoId, project, env)
        if (stops == gen) unlocked = unlocked + ref
        val title = if (project.isEmpty()) env else "$project/$env"
        if (repoOf(screen) == repoId) open(Screen.Keys(repoId, project, env))
        pushNow(repoId, "Created $title with a new key for this phone only", "create $title")
    }

    /** Rotates the env's key (one fingerprint if locked; clears rotation pending), then pushes. */
    fun rotate(repoId: String, project: String, env: String) = launchOp(repoId) {
        withUnlock(repoId, project, env) { it.rotate(repoId, project, env) }
        val title = if (project.isEmpty()) env else "$project/$env"
        val s = screen
        if (repoOf(s) == repoId) loadPending(s, repoId, project, env)
        pushNow(repoId, "Rotated the key of $title", "rotate $title")
    }

    /** Machines screen: opens the Remove machine confirmation with Go's plan (no unlock). */
    fun startRemoveMachine(s: Screen.Machines, machine: String) = launchOp(s.repoId) {
        val self = withContext(io) { ids.load(s.repoId) }.orEmpty()
        val plan = RemovalPlan.parse(withContext(io) { requireClient().removeMachinePlan(s.repoId, machine, self) })
        if (screen == s) removalPlan = plan
    }

    fun cancelRemoveMachine() {
        removalPlan = null
    }

    /**
     * Removes the planned machine (record + every wrap), rotating each affected key once (one
     * fingerprint for the environments not unlocked yet) or recording rotation pending (one fingerprint:
     * Go unseals this phone's keys to check its own record, review 25.4 D-M1), then pushes.
     */
    fun confirmRemoveMachine(s: Screen.Machines, rotate: Boolean) {
        val plan = removalPlan ?: return
        removalPlan = null
        launchOp(s.repoId) {
            val id = withContext(io) { ids.load(s.repoId) }
            val blob = withContext(io) { blobs.load(s.repoId) }
            if (id == null || blob == null) throw IllegalStateException("this phone has not joined this repo yet: Join it first")
            val gen = stops
            withContext(io) { requireClient().removeMachine(s.repoId, plan.machineId, id, rotate, device, blob) }
            if (rotate && stops == gen) unlocked = unlocked + plan.refs.map { EnvRef(s.repoId, it.first, it.second) }
            val what = "Removed ${plan.machineId}" + when {
                plan.envs.isEmpty() -> ""
                rotate -> " and rotated the key of ${plan.envs.joinToString(", ")}"
                else -> " without rotating (rotation pending)"
            }
            if (screen == s) machines = parseMachines(withContext(io) { requireClient().listMachines(s.repoId) })
            pushNow(s.repoId, what, "remove machine ${plan.machineId}" + if (rotate && plan.envs.isNotEmpty()) " (keys rotated)" else "")
        }
    }

    /** Import .env: Go's parse of [text] (key names only; no unlock). Errors name line numbers, never text. */
    fun previewDotEnv(s: Screen.ImportDotEnv, text: String) = launchOp(s.repoId) {
        dotenvPreview = null
        val p = DotEnvPreview.parse(withContext(io) { requireClient().previewDotEnv(s.repoId, s.project, s.env, text) })
        if (screen == s) dotenvPreview = p
    }

    /** Typing again invalidates the check. */
    fun clearDotEnvPreview() {
        dotenvPreview = null
    }

    /** Encrypts every KEY=VALUE of [text] locally (one fingerprint if locked), back to the key list. */
    fun importDotEnv(s: Screen.ImportDotEnv, text: String, count: Int) = launchOp(s.repoId) {
        val gen = stops
        withUnlock(s.repoId, s.project, s.env) { it.importDotEnv(s.repoId, s.project, s.env, text) }
        markUnpushed(s.repoId)
        if (stops == gen && screen == s) back()
        val title = if (s.project.isEmpty()) s.env else "${s.project}/${s.env}"
        message = UiMessage("Imported $count secret(s) into $title locally, not pushed yet", UiMessage.Kind.INFO, pushRepo = s.repoId)
    }

    /**
     * Copy as .env: every secret of the env (one fingerprint if locked) handed to [copy] (the UI's
     * SecretClipboard: sensitive clip, cleared after 60 s). Never kept in state or shown.
     */
    fun copyDotEnv(s: Screen.Keys, copy: (String) -> Unit) = launchOp(s.repoId) {
        val gen = stops
        val text = withUnlock(s.repoId, s.project, s.env) { it.exportDotEnv(s.repoId, s.project, s.env) }
        if (stops != gen || screen != s) return@launchOp // stopped or left meanwhile: nothing reaches the clipboard
        copy(text)
        val title = if (s.project.isEmpty()) s.env else "${s.project}/${s.env}"
        message = UiMessage("Copied ${keys.size} secret(s) of $title as .env. The clipboard clears in 60 s.", UiMessage.Kind.INFO)
    }

    // --- settings / lifecycle ----------------------------------------------

    /** Stores the token (StrongBox-encrypted) and recreates the Client with it. */
    fun saveToken(token: String) = launchOp {
        val t = token.trim()
        storeToken(t)
        message = UiMessage(if (t.isEmpty()) "Token removed" else "Token saved", UiMessage.Kind.INFO)
        loadRepos()
    }

    private suspend fun storeToken(t: String) {
        withContext(io) { if (t.isEmpty()) tokens.clear() else tokens.save(t) }
        useToken(t)
        hasToken = t.isNotEmpty()
    }

    /** A new Client with [t] (nothing stored): every key is locked first. */
    private suspend fun useToken(t: String) {
        unlocked = emptySet()
        withContext(io) { client?.lock() }
        client = newClient(t)
    }

    // --- Show QR (the same link as `pqvolt mobile link`) --------------------------

    /** Whether [repoId] has a QR: GitHub repos only (the link format is GitHub-only). */
    fun canShowQr(repoId: String): Boolean {
        val url = repos.firstOrNull { it.id == repoId }?.url ?: return false
        return runCatching { naming.repoLink(url, null) }.isSuccess
    }

    private fun repoLinkFor(repoId: String, token: String?): String {
        val url = repos.firstOrNull { it.id == repoId }?.url
            ?: throw IllegalStateException("unknown repo $repoId")
        // Review 25.4 D-L1: without a vault status (still loading, or it failed: e.g. the vault ID no longer
        // matches) no code is drawn, never one silently without the vault ID.
        val status = vaultStatus ?: throw IllegalStateException(
            vaultStatusError?.let { "The vault could not be checked, so no QR code is shown: $it" } ?: "Checking the vault…")
        // Signed vault (25.4): the link carries the vault ID this phone pinned, so the scanning device pins it
        // too (never an ID this phone has not trusted).
        val st = status.takeIf { it.signed }
        if (st != null && !st.pinned) {
            throw IllegalStateException("Confirm this vault's ID first (tap its vault line on the repo screen): the QR code carries it.")
        }
        return naming.repoLink(url, token, st?.vaultId)
    }

    /**
     * The "Include this device's token" switch. On: after a fresh fingerprint
     * (the token cannot otherwise be read out of the app) the GitHub token
     * stored on this phone goes into the QR (Go BuildLink checks it); without
     * a stored token, on cancel or failure the switch stays off and says why.
     * On lasts for this screen visit only. Off: repo only again.
     */
    fun includeTokenInQr(on: Boolean) {
        val s = screen as? Screen.RepoQr ?: return
        if (!on) {
            qrIncludeToken = false
            showRepoOnlyQr(s.repoId)
            return
        }
        launchOp(s.repoId) {
            val gen = stops
            val token = withContext(io) { tokens.load() }
            if (token.isNullOrEmpty()) {
                message = UiMessage("No GitHub token is stored on this phone: set one in Settings first", UiMessage.Kind.ERROR)
                return@launchOp
            }
            try {
                withContext(io) { device.confirmUser("Show this phone's GitHub token in a QR code") }
            } catch (e: Exception) {
                if (e is HardwareUnavailable) throw e
                val kind = (e as? dev.vanlid.pqvolt.hw.BiometricFailure)?.kind
                message = if (kind == dev.vanlid.pqvolt.hw.BiometricFailure.Kind.CANCELLED) {
                    UiMessage("Fingerprint cancelled. The QR code stays without the token.", UiMessage.Kind.INFO)
                } else {
                    UiMessage("Fingerprint: " + (e.message ?: "failed").removePrefix("biometric:").trim() +
                        ". The QR code stays without the token.", UiMessage.Kind.BIOMETRIC)
                }
                return@launchOp
            }
            val link = repoLinkFor(s.repoId, token)
            // Stopped or navigated away meanwhile: never show the token later.
            if (stops != gen || screen != s) return@launchOp
            qrLink = link
            qrIncludeToken = true
        }
    }

    /** Back to the repo-only QR (stop): the token never stays on screen in the background. */
    private fun dropQrToken() {
        if (!qrIncludeToken) return
        qrIncludeToken = false
        val s = screen as? Screen.RepoQr
        if (s != null) showRepoOnlyQr(s.repoId) else qrLink = null
    }

    /** The repo-only code of [repoId], or [qrError] saying why there is none. */
    private fun showRepoOnlyQr(repoId: String) {
        val r = runCatching { repoLinkFor(repoId, null) }
        qrLink = r.getOrNull()
        qrError = r.exceptionOrNull()?.let { it.message ?: it.javaClass.simpleName }
    }

    // --- QR onboarding ------------------------------------------------------------

    fun startScan() {
        message = null
        pendingLink = null
        scanning = true
    }

    fun cancelScan() {
        scanning = false
    }

    /**
     * A decoded QR text. Parsed by Go ParseLink only; anything else is refused
     * with Go's message (which never contains the token) and changes no state.
     * A valid link only becomes [pendingLink]: nothing is stored until [confirmLink].
     */
    fun onScanned(text: String) {
        scanning = false
        pendingLink = try {
            naming.parseLink(text)
        } catch (e: Exception) {
            message = UiMessage("Not a pqvolt link: " + (e.message ?: "unreadable"), UiMessage.Kind.ERROR)
            null
        }
    }

    fun dismissLink() {
        pendingLink = null
    }

    /**
     * The user confirmed [pendingLink]: add the repo, with the link's token (if any) in the Client; the token is
     * stored only once the add succeeded. A failed add (e.g. the QR's vault ID does not match) puts the Client back
     * on the stored token (review 25.4 D-L2).
     */
    fun confirmLink() {
        val link = pendingLink ?: return
        pendingLink = null
        launchOp {
            link.token?.let { useToken(it) }
            val c = requireClient()
            // A QR with a vault ID: Go pins it after checking the clone is that vault (no dialog).
            val id = try {
                withContext(io) { c.addRepo(link.repo, link.vaultId) }
            } catch (e: Exception) {
                if (link.token != null) {
                    // The stored token was never touched: back to it.
                    val stored = runCatching { withContext(io) { tokens.load() } }.getOrNull()
                    runCatching { useToken(stored.orEmpty()) }
                }
                throw e
            }
            link.token?.let { t ->
                withContext(io) { tokens.save(t) }
                hasToken = true
            }
            if (link.vaultId != null) {
                val st = VaultStatus.parse(withContext(io) { c.vaultStatus(id) })
                message = UiMessage("Signed vault ${st.short} added." + (if (link.hasToken) " Token saved." else ""), UiMessage.Kind.INFO)
                loadRepos()
                return@launchOp
            }
            message = UiMessage(
                "Added ${link.repo}" + (if (link.hasToken) "; token saved" else ""),
                UiMessage.Kind.INFO,
            )
            loadRepos()
            askTrustIfSigned(id)
        }
    }

    // --- signed vaults: trust (25.4) ------------------------------------------------

    /** After an add without a QR vault ID: a signed vault this phone has not pinned opens the trust dialog. */
    private suspend fun askTrustIfSigned(repoId: String) {
        val st = VaultStatus.parse(withContext(io) { requireClient().vaultStatus(repoId) })
        signedKnown[repoId] = st.signed
        if (st.signed && !st.pinned) pendingTrust = PendingTrust(repoId, st)
    }

    /** Whether [repoId] is a signed vault (cached from its last VaultStatus, else loaded). */
    private suspend fun isSigned(repoId: String): Boolean = signedKnown[repoId]
        ?: VaultStatus.parse(withContext(io) { requireClient().vaultStatus(repoId) }).signed.also { signedKnown[repoId] = it }

    /** The open repo's signed-vault state (errors kept for the vault line; nothing is pinned). */
    private suspend fun loadVaultStatus(repoId: String) {
        val r = runCatching { VaultStatus.parse(withContext(io) { requireClient().vaultStatus(repoId) }) }
        // Review 25.4 D-L7: a failed status forgets the cached signed/unsigned answer, so the next key list asks
        // again (and fails closed) instead of listing a now-signed vault without its Unverified markers.
        r.getOrNull()?.let { signedKnown[repoId] = it.signed } ?: signedKnown.remove(repoId)
        if (repoOf(screen) != repoId) return
        vaultStatus = r.getOrNull()
        vaultStatusError = r.exceptionOrNull()?.let { it.message ?: it.javaClass.simpleName }
    }

    /**
     * "Review vault ID" (banner) / the vault line: the dialog with the vault ID and members. Pinned: read-only
     * info; else it asks (first contact, or "switched" when the vault was switched to signed elsewhere).
     */
    fun reviewVaultId(repoId: String) = launchOp(repoId) {
        val st = VaultStatus.parse(withContext(io) { requireClient().vaultStatus(repoId) })
        signedKnown[repoId] = st.signed
        if (repoOf(screen) == repoId) vaultStatus = st
        if (!st.signed) {
            message = UiMessage("$repoId is not a signed vault.", UiMessage.Kind.INFO)
            return@launchOp
        }
        pendingTrust = PendingTrust(repoId, st, readOnly = st.pinned)
    }

    /**
     * "Trust this vault": pins the vault ID the dialog showed (Go refuses another one), with this phone's
     * machine ID (a pending phone then publishes its signing key), then reloads the repo.
     */
    fun trustVault() {
        val t = pendingTrust ?: return
        if (t.readOnly) return
        pendingTrust = null
        launchOp(t.repoId) {
            val id = withContext(io) { ids.load(t.repoId) }.orEmpty()
            withContext(io) { requireClient().trustVault(t.repoId, t.status.vaultId, id) }
            if (repoOf(screen) == t.repoId) {
                val summary = withContext(io) { requireClient().syncWithSummary(t.repoId) }
                noteSummary(t.repoId, summary)
                loadVaultStatus(t.repoId)
                reloadCurrent()
            }
            message = UiMessage("Trusted signed vault ${t.status.short}.", UiMessage.Kind.INFO)
        }
    }

    /** Cancel / Close: nothing is pinned; a banner stays as it was. */
    fun cancelTrust() {
        pendingTrust = null
    }

    /** "Forget trust for this vault" (confirmed): Go forgets the pinned ID; the next use asks again. */
    /**
     * Remove repo (V15, confirmed): Go forgets the repo on this phone; then this phone's identity for it goes too
     * (machine ID, sealed blob, and the sealing key unless another repo uses the same machine ID). The device key
     * stays (every repo uses it). Nothing is pushed: the machine record stays in the vault.
     */
    fun removeRepo(repoId: String) = launchOp(repoId) {
        val c = requireClient()
        val mid = withContext(io) { ids.load(repoId) }
        withContext(io) { c.removeRepo(repoId) }
        val others = repos.map { it.id }.filter { it != repoId }
        withContext(io) {
            blobs.remove(repoId)
            ids.remove(repoId)
            if (mid != null && others.none { ids.load(it) == mid }) device.deleteSealer(mid)
        }
        leave()
        stack.clear()
        stack.add(Screen.Repos)
        machineId = null
        loadRepos()
        message = UiMessage(
            "Removed $repoId from this phone." +
                (mid?.let { " Its machine record stays in the vault: on a computer run pqvolt machine rm $it" } ?: ""),
            UiMessage.Kind.INFO,
        )
    }

    fun forgetTrust(repoId: String) {
        pendingTrust = null
        launchOp(repoId) {
            withContext(io) { requireClient().forgetTrust(repoId) }
            unlocked = unlocked.filterTo(mutableSetOf()) { it.repoId != repoId }
            dropSecrets()
            loadVaultStatus(repoId)
            message = UiMessage("Forgot the vault ID of $repoId. The app shows it again and asks before using the vault.", UiMessage.Kind.INFO)
        }
    }

    /**
     * Activity started (foreground again). The token is read once in [start]; if that
     * read failed (e.g. a StrongBox error) the app would run without a token until it
     * is killed. Read it again and recreate the client if it is there now. Same as
     * iOS `AppModel.reloadTokenIfMissing`.
     */
    fun onStart() {
        appLock.onStart()
        val old = client ?: return // start() still running, or it failed
        if (hasToken) return
        scope.launch {
            val token = try {
                withContext(io) { tokens.load() }
            } catch (e: Exception) {
                return@launch // still not readable: try again next time
            }
            if (token.isNullOrEmpty()) return@launch
            val fresh = try {
                withContext(io) { clientFactory(token) }
            } catch (e: Exception) {
                return@launch
            }
            unlocked = emptySet()
            dropSecrets()
            client = fresh
            withContext(io) { old.lock() }
            hasToken = true
            if (message?.text == TOKEN_UNREADABLE) message = null
        }
    }

    /** Activity stopped (background, screen off): zero master keys, drop shown values. */
    fun onStop() {
        appLock.onStop()
        dropSecrets()
        dropQrToken()
        // Review 25.4 D-N5 / D-N6: the .env check of a dropped text, and a scanned link (it may hold a token).
        dotenvPreview = null
        pendingLink = null
        unlocked = emptySet()
        stops++
        val c = client ?: return
        scope.launch(io) { c.lock() }
    }

    fun dismissMessage() {
        message = null
    }

    private fun dropSecrets() {
        revealed = null
        if (editFilled) {
            editFilled = false
            editDrops++
        }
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
        is Screen.RepoQr -> s.repoId
        is Screen.MachineQr -> s.repoId
        is Screen.Machines -> s.repoId
        is Screen.ImportDotEnv -> s.repoId
        Screen.Repos, Screen.Settings, Screen.License -> null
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
        /** [unpushedCount] after a local edit: some change waits for Push, how many is unknown. */
        const val UNPUSHED_UNKNOWN = -1

        const val TOKEN_UNREADABLE = "The stored GitHub token could not be read: set it again in Settings"

        /** Maps a Go/Kotlin error to what the UI shows. Messages never carry secret values. */
        fun classify(e: Throwable, repoId: String?, machineId: String): UiMessage {
            val text = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
            return when {
                text.contains("biometric:") ->
                    UiMessage("Fingerprint: " + text.substringAfter("biometric:").trim() + ". Nothing was unlocked.", UiMessage.Kind.BIOMETRIC)
                // Review 25.4: a link in the clone or a changed layout of a pinned vault.
                VaultClient.isRepoBroken(text) -> UiMessage("$text\n\n${VaultClient.REPO_BROKEN_HINT}", UiMessage.Kind.ERROR, repoId)
                // Signed vaults, before the conflict check: never Discard local changes.
                VaultClient.isNotTrusted(text) ->
                    UiMessage(text, if (repoId != null) UiMessage.Kind.NOT_TRUSTED else UiMessage.Kind.UNVERIFIED, repoId)
                VaultClient.isSignedVault(text) -> UiMessage(text, UiMessage.Kind.UNVERIFIED, repoId)
                // Before the conflict check: a rewrite must never offer Discard local changes.
                text.contains(VaultClient.REWRITTEN) ->
                    UiMessage(text.substring(text.indexOf(VaultClient.REWRITTEN)), UiMessage.Kind.REWRITTEN, repoId)
                text.contains(VaultClient.CONFLICT) ->
                    UiMessage(text.substring(text.indexOf(VaultClient.CONFLICT)), UiMessage.Kind.CONFLICT, repoId)
                text.contains("join this phone again") || text.contains("does not match this phone's sealing key") ||
                    text.contains("already joined and was granted") ->
                    UiMessage("$text\n\nOn another machine run: pqvolt machine rm $machineId\nthen Join again here.", UiMessage.Kind.ERROR)
                else -> UiMessage(text, UiMessage.Kind.ERROR)
            }
        }

        fun strings(json: String): List<String> {
            val a = JSONArray(json)
            return List(a.length()) { a.getString(it) }
        }

        fun parseAccess(json: String): List<AccessInfo> {
            val a = JSONArray(json)
            return List(a.length()) {
                a.getJSONObject(it).run {
                    AccessInfo(
                        getString("id"), optString("hostname"), optString("key_type"), optBoolean("has_access"),
                        optString("wrap_scheme"), optBoolean("can_grant"), optBoolean("can_rewrap"), optString("reason"),
                        optString("classical_alg"), optBoolean("has_pq"), optString("code"), optString("member_status"), tags(),
                    )
                }
            }
        }

        fun parseMachines(json: String): List<MachineInfo> {
            val a = JSONArray(json)
            return List(a.length()) {
                a.getJSONObject(it).run {
                    MachineInfo(
                        getString("id"), optString("hostname"), optString("key_type"), optBoolean("has_pq"),
                        optString("status"), optString("problem"), tags(),
                    )
                }
            }
        }
    }
}

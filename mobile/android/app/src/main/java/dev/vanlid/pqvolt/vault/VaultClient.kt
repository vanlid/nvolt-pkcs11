package dev.vanlid.pqvolt.vault

import mobile.Client
import mobile.Mobile

/**
 * The UI's view of the gomobile [Client] (pkg/mobile), so screens can be
 * tested with a fake. Every call may block (network, git, the biometric prompt
 * inside [unlock]/[join]): call them off the main thread only. Errors are
 * exceptions whose message is the Go error text (never a secret value).
 */
interface VaultClient {
    fun addRepo(url: String): String
    /**
     * The token Go sends to the git host [host] (not github.com: that is the
     * Client's GitHub token); [username] "" = the host's default, [token] ""
     * removes it. In memory only: set again for every new Client.
     */
    fun setHostToken(host: String, username: String, token: String)
    fun listRepos(): String
    fun listProjects(repoId: String): String
    fun listEnvs(repoId: String, project: String): String
    fun listKeys(repoId: String, project: String, environment: String): String
    fun reveal(repoId: String, project: String, environment: String, key: String): String
    fun put(repoId: String, project: String, environment: String, key: String, value: String)
    fun delete(repoId: String, project: String, environment: String, key: String)
    fun listMachines(repoId: String): String
    fun join(repoId: String, machineId: String, hostname: String, device: Device): ByteArray
    fun unlock(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray)
    fun grant(repoId: String, project: String, environment: String, machineId: String)
    /**
     * This phone's own machine QR for [repoId] (Go OwnMachine): the machine code from the
     * device's own keys (unseals the ML-KEM seed: biometric prompt). JSON
     * {"id","code","link","in_vault","vault_code"}; parse it with [OwnMachine.parse].
     */
    fun ownMachine(repoId: String, machineId: String, device: Device, sealedBlob: ByteArray): String
    /** Sync (unchanged semantics and errors) returning pkg/mobile's summary JSON; render it with [Naming.syncMessage]. */
    fun syncWithSummary(repoId: String): String
    /** Per machine: access to project/environment, wrap scheme, can_grant/can_rewrap/reason (Go order). No Unlock needed. */
    fun listAccess(repoId: String, project: String, environment: String): String
    /** Replaces machineId's v1 wrap with a hybrid v2 wrap locally (needs Unlock); Push publishes it. */
    fun rewrap(repoId: String, project: String, environment: String, machineId: String)
    /**
     * Removes the machines' access to one environment locally (needs Unlock). rotate=true rotates its key once
     * (and clears rotation-pending); rotate=false records rotation-pending. Push publishes it.
     */
    fun revoke(repoId: String, project: String, environment: String, machineIdsJson: String, rotate: Boolean)
    /** {"pending":bool,"removed":[{"machine_id","removed_at","removed_by"}]}; needs no Unlock. */
    fun rotationPending(repoId: String, project: String, environment: String): String
    fun push(repoId: String, message: String)
    fun discardLocal(repoId: String)
    /** Fetches and returns pkg/mobile's RewriteStatus JSON; parse it with [RewriteInfo.parse]. */
    fun rewriteStatus(repoId: String): String
    /** Follows the rewritten history (discards local changes not pushed); refuses when the remote head is no longer [expectRemote]. */
    fun acceptRewrite(repoId: String, expectRemote: String)
    fun lock()

    companion object {
        /** Substring of pkg/mobile's errLocked: the environment needs Unlock first. */
        const val LOCKED = "environment is locked"
        /** Every pkg/mobile sync/push conflict error contains this. */
        const val CONFLICT = "sync conflict"
        /** pkg/mobile errHistoryRewritten prefix. */
        const val REWRITTEN = "history rewritten"
    }
}

/** pkg/mobile RewriteStatus: whether the remote history was rewritten and what accepting it would drop. */
data class RewriteInfo(
    val rewritten: Boolean,
    val branch: String,
    val seen: String,
    /** Remote head hash; AcceptRewrite refuses when it moved since. */
    val remote: String,
    /** "<7 hex> <subject>" of the commits this device had and the remote lost. */
    val dropped: List<String>,
    val localChanges: Int,
) {
    /** "N local changes not pushed will be discarded"; null when N is 0. */
    val discardText: String?
        get() = if (localChanges > 0) "$localChanges local ${if (localChanges == 1) "change" else "changes"} not pushed will be discarded" else null

    companion object {
        fun parse(json: String): RewriteInfo = org.json.JSONObject(json).let { o ->
            val a = o.optJSONArray("dropped")
            RewriteInfo(
                o.optBoolean("rewritten"), o.optString("branch"), o.optString("seen"), o.optString("remote"),
                List(a?.length() ?: 0) { a!!.getString(it) }, o.optInt("local_changes"),
            )
        }
    }
}

/**
 * Go OwnMachine: this phone's [id] in a repo, its machine [code] (from its own keys) and the
 * machine QR [link]; [inVault] whether the repo lists it, [vaultCode] the code of that record
 * ("" when not listed). [vaultCode] != [code] means the record in git is not this phone's keys.
 */
data class OwnMachine(val id: String, val code: String, val link: String, val inVault: Boolean, val vaultCode: String) {
    val recordMatches: Boolean get() = inVault && vaultCode == code

    companion object {
        fun parse(json: String): OwnMachine = org.json.JSONObject(json).let { o ->
            OwnMachine(o.getString("id"), o.getString("code"), o.getString("link"), o.optBoolean("in_vault"), o.optString("vault_code"))
        }
    }
}

/** [VaultClient] over the real gomobile Client. */
class GoVaultClient(dataDir: String, githubToken: String) : VaultClient {
    private val c: Client = Mobile.newClient(dataDir, githubToken)

    override fun addRepo(url: String): String = c.addRepo(url)
    override fun setHostToken(host: String, username: String, token: String) = c.setHostToken(host, username, token)
    override fun listRepos(): String = c.listRepos()
    override fun listProjects(repoId: String): String = c.listProjects(repoId)
    override fun listEnvs(repoId: String, project: String): String = c.listEnvs(repoId, project)
    override fun listKeys(repoId: String, project: String, environment: String): String = c.listKeys(repoId, project, environment)
    override fun reveal(repoId: String, project: String, environment: String, key: String): String =
        c.reveal(repoId, project, environment, key)
    override fun put(repoId: String, project: String, environment: String, key: String, value: String) =
        c.put(repoId, project, environment, key, value)
    override fun delete(repoId: String, project: String, environment: String, key: String) =
        c.delete(repoId, project, environment, key)
    override fun listMachines(repoId: String): String = c.listMachines(repoId)
    override fun join(repoId: String, machineId: String, hostname: String, device: Device): ByteArray =
        c.join(repoId, machineId, hostname, device.classicalKey(), device.sealer(machineId))
    override fun unlock(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray) =
        c.unlock(repoId, project, environment, machineId, device.classicalKey(), device.sealer(machineId), sealedBlob)
    override fun grant(repoId: String, project: String, environment: String, machineId: String) =
        c.grant(repoId, project, environment, machineId)
    override fun ownMachine(repoId: String, machineId: String, device: Device, sealedBlob: ByteArray): String =
        c.ownMachine(repoId, machineId, device.classicalKey(), device.sealer(machineId), sealedBlob)
    override fun syncWithSummary(repoId: String): String = c.syncWithSummary(repoId)
    override fun listAccess(repoId: String, project: String, environment: String): String = c.listAccess(repoId, project, environment)
    override fun rewrap(repoId: String, project: String, environment: String, machineId: String) =
        c.rewrap(repoId, project, environment, machineId)
    override fun revoke(repoId: String, project: String, environment: String, machineIdsJson: String, rotate: Boolean) =
        c.revoke(repoId, project, environment, machineIdsJson, rotate)
    override fun rotationPending(repoId: String, project: String, environment: String): String =
        c.rotationPending(repoId, project, environment)
    override fun push(repoId: String, message: String) = c.push(repoId, message)
    override fun discardLocal(repoId: String) = c.discardLocal(repoId)
    override fun rewriteStatus(repoId: String): String = c.rewriteStatus(repoId)
    override fun acceptRewrite(repoId: String, expectRemote: String) = c.acceptRewrite(repoId, expectRemote)
    override fun lock() = c.lock()
}

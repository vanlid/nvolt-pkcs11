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
    /**
     * Adds (clones) a repo. [vaultId] (from a QR link, 25.4): Go checks the clone is that signed vault
     * and pins it (AddRepoWithVault); null = AddRepo.
     */
    fun addRepo(url: String, vaultId: String? = null): String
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
    /**
     * New project / environment (25.3, the CLI's first `push -p -e`): after a sync, checks this phone's
     * record against its own keys (unseals the ML-KEM seed: fingerprint), then makes a new master key
     * wrapped for this phone only and keeps it unlocked. Local until Push.
     */
    fun createEnvironment(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray)
    /** Rotates the environment's key (needs Unlock; clears rotation-pending). Local until Push. */
    fun rotate(repoId: String, project: String, environment: String)
    /** Go RemoveMachinePlan JSON; parse with [RemovalPlan.parse]. No Unlock. */
    fun removeMachinePlan(repoId: String, machineId: String, selfId: String): String
    /**
     * Removes [machineId] from the repo (record + every wrap): rotate=true rotates each affected key once
     * (environments not unlocked are unlocked with one fingerprint), rotate=false records rotation-pending.
     * Local until Push.
     */
    fun removeMachine(repoId: String, machineId: String, selfId: String, rotate: Boolean, device: Device, sealedBlob: ByteArray)
    /** Go PreviewDotEnv JSON {"new":[..],"replace":[..]} (key names only); parse with [DotEnvPreview.parse]. No Unlock. */
    fun previewDotEnv(repoId: String, project: String, environment: String, text: String): String
    /** Encrypts every KEY=VALUE of [text] (needs Unlock). Local until Push. */
    fun importDotEnv(repoId: String, project: String, environment: String, text: String)
    /** Every secret as .env text (needs Unlock): for the clipboard only, never shown or logged. */
    fun exportDotEnv(repoId: String, project: String, environment: String): String
    fun push(repoId: String, message: String)
    fun discardLocal(repoId: String)
    /** Fetches and returns pkg/mobile's RewriteStatus JSON; parse it with [RewriteInfo.parse]. */
    fun rewriteStatus(repoId: String): String
    /** Follows the rewritten history (discards local changes not pushed); refuses when the remote head is no longer [expectRemote]. */
    fun acceptRewrite(repoId: String, expectRemote: String)
    fun lock()

    // --- signed vaults (25.4) ---------------------------------------------------

    /** Go VaultStatus JSON; parse with [VaultStatus.parse]. Nothing is pinned. */
    fun vaultStatus(repoId: String): String
    /**
     * The user confirmed [vaultId] (shown by the trust dialog): Go pins it. [machineId]: this phone's
     * machine in the repo ("" when none): a pending phone publishes its signing key.
     */
    fun trustVault(repoId: String, vaultId: String, machineId: String)
    /** Forgets the pinned vault ID (a vault deliberately re-created at the same remote). */
    fun forgetTrust(repoId: String)
    /**
     * Remove repo (V15): Go forgets the repo on this phone (clone, trust store, signing-seed copy, unlocked keys,
     * entry). Nothing is pushed. The caller removes this phone's identity for it (machine ID, blob, sealing key).
     */
    fun removeRepo(repoId: String)
    /** Go ListKeysStatus JSON; parse with [KeyStatus.parseList]. No Unlock. */
    fun listKeysStatus(repoId: String, project: String, environment: String): String
    /** Go GrantInfo JSON; parse with [GrantInfo.parse]. No Unlock. */
    fun grantInfo(repoId: String, machineId: String): String
    /**
     * Grant; [allowVouch] only after the user confirmed the vouch dialog (needs Unlock). [code]: the machine code the
     * user confirmed on the device (review 25.4); Go writes a vouch only when it is the code of the machine file at the
     * time of the write. Local until Push.
     */
    fun grantSigned(repoId: String, project: String, environment: String, machineId: String, allowVouch: Boolean, code: String)
    /** Vouches for a pending machine's signing key (needs an unlocked environment); [code] as for [grantSigned]. Local until Push. */
    fun vouch(repoId: String, machineId: String, code: String)

    companion object {
        /** Substring of pkg/mobile's errLocked: the environment needs Unlock first. */
        const val LOCKED = "environment is locked"
        /** Every pkg/mobile sync/push conflict error contains this. */
        const val CONFLICT = "sync conflict"
        /** pkg/mobile errHistoryRewritten prefix. */
        const val REWRITTEN = "history rewritten"
        /** Signed vaults (25.4): every S2/S4 error starts with this (shown as is). */
        const val SIGNED_VAULT = "signed vault:"
        /** The vault ID is not pinned yet: the trust dialog decides. */
        val NOT_TRUSTED = listOf("not trusted yet", "confirm the vault ID first")

        /** A git host's token (not GitHub's) is missing, wrong or cannot see the repo (Go's "token for <host>"). */
        fun isHostToken(text: String) = text.contains("token for ") && !text.contains("GitHub token")
        /** The hint shown below those errors (the same on iOS). */
        const val HOST_TOKEN_HINT = "Check this host's token: remove it in Settings, then add the repo again to enter a new one."

        fun isSignedVault(text: String) = text.contains(SIGNED_VAULT)
        fun isNotTrusted(text: String) = NOT_TRUSTED.any { text.contains(it) }

        /**
         * Review 25.4: the clone holds a symbolic link, or a pinned vault's layout (org / project) changed in git.
         * Every operation on the repo fails until it is removed and added again.
         */
        val REPO_BROKEN = listOf("symbolic link in the repository", "vault layout changed")
        fun isRepoBroken(text: String) = REPO_BROKEN.any { text.contains(it) }
        /** The hint shown below those errors (the same on iOS). */
        const val REPO_BROKEN_HINT = "This device's copy of the repo cannot be used as it is: remove the repo (Remove repo " +
            "on its screen) and add it again (fix the repository on a computer first, unless the change was intended)."
    }
}

/** Signing-key fingerprints as the apps show them: the first 12 characters after "SHA256:" (the same on iOS). */
object SigningText {
    fun short(fp: String): String = fp.removePrefix("SHA256:").take(12)
}

/** Go VaultStatus: a repo's signed-vault state for the trust dialog. */
data class VaultStatus(
    val signed: Boolean,
    /** The full vault ID ("pqv1-..."); [short] its 20-character grouped form. */
    val vaultId: String,
    val short: String,
    val pinned: Boolean,
    /** Added unsigned, signed now: another machine switched it. */
    val switched: Boolean,
    val members: List<Member>,
) {
    /** [status]: member, pending, not-member, removed, unverified. */
    data class Member(val id: String, val status: String, val signingFp: String) {
        /** The dialog's line: "signing <first 12>" for a member, else its status. */
        val line: String
            get() = when (status) {
                "member" -> if (signingFp.isEmpty()) "member" else "signing ${SigningText.short(signingFp)}"
                "not-member" -> "not a member yet"
                else -> status
            }
    }

    companion object {
        val UNSIGNED = VaultStatus(false, "", "", false, false, emptyList())

        fun parse(json: String): VaultStatus = org.json.JSONObject(json).let { o ->
            val a = o.optJSONArray("members")
            VaultStatus(
                o.optBoolean("signed"), o.optString("vault_id"), o.optString("short"), o.optBoolean("pinned"), o.optBoolean("switched"),
                List(a?.length() ?: 0) { i -> a!!.getJSONObject(i).run { Member(getString("id"), optString("status"), optString("signing_fp")) } },
            )
        }
    }
}

/** Go ListKeysStatus: one secret name with its verification status ([problem] is Go's text, "" when verified). */
data class KeyStatus(val name: String, val verified: Boolean, val problem: String) {
    companion object {
        fun parseList(json: String): List<KeyStatus> = org.json.JSONArray(json).let { a ->
            List(a.length()) { i -> a.getJSONObject(i).run { KeyStatus(getString("name"), optBoolean("verified", false), optString("problem")) } }
        }
    }
}

/** Go GrantInfo: what the grant / vouch confirmation shows. [needsVouch]: a grant would vouch for it (ask first). */
data class GrantInfo(
    val id: String,
    val hostname: String,
    val status: String,
    val needsVouch: Boolean,
    val readmit: Boolean,
    val signingFp: String,
    val publicKeyFp: String,
    val pqFp: String,
    /**
     * The record's machine code (review 25.4: v2 in signed vaults, covering [signingFp] too): the device must show the
     * same code, and the app passes the code the user confirmed to GrantSigned / Vouch. "" from older cores.
     */
    val code: String = "",
) {
    companion object {
        fun parse(json: String): GrantInfo = org.json.JSONObject(json).let { o ->
            GrantInfo(
                o.getString("id"), o.optString("hostname"), o.optString("status"), o.optBoolean("needs_vouch"), o.optBoolean("readmit"),
                o.optString("signing_fp"), o.optString("public_key_fp"), o.optString("pq_fp"), o.optString("code"),
            )
        }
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
data class OwnMachine(
    val id: String,
    val code: String,
    val link: String,
    val inVault: Boolean,
    val vaultCode: String,
    /** Signed vaults (25.4): this phone's own signing key (its local seed) and the one its machine file publishes; "" otherwise. */
    val signingFp: String = "",
    val vaultSigningFp: String = "",
    /**
     * Signed vaults (review 25.4 D-M3): Go's signing state: "ok" (the vault publishes this phone's own signing key),
     * "mismatch", "not-in-vault", "none" (no local copy), "unreadable" (the copy does not open); "" in an unsigned vault.
     * Every state but "ok" means: nobody may vouch for this phone. [warning] is Go's explanation ("" for "ok").
     */
    val signing: String = "",
    val warning: String = "",
    /** This phone's protection tags from its own sealer (A10): hw, pq:strongbox; empty from an older core. */
    val tags: List<String> = emptyList(),
) {
    val recordMatches: Boolean get() = inVault && vaultCode == code
    /** A signed vault (Go reports a signing state only there). */
    val signedVault: Boolean get() = signing.isNotEmpty()
    /** Signed vaults: a member may vouch for this phone only in state "ok" (replaces the older signingMatches, D-M3). */
    val signingOk: Boolean get() = signing == "ok"
    /** The warning "This device's code" shows for the signing state (signed vaults, any state but "ok"). */
    val signingWarning: String?
        get() = if (!signedVault || signingOk) null
        else warning.ifEmpty { "This device's signing key is not the vault's ($signing): do not let anyone vouch for it." }

    companion object {
        fun parse(json: String): OwnMachine = org.json.JSONObject(json).let { o ->
            OwnMachine(
                o.getString("id"), o.getString("code"), o.getString("link"), o.optBoolean("in_vault"), o.optString("vault_code"),
                o.optString("signing_fp"), o.optString("vault_signing_fp"), o.optString("signing"), o.optString("warning"),
                o.optJSONArray("tags")?.let { a -> List(a.length()) { a.getString(it) } } ?: emptyList(),
            )
        }
    }
}

/** Go RemoveMachinePlan: what removing [machineId] touches ([envs] labels "project/env"), and whether it may. */
data class RemovalPlan(
    val machineId: String,
    val hostname: String,
    val envs: List<String>,
    val canRemove: Boolean,
    val reason: String,
    val canRotate: Boolean,
    val rotateReason: String,
    val managed: Boolean,
    /** project to env of each affected environment (same order as [envs]). */
    val refs: List<Pair<String, String>> = emptyList(),
) {
    companion object {
        fun parse(json: String): RemovalPlan = org.json.JSONObject(json).let { o ->
            val a = o.optJSONArray("envs")
            val es = List(a?.length() ?: 0) { a!!.getJSONObject(it) }
            RemovalPlan(
                o.getString("machine_id"), o.optString("hostname"), es.map { it.optString("label") },
                o.optBoolean("can_remove"), o.optString("reason"), o.optBoolean("can_rotate"), o.optString("rotate_reason"),
                o.optBoolean("managed"), es.map { it.optString("project") to it.optString("env") },
            )
        }
    }
}

/** Go PreviewDotEnv: the key names a pasted .env adds ([new]) and overwrites ([replace]); never values. */
data class DotEnvPreview(val new: List<String>, val replace: List<String>) {
    val count: Int get() = new.size + replace.size

    companion object {
        fun parse(json: String): DotEnvPreview = org.json.JSONObject(json).let { o ->
            fun list(k: String) = o.optJSONArray(k)?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
            DotEnvPreview(list("new"), list("replace"))
        }
    }
}

/** [VaultClient] over the real gomobile Client. */
class GoVaultClient(dataDir: String, githubToken: String) : VaultClient {
    private val c: Client = Mobile.newClient(dataDir, githubToken)

    override fun addRepo(url: String, vaultId: String?): String =
        if (vaultId.isNullOrEmpty()) c.addRepo(url) else c.addRepoWithVault(url, vaultId)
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
    override fun createEnvironment(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray) =
        c.createEnvironment(repoId, project, environment, machineId, device.classicalKey(), device.sealer(machineId), sealedBlob)
    override fun rotate(repoId: String, project: String, environment: String) = c.rotate(repoId, project, environment)
    override fun removeMachinePlan(repoId: String, machineId: String, selfId: String): String = c.removeMachinePlan(repoId, machineId, selfId)
    override fun removeMachine(repoId: String, machineId: String, selfId: String, rotate: Boolean, device: Device, sealedBlob: ByteArray) =
        // The sealer prompts only if Go needs to unseal: rotation of an environment not unlocked yet, and (review 25.4
        // D-M1) every removal without rotation in an unsigned vault.
        c.removeMachine(repoId, machineId, selfId, rotate, device.classicalKey(), device.sealer(selfId), sealedBlob)
    override fun previewDotEnv(repoId: String, project: String, environment: String, text: String): String =
        c.previewDotEnv(repoId, project, environment, text)
    override fun importDotEnv(repoId: String, project: String, environment: String, text: String) =
        c.importDotEnv(repoId, project, environment, text)
    override fun exportDotEnv(repoId: String, project: String, environment: String): String =
        c.exportDotEnv(repoId, project, environment)
    override fun push(repoId: String, message: String) = c.push(repoId, message)
    override fun discardLocal(repoId: String) = c.discardLocal(repoId)
    override fun rewriteStatus(repoId: String): String = c.rewriteStatus(repoId)
    override fun acceptRewrite(repoId: String, expectRemote: String) = c.acceptRewrite(repoId, expectRemote)
    override fun lock() = c.lock()
    override fun vaultStatus(repoId: String): String = c.vaultStatus(repoId)
    override fun trustVault(repoId: String, vaultId: String, machineId: String) = c.trustVault(repoId, vaultId, machineId)
    override fun forgetTrust(repoId: String) = c.forgetTrust(repoId)
    override fun removeRepo(repoId: String) = c.removeRepo(repoId)
    override fun listKeysStatus(repoId: String, project: String, environment: String): String =
        c.listKeysStatus(repoId, project, environment)
    override fun grantInfo(repoId: String, machineId: String): String = c.grantInfo(repoId, machineId)
    override fun grantSigned(repoId: String, project: String, environment: String, machineId: String, allowVouch: Boolean, code: String) =
        c.grantSigned(repoId, project, environment, machineId, allowVouch, code)
    override fun vouch(repoId: String, machineId: String, code: String) = c.vouch(repoId, machineId, code)
}

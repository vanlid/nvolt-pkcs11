package dev.vanlid.pqvolt.ui

import dev.vanlid.pqvolt.AppLock
import dev.vanlid.pqvolt.AppState
import dev.vanlid.pqvolt.UpdateState
import dev.vanlid.pqvolt.vault.BlobStore
import dev.vanlid.pqvolt.vault.Device
import dev.vanlid.pqvolt.vault.HostToken
import dev.vanlid.pqvolt.vault.HostTokenStore
import dev.vanlid.pqvolt.vault.MachineLink
import dev.vanlid.pqvolt.vault.MachineIdStore
import dev.vanlid.pqvolt.vault.Naming
import dev.vanlid.pqvolt.vault.OnboardingLink
import dev.vanlid.pqvolt.vault.Rc1MachineId
import dev.vanlid.pqvolt.vault.RepoUrlInfo
import dev.vanlid.pqvolt.vault.TokenStore
import dev.vanlid.pqvolt.vault.VaultClient
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import mobile.ClassicalKey
import mobile.Sealer

/** A joined phone's stored machine ID (any name works: the stored ID is used unchanged). */
const val MACHINE = "m-pixel-10-AbC+1x9"

/** The fake device key's public DER and the IDs the Go rules derive from it. */
val FAKE_DER = "fake-device-key".toByteArray()
val FAKE_FP: String get() = FakeNaming().fingerprint(FAKE_DER)
fun idFor(name: String) = FakeNaming().machineId(name, FAKE_FP)
/** How rc1 named this phone (prefix was hard-coded then; any prefix is recognised). */
val RC1_ID: String get() = "acme-pixel-" + Rc1MachineId.suffix(FAKE_DER)

/** Scriptable in-memory stand-in for the gomobile Client. Messages mirror pkg/mobile. Shared by the Robolectric and instrumented tests. */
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
    var unlockMachine: String? = null
    var joinHostname: String? = null
    var lockCount = 0

    private fun envKey(r: String, p: String, e: String) = "$r/$p/$e"
    private fun requireUnlocked(r: String, p: String, e: String) {
        if (envKey(r, p, e) !in unlocked) throw Exception("environment is locked: unlock it first")
    }

    var joinError: String? = null
    /** RotationPending JSON per "repo/project/env" (default: not pending). */
    val pending = mutableMapOf<String, String>()
    var revokeError: String? = null
    /** SyncWithSummary JSON (pkg/mobile syncSummary). */
    var syncSummary = """{"pulled":0,"head":"","local_unpushed":0}"""
    /** ListAccess JSON (pkg/mobile accessJSON), in Go's order. */
    var access = """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false,"has_access":false,""" +
        """"classical_alg":"rsa-oaep-sha256","wrap_scheme":"","can_grant":true,"can_rewrap":false,"reason":"","code":"$LAPTOP_CODE"}]"""
    /** OwnMachine seam: this phone's code and the repo record's code ("" = not listed). */
    var ownCode = PHONE_CODE
    var ownVaultCode: String? = PHONE_CODE
    var ownMachineError: String? = null

    /** AddRepo fails with this Go error text (after recording the call). */
    var addRepoError: String? = null

    override fun addRepo(url: String, vaultId: String?): String {
        calls += if (vaultId == null) "addRepo:$url" else "addRepo:$url:vault=$vaultId"
        addRepoError?.let { throw Exception(it) }
        val template = signedTemplates[url]
        if (vaultId != null) {
            if (template == null) throw Exception("signed vault: the QR code names a signed vault but this repository is not signed: not added")
            if (template.vaultId != vaultId) {
                throw Exception("signed vault: the QR code's vault ID (${shortId(vaultId)}) does not match this repository's vault (${template.short}): not added")
            }
        }
        val id = url.removePrefix("https://github.com/").replace('/', '_')
        if (template != null) {
            val list = org.json.JSONArray(repos)
            if ((0 until list.length()).none { list.getJSONObject(it).getString("id") == id }) {
                list.put(org.json.JSONObject(mapOf("id" to id, "url" to url, "kind" to "org")))
                repos = list.toString()
            }
            signedRepos[id] = template.copy(pinned = vaultId != null || signedRepos[id]?.pinned == true)
            return id
        }
        return "x"
    }
    /** SetHostToken calls in order ("host|user|token"); Go refuses [refuseHostToken] like a bad token. */
    val hostTokenCalls = mutableListOf<String>()
    var refuseHostToken: String? = null
    override fun setHostToken(host: String, username: String, token: String) {
        if (token.isNotEmpty() && token == refuseHostToken) throw Exception("invalid token (no spaces or control characters)")
        hostTokenCalls += "$host|$username|$token"
    }
    override fun listRepos() = repos
    override fun listProjects(repoId: String): String { requireTrusted(repoId); return projects }
    override fun listEnvs(repoId: String, project: String): String { requireTrusted(repoId); return envs }
    /** listKeys / listKeysStatus fail with this text (e.g. a network error), for every environment. */
    var listKeysError: String? = null
    override fun listKeys(repoId: String, project: String, environment: String): String {
        requireTrusted(repoId)
        listKeysError?.let { throw Exception(it) }
        return keys
    }
    override fun reveal(repoId: String, project: String, environment: String, key: String): String {
        requireTrusted(repoId)
        requireUnlocked(repoId, project, environment)
        calls += "reveal"
        onReveal()
        unverifiedKeys["$repoId/$project/$environment/$key"]?.let { throw Exception(it) }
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
        joinHostname = hostname
        joinError?.let { throw Exception(it) }
        machines = """[{"id":"laptop","hostname":"mac","key_type":"rsa","has_pq":false},""" +
            """{"id":"$machineId","hostname":"$hostname","key_type":"p256","has_pq":true}]"""
        return byteArrayOf(1, 2, 3)
    }
    override fun unlock(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray) {
        calls += "unlock"
        unlockMachine = machineId
        unlockError?.let { throw Exception(it) }
        unlockBlob = sealedBlob
        unlocked += envKey(repoId, project, environment)
    }
    override fun grant(repoId: String, project: String, environment: String, machineId: String) {
        requireUnlocked(repoId, project, environment); calls += "grant:$machineId"
    }
    /** OwnMachine's protection tags (Go: from this phone's own sealer). */
    var ownTags = """["hw","pq:strongbox"]"""
    override fun ownMachine(repoId: String, machineId: String, device: Device, sealedBlob: ByteArray): String {
        calls += "ownMachine:$machineId"
        ownMachineError?.let { throw Exception(it) }
        val link = "nvolt://machine?id=" + java.net.URLEncoder.encode(machineId, "UTF-8") + "&fp=$ownCode"
        val signing = if (signedRepos.containsKey(repoId)) {
            ""","signing_fp":"$ownSigningFp","vault_signing_fp":"$ownVaultSigningFp","signing":"$ownSigning",""" +
                """"warning":${org.json.JSONObject.quote(ownWarning)}"""
        } else ""
        return """{"id":"$machineId","code":"$ownCode","link":"$link","in_vault":${ownVaultCode != null},"vault_code":"${ownVaultCode.orEmpty()}","tags":$ownTags$signing}"""
    }
    override fun syncWithSummary(repoId: String): String {
        calls += "sync"
        syncError?.let { throw Exception(it) }
        requireTrusted(repoId)
        return syncSummary
    }
    override fun listAccess(repoId: String, project: String, environment: String) = access
    override fun revoke(repoId: String, project: String, environment: String, machineIdsJson: String, rotate: Boolean) {
        requireUnlocked(repoId, project, environment)
        revokeError?.let { throw Exception(it) }
        val ids = Regex("\"([^\"]+)\"").findAll(machineIdsJson).map { it.groupValues[1] }.toList()
        calls += "revoke:${ids.joinToString(",")}:rotate=$rotate"
        val k = envKey(repoId, project, environment)
        pending[k] = if (rotate) """{"pending":false,"removed":[]}""" else
            """{"pending":true,"removed":[""" + ids.joinToString(",") {
                """{"machine_id":"$it","removed_at":"2026-12-05T10:00:00Z","removed_by":"$MACHINE"}"""
            } + "]}"
    }
    override fun rotationPending(repoId: String, project: String, environment: String) =
        pending[envKey(repoId, project, environment)] ?: """{"pending":false,"removed":[]}"""
    override fun rewrap(repoId: String, project: String, environment: String, machineId: String) {
        requireUnlocked(repoId, project, environment); calls += "rewrap:$machineId"
    }
    // --- 25.3 app gaps -------------------------------------------------------

    var createError: String? = null
    override fun createEnvironment(repoId: String, project: String, environment: String, machineId: String, device: Device, sealedBlob: ByteArray) {
        calls += "createEnvironment:$project/$environment:$machineId"
        createError?.let { throw Exception(it) }
        val have = Regex("\"([^\"]*)\"").findAll(envs).map { it.groupValues[1] }.toList()
        if (project == "web" && environment in have) {
            throw Exception("environment $project/$environment already exists: ask a machine with access to grant this device")
        }
        if (project == "web") envs = (have + environment).sorted().joinToString(",", "[", "]") { "\"$it\"" }
        val ps = Regex("\"([^\"]*)\"").findAll(projects).map { it.groupValues[1] }.toList()
        if (project !in ps) projects = (ps + project).sorted().joinToString(",", "[", "]") { "\"$it\"" }
        unlocked += envKey(repoId, project, environment)
    }

    override fun rotate(repoId: String, project: String, environment: String) {
        requireUnlocked(repoId, project, environment)
        calls += "rotate:$project/$environment"
        pending[envKey(repoId, project, environment)] = """{"pending":false,"removed":[]}"""
    }

    /** RemoveMachinePlan override (null: computed: [machineId] on web/prod, refused for this phone). */
    var removalPlan: String? = null
    override fun removeMachinePlan(repoId: String, machineId: String, selfId: String): String {
        calls += "removeMachinePlan:$machineId"
        removalPlan?.let { return it }
        val self = machineId == selfId
        val reason = if (self) "this device cannot remove its own machine: remove it from another device or computer" else ""
        return """{"machine_id":"$machineId","hostname":"mac","envs":[{"project":"web","env":"prod","label":"web/prod",""" +
            """"last_holder":false,"can_rotate":true}],"can_remove":${!self},"reason":"$reason","can_rotate":${!self},""" +
            """"rotate_reason":"","managed":true}"""
    }

    /**
     * Biometric prompts Go's RemoveMachine would cause through the device's sealer so far: unsigned without
     * rotation always (review 25.4 D-M1: the device keys check its own record), with rotation for a locked
     * environment, signed when no environment of the repo is unlocked (the signing key).
     */
    var removePrompts = 0
    override fun removeMachine(repoId: String, machineId: String, selfId: String, rotate: Boolean, device: Device, sealedBlob: ByteArray) {
        calls += "removeMachine:$machineId:rotate=$rotate:self=$selfId"
        val k = envKey(repoId, "web", "prod")
        removePrompts += when {
            signedRepos.containsKey(repoId) -> if (unlocked.none { it.startsWith("$repoId/") }) 1 else 0
            !rotate -> 1
            k !in unlocked -> 1
            else -> 0
        }
        if (rotate) {
            unlocked += k
            pending[k] = """{"pending":false,"removed":[]}"""
        } else {
            pending[k] = """{"pending":true,"removed":[{"machine_id":"$machineId","removed_at":"2026-12-10T10:00:00Z","removed_by":"$selfId"}]}"""
        }
        val list = org.json.JSONArray(listMachines(repoId))
        val kept = org.json.JSONArray()
        for (i in 0 until list.length()) if (list.getJSONObject(i).getString("id") != machineId) kept.put(list.getJSONObject(i))
        machines = kept.toString()
        repoMachines.remove(repoId)
    }

    /** A small stand-in for Go's .env parser (pkg/core/dotenv, tested in Go): comments, `export `, quotes, later wins. */
    private fun parseDotEnv(text: String): List<Pair<String, String>> {
        val out = linkedMapOf<String, String>()
        text.split("\n").forEachIndexed { i, raw ->
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) return@forEachIndexed
            if (line.startsWith("export ")) line = line.removePrefix("export ").trim()
            val eq = line.indexOf('=')
            if (eq < 0) throw Exception("invalid format at line ${i + 1} (expected KEY=VALUE)")
            val k = line.substring(0, eq).trim()
            if (k.isEmpty()) throw Exception("empty key at line ${i + 1}")
            out[k] = line.substring(eq + 1).trim().trim('"', '\'')
        }
        if (out.isEmpty()) throw Exception("no KEY=VALUE lines found")
        return out.toList()
    }

    private fun keyList() = Regex("\"([^\"]*)\"").findAll(keys).map { it.groupValues[1] }.toList()

    override fun previewDotEnv(repoId: String, project: String, environment: String, text: String): String {
        calls += "previewDotEnv"
        val names = parseDotEnv(text).map { it.first }
        val have = keyList()
        fun arr(l: List<String>) = l.sorted().joinToString(",", "[", "]") { "\"$it\"" }
        return """{"new":${arr(names.filter { it !in have })},"replace":${arr(names.filter { it in have })}}"""
    }

    override fun importDotEnv(repoId: String, project: String, environment: String, text: String) {
        requireUnlocked(repoId, project, environment)
        val es = parseDotEnv(text)
        calls += "importDotEnv:${es.size}"
        es.forEach { (k, v) -> values[k] = v }
        keys = (keyList() + es.map { it.first }).toSortedSet().joinToString(",", "[", "]") { "\"$it\"" }
    }

    override fun exportDotEnv(repoId: String, project: String, environment: String): String {
        requireUnlocked(repoId, project, environment)
        calls += "exportDotEnv"
        return keyList().sorted().joinToString("") { k -> "$k=${values[k] ?: "v-$k"}\n" }
    }

    override fun push(repoId: String, message: String) { calls += "push"; pushError?.let { throw Exception(it) } }
    override fun discardLocal(repoId: String) { calls += "discardLocal"; syncError = null }
    /** RewriteStatus seam: what the remote rewrite dropped / how many local changes it would discard. */
    var rewriteDropped = listOf("abc1234 add key")
    var rewriteLocalChanges = 0
    var rewriteStatusRewritten = true
    /** AcceptRewrite calls (repo to expectRemote). */
    val accepted = mutableListOf<Pair<String, String>>()
    override fun rewriteStatus(repoId: String): String {
        calls += "rewriteStatus"
        val dropped = rewriteDropped.joinToString(",") { "\"$it\"" }
        return """{"rewritten":$rewriteStatusRewritten,"branch":"main","seen":"1111111aaaa","remote":"2222222bbbb",""" +
            """"dropped":[$dropped],"local_changes":$rewriteLocalChanges}"""
    }
    override fun acceptRewrite(repoId: String, expectRemote: String) {
        calls += "acceptRewrite"
        accepted += repoId to expectRemote
        syncError = null
    }
    override fun lock() { lockCount++; unlocked.clear() }

    // --- signed vaults (25.4) ---------------------------------------------------

    /** Signed repos by ID (set one to make it signed; not pinned: every call but vaultStatus/trustVault says "confirm the vault ID first"). */
    val signedRepos = mutableMapOf<String, dev.vanlid.pqvolt.vault.VaultStatus>()
    /** URL -> signed vault: addRepo of that URL makes a signed repo ([SIGNED_URL] by default). */
    val signedTemplates = mutableMapOf(SIGNED_URL to SIGNED_STATUS)
    /** "repo/project/env/key" -> Go's problem text: listKeysStatus marks it, reveal refuses it. */
    val unverifiedKeys = mutableMapOf<String, String>()
    /** GrantInfo answers by machine ID (default: from the vault status' members). */
    val grantInfos = mutableMapOf<String, String>()
    /** The allowVouch flag of every grantSigned call. */
    val recordedAllowVouch = mutableListOf<Boolean>()
    /** TrustVault calls (repo, vault ID, machine ID). */
    val trustCalls = mutableListOf<Triple<String, String, String>>()
    var ownSigningFp = OWN_SIGNING_FP
    var ownVaultSigningFp = OWN_SIGNING_FP
    /** OwnMachine's signing state in a signed vault (Go's "ok", "mismatch", "not-in-vault", "none", "unreadable") and warning. */
    var ownSigning = "ok"
    var ownWarning = ""

    private fun requireTrusted(repoId: String) {
        val st = signedRepos[repoId] ?: return
        if (!st.pinned) throw Exception("signed vault: confirm the vault ID first")
    }

    private fun memberStatus(repoId: String, machineId: String): String =
        signedRepos[repoId]?.let { st -> st.members.firstOrNull { it.id == machineId }?.status ?: "not-member" }.orEmpty()

    private fun setMemberStatus(repoId: String, machineId: String, status: String) {
        val st = signedRepos[repoId] ?: return
        val fp = st.members.firstOrNull { it.id == machineId }?.signingFp.orEmpty()
        signedRepos[repoId] = st.copy(members = (st.members.filter { it.id != machineId } +
            dev.vanlid.pqvolt.vault.VaultStatus.Member(machineId, status, fp)).sortedBy { it.id })
    }

    /** VaultStatus fails with this text (e.g. a vault ID mismatch). */
    var vaultStatusError: String? = null
    override fun vaultStatus(repoId: String): String {
        calls += "vaultStatus"
        vaultStatusError?.let { throw Exception(it) }
        val st = signedRepos[repoId] ?: return """{"signed":false,"vault_id":"","short":"","pinned":false,"switched":false,"members":[]}"""
        val ms = st.members.joinToString(",") { """{"id":"${it.id}","status":"${it.status}","signing_fp":"${it.signingFp}"}""" }
        return """{"signed":true,"vault_id":"${st.vaultId}","short":"${st.short}","pinned":${st.pinned},"switched":${st.switched},"members":[$ms]}"""
    }

    override fun trustVault(repoId: String, vaultId: String, machineId: String) {
        calls += "trustVault:$vaultId:$machineId"
        val st = signedRepos[repoId] ?: throw Exception("signed vault: this repository is not a signed vault")
        if (st.vaultId != vaultId) throw Exception("signed vault: vault ID mismatch: this machine trusts ${shortId(vaultId)}, the vault is ${st.short}")
        signedRepos[repoId] = st.copy(pinned = true)
        trustCalls += Triple(repoId, vaultId, machineId)
    }

    var removeRepoError: String? = null
    override fun removeRepo(repoId: String) {
        calls += "removeRepo:$repoId"
        removeRepoError?.let { throw Exception(it) }
        val list = org.json.JSONArray(repos)
        val kept = org.json.JSONArray()
        for (i in 0 until list.length()) if (list.getJSONObject(i).getString("id") != repoId) kept.put(list.getJSONObject(i))
        repos = kept.toString()
        signedRepos.remove(repoId)
        unlocked.removeAll { it.startsWith("$repoId/") }
    }

    override fun forgetTrust(repoId: String) {
        calls += "forgetTrust"
        signedRepos[repoId]?.let { signedRepos[repoId] = it.copy(pinned = false) }
        unlocked.removeAll { it.startsWith("$repoId/") }
    }

    override fun listKeysStatus(repoId: String, project: String, environment: String): String {
        calls += "listKeysStatus"
        requireTrusted(repoId)
        listKeysError?.let { throw Exception(it) }
        return Regex("\"([^\"]*)\"").findAll(keys).map { it.groupValues[1] }.joinToString(",", "[", "]") { k ->
            val p = unverifiedKeys["$repoId/$project/$environment/$k"].orEmpty()
            """{"name":"$k","verified":${p.isEmpty()},"problem":${org.json.JSONObject.quote(p)}}"""
        }
    }

    override fun grantInfo(repoId: String, machineId: String): String {
        calls += "grantInfo:$machineId"
        requireTrusted(repoId)
        grantInfos[machineId]?.let { return it }
        val st = memberStatus(repoId, machineId)
        val fp = signedRepos[repoId]?.members?.firstOrNull { it.id == machineId }?.signingFp
            ?: if (st == "not-member") NEW_SIGNING_FP else ""
        return """{"id":"$machineId","hostname":"mac","status":"$st","needs_vouch":${st == "not-member"},"readmit":${st == "removed"},""" +
            """"signing_fp":"$fp","public_key_fp":"$CLASSICAL_FP","pq_fp":"$PQ_FP","code":"${recordCode(machineId)}"}"""
    }

    /** The code of [machineId]'s record: [recordCodes], else the one in [access] ("" when none). */
    fun recordCode(machineId: String): String = recordCodes[machineId] ?: org.json.JSONArray(access).let { a ->
        (0 until a.length()).map { a.getJSONObject(it) }.firstOrNull { it.getString("id") == machineId }?.optString("code").orEmpty()
    }
    /** Records whose code changed in git (overrides [access]). */
    val recordCodes = mutableMapOf<String, String>()
    /** The code of every grantSigned / vouch call (review 25.4). */
    val recordedCodes = mutableListOf<String>()

    /** Go vaultops.CheckApproved (same wording): a vouch needs the confirmed code of the machine file as it is now. */
    private fun checkApproved(machineId: String, approved: String) {
        val code = recordCode(machineId)
        if (approved.isEmpty()) {
            throw Exception("signed vault: vouching for $machineId pins its signing key: confirm its machine code $code on that device " +
                "first (pqvolt machine show, or the app's own machine QR)")
        }
        if (approved != code) {
            throw Exception("signed vault: the machine file of $machineId has machine code $code, not the confirmed $approved: " +
                "nothing was vouched (the file is not the device you checked, or it changed)")
        }
    }

    override fun grantSigned(repoId: String, project: String, environment: String, machineId: String, allowVouch: Boolean, code: String) {
        requireTrusted(repoId)
        requireUnlocked(repoId, project, environment)
        recordedAllowVouch += allowVouch // past the unlock: one entry per grant the app asked for
        recordedCodes += code
        when (memberStatus(repoId, machineId)) {
            "removed" -> throw Exception("signed vault: machine $machineId was removed: re-admit it with `pqvolt machine grant $machineId --readmit`")
            "not-member" -> if (!allowVouch) throw Exception("signed vault: machine $machineId is not a member of this vault: a member must vouch for it")
                else checkApproved(machineId, code)
        }
        calls += "grantSigned:$machineId:vouch=$allowVouch"
        if (allowVouch && memberStatus(repoId, machineId) == "not-member") setMemberStatus(repoId, machineId, "member")
    }

    override fun vouch(repoId: String, machineId: String, code: String) {
        requireTrusted(repoId)
        if (!signedRepos.containsKey(repoId)) throw Exception("vouch: only signed vaults have members")
        if (unlocked.none { it.startsWith("$repoId/") }) throw Exception("environment is locked: unlock it first")
        recordedCodes += code
        checkApproved(machineId, code)
        calls += "vouch:$machineId"
        setMemberStatus(repoId, machineId, "member")
    }
}

/** A signed vault the fake knows: adding [SIGNED_URL] (manually, or from [SIGNED_LINK]) makes [SIGNED_REPO]. */
const val SIGNED_URL = "https://github.com/acme/signed-vault"
const val SIGNED_REPO = "acme_signed-vault"
const val SIGNED_VAULT_ID = "pqv1-qvna2j467lhwrkmfolqcw72p3p7d56bmjbt5g7up5b77bfv3j6da"
const val SIGNED_SHORT = "QVNA-2J46-7LHW-RKMF-OLQC"
const val SIGNED_LINK = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fsigned-vault&vault=$SIGNED_VAULT_ID"
const val SIGNED_PLAIN_LINK = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fsigned-vault"
/** A token QR naming another vault ID than [SIGNED_URL]'s: the add is refused (review 25.4 D-L2). */
const val OTHER_VAULT_ID = "pqv1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const val SIGNED_WRONG_TOKEN_LINK = "$SIGNED_PLAIN_LINK&vault=$OTHER_VAULT_ID&token=github_pat_SECRET123"
const val SIGNED_TOKEN_LINK = "$SIGNED_LINK&token=github_pat_SECRET123"
const val OWN_SIGNING_FP = "SHA256:PixelSignKey0123456789abcdefghijklmnopqrstuv="
const val LAPTOP_SIGNING_FP = "SHA256:LaptopSignKey0123456789abcdefghijklmnopqrstu="
/** The signing key a not-member's machine file publishes (GrantInfo). */
const val NEW_SIGNING_FP = "SHA256:NewDeviceSignKey0123456789abcdefghijklmnopq="
const val PENDING_SIGNING_FP = "SHA256:PendingSignKey0123456789abcdefghijklmnopqrst="
const val CLASSICAL_FP = "SHA256:Classical0123456789abcdefghijklmnopqrstuvwxy="
const val PQ_FP = "SHA256:MLKEM0123456789abcdefghijklmnopqrstuvwxyzABC="
/** The members of the fake signed vault: laptop (member), this phone ([MACHINE], member), tablet (pending), old (removed); anyone else is not a member. */
val SIGNED_STATUS = dev.vanlid.pqvolt.vault.VaultStatus(
    true, SIGNED_VAULT_ID, SIGNED_SHORT, false, false,
    listOf(
        dev.vanlid.pqvolt.vault.VaultStatus.Member("laptop", "member", LAPTOP_SIGNING_FP),
        dev.vanlid.pqvolt.vault.VaultStatus.Member(MACHINE, "member", OWN_SIGNING_FP),
        dev.vanlid.pqvolt.vault.VaultStatus.Member("old-phone", "removed", ""),
        dev.vanlid.pqvolt.vault.VaultStatus.Member("tablet", "pending", PENDING_SIGNING_FP),
    ),
)

/** Go's 20-character short form of a vault ID (the fake's stand-in for sign.ShortVaultID). */
fun shortId(vaultId: String): String =
    vaultId.removePrefix("pqv1-").uppercase().take(20).chunked(4).joinToString("-")

class FakeDevice(private val error: Exception? = null) : Device {
    /** Machine IDs whose sealing key exists on this "phone". */
    val sealers = mutableSetOf<String>()
    override val name = "Pixel 10"
    override fun publicDer(): ByteArray { error?.let { throw it }; return FAKE_DER }
    override fun hasSealer(machineId: String) = machineId in sealers
    override fun classicalKey(): ClassicalKey = throw UnsupportedOperationException("fake")
    override fun sealer(machineId: String): Sealer = throw UnsupportedOperationException("fake")
    override fun deleteSealer(machineId: String) { sealers -= machineId }

    /** confirmUser calls (titles); [confirmError] makes them fail (cancel/failure). */
    val confirms = mutableListOf<String>()
    var confirmError: Exception? = null
    override fun confirmUser(title: String) {
        confirms += title
        confirmError?.let { throw it }
    }
}

class MemMachineIdStore : MachineIdStore {
    val ids = mutableMapOf<String, String>()
    override fun load(repoId: String) = ids[repoId]
    override fun save(repoId: String, machineId: String) { ids[repoId] = machineId }
    override fun remove(repoId: String) { ids.remove(repoId) }
}

class MemBlobStore(var failSave: Boolean = false) : BlobStore {
    val blobs = mutableMapOf<String, ByteArray>()
    override fun load(repoId: String) = blobs[repoId]
    override fun save(repoId: String, blob: ByteArray) {
        if (failSave) throw java.io.IOException("disk full")
        blobs[repoId] = blob
    }
    override fun remove(repoId: String) { blobs.remove(repoId) }
}

class MemTokenStore(var token: String? = "github_pat_x") : TokenStore {
    /** Reading fails (e.g. a StrongBox error at start-up) while true. */
    var failLoad = false
    override fun load(): String? {
        if (failLoad) throw java.security.KeyStoreException("StrongBox busy")
        return token
    }
    override fun save(token: String) { this.token = token }
    override fun clear() { token = null }
}

class MemHostTokenStore(vararg initial: HostToken) : HostTokenStore {
    val tokens = sortedMapOf<String, HostToken>().apply { initial.forEach { put(it.host, it) } }
    override fun list() = tokens.values.toList()
    override fun save(t: HostToken) { tokens[t.host] = t }
    override fun delete(host: String) { tokens.remove(host) }
}

class Harness(
    val client: FakeVaultClient = FakeVaultClient(),
    val device: Device = FakeDevice(),
    val blobs: MemBlobStore = MemBlobStore(),
    val tokens: MemTokenStore = MemTokenStore(),
    io: CoroutineContext = Dispatchers.Unconfined,
    val ids: MemMachineIdStore = MemMachineIdStore(),
    naming: Naming = FakeNaming(),
    val hostTokens: MemHostTokenStore = MemHostTokenStore(),
    /** Settings > Check for updates; null = the unavailable default (UpdateFakes.kt has the fakes). */
    updates: UpdateState? = null,
    /** Settings > Lock app (rc1 A11); null = off (AppLock.disabled). */
    appLock: AppLock? = null,
) {
    val tokensSeen = mutableListOf<String>()
    val state = AppState(
        clientFactory = { t -> tokensSeen += t; client },
        device = device,
        blobs = blobs,
        tokens = tokens,
        ids = ids,
        hostTokens = hostTokens,
        naming = naming,
        main = Dispatchers.Unconfined,
        io = io,
        updates = updates ?: UpdateState.unavailable(Dispatchers.Unconfined, io),
        appLock = appLock ?: AppLock.disabled(Dispatchers.Unconfined, io),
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

/** Machine codes the flow tests use (any canonical codes; the fakes never compute one). */
const val LAPTOP_CODE = "PX2W-YMBW-CDFX-KMH8-YBF0"
const val PHONE_CODE = "S3TT-JA99-0ZVC-ZBZF-X15A"
const val OTHER_CODE = "7151-T4PN-RHHE-HTWG-N2VY"

/** Machine QRs the flow tests scan (FakeNamingContractTest checks Go agrees). */
const val LAPTOP_QR = "nvolt://machine?id=laptop&fp=$LAPTOP_CODE"
const val LAPTOP_OTHER_CODE_QR = "nvolt://machine?id=laptop&fp=$OTHER_CODE"
const val P384_QR = "nvolt://machine?id=p384-box&fp=$OTHER_CODE"
const val UNKNOWN_QR = "nvolt://machine?id=stranger-1&fp=$OTHER_CODE"

/** QR links the flow tests scan (FakeNamingContractTest checks Go agrees). */
const val LINK = "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Facme%2Fnew-vault"
const val TOKEN_LINK = "$LINK&token=github_pat_SECRET123"
const val BAD_LINK = "nvolt://add?repo=http%3A%2F%2Fgithub.com%2Facme%2Fvault&token=github_pat_SECRET123"

/**
 * Stand-in for [dev.vanlid.pqvolt.vault.GoNaming] under Robolectric, where the
 * gomobile library cannot load. It answers only what the flow tests ask, and
 * FakeNamingContractTest (plain JVM, real Go) asserts it gives Go's answers
 * for exactly those inputs; the app itself always uses GoNaming.
 */
class FakeNaming : Naming {
    override fun fingerprint(spkiDer: ByteArray): String =
        "SHA256:" + java.util.Base64.getEncoder()
            .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(spkiDer))

    override fun suggestName(machinesJson: String, deviceName: String): String {
        val ids = Regex("\"id\":\"([^\"]*)\"").findAll(machinesJson).map { it.groupValues[1] }.toSet()
        val segs = ids.map { if ('-' in it && !it.startsWith("-")) it.substringBefore('-') + "-" else "" }.toSet()
        val prefix = segs.singleOrNull()?.takeIf { ids.size >= 2 && it.isNotEmpty() && it != "m-" } ?: "m-"
        val label = deviceName.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').take(32).trim('-').ifEmpty { "device" }
        return prefix + label
    }

    override fun nameError(name: String): String? = when {
        name.isBlank() -> "enter a machine name"
        name.contains('/') || name.contains('\\') || name.contains("..") ->
            "invalid machine name \"$name\": must not contain '/', '\\' or '..'"
        else -> null
    }

    override fun machineId(name: String, fingerprint: String): String =
        name + "-" + fingerprint.removePrefix("SHA256:").take(7).map { if (it in "/\\:") '_' else it }.joinToString("")

    override fun syncMessage(summaryJson: String): String {
        val n = { k: String -> Regex("\"$k\":(\\d+)").find(summaryJson)?.groupValues?.get(1)?.toInt() }
        val pulled = n("pulled") ?: return "Synced"
        val local = n("local_unpushed") ?: return "Synced"
        val head = Regex("\"head\":\"([^\"]*)\"").find(summaryJson)?.groupValues?.get(1).orEmpty()
        val base = if (pulled > 0) "Updated: $pulled new change(s)" + (if (head.isNotEmpty()) " (latest: $head)" else "") else "Already up to date"
        return base + if (local > 0) " · $local local change(s) not pushed" else ""
    }

    override fun repoUrlInfo(url: String): RepoUrlInfo = REPO_URLS[url] ?: throw Exception(BAD_REPO_URL_ERROR)

    override fun repoLink(repo: String, token: String?, vaultId: String?): String {
        if (!Regex("^https://github\\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+$").matches(repo)) {
            throw Exception("repo must be https://github.com/<owner>/<repo>")
        }
        return "nvolt://add?repo=" + java.net.URLEncoder.encode(repo, "UTF-8") + (vaultId?.let { "&vault=$it" } ?: "") +
            (token?.let { "&token=$it" } ?: "")
    }

    override fun parseMachineLink(uri: String): MachineLink {
        val m = Regex("^nvolt://machine\\?id=([A-Za-z0-9._+-]+)&fp=([0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){4})$").find(uri.trim())
        if (m != null) return MachineLink(m.groupValues[1], m.groupValues[2])
        if (uri.startsWith("nvolt://add?")) throw Exception("this is a repo link (Add repo > Scan QR), not a machine QR")
        throw Exception("not a pqvolt machine QR (want nvolt://machine?id=...)")
    }

    override fun projectName(raw: String): String {
        val p = raw.trim().map { if (it.isLetterOrDigit() && it.code < 128 || it == '-' || it == '_') it else '-' }.joinToString("")
            .replace(Regex("-+"), "-").trim('-').lowercase()
        if (p.isEmpty()) throw Exception("a project name needs at least one letter or digit")
        if (p == "machines") throw Exception("\"machines\" is reserved for the machine list")
        return p
    }

    override fun envNameError(name: String): String? = when {
        name.isEmpty() -> "an environment name is required"
        name.startsWith(".") -> "an environment name cannot start with '.'"
        name.contains('/') || name.contains('\\') -> "an environment name cannot contain '/' or '\\'"
        name.trim() != name -> "an environment name cannot start or end with a space"
        else -> null
    }

    override fun parseLink(uri: String): OnboardingLink = when (uri) {
        LINK -> OnboardingLink("https://github.com/acme/new-vault", null)
        TOKEN_LINK -> OnboardingLink("https://github.com/acme/new-vault", "github_pat_SECRET123")
        SIGNED_LINK -> OnboardingLink(SIGNED_URL, null, SIGNED_VAULT_ID)
        SIGNED_PLAIN_LINK -> OnboardingLink(SIGNED_URL, null)
        SIGNED_WRONG_TOKEN_LINK -> OnboardingLink(SIGNED_URL, "github_pat_SECRET123", OTHER_VAULT_ID)
        SIGNED_TOKEN_LINK -> OnboardingLink(SIGNED_URL, "github_pat_SECRET123", SIGNED_VAULT_ID)
        else -> throw Exception("invalid nvolt link: repo must be an https://github.com/<owner>/<repo> URL")
    }
}

/** Typed repo URLs the flow tests use, with Go RepoURLInfo's answer (FakeNamingContractTest checks Go agrees). */
val REPO_URLS = mapOf(
    "https://github.com/acme/new-vault" to RepoUrlInfo("https://github.com/acme/new-vault", "github.com", true, "x-access-token"),
    "acme/new-vault" to RepoUrlInfo("https://github.com/acme/new-vault", "github.com", true, "x-access-token"),
    "https://GitLab.com/acme/vault.git" to RepoUrlInfo("https://gitlab.com/acme/vault.git", "gitlab.com", false, "oauth2"),
    "https://git.example.com:8443/team/vault" to RepoUrlInfo("https://git.example.com:8443/team/vault", "git.example.com:8443", false, "oauth2"),
    "https://bitbucket.org/ws/vault" to RepoUrlInfo("https://bitbucket.org/ws/vault", "bitbucket.org", false, "x-token-auth"),
    SIGNED_URL to RepoUrlInfo(SIGNED_URL, "github.com", true, "x-access-token"),
)
const val BAD_REPO_URL = "http://gitlab.com/acme/vault"
/** The start of Go's refusal of [BAD_REPO_URL]. */
const val BAD_REPO_URL_ERROR = "invalid repo URL: only https:// URLs are supported"

/** SyncWithSummary results the flow tests use (FakeNamingContractTest checks Go's text for each). */
val SYNC_SUMMARIES = listOf(
    """{"pulled":0,"head":"","local_unpushed":0}""",
    """{"pulled":2,"head":"add GREETING","local_unpushed":1}""",
    """{"pulled":1,"head":"","local_unpushed":0}""",
)

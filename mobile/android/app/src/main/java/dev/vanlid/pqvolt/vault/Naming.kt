package dev.vanlid.pqvolt.vault

import java.security.MessageDigest
import mobile.Mobile
import org.json.JSONObject

/**
 * Machine naming and onboarding-link parsing. Every rule lives in the Go core
 * (pkg/mobile naming.go, shared with the CLI); this app never re-implements
 * the machine-ID rule or the link format.
 */
interface Naming {
    /** "SHA256:<base64>" of the device's SPKI DER, as the vault records it. */
    fun fingerprint(spkiDer: ByteArray): String

    /** Join-screen prefill: the repo's shared prefix + the device label, else "m-<label>". */
    fun suggestName(machinesJson: String, deviceName: String): String

    /** null when [name] is acceptable, else the reason (Go's error text). Empty is refused too. */
    fun nameError(name: String): String?

    /** The machine ID for [name] and [fingerprint] ("<name>-<7 chars of the fingerprint>"). */
    fun machineId(name: String, fingerprint: String): String

    /** The text shown after a sync, from SyncWithSummary JSON (Go SyncMessage, same wording as iOS). */
    fun syncMessage(summaryJson: String): String

    /** Strictly parses a scanned `nvolt://add?...` link; throws with Go's error text otherwise. */
    fun parseLink(uri: String): OnboardingLink

    /** Checks a typed repo URL as AddRepo does (Go RepoURLInfo); throws with Go's error text otherwise. */
    fun repoUrlInfo(url: String): RepoUrlInfo

    /**
     * Show QR: the onboarding link for a GitHub [repo] URL, with [token] (the
     * GitHub token) only when non-null. Go BuildLink, the same builder as
     * `pqvolt mobile link`; throws for other git hosts (no host token ever
     * goes into a QR). Errors never contain the token. [vaultId]: the signed
     * vault ID this phone pinned (25.4, Go BuildLinkWithVault: `&vault=`, so
     * the scanning device pins it without asking); never one read from repo
     * content alone.
     */
    fun repoLink(repo: String, token: String?, vaultId: String? = null): String

    /**
     * Strictly parses a scanned machine QR (`nvolt://machine?id=..&fp=..`,
     * Go ParseMachineLink); throws with Go's error text otherwise (a repo
     * link is refused with a message saying so).
     */
    fun parseMachineLink(uri: String): MachineLink

    /** New project: the name it is saved as (Go NormalizeProjectName, the CLI's `push -p` rule); throws with Go's reason. */
    fun projectName(raw: String): String

    /** New environment: null when [name] is acceptable, else Go's reason (ValidateEnvironmentName). */
    fun envNameError(name: String): String?
}

/** A scanned machine QR: the machine [id] and its machine [code] (canonical "XXXX-XXXX-XXXX-XXXX-XXXX"). */
data class MachineLink(val id: String, val code: String)

/**
 * Go RepoURLInfo: the canonical [url], the git [host] whose token AddRepo
 * uses, whether it is [github] (the app's GitHub token), and the host's
 * default token [username].
 */
data class RepoUrlInfo(val url: String, val host: String, val github: Boolean, val username: String)

/** [Naming] over the gomobile functions (pkg/mobile). */
object GoNaming : Naming {
    override fun fingerprint(spkiDer: ByteArray): String = Mobile.fingerprint(spkiDer)

    override fun suggestName(machinesJson: String, deviceName: String): String =
        Mobile.suggestMachineName(machinesJson, deviceName)

    override fun nameError(name: String): String? {
        if (name.isBlank()) return "enter a machine name"
        return try {
            Mobile.validateMachineName(name)
            null
        } catch (e: Exception) {
            e.message?.takeIf { it.isNotBlank() } ?: "invalid machine name"
        }
    }

    override fun machineId(name: String, fingerprint: String): String = Mobile.machineID(name, fingerprint)

    override fun syncMessage(summaryJson: String): String = Mobile.syncMessage(summaryJson)

    override fun parseLink(uri: String): OnboardingLink {
        val o = JSONObject(Mobile.parseLink(uri))
        return OnboardingLink(o.getString("repo"), o.optString("token").ifEmpty { null }, o.optString("vault_id").ifEmpty { null })
    }

    override fun repoUrlInfo(url: String): RepoUrlInfo {
        val o = JSONObject(Mobile.repoURLInfo(url))
        return RepoUrlInfo(o.getString("url"), o.getString("host"), o.getBoolean("github"), o.getString("username"))
    }

    override fun repoLink(repo: String, token: String?, vaultId: String?): String =
        Mobile.buildLinkWithVault(repo, vaultId.orEmpty(), token.orEmpty())

    override fun parseMachineLink(uri: String): MachineLink {
        val o = JSONObject(Mobile.parseMachineLink(uri))
        return MachineLink(o.getString("id"), o.getString("code"))
    }

    override fun projectName(raw: String): String = Mobile.normalizeProjectName(raw)

    override fun envNameError(name: String): String? = try {
        Mobile.validateEnvironmentName(name)
        null
    } catch (e: Exception) {
        e.message?.takeIf { it.isNotBlank() } ?: "invalid environment name"
    }
}

/**
 * A parsed onboarding link. [token] never appears in [toString] (logs, crash
 * reports); the UI only shows that one is included. [vaultId]: a signed
 * vault's ID (`&vault=`, 25.4): adding pins it after Go checked the clone.
 */
class OnboardingLink(val repo: String, val token: String?, val vaultId: String? = null) {
    val hasToken: Boolean get() = token != null
    override fun toString(): String =
        "OnboardingLink(repo=$repo, vault=${vaultId ?: "none"}, token=${if (hasToken) "<hidden>" else "none"})"
}

/**
 * rc1 compatibility only: rc1 named the phone `<prefix>-<first 8 hex of sha256(SPKI DER)>`
 * (the prefix was hard-coded). New IDs come from [Naming.machineId]; this suffix is used
 * only to recognise an rc1 machine already in a repo (see AppState.machineIdFor).
 */
object Rc1MachineId {
    fun suffix(spkiDer: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(spkiDer).copyOf(4).joinToString("") { "%02x".format(it) }

    fun matches(id: String, spkiDer: ByteArray): Boolean = id.endsWith("-" + suffix(spkiDer)) && id.length > 9
}

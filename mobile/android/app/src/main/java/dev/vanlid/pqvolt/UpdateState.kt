package dev.vanlid.pqvolt

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.vanlid.pqvolt.hw.ApkInstaller
import dev.vanlid.pqvolt.vault.AppUpdater
import dev.vanlid.pqvolt.vault.UpdateChannelStore
import dev.vanlid.pqvolt.vault.UpdateCheck
import java.io.File
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Settings > About > Check for updates (rc3 item 1, the CLI's `pqvolt self-update`): only on the
 * user's tap, never in the background. Go verifies release.json's signature and picks the update
 * (same family, the channel setting, a strictly higher build); the user confirms the update, the
 * signed APK is downloaded and checked in Go, then PackageInstaller asks the user again and
 * Android installs it only when it is signed like this app.
 */
class UpdateState(
    private val updater: AppUpdater,
    private val installer: ApkInstaller,
    private val channels: UpdateChannelStore,
    /**
     * The dev app follows dev builds only: no channel setting, and no update check until the dev
     * release carries a dev-signed APK (it has none today, so a check could never find one; rc1
     * review L7). Then let the dev app check again.
     */
    val isDev: Boolean,
    private val main: CoroutineContext,
    private val io: CoroutineContext,
) {
    private val scope = CoroutineScope(SupervisorJob() + main)

    /** stable or rc ("Include release candidates"); the release app only. */
    var channel by mutableStateOf(runCatching { channels.load() }.getOrDefault(UpdateChannelStore.STABLE)); private set
    var working by mutableStateOf(false); private set
    /** The last result line (up to date, an error, the install state); null = none yet. */
    var status by mutableStateOf<String?>(null); private set
    /** The update the dialog offers (null = closed). Nothing is downloaded before the user confirms. */
    var offer by mutableStateOf<UpdateCheck?>(null); private set
    /** Allow "Install unknown apps" first: the dialog shown instead of the download. */
    var needsInstallPermission by mutableStateOf(false); private set

    fun setIncludeRc(on: Boolean) {
        val c = if (on) UpdateChannelStore.RC else UpdateChannelStore.STABLE
        channel = c
        runCatching { channels.save(c) }
        status = null
    }

    /** False in the dev app (see [isDev]): no "Check for updates" there. */
    val canCheck: Boolean get() = !isDev

    fun check() = if (!canCheck) Unit else launchUpdate {
        status = UpdateText.CHECKING
        val r = UpdateCheck.parse(withContext(io) { updater.check(channel) })
        if (r.available) {
            status = null
            offer = r
        } else {
            status = UpdateText.upToDate(r)
        }
    }

    fun dismiss() {
        offer = null
        needsInstallPermission = false
    }

    fun openInstallSetting() {
        needsInstallPermission = false
        runCatching { installer.openInstallSetting() }
    }

    /** The user confirmed [offer]: download (Go checks size and sha256), then hand it to the installer. */
    fun downloadAndInstall() {
        if (!canCheck) return
        val o = offer ?: return
        if (!installer.canInstall()) {
            needsInstallPermission = true
            return
        }
        offer = null
        launchUpdate {
            status = UpdateText.downloading(o)
            val path = withContext(io) { updater.download(channel, o.sha256) }
            withContext(io) { installer.install(File(path)) }
            status = UpdateText.CONFIRM
        }
    }

    /** From the install session (UpdateInstallReceiver). On success Android restarts the app anyway. */
    fun installFinished(ok: Boolean, detail: String) {
        scope.launch { status = if (ok) UpdateText.INSTALLED else UpdateText.installFailed(detail) }
    }

    companion object {
        /** No updater wired (tests that do not use updates): every check fails with a clear text. */
        fun unavailable(main: CoroutineContext, io: CoroutineContext) = UpdateState(
            updater = object : AppUpdater {
                override fun check(channel: String): String = throw IllegalStateException("updates are not available here")
                override fun download(channel: String, expectSha256: String): String = check(channel)
            },
            installer = object : ApkInstaller {
                override fun canInstall() = false
                override fun openInstallSetting() {}
                override fun install(apk: File) {}
            },
            channels = object : UpdateChannelStore {
                override fun load() = UpdateChannelStore.STABLE
                override fun save(channel: String) {}
            },
            isDev = false,
            main = main,
            io = io,
        )
    }

    private fun launchUpdate(op: suspend () -> Unit) {
        if (working) return
        scope.launch {
            working = true
            try {
                op()
            } catch (e: Exception) {
                status = UpdateText.failed(e.message ?: e.toString())
            } finally {
                working = false
            }
        }
    }
}

/** The update texts (iOS has the same ones where it applies). */
object UpdateText {
    const val BUTTON = "Check for updates"
    const val INCLUDE_RC = "Include release candidates"
    const val DEV_CHANNEL = "This dev build follows dev builds only."
    const val DEV_NO_CHECK = "The dev release has no dev-signed app yet: install a newer dev build by hand."
    const val CHECKING = "Checking for updates…"
    const val CONFIRM = "Confirm the install in the system dialog."
    const val INSTALLED = "Update installed."
    const val INSTALL_BUTTON = "Download and install"
    const val NOT_NOW = "Not now"
    const val PERMISSION_TITLE = "Allow installing updates"
    const val PERMISSION_BODY = "Android asks once: allow pqvolt to install apps (Install unknown apps), then tap " +
        "Download and install again. pqvolt installs only its own updates."
    const val OPEN_SETTINGS = "Open settings"

    fun upToDate(r: UpdateCheck): String {
        val s = "Up to date: ${r.current} (${r.channel})."
        return if (r.skipped.isEmpty()) s else s + "\nNewer releases that cannot be used:\n" + r.skipped.joinToString("\n")
    }
    fun title(r: UpdateCheck) = "Update available: ${r.release}"
    fun body(r: UpdateCheck) = "${r.version}, ${mb(r.size)}. You have ${r.current}.\n\n" +
        "The APK is checked against the release's signed release.json, and Android installs it only if it is signed " +
        "like this app. You confirm the install in the system dialog."
    fun downloading(r: UpdateCheck) = "Downloading ${r.release} (${mb(r.size)})…"
    fun failed(detail: String) = "Update failed: $detail"
    fun installFailed(detail: String) = "The update was not installed: $detail"
    fun mb(size: Long) = String.format(java.util.Locale.ROOT, "%.1f MB", size / 1_000_000.0)
}

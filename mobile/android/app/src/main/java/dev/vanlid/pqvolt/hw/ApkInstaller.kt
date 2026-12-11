package dev.vanlid.pqvolt.hw

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.provider.Settings
import dev.vanlid.pqvolt.NvoltApplication
import java.io.File

/** Hands a downloaded, Go-verified APK to Android's installer. */
interface ApkInstaller {
    /** False until the user allows this app to install apps ("Install unknown apps"). */
    fun canInstall(): Boolean
    /** Opens the system setting where the user allows it. */
    fun openInstallSetting()
    /**
     * Starts the install of [apk] (a PackageInstaller session for this app's own package). The user
     * confirms in the system dialog; Android refuses an APK that is not signed like this app. The
     * file is deleted once it is in the session. Blocks (copies the file): off the main thread.
     */
    fun install(apk: File)
}

/**
 * The PackageInstaller session installer. The session is for this app's own package name only, and
 * always asks the user (USER_ACTION_REQUIRED). [UpdateInstallReceiver] gets the result.
 */
class PackageInstallerApkInstaller(private val context: Context) : ApkInstaller {
    override fun canInstall(): Boolean = context.packageManager.canRequestPackageInstalls()

    override fun openInstallSetting() {
        context.startActivity(
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }

    override fun install(apk: File) {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
            setSize(apk.length())
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                apk.inputStream().use { input ->
                    session.openWrite("pqvolt.apk", 0, apk.length()).use { out ->
                        input.copyTo(out)
                        session.fsync(out)
                    }
                }
                val intent = Intent(context, UpdateInstallReceiver::class.java).setPackage(context.packageName)
                // MUTABLE: the installer fills in the status extras.
                val pending = PendingIntent.getBroadcast(context, id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
                session.commit(pending.intentSender)
            }
        } catch (e: Exception) {
            installer.abandonSession(id)
            throw e
        } finally {
            apk.delete()
        }
    }
}

/**
 * The install session's status: asks the user (the system confirm dialog), or reports the result
 * to the update section. Not exported: only the PendingIntent of this app reaches it.
 */
class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val updates = (context.applicationContext as NvoltApplication).state.updates
        when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                if (confirm == null) {
                    updates.installFinished(false, "The installer gave no confirmation screen")
                    return
                }
                context.startActivity(confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
            PackageInstaller.STATUS_SUCCESS -> updates.installFinished(true, "")
            else -> updates.installFinished(
                false,
                intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "status $status",
            )
        }
    }
}

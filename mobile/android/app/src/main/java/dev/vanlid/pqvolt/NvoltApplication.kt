package dev.vanlid.pqvolt

import android.app.Application
import androidx.annotation.VisibleForTesting
import androidx.fragment.app.FragmentActivity
import dev.vanlid.pqvolt.hw.Biometric
import dev.vanlid.pqvolt.hw.PackageInstallerApkInstaller
import dev.vanlid.pqvolt.hw.StrongBoxHostTokenStore
import dev.vanlid.pqvolt.hw.StrongBoxTokenStore
import dev.vanlid.pqvolt.vault.AppIdentity
import dev.vanlid.pqvolt.vault.FileBlobStore
import dev.vanlid.pqvolt.vault.FileMachineIdStore
import dev.vanlid.pqvolt.vault.GoAppUpdater
import dev.vanlid.pqvolt.vault.GoVaultClient
import dev.vanlid.pqvolt.vault.PrefsUpdateChannelStore
import dev.vanlid.pqvolt.vault.StrongBoxDevice
import java.io.File
import kotlinx.coroutines.Dispatchers
import java.lang.ref.WeakReference

/** Owns the [AppState] so it survives activity recreation (rotation). */
class NvoltApplication : Application() {
    /** The foreground activity, for BiometricPrompt. Set/cleared by [MainActivity]. */
    @Volatile
    var host: WeakReference<FragmentActivity>? = null

    /**
     * Instrumented tests (rc2 item 27 G) set this before launching
     * [MainActivity] to run the real activity on a fake or software-key
     * [AppState] (the emulator has no StrongBox). The app never sets it.
     */
    @VisibleForTesting
    @Volatile
    var stateOverride: AppState? = null

    val state: AppState get() = stateOverride ?: realState

    private val realState: AppState by lazy {
        AppState(
            clientFactory = { token -> GoVaultClient(File(filesDir, "vault").path, token) },
            device = StrongBoxDevice(this) { host?.get() },
            blobs = FileBlobStore(File(filesDir, "sealed")),
            tokens = StrongBoxTokenStore(File(filesDir, "github-token.enc")),
            ids = FileMachineIdStore(File(filesDir, "machine-ids")),
            hostTokens = StrongBoxHostTokenStore(File(filesDir, "host-tokens")),
            updates = UpdateState(
                updater = GoAppUpdater(cacheDir.path),
                installer = PackageInstallerApkInstaller(this),
                channels = PrefsUpdateChannelStore(this),
                isDev = AppIdentity.fromBuildConfig().isDev,
                main = Dispatchers.Main.immediate,
                io = Dispatchers.IO,
            ),
            appLock = AppLock(
                store = PrefsAppLockStore(this),
                auth = { title -> Biometric({ host?.get() }).confirmDeviceOwner(title) },
                main = Dispatchers.Main.immediate,
                io = Dispatchers.IO,
            ),
        ).also { it.start() }
    }
}

package dev.vanlid.pqvolt

import android.app.Application
import androidx.fragment.app.FragmentActivity
import dev.vanlid.pqvolt.hw.StrongBoxTokenStore
import dev.vanlid.pqvolt.vault.FileBlobStore
import dev.vanlid.pqvolt.vault.FileMachineIdStore
import dev.vanlid.pqvolt.vault.GoVaultClient
import dev.vanlid.pqvolt.vault.StrongBoxDevice
import java.io.File
import java.lang.ref.WeakReference

/** Owns the [AppState] so it survives activity recreation (rotation). */
class NvoltApplication : Application() {
    /** The foreground activity, for BiometricPrompt. Set/cleared by [MainActivity]. */
    @Volatile
    var host: WeakReference<FragmentActivity>? = null

    val state: AppState by lazy {
        AppState(
            clientFactory = { token -> GoVaultClient(File(filesDir, "vault").path, token) },
            device = StrongBoxDevice(this) { host?.get() },
            blobs = FileBlobStore(File(filesDir, "sealed")),
            tokens = StrongBoxTokenStore(File(filesDir, "github-token.enc")),
            ids = FileMachineIdStore(File(filesDir, "machine-ids")),
        ).also { it.start() }
    }
}

package dev.vanlid.pqvolt.vault

import android.content.Context
import android.os.Build
import android.provider.Settings
import androidx.fragment.app.FragmentActivity
import dev.vanlid.pqvolt.hw.Biometric
import dev.vanlid.pqvolt.hw.StrongBoxClassicalKey
import dev.vanlid.pqvolt.hw.StrongBoxSealer
import mobile.ClassicalKey
import mobile.Sealer

/**
 * This phone's hardware identity: one StrongBox P-256 key per install. The
 * machine ID is chosen per repo at join (name + the key's fingerprint, by the
 * Go rule) and stored; each machine ID has its own sealing key. Members may
 * throw [dev.vanlid.pqvolt.hw.HardwareUnavailable]; call them off the main thread.
 */
interface Device {
    /** The device's display name ("Pixel 10"), raw; Go sanitises it. */
    val name: String
    /** SPKI DER of the device key (creates the key on first use). */
    fun publicDer(): ByteArray
    /** Whether the sealing key for [machineId] exists (proof this install joined as it). */
    fun hasSealer(machineId: String): Boolean
    fun classicalKey(): ClassicalKey
    fun sealer(machineId: String): Sealer
    /** Deletes [machineId]'s sealing key (Remove repo, V15); a missing key is fine. Never the device key. */
    fun deleteSealer(machineId: String)
    /**
     * A fresh fingerprint confirmation (the unlock's own BiometricPrompt);
     * throws BiometricFailure on cancel or failure. Blocks: call off the main
     * thread. Gates showing the stored GitHub token (Show QR).
     */
    fun confirmUser(title: String)
}

/** StrongBox keys, created on first use; the sealer prompts on [host]. */
class StrongBoxDevice(private val context: Context, private val host: () -> FragmentActivity?) : Device {
    private val key by lazy { StrongBoxClassicalKey.getOrCreate() }

    /** Settings.Global.DEVICE_NAME needs no permission; Build.MODEL when unset. */
    override val name: String
        get() = Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)
            ?.takeIf { it.isNotBlank() } ?: Build.MODEL.orEmpty()

    override fun publicDer(): ByteArray = key.publicDER()
    override fun hasSealer(machineId: String): Boolean = StrongBoxSealer.exists(machineId)
    override fun classicalKey(): ClassicalKey = key
    override fun sealer(machineId: String): Sealer = StrongBoxSealer.getOrCreate(machineId, Biometric(host))
    override fun deleteSealer(machineId: String) = StrongBoxSealer.delete(machineId)
    override fun confirmUser(title: String) = Biometric(host).confirm(title)
}

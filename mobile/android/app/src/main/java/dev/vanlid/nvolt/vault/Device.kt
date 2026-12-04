package dev.vanlid.nvolt.vault

import androidx.fragment.app.FragmentActivity
import dev.vanlid.nvolt.hw.Biometric
import dev.vanlid.nvolt.hw.StrongBoxClassicalKey
import dev.vanlid.nvolt.hw.StrongBoxSealer
import mobile.ClassicalKey
import mobile.Sealer

/**
 * This phone's hardware identity. The machine ID is fixed by the device key,
 * so a re-join can never create a second identity. Members may throw
 * [dev.vanlid.nvolt.hw.HardwareUnavailable]; call them off the main thread.
 */
interface Device {
    val machineId: String
    fun classicalKey(): ClassicalKey
    fun sealer(): Sealer
}

/** StrongBox keys, created on first use; the sealer prompts on [host]. */
class StrongBoxDevice(private val host: () -> FragmentActivity?) : Device {
    private val key by lazy { StrongBoxClassicalKey.getOrCreate() }

    override val machineId: String get() = key.machineId
    override fun classicalKey(): ClassicalKey = key
    override fun sealer(): Sealer = StrongBoxSealer.getOrCreate(machineId, Biometric(host))
}

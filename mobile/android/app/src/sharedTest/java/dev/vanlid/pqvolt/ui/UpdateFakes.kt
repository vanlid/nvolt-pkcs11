package dev.vanlid.pqvolt.ui

import dev.vanlid.pqvolt.UpdateState
import dev.vanlid.pqvolt.hw.ApkInstaller
import dev.vanlid.pqvolt.vault.AppUpdater
import dev.vanlid.pqvolt.vault.UpdateChannelStore
import java.io.File
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.Dispatchers

/** Go CheckUpdate JSON as the fakes return it. */
fun updateJson(available: Boolean, release: String = "v1.0.25.3-rc2", sha: String = "ab".repeat(32), skipped: List<String> = emptyList()): String {
    val o = org.json.JSONObject()
        .put("current", "v1.0.25.3 (build 5, g0000005)")
        .put("family", "release")
        .put("channel", "stable")
        .put("available", available)
        .put("skipped", org.json.JSONArray(skipped))
    if (available) {
        o.put("release", release).put("version", "v1.0.25.3 (build 20, g0000014)")
            .put("asset", "pqvolt-android.apk").put("sha256", sha).put("size", 41_200_000L)
            .put("url", "https://github.com/pqvolt/pqvolt/releases/download/$release/pqvolt-android.apk")
            .put("release_url", "https://github.com/pqvolt/pqvolt/releases/tag/$release")
    }
    return o.toString()
}

/** Records every call; [checkResult] / [downloadResult] answer them, [checkError] / [downloadError] fail them. */
class FakeAppUpdater(var checkResult: String = updateJson(false)) : AppUpdater {
    val calls = mutableListOf<String>()
    var checkError: String? = null
    var downloadError: String? = null
    var downloadResult = "/cache/pqvolt-update/pqvolt-android.apk"

    override fun check(channel: String): String {
        calls += "check $channel"
        checkError?.let { throw Exception(it) }
        return checkResult
    }

    override fun download(channel: String, expectSha256: String): String {
        calls += "download $channel $expectSha256"
        downloadError?.let { throw Exception(it) }
        return downloadResult
    }
}

class FakeApkInstaller(var allowed: Boolean = true) : ApkInstaller {
    val installed = mutableListOf<String>()
    var settingOpened = 0
    var installError: String? = null
    override fun canInstall() = allowed
    override fun openInstallSetting() { settingOpened++ }
    override fun install(apk: File) {
        installError?.let { throw Exception(it) }
        installed += apk.path
    }
}

class MemChannelStore(var channel: String = UpdateChannelStore.STABLE) : UpdateChannelStore {
    override fun load() = channel
    override fun save(channel: String) { this.channel = channel }
}

fun fakeUpdates(
    updater: FakeAppUpdater,
    installer: FakeApkInstaller = FakeApkInstaller(),
    channels: MemChannelStore = MemChannelStore(),
    isDev: Boolean = false,
    io: CoroutineContext = Dispatchers.Unconfined,
) = UpdateState(updater, installer, channels, isDev, Dispatchers.Unconfined, io)

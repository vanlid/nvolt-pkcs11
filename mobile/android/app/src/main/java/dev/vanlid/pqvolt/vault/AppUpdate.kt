package dev.vanlid.pqvolt.vault

import android.content.Context
import dev.vanlid.pqvolt.BuildConfig
import mobile.Mobile

/**
 * This app's build identity for updates (rc3 item 1): family release|dev and the build stamped by
 * the build (BuildConfig, fed from Gradle properties `pqvolt.buildNumber` / `pqvolt.buildCommit`
 * in app/build.gradle.kts; a local build has build 0 and no commit and cannot check).
 */
data class AppIdentity(val family: String, val base: String, val build: String, val commit: String) {
    val isDev: Boolean get() = family == FAMILY_DEV

    companion object {
        const val FAMILY_RELEASE = "release"
        const val FAMILY_DEV = "dev"

        /** From BuildConfig: the base is versionName without any suffix ("1.0.25.3"). */
        fun fromBuildConfig() = AppIdentity(
            family = BuildConfig.UPDATE_FAMILY,
            base = BuildConfig.VERSION_NAME.substringBefore('-'),
            build = BuildConfig.PQVOLT_BUILD_NUMBER,
            commit = BuildConfig.PQVOLT_BUILD_COMMIT,
        )
    }
}

/** Go CheckUpdate's answer. */
data class UpdateCheck(
    val current: String,
    val family: String,
    val channel: String,
    val available: Boolean,
    val release: String = "",
    val version: String = "",
    val asset: String = "",
    val sha256: String = "",
    val size: Long = 0,
    val url: String = "",
    val releaseUrl: String = "",
    val skipped: List<String> = emptyList(),
) {
    companion object {
        fun parse(json: String): UpdateCheck = org.json.JSONObject(json).let { o ->
            UpdateCheck(
                current = o.optString("current"),
                family = o.optString("family"),
                channel = o.optString("channel"),
                available = o.optBoolean("available"),
                release = o.optString("release"),
                version = o.optString("version"),
                asset = o.optString("asset"),
                sha256 = o.optString("sha256"),
                size = o.optLong("size"),
                url = o.optString("url"),
                releaseUrl = o.optString("release_url"),
                skipped = o.optJSONArray("skipped")?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty(),
            )
        }
    }
}

/**
 * Update checks and downloads (Go pkg/mobile CheckUpdate / DownloadUpdate): release.json and its
 * hybrid signature are verified in Go before anything is read; only GitHub release URLs of
 * pqvolt/pqvolt are fetched. Both block (network): call them off the main thread.
 */
interface AppUpdater {
    /** [channel]: stable or rc (ignored by the dev family). Returns Go's JSON; parse with [UpdateCheck.parse]. */
    fun check(channel: String): String
    /**
     * Checks again, refuses unless the update is still the one with [expectSha256] (what the user
     * confirmed), downloads the signed APK into the app's cache and checks size and sha256 against
     * the signed release.json. Returns the APK's path.
     */
    fun download(channel: String, expectSha256: String): String
}

class GoAppUpdater(private val cacheDir: String, private val id: AppIdentity = AppIdentity.fromBuildConfig()) : AppUpdater {
    override fun check(channel: String): String =
        Mobile.checkUpdate(Mobile.UpdatePlatformAndroid, id.family, channel, id.base, id.build, id.commit)

    override fun download(channel: String, expectSha256: String): String =
        Mobile.downloadUpdate(id.family, channel, id.base, id.build, id.commit, expectSha256, cacheDir)
}

/** The update channel setting (release family): stable (default) or rc. */
interface UpdateChannelStore {
    fun load(): String
    fun save(channel: String)

    companion object {
        const val STABLE = "stable"
        const val RC = "rc"
    }
}

class PrefsUpdateChannelStore(context: Context) : UpdateChannelStore {
    private val prefs = context.getSharedPreferences("updates", Context.MODE_PRIVATE)
    override fun load(): String =
        prefs.getString("channel", UpdateChannelStore.STABLE).takeIf { it == UpdateChannelStore.RC } ?: UpdateChannelStore.STABLE
    override fun save(channel: String) {
        prefs.edit().putString("channel", channel).apply()
    }
}

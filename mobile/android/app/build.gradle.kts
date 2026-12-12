plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Repo root (mobile/android -> ../..): pkg/mobile sources and the
// golden vectors live there.
val repoRoot: File = rootDir.resolve("../..").canonicalFile

// The gomobile .aar is built outside git and never committed. From the repo root:
//   gomobile bind -target android -androidapi 33 -o ~/dev/work/out/nvoltcore.aar ./pkg/mobile
val nvoltAar: File = file(
    (findProperty("nvolt.aar") as String?)
        ?: "${System.getProperty("user.home")}/dev/work/out/nvoltcore.aar",
)

// Release signing: ONLY the key from nvolt project `nvolt-android-signing`
// (cert SHA-256 C5:B2:C9:63:…:2B:9F:F6:5A). Build releases with scripts/android-release.sh,
// which decodes the keystore to a temp file and passes it via environment variables
// (passwords never on a command line). Without them a release build fails; it never
// creates a key of its own, because a different key forces an uninstall (= re-join) on update.
val releaseKeystorePath: String? = System.getenv("NVOLT_KEYSTORE_FILE")
val releaseStorePassword: String? = System.getenv("ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias: String = System.getenv("ANDROID_KEY_ALIAS") ?: "nvolt"

// Dev family (D1, ledger "Post-rc2: dev builds get their own signing key + app ID"): the `dev` build type is
// its own app, dev.vanlid.pqvolt.dev "pqvolt dev" (own icon with a DEV badge, DEV marker in the app), installable
// next to the release app and never an update of it. It is signed ONLY with the dev key, from its own
// environment variables (never the release key's); where that key lives is still open (checklist D3), so
// nothing creates it here. `-Pnvolt.unsigned=true` builds it unsigned, like the release variant.
val devKeystorePath: String? = System.getenv("NVOLT_DEV_KEYSTORE_FILE")
val devStorePassword: String? = System.getenv("ANDROID_DEV_KEYSTORE_PASSWORD")
val devKeyAlias: String = System.getenv("ANDROID_DEV_KEY_ALIAS") ?: "pqvolt-dev"

// CI release builds (rc2 item 23 A): `-Pnvolt.unsigned=true` builds the release
// variant with NO signing config, so AGP writes app-release-unsigned.apk and the
// keystore env is ignored even if set. The signer (deploy/signer) zipaligns and
// signs that file later with the nvolt-android-signing key. Opt-in only: a plain
// assembleRelease without the keystore env still fails (see the check below).
val unsignedRelease: Boolean = (findProperty("nvolt.unsigned") as String?)?.toBoolean() ?: false

// Build identity for app updates (rc3 item 1): N = the commit count of the built commit (as the
// CLI's release.yml stamps it) and the full commit. Defaults: a local build (0, ""), which cannot
// check for updates. CI passes -Ppqvolt.buildNumber / -Ppqvolt.buildCommit.
val pqvoltBuildNumber: String = ((findProperty("pqvolt.buildNumber") as String?) ?: "0").also {
    require(Regex("^[0-9]+$").matches(it)) { "pqvolt.buildNumber must be decimal: $it" }
}
val pqvoltBuildCommit: String = ((findProperty("pqvolt.buildCommit") as String?) ?: "").also {
    require(Regex("^([0-9a-f]{7,40})?$").matches(it)) { "pqvolt.buildCommit must be hex: $it" }
}

android {
    namespace = "dev.vanlid.pqvolt"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358" // lets AGP strip native libs

    defaultConfig {
        applicationId = "dev.vanlid.pqvolt"
        minSdk = 33
        targetSdk = 36
        versionCode = 1002504
        versionName = "1.0.25.3"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // App updates (rc3 item 1): the family this app updates within (release = stable/rc; a dev
        // variant sets "dev") and the build identity Go compares, fed by CI (the ONE place:
        // -Ppqvolt.buildNumber=<N> -Ppqvolt.buildCommit=<full sha>; see pqvoltBuildNumber below).
        buildConfigField("String", "UPDATE_FAMILY", "\"release\"")
        buildConfigField("String", "PQVOLT_BUILD_NUMBER", "\"$pqvoltBuildNumber\"")
        buildConfigField("String", "PQVOLT_BUILD_COMMIT", "\"$pqvoltBuildCommit\"")
        // D1: true only in the dev family (title-bar DEV marker, About).
        buildConfigField("boolean", "DEV_FAMILY", "false")
    }

    signingConfigs {
        create("release") {
            if (releaseKeystorePath != null) storeFile = file(releaseKeystorePath)
            storePassword = releaseStorePassword
            keyAlias = releaseKeyAlias
            keyPassword = releaseStorePassword
        }
        create("dev") {
            if (devKeystorePath != null) storeFile = file(devKeystorePath)
            storePassword = devStorePassword
            keyAlias = devKeyAlias
            keyPassword = devStorePassword
        }
    }

    buildTypes {
        release {
            // R8 off: the gomobile JNI classes (go.*, mobile.*) are looked up
            // by name from native code and would need keep rules.
            isMinifyEnabled = false
            signingConfig = if (unsignedRelease) null else signingConfigs.getByName("release")
            // The Pixel is arm64; debug keeps every ABI (emulators).
            ndk { abiFilters += "arm64-v8a" }
        }
        // D1: the dev family, built like release (not debuggable, arm64) under its own app ID, label, icon
        // (src/dev/res) and key. `./gradlew assembleDev` -> app-dev.apk (app-dev-unsigned.apk with -Pnvolt.unsigned=true).
        create("dev") {
            initWith(getByName("release"))
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
            buildConfigField("boolean", "DEV_FAMILY", "true")
            buildConfigField("String", "UPDATE_FAMILY", "\"dev\"")
            signingConfig = if (unsignedRelease) null else signingConfigs.getByName("dev")
            matchingFallbacks += "release"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true // Settings > About shows the version
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    sourceSets {
        // Settings > About > License: the repo's LICENSE, copied at build time (copyLicenseAsset).
        getByName("main").assets.srcDir(layout.buildDirectory.dir("generated/license-assets"))
        // The whole testdata/vectors directory, bundled as JVM test resources (VectorsTest runs every *.json in it).
        getByName("test").resources.srcDir(repoRoot.resolve("testdata/vectors"))
        // Fakes shared by the Robolectric tests and the instrumented tests (rc2 item 27 G).
        getByName("test").java.srcDir("src/sharedTest/java")
        getByName("androidTest").java.srcDir("src/sharedTest/java")
        // The iosfixture vault (zipped) for RealCoreTest: androidFixtureZip below.
        getByName("androidTest").assets.srcDir(layout.buildDirectory.dir("generated/fixture-assets"))
    }
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(files(nvoltAar))

    implementation(platform("androidx.compose:compose-bom:2025.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.fragment:fragment-ktx:1.8.9")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // Scan QR: CameraX + ZXing core, decoded on the device. Never Google Play services,
    // ML Kit or any play-services-* artifact (checked below).
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    // Plain-JVM tests of GoNaming (android.jar's org.json is a stub there).
    testImplementation("org.json:json:20240303")
    testImplementation("org.robolectric:robolectric:4.16")
    testImplementation("androidx.test.ext:junit:1.3.0")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    androidTestImplementation(platform("androidx.compose:compose-bom:2025.09.00"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
}

// No Google Play services / ML Kit / Firebase anywhere in the app (QR decoding is ZXing core).
configurations.matching { it.name.endsWith("RuntimeClasspath") }.configureEach {
    incoming.afterResolve {
        val banned = resolutionResult.allComponents.mapNotNull { it.moduleVersion }
            .filter { it.group.startsWith("com.google.android.gms") || it.group.startsWith("com.google.mlkit") || it.group.startsWith("com.google.firebase") }
        if (banned.isNotEmpty()) throw GradleException("banned dependency in $name: ${banned.joinToString()}")
    }
}

// Host build of the gomobile JNI glue so JVM unit tests can call Client.
val hostJniDir = layout.buildDirectory.dir("hostjni")
val hostJni by tasks.registering(Exec::class) {
    description = "Builds libgojni for the host JVM from ./pkg/mobile"
    inputs.files(
        fileTree(repoRoot.resolve("pkg")) { include("**/*.go") },
        repoRoot.resolve("go.mod"),
        repoRoot.resolve("go.sum"),
        rootDir.resolve("scripts/host-jni.sh"),
    )
    outputs.dir(hostJniDir)
    environment("JAVA_HOME", System.getProperty("java.home"))
    commandLine(rootDir.resolve("scripts/host-jni.sh").path, hostJniDir.get().asFile.path)
}

// rc2 item 27 G: the iosfixture vault (a local git vault with a software-key
// machine "laptop", internal/tools/iosfixture -target android) for the
// instrumented RealCoreTest, zipped into the androidTest assets. The test
// unpacks it on the emulator and opens its seeded app data (the repo already
// added: the app's AddRepo accepts only github.com) through the real gomobile
// Client. The Go tool writes the zip itself: a Gradle Zip task would drop the
// seeded clone's .git (one of Gradle's default excludes).
val fixtureRaw = layout.buildDirectory.dir("androidfixture/raw")
val fixtureAssets = layout.buildDirectory.dir("generated/fixture-assets")
val androidFixtureZip by tasks.registering(Exec::class) {
    description = "Generates the fixture vault zip for the instrumented real-core test"
    inputs.files(
        fileTree(repoRoot.resolve("internal/tools/iosfixture")) { include("*.go") },
        fileTree(repoRoot.resolve("pkg/mobile")) { include("*.go") },
        repoRoot.resolve("go.mod"),
        repoRoot.resolve("go.sum"),
    )
    outputs.dir(fixtureRaw)
    outputs.file(fixtureAssets.map { it.file("fixture.zip") })
    workingDir(repoRoot)
    commandLine(
        "go", "run", "./internal/tools/iosfixture", "-target", "android",
        "-out", fixtureRaw.get().asFile.path,
        "-zip", fixtureAssets.get().file("fixture.zip").asFile.path,
    )
}
tasks.matching { it.name.endsWith("AndroidTestAssets") }.configureEach { dependsOn(androidFixtureZip) }

// The in-app License screen shows the repo's LICENSE verbatim; copied on every build so it cannot drift.
val copyLicenseAsset by tasks.registering(Copy::class) {
    from(repoRoot.resolve("LICENSE"))
    into(layout.buildDirectory.dir("generated/license-assets"))
}
tasks.named("preBuild") { dependsOn(copyLicenseAsset) }

// The .aar check runs at build time, not configuration time, so tasks that do
// not compile (clean, help, tasks) work without it.
tasks.named("preBuild") {
    doFirst {
        if (!nvoltAar.isFile) {
            throw GradleException(
                "nvoltcore.aar not found at $nvoltAar: build it with " +
                    "`gomobile bind -target android -androidapi 33 -o $nvoltAar ./pkg/mobile` " +
                    "from the repo root, or pass -Pnvolt.aar=<path>",
            )
        }
        // A stale .aar compiles fine but runs old Go code on the phone: warn.
        val newer = fileTree(repoRoot.resolve("pkg/mobile")) {
            include("*.go")
            exclude("*_test.go")
        }.files.filter { it.lastModified() > nvoltAar.lastModified() }
        if (newer.isNotEmpty()) {
            logger.warn(
                "warning: nvoltcore.aar is older than ${newer.joinToString { it.name }}; rebuild it from the repo root: " +
                    "gomobile bind -target android -androidapi 33 -o $nvoltAar ./pkg/mobile",
            )
        }
    }
}

// Release builds must be signed with the nvolt key (see top of file), unless
// -Pnvolt.unsigned=true asks for the unsigned CI artifact.
tasks.matching { it.name == "preReleaseBuild" || it.name == "validateSigningRelease" }.configureEach {
    doFirst {
        if (!unsignedRelease && (releaseKeystorePath == null || releaseStorePassword == null)) {
            throw GradleException("Release signing needs the key from nvolt project nvolt-android-signing: run scripts/android-release.sh")
        }
    }
}

// Dev builds (D1) are signed only with the dev key (NVOLT_DEV_KEYSTORE_FILE, ANDROID_DEV_KEYSTORE_PASSWORD,
// ANDROID_DEV_KEY_ALIAS), never with the release key, unless -Pnvolt.unsigned=true asks for an unsigned APK.
tasks.matching { it.name == "preDevBuild" || it.name == "validateSigningDev" }.configureEach {
    doFirst {
        if (unsignedRelease) return@doFirst
        if (devKeystorePath == null || devStorePassword == null) {
            throw GradleException(
                "Dev signing needs the dev key: set NVOLT_DEV_KEYSTORE_FILE and ANDROID_DEV_KEYSTORE_PASSWORD " +
                    "(ANDROID_DEV_KEY_ALIAS, default pqvolt-dev), or build unsigned with -Pnvolt.unsigned=true",
            )
        }
        if (releaseKeystorePath != null && file(devKeystorePath).canonicalPath == file(releaseKeystorePath).canonicalPath) {
            throw GradleException("Dev signing refused: NVOLT_DEV_KEYSTORE_FILE is the release keystore")
        }
    }
}

tasks.withType<Test>().configureEach {
    dependsOn(hostJni)
    systemProperty("java.library.path", hostJniDir.get().asFile.path)
}

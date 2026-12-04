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

// Release signing (sideload only). The keystore lives outside git and is
// generated on first use by :app:nvoltReleaseKeystore; override with
// -Pnvolt.keystore=... -Pnvolt.keystorePassword=... -Pnvolt.keyAlias=... -Pnvolt.keyPassword=...
val home: String = System.getProperty("user.home")
val releaseKeystore: File = file((findProperty("nvolt.keystore") as String?) ?: "$home/dev/work/out/nvolt-android-release.keystore")
val releaseStorePassword = (findProperty("nvolt.keystorePassword") as String?) ?: "android"
val releaseKeyAlias = (findProperty("nvolt.keyAlias") as String?) ?: "nvolt"
val releaseKeyPassword = (findProperty("nvolt.keyPassword") as String?) ?: releaseStorePassword

android {
    namespace = "dev.vanlid.nvolt"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    ndkVersion = "28.2.13676358" // lets AGP strip native libs

    defaultConfig {
        applicationId = "dev.vanlid.nvolt"
        minSdk = 33
        targetSdk = 36
        versionCode = 1002502
        versionName = "1.0.25.2"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        create("release") {
            storeFile = releaseKeystore
            storePassword = releaseStorePassword
            keyAlias = releaseKeyAlias
            keyPassword = releaseKeyPassword
        }
    }

    buildTypes {
        release {
            // R8 off: the gomobile JNI classes (go.*, mobile.*) are looked up
            // by name from native code and would need keep rules.
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
            // The Pixel is arm64; debug keeps every ABI (emulators).
            ndk { abiFilters += "arm64-v8a" }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    sourceSets {
        // The plan-A golden vectors, bundled as JVM test resources.
        getByName("test").resources.srcDir(repoRoot.resolve("testdata/vectors"))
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

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.16")
    testImplementation("androidx.test.ext:junit:1.3.0")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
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

// Generates the sideload release keystore if it is missing (never committed).
val nvoltReleaseKeystore by tasks.registering(Exec::class) {
    description = "Creates the release signing keystore if it does not exist"
    onlyIf { !releaseKeystore.exists() }
    doFirst { releaseKeystore.parentFile.mkdirs() }
    commandLine(
        File(System.getProperty("java.home"), "bin/keytool").path,
        "-genkeypair", "-noprompt",
        "-keystore", releaseKeystore.path,
        "-storetype", "PKCS12",
        "-storepass", releaseStorePassword,
        "-keypass", releaseKeyPassword,
        "-alias", releaseKeyAlias,
        "-keyalg", "RSA", "-keysize", "3072",
        "-validity", "10000",
        "-dname", "CN=nvolt sideload",
    )
}
tasks.matching { it.name == "preReleaseBuild" || it.name == "validateSigningRelease" }.configureEach {
    dependsOn(nvoltReleaseKeystore)
}

tasks.withType<Test>().configureEach {
    dependsOn(hostJni)
    systemProperty("java.library.path", hostJniDir.get().asFile.path)
}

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
if (!nvoltAar.isFile) {
    throw GradleException(
        "nvoltcore.aar not found at $nvoltAar: build it with " +
            "`gomobile bind -target android -androidapi 33 -o $nvoltAar ./pkg/mobile` " +
            "from the repo root, or pass -Pnvolt.aar=<path>",
    )
}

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

    buildTypes {
        release {
            isMinifyEnabled = false
            // Sideload only: the release APK is debug-signed.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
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

    testImplementation("junit:junit:4.13.2")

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

tasks.withType<Test>().configureEach {
    dependsOn(hostJni)
    systemProperty("java.library.path", hostJniDir.get().asFile.path)
}

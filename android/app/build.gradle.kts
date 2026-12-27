plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

val robolectricSdk34 by configurations.creating {
    isTransitive = false
}
val robolectricSdk35 by configurations.creating {
    isTransitive = false
}
val robolectricSdkDir = layout.buildDirectory.dir("robolectric-sdks")
val syncRobolectricSdks by tasks.registering(Sync::class) {
    from(robolectricSdk34, robolectricSdk35)
    into(robolectricSdkDir)
}

android {
    namespace = "org.bootfi.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.bootfi.android"
        minSdk = 29
        targetSdk = 35
        versionCode = 25
        versionName = "1.7.1"
        resourceConfigurations += listOf("en", "ru")

        buildConfigField("String", "GITHUB_REPO", "\"Blank12980/bbd-free-internet\"")
        val telemetryEndpoint = (
            providers.gradleProperty("TELEMETRY_ENDPOINT").orNull
                ?: System.getenv("TELEMETRY_ENDPOINT")
                ?: ""
            ).replace("\"", "")
        val telemetryManifestUrl = (
            providers.gradleProperty("TELEMETRY_MANIFEST_URL").orNull
                ?: System.getenv("TELEMETRY_MANIFEST_URL")
                ?: "https://raw.githubusercontent.com/Blank12980/bbd-free-internet/main/docs/telemetry-config.json"
            ).replace("\"", "")
        val defaultTelemetryManifestPubkeys = "fcca47efb1d7ba0322e07032beed1f632dfe4cb9096bd985b73b823913eb9dc3"
        val telemetryManifestPubkeys = (
            providers.gradleProperty("TELEMETRY_MANIFEST_PUBKEYS").orNull?.takeIf { it.isNotBlank() }
                ?: System.getenv("TELEMETRY_MANIFEST_PUBKEYS")?.takeIf { it.isNotBlank() }
                ?: defaultTelemetryManifestPubkeys
            ).replace("\"", "")
        buildConfigField("String", "TELEMETRY_ENDPOINT", "\"$telemetryEndpoint\"")
        buildConfigField("String", "TELEMETRY_MANIFEST_URL", "\"$telemetryManifestUrl\"")
        buildConfigField("String", "TELEMETRY_MANIFEST_PUBKEYS", "\"$telemetryManifestPubkeys\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64", "armeabi-v7a")
        }
    }

    val keystorePath = providers.gradleProperty("KEYSTORE_PATH").orNull
        ?: System.getenv("KEYSTORE_PATH")
    val keystorePassword = providers.gradleProperty("KEYSTORE_PASSWORD").orNull
        ?: System.getenv("KEYSTORE_PASSWORD")
    val keyAlias = providers.gradleProperty("KEY_ALIAS").orNull
        ?: System.getenv("KEY_ALIAS")
    val keyPassword = providers.gradleProperty("KEY_PASSWORD").orNull
        ?: System.getenv("KEY_PASSWORD")

    signingConfigs {
        if (!keystorePath.isNullOrBlank() && !keystorePassword.isNullOrBlank() &&
            !keyAlias.isNullOrBlank() && !keyPassword.isNullOrBlank()
        ) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = keystorePassword
                this.keyAlias = keyAlias
                this.keyPassword = keyPassword
            }
        }
    }

    flavorDimensions += "channel"
    productFlavors {
        create("standard") {
            dimension = "channel"
            buildConfigField("String", "BUILD_CHANNEL", "\"release\"")
            buildConfigField("boolean", "DEFAULT_TELEMETRY_ENABLED", "false")
        }
        create("research") {
            dimension = "channel"
            applicationIdSuffix = ".research"
            versionNameSuffix = "-research"
            buildConfigField("String", "BUILD_CHANNEL", "\"research\"")
            buildConfigField("boolean", "DEFAULT_TELEMETRY_ENABLED", "true")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfigs.findByName("release")?.let { signingConfig = it }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                it.maxHeapSize = "1536m"
                it.maxParallelForks = 1
                it.forkEvery = 12
                it.dependsOn(syncRobolectricSdks)
                it.systemProperty("robolectric.offline", "true")
                it.systemProperty("robolectric.dependency.dir", robolectricSdkDir.get().asFile.absolutePath)
            }
        }
    }
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += setOf(
                "DebugProbesKt.bin",
                "kotlin-tooling-metadata.json",
                "META-INF/*.version",
            )
        }
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += setOf("QueryAllPackagesPermission")
    }
}

dependencies {
    // Optional user-supplied drop-in AARs (e.g., URnetworkSdk.aar); zero Go/MPL blobs in repo/CI.
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar"))))

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")

    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.14.1")
    robolectricSdk34("org.robolectric:android-all-instrumented:14-robolectric-10818077-i7")
    robolectricSdk35("org.robolectric:android-all-instrumented:15-robolectric-12650502-i7")
    testImplementation("androidx.test:core-ktx:1.6.1")
    testImplementation("androidx.test.ext:junit:1.2.1")
    testImplementation(platform("androidx.compose:compose-bom:2024.10.01"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    androidTestImplementation(platform("androidx.compose:compose-bom:2024.10.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

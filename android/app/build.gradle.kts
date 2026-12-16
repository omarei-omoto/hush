plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val releaseKeystorePath = System.getenv("HUSH_ANDROID_KEYSTORE_PATH")
val releaseKeystorePassword = System.getenv("HUSH_ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias = System.getenv("HUSH_ANDROID_KEY_ALIAS")
val releaseKeyPassword = System.getenv("HUSH_ANDROID_KEY_PASSWORD")
val hasReleaseSigning = !releaseKeystorePath.isNullOrBlank() &&
    !releaseKeystorePassword.isNullOrBlank() &&
    !releaseKeyAlias.isNullOrBlank() &&
    !releaseKeyPassword.isNullOrBlank() &&
    file(releaseKeystorePath).exists()
val allowDebugFallbackSign = System.getenv("HUSH_ANDROID_DEBUG_SIGN") == "1"

android {
    namespace = "dev.tryhush.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.tryhush.app"
        minSdk = 28
        targetSdk = 36
        versionCode = 1505
        versionName = "0.15.5"

        vectorDrawables {
            useSupportLibrary = true
        }
    }

    // Required by F-Droid & reproducible builds: strip Google Play's proprietary encrypted
    // dependency metadata signing block from release APKs.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            // Omit git dirty/commit metadata so F-Droid reproducible builds match byte-for-byte.
            vcsInfo {
                include = false
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            // F-Droid builds unsigned release APKs by default (`signingConfig = null`).
            // GitHub Releases supply a persistent release keystore via env vars (or explicit debug fallback).
            signingConfig = when {
                hasReleaseSigning -> signingConfigs.getByName("release")
                allowDebugFallbackSign -> signingConfigs.getByName("debug")
                else -> null
            }
        }
        debug {
            applicationIdSuffix = ""
            isDebuggable = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.06.00")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    // Hardware-backed Android Fingerprint BiometricPrompt + CryptoObject
    implementation("androidx.biometric:biometric:1.1.0")

    // HTTP + SSE streaming client
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okhttp3:okhttp-sse:4.12.0")

    // Offline, 100% FOSS QR code scanner (zero Google Play Services / ML Kit blobs)
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.zxing:core:3.5.3")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}

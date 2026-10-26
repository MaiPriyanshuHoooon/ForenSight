plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "app.forensight.collector"
    compileSdk = 34

    defaultConfig {
        applicationId = "app.forensight.collector"
        minSdk = 24          // Android 7.0: `cmd package query-activities` and UsageStats events exist
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Signed with the lab's own key (see README.md). The host pins the SHA-256 of the signed APK.
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

// No dependencies: the agent uses only the Android framework, so its whole behaviour is in this folder.

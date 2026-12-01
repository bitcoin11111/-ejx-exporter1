plugins { id("com.android.application") }

android {
    namespace = "com.example.ejxexporter"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.example.ejxexporter"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes {
        release { isMinifyEnabled = false }
    }
}

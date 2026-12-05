plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.example.wifiguard"; compileSdk = 35
    defaultConfig { applicationId = "com.adnan.netguard.pro"; minSdk = 24; targetSdk = 35; versionCode = 1; versionName = "1.0" }
    signingConfigs {
        create("release") {
            storeFile = file("release.jks"); storePassword = "123456"
            keyAlias = "wifiguard"; keyPassword = "123456"
        }
    }
    buildTypes {
        release { signingConfig = signingConfigs.getByName("release"); isMinifyEnabled = false }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {}

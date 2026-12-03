plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.imortal.devicetest"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.imortal.devicetest"
        minSdk = 23
        targetSdk = 36
        versionCode = 2
        versionName = "0.2-compatible-device-test"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
// This harness has no production/release variant or release signing credential.
androidComponents { beforeVariants(selector().withBuildType("release")) { it.enable = false } }
dependencies {
    implementation(project(":web-host"))
    implementation("androidx.biometric:biometric:1.1.0")
}

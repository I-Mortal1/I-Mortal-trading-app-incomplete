plugins {
    id("com.android.application") version "8.9.3" apply false
    id("com.android.library") version "8.9.3"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}
android {
    namespace = "com.imortal.auth"
    compileSdk = 36
    defaultConfig {
        minSdk = 30
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    api(project(":web-host"))
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.webkit:webkit:1.12.1")
}
